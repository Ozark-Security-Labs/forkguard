# ForkGuard: Commit-Aware SCA for Forked Dependencies

**Implementation plan for an autonomous coding agent — Go edition**

---

## 0. Mission

Build a working Proof of Concept (PoC) of a Software Composition Analysis tool
that does what mainstream SCA tools cannot: identify known vulnerabilities
present in **forks of upstream open-source dependencies** by reasoning about
commit lineage rather than package-coordinate matching.

The core insight: vulnerability advisories (especially in the OSV schema)
frequently include the upstream commit SHA that fixed the vulnerability. If a
fork's HEAD does not contain that commit as an ancestor (and has not made an
equivalent fix), the fork is still vulnerable — regardless of what version it
claims to be.

This plan is designed to be executed by an autonomous coding agent in a loop.
Each phase has explicit completion criteria. Do not advance to the next phase
until the current phase's verification gate passes.

ForkGuard is a polyglot system:

- **The CLI and core engine are Go.** This is what this plan covers.
- **The rule generation pipeline is a separate Python toolkit.** See
  `forkguard-rulegen-pipeline.md` for that component's plan.
- **The CLI consumes rules** produced by the rule generation pipeline through
  a stable registry format. The CLI itself does not generate rules; it
  invokes the Python rulegen toolkit as a subprocess when local rule
  generation is requested.

---

## 1. Operating instructions for the agent

### 1.1 Loop semantics

The agent should treat this document as a state machine. For each phase:

1. Read the phase's **Goal**, **Deliverables**, and **Verification gate**.
2. Implement everything in the **Tasks** list.
3. Run the verification commands listed under **Verification gate**.
4. If any verification command fails, debug and re-run. Do not advance.
5. If all verification commands pass, write a one-line entry to `PROGRESS.md`
   (e.g. `- [x] Phase 2 complete (2026-05-22): N OSV entries ingested,
   M with fix commits`) and proceed to the next phase.
6. Stop and request human input only if explicitly told to by a
   **HUMAN CHECKPOINT** marker, or if the same failure recurs more than 5
   times in a row.

### 1.2 Definition of done

The PoC is complete when **all** of the following hold:

- All phases 1–10 are checked off in `PROGRESS.md`.
- `make demo` runs end-to-end on the seed dataset and produces a report
  identifying at least one true-positive vulnerability in a deliberately-
  outdated fork (the test fixture in Phase 8).
- `make test` passes with ≥80% line coverage on the core packages
  (`internal/ingest`, `internal/ancestry`, `internal/report`).
- `README.md` documents how to run a scan against a user-supplied fork.

### 1.3 General coding standards

- Language: **Go 1.22+**. Use Go modules. Target minimum Go 1.22 in
  `go.mod` for `log/slog` and generics maturity.
- Style: `gofmt -s`, `goimports`, `golangci-lint` with a strict config.
- Testing: standard `testing` package, with `testify` for assertions where
  it makes tests clearer. Use `t.Run` for table-driven tests.
- Logging: `log/slog` (Go 1.21+ stdlib structured logging). JSON output by
  default; human-readable when `--log-format=text` is passed.
- Configuration: cobra + viper, sourced from CLI flags, environment
  variables, and a config file in that precedence order.
- CLI framework: `github.com/spf13/cobra`. This is the de facto standard
  and what Kubernetes, GitHub CLI, Hugo, and most major Go CLIs use.
- Git operations: `github.com/go-git/go-git/v5` (pure Go, no CGO) for most
  operations. Fall back to `git2go` (libgit2 bindings, requires CGO) only
  for operations where go-git's performance is insufficient — in
  particular, ancestry checks on very large repos. The default build
  should be CGO-free for distribution simplicity; libgit2 is opt-in via a
  build tag.
- HTTP: standard `net/http` with `http.Client` configured with explicit
  timeouts. No third-party HTTP libraries.
- Concurrency: goroutines + channels for I/O parallelism. `errgroup` from
  `golang.org/x/sync` for grouped cancellation. `singleflight` for
  request deduplication.
- Database: SQLite via `modernc.org/sqlite` (pure Go, no CGO) for
  distribution simplicity. SQL access via `sqlc` (compile-time generated
  query code) — this gives type-safe queries without the runtime overhead
  or complexity of an ORM.
- Migrations: `github.com/golang-migrate/migrate/v4` with the SQLite
  driver. Migrations live in `internal/store/migrations/` as numbered SQL
  files.
- Cryptographic operations: standard `crypto/*` plus
  `github.com/sigstore/sigstore-go` for in-toto attestations and sigstore
  integration. Do not roll your own signing.
- Build and release: `goreleaser` with SLSA L3 provenance for releases.

### 1.4 Things the agent must not do

- Do not commit secrets. Use `.env` and `.env.example`.
- Do not introduce a database server dependency in the PoC. SQLite (pure
  Go driver) is the only persistent store.
- Do not add CGO dependencies in the default build. CGO complicates
  cross-compilation and distribution dramatically. If a CGO-dependent
  library is needed, gate it behind a build tag and ensure the default
  build works without it.
- Do not add a web UI in the PoC. CLI and JSON/SARIF report output only.
- Do not pull in heavy ML or graph-database dependencies. The PoC is
  deterministic git ancestry reasoning.
- Do not attempt to implement the rule generation pipeline in Go. That
  lives in a separate Python toolkit. The Go CLI invokes it as a
  subprocess when needed, but the Go side has no knowledge of templates,
  tree-sitter, or Semgrep internals.

---

## 2. Architecture overview

```
                      +-------------------+
                      |   CLI (forkguard) |
                      |       (Go)        |
                      +---------+---------+
                                |
        +-----------------------+-----------------------+
        |                       |                       |
        v                       v                       v
+---------------+      +-----------------+      +---------------+
| fork registry |      | advisory ingest |      | report writer |
|  (config)     |      |   (OSV/GHSA)    |      | (JSON/SARIF)  |
+-------+-------+      +--------+--------+      +-------+-------+
        |                       |                       ^
        |                       v                       |
        |              +-----------------+               |
        |              |  SQLite store   |               |
        |              | advisories,     |               |
        |              | fix_commits,    |               |
        |              | scans, findings |               |
        |              +--------+--------+               |
        |                       |                        |
        v                       v                        |
+----------------------------------------------+         |
|        ancestry engine (go-git)              |         |
|  - mirror upstream + fork                    |         |
|  - is_fix_present(fork_head, fix_sha)        |---------+
|  - equivalent_fix_heuristics(...)            |
+----------------------------------------------+
                       |
                       v (when local rule gen requested)
              +-------------------+
              |  rulegen toolkit  |
              |     (Python,      |
              |   separate repo)  |
              +-------------------+
```

Data flow per scan:

1. User declares a fork in `forks.yaml` (local path or remote URL, plus its
   upstream URL).
2. `forkguard ingest` populates SQLite with advisories for the upstream from
   OSV.dev.
3. `forkguard scan` mirrors both repos, then for each advisory with a fix
   commit, asks: "is `fix_sha` an ancestor of the fork's HEAD?"
4. Findings are written to SQLite and rendered as JSON and SARIF.

---

## 3. Repository layout (target state)

```
github.com/Ozark-Security-Labs/forkguard/
├── README.md
├── PROGRESS.md
├── go.mod
├── go.sum
├── .env.example
├── .gitignore
├── .goreleaser.yaml
├── .golangci.yaml
├── Makefile
├── forks.yaml.example
├── cmd/
│   └── forkguard/
│       └── main.go              # binary entry point, minimal — just wires
│                                # cobra commands and calls Execute()
├── internal/
│   ├── cli/                     # cobra commands
│   │   ├── root.go              # root command, persistent flags
│   │   ├── ingest.go
│   │   ├── scan.go
│   │   ├── report.go
│   │   ├── init.go
│   │   ├── attest.go            # placeholder, populated later
│   │   └── version.go
│   ├── config/                  # viper-based configuration
│   │   └── config.go
│   ├── logging/                 # slog setup
│   │   └── logging.go
│   ├── ingest/
│   │   ├── osv/                 # OSV.dev API client
│   │   │   ├── client.go
│   │   │   └── client_test.go
│   │   ├── ghsa/                # GitHub Advisory fallback
│   │   │   └── client.go
│   │   └── normalize/           # canonical Advisory + FixCommit records
│   │       ├── normalize.go
│   │       └── references.go    # reference-based fix commit inference
│   ├── ancestry/
│   │   ├── mirror.go            # clone/fetch upstream and fork into a cache
│   │   ├── ancestor.go          # core is_ancestor logic via go-git
│   │   └── equivalence.go       # patch-id and cherry-pick detection
│   ├── scan/
│   │   └── scanner.go           # orchestrates ingest+ancestry per fork
│   ├── report/
│   │   ├── json.go
│   │   └── sarif.go
│   ├── registry/                # rule registry client (consumes the
│   │   ├── client.go            # output of the Python rulegen toolkit)
│   │   └── fetch.go
│   ├── store/                   # SQLite layer
│   │   ├── store.go             # connection management
│   │   ├── migrations/
│   │   │   ├── 0001_initial.up.sql
│   │   │   └── 0001_initial.down.sql
│   │   ├── queries/             # SQL files for sqlc
│   │   │   ├── advisories.sql
│   │   │   ├── forks.sql
│   │   │   ├── scans.sql
│   │   │   └── findings.sql
│   │   └── gen/                 # sqlc-generated code, checked in
│   │       └── *.go
│   └── rulegen/                 # thin shim that invokes the Python toolkit
│       └── shim.go
├── pkg/                         # exported types for library consumers
│   ├── advisory/
│   │   └── types.go
│   ├── finding/
│   │   └── types.go
│   └── client/                  # API client for the hosted registry
│       └── client.go
├── tests/
│   ├── integration/             # multi-package integration tests
│   │   ├── scanner_test.go
│   │   └── ...
│   └── fixtures/
│       ├── advisories/          # canned OSV JSON
│       └── repos/               # generated test repos (see Phase 8)
├── scripts/
│   ├── build-test-repos/        # Python script — uses pygit2 for ease
│   │   └── main.py
│   └── demo.sh
├── api/                         # OpenAPI specs for hosted service
│                                # (placeholder for now)
└── docs/
    ├── architecture.md
    ├── rfcs/
    └── user-guide.md
```

---

## 4. Data model

All persisted state lives in a single SQLite file at
`~/.forkguard/state.db` (overridable via `FORKGUARD_DB_PATH`).

### 4.1 Tables

**`upstreams`**
- `id` INTEGER PK
- `name` TEXT UNIQUE — canonical name, e.g. `github.com/openssl/openssl`
- `clone_url` TEXT
- `package_ecosystem` TEXT NULL — e.g. `Go`, `npm`, `PyPI`, or NULL for source-only
- `package_name` TEXT NULL
- `last_ingested_at` DATETIME NULL

**`forks`**
- `id` INTEGER PK
- `name` TEXT UNIQUE — e.g. `mycompany/openssl-internal`
- `clone_url` TEXT — supports `file://` for local paths
- `upstream_id` INTEGER FK → `upstreams.id`
- `tracked_ref` TEXT DEFAULT `'HEAD'` — the ref to evaluate (branch, tag, or SHA)

**`advisories`**
- `id` INTEGER PK
- `source` TEXT — `OSV` or `GHSA`
- `source_id` TEXT — e.g. `CVE-2024-12345` or `GHSA-xxxx-xxxx-xxxx`
- `summary` TEXT
- `severity` TEXT NULL — `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`
- `cvss_vector` TEXT NULL
- `published_at` DATETIME NULL
- `modified_at` DATETIME NULL
- `raw_json` TEXT — full original advisory
- UNIQUE(`source`, `source_id`)

**`advisory_upstreams`** (many-to-many)
- `advisory_id` INTEGER FK
- `upstream_id` INTEGER FK
- PRIMARY KEY (`advisory_id`, `upstream_id`)

**`fix_commits`**
- `id` INTEGER PK
- `advisory_id` INTEGER FK
- `upstream_id` INTEGER FK
- `commit_sha` TEXT — full 40-char SHA
- `confidence` TEXT — `EXPLICIT` (from advisory `fixed` event) or `INFERRED`
  (parsed from references)
- UNIQUE(`advisory_id`, `upstream_id`, `commit_sha`)

**`scans`**
- `id` INTEGER PK
- `fork_id` INTEGER FK
- `started_at` DATETIME
- `finished_at` DATETIME NULL
- `fork_head_sha` TEXT
- `upstream_head_sha` TEXT
- `status` TEXT — `RUNNING`/`COMPLETED`/`FAILED`

**`findings`**
- `id` INTEGER PK
- `scan_id` INTEGER FK
- `advisory_id` INTEGER FK
- `fix_commit_sha` TEXT
- `status` TEXT — one of:
  - `VULNERABLE` — fix is not an ancestor and no equivalent fix detected
  - `PATCHED_UPSTREAM` — fork has the upstream fix commit as ancestor
  - `PATCHED_EQUIVALENT` — fork has an equivalent patch (matching patch-id)
  - `NOT_APPLICABLE` — fork's lineage diverged before the vulnerability was introduced
  - `UNKNOWN` — could not determine
- `evidence_json` TEXT — structured evidence supporting the status

### 4.2 Persistence with sqlc

The persistence layer uses `sqlc` rather than an ORM. SQL queries live in
`internal/store/queries/*.sql` with `sqlc`-specific annotations indicating
the desired Go return types. Running `sqlc generate` produces type-safe Go
code in `internal/store/gen/` that's checked into the repo.

This approach gives us:
- Compile-time SQL validation
- Type-safe query inputs and outputs without reflection
- No runtime ORM overhead
- Plain SQL that's reviewable and portable

Migrations are separate from queries: `golang-migrate` handles schema
evolution, `sqlc` generates code against the current schema.

---

## 5. Phase 1 — Project scaffolding

**Goal:** A clean, runnable Go project with CI-quality tooling.

**Tasks:**

1. `go mod init github.com/Ozark-Security-Labs/forkguard`
2. Set `go 1.22` in `go.mod`.
3. Add core runtime dependencies:
   ```bash
   go get github.com/spf13/cobra@<pinned-version-or-full-commit-sha>
   go get github.com/spf13/viper@<pinned-version-or-full-commit-sha>
   go get github.com/go-git/go-git/v5@<pinned-version-or-full-commit-sha>
   go get modernc.org/sqlite@<pinned-version-or-full-commit-sha>
   go get github.com/golang-migrate/migrate/v4@<pinned-version-or-full-commit-sha>
   go get golang.org/x/sync@<pinned-version-or-full-commit-sha>
   go get gopkg.in/yaml.v3@<pinned-version-or-full-commit-sha>
   ```
4. Add dev tooling:
   - `sqlc` (install via `go install github.com/sqlc-dev/sqlc/cmd/sqlc@<pinned-version-or-full-commit-sha>`)
   - `golangci-lint` (install per their docs)
   - `goreleaser` (for later, install via `go install
     github.com/goreleaser/goreleaser@<pinned-version-or-full-commit-sha>`)
5. Create the directory layout from Section 3. Empty `doc.go` files in
   packages that are placeholders.
6. Configure `.golangci.yaml` with a strict-but-reasonable preset:
   - Enable: `errcheck`, `gosimple`, `govet`, `ineffassign`, `staticcheck`,
     `unused`, `gocritic`, `gosec`, `revive`, `gofmt`, `goimports`,
     `misspell`, `unconvert`, `unparam`.
   - Disable: `varnamelen`, `wsl`, `lll` (these are religious wars).
   - Set `gosec` exclusions for SQL-injection false positives where sqlc
     output is used.
7. Configure `sqlc.yaml`:
   ```yaml
   version: "2"
   sql:
     - engine: "sqlite"
       queries: "internal/store/queries"
       schema: "internal/store/migrations"
       gen:
         go:
           package: "gen"
           out: "internal/store/gen"
           sql_package: "database/sql"
   ```
8. Write `Makefile` with targets: `install`, `generate` (runs sqlc),
   `lint`, `vet`, `test`, `build`, `demo`, `clean`.
9. Create `.env.example` with `FORKGUARD_DB_PATH`, `FORKGUARD_CACHE_DIR`,
   `GITHUB_TOKEN` (optional), `FORKGUARD_LOG_FORMAT`.
10. Set up `cmd/forkguard/main.go`:
    ```go
    package main

    import (
        "os"
        "github.com/Ozark-Security-Labs/forkguard/internal/cli"
    )

    func main() {
        if err := cli.Execute(); err != nil {
            os.Exit(1)
        }
    }
    ```
11. Implement the root cobra command in `internal/cli/root.go`. Add stub
    subcommands `ingest`, `scan`, `report`, `init` that each return a
    "not implemented" error.
12. Create `PROGRESS.md` with the phase checklist from this plan.
13. Set up GitHub Actions workflow at `.github/workflows/ci.yml`:
    - Run on push and PR
    - Steps: setup-go, cache modules, go vet, golangci-lint, go test
    - Matrix on Linux + macOS minimum.

**Verification gate:**

```bash
go build ./cmd/forkguard
./forkguard --help                          # must list all four subcommands
golangci-lint run ./...                     # must pass with zero issues
go vet ./...                                # must pass
go test ./...                               # must pass (no tests yet is OK)
```

---

## 6. Phase 2 — OSV ingestion

**Goal:** Pull advisories for a specified upstream from OSV.dev and persist
normalized records, with fix commit SHAs extracted whenever available.

**Background — OSV data shape:**

OSV advisories ([https://ossf.github.io/osv-schema/](https://ossf.github.io/osv-schema/))
include an `affected[].ranges[]` array. For ranges of type `GIT`, events
look like:

```json
{
  "type": "GIT",
  "repo": "https://github.com/openssl/openssl",
  "events": [
    {"introduced": "0"},
    {"fixed": "abc123def456..."}
  ]
}
```

The `fixed` event's value is the commit SHA that resolved the vulnerability.
This is the gold-standard input for ancestry checks. For ecosystem ranges
(`SEMVER`, `ECOSYSTEM`), there is no fix commit directly — but the
advisory's `references` array often links to the commit or PR. Phase 2
captures only `GIT` events; reference-parsing is Phase 7.

**Tasks:**

1. Write the initial migration `0001_initial.up.sql` creating all tables
   from Section 4. Write the corresponding `down.sql`. Test that migrations
   apply cleanly.
2. Implement `internal/store/store.go`:
   - `New(ctx context.Context, dbPath string) (*Store, error)`
   - Manages the sqlite connection, runs pending migrations on open.
   - Exposes a `Queries() *gen.Queries` method giving access to
     sqlc-generated query methods.
3. Write SQL files in `internal/store/queries/` for advisory and upstream
   operations. Run `sqlc generate`.
4. Implement `internal/ingest/osv/client.go`:
   - `type Client struct { httpClient *http.Client; baseURL string }`
   - `func New(opts ...Option) *Client`
   - `func (c *Client) QueryByRepo(ctx context.Context, repoURL string)
     ([]osv.Vulnerability, error)`
   - Use OSV's `POST /v1/query` endpoint with `{"repo": repoURL}`. Per the
     OSV API docs ([https://google.github.io/osv.dev/api/](https://google.github.io/osv.dev/api/)),
     this returns all vulnerabilities affecting the repo.
   - Also support the bulk-download flow: download
     `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`,
     unzip in memory, filter locally. Prefer this for ecosystems the user
     pins.
   - All HTTP via `http.Client` with 30s timeout. Use exponential backoff
     with jitter for 5xx retries (up to 3 attempts).
5. Define the OSV types in `internal/ingest/osv/types.go` — match the OSV
   schema exactly. Use json tags for marshaling.
6. Implement `internal/ingest/normalize/normalize.go`:
   - `func NormalizeOSV(raw osv.Vulnerability, upstream Upstream)
     (Advisory, []FixCommit, error)`
   - Extract `id`, `summary`, `severity` (from `severity[].score` if CVSS),
     timestamps.
   - Iterate `affected[].ranges[]` of type `GIT` whose `repo` matches the
     upstream. For each `fixed` event, produce a `FixCommit` with
     `confidence=EXPLICIT`.
7. Wire `forkguard ingest --upstream <name>` to:
   - Look up or create the `Upstream` record.
   - Call OSV.
   - Upsert advisories (dedupe by `(source, source_id)`).
   - Upsert fix commits.
   - Update `upstreams.last_ingested_at`.
8. Tests in `internal/ingest/osv/client_test.go` and
   `internal/ingest/normalize/normalize_test.go`:
   - Use `httptest.Server` for client tests with canned OSV responses
     (place real-looking JSON in `tests/fixtures/advisories/`).
   - Verify normalization extracts the right fix commit SHAs.
   - Verify re-ingest is idempotent.

**Verification gate:**

```bash
./forkguard init                                                # creates DB
./forkguard ingest --upstream github.com/openssl/openssl        # real network call
sqlite3 ~/.forkguard/state.db 'SELECT COUNT(*) FROM advisories;'     # > 0
sqlite3 ~/.forkguard/state.db 'SELECT COUNT(*) FROM fix_commits;'    # > 0
go test ./internal/ingest/...                                   # all pass
```

---

## 7. Phase 3 — Repository mirroring

**Goal:** Maintain a local bare-clone cache of every upstream and fork, with
cheap incremental fetch.

**Tasks:**

1. Implement `internal/ancestry/mirror.go`:
   - `type RepoCache struct { cacheDir string }`
   - `func NewRepoCache(cacheDir string) *RepoCache` — defaults to
     `~/.forkguard/cache/repos`
   - `func (c *RepoCache) Mirror(ctx context.Context, name, cloneURL string)
     (*git.Repository, error)`:
     - If `cacheDir/name` doesn't exist, do a bare clone via
       `git.PlainCloneContext` with `IsBare: true`.
     - If it does, open and call `Fetch` on the origin remote with refspecs
       covering all branches and tags.
     - Return the `*git.Repository` handle.
   - Handle `file://` URLs (for local-path forks the user supplies).
   - For private repos, support a `GITHUB_TOKEN` env var via go-git's
     `http.BasicAuth{Username: "x-access-token", Password: token}`.
2. Implement `resolveRef(repo *git.Repository, ref string) (plumbing.Hash,
   error)` accepting branch name, tag, or partial SHA.
3. The fork registry: parse `forks.yaml` with this schema:
   ```yaml
   forks:
     - name: mycompany/openssl-internal
       clone_url: file:///abs/path/or/https://...
       upstream: github.com/openssl/openssl
       tracked_ref: main
   ```
   - Define corresponding Go structs with yaml tags.
   - Validate on load: every fork must reference a valid upstream URL,
     tracked_ref must be non-empty, etc.
4. `forkguard init --forks <path>` loads the registry into the DB.
5. Tests:
   - Mirror against a small public repo (`github.com/octocat/Hello-World`).
   - Verify subsequent fetches are no-ops when nothing has changed.
   - Verify `file://` URLs work against a local fixture repo.

**Verification gate:**

```bash
./forkguard init --forks ./forks.yaml.example
go test ./internal/ancestry/... -v -run TestMirror
# All mirror tests pass.
```

---

## 8. Phase 4 — Ancestry engine

**Goal:** Given a fix commit SHA and a fork's HEAD, decisively answer: *is
this fix already in the fork?*

**Tasks:**

1. Implement `internal/ancestry/ancestor.go`:
   - `type AncestryResult int` with constants:
     - `ResultAncestor`
     - `ResultNotAncestor`
     - `ResultCommitNotPresent`
   - `func IsAncestor(repo *git.Repository, ancestorSHA, descendantSHA
     plumbing.Hash) (AncestryResult, error)`
   - Use go-git's commit walking with proper ancestry semantics. The
     canonical implementation:
     ```go
     desc, err := repo.CommitObject(descendantSHA)
     if err != nil { return 0, err }
     anc, err := repo.CommitObject(ancestorSHA)
     if errors.Is(err, plumbing.ErrObjectNotFound) {
         return ResultCommitNotPresent, nil
     }
     if err != nil { return 0, err }
     isAncestor, err := anc.IsAncestor(desc)
     if err != nil { return 0, err }
     if isAncestor { return ResultAncestor, nil }
     return ResultNotAncestor, nil
     ```
   - **Performance note:** `IsAncestor` in go-git walks the commit graph;
     for large repos this can be slow. Phase 4.5 (after Phase 6) may add
     a libgit2 fast path behind a build tag.
2. The fork must have visibility into upstream commits to do ancestry. Two
   strategies, and the PoC implements **both**:
   - **Strategy A (recommended for forks):** Add the upstream as a second
     remote on the fork's mirror, then fetch it. After this, all upstream
     SHAs are reachable from the fork repo.
   - **Strategy B (when A fails):** Run the ancestry check inside the
     upstream repo, asking the inverse — but this only works if the
     fork's HEAD is reachable from upstream, which is rare. Use A as
     primary, B as diagnostic only.
3. Extend `RepoCache` with `MirrorForkWithUpstream(ctx, fork Fork)` that
   does strategy A: clones the fork, adds an `upstream` remote, and
   fetches both.
4. Tests in `internal/ancestry/ancestor_test.go`:
   - Build tiny test repos in temp dirs using go-git to construct known
     commit graphs: A → B → C, with a side branch A → D.
   - Verify `IsAncestor(B, C)` is `ResultAncestor`, `IsAncestor(D, C)` is
     `ResultNotAncestor`, `IsAncestor(C, A)` is `ResultNotAncestor`,
     `IsAncestor(A, A)` is `ResultAncestor`.

**Verification gate:**

```bash
go test ./internal/ancestry/... -v -run TestIsAncestor
# All ancestry tests pass.
```

---

## 9. Phase 5 — Equivalence detection (cherry-picks and backports)

**Goal:** A fork may not contain the upstream fix commit SHA, but may have
**cherry-picked or backported** the same patch under a different SHA. Detect
this.

**Background:** Git's `patch-id` produces a stable hash over the diff
content of a commit, ignoring metadata. Two commits with the same patch-id
are functionally equivalent patches. go-git does not expose this directly —
we'll compute it ourselves and verify against `git patch-id`'s output.

**Tasks:**

1. Implement `internal/ancestry/equivalence.go`:
   - `func ComputePatchID(repo *git.Repository, commitHash plumbing.Hash)
     (string, error)`
   - Get the commit, get its first parent, compute the diff between the
     parent's tree and the commit's tree.
   - Iterate file patches; for each patch, normalize: strip line numbers
     from hunk headers, ignore whitespace-only changes, ignore added/
     removed empty lines.
   - SHA1 the normalized output. This matches `git patch-id`'s default
     behavior. Verify against real `git patch-id` output in tests.
2. `func FindEquivalentCommit(forkRepo, upstreamRepo *git.Repository,
   upstreamFixSHA plumbing.Hash, searchWindow time.Duration) (plumbing.Hash,
   error)`:
   - Compute the patch-id of the upstream fix commit.
   - Walk the fork's history from `tracked_ref` backward, capped at
     `searchWindow` (default 2 years).
   - For each commit, compute patch-id (memoized in an LRU). Return on
     first match.
   - Use `sync.Map` for the LRU since multiple advisories may check the
     same commits concurrently.
3. Add a secondary heuristic in
   `internal/ancestry/equivalence.go` — commit message matching:
   - For each commit in the fork's recent history, check whether its
     message matches:
       - The upstream fix's short SHA (7-12 hex chars)
       - The advisory ID (`CVE-\d{4}-\d+` or `GHSA-[a-z0-9-]+`)
   - If matched, flag as a likely backport with lower confidence.
   - Return both the matched commit and the matching evidence (which
     regex hit).
4. Tests in `internal/ancestry/equivalence_test.go`:
   - Build a test repo where commit X is cherry-picked as commit X' on a
     side branch.
   - Verify `ComputePatchID(X) == ComputePatchID(X')`.
   - Verify `FindEquivalentCommit` returns X' when searching for X.
   - Cross-validate: write a fixture commit, compute our patch-id, shell
     out to real `git patch-id` (if installed), compare. The CI matrix
     should run this with `git` available.

**Verification gate:**

```bash
go test ./internal/ancestry/... -v -run TestEquivalence
# All equivalence tests pass.

# Cross-validation against real git (run on dev machine):
go test ./internal/ancestry/... -v -run TestPatchIDCrossValidation
```

---

## 10. Phase 6 — Scanner orchestration

**Goal:** A single command that scans all configured forks against all known
advisories for their upstream and writes findings to the DB.

**Tasks:**

1. Implement `internal/scan/scanner.go`:
   - `type Scanner struct { store *Store; cache *RepoCache; concurrency int }`
   - `func (s *Scanner) ScanFork(ctx context.Context, fork Fork) (Scan,
     error)`
   - Create a `Scan` row with status `RUNNING`.
   - Mirror the fork and its upstream (Phase 3).
   - Load all advisories for `fork.upstream_id`.
   - For each advisory with at least one fix commit:
     - For each fix commit:
       - Check ancestry (Phase 4). If `ResultAncestor`, status =
         `PATCHED_UPSTREAM`, break.
     - If no fix commit is an ancestor, try equivalence (Phase 5) for each
       fix commit. If found, status = `PATCHED_EQUIVALENT`.
     - Else, status = `VULNERABLE`.
   - For advisories with **no** fix commits, status = `UNKNOWN`. Record
     them; they're the universe Phase 7 will shrink by parsing references.
   - Update `Scan` row to `COMPLETED`, write all `Finding` rows.
2. Wire `forkguard scan [--fork <name>]`. Without `--fork`, scan all
   configured forks.
3. Concurrency:
   - Use `errgroup.Group` with a semaphore (channel-based) to limit
     parallelism. Default to `runtime.NumCPU()` with a cap of 16.
   - Process advisories concurrently within a scan.
   - Patch-id computation is memoized per `(repo_path, commit_sha)` across
     the entire scan in a `sync.Map`.
4. Structured logging at every major step:
   ```go
   slog.Info("scan started",
       "fork", fork.Name,
       "upstream", fork.Upstream.Name,
       "fork_head", forkHead,
   )
   ```
5. Tests in `tests/integration/scanner_test.go`:
   - Use the synthetic repos from Phase 8.
   - Verify a fork missing a fix produces a `VULNERABLE` finding.
   - Verify a fork with the fix as ancestor produces `PATCHED_UPSTREAM`.
   - Verify a fork with a cherry-picked equivalent produces
     `PATCHED_EQUIVALENT`.

**Verification gate:**

```bash
go test ./tests/integration/... -v -run TestScanner
./forkguard scan --fork test/outdated-openssl-fork
sqlite3 ~/.forkguard/state.db 'SELECT status, COUNT(*) FROM findings GROUP BY status;'
# Must show at least one VULNERABLE row.
```

---

## 11. Phase 7 — Reference-based fix commit discovery

**Goal:** For advisories that lack an explicit `GIT` fix event, parse the
`references` array to discover the fix commit anyway. This is the difference
between covering ~30% of advisories and ~70%+.

**Tasks:**

1. Extend `internal/ingest/normalize/references.go`:
   - `func InferFixCommitsFromReferences(ctx context.Context, raw
     osv.Vulnerability, upstream Upstream, gh *GitHubClient) ([]FixCommit,
     error)`
2. Heuristics, in priority order:
   - Direct commit URL:
     `https://github.com/{owner}/{repo}/commit/{sha}` matching the
     upstream repo → high confidence `INFERRED`.
   - Pull request URL:
     `https://github.com/{owner}/{repo}/pull/{N}` matching the upstream
     repo → fetch the PR's merge commit via the GitHub API. Use
     `GITHUB_TOKEN` if available for higher rate limits; gracefully
     degrade if not.
   - Commit URL on a non-upstream repo (security mirror, etc.) → ignore.
3. Implement `internal/ingest/github/client.go`:
   - Minimal GitHub API client using `net/http`.
   - `func (c *GitHubClient) GetPRMergeCommit(ctx, owner, repo string,
     number int) (string, error)`
4. Add a `forkguard ingest --infer-references` flag that runs the heuristic
   for advisories already in the DB. Idempotent and re-runnable.
5. Tests:
   - Canned advisory JSON with each reference type in
     `tests/fixtures/advisories/with-references/`.
   - Mock GitHub API responses with `httptest.Server`.

**Verification gate:**

```bash
./forkguard ingest --upstream github.com/openssl/openssl --infer-references
sqlite3 ~/.forkguard/state.db "SELECT confidence, COUNT(*) FROM fix_commits GROUP BY confidence;"
# Must show both EXPLICIT and INFERRED rows.
```

---

## 12. Phase 8 — Synthetic test fixtures (the truth set)

**Goal:** A deterministic, hermetic test bench. Without it, ancestry tests
depend on the real internet and we cannot trust verification.

**Tasks:**

1. **Fixture-building is implemented in Python**, not Go, because pygit2
   is dramatically more pleasant for programmatic repo construction than
   go-git. The script lives at `scripts/build-test-repos/main.py` and is
   a development tool, not part of the shipped product. The agent should
   not let language-purity ideology cost hours of fixture-building pain
   here — pick the right tool for the job.
2. The Python script uses pygit2 to generate, under `tests/fixtures/repos/`:
   - `upstream.git` (bare): chain of 10 commits. Commit #5 is the
     "vulnerability-introducing" commit. Commit #8 is the "fix" commit.
     Tag #8 as `v1.0-fix`.
   - `fork-vulnerable.git`: branches at commit #6, adds 3 own commits.
     **Missing the fix.**
   - `fork-patched.git`: branches at commit #6, adds 1 commit, then
     **cherry-picks the fix commit**. Same patch-id, different SHA.
   - `fork-upstream-current.git`: branches at commit #9. Has the fix as a
     direct ancestor.
   - `fork-pre-vuln.git`: branches at commit #4, before the vulnerability
     was introduced. Not applicable.
3. The script also generates a canned OSV advisory JSON at
   `tests/fixtures/advisories/synthetic-cve.json` whose
   `affected[].ranges[]` references the upstream's commit graph and lists
   the fix SHA correctly.
4. Make the script **idempotent**: deterministic timestamps, fixed
   committer identity (`name: Test, email: test@example.com,
   when: 2026-01-01T00:00:00Z`). Re-running produces the same SHAs.
5. Wire `make fixtures` to invoke the Python script. It should detect if
   Python and pygit2 are available; fail with a helpful message if not.
6. **HUMAN CHECKPOINT:** Before continuing past this phase, verify by
   reading the script that the four fork repos exercise the four distinct
   status outcomes (`VULNERABLE`, `PATCHED_EQUIVALENT`, `PATCHED_UPSTREAM`,
   `NOT_APPLICABLE`). If unsure, ask the human to review.

**Verification gate:**

```bash
make fixtures
ls tests/fixtures/repos/
# Must show: upstream.git fork-vulnerable.git fork-patched.git fork-upstream-current.git fork-pre-vuln.git

# Re-run Phase 4, 5, 6 tests against these fixtures:
go test ./... -v
# All scanner outcomes must be deterministic and match expectations.
```

---

## 13. Phase 9 — Reporting

**Goal:** Human-readable and machine-readable scan output.

**Tasks:**

1. Implement `internal/report/json.go`:
   - `func RenderJSON(scan Scan, findings []Finding) ([]byte, error)`
   - Structure:
     ```json
     {
       "scan_id": 1,
       "fork": {"name": "...", "tracked_ref": "main", "head_sha": "..."},
       "upstream": {"name": "...", "head_sha": "..."},
       "started_at": "...",
       "finished_at": "...",
       "summary": {"vulnerable": 3, "patched_upstream": 12, "patched_equivalent": 2, "unknown": 4, "not_applicable": 1},
       "findings": [
         {
           "advisory_id": "CVE-2024-12345",
           "severity": "HIGH",
           "summary": "...",
           "status": "VULNERABLE",
           "fix_commits_checked": ["abc123..."],
           "evidence": {"ancestry_results": [{"sha": "abc123...", "result": "NOT_ANCESTOR"}]}
         }
       ]
     }
     ```
2. Implement `internal/report/sarif.go` for SARIF 2.1.0 output. Each
   `VULNERABLE` finding becomes a `result` with `level: error`, the
   advisory ID as `ruleId`, and the fork's HEAD commit as the
   `locations[].physicalLocation.artifactLocation.uri`. Reference:
   [https://docs.oasis-open.org/sarif/sarif/v2.1.0/](https://docs.oasis-open.org/sarif/sarif/v2.1.0/).
3. Implement a table renderer in `internal/report/table.go` using
   `github.com/jedib0t/go-pretty/v6/table` for a clean terminal display.
4. Wire `forkguard report --scan <id> --format {json,sarif,table}
   --output <path>`.

**Verification gate:**

```bash
./forkguard scan --fork test/fork-vulnerable
./forkguard report --scan 1 --format json --output /tmp/report.json
./forkguard report --scan 1 --format sarif --output /tmp/report.sarif

# Validate JSON structure:
jq '.findings | length' /tmp/report.json

# Validate SARIF version:
jq -r '.version' /tmp/report.sarif | grep -q '2.1.0'

./forkguard report --scan 1 --format table
# Must render a clean terminal table.
```

---

## 14. Phase 10 — End-to-end demo and README

**Goal:** A single command that proves the whole thing works on real or
synthetic data, and a README a human can follow.

**Tasks:**

1. Implement `scripts/demo.sh`:
   - Wipes `~/.forkguard/` (after a confirmation prompt unless `--yes`).
   - Builds the synthetic fixtures (via `make fixtures`).
   - Writes a temporary `forks.yaml` pointing at the four fixture forks.
   - Loads the synthetic advisory directly into the DB.
   - Runs `forkguard scan` against all four forks.
   - Renders the JSON, SARIF, and table reports.
   - Prints a summary showing one `VULNERABLE`, one `PATCHED_EQUIVALENT`,
     one `PATCHED_UPSTREAM`, and one `NOT_APPLICABLE` finding.
2. Wire `make demo` to run it.
3. Set up `goreleaser` config in `.goreleaser.yaml`:
   - Cross-compile for linux/{amd64,arm64}, darwin/{amd64,arm64},
     windows/amd64.
   - Generate SHA256 checksums.
   - Generate SLSA L3 provenance via the GitHub Action.
   - Sign release artifacts with sigstore (cosign).
   - Don't release yet — just verify the config builds locally:
     `goreleaser build --snapshot --clean`.
4. Write `README.md` with:
   - Problem statement (one short paragraph).
   - Conceptual model: commit ancestry, not version coordinates.
   - Installation: download the binary from releases, or
     `go install github.com/Ozark-Security-Labs/forkguard/cmd/forkguard@<pinned-version-or-full-commit-sha>`.
   - Quickstart: `make demo`.
   - How to add a real fork (the `forks.yaml` schema).
   - Limitations and what's *not* in the PoC.
   - License (Apache 2.0).
5. Add `LICENSE` (Apache 2.0 text), `NOTICE`, and Apache 2.0 license
   headers in every source file.
6. Add `CONTRIBUTING.md` with DCO sign-off requirement.

**Verification gate (this is the PoC done-condition):**

```bash
make clean && go build ./cmd/forkguard && make demo
# Output must include all four status values.

make test
# All tests pass; coverage report shows >=80% on internal/{ingest,ancestry,report}.

./forkguard --help | grep -E 'ingest|scan|report|init'
# All four subcommands present.

goreleaser build --snapshot --clean
# Builds binaries for all target platforms successfully.
```

When this gate passes, the PoC is complete. The agent should write a final
`PROGRESS.md` entry marking the project complete and stop.

---

## 15. Out of scope for the PoC

These belong on a v2 roadmap, not in the autonomous build loop:

- **Rule generation pipeline.** Lives in a separate Python repo; see
  `forkguard-rulegen-pipeline.md`.
- **Applicability analysis (Level 2 Semgrep-based checks).** Consumes rules
  from the rulegen pipeline's registry. Integrated in a later phase once
  both Go CLI and Python toolkit are stable.
- **Reachability analysis.** Knowing the vulnerable function is present in
  the fork doesn't tell us if your application actually calls it. Real
  reachability needs language-specific call graphs.
- **Non-git ecosystems.** This PoC targets source forks where the user
  controls a git repo. It does not handle vendored copies inside another
  repo, package registries with non-git provenance, or container layer
  scanning.
- **Multi-tenant SaaS.** The PoC is single-user, local SQLite. Postgres,
  multi-org, RBAC, audit logs are part of the hosted service work.
- **Web UI.** CLI only.
- **Continuous monitoring / webhooks.** Run-on-demand. Daemon mode is a
  small addition later.
- **Attestation generation and verification.** Stub command exists; full
  implementation in a later phase, tied to the hosted service work.

---

## 16. Stretch goals (do these only if all 10 phases are green and time remains)

- **GitHub Actions integration:** a workflow that runs `forkguard scan` on
  PR open and uploads the SARIF to GitHub code scanning.
- **Diff-mode reporting:** "since the last scan, these N new vulnerabilities
  apply to this fork."
- **Fork drift score:** a single number summarizing how far the fork has
  fallen behind its upstream's security posture.
- **Multiple-upstream forks:** generalize the data model to support a DAG
  of upstreams.
- **libgit2 fast path:** add a `libgit2` build tag that swaps go-git for
  git2go in performance-critical operations. Benchmark to verify it's
  actually faster.

---

## 17. Agent self-check before stopping

Before declaring the PoC done, the agent must verify:

- [ ] `PROGRESS.md` shows phases 1–10 checked off with timestamps.
- [ ] `make demo` succeeds from a clean install.
- [ ] `make test` passes with documented coverage.
- [ ] `README.md` exists and a human could follow it.
- [ ] `LICENSE`, `NOTICE`, and `CONTRIBUTING.md` exist.
- [ ] License headers in every Go source file.
- [ ] No `TODO`, `FIXME`, or `XXX` comments remain in `internal/`. (Fine in
      test files.)
- [ ] No secrets in the repo: `git grep -nE "(ghp_|github_pat_|sk-)"`
      returns nothing.
- [ ] `goreleaser build --snapshot --clean` succeeds for all target
      platforms.
- [ ] All four finding statuses appear in the demo output.

If any of these fail, return to the appropriate phase and continue the loop.

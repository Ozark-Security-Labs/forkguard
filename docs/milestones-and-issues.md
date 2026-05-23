# ForkGuard Go CLI — Issues

Issues for the `Ozark-Security-Labs/forkguard` repository (Go).

Each issue is a complete, self-contained work item. Issues are ordered by
milestone, then by dependency order within a milestone.

---

# Milestone M1: Scaffolding & OSV Ingestion

---

## Issue M1.1: Initialize Go module and project structure

**Labels:** `type:infrastructure`, `area:build`, `priority:critical`,
`status:ready`, `milestone:M1`, `phase:1`

### Summary

Bootstrap the `forkguard` Go repository with the canonical directory
layout, Go module configuration, and license headers.

### Context

This is the first issue in the repo. Everything else depends on it. The
goal is a working `go build` and a directory structure that matches the
design doc.

### Acceptance criteria

- [ ] `go.mod` initialized with module path
  `github.com/Ozark-Security-Labs/forkguard` and `go 1.22` directive
- [ ] Directory structure created per design doc § 3:
  - `cmd/forkguard/`
  - `internal/{cli,config,logging,ingest/{osv,ghsa,normalize},ancestry,scan,report,registry,store/{migrations,queries,gen},rulegen}`
  - `pkg/{advisory,finding,client}`
  - `tests/{integration,fixtures/{advisories,repos}}`
  - `scripts/{build-test-repos,}`
  - `api/`
  - `docs/{rfcs}`
- [ ] `LICENSE` file contains Apache 2.0 license text
- [ ] `NOTICE` file references ForkGuard and any third-party notices
- [ ] `CONTRIBUTING.md` documents DCO sign-off requirement
- [ ] `CODE_OF_CONDUCT.md` adopts Contributor Covenant 2.1
- [ ] `.gitignore` excludes binaries, `~/.forkguard/`, coverage files
- [ ] `.env.example` lists `FORKGUARD_DB_PATH`, `FORKGUARD_CACHE_DIR`,
  `GITHUB_TOKEN`, `FORKGUARD_LOG_FORMAT`
- [ ] All Go source files include the Apache 2.0 license header
- [ ] `cmd/forkguard/main.go` is a minimal entry point calling
  `cli.Execute()`

### Implementation notes

The package paths use `Ozark-Security-Labs` as a placeholder for the GitHub
organization name. If the actual org name differs, update accordingly
before creating the module.

Empty `doc.go` files in package placeholders to make `go build ./...` work.

### Verification

```bash
go build ./...
git grep -L "Apache" -- '*.go' | grep -v '_test.go'  # should be empty
```

### References

- Design: `design-01-main-implementation-plan.md` § 3, § 5

---

## Issue M1.2: Set up linting, vetting, and CI

**Labels:** `type:infrastructure`, `area:build`, `priority:critical`,
`status:blocked`, `milestone:M1`, `phase:1`

### Summary

Configure `golangci-lint`, `go vet`, and a GitHub Actions CI workflow
that runs on every push and PR.

### Context

Strict linting from day one prevents technical debt accumulation. CI
must run the same checks an autonomous coding agent would run locally.

### Acceptance criteria

- [ ] `.golangci.yaml` enables: `errcheck`, `gosimple`, `govet`,
  `ineffassign`, `staticcheck`, `unused`, `gocritic`, `gosec`, `revive`,
  `gofmt`, `goimports`, `misspell`, `unconvert`, `unparam`
- [ ] `.golangci.yaml` disables: `varnamelen`, `wsl`, `lll`
- [ ] `gosec` exclusions are added for `internal/store/gen/` (sqlc output
  contains string concatenation that's safe but trips the linter)
- [ ] `.github/workflows/ci.yml` runs on push and PR with:
  - `actions/setup-go pinned to a full commit SHA for the selected release` pinned to Go 1.22
  - Go module cache
  - `go vet ./...`
  - `golangci-lint run ./...`
  - `go test ./... -race -coverprofile=coverage.out`
  - Coverage report uploaded as artifact
- [ ] CI matrix covers ubuntu-24.04 and macos-14 at minimum

### Dependencies

Depends on: #M1.1

### Verification

```bash
golangci-lint run ./...   # passes
go vet ./...              # passes
```

CI workflow runs successfully on a test PR.

### References

- Design: `design-01-main-implementation-plan.md` § 5

---

## Issue M1.3: Create issue and PR templates

**Labels:** `type:infrastructure`, `area:build`, `priority:normal`,
`status:blocked`, `milestone:M1`

### Summary

Add GitHub issue templates for bug reports, feature requests, and
security disclosures, plus a PR template.

### Acceptance criteria

- [ ] `.github/ISSUE_TEMPLATE/bug-report.yml`
- [ ] `.github/ISSUE_TEMPLATE/feature-request.yml`
- [ ] `.github/ISSUE_TEMPLATE/config.yml` disables blank issues and
  points security issues to SECURITY.md
- [ ] `SECURITY.md` documents the security disclosure process
  (security@forkguard.io or equivalent, GPG key, response SLA)
- [ ] `.github/pull_request_template.md` includes a DCO checkbox and
  links to CONTRIBUTING.md

### Dependencies

Depends on: #M1.1

---

## Issue M1.4: Set up cobra root command and stub subcommands

**Labels:** `type:feature`, `area:cli`, `priority:critical`,
`status:blocked`, `milestone:M1`, `phase:1`

### Summary

Wire up the cobra-based CLI with the root command, persistent flags, and
stub subcommands that print "not implemented" until they're built out.

### Acceptance criteria

- [ ] `internal/cli/root.go` defines the root command with:
  - Persistent `--config` flag pointing to a config file
  - Persistent `--log-format` flag with values `json` (default) and `text`
  - Persistent `--log-level` flag with values `debug`, `info` (default),
    `warn`, `error`
- [ ] `internal/cli/root.go` exposes `Execute()` called from `main.go`
- [ ] Subcommand stubs exist with usage strings and return
  `errors.New("not implemented")`:
  - `internal/cli/init.go` — `forkguard init`
  - `internal/cli/ingest.go` — `forkguard ingest`
  - `internal/cli/scan.go` — `forkguard scan`
  - `internal/cli/report.go` — `forkguard report`
  - `internal/cli/version.go` — `forkguard version` (prints "dev" for now)
- [ ] `forkguard --help` lists all subcommands with their descriptions

### Implementation notes

Use `github.com/spf13/cobra` v1.8+. The command structure is:

```
forkguard
├── init       Initialize ForkGuard state and load forks.yaml
├── ingest     Fetch advisories from OSV/GHSA for an upstream
├── scan       Run vulnerability scan against configured forks
├── report     Render scan results in JSON, SARIF, or table format
└── version    Print ForkGuard version
```

Don't add viper yet — that comes in M1.5. For now, use cobra's native
flag handling.

### Dependencies

Depends on: #M1.1

### Verification

```bash
go build ./cmd/forkguard
./forkguard --help                   # lists subcommands
./forkguard ingest                   # prints "not implemented"
./forkguard scan                     # prints "not implemented"
```

### References

- Design: `design-01-main-implementation-plan.md` § 5

---

## Issue M1.5: Add viper-based configuration

**Labels:** `type:feature`, `area:cli`, `priority:high`,
`status:blocked`, `milestone:M1`, `phase:1`

### Summary

Integrate viper for configuration sourced from CLI flags, environment
variables, and a YAML config file, in that precedence order.

### Acceptance criteria

- [ ] `internal/config/config.go` defines a `Config` struct with:
  - `DBPath string` (default `~/.forkguard/state.db`,
    env `FORKGUARD_DB_PATH`)
  - `CacheDir string` (default `~/.forkguard/cache`,
    env `FORKGUARD_CACHE_DIR`)
  - `GitHubToken string` (default empty, env `GITHUB_TOKEN`)
  - `LogFormat string` (default `json`, env `FORKGUARD_LOG_FORMAT`)
  - `LogLevel string` (default `info`, env `FORKGUARD_LOG_LEVEL`)
- [ ] `Load(cmd *cobra.Command) (*Config, error)` populates the config from
  flags, env vars, and a YAML file (in that precedence)
- [ ] Default config file location is `~/.forkguard/config.yaml`
- [ ] Tilde expansion works correctly on all supported platforms
- [ ] Tests cover all three precedence sources

### Implementation notes

Use `github.com/spf13/viper` v1.18+. Bind viper to the cobra root command
in `internal/cli/root.go`'s `PersistentPreRunE`.

### Dependencies

Depends on: #M1.4

### Verification

```bash
FORKGUARD_DB_PATH=/tmp/test.db ./forkguard --help
go test ./internal/config/...
```

---

## Issue M1.6: Set up slog-based structured logging

**Labels:** `type:feature`, `area:cli`, `priority:high`,
`status:blocked`, `milestone:M1`, `phase:1`

### Summary

Configure `log/slog` (Go 1.21+ stdlib) as the project-wide logger, with
JSON output by default and human-readable when `--log-format=text`.

### Acceptance criteria

- [ ] `internal/logging/logging.go` exposes `Setup(format, level string)
  *slog.Logger`
- [ ] JSON handler is the default; text handler when `format=text`
- [ ] Level is configurable via the level string
- [ ] The configured logger is set as the default via
  `slog.SetDefault()`
- [ ] Logger is wired into the cobra root command's `PersistentPreRunE`
- [ ] Sample logs are emitted by stub subcommands to demonstrate the
  setup works

### Implementation notes

Use only `log/slog` from the standard library — no third-party logging
libraries. Format the JSON to include `time`, `level`, `msg`, and any
structured fields.

### Dependencies

Depends on: #M1.5

### Verification

```bash
./forkguard --log-format=text ingest 2>&1 | grep "not implemented"
./forkguard --log-format=json ingest 2>&1 | jq .level
```

---

## Issue M1.7: Set up SQLite store with golang-migrate

**Labels:** `type:feature`, `area:store`, `priority:critical`,
`status:blocked`, `milestone:M1`, `phase:2`

### Summary

Establish the SQLite persistence layer using `modernc.org/sqlite`
(pure-Go driver, no CGO) and `golang-migrate/migrate/v4` for schema
migrations.

### Acceptance criteria

- [ ] `internal/store/store.go` exposes:
  - `type Store struct { ... }` wrapping a `*sql.DB`
  - `func New(ctx context.Context, dbPath string) (*Store, error)` —
    opens the database, runs pending migrations
  - `func (s *Store) Close() error`
  - `func (s *Store) DB() *sql.DB` for direct access where needed
- [ ] `internal/store/migrations/0001_initial.up.sql` creates all tables
  from design doc § 4.1:
  - `upstreams`, `forks`, `advisories`, `advisory_upstreams`,
    `fix_commits`, `scans`, `findings`
- [ ] `internal/store/migrations/0001_initial.down.sql` drops all tables
  in reverse order
- [ ] Migrations are embedded in the binary via `embed.FS`
- [ ] Migrations run automatically when `Store.New` is called
- [ ] `forkguard init` invokes `Store.New` to create the database
- [ ] Tests verify migrations apply cleanly and the down migration
  reverses them

### Implementation notes

Use `modernc.org/sqlite` for pure-Go SQLite. Register it as
`sqlite` (not `sqlite3`). Connection string format:
`sqlite://path/to/db.sqlite?_pragma=foreign_keys(1)&_pragma=journal_mode(wal)`.

For migrations, use the iofs source driver with embed.FS.

### Dependencies

Depends on: #M1.5

### Verification

```bash
./forkguard init
sqlite3 ~/.forkguard/state.db '.tables'
# Lists: advisories advisory_upstreams findings fix_commits forks scans upstreams
go test ./internal/store/...
```

### References

- Design: `design-01-main-implementation-plan.md` § 4.1, § 5

---

## Issue M1.8: Configure sqlc and write initial queries

**Labels:** `type:feature`, `area:store`, `priority:critical`,
`status:blocked`, `milestone:M1`, `phase:2`

### Summary

Set up `sqlc` to generate type-safe Go code from SQL queries, and write
the initial query set for upstream, advisory, and fix-commit operations.

### Acceptance criteria

- [ ] `sqlc.yaml` configured per design doc § 5 task 7
- [ ] `internal/store/queries/upstreams.sql` defines:
  - `GetUpstreamByName`
  - `CreateUpstream`
  - `UpdateUpstreamIngestedAt`
- [ ] `internal/store/queries/advisories.sql` defines:
  - `UpsertAdvisory`
  - `GetAdvisoryBySourceID`
  - `LinkAdvisoryToUpstream`
  - `ListAdvisoriesForUpstream`
- [ ] `internal/store/queries/fix_commits.sql` defines:
  - `UpsertFixCommit`
  - `ListFixCommitsForAdvisoryAndUpstream`
  - `CountFixCommitsByConfidence`
- [ ] Running `sqlc generate` produces clean code in
  `internal/store/gen/`
- [ ] Generated code is checked into the repo
- [ ] `Makefile` has a `generate` target that runs `sqlc generate`

### Implementation notes

Use sqlc v1.25+ for SQLite support. Annotate queries with sqlc directives:

```sql
-- name: GetUpstreamByName :one
SELECT * FROM upstreams WHERE name = ?;

-- name: CreateUpstream :one
INSERT INTO upstreams (name, clone_url, package_ecosystem, package_name)
VALUES (?, ?, ?, ?)
RETURNING *;
```

### Dependencies

Depends on: #M1.7

### Verification

```bash
make generate
go build ./...
ls internal/store/gen/
```

---

## Issue M1.9: Implement OSV API client

**Labels:** `type:feature`, `area:ingest`, `priority:critical`,
`status:blocked`, `milestone:M1`, `phase:2`

### Summary

Implement an HTTP client for the OSV.dev API supporting both per-repo
queries and bulk zip download from Google Cloud Storage.

### Acceptance criteria

- [ ] `internal/ingest/osv/types.go` defines pydantic-equivalent Go
  structs matching the OSV schema v1.6+, with full json tags
- [ ] `internal/ingest/osv/client.go` exposes:
  - `type Client struct`
  - `func New(opts ...Option) *Client`
  - `func (c *Client) QueryByRepo(ctx context.Context, repoURL string)
    ([]Vulnerability, error)` — calls `POST /v1/query` with
    `{"repo": repoURL}`
  - `func (c *Client) DownloadEcosystem(ctx context.Context, ecosystem
    string) ([]Vulnerability, error)` — downloads
    `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`
    and unzips in memory
- [ ] HTTP client configured with 30s timeout
- [ ] Retry logic: up to 3 attempts on 5xx with exponential backoff and
  jitter
- [ ] Tests use `httptest.Server` with canned OSV responses in
  `tests/fixtures/advisories/`

### Implementation notes

OSV API reference: https://google.github.io/osv.dev/api/

Use standard `net/http` only. No third-party HTTP libraries.

Sample canned response: pick a real OpenSSL or Linux CVE from OSV.dev and
save its JSON to `tests/fixtures/advisories/sample-cve-osv.json`.

### Dependencies

Depends on: #M1.5

### Verification

```bash
go test ./internal/ingest/osv/...
```

### References

- Design: `design-01-main-implementation-plan.md` § 6
- OSV schema: https://ossf.github.io/osv-schema/

---

## Issue M1.10: Implement OSV advisory normalization

**Labels:** `type:feature`, `area:ingest`, `priority:critical`,
`status:blocked`, `milestone:M1`, `phase:2`

### Summary

Convert raw OSV vulnerability records into ForkGuard's canonical Advisory
and FixCommit records, extracting fix commit SHAs from `GIT`-range
events.

### Acceptance criteria

- [ ] `internal/ingest/normalize/normalize.go` exposes:
  - `func NormalizeOSV(raw osv.Vulnerability, upstream Upstream)
    (Advisory, []FixCommit, error)`
- [ ] Extracts `id`, `summary`, `severity`, `cvss_vector`, `published_at`,
  `modified_at`
- [ ] Iterates `affected[].ranges[]` of type `GIT` whose `repo` matches
  the upstream
- [ ] For each `fixed` event in matching ranges, produces a FixCommit
  with `confidence=EXPLICIT`
- [ ] Stores full raw OSV JSON in `Advisory.RawJSON` field
- [ ] Tests cover:
  - Advisory with single GIT range and one fix commit
  - Advisory with multiple GIT ranges
  - Advisory with no GIT ranges (no fix commits extracted)
  - Advisory with non-matching repo URL (no fix commits extracted)

### Dependencies

Depends on: #M1.9

### Verification

```bash
go test ./internal/ingest/normalize/...
```

---

## Issue M1.11: Wire up `forkguard init` and `forkguard ingest`

**Labels:** `type:feature`, `area:cli`, `area:ingest`, `priority:critical`,
`status:blocked`, `milestone:M1`, `phase:2`

### Summary

Wire the cobra subcommands `init` and `ingest` to the store and ingest
packages, producing a working end-to-end ingestion flow.

### Acceptance criteria

- [ ] `forkguard init` creates `~/.forkguard/state.db`, runs migrations,
  optionally loads `--forks <path>` (loading is implemented in M2.x but
  the flag is accepted now and validated)
- [ ] `forkguard ingest --upstream <name>` performs the full flow:
  1. Open the store
  2. Look up or create the Upstream record
  3. Call `OSVClient.QueryByRepo`
  4. Normalize each result
  5. Upsert advisories (dedupe by `source` + `source_id`)
  6. Upsert fix commits (dedupe per design)
  7. Update `upstreams.last_ingested_at`
- [ ] Re-running `ingest` is idempotent — no duplicate advisories or fix
  commits
- [ ] Structured logging emits a summary at the end: N advisories
  processed, M new, K fix commits, etc.

### Dependencies

Depends on: #M1.8, #M1.10

### Verification

```bash
./forkguard init
./forkguard ingest --upstream github.com/openssl/openssl
sqlite3 ~/.forkguard/state.db 'SELECT COUNT(*) FROM advisories;'
# > 0
sqlite3 ~/.forkguard/state.db 'SELECT COUNT(*) FROM fix_commits;'
# > 0

# Idempotency:
./forkguard ingest --upstream github.com/openssl/openssl
sqlite3 ~/.forkguard/state.db 'SELECT COUNT(*) FROM advisories;'
# Same as before
```

This completes Milestone M1.

---

# Milestone M2: Repository Mirroring & Ancestry

---

## Issue M2.1: Implement RepoCache with go-git

**Labels:** `type:feature`, `area:ancestry`, `priority:critical`,
`status:blocked`, `milestone:M2`, `phase:3`

### Summary

Implement the local bare-clone cache for upstream and fork repositories,
supporting public URLs, file:// URLs, and authenticated GitHub access.

### Acceptance criteria

- [ ] `internal/ancestry/mirror.go` exposes:
  - `type RepoCache struct { cacheDir string }`
  - `func NewRepoCache(cacheDir string) *RepoCache`
  - `func (c *RepoCache) Mirror(ctx context.Context, name, cloneURL
    string) (*git.Repository, error)`
  - `func (c *RepoCache) Path(name string) string`
- [ ] First call to `Mirror` clones into `cacheDir/<name>` as a bare
  repo via `git.PlainCloneContext` with `IsBare: true`
- [ ] Subsequent calls open the existing repo and fetch from origin with
  refspecs covering all branches and tags
- [ ] `file://` URLs work — useful for testing and air-gapped use
- [ ] When `GITHUB_TOKEN` is set, HTTPS clones use it via
  `http.BasicAuth{Username: "x-access-token", Password: token}`
- [ ] Errors are wrapped with context (e.g. "failed to mirror %s: %w")
- [ ] Cache directory is created if missing (0700 permissions)

### Implementation notes

Use `github.com/go-git/go-git/v5`. Avoid CGO — `git2go` is opt-in via a
build tag in a later phase, not the default path.

For fetch refspecs, the canonical pattern to get all refs:
```go
refSpecs := []config.RefSpec{
    "+refs/heads/*:refs/remotes/origin/*",
    "+refs/tags/*:refs/tags/*",
}
```

### Dependencies

Depends on: #M1.5

### Verification

```bash
go test ./internal/ancestry/... -v -run TestRepoCache
```

### References

- Design: `design-01-main-implementation-plan.md` § 7

---

## Issue M2.2: Parse and validate forks.yaml registry

**Labels:** `type:feature`, `area:cli`, `priority:high`,
`status:blocked`, `milestone:M2`, `phase:3`

### Summary

Implement parsing and validation of the `forks.yaml` fork registry file,
loading entries into the database.

### Acceptance criteria

- [ ] `forks.yaml.example` documents the schema (per design doc § 7)
- [ ] `internal/cli/init.go` accepts a `--forks <path>` flag
- [ ] When `--forks` is provided:
  - Parse the YAML file using `gopkg.in/yaml.v3`
  - Validate each entry: required fields (`name`, `clone_url`,
    `upstream`), `tracked_ref` defaults to `HEAD`
  - Validate `clone_url` is a syntactically valid URL (http(s):// or
    file://)
  - Look up or create each upstream by its URL
  - Upsert each fork record linked to its upstream
- [ ] Validation errors print clearly and exit non-zero
- [ ] Tests cover: valid file, missing required field, invalid URL,
  missing upstream

### Implementation notes

Schema:
```yaml
forks:
  - name: mycompany/openssl-internal
    clone_url: https://github.com/mycompany/openssl-internal
    upstream: github.com/openssl/openssl
    tracked_ref: main
```

### Dependencies

Depends on: #M1.7

### Verification

```bash
./forkguard init --forks ./forks.yaml.example
sqlite3 ~/.forkguard/state.db 'SELECT name FROM forks;'
```

---

## Issue M2.3: Implement ancestry check via go-git

**Labels:** `type:feature`, `area:ancestry`, `priority:critical`,
`status:blocked`, `milestone:M2`, `phase:4`

### Summary

Implement the core ancestry check that determines whether a fix commit
is reachable from a fork's HEAD.

### Acceptance criteria

- [ ] `internal/ancestry/ancestor.go` defines:
  - `type AncestryResult int` with constants `ResultAncestor`,
    `ResultNotAncestor`, `ResultCommitNotPresent`
  - `func IsAncestor(repo *git.Repository, ancestor, descendant
    plumbing.Hash) (AncestryResult, error)`
- [ ] When ancestor commit is not in the repo, returns
  `ResultCommitNotPresent` (not an error)
- [ ] Uses go-git's `Commit.IsAncestor` method
- [ ] Helper `func ResolveRef(repo *git.Repository, ref string)
  (plumbing.Hash, error)` accepts branch names, tag names, full SHAs,
  and partial SHAs (≥7 chars)
- [ ] Tests build small in-memory repos with known commit graphs and
  verify ancestry results
- [ ] Test cases include:
  - Linear chain A → B → C: `IsAncestor(B, C)` = Ancestor
  - Side branch A → D vs A → B → C: `IsAncestor(D, C)` = NotAncestor
  - Self: `IsAncestor(A, A)` = Ancestor
  - Reversed: `IsAncestor(C, A)` = NotAncestor
  - Missing commit: `IsAncestor(unknown_sha, A)` = CommitNotPresent

### Implementation notes

Building test repos in-process with go-git is verbose. Consider a helper
in `internal/ancestry/testhelp/` that creates a temp-dir repo with a
specified linear or branched commit history.

### Dependencies

Depends on: #M2.1

### Verification

```bash
go test ./internal/ancestry/... -v -run TestIsAncestor
```

### References

- Design: `design-01-main-implementation-plan.md` § 8

---

## Issue M2.4: Add upstream remote to fork mirrors

**Labels:** `type:feature`, `area:ancestry`, `priority:high`,
`status:blocked`, `milestone:M2`, `phase:4`

### Summary

Implement the strategy of adding the upstream as a second remote on
fork mirrors and fetching it, so ancestry checks can reach upstream
commits from the fork repo.

### Acceptance criteria

- [ ] `RepoCache` gains
  `func (c *RepoCache) MirrorForkWithUpstream(ctx context.Context,
  fork Fork) (*git.Repository, error)`
- [ ] First call clones the fork (if not already cached), then adds an
  `upstream` remote pointing at the upstream's clone URL, then fetches
  both `origin` and `upstream` with full refspecs
- [ ] Subsequent calls re-fetch both remotes
- [ ] After this call, upstream commit SHAs are reachable from the fork
  repo via `IsAncestor`
- [ ] Tests verify: after `MirrorForkWithUpstream`, an upstream commit
  SHA can be resolved in the fork repo

### Implementation notes

When adding a remote programmatically, use
`repo.CreateRemote(&config.RemoteConfig{Name: "upstream", URLs:
[]string{upstreamURL}})`.

If the remote already exists with the wrong URL (e.g. upstream changed),
update it rather than erroring.

### Dependencies

Depends on: #M2.1, #M2.3

### Verification

```bash
go test ./internal/ancestry/... -v -run TestMirrorForkWithUpstream
```

This completes Milestone M2.

---

# Milestone M3: Equivalence Detection

---

## Issue M3.1: Implement patch-id computation

**Labels:** `type:feature`, `area:ancestry`, `priority:critical`,
`status:blocked`, `milestone:M3`, `phase:5`

### Summary

Implement Git's patch-id algorithm in Go, producing stable hashes that
match `git patch-id`'s default output for cross-validation.

### Acceptance criteria

- [ ] `internal/ancestry/equivalence.go` exposes:
  - `func ComputePatchID(repo *git.Repository, commitHash plumbing.Hash)
    (string, error)`
- [ ] Algorithm:
  1. Get the commit and its first parent
  2. Compute the diff between parent tree and commit tree
  3. For each file patch, normalize:
     - Strip line numbers from hunk headers (`@@ -X,Y +A,B @@` → `@@ -- ++`)
     - Ignore whitespace-only added/removed lines
     - Normalize line endings
  4. SHA1 the normalized output
  5. Return as a 40-character hex string
- [ ] Memoization via a thread-safe LRU keyed by
  `(repo_path, commit_sha)`
- [ ] Tests verify:
  - Identical commits on the same parent produce the same patch-id
  - Cherry-picked commits produce the same patch-id as their source
  - Whitespace-only changes don't affect the patch-id
- [ ] Cross-validation test: if `git` is installed, compare output
  against `git patch-id` for 10 real commits. Must match ≥95% of the
  time. Use a build tag or environment variable to skip if `git` is
  unavailable.

### Implementation notes

`git patch-id`'s default behavior is documented here:
https://git-scm.com/docs/git-patch-id

The canonical reference implementation in the Git source tree is
`builtin/patch-id.c`. Mimic the `stable` algorithm.

For LRU, use `hashicorp/golang-lru/v2` or implement a simple sync.Map
with a size cap.

### Dependencies

Depends on: #M2.3

### Verification

```bash
go test ./internal/ancestry/... -v -run TestComputePatchID
go test ./internal/ancestry/... -v -run TestPatchIDCrossValidation
```

### References

- Design: `design-01-main-implementation-plan.md` § 9

---

## Issue M3.2: Implement equivalent-commit search

**Labels:** `type:feature`, `area:ancestry`, `priority:critical`,
`status:blocked`, `milestone:M3`, `phase:5`

### Summary

Implement the heuristic that walks a fork's recent history looking for
a commit whose patch-id matches an upstream fix commit's patch-id.

### Acceptance criteria

- [ ] `internal/ancestry/equivalence.go` exposes:
  - `func FindEquivalentCommit(forkRepo, upstreamRepo *git.Repository,
    upstreamFixSHA plumbing.Hash, searchWindow time.Duration) (
    plumbing.Hash, error)`
- [ ] Compute the patch-id of the upstream fix commit
- [ ] Walk the fork's history from `tracked_ref` backward, capped at
  `searchWindow` (default 2 years)
- [ ] For each commit, compute its patch-id (with memoization)
- [ ] Return the first commit with a matching patch-id, or
  `plumbing.ZeroHash` if none found
- [ ] Tests verify:
  - Cherry-picked commit is found
  - Unrelated history produces zero hash
  - searchWindow correctly limits the walk

### Dependencies

Depends on: #M3.1

### Verification

```bash
go test ./internal/ancestry/... -v -run TestFindEquivalentCommit
```

---

## Issue M3.3: Implement commit-message heuristics for backport detection

**Labels:** `type:feature`, `area:ancestry`, `priority:high`,
`status:blocked`, `milestone:M3`, `phase:5`

### Summary

Detect likely backports by matching commit messages against the upstream
fix's SHA prefix or the advisory ID.

### Acceptance criteria

- [ ] `internal/ancestry/equivalence.go` exposes:
  - `func FindMessageReferencedCommit(forkRepo *git.Repository,
    advisoryID, upstreamFixSHA string, searchWindow time.Duration) (
    plumbing.Hash, MessageMatchReason, error)`
- [ ] `MessageMatchReason` enum distinguishes:
  - `MatchUpstreamSHA` (commit message contains the upstream SHA,
    7-40 hex chars)
  - `MatchAdvisoryID` (commit message contains the advisory ID, e.g.
    `CVE-2024-XXXX` or `GHSA-xxxx-xxxx-xxxx`)
  - `MatchBoth`
- [ ] Walks fork's history capped at `searchWindow`
- [ ] Regexes used:
  - SHA: `\b[a-f0-9]{7,40}\b` filtered to those matching upstreamFixSHA
    as a prefix
  - CVE: `\bCVE-\d{4}-\d{4,}\b`
  - GHSA: `\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b`
- [ ] Tests verify each match reason

### Dependencies

Depends on: #M3.1

### Verification

```bash
go test ./internal/ancestry/... -v -run TestFindMessageReferencedCommit
```

This completes Milestone M3.

---

# Milestone M4: Scanner Orchestration & Synthetic Fixtures

---

## Issue M4.1: Build synthetic test fixtures (Python script)

**Labels:** `type:testing`, `area:ancestry`, `priority:critical`,
`status:blocked`, `milestone:M4`, `phase:8`, `human-checkpoint`

### Summary

Create the Python script that generates deterministic test fixture
repositories exercising all four primary status outcomes.

### Acceptance criteria

- [ ] `scripts/build-test-repos/main.py` uses `pygit2` to generate:
  - `tests/fixtures/repos/upstream.git` — bare, 10 commits, commit #5 is
    vulnerability-introducing, commit #8 is the fix, tagged `v1.0-fix`
  - `tests/fixtures/repos/fork-vulnerable.git` — branches at #6, adds 3
    commits, missing the fix
  - `tests/fixtures/repos/fork-patched.git` — branches at #6, adds 1
    commit, cherry-picks the fix commit
  - `tests/fixtures/repos/fork-upstream-current.git` — branches at #9
  - `tests/fixtures/repos/fork-pre-vuln.git` — branches at #4
- [ ] All commits use deterministic identity:
  `Test <test@example.com>` and fixed timestamps starting
  `2026-01-01T00:00:00Z`
- [ ] Re-running the script produces byte-identical repos
- [ ] `tests/fixtures/advisories/synthetic-cve.json` is generated
  matching the upstream's actual SHAs
- [ ] `Makefile` has a `fixtures` target invoking the script
- [ ] `make fixtures` detects missing Python/pygit2 with a helpful error
- [ ] HUMAN CHECKPOINT: a human reviews the script to confirm the four
  fork repos exercise the four status outcomes correctly

### Implementation notes

This is the one Python script in the Go repo. Don't try to do it in Go —
pygit2's API for programmatic repo construction is dramatically better.

Use `pygit2.init_repository(..., bare=True)` for bare repos. Use
`pygit2.Signature` with explicit timestamps for deterministic identity.

### Dependencies

Depends on: #M2.1

### Verification

```bash
make fixtures
ls tests/fixtures/repos/
# Lists all 5 .git directories

# Re-run twice and compare:
make fixtures
sha256sum tests/fixtures/repos/upstream.git/refs/heads/*
make fixtures
sha256sum tests/fixtures/repos/upstream.git/refs/heads/*
# Hashes must match
```

### References

- Design: `design-01-main-implementation-plan.md` § 12

---

## Issue M4.2: Implement scanner orchestration

**Labels:** `type:feature`, `area:scanner`, `priority:critical`,
`status:blocked`, `milestone:M4`, `phase:6`

### Summary

Implement the per-fork scan flow that mirrors repos, loads advisories,
runs ancestry and equivalence checks, and writes findings.

### Acceptance criteria

- [ ] `internal/scan/scanner.go` defines:
  - `type Scanner struct { store *Store; cache *RepoCache;
    concurrency int }`
  - `func New(store *Store, cache *RepoCache, concurrency int) *Scanner`
  - `func (s *Scanner) ScanFork(ctx context.Context, fork Fork) (Scan,
    error)`
- [ ] Flow per fork:
  1. Create Scan row with status `RUNNING`
  2. Mirror fork with upstream remote
  3. Load all advisories for `fork.upstream_id`
  4. For each advisory with at least one fix commit:
     - For each fix commit: check ancestry. If Ancestor, status =
       `PATCHED_UPSTREAM`, break
     - If no fix commit is ancestor: try equivalence (patch-id) for
       each. If found, status = `PATCHED_EQUIVALENT`
     - Else: status = `VULNERABLE`
  5. For advisories with no fix commits: status = `UNKNOWN`
  6. Update Scan to `COMPLETED`, write all Finding rows
- [ ] Concurrency: process advisories in parallel via `errgroup` and
  semaphore, default `min(runtime.NumCPU(), 16)`
- [ ] Patch-id memoization is global per scan (sync.Map keyed by
  (repo_path, commit_sha))
- [ ] Structured logging at each major step

### Dependencies

Depends on: #M2.4, #M3.2, #M3.3, #M4.1

### Verification

```bash
go test ./internal/scan/...
```

---

## Issue M4.3: Wire `forkguard scan` subcommand

**Labels:** `type:feature`, `area:cli`, `priority:high`,
`status:blocked`, `milestone:M4`, `phase:6`

### Summary

Wire the `forkguard scan` subcommand to invoke the Scanner against
configured forks.

### Acceptance criteria

- [ ] `forkguard scan` without arguments scans all configured forks
- [ ] `forkguard scan --fork <name>` scans only the named fork
- [ ] `--fork` accepts the fork's `name` from `forks.yaml`
- [ ] On completion, prints a summary table: per-fork count of findings
  by status
- [ ] Exit code is non-zero if any scan failed

### Dependencies

Depends on: #M4.2

### Verification

```bash
./forkguard init --forks ./tests/fixtures/forks.yaml
./forkguard scan
./forkguard scan --fork test/fork-vulnerable
sqlite3 ~/.forkguard/state.db 'SELECT status, COUNT(*) FROM findings GROUP BY status;'
# Must show at least one VULNERABLE row
```

---

## Issue M4.4: Integration tests for end-to-end scan

**Labels:** `type:testing`, `area:scanner`, `priority:high`,
`status:blocked`, `milestone:M4`, `phase:6`

### Summary

Add integration tests that scan against the synthetic fixtures and
verify the expected status outcomes.

### Acceptance criteria

- [ ] `tests/integration/scanner_test.go` exists
- [ ] Tests build a temporary DB, point at fixture repos, run scans
- [ ] Verifies:
  - `fork-vulnerable.git` produces a `VULNERABLE` finding
  - `fork-patched.git` produces a `PATCHED_EQUIVALENT` finding
  - `fork-upstream-current.git` produces a `PATCHED_UPSTREAM` finding
  - `fork-pre-vuln.git` produces no finding for the synthetic CVE (or
    a `NOT_APPLICABLE` finding once that's implemented)
- [ ] Integration tests are tagged with `//go:build integration` so they
  can be run separately from unit tests

### Dependencies

Depends on: #M4.3

### Verification

```bash
go test -tags=integration ./tests/integration/...
```

This completes Milestone M4.

---

# Milestone M5: Reference Discovery & Reporting

---

## Issue M5.1: Implement GitHub API client

**Labels:** `type:feature`, `area:ingest`, `priority:high`,
`status:blocked`, `milestone:M5`, `phase:7`

### Summary

Minimal GitHub API client for fetching PR merge commits during
reference-based fix commit inference.

### Acceptance criteria

- [ ] `internal/ingest/github/client.go` exposes:
  - `type Client struct`
  - `func New(token string) *Client`
  - `func (c *Client) GetPullRequest(ctx context.Context, owner, repo
    string, number int) (*PullRequest, error)`
  - `func (c *Client) GetPRMergeCommit(ctx context.Context, owner, repo
    string, number int) (string, error)`
- [ ] Uses `net/http` only
- [ ] Respects GitHub's rate-limit headers
- [ ] Returns sentinel error for 404
- [ ] Tests use `httptest.Server` with canned GitHub API responses

### Dependencies

Depends on: #M1.5

---

## Issue M5.2: Implement reference-based fix commit inference

**Labels:** `type:feature`, `area:ingest`, `priority:high`,
`status:blocked`, `milestone:M5`, `phase:7`

### Summary

Parse OSV advisory `references` arrays for commit URLs and PR URLs,
producing inferred fix commits when explicit `GIT` ranges are absent.

### Acceptance criteria

- [ ] `internal/ingest/normalize/references.go` exposes:
  - `func InferFixCommitsFromReferences(ctx context.Context, raw
    osv.Vulnerability, upstream Upstream, gh *github.Client)
    ([]FixCommit, error)`
- [ ] Heuristics:
  - Commit URL on upstream repo → fix commit with
    `confidence=INFERRED`
  - PR URL on upstream repo → fetch merge commit via GitHub API →
    `confidence=INFERRED`
  - Commit URL on different repo → ignore
- [ ] `forkguard ingest --infer-references` flag runs the heuristic
  against advisories already in the DB
- [ ] Idempotent — re-running doesn't duplicate fix commits
- [ ] Tests use canned advisory fixtures with each reference type

### Dependencies

Depends on: #M5.1, #M1.10

### Verification

```bash
./forkguard ingest --upstream github.com/openssl/openssl --infer-references
sqlite3 ~/.forkguard/state.db "SELECT confidence, COUNT(*) FROM fix_commits GROUP BY confidence;"
# Shows both EXPLICIT and INFERRED rows
```

---

## Issue M5.3: Implement JSON report renderer

**Labels:** `type:feature`, `area:report`, `priority:critical`,
`status:blocked`, `milestone:M5`, `phase:9`

### Summary

Render scan results as structured JSON per the documented schema.

### Acceptance criteria

- [ ] `internal/report/json.go` exposes:
  - `func RenderJSON(scan Scan, findings []Finding) ([]byte, error)`
- [ ] Output matches the schema in design doc § 13:
  - Top-level: `scan_id`, `fork`, `upstream`, `started_at`,
    `finished_at`, `summary`, `findings`
  - `summary` has counts per status
  - Each finding has `advisory_id`, `severity`, `summary`, `status`,
    `fix_commits_checked`, `evidence`
- [ ] JSON is indented with 2 spaces for readability
- [ ] Tests verify schema conformance

### Dependencies

Depends on: #M4.2

---

## Issue M5.4: Implement SARIF 2.1.0 report renderer

**Labels:** `type:feature`, `area:report`, `priority:critical`,
`status:blocked`, `milestone:M5`, `phase:9`

### Summary

Render scan results as SARIF 2.1.0 for consumption by GitHub code
scanning, Sonar, and other security dashboards.

### Acceptance criteria

- [ ] `internal/report/sarif.go` exposes:
  - `func RenderSARIF(scan Scan, findings []Finding) ([]byte, error)`
- [ ] Output is schema-valid SARIF 2.1.0
- [ ] Each `VULNERABLE` finding becomes a result with:
  - `level: "error"`
  - `ruleId: <advisory_id>`
  - `message.text`: the advisory summary
  - `locations[].physicalLocation.artifactLocation.uri`: the fork's
    HEAD commit URI
- [ ] Tool metadata identifies ForkGuard with its version
- [ ] Tests validate the output against the SARIF 2.1.0 schema

### Implementation notes

The SARIF spec lives at:
https://docs.oasis-open.org/sarif/sarif/v2.1.0/

Use a published SARIF schema for validation in tests:
https://json.schemastore.org/sarif-2.1.0.json

### Dependencies

Depends on: #M4.2

---

## Issue M5.5: Implement terminal table renderer

**Labels:** `type:feature`, `area:report`, `priority:normal`,
`status:blocked`, `milestone:M5`, `phase:9`

### Summary

Render scan results as a clean terminal table for human consumption.

### Acceptance criteria

- [ ] `internal/report/table.go` exposes:
  - `func RenderTable(w io.Writer, scan Scan, findings []Finding) error`
- [ ] Uses `github.com/jedib0t/go-pretty/v6/table`
- [ ] Columns: Advisory, Severity, Status, Summary, Fix Commits
- [ ] Color-codes status: red for VULNERABLE, green for PATCHED_*, etc.
- [ ] Truncates summary to fit terminal width

### Dependencies

Depends on: #M4.2

---

## Issue M5.6: Wire `forkguard report` subcommand

**Labels:** `type:feature`, `area:cli`, `priority:critical`,
`status:blocked`, `milestone:M5`, `phase:9`

### Summary

Wire the `forkguard report` subcommand to render scan results in the
requested format.

### Acceptance criteria

- [ ] `forkguard report --scan <id> --format {json,sarif,table}
  [--output <path>]`
- [ ] Default format is `table`
- [ ] When `--output` is omitted, writes to stdout
- [ ] When `--output` is provided, writes to file
- [ ] Helpful error if scan ID doesn't exist

### Dependencies

Depends on: #M5.3, #M5.4, #M5.5

### Verification

```bash
./forkguard scan --fork test/fork-vulnerable
./forkguard report --scan 1 --format json --output /tmp/r.json
jq '.findings | length' /tmp/r.json
./forkguard report --scan 1 --format sarif --output /tmp/r.sarif
jq -r '.version' /tmp/r.sarif  # outputs "2.1.0"
./forkguard report --scan 1 --format table
```

This completes Milestone M5.

---

# Milestone M6: Demo, Release Engineering & v0.1

---

## Issue M6.1: Implement demo script

**Labels:** `type:infrastructure`, `area:build`, `priority:high`,
`status:blocked`, `milestone:M6`, `phase:10`

### Summary

Create an end-to-end demo script that exercises the full ForkGuard
pipeline against synthetic fixtures.

### Acceptance criteria

- [ ] `scripts/demo.sh` (bash) performs:
  1. Optionally wipe `~/.forkguard/` (confirmation prompt unless `--yes`)
  2. Invoke `make fixtures` to ensure fixtures exist
  3. Write a temporary `forks.yaml` pointing at fixture forks
  4. Load synthetic advisory directly into the DB
  5. Run `forkguard scan` against all four forks
  6. Render JSON, SARIF, and table reports
  7. Print a summary showing all four expected statuses appear
- [ ] `Makefile` has a `demo` target invoking the script with `--yes`
- [ ] Script exits non-zero if any expected status is missing

### Dependencies

Depends on: #M5.6, #M4.4

### Verification

```bash
make clean && make build && make demo
```

---

## Issue M6.2: Set up goreleaser

**Labels:** `type:infrastructure`, `area:build`, `priority:critical`,
`status:blocked`, `milestone:M6`, `phase:10`

### Summary

Configure goreleaser to produce signed, multi-platform release binaries
with SLSA L3 provenance.

### Acceptance criteria

- [ ] `.goreleaser.yaml` configured to build for:
  - linux/amd64, linux/arm64
  - darwin/amd64, darwin/arm64
  - windows/amd64
- [ ] SHA256 checksums generated
- [ ] Binaries signed via sigstore cosign (keyless, OIDC-based)
- [ ] GitHub Release workflow at
  `.github/workflows/release.yml` runs on tag push and:
  - Generates SLSA L3 provenance via
    `slsa-framework/slsa-github-generator`
  - Attaches provenance to the release
  - Uploads signed binaries
- [ ] `goreleaser build --snapshot --clean` works locally without
  errors
- [ ] Snapshot build is exercised in CI

### Dependencies

Depends on: #M1.2

### Verification

```bash
goreleaser build --snapshot --clean
ls dist/
# Lists binaries for all target platforms
```

---

## Issue M6.3: Write comprehensive README

**Labels:** `type:docs`, `priority:critical`, `status:blocked`,
`milestone:M6`, `phase:10`

### Summary

Write the project README with problem statement, installation,
quickstart, and limitations.

### Acceptance criteria

- [ ] `README.md` includes:
  - One-paragraph problem statement
  - Conceptual model: commit ancestry, not version coordinates
  - Installation: download from releases, or `go install`
  - Quickstart: `make demo`
  - How to add a real fork (forks.yaml schema with example)
  - Limitations and what's not in the PoC
  - License: Apache 2.0
  - Link to design docs
- [ ] Includes badges: build status, Go version, license, latest release
- [ ] Includes an asciicast or animated GIF of the demo (optional but
  preferred)

### Dependencies

Depends on: #M6.1

---

## Issue M6.4: Write architecture documentation

**Labels:** `type:docs`, `priority:high`, `status:blocked`,
`milestone:M6`, `phase:10`

### Summary

Write architecture documentation explaining the design and the Go/Python
split.

### Acceptance criteria

- [ ] `docs/architecture.md` covers:
  - Data flow per scan
  - SQLite schema overview
  - The Go/Python boundary and IPC contract
  - The registry format
- [ ] `docs/rfcs/0001-language-choice.md` documents why Go for CLI and
  Python for rulegen
- [ ] `docs/rfcs/0002-data-model.md` documents the schema and rationale

---

## Issue M6.5: Release v0.1.0

**Labels:** `type:infrastructure`, `area:build`, `priority:critical`,
`status:blocked`, `milestone:M6`, `phase:10`

### Summary

Tag and release v0.1.0 with signed binaries and SLSA L3 provenance.

### Acceptance criteria

- [ ] All M1–M5 issues are closed
- [ ] All M6 issues except this one are closed
- [ ] Demo passes from a clean checkout
- [ ] CHANGELOG.md created with v0.1.0 entry summarizing the release
- [ ] Tag `v0.1.0` is pushed
- [ ] Release workflow runs successfully
- [ ] GitHub Release is published with binaries and provenance attached
- [ ] Release is announced (announcement issue is fine for now; blog
  post deferred)

### Dependencies

Depends on: all other M6 issues

This completes Milestone M6 — ForkGuard v0.1.0 is released.

---

# Milestone M7: Registry Consumer & Rulegen Integration

---

## Issue M7.1: Implement registry client

**Labels:** `type:feature`, `area:registry`, `priority:critical`,
`status:blocked`, `milestone:M7`, `cross-repo`

### Summary

Implement the Go-side client that fetches and validates signed rule
registries produced by `forkguard-rulegen`.

### Acceptance criteria

- [ ] `internal/registry/client.go` exposes:
  - `type Client struct`
  - `func New(registryURL string) *Client` (URL can be file:// or
    https://)
  - `func (c *Client) FetchManifest(ctx context.Context)
    (*Manifest, error)`
  - `func (c *Client) FetchRule(ctx context.Context, upstream,
    advisoryID, ruleFile string) (*Rule, error)`
  - `func (c *Client) VerifySignature(manifest *Manifest, signature
    []byte) error`
- [ ] Parses registry per `api/registry-schema.json`
- [ ] Verifies sigstore signatures via `sigstore-go`
- [ ] Caches fetched rules locally with TTL
- [ ] Tests use a local registry directory populated by Python
  rulegen output

### Dependencies

Depends on: `Ozark-Security-Labs/forkguard-rulegen` milestone P7

### References

- Design: `design-02-rulegen-pipeline.md` § 4.1

---

## Issue M7.2: Integrate registry rules into scan flow

**Labels:** `type:feature`, `area:scanner`, `area:registry`,
`priority:high`, `status:blocked`, `milestone:M7`, `cross-repo`

### Summary

Use registry rules during scans to refine findings via Level 2
applicability analysis.

### Acceptance criteria

- [ ] When ancestry+equivalence checks are inconclusive, the scanner
  fetches relevant rules from the registry and invokes Semgrep against
  the fork's source tree
- [ ] Semgrep is invoked as a subprocess
- [ ] Findings include rule-based evidence in their `evidence_json`
- [ ] Scan gracefully degrades when Semgrep is not installed
  (continues without Level 2 checks)
- [ ] Tests verify rule-based refinement on a synthetic case

### Dependencies

Depends on: #M7.1

---

## Issue M7.3: Add `forkguard rulegen invoke` for local generation

**Labels:** `type:feature`, `area:cli`, `priority:normal`,
`status:blocked`, `milestone:M7`, `cross-repo`

### Summary

Add a subcommand that shells out to the Python `forkguard-rulegen`
toolkit for local rule generation (private upstreams, air-gapped use).

### Acceptance criteria

- [ ] `forkguard rulegen invoke --advisory <id> --upstream <name>
  [--output-dir <path>]` invokes `forkguard-rulegen process` as a
  subprocess
- [ ] Parses the JSON output and integrates results into the local
  registry cache
- [ ] Errors clearly if `forkguard-rulegen` is not on PATH
- [ ] Documentation explains the Python toolkit is optional and how to
  install it

### Dependencies

Depends on: #M7.1, `Ozark-Security-Labs/forkguard-rulegen` milestone P6

### References

- Design: `design-02-rulegen-pipeline.md` § 4.2

This completes Milestone M7.

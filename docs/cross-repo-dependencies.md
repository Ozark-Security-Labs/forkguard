# ForkGuard Cross-Repo Dependencies

This document maps the coordination points between the three ForkGuard
repositories. Use it to set up cross-repo links when creating issues,
and to understand the ordering constraints.

---

## Repository roles

| Repository | Language | Role |
|---|---|---|
| `Ozark-Security-Labs/forkguard` | Go | Primary CLI, scan engine, attestation runtime |
| `Ozark-Security-Labs/forkguard-rulegen` | Python | Semgrep rule generation pipeline |
| `Ozark-Security-Labs/forkguard-benchmark` | Go + Python | Validation benchmark dataset and harness |

---

## Cross-repo dependency map

### Critical-path: v0.1 PoC release

The Go CLI's v0.1 release (`forkguard` milestone M6) can ship **without**
any rulegen or benchmark work being complete. This is intentional — it
delivers value as a standalone tool (ancestry + patch-id equivalence) and
establishes the project publicly before the more ambitious applicability
analysis work.

Required for v0.1: `forkguard` M1 → M6 only.

### Critical-path: v1.0 (full applicability analysis)

For the full system with Level 2 applicability analysis:

```
forkguard M1 → M6  (Go CLI standalone PoC)
                ↓
forkguard-rulegen P1 → P7  (Python toolkit through registry publication)
                ↓
forkguard M7  (Go CLI consumes rulegen registry)
```

The benchmark work runs in parallel with both tracks:

```
forkguard-benchmark B1 → B5  (in parallel with above, starting after
                              forkguard M5)
```

### Cross-repo issue dependencies

These are the explicit cross-repo dependencies that must be tracked.

| Dependent issue | Depends on | Reason |
|---|---|---|
| `forkguard#M7.1` (Registry client) | `forkguard-rulegen#P7.1` (Registry publisher) | Need a registry to read from |
| `forkguard#M7.1` (Registry client) | `forkguard-rulegen#P1.9` (Registry schema) | Need the schema definition |
| `forkguard#M7.3` (rulegen invoke) | `forkguard-rulegen#P6.4` (process IPC) | Need the Python toolkit to exist |
| `forkguard-rulegen#P7.3` (Cross-repo test) | `forkguard#M7.1` (Registry client) | Both sides must exist |
| `forkguard-benchmark#B1.4` (Runner) | `forkguard#M5` minimum | Need scannable ForkGuard CLI |
| `forkguard-benchmark#B5.1` (CI workflow) | `forkguard#M6` (release) and `forkguard-rulegen#P6` (orchestrator) | Both must be invokable |

---

## Shared artifacts

These artifacts span repos and need coordination.

### Registry schema

**Owner:** `forkguard-rulegen`
**Issue:** `forkguard-rulegen#P1.9`

The JSON Schema for the on-disk registry format is defined in
`forkguard-rulegen/schemas/registry-v1.json`. A copy is committed to
`forkguard/api/registry-schema.json` for Go-side validation.

When the schema is updated:

1. Update the canonical copy in `forkguard-rulegen`
2. Bump the version
3. Open a PR in `forkguard` updating the copy
4. Coordinate releases of both repos

For the PoC, the schema is fixed at v1.0.0. Breaking changes after v1.0
require a v2 schema with parallel support.

### IPC contract

**Owner:** `forkguard-rulegen`
**Issue:** `forkguard-rulegen#P1.8`

The CLI invocation contract between the Go CLI and Python toolkit is
defined in `forkguard-rulegen/src/forkguard_rulegen/ipc/schemas.py`. The
output JSON schema is also generated as a JSON Schema file at
`forkguard-rulegen/schemas/ipc-output-v1.json`.

The Go CLI parses this output using a struct defined in
`forkguard/internal/rulegen/shim.go`. The struct must match the schema
exactly. Tests on both sides validate this.

### Benchmark dataset format

**Owner:** `forkguard-benchmark`
**Issue:** `forkguard-benchmark#B1.2`

The YAML schema for benchmark examples is in
`forkguard-benchmark/schemas/example.schema.json`. Tooling that
generates examples (synthetic generator, vendor ingesters, hand-labeling
CLI) must produce valid records.

### Synthetic test fixtures (small overlap)

`forkguard` (Go) needs synthetic test repos for unit tests (issue
`forkguard#M4.1`). The Python script that builds them lives in the Go
repo.

`forkguard-rulegen` (Python) needs synthetic test repos for its diff
analyzer tests (`forkguard-rulegen#P2.2`). These can be different from
the Go-side fixtures and don't need coordination, since the Python repo
has full pygit2 available anyway.

`forkguard-benchmark` produces a different category of synthetic
examples (full labeled benchmark cases). These are independent of the
unit-test fixtures.

There is no enforced sharing here; each repo creates the fixtures it
needs for its own tests. If similar fixtures emerge, factoring them into
a shared `forkguard-test-fixtures` repo is a future task.

---

## Coordinated workflows

### Cross-repo CI

Some workflows require coordination across repos. The pattern is:

1. The "primary" repo's workflow uses `workflow_call` to invoke a
   workflow in another repo (or uses a GitHub App / PAT to checkout the
   other repo)
2. Both repos check out at known SHAs (typically main, but can be a PR
   branch)
3. The combined system is built and tested

The specific workflows:

**Cross-repo integration tests:**
- `forkguard-rulegen#P7.3` runs an end-to-end test where the Python
  toolkit writes a registry and the Go CLI reads it
- Runs on PRs to either repo's registry-related code

**Benchmark on cross-repo changes:**
- `forkguard-benchmark#B5.1` triggers the benchmark on PRs to either
  `forkguard` or `forkguard-rulegen`
- Posts results as a PR comment on the originating PR

These workflows require either:
- A GitHub App with permissions on all three repos, OR
- A shared deploy key / PAT stored as a repo secret

The setup is documented separately and should be configured by a
maintainer before the relevant CI workflows are enabled.

---

## Release coordination

Releases of `forkguard` and `forkguard-rulegen` can be **independent**
once both are at v1.0 — they communicate through the registry format,
which is versioned.

For the initial v1.0 of the integrated system:

1. `forkguard` v0.1.0 ships first (PoC, no rulegen integration)
2. `forkguard-rulegen` v0.1.0 ships second (after P7)
3. `forkguard` v1.0.0 ships third, requiring `forkguard-rulegen`
   minimum version 0.1.0

`forkguard-benchmark` is versioned separately and can release whenever
its content is publication-ready.

After v1.0, the version contract is:

- `forkguard` and `forkguard-rulegen` independently versioned (semver)
- Each declares its minimum compatible version of the other
- Registry format versioned separately; breaking changes require parallel
  support

---

## Communication channels

For active development, the following coordination is recommended:

- **Shared issue tracking:** Use GitHub Projects (a single project
  spanning all three repos) to track work
- **Cross-repo discussions:** Use GitHub Discussions in the primary
  `forkguard` repo for design conversations that span repos
- **Cross-repo PRs:** When a change touches both repos, link the PRs in
  the PR descriptions and ensure they merge in the right order
- **RFC documents:** Major design decisions documented in
  `forkguard/docs/rfcs/`, regardless of which repo(s) they affect

---

## When to add new cross-repo dependencies

Adding cross-repo dependencies has real cost (coordination, CI
complexity, release ordering). Add them only when necessary.

**Acceptable:** A schema or format defined in one repo and consumed in
another (registry format, IPC contract).

**Avoid:** Tightly coupled APIs that require lockstep releases of both
repos. If you find yourself wanting this, consider whether the code
belongs in a single repo.

**Especially avoid:** Cross-repo imports of internal Go packages or
Python modules. The interfaces between repos are subprocess/file/JSON,
not language-level imports.

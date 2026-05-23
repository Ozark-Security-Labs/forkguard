# Dependency Policy

ForkGuard repositories use a strict deterministic dependency posture from the first commit.

## GitHub Actions

- All workflow `uses:` references must be pinned to a full commit SHA.
- Floating tags, branch names, and major-version refs such as `@v4` are not allowed in repository-owned workflows.
- Runner labels must be fixed, such as `ubuntu-24.04`, not `ubuntu-latest`.
- Workflows should use least-privilege permissions. Add `security-events: write` only when SARIF upload is required.

## Package managers

- Go modules must use exact versions and commit `go.sum`.
- Python projects must commit `uv.lock` and CI must use `uv sync --locked`.
- Node or other ecosystems must commit the appropriate lockfile and use frozen/locked install commands.
- Container images must be pinned by digest.
- Git dependencies must be pinned to a full commit SHA.

## Enforcement

`deterministic-deps` runs in enforce mode with `severity-threshold: low` on pull requests, pushes to `main`, and a weekly schedule. Findings should be fixed rather than allowlisted. Allowlist entries require a documented justification and expiration plan.

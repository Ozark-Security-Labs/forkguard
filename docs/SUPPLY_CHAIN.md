# Supply Chain Security

ForkGuard repositories are defensive security tools and datasets. Dependency, workflow, and release changes should be conservative, reviewable, and reproducible.

## Dependency review

Dependency update pull requests should be reviewed like code changes:

- confirm the update is needed and scoped to one ecosystem;
- review release notes for security, licensing, network, build-script, or behavior changes;
- keep dependency changes separate from unrelated feature work; and
- require deterministic-deps, CI, and security workflows to pass before merge.

## Lockfile policy

Lockfiles are part of the reviewed supply-chain state. Pull requests that change dependency manifests must include the corresponding lockfile diff. CI should use locked or frozen install commands for every package manager.

## GitHub Actions pinning

Repository workflows use fixed runner labels and full-SHA-pinned actions. Dependabot may propose action updates, but maintainers still review upstream ownership, permissions, and behavior before merging.

## deterministic-deps

The dependency determinism workflow runs in enforce mode with `severity-threshold: low`, uploads SARIF, and fails after report upload when threshold-matching findings are present.

## Release artifacts

Release automation should generate checksums, signatures, and provenance before public release. Release artifacts must not contain credentials, local state, generated reports, or private customer data.

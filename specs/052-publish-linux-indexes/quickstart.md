# Quickstart · Prepare signed Linux package indexes

## Setup

The packaging suite sets up disposable fixtures. Check the suite output for tool-dependent skips before claiming signing coverage.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash scripts/test-packaging.sh
```

## Expected results

- Fixtures verify the APT release signature and the signed RPM metadata whenever the respective tools are available.
- The overlap and failed-export fixtures preserve existing files byte for byte.

The selected local command passed. The packaging suite reported 14 checks using local fixtures.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`packaging/apt/build-repo.sh`](../../packaging/apt/build-repo.sh) | Implementation | `1208316` |
| [`packaging/rpm/build-repo.sh`](../../packaging/rpm/build-repo.sh) | Implementation | `1208316` |
| [`packaging/lib/repo-path-guard.sh`](../../packaging/lib/repo-path-guard.sh) | Implementation | `1208316` |
| [`packaging/pages/index.html`](../../packaging/pages/index.html) | Reference | `1208316` |
| [`scripts/test-packaging.sh`](../../scripts/test-packaging.sh) | Verification | `1208316` |
| [`scripts/test-repo-builders.sh`](../../scripts/test-repo-builders.sh) | Verification | `1208316` |

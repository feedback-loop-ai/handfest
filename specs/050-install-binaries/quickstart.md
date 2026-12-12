# Quickstart · Install a verified release archive

## Setup

Use the packaging suite’s synthetic release archives and temporary installation directories. It invokes the installer tests with the required shared helpers.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash scripts/test-packaging.sh
```

## Expected results

- A successful fixture installs five executable files with mode 0755.
- The rename failure fixture restores the original contents of previously replaced binaries.

The selected local command passed. The packaging suite reported 14 checks using local fixtures.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`packaging/install-release.sh`](../../packaging/install-release.sh) | Implementation | `1208316` |
| [`packaging/lib/checksums.sh`](../../packaging/lib/checksums.sh) | Implementation | `1208316` |
| [`packaging/README.md`](../../packaging/README.md) | Reference | `1208316` |
| [`scripts/test-packaging.sh`](../../scripts/test-packaging.sh) | Verification | `1208316` |
| [`scripts/test-install-release.sh`](../../scripts/test-install-release.sh) | Verification | `1208316` |

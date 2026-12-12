# Quickstart · Build and attest versioned distribution artifacts

## Setup

The fixture suite uses synthetic platform paths and package metadata. Hosted provenance requires a real release run.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash scripts/test-packaging.sh
```

## Expected results

- A mismatched tag cannot satisfy the version check and a prerelease cannot select either stable-only channel job.
- The rendered package contains five mode-0755 programs and three mode-0644 supporting files.

The selected local command passed. The packaging suite reported 14 checks using local fixtures.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | Configuration | `1208316` |
| [`packaging/nfpm.yaml`](../../packaging/nfpm.yaml) | Configuration | `1208316` |
| [`packaging/nfpm-version.txt`](../../packaging/nfpm-version.txt) | Implementation | `1208316` |
| [`packaging/README.md`](../../packaging/README.md) | Reference | `1208316` |
| [`docs/status.md`](../../docs/status.md) | Reference | `bf60f45` |
| [`scripts/test-packaging.sh`](../../scripts/test-packaging.sh) | Verification | `1208316` |

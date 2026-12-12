# Quickstart · Prepare a reviewable downstream channel update

## Setup

The packaging suite creates a local bare repository and a simulated code-host client. No real pull request is required for verification.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash scripts/test-packaging.sh
```

## Expected results

- Fixture comparisons show only the expected destination changed in the proposal.
- The fixture covers same-branch retries and leaves the unrelated fork request unchanged.

The selected local command passed. The packaging suite reported 14 checks using local fixtures.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`packaging/open-channel-pr.sh`](../../packaging/open-channel-pr.sh) | Implementation | `1208316` |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | Configuration | `1208316` |
| [`scripts/test-packaging.sh`](../../scripts/test-packaging.sh) | Verification | `1208316` |

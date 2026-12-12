# Quickstart · Verify a first run against a time budget

## Setup

Use a local build and an isolated temporary directory. The packaging suite supplies synthetic malformed profiles as well as a real local run.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash scripts/test-packaging.sh
```

## Expected results

- The integration run passes all six steps with a 59 second ceiling.
- All nine malformed profiles are rejected without echoing their test values.

The selected local command passed. The packaging suite reported 14 checks using local fixtures.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`scripts/bootstrap-bench.sh`](../../scripts/bootstrap-bench.sh) | Implementation | `1208316` |
| [`docs/guides/README.md`](../../docs/guides/README.md) | Reference | `e87afed` |
| [`docs/guides/quickstart.md`](../../docs/guides/quickstart.md) | Reference | `bf60f45` |
| [`scripts/test-packaging.sh`](../../scripts/test-packaging.sh) | Verification | `1208316` |

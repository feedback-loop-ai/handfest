# Handfest tasks · Verify a first run against a time budget

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Complete the first approval loop

- [X] T001 [US1] Complete the first approval loop in [`scripts/bootstrap-bench.sh`](../../../scripts/bootstrap-bench.sh) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `bootstrap-bench.sh`.

## US2 · Reject an invalid public profile

- [X] T003 [US2] Reject an invalid public profile in [`scripts/bootstrap-bench.sh`](../../../scripts/bootstrap-bench.sh) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `LEAK_MODE`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

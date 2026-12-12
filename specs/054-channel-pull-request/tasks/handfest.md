# Handfest tasks · Prepare a reviewable downstream channel update

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Target the selected channel

- [X] T001 [US1] Target the selected channel in [`packaging/open-channel-pr.sh`](../../../packaging/open-channel-pr.sh) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `run_open_pr`.

## US2 · Retry after interruption

- [X] T003 [US2] Retry after interruption in [`packaging/open-channel-pr.sh`](../../../packaging/open-channel-pr.sh) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `fork`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

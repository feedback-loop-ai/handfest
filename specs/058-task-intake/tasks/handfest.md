# Handfest tasks · Frame and deliver a task through the starter bundle

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Capture the intended change

- [X] T001 [US1] Capture the intended change in [`.brokkr/bundle.json`](../../../.brokkr/bundle.json) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`.brokkr/policy.json`](../../../.brokkr/policy.json) with `INTAKE-OK`.

## US2 · Require a reviewed change

- [X] T003 [US2] Require a reviewed change in [`.brokkr/policy.json`](../../../.brokkr/policy.json) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`.brokkr/policy.json`](../../../.brokkr/policy.json) with `VERIFY-FAIL`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

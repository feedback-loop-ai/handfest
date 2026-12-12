# Handfest tasks · Check the locked workspace and embedded core

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Preserve a portable core

- [X] T001 [US1] Preserve a portable core in [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) with `thumbv7em-none-eabihf`.

## US2 · Reject inconsistent changes

- [X] T003 [US2] Reject inconsistent changes in [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) with `clippy`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

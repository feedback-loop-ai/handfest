# Handfest tasks · Install the review skills and local templates

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Prepare a private configuration area

- [X] T001 [US1] Prepare a private configuration area in [`plugins/install.sh`](../../../plugins/install.sh) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`plugins/tests/test-hooks.sh`](../../../plugins/tests/test-hooks.sh) with `INSTALL_HF_HOME`.

## US2 · Keep local policy on upgrade

- [X] T003 [US2] Keep local policy on upgrade in [`plugins/install.sh`](../../../plugins/install.sh) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`plugins/tests/test-hooks.sh`](../../../plugins/tests/test-hooks.sh) with `INSTALL_DOLLAR_HOME`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

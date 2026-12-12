# Handfest tasks · Prepare signed Linux package indexes

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Build consumable indexes

- [X] T001 [US1] Build consumable indexes in [`packaging/apt/build-repo.sh`](../../../packaging/apt/build-repo.sh) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`scripts/test-repo-builders.sh`](../../../scripts/test-repo-builders.sh) with `InRelease`.

## US2 · Keep publication paths separate

- [X] T003 [US2] Keep publication paths separate in [`packaging/apt/build-repo.sh`](../../../packaging/apt/build-repo.sh) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`scripts/test-repo-builders.sh`](../../../scripts/test-repo-builders.sh) with `--keyring-out`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

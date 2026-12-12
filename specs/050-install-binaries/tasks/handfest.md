# Handfest tasks · Install a verified release archive

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Choose an installation source

- [X] T001 [US1] Choose an installation source in [`packaging/install-release.sh`](../../../packaging/install-release.sh) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `--tarball`.

## US2 · Recover a partial update

- [X] T003 [US2] Recover a partial update in [`packaging/install-release.sh`](../../../packaging/install-release.sh) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `rollback`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

# Handfest tasks · Bind package channels to stable release checksums

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Update platform checksums

- [X] T001 [US1] Update platform checksums in [`packaging/bump-from-sums.sh`](../../../packaging/bump-from-sums.sh) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `validate_homebrew_manifest`.

## US2 · Retain a usable previous revision

- [X] T003 [US2] Retain a usable previous revision in [`packaging/bump-from-sums.sh`](../../../packaging/bump-from-sums.sh) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `assert_bump_unmodified`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

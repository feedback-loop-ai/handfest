# Handfest tasks · Build and attest versioned distribution artifacts

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Match the intended version

- [X] T001 [US1] Match the intended version in [`.github/workflows/release.yml`](../../../.github/workflows/release.yml) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `release.yml`.

## US2 · Reuse the verified build

- [X] T003 [US2] Reuse the verified build in [`.github/workflows/release.yml`](../../../.github/workflows/release.yml) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`scripts/test-packaging.sh`](../../../scripts/test-packaging.sh) with `validate_rendered_nfpm_yaml`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

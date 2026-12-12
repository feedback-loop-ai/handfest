# Requirements checklist · Bind package channels to stable release checksums

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Update platform checksums

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Four platform archive digests are matched to the applicable channel blocks by the fixture checks.

- [`validate_homebrew_manifest`](../../../scripts/test-packaging.sh#L309)
- [`validate_aur_manifest`](../../../scripts/test-packaging.sh#L466)
- [`validate_nix_manifest`](../../../scripts/test-packaging.sh#L505)

## US2 · Retain a usable previous revision

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Failure fixtures show no partial manifest change and preserve the tested 0600 mode.

- [`assert_bump_unmodified`](../../../scripts/test-packaging.sh#L860)
- [`SHA256SUMS.dup`](../../../scripts/test-packaging.sh#L923)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.

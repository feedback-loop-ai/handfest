# Requirements checklist · Build and attest versioned distribution artifacts

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Match the intended version

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A mismatched tag cannot satisfy the version check and a prerelease cannot select either stable-only channel job.

- [`release.yml`](../../../scripts/test-packaging.sh#L49)
- [`is_stable`](../../../scripts/test-packaging.sh#L1362)

## US2 · Reuse the verified build

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The rendered package contains five mode-0755 programs and three mode-0644 supporting files.

- [`validate_rendered_nfpm_yaml`](../../../scripts/test-packaging.sh#L599)
- [`nfpm.yaml`](../../../scripts/test-packaging.sh#L49)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.

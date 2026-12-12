# Requirements checklist · Check the locked workspace and embedded core

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Workflow commands below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Preserve a portable core

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The job includes two reduced-feature build checks and a reduced-feature host test.

- [`thumbv7em-none-eabihf`](../../../.github/workflows/ci.yml#L16)
- [`--no-default-features`](../../../.github/workflows/ci.yml#L18)

## US2 · Reject inconsistent changes

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The job includes a warning-denying workspace lint, a locked test run and the hook suite.

- [`clippy`](../../../.github/workflows/ci.yml#L15)
- [`test-hooks.sh`](../../../.github/workflows/ci.yml#L24)
- [`--locked`](../../../.github/workflows/ci.yml#L18)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.

# Requirements checklist · OpenTimestamps checkpoint adapter

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Stamp a digest

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The fixture observes exactly 32 digest bytes and no remaining temporary directory.

- [`ots_witness_stamps_only_32_byte_digest_verifies_and_cleans_up_temp_files`](../../../crates/handfest-ledger/tests/ots_witness_tests.rs#L144)
- [`anchored_sqlite_ledger_with_ots_witness_and_default_registry`](../../../crates/handfest-ledger/tests/ots_witness_tests.rs#L412)

## US2 · Reject unusable evidence

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Every malformed proof and command failure fixture returns an error.

- [`ots_witness_fails_closed_on_all_error_and_adversarial_paths`](../../../crates/handfest-ledger/tests/ots_witness_tests.rs#L226)
- [`ots_witness_verify_failure_modes_fail_closed`](../../../crates/handfest-ledger/tests/ots_witness_tests.rs#L339)
- [`ots_witness_anchor_rejects_truncated_31_byte_magic_only_proof`](../../../crates/handfest-ledger/tests/witness_tests.rs#L1904)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.

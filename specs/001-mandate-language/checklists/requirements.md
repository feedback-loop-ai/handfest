# Requirements checklist · Canonical mandate text and identifiers

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Normalize a mandate

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Parsing and rendering a canonical mandate a second time preserves every byte.

- [`canonical_round_trip_and_idempotence`](../../../crates/handfest-core/tests/core_tests.rs#L34)
- [`ast_equality_is_canonical_and_order_independent`](../../../crates/handfest-core/tests/core_tests.rs#L439)

## US2 · Check the exact text for signing

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Every fixture with a missing final line feed fails parsing.

- [`parse_canonical_rejects_non_canonical_order_whitespace_and_pluralization`](../../../crates/handfest-core/tests/core_tests.rs#L50)
- [`parse_mandate_requires_terminal_lf_after_every_final_clause`](../../../crates/handfest-core/tests/core_tests.rs#L421)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.

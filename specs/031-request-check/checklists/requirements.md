# Requirements checklist · Evaluate a direct action or mapped tool call

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Evaluate exact request facts

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Equivalent decimal spellings yield the same fact value.

- [`exact_decimal_facts_and_fifo_path_support`](../../../crates/handfest-cli/tests/cli_tests.rs#L454)
- [`plain_decimals_with_redundant_trailing_zeros_match_scientific_spelling`](../../../crates/handfest-cli/src/facts.rs#L131)
- [`check_policy_map_mode_shares_mcp_codec_and_emits_typed_mapping_errors`](../../../crates/handfest-cli/tests/cli_tests.rs#L1114)

## US2 · Protect the usage history

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A rejected request cannot restore previously consumed quota by creating a fresh ledger.

- [`check_rejects_conflicting_policy_map_and_facts_flags`](../../../crates/handfest-cli/tests/cli_tests.rs#L1246)
- [`check_policy_map_rejects_invalid_utf8_stdin_before_opening_ledger`](../../../crates/handfest-cli/tests/cli_tests.rs#L1307)
- [`check_require_existing_ledger_rejects_missing_zero_byte_and_empty_schema`](../../../crates/handfest-cli/tests/cli_tests.rs#L873)
- [`check_require_existing_ledger_accepts_initialized_ledger_and_prevents_quota_reset`](../../../crates/handfest-cli/tests/cli_tests.rs#L934)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.

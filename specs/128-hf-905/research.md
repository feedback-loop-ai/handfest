# HF-905 · Research

## Decision

Use `SqliteLedger::list_receipts` as the pre-rewind audit on both surfaces. It checks every persisted receipt and both quota tables, then returns the verified receipts from the same read transaction. This lets the test assert the exact persisted verdicts alongside the count. The CLI can use the existing read-only open on its file. The ledger test can audit the existing in-memory handle and keep its transient snapshot. [Read-only open](../../crates/handfest-ledger/src/sqlite.rs#L96) · [Public listing](../../crates/handfest-ledger/src/sqlite.rs#L514) · [Listing audit transaction](../../crates/handfest-ledger/src/audit.rs#L112)

`verify_and_project_in_conn` derives the expected call map from verified permit receipts. The call validator rejects every actual row whose mandate is absent from that map. The sum validator uses the same membership test. A verified denial-only history therefore requires both tables to be empty. Use two independent ledger controls to bind those guards because the call check runs first and would mask a sum row in a combined failure. [Permit-derived map and check order](../../crates/handfest-ledger/src/audit.rs#L240) · [Call row guard](../../crates/handfest-ledger/src/audit.rs#L406) · [Sum row guard](../../crates/handfest-ledger/src/audit.rs#L439)

## Alternatives

- A pre-rewind `verify_integrity` count is the smallest change and matches the final audit idiom. It would leave the persisted verdicts implicit in the earlier command results or API return values. Listing at most two audited receipts yields the same integrity checks plus direct evidence that every persisted decision is a denial.
- A pair of raw SQL emptiness queries could directly observe the two tables. Those queries would couple the CLI test to storage internals and would require separate checks for receipt integrity and verdicts. Use raw SQL only to change one row at a time in the ledger controls, where the intentional storage mutation is the input to the audit.
- The existing final audit and successful rewind can demonstrate acceptance of the earlier request. A permit changes the eligible quota state and can succeed with spare quota, so evidence of the empty denial-only state must come from the earlier snapshot. [Existing final CLI audit](../../crates/handfest-cli/tests/revocation_cli_tests.rs#L496) · [Existing final ledger audit](../../crates/handfest-ledger/tests/revocation_tests.rs#L619) · [Quota fixture limits](../../crates/handfest-ledger/tests/revocation_tests.rs#L453)

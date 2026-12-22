# HF-905 · Verification

## Setup

Run from the root of `delivery/128-hf-905` after the approved test changes are committed, using the repository Rust toolchain. The tests use fixed UTC inputs, the original fixture builders, fresh rewind databases and separate temporary databases for the quota controls. Capture the full tested Git revision and confirm the checkout is clean before running the proof. [Rust toolchain](../../rust-toolchain.toml) · [HF-102 verification baseline](../064-hf-102/quickstart.md#setup)

```bash
git rev-parse --verify HEAD
git status --porcelain
cargo test --locked -p handfest-cli --test revocation_cli_tests duplicate_cutoffs::verify_and_check_agree_for_each_target_file_order_and_storage_assignment -- --exact
cargo test --locked -p handfest-ledger --test revocation_tests duplicate_cutoffs::both_decisions_share_the_earliest_cutoff_in_either_order_and_source -- --exact
cargo test --locked -p handfest-ledger --test revocation_tests duplicate_cutoffs::denial_only_audit_rejects_call_row_without_permit -- --exact
cargo test --locked -p handfest-ledger --test revocation_tests duplicate_cutoffs::denial_only_audit_rejects_sum_row_without_permit -- --exact
cargo test --locked -p handfest-core --test revocation_tests
cargo test --locked -p handfest-cli --test revocation_cli_tests
cargo test --locked -p handfest-ledger --test revocation_tests
cargo test --locked -p handfest-mcp --test revocation_mcp_tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
```

## Expected results

Each exact filter runs one test. Each row below is one fresh rewind ledger per surface. The two named regressions run all rows and retain their existing standalone time checks. The review record should identify each row and source loop location even though the test runner reports each loop as one test. [CLI regression](../../crates/handfest-cli/tests/revocation_cli_tests.rs#L485) · [Ledger regression](../../crates/handfest-ledger/tests/revocation_tests.rs#L605)

| Target | Source arrangement | CLI audited receipts before rewind and at end | Ledger audited receipts before rewind and at end |
| --- | --- | --- | --- |
| Mandate | Transient early, then late | 1 → 2 | 2 → 4 |
| Mandate | Transient late, then early | 1 → 2 | 2 → 4 |
| Mandate | Stored early, transient late | 1 → 2 | 2 → 4 |
| Mandate | Stored late, transient early | 1 → 2 | 2 → 4 |
| Key | Transient early, then late | 1 → 2 | 2 → 4 |
| Key | Transient late, then early | 1 → 2 | 2 → 4 |
| Key | Stored early, transient late | 1 → 2 | 2 → 4 |
| Key | Stored late, transient early | 1 → 2 | 2 → 4 |

In all 16 cases the pre-rewind audit sees only the exact revocation denials. The earlier request then permits as before, with two verified hops on the CLI, and `unmapped tool` on the ledger's early-denial path. Each independent quota control starts with two verified denials, fails with the matching unexpected-row `LedgerError::Integrity` and returns to the same passing count after removal. Keep the focused suites and all formatting, Clippy and test commands green. The all-feature runs include the existing witness coverage. [Traceability](plan.md#verification) · [Control diagnostics](contracts/README.md#interface)

Record the full revision, commands and outcomes, per-case checkpoints, and failure and restoration observations in the delivery run notes. State the two principal limits in the evidence. The CLI fixture has call caps only, while the ledger fixture exercises both quota types. The amount proof is limited to zero usage before the first permit. Fresh independent review uses these results to assess the original residual. [Proof limits](plan.md#house-rules)

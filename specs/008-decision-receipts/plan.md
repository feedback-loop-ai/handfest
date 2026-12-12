# Implementation plan · Reproducible hashes for decision receipts

**Handfest** · Rust 2021 · `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`build_receipt` formats the operation and sets the digest using `DecisionReceipt::compute_hash`. SHA-256 starts with `HANDFEST-RECEIPT-v1` and a zero byte, then consumes the predecessor tag and optional digest, chain count and IDs, actor scheme and value, action, resource, timestamp and verdict.

## Project structure

- [`crates/handfest-core/src/gate.rs`](../../crates/handfest-core/src/gate.rs)
- [`crates/handfest-core/src/gate_format.rs`](../../crates/handfest-core/src/gate_format.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [004 · Authorization of a concrete action](../004-runtime-authorization/spec.md)
- [009 · Atomic SQLite receipts and quota charges](../009-atomic-decision-storage/spec.md)
- [012 · Verified ledger replay and actor track records](../012-ledger-audit/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give auditors a reproducible fingerprint for each permit or denial and its position in the decision history. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`60f105e` · refactor(ledger,core): ReceiptLedger trait seam, rollback-journal SQLite, and record_denial

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

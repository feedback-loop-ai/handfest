# Design record · Atomic SQLite receipts and quota charges

## Observed decision

`SqliteLedger::evaluate_and_record_atomic` opens an exclusive transaction, verifies the schema and loads the latest hash, quota usage and revocations. It calls the core gate, inserts the receipt and applies `compute_quota_updates` on permission. Commit follows the optional checkpoint hooks.

## Inferred rationale

Serializing the read and write phases protects the shared ancestor balance while limiting writer concurrency.

## Alternative and tradeoff

Charging in a separate transaction could leave a committed permit with an unchanged balance after interruption.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

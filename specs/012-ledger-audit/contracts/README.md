# Contract · Verified ledger replay and actor track records

## Inputs, outputs and failures

`audit_snapshot(Option<&KeyId>)` returns the verified count and optional track record or `LedgerError`. `audit_full_snapshot` also takes a flag controlling inclusion of chain hashes. `list_receipts` returns verified rows in ascending order.

## Implementation entry points

[`audit_full_snapshot`](../../../crates/handfest-ledger/src/sqlite.rs#L539) · [`verify_and_project_in_conn`](../../../crates/handfest-ledger/src/audit.rs#L222)

## Compatibility

The full snapshot extends the count and actor interface with revocation and checkpoint inputs. The distinct mandate count continues to use the final ID in each nonempty chain.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

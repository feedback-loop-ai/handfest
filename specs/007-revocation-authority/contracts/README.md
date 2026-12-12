# Contract · Authority and timing for mandate and key revocation

## Inputs, outputs and failures

`check_chain_revocations(chain, snapshot, now)` returns `Result<(), DenyReason>`. The denial identifies an invalid timestamp or the affected grant or key, hop and revocation ID.

## Implementation entry points

[`parse_canonical_revocation`](../../../crates/handfest-core/src/revocation.rs#L231) · [`check_chain_revocations`](../../../crates/handfest-core/src/revocation.rs#L506)

## Compatibility

`HANDFEST REVOKE v1` adds an independently identified statement while retaining existing mandate bytes and IDs.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

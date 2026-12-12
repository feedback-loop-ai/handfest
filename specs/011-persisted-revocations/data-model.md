# Data model · Durable revocation records and enforcement

## State and constraints

- A stored envelope carries canonical words, anchor ID, assurance, actor kind, signer key, validity bounds and a nonempty even-length lowercase hexadecimal signature.
- Each `revocations` row has a sequence, unique statement ID, optional predecessor and entry hash under the `HANDFEST-REVOCATION-ENTRY-v1` domain.

## Type definitions

[`StoredRevocation`](../../crates/handfest-ledger/src/revocations.rs#L20)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

# Data model · Authority and timing for mandate and key revocation

## State and constraints

- `RevocationAst` carries `BY`, one `TARGET`, an `EFFECTIVE` UTC timestamp and an optional nonempty `REASON`.
- `RevocationSnapshot` maps the SHA-256 `RevocationId` to `VerifiedRevocation`. Reinserting an ID replaces the corresponding entry.

## Type definitions

[`RevocationTarget`](../../crates/handfest-core/src/revocation.rs#L67) · [`RevocationAst`](../../crates/handfest-core/src/revocation.rs#L95) · [`RevocationSnapshot`](../../crates/handfest-core/src/revocation.rs#L404)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

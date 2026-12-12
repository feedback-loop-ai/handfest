# Data model · Verify chains across signing schemes

## State and constraints

- `SignedMandate` contains canonical words, anchor ID, assurance, actor kind, signer key, two signed 64-bit time bounds and a hexadecimal signature.
- `VerifiedMandate` pairs the parsed terms with a verified proof. A registry holds one verifier per scheme and registration replaces an existing mapping.

## Type definitions

[`SignedMandate`](../../crates/handfest-anchors/src/lib.rs#L88) · [`AnchorRegistry`](../../crates/handfest-anchors/src/lib.rs#L272)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

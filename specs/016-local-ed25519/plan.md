# Implementation plan · Sign mandates with a local Ed25519 identity

**Handfest** · Rust 2021 · `handfest-anchors` · [Repository pin](repos.yaml)

## Technical approach

Ed25519Keypair cross-checks the declared identifier on import. The common signing encoder prefixes the statement domain, length-encodes text fields and writes validity bounds in big-endian order. Verification rebuilds these bytes and checks the signature and local assurance.

## Project structure

- [`crates/handfest-anchors/src/lib.rs`](../../crates/handfest-anchors/src/lib.rs)
- [`crates/handfest-anchors/src/lower_hex.rs`](../../crates/handfest-anchors/src/lower_hex.rs)
- [`crates/handfest-anchors/src/signer.rs`](../../crates/handfest-anchors/src/signer.rs)
- [`crates/handfest-anchors/src/revocation.rs`](../../crates/handfest-anchors/src/revocation.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [024 · Create a local identity or resolve its public identifier](../024-key-identity/spec.md)
- [029 · Prepare and sign canonical terms from the CLI](../029-sign-mandate/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A local principal can issue a verifiable grant with the exact terms, signer identity and validity they chose. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`04f08b8` · feat(slice-2): handfest-anchors

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

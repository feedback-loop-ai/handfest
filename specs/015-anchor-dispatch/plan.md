# Implementation plan · Verify chains across signing schemes

**Handfest** · Rust 2021 · `handfest-anchors` · [Repository pin](repos.yaml)

## Technical approach

`sign_mandate_with` validates canonical terms and the grantor before delegating the encoded payload to a `MandateSigner`. `AnchorRegistry` routes verification by the parsed signer key scheme. The registry checks returned proofs against the signed metadata and canonical terms. The chain loop repeats these checks even for a directly supplied verifier.

## Project structure

- [`crates/handfest-anchors/src/lib.rs`](../../crates/handfest-anchors/src/lib.rs)
- [`crates/handfest-anchors/src/signer.rs`](../../crates/handfest-anchors/src/signer.rs)
- [`crates/handfest-anchors/src/error.rs`](../../crates/handfest-anchors/src/error.rs)
- [`crates/handfest-anchors/src/revocation.rs`](../../crates/handfest-anchors/src/revocation.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [001 · Canonical mandate text and identifiers](../001-mandate-language/spec.md)
- [016 · Sign mandates with a local Ed25519 identity](../016-local-ed25519/spec.md)
- [030 · Verify an ordered delegation from the CLI](../030-verify-chain/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Integrators can verify a chain in which different grantors use different signing methods. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`a3698af` · feat(anchors,cli): pluggable MandateSigner/AnchorRegistry and YubiKey SSH-SK Ed25519

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

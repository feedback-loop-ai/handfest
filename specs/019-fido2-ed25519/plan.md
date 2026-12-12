# Implementation plan · Approve grants with a FIDO2 Ed25519 credential

**Handfest** · Rust 2021 · `handfest-anchors` · [Repository pin](repos.yaml)

## Technical approach

Fido2Ed25519Signer invokes the libfido2 tools through a command runner. It normalizes raw or CBOR-wrapped authenticator data before packaging the assertion. Verification checks the Ed25519 signature over the authenticator data followed by SHA-256 of the signing payload.

## Project structure

- [`crates/handfest-anchors/src/fido2.rs`](../../crates/handfest-anchors/src/fido2.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [024 · Create a local identity or resolve its public identifier](../024-key-identity/spec.md)
- [029 · Prepare and sign canonical terms from the CLI](../029-sign-mandate/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A principal can approve terms with an enrolled FIDO2 credential and pass the resulting assertion to an offline verifier. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`e218fb7` · feat(anchors,cli): YubiKey FIDO2, OpenPGP, and PIV Ed25519 hardware anchors

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

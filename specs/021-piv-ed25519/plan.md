# Implementation plan · Approve statements with a PIV Ed25519 key

**Handfest** · Rust 2021 · `handfest-anchors` · [Repository pin](repos.yaml)

## Technical approach

PivEd25519Signer parses the public key, validates PivSignerConfig and supplies the signing payload to `pkcs11-tool`. It checks the raw Ed25519 result locally. PivEd25519Verifier checks the signed statement under the scheme-specific identity.

## Project structure

- [`crates/handfest-anchors/src/piv.rs`](../../crates/handfest-anchors/src/piv.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [024 · Create a local identity or resolve its public identifier](../024-key-identity/spec.md)
- [029 · Prepare and sign canonical terms from the CLI](../029-sign-mandate/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A principal can issue a verifiable grant through a configured PIV slot while keeping the signing operation on the token. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`e218fb7` · feat(anchors,cli): YubiKey FIDO2, OpenPGP, and PIV Ed25519 hardware anchors

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

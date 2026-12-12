# Implementation plan · Issue grants with an OpenPGP signing key

**Handfest** · Rust 2021 · `handfest-anchors` · [Repository pin](repos.yaml)

## Technical approach

OpenPgpEd25519Signer obtains the public packets through `gpg --batch --export` and delegates signing to GnuPG. OpenPgpEd25519Verifier reconstructs the packet digest from the statement, hashed signature fields and trailer before verifying Ed25519.

## Project structure

- [`crates/handfest-anchors/src/openpgp.rs`](../../crates/handfest-anchors/src/openpgp.rs)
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
| 1 · Responsibility | PASS · A principal can use a GnuPG-managed Ed25519 signing key while recipients verify a detached signature locally. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`e218fb7` · feat(anchors,cli): YubiKey FIDO2, OpenPGP, and PIV Ed25519 hardware anchors

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

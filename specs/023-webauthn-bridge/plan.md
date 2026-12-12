# Implementation plan · Request approval through a platform authenticator

**Handfest** · Rust 2021 · `handfest-anchors`, `handfest-approver` · [Repository pin](repos.yaml)

## Technical approach

WebauthnP256Signer selects the platform command from the credential and host. It sends a versioned JSON request on standard input, decodes the response and runs WebauthnP256Verifier before returning the encoded assertion.

## Project structure

- [`crates/handfest-anchors/src/webauthn_p256_signer.rs`](../../crates/handfest-anchors/src/webauthn_p256_signer.rs)
- [`crates/handfest-approver/src/signer.rs`](../../crates/handfest-approver/src/signer.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [022 · Verify WebAuthn P-256 approvals offline](../022-webauthn-verification/spec.md)
- [024 · Create a local identity or resolve its public identifier](../024-key-identity/spec.md)
- [029 · Prepare and sign canonical terms from the CLI](../029-sign-mandate/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A principal can approve a grant or withdrawal using the configured macOS or Windows platform helper. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`bf60f45` · feat(anchors,cli,approver): webauthn-p256 biometric platform authenticators

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

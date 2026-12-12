# Implementation plan · Verify WebAuthn P-256 approvals offline

**Handfest** · Rust 2021 · `handfest-anchors` · [Repository pin](repos.yaml)

## Technical approach

WebauthnP256Verifier decodes the assertion and validates the client data, relying-party hash and flags. It hashes the authenticator data with the client data digest and verifies a low-S DER signature with the supplied P-256 point.

## Project structure

- [`crates/handfest-anchors/src/webauthn_p256.rs`](../../crates/handfest-anchors/src/webauthn_p256.rs)
- [`crates/handfest-anchors/src/p256.rs`](../../crates/handfest-anchors/src/p256.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [018 · Approve grants through OpenSSH P-256 security keys](../018-ssh-p256/spec.md)
- [023 · Request approval through a platform authenticator](../023-webauthn-bridge/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A recipient can check that an authenticator verified a user for the specific statement under the expected WebAuthn origin. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`bf60f45` · feat(anchors,cli,approver): webauthn-p256 biometric platform authenticators

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

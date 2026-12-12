# Implementation plan · Approve grants through OpenSSH P-256 security keys

**Handfest** · Rust 2021 · `handfest-anchors`, `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

SshSkAnyPublicKey and SshSkAnySigner select the key-specific implementation. The P-256 verifier parses the SSH integer pair, checks the embedded security-key metadata and uses P256PublicKey to verify the resulting ECDSA prehash.

## Project structure

- [`crates/handfest-anchors/src/ssh_sk_p256.rs`](../../crates/handfest-anchors/src/ssh_sk_p256.rs)
- [`crates/handfest-anchors/src/p256.rs`](../../crates/handfest-anchors/src/p256.rs)
- [`crates/handfest-anchors/src/ssh_sk.rs`](../../crates/handfest-anchors/src/ssh_sk.rs)
- [`crates/handfest-cli/src/keyid.rs`](../../crates/handfest-cli/src/keyid.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [017 · Approve grants through OpenSSH Ed25519 security keys](../017-ssh-ed25519/spec.md)
- [022 · Verify WebAuthn P-256 approvals offline](../022-webauthn-verification/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A principal with a P-256 security key can use the same OpenSSH selection path for granting and withdrawing authority. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`ce157ab` · feat(anchors,cli): pure-Rust NIST P-256 verifier and ssh-sk-p256 SSHSIG support

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

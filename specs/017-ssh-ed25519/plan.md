# Implementation plan · Approve grants through OpenSSH Ed25519 security keys

**Handfest** · Rust 2021 · `handfest-anchors`, `handfest-approver` · [Repository pin](repos.yaml)

## Technical approach

SshSkPublicKey parses a single OpenSSH security-key entry. SshSkSigner delegates to `ssh-keygen -Y sign` and decodes the armored response. The offline verifier checks the SSHSIG wrapper, embedded key, application and signed authenticator data.

## Project structure

- [`crates/handfest-anchors/src/ssh_sk.rs`](../../crates/handfest-anchors/src/ssh_sk.rs)
- [`crates/handfest-anchors/src/signer.rs`](../../crates/handfest-anchors/src/signer.rs)
- [`crates/handfest-approver/src/signer.rs`](../../crates/handfest-approver/src/signer.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [018 · Approve grants through OpenSSH P-256 security keys](../018-ssh-p256/spec.md)
- [024 · Create a local identity or resolve its public identifier](../024-key-identity/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A principal using an OpenSSH Ed25519 security key can issue a mandate with verifiable user presence. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`a3698af` · feat(anchors,cli): pluggable MandateSigner/AnchorRegistry and YubiKey SSH-SK Ed25519

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

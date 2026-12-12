# Data model · Approve grants through OpenSSH Ed25519 security keys

## State and constraints

- The key type is `sk-ssh-ed25519@openssh.com`. Its identifier uses scheme `ssh-sk-ed25519` and the lowercase hexadecimal public key. The application starts with `ssh:`.
- The binary SSHSIG version is 1, with SHA-512 as the outer hash. The encoded proof includes flags and a counter.

## Type definitions

[`SshSkPublicKey`](../../crates/handfest-anchors/src/ssh_sk.rs#L41) · [`ParsedSshSig`](../../crates/handfest-anchors/src/ssh_sk.rs#L267)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

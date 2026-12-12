# Data model · Approve grants through OpenSSH P-256 security keys

## State and constraints

- `sk-ecdsa-sha2-nistp256@openssh.com` uses curve `nistp256`. A `ssh-sk-p256` identifier contains 130 lowercase hexadecimal characters representing an uncompressed point.
- The signature contains the ECDSA scalar pair, presence flags and counter. The OpenSSH application must match the configured signer’s application during signing.

## Type definitions

[`SshSkP256PublicKey`](../../crates/handfest-anchors/src/ssh_sk_p256.rs#L41) · [`P256PublicKey`](../../crates/handfest-anchors/src/p256.rs#L162)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

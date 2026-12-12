# Contract · Approve grants through OpenSSH Ed25519 security keys

## Inputs, outputs and failures

`--ssh-key` selects the OpenSSH signer. The Ed25519 path uses the `handfest-v1-envelope` SSHSIG namespace for both supported payload types. Their inner domain prefixes distinguish mandates from withdrawals. Invalid responses surface as anchor errors.

## Implementation entry points

[`SshSkSigner`](../../../crates/handfest-anchors/src/ssh_sk.rs#L102) · [`SshSkEd25519Verifier`](../../../crates/handfest-anchors/src/ssh_sk.rs#L203)

## Compatibility

This adapter extends local signing with a separate security-key identity. Later P-256 support uses its own key type and withdrawal namespace.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

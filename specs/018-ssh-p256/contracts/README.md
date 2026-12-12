# Contract · Approve grants through OpenSSH P-256 security keys

## Inputs, outputs and failures

`--ssh-key` accepts either supported public entry. P-256 uses `handfest-v1-envelope` for grants and `handfest-v1-revoke` for withdrawals. Unsupported signing domains and malformed key points return typed failures.

## Implementation entry points

[`SshSkAnySigner`](../../../crates/handfest-anchors/src/ssh_sk_p256.rs#L450) · [`SshSkP256Verifier`](../../../crates/handfest-anchors/src/ssh_sk_p256.rs#L214)

## Compatibility

The selector previously handled Ed25519 alone. Existing Ed25519 key identities, encodings and namespace behavior remain unchanged.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

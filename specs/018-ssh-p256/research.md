# Design record · Approve grants through OpenSSH P-256 security keys

## Observed decision

SshSkAnyPublicKey and SshSkAnySigner select the key-specific implementation. The P-256 verifier parses the SSH integer pair, checks the embedded security-key metadata and uses P256PublicKey to verify the resulting ECDSA prehash.

## Inferred rationale

Sharing the selector reduces CLI configuration differences while the dedicated verifier preserves the P-256 wire format and namespace checks. The custom arithmetic adds a conformance-testing burden.

## Alternative and tradeoff

A distinct command per curve would shift algorithm selection to users and duplicate configuration across the CLI and approver.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

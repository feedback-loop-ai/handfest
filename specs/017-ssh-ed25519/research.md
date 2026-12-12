# Design record · Approve grants through OpenSSH Ed25519 security keys

## Observed decision

SshSkPublicKey parses a single OpenSSH security-key entry. SshSkSigner delegates to `ssh-keygen -Y sign` and decodes the armored response. The offline verifier checks the SSHSIG wrapper, embedded key, application and signed authenticator data.

## Inferred rationale

The external signer uses OpenSSH’s existing device integration. The portable Rust verifier can check the resulting proof without requiring OpenSSH at the relying party.

## Alternative and tradeoff

Invoking OpenSSH during every verification would add an executable dependency to every enforcement host.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

# Design record · Approve statements with a PIV Ed25519 key

## Observed decision

PivEd25519Signer parses the public key, validates PivSignerConfig and supplies the signing payload to `pkcs11-tool`. It checks the raw Ed25519 result locally. PivEd25519Verifier checks the signed statement under the scheme-specific identity.

## Inferred rationale

An explicit public key lets the signer check the selected slot before returning any result. Operators must keep that public file synchronized with token rotation.

## Alternative and tradeoff

Inferring identity from whichever slot responds would allow a changed token to silently change the intended grantor.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

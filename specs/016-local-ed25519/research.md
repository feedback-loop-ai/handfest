# Design record · Sign mandates with a local Ed25519 identity

## Observed decision

Ed25519Keypair cross-checks the declared identifier on import. The common signing encoder prefixes the statement domain, length-encodes text fields and writes validity bounds in big-endian order. Verification rebuilds these bytes and checks the signature and local assurance.

## Inferred rationale

Signing explicit fields with byte lengths gives every verifier a stable representation independent of JSON whitespace. Field order and byte encoding become part of the compatibility contract.

## Alternative and tradeoff

Signing a serialized JSON document would make interoperability depend on a shared JSON canonicalization convention.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

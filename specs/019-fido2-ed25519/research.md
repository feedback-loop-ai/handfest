# Design record · Approve grants with a FIDO2 Ed25519 credential

## Observed decision

Fido2Ed25519Signer invokes the libfido2 tools through a command runner. It normalizes raw or CBOR-wrapped authenticator data before packaging the assertion. Verification checks the Ed25519 signature over the authenticator data followed by SHA-256 of the signing payload.

## Inferred rationale

Carrying the authentication data lets recipients verify presence offline. They must decide independently whether the declared relying party is acceptable.

## Alternative and tradeoff

A bare Ed25519 signature would omit the signed flags and relying-party hash that recipients need.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

# Design record · Request approval through a platform authenticator

## Observed decision

WebauthnP256Signer selects the platform command from the credential and host. It sends a versioned JSON request on standard input, decodes the response and runs WebauthnP256Verifier before returning the encoded assertion.

## Inferred rationale

A small subprocess protocol isolates platform-specific user interaction. The helper must be provisioned independently and its output is checked in Rust.

## Alternative and tradeoff

Embedding native platform calls in each front end would duplicate platform selection and response validation.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

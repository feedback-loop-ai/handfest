# Design record · Verify WebAuthn P-256 approvals offline

## Observed decision

WebauthnP256Verifier decodes the assertion and validates the client data, relying-party hash and flags. It hashes the authenticator data with the client data digest and verifies a low-S DER signature with the supplied P-256 point.

## Inferred rationale

Authenticating the actual client data preserves its byte-level signature while allowing parsed field checks. Default origin derivation trades deployment specificity for portable verification.

## Alternative and tradeoff

Requiring a global fixed relying party would prevent use of distinct operator-controlled origins.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

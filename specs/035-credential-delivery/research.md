# Design record · Load operator credentials after authorization

## Observed decision

`CredentialSource::validate` checks the reference without reading the value. After a permit the adapter calls `load`, which reads the environment or checks path components and the opened file, validates the text and wraps it in `SecretString`.

## Inferred rationale

Deferring reads limits exposure and picks up changed values between calls. A loading failure can occur after a permit is recorded.

## Alternative and tradeoff

Startup caching would read credentials even for unused routes and retain a stale value after rotation.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

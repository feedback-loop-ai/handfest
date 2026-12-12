# Contract · Load operator credentials after authorization

## Inputs, outputs and failures

`CredentialSource::load` returns a `SecretString` or `SecretError`. `as_str` exposes the value for delivery while `Debug` redacts it.

## Implementation entry points

[`validate`](../../../crates/handfest-pep/src/secret.rs#L103) · [`load`](../../../crates/handfest-pep/src/secret.rs#L117)

## Compatibility

The shared PEP loader introduced one source format for HTTP and process policy. Existing bindings depend on identical string and file handling.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

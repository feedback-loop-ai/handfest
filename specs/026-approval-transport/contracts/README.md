# Contract · Request a verified signature through a Unix socket

## Inputs, outputs and failures

`handfest request` takes `--socket`, `--mandate`, `--valid-from` and `--valid-until`. It prints verified JSON or writes `--out` and prints the ID. Refusal, timeout and invalid responses produce exit 1.

## Implementation entry points

[`ApproverDaemon`](../../../crates/handfest-approver/src/daemon.rs#L132) · [`request_and_verify_signature`](../../../crates/handfest-approver/src/client.rs#L269)

## Compatibility

The socket route complements direct signing and returns the same signed envelope. Both ends must recognize the strict frame fields and limits.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

# Implementation plan · Request a verified signature through a Unix socket

**Handfest** · Rust 2021 · `handfest-approver`, `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

The daemon validates the socket path and permissions, decodes a bounded request and prepares canonical terms for approval. It passes the remaining time to the prompt and checks elapsed time before signing. The client uses `request_and_verify_signature` before writing the result.

## Project structure

- [`crates/handfest-approver/src/daemon.rs`](../../crates/handfest-approver/src/daemon.rs)
- [`crates/handfest-approver/src/client.rs`](../../crates/handfest-approver/src/client.rs)
- [`crates/handfest-approver/src/protocol.rs`](../../crates/handfest-approver/src/protocol.rs)
- [`crates/handfest-approver/src/socket.rs`](../../crates/handfest-approver/src/socket.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [025 · Initialize a Handfest profile and identify principals](../025-profile-bootstrap/spec.md)
- [027 · Review the exact terms in a terminal or desktop prompt](../027-approval-display/spec.md)
- [029 · Prepare and sign canonical terms from the CLI](../029-sign-mandate/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · An agent can submit a draft to a separate local approver and receive the approved signed terms without operating the principal’s signer directly. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`044f72c` · feat(approver,cli): out-of-band WYSIWYS signing daemon

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

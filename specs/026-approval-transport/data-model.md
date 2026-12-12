# Data model · Request a verified signature through a Unix socket

## State and constraints

- A newline-delimited JSON SignRequest contains draft text, two signed 64-bit time bounds and an optional anchor ID. Maximum payload is 56 KiB.
- `SignResponse` uses a `status` field with `approved` and a signed envelope, `denied` and a reason, or `error` with code and message. Its frame limit is 64 KiB excluding the newline.

## Type definitions

[`VerifiedApproval`](../../crates/handfest-approver/src/client.rs#L31) · [`ClientError`](../../crates/handfest-approver/src/client.rs#L39) · [`DaemonError`](../../crates/handfest-approver/src/daemon.rs#L42)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

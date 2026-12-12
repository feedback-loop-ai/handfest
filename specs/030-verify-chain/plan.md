# Implementation plan · Verify an ordered delegation from the CLI

**Handfest** · Rust 2021 · `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

`cmd_verify` verifies the signed envelopes, checks for a parentless root and applies `subsumes` to adjacent hops. It verifies supplied and stored withdrawals before checking them at the requested time or current UTC time.

## Project structure

- [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs)
- [`crates/handfest-cli/src/revoke.rs`](../../crates/handfest-cli/src/revoke.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [003 · Limits on delegated authority](../003-delegation-attenuation/spec.md)
- [007 · Authority and timing for mandate and key revocation](../007-revocation-authority/spec.md)
- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [031 · Evaluate a direct action or mapped tool call](../031-request-check/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A recipient can check an ordered chain and its withdrawals without submitting an action. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`ea58445` · feat(protocol,cli,mcp): implement HANDFEST REVOKE v1 cryptographic grant revocation

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

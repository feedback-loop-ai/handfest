# Implementation plan · Evaluate a direct action or mapped tool call

**Handfest** · Rust 2021 · `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

CheckSource chooses direct fact parsing or the shared ToolPolicyMap codec. Both produce ActionRequest and VerifiedFacts. The command verifies the chain and extra revocations, opens the selected ledger and calls `evaluate_with_witness`.

## Project structure

- [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs)
- [`crates/handfest-cli/src/facts.rs`](../../crates/handfest-cli/src/facts.rs)
- [`crates/handfest-cli/src/policy_check.rs`](../../crates/handfest-cli/src/policy_check.rs)
- [`crates/handfest-cli/src/witness.rs`](../../crates/handfest-cli/src/witness.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [004 · Authorization of a concrete action](../004-runtime-authorization/spec.md)
- [006 · Mapping tool calls to requests and typed facts](../006-tool-policy-mapping/spec.md)
- [009 · Atomic SQLite receipts and quota charges](../009-atomic-decision-storage/spec.md)
- [030 · Verify an ordered delegation from the CLI](../030-verify-chain/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A calling script can evaluate a specific action or a mapped tool invocation and receive an auditable decision. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`631936b` · feat(plugins,ledger,cli,core): harness integrations, atomic open_existing, and pure no_std core::policy

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

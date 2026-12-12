# Implementation plan · Shared authorization for a verified mandate chain

**Handfest** · Rust 2021 · `handfest-pep` · [Repository pin](repos.yaml)

## Technical approach

`verify_mandate_chain_with` verifies signed hops and checks the verifier output. `GateEngine::new` checks the parentless root, digest links, delegation narrowing and actor. `authorize` samples the clock once, then `authorize_at` routes actor mismatches to denial recording and other actions to the ledger for atomic evaluation and recording.

## Project structure

- [`crates/handfest-pep/src/engine.rs`](../../crates/handfest-pep/src/engine.rs)
- [`crates/handfest-pep/src/chain.rs`](../../crates/handfest-pep/src/chain.rs)
- [`crates/handfest-pep/src/clock.rs`](../../crates/handfest-pep/src/clock.rs)
- [`crates/handfest-pep/src/error.rs`](../../crates/handfest-pep/src/error.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [004 · Authorization of a concrete action](../004-runtime-authorization/spec.md)
- [009 · Atomic SQLite receipts and quota charges](../009-atomic-decision-storage/spec.md)
- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [030 · Verify an ordered delegation from the CLI](../030-verify-chain/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give each adapter the same durable decision for a request under one actor and mandate chain. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4400ae3` · feat(pep,exec,http,mcp): extract shared handfest-pep and add zero-dep handfest-exec & handfest-http PEPs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

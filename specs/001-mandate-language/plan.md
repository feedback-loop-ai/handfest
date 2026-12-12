# Implementation plan · Canonical mandate text and identifiers

**Handfest** · Rust 2021 · `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`parse_mandate` consumes the header, optional parent, parties, delegation limit, actions, resources and optional conditions and limits. It checks for trailing input and constructs `HandfestAst`. `try_mandate_id` hashes the validated canonical rendering with SHA-256.

## Project structure

- [`crates/handfest-core/src/cnl.rs`](../../crates/handfest-core/src/cnl.rs)
- [`crates/handfest-core/src/ast/mod.rs`](../../crates/handfest-core/src/ast/mod.rs)
- [`crates/handfest-core/src/ast/mandate.rs`](../../crates/handfest-core/src/ast/mandate.rs)
- [`crates/handfest-core/src/ast/time.rs`](../../crates/handfest-core/src/ast/time.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [003 · Limits on delegated authority](../003-delegation-attenuation/spec.md)
- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [029 · Prepare and sign canonical terms from the CLI](../029-sign-mandate/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give authors and signers one stable text and identifier for each normalized mandate. |
| 6 · Size | FAIL · See complexity tracking below. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## Complexity tracking

- [`crates/handfest-core/src/cnl.rs`](../../crates/handfest-core/src/cnl.rs) has 824 lines against the 800 line guideline.

The exception predates this reconstruction. Its size increases the review surface for changes to this behavior.

## History

`e473738` · feat(core): Slice 1 — handfest-core

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

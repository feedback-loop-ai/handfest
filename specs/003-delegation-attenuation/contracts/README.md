# Contract · Limits on delegated authority

## Inputs, outputs and failures

`subsumes(parent, child)` returns `Result<(), NarrowError>`. Success establishes a structural relation for one edge. The runtime gate separately checks proofs and the concrete operation.

## Implementation entry points

[`subsumes`](../../../crates/handfest-core/src/lattice/mod.rs#L118)

## Compatibility

The discrete interval refinement admits bounded integer and timestamp ranges covered by an inherited `IN` set while retaining the same v1 mandate syntax.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

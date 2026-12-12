# Contract · Canonical mandate text and identifiers

## Inputs, outputs and failures

`parse_mandate(&str)` returns `Result<HandfestAst, ParseError>`. `parse_canonical` adds the `NonCanonical` failure to syntax and AST errors. `try_render_canonical` returns text suitable for digesting.

## Implementation entry points

[`parse_mandate`](../../../crates/handfest-core/src/cnl.rs#L39) · [`try_mandate_id`](../../../crates/handfest-core/src/ast/mandate.rs#L424)

## Compatibility

The v1 header and rendering rules establish the signing format. A change to whitespace or sorting alone can change every descendant parent reference.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

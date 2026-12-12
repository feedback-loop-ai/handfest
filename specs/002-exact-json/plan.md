# Implementation plan · Exact JSON values for policy facts

**Handfest** · Rust 2021 · `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`parse_exact_json_with_max_depth` decodes strings and numbers recursively, tracking nesting on container entry. `JsonNumber` retains validated text. The numeric helpers check integer syntax, decimal exponents and fit before constructing typed values.

## Project structure

- [`crates/handfest-core/src/exact_json.rs`](../../crates/handfest-core/src/exact_json.rs)
- [`crates/handfest-core/src/json_num.rs`](../../crates/handfest-core/src/json_num.rs)
- [`crates/handfest-core/src/ast/decimal.rs`](../../crates/handfest-core/src/ast/decimal.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [004 · Authorization of a concrete action](../004-runtime-authorization/spec.md)
- [006 · Mapping tool calls to requests and typed facts](../006-tool-policy-mapping/spec.md)
- [031 · Evaluate a direct action or mapped tool call](../031-request-check/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Preserve the exact numbers supplied to a policy and identify values that cannot be represented by its scalar types. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`344df89` · feat(mcp): add fail-closed handfest-mcp stdio proxy and shared core/anchors/cli codecs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

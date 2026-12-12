# Implementation plan · Resolve HTTP routes and extract policy facts

**Handfest** · Rust 2021 · `handfest-http` · [Repository pin](repos.yaml)

## Technical approach

`HttpPolicyMap::from_json_str` decodes an exact JSON tree. `compile` validates the origin and optional authentication, parses templates and compares route pairs. `match_route` selects by method and specificity, then `extract_request` checks the route body limit and converts configured values.

## Project structure

- [`crates/handfest-http/src/policy.rs`](../../crates/handfest-http/src/policy.rs)
- [`crates/handfest-http/src/policy_decode.rs`](../../crates/handfest-http/src/policy_decode.rs)
- [`crates/handfest-http/src/policy_extract.rs`](../../crates/handfest-http/src/policy_extract.rs)
- [`crates/handfest-http/src/policy_upstream.rs`](../../crates/handfest-http/src/policy_upstream.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [002 · Exact JSON values for policy facts](../002-exact-json/spec.md)
- [040 · Authorize and forward an HTTP request](../040-http-forwarding/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Resolve one action, resource and set of typed facts from a REST request regardless of route declaration order. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4400ae3` · feat(pep,exec,http,mcp): extract shared handfest-pep and add zero-dep handfest-exec & handfest-http PEPs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

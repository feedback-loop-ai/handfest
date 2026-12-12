# Implementation plan · Map command flags to actions and facts

**Handfest** · Rust 2021 · `handfest-exec` · [Repository pin](repos.yaml)

## Technical approach

`CliPolicyMap::from_json_str` decodes duplicate-aware JSON and `compile` prepares the command definitions and static facts. `parse_and_map_argv` checks exact long names and required values, maps typed fields and derives the resource from a flag or a fixed identifier.

## Project structure

- [`crates/handfest-exec/src/argv.rs`](../../crates/handfest-exec/src/argv.rs)
- [`crates/handfest-exec/src/policy.rs`](../../crates/handfest-exec/src/policy.rs)
- [`crates/handfest-exec/src/policy_decode.rs`](../../crates/handfest-exec/src/policy_decode.rs)
- [`crates/handfest-exec/src/lib.rs`](../../crates/handfest-exec/src/lib.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [002 · Exact JSON values for policy facts](../002-exact-json/spec.md)
- [037 · Run a permitted process with a controlled environment](../037-process-execution/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Turn an approved command name and its declared flags into one authorization request and a matching argument list. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4400ae3` · feat(pep,exec,http,mcp): extract shared handfest-pep and add zero-dep handfest-exec & handfest-http PEPs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

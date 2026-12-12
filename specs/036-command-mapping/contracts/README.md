# Contract · Map command flags to actions and facts

## Inputs, outputs and failures

`parse_and_map_argv` accepts a compiled map, actor, command name and raw arguments. It returns `MappedCommand` on success or `ArgvError` on an unknown command or malformed arguments.

## Implementation entry points

[`parse_and_map_argv`](../../../crates/handfest-exec/src/argv.rs#L138) · [`CliPolicyMap`](../../../crates/handfest-exec/src/policy.rs#L64)

## Compatibility

The process adapter introduced this argument vocabulary. Clients can keep either supported spelling for valued flags and must declare additional flags before use.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

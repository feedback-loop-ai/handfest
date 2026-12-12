# Design record · Map command flags to actions and facts

## Observed decision

`CliPolicyMap::from_json_str` decodes duplicate-aware JSON and `compile` prepares the command definitions and static facts. `parse_and_map_argv` checks exact long names and required values, maps typed fields and derives the resource from a flag or a fixed identifier.

## Inferred rationale

Normalizing after a single parse ties authorization to execution. This constrains the adapter to commands compatible with long options.

## Alternative and tradeoff

Passing raw tokens through a second independent parser could change the meaning of repeated or separated options.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

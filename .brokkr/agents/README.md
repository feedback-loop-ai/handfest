# Handfest delivery agents

The [delivery guide](../../docs/guides/spec-delivery.md) describes the starter, spec-only and story paths, validation commands and return rules.

- `specify`, `design` and `tasks` use Sol at high effort in separate authoring sessions.
- `clarify` uses Astra 6.3 at medium effort to record supported answers and leave unresolved questions to the operator.
- `analyze` uses Astra 6.3 at high effort in a read-only gate. The final script combines the judge's verdict with deterministic evidence.
- `implementer` serves the starter. Neon, Hydrogen or Sol implements in the corresponding story variant.
- The named story and spec recipes use the existing independent Carbon and Sol positions and Astra chief. The starter retains its own reviewer.
- Paper review and prepared-branch landing keep their dedicated entry conditions.

Agent files bind model aliases and charters. The [SpecKit dialect](../dialects/speckit.json) supplies phase instructions. Brokkr owns the transitions. The validators operate offline and read committed files from the current workspace.

## Starter tool grants

The starter's Claude adapter maps the grants on intake and implementation to Cargo, Git, ls, rg and mkdir. The reviewer has the read-only charter and omits mkdir. An allowance applies to a whole binary, including all its subcommands. Check both the agent declaration and the adapter's tool permission names when changing a grant. The model roles declare no MCP servers.

The authoring and analysis roles use workspace isolation with network disabled. The Rust verifier adds the local toolchain and a masked Cargo cache. The gate scripts take their result destination from the Brokkr prompt. Run `brokkr library agents show <name>` to inspect an agent.

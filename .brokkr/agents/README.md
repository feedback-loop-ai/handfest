# Handfest delivery agents

The [delivery guide](../../docs/guides/spec-delivery.md) describes the starter, spec-only and story paths, validation commands and return rules.

- Sonnet 5.6 drafts the specification, clarifications, design and tasks in separate sessions. Astra 6.3 backs up the first two roles and Sol 6.2 backs up the other two.
- Opus 5.6 analyzes the plan in an independent read-only session with Astra 6.3 as fallback. The gate requires both the judgment and the deterministic checks.
- `story-deliver-core` is the default for new stories. The [route table](../../docs/guides/spec-delivery.md#story-models) gives the full implementation and review order for each delivery recipe. Each candidate runs at high effort.
- The starter keeps its single reviewer. Specification, paper and landing routes retain their own entry conditions and review rules.

Agent files bind model aliases and charters. The [SpecKit dialect](../dialects/speckit.json) supplies phase instructions. Brokkr owns the transitions. The validators operate offline and read committed files from the current workspace.

## Starter tool grants

The starter's Claude adapter maps the grants on intake and implementation to Cargo, Git, ls, rg and mkdir. The reviewer has the read-only charter and omits mkdir. An allowance applies to a whole binary, including all its subcommands. Check both the agent declaration and the adapter's tool permission names when changing a grant. The model roles declare no MCP servers.

The authoring and analysis roles use workspace isolation with network disabled. The Rust verifier adds the local toolchain and a masked Cargo cache. The gate scripts take their result destination from the Brokkr prompt. Run `brokkr library agents show <name>` to inspect an agent.

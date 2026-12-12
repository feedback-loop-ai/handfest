# Data model · Route harness tool calls through Handfest

## State and constraints

- Each server entry carries a command string and ordered arguments. The public actor key must be localized separately from the configuration paths.
- The mapping associates a tool name with an action, resource and fact sources. Request fields and constant operator facts have separate roles.

## Observable transitions

- **US1** · Given a public agent identifier, signed chain, ledger and map, when the client launches the configured tool service, then Handfest starts first and receives the upstream program separately.
- **US2** · Given the supplied merge example, when I inspect its configuration, then the resource comes from the requested repository and the example contains no signing material.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

# Data model · Evaluate a direct action or mapped tool call

## State and constraints

- Direct facts use a JSON object with valid field paths, nesting bounded to 16, exact numeric tokens and scalar or typed scalar values. The argument accepts inline JSON, an existing path or an `@` file reference.
- A request has an actor key, action, resource kind and identifier. The verdict carries a receipt hash and an additional reason on denial.

## Type definitions

[`CheckSource`](../../crates/handfest-cli/src/main.rs#L388) · [`CheckArgs`](../../crates/handfest-cli/src/main.rs#L402)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

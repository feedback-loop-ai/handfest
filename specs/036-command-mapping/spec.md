# 036 · Map command flags to actions and facts

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Turn an approved command name and its declared flags into one authorization request and a matching argument list.

## User scenarios and testing

### US1 · Resolve a command target (P1)

As a caller, I want to supply ordinary long flags so that the gate checks the same resource I intend to operate on.

**Given** the policy declares a repository and pull request number, **when** I pass `--repo org/app --pr 42` to `gh-pr-merge`, **then** the mapper resolves the resource and returns typed facts and normalized arguments.

### US2 · Reject ambiguous input (P2)

As a policy author, I want malformed or ambiguous inputs rejected so that only one interpretation reaches the command.

**Given** a flag repeats or a required value is missing, **when** the mapper parses the argument list, **then** it returns a typed error before execution.

## Functional requirements

- **FR-001** (US1) The mapper must accept separate values or `--name=value` for declared value flags.
- **FR-002** (US1) Static policy facts must override argument facts while `context.time` remains reserved for the gate.
- **FR-003** (US2) Policy decoding must reject duplicate keys and unknown fields.
- **FR-004** (US2) Argument parsing must reject undeclared flags, positional tokens and invalid scalar values.

## Success criteria

- **SC-001** (US1) Each valued argument occupies one normalized token and each colliding fact retains its policy value.
- **SC-002** (US2) Every malformed policy or argument fixture fails before a command can be dispatched.

## Assumptions and edge cases

The operator defines each command and its flag vocabulary. The selected executable must interpret those flags consistently with the policy.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

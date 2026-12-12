# 037 · Run a permitted process with a controlled environment

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Run an operator-selected program after authorization and return its output and status to the caller.

## User scenarios and testing

### US1 · Launch the configured program (P1)

As a workflow author, I want an approved process to receive predictable inputs so that it runs consistently across host environments.

**Given** the command is permitted and the operator has configured fixed arguments, **when** the wrapper starts the child, **then** fixed arguments precede validated flags and only configured environment entries reach the child.

### US2 · Report a refusal (P2)

As a workflow author, I want a machine-readable refusal so that I can locate its receipt and stop the workflow.

**Given** the command is unmapped or the quota is exhausted, **when** I invoke the wrapper, **then** the wrapper emits a denial and skips process creation.

## Functional requirements

- **FR-001** (US1) The executor must require an absolute executable path and clear the inherited environment.
- **FR-002** (US1) The wrapper must deliver configured arguments and return child output and status.
- **FR-003** (US2) A recorded refusal must include its reason and receipt hash.
- **FR-004** (US2) Both mapping and authorization denials must leave usage unchanged.

## Success criteria

- **SC-001** (US1) The permitted fixture executes once and an unrelated host variable is absent from the child.
- **SC-002** (US2) A denied invocation starts zero processes and exits with status 1.

## Assumptions and edge cases

The operator trusts the selected binary. The wrapper buffers and relays child output verbatim and cannot undo a recorded permit if startup fails.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

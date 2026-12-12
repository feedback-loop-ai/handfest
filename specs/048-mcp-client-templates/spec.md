# 048 · Route harness tool calls through Handfest

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Let operators route the same delegated tool through four clients while keeping policy and signing authority under operator control.

## User scenarios and testing

### US1 · Use a consistent upstream (P1)

As a harness operator, I want equivalent examples for every supported client so switching clients preserves the enforcement boundary.

**Given** a public agent identifier, signed chain, ledger and map, **when** the client launches the configured tool service, **then** Handfest starts first and receives the upstream program separately.

### US2 · Keep policy inputs distinct (P2)

As a principal, I want the example to expose only the public configuration needed to invoke tools.

**Given** the supplied merge example, **when** I inspect its configuration, **then** the resource comes from the requested repository and the example contains no signing material.

## Functional requirements

- **FR-001** (US1) Every client example must launch the same enforcement program.
- **FR-002** (US1) Each launch must supply the grant, ledger, requesting actor and tool map before the upstream command.
- **FR-003** (US2) Example configurations must keep the policy and ledger outside the sample writable project.
- **FR-004** (US2) The example must distinguish a request argument from a fact requiring a trusted external source.

## Success criteria

- **SC-001** (US1) All four checked-in client examples decode and meet the launch assertions.
- **SC-002** (US2) The merge mapping accepts the named request fields and defines no fixed live CI verdict.

## Assumptions and edge cases

Examples need real paths and public key identifiers. The upstream service and client launch environment are provisioned by the operator.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

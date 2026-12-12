# 015 · Verify chains across signing schemes

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Integrators can verify a chain in which different grantors use different signing methods.

## User scenarios and testing

### US1 · Verify a mixed chain (P1)

As a broker operator, I want one verification result per signed step so I can process a delegation across devices.

**Given** a hardware grant followed by a software delegation, **when** the broker verifies the ordered envelopes, **then** the result preserves both steps and identifies the signer of each.

### US2 · Identify a failing step (P2)

As an integrator, I want a clear failure if an adapter reports different terms from the signed ones.

**Given** a verifier returning inconsistent signer evidence, **when** the application verifies that step, **then** the caller receives the position and cause of the failure.

## Functional requirements

- **FR-001** (US1) The registry must select the verification method associated with each signer’s key scheme.
- **FR-002** (US1) A successful result must preserve the order of the supplied steps.
- **FR-003** (US2) The broker must reject discrepancies in the words, identity, assurance or validity returned by an adapter.
- **FR-004** (US2) A failed step must prevent return of a partially verified chain.

## Success criteria

- **SC-001** (US1) Two valid steps produce two verified mandates in input order.
- **SC-002** (US2) A discrepancy on the first step yields an error at position zero.

## Assumptions and edge cases

This step authenticates each envelope independently. Chain structure, delegation narrowing, applicable revocations and runtime permission require subsequent checks.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

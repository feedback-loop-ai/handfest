# 018 · Approve grants through OpenSSH P-256 security keys

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A principal with a P-256 security key can use the same OpenSSH selection path for granting and withdrawing authority.

## User scenarios and testing

### US1 · Use an enrolled P-256 key (P1)

As an operator, I want the existing key selector to recognize my security key’s curve automatically.

**Given** an OpenSSH security key enrolled on P-256, **when** the operator identifies it and issues a grant, **then** the grant verifies through the standard registry.

### US2 · Keep withdrawal signatures distinct (P2)

As a verifier, I want each security-key signature bound to its intended operation.

**Given** a signature created in the grant namespace, **when** the verifier evaluates it for withdrawal, **then** the operation is rejected.

## Functional requirements

- **FR-001** (US1) The selector must distinguish P-256 entries from Ed25519 entries.
- **FR-002** (US1) P-256 grants must remain verifiable through the ordinary chain interface.
- **FR-003** (US2) The signer must choose the namespace associated with the statement type.
- **FR-004** (US2) Verification must require the declared curve, signed presence and matching signer.

## Success criteria

- **SC-001** (US1) A supported P-256 public entry selects exactly one scheme through the shared selector.
- **SC-002** (US2) A mismatched namespace, application or curve produces no verified statement.

## Assumptions and edge cases

This capability covers the NIST P-256 security-key profile. The in-tree arithmetic verifies public points and signatures. OpenSSH performs device signing.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

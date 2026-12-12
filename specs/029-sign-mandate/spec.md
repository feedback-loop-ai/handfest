# 029 · Prepare and sign canonical terms from the CLI

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A grantor can review the canonical draft and issue a signed file bound to the named signer.

## User scenarios and testing

### US1 · Produce a signed file (P1)

As a grantor, I want to inspect canonical terms before signing and give the recipient a stable identifier.

**Given** a parseable draft, one matching signer and a validity window, **when** the grantor formats the draft and signs it with a named output file, **then** the CLI writes the signed JSON envelope and prints its mandate ID.

### US2 · Reject an inconsistent signer (P2)

As a grantor, I want to catch a mistaken signer selection before issuing the grant.

**Given** a missing or conflicting signer, or one that differs from the grantor, **when** the operator tries to sign, **then** the CLI refuses to issue a signed grant.

## Functional requirements

- **FR-001** (US1) Formatting and signing must use the same canonical representation.
- **FR-002** (US1) Signing must accept exactly one signer source and apply its default anchor ID unless overridden.
- **FR-003** (US2) A request must identify exactly one signer source.
- **FR-004** (US2) The signer must correspond to the grantor in the canonical terms.

## Success criteria

- **SC-001** (US1) The identifier printed on file output matches the identifier returned by verification.
- **SC-002** (US2) No valid envelope is emitted for mismatched, missing or conflicting signer inputs.

## Assumptions and edge cases

The signing command issues one envelope. Recipients check the chain and evaluate individual uses separately.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

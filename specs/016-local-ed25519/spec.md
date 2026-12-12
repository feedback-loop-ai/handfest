# 016 · Sign mandates with a local Ed25519 identity

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A local principal can issue a verifiable grant with the exact terms, signer identity and validity they chose.

## User scenarios and testing

### US1 · Issue canonical terms (P1)

As a principal, I want a signed grant that recipients can associate with my published identity.

**Given** a local identity and canonical words naming it as grantor, **when** the principal signs for a specified validity window, **then** a recipient can verify the identity and the terms together.

### US2 · Distinguish a grant from its withdrawal (P2)

As a relying party, I want a signature to apply only to the intended statement and metadata.

**Given** a valid signed grant, **when** a recipient changes its expiry or interprets its signature as a withdrawal, **then** verification refuses the altered statement.

## Functional requirements

- **FR-001** (US1) The signer must derive its public identifier from the loaded key.
- **FR-002** (US1) The signer must require canonical text and a matching grantor.
- **FR-003** (US2) Verification must authenticate the validity bounds and assurance along with the text.
- **FR-004** (US2) A signature for a grant must be unusable as a revocation signature.

## Success criteria

- **SC-001** (US1) A verified grant preserves the exact canonical text and the derived public identifier.
- **SC-002** (US2) Changing one authenticated field or the statement type invalidates the proof.

## Assumptions and edge cases

Software signing records local-key assurance. Review and physical presence depend on the surrounding approval process.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

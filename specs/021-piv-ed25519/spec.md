# 021 · Approve statements with a PIV Ed25519 key

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A principal can issue a verifiable grant through a configured PIV slot while keeping the signing operation on the token.

## User scenarios and testing

### US1 · Select a published slot key (P1)

As a token owner, I want to use an exported public key to name the grantor and verify the result independently.

**Given** a valid Ed25519 public key and a matching token slot, **when** the operator signs a grant, **then** the recipient can verify and check the grant under the PIV identity.

### US2 · Detect a slot mismatch (P2)

As a reviewer, I want an incorrect module or token response to stop signing.

**Given** a failed tool invocation or signature from another key, **when** the signer processes the result, **then** the operation ends without a signed grant.

## Functional requirements

- **FR-001** (US1) The importer must extract exactly one Ed25519 key from the supported public-key encoding.
- **FR-002** (US1) The signer must verify each returned signature against that key before releasing the statement.
- **FR-003** (US2) The signer must reject invalid configuration and unsuccessful command results.
- **FR-004** (US2) Verification must require the PIV scheme and the expected signer.

## Success criteria

- **SC-001** (US1) A matching slot produces a grant usable by the ordinary check and audit commands.
- **SC-002** (US2) Zero signatures from another key or scheme are accepted.

## Assumptions and edge cases

The public key and module come from the operator. PIN and physical touch requirements depend on the configured token and middleware.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

# 032 · Issue and record a signed withdrawal from the CLI

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A grantor can withdraw a grant or key at a specified time and retain a signed statement for later checks.

## User scenarios and testing

### US1 · Withdraw a grant (P1)

As a grantor, I want a signed withdrawal to take effect at a selected time and remain available for subsequent checks.

**Given** a grant or target identifier and an authorized signer, **when** the operator records a withdrawal and verifies the grant after the effective time, **then** the withdrawal prevents further use of the targeted authority.

### US2 · Keep ledger files intact (P2)

As an operator, I want a mistaken destination to leave the existing ledger usable.

**Given** a withdrawal destination that aliases the ledger or one of its sidecars, **when** the operator requests file output and recording together, **then** the command rejects the destination before overwriting protected data.

## Functional requirements

- **FR-001** (US1) Revocation must accept exactly one target and sign the canonical withdrawal with its effective time.
- **FR-002** (US1) When the operator selects a ledger, the command must record the signed statement so subsequent checks can apply it at the effective time.
- **FR-003** (US2) The output destination must be distinct from ledger and sidecar paths.
- **FR-004** (US2) An output failure must prevent a new revocation from being committed.

## Success criteria

- **SC-001** (US1) A recorded, applicable and effective withdrawal prevents a successful check of the target.
- **SC-002** (US2) Each protected destination in the fixture retains its original contents.

## Assumptions and edge cases

Recording is optional. Only consumers supplied with the withdrawal evidence can apply it. Writing a signed file and recording it are separate operations.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

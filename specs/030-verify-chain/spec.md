# 030 · Verify an ordered delegation from the CLI

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A recipient can check an ordered chain and its withdrawals without submitting an action.

## User scenarios and testing

### US1 · Recognize the verified chain (P1)

As a recipient, I want an ordered list of grant identifiers so I can compare a delivery with the expected chain.

**Given** an ordered chain beginning at its root, **when** the recipient verifies it with the available withdrawal evidence, **then** the result identifies each hop in order unless an applicable withdrawal is effective.

### US2 · Reject expanded authority (P2)

As a recipient, I want the whole delegation checked so an overly broad child cannot pass on its own signature.

**Given** a valid root and a signed child exceeding its limits, **when** the recipient verifies the ordered chain, **then** the CLI rejects the chain.

## Functional requirements

- **FR-001** (US1) A verified result must preserve the order and number of grants.
- **FR-002** (US1) An effective authorized withdrawal must prevent verification of the affected chain.
- **FR-003** (US2) Verification must check each signature and the narrowing relationship between adjacent grants.
- **FR-004** (US2) An invalid chain must exit unsuccessfully without a verified result.

## Success criteria

- **SC-001** (US1) A valid chain of N grants returns N identifiers and verification fails at the relevant withdrawal time.
- **SC-002** (US2) A widened child yields zero successful chain results.

## Assumptions and edge cases

Verification checks signatures, structure, narrowing and relevant withdrawals. It can succeed for an expired grant. Current permission requires a request evaluated by `check`.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

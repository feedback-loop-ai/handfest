# 001 · Canonical mandate text and identifiers

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give authors and signers one stable text and identifier for each normalized mandate.

## User scenarios and testing

### US1 · Normalize a mandate (P1)

As a grantor, I want reordered lists in a grant to yield the same identifier so I can recognize equivalent drafts.

**Given** two valid drafts whose action lists differ in order, **when** I parse each and render the canonical text, **then** both produce identical bytes and the same mandate ID.

### US2 · Check the exact text for signing (P2)

As a verifier, I want to reject noncanonical text so that I know which bytes carry the signature.

**Given** a draft with valid clauses in a noncanonical presentation, **when** I require canonical parsing, **then** the draft fails the byte comparison.

## Functional requirements

- **FR-001** (US1) The parser must construct a validated mandate from the ordered clauses of `HANDFEST v1`.
- **FR-002** (US1) Canonical rendering must normalize list order, escaping and singular or plural units.
- **FR-003** (US2) Strict parsing must compare the original input with the canonical rendering.
- **FR-004** (US2) The grammar must require a final line feed even when the last clause is optional.

## Success criteria

- **SC-001** (US1) Parsing and rendering a canonical mandate a second time preserves every byte.
- **SC-002** (US2) Every fixture with a missing final line feed fails parsing.

## Assumptions and edge cases

Actor names and attributes are declarations. Binding them to an identity depends on the surrounding application.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

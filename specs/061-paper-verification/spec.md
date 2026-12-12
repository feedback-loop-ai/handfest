# 061 · Review manuscript evidence through publication gates

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give authors a repeatable route to check a manuscript, its citations and supporting evidence before local close-out.

## User scenarios and testing

### US1 · Check one selected manuscript (P1)

As an author, I want the same deterministic checks applied to a selected manuscript before panel review.

**Given** the default target or explicit target overrides, **when** the revision passes the bibliography, links, hygiene, PDF and reproduction gates, **then** four disciplines can assess the checked manuscript.

### US2 · Require a clean panel result (P2)

As an editor, I want unresolved findings sent back for revision or an operator decision.

**Given** a panel with an unresolved concern, **when** the chief rules on the evidence, **then** the concern prevents shipping until resolved.

## Functional requirements

- **FR-001** (US1) The default target must select the systems and ceremony manuscript.
- **FR-002** (US1) All five deterministic checks must precede the review panel.
- **FR-003** (US2) An integrity hold must stop processing.
- **FR-004** (US2) A remaining residual must lead to revision or exhaustion of its allowance.

## Success criteria

- **SC-001** (US1) The default paths refer to Paper 2 and a successful reproduction check admits the revision to review.
- **SC-002** (US2) Only a clean review can enter ship from the panel.

## Assumptions and edge cases

The repository contains two manuscript sets. The default target is Paper 2. A completed local review does not certify external acceptance or submit a paper.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

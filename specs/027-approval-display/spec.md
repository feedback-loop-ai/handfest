# 027 · Review the exact terms in a terminal or desktop prompt

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A principal can see the canonical grant, validity and signing identity before making an explicit approval decision.

## User scenarios and testing

### US1 · Review the canonical grant (P1)

As a principal, I want to inspect the actual terms and signing identity before approving.

**Given** a draft matching the configured signer, **when** the daemon prepares the review screen, **then** the review includes the canonical text, identifier, validity, signer and anchor.

### US2 · Decline ambiguous input (P2)

As a principal, I want a cancelled dialog or accidental pasted answer to leave the grant unsigned.

**Given** an empty, interrupted or multiline reply or a cancelled dialog, **when** the prompt classifies the reply, **then** the daemon withholds approval.

## Functional requirements

- **FR-001** (US1) The view must validate the identifier, time bounds and grantor against the canonical terms.
- **FR-002** (US1) The signer must run only after an affirmative prompt decision.
- **FR-003** (US2) Terminal approval must require a single exact lowercase `yes` with a line terminator.
- **FR-004** (US2) Desktop prompts must default to cancellation and reject ambiguous or unsuccessful responses.

## Success criteria

- **SC-001** (US1) The initial review and the resulting signed grant refer to the same canonical mandate ID.
- **SC-002** (US2) Empty input, EOF and extra buffered lines cause zero signing calls.

## Assumptions and edge cases

The review surface relies on the operator’s local terminal or desktop session. A later hardware verification prompt may still decline an approved request.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

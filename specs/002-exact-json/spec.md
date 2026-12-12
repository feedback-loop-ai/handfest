# 002 · Exact JSON values for policy facts

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Preserve the exact numbers supplied to a policy and identify values that cannot be represented by its scalar types.

## User scenarios and testing

### US1 · Keep the original numeric value (P1)

As an integration developer, I want a JSON number to survive parsing so my policy sees the amount the caller supplied.

**Given** an object containing escaped strings and JSON numbers, **when** I parse and serialize its values, **then** the strings decode correctly and the number spellings survive.

### US2 · Reject ambiguous input (P2)

As a policy maintainer, I want malformed facts rejected before mapping so each field has one interpretation.

**Given** an object inside an array repeats a member name, **when** I parse the document, **then** the parser rejects the duplicate.

## Functional requirements

- **FR-001** (US1) The JSON reader must retain number lexemes without binary floating point conversion.
- **FR-002** (US1) Decimal conversion must return an exact representable value or report a range or precision error.
- **FR-003** (US2) The reader must check for duplicate keys at every object depth.
- **FR-004** (US2) Entering a container beyond the configured nesting limit must fail even for empty containers.

## Success criteria

- **SC-001** (US1) The largest tested representable decimal converts exactly and its overflowing neighbor fails.
- **SC-002** (US2) Every duplicate key fixture fails without returning a partial value.

## Assumptions and edge cases

The JSON reader accepts a wider number syntax than individual policy fields. Callers must still choose the appropriate typed conversion.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

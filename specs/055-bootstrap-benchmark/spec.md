# 055 · Verify a first run against a time budget

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Show that a new operator can exercise the entire local approval loop in a fresh directory within a stated time.

## User scenarios and testing

### US1 · Complete the first approval loop (P1)

As an evaluator, I want a repeatable first run that exercises both outcomes of a mandate.

**Given** a built binary and an empty working area, **when** I run the benchmark, **then** setup, formatting, signing, permission, denial and audit finish within budget.

### US2 · Reject an invalid public profile (P2)

As an operator, I want mistakes in the public profile to fail the exercise without exposing its contents.

**Given** a fixture with repeated fields or private material, **when** the exercise checks its generated profile, **then** it stops with a diagnostic that omits the offending value.

## Functional requirements

- **FR-001** (US1) The run must verify stable formatting on the second pass.
- **FR-002** (US1) The benchmark must reject an unexpected decision, failed audit or overrun.
- **FR-003** (US2) Profile validation must reject duplicate and unknown fields.
- **FR-004** (US2) A reported error must omit private fixture values.

## Success criteria

- **SC-001** (US1) The integration run passes all six steps with a 59 second ceiling.
- **SC-002** (US2) All nine malformed profiles are rejected without echoing their test values.

## Assumptions and edge cases

The timer covers local steps with an available binary. Installation time, physical tokens and human response time are outside the measurement.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

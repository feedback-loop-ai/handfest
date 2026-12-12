# Design record · Durable revocation records and enforcement

## Observed decision

`record_revocation_tx` checks the proof and signature text and appends a separately chained entry. `verify_and_load_revocations` reconstructs entries and the snapshot. Evaluation then extends the stored snapshot with caller entries, giving the supplied entry precedence for a repeated ID.

## Inferred rationale

Separate chains allow a withdrawal to be recorded without synthesizing a decision. Audit must therefore verify two histories.

## Alternative and tradeoff

Keeping revocations only in process memory would require a reliable reload after every restart.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

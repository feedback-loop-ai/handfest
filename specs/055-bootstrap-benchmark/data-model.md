# Data model · Verify a first run against a time budget

## State and constraints

- The budget is a positive integer number of seconds with default 60. Equality passes.
- The profile carries public identifiers and a signer hint. Separate private test keys, a signed mandate and a ledger last for this run.

## Observable transitions

- **US1** · Given a built binary and an empty working area, when I run the benchmark, then setup, formatting, signing, permission, denial and audit finish within budget.
- **US2** · Given a fixture with repeated fields or private material, when the exercise checks its generated profile, then it stops with a diagnostic that omits the offending value.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

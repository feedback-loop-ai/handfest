# Design record · Call and amount limits across a chain

## Observed decision

`evaluate_quota` reads usage by mandate ID for each declared limit. It uses checked increment for calls and checked decimal addition for amounts from verified facts. A failing check includes hop context in the denial.

## Inferred rationale

Checking all declared limits against one snapshot prevents splitting authority across descendants at the cost of looking up each ancestor.

## Alternative and tradeoff

Checking only a leaf balance would let multiple children independently spend the same parent budget.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

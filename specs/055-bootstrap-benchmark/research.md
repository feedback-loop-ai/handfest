# Design record · Verify a first run against a time budget

## Observed decision

The script isolates its working area, generates disposable identities and parses the public profile with a strict JSON reader. It checks each CLI outcome before comparing the total milliseconds to the configured ceiling.

## Inferred rationale

Timing a checked sequence makes a fast but incomplete demonstration fail the same exercise.

## Alternative and tradeoff

Timing a single allow decision would miss setup cost, denial handling and audit availability.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

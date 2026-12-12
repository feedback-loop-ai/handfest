# Implementation plan · Classify an existing branch for landing

**Handfest** · Brokkr landing policy and shell classifier · [Repository pin](repos.yaml)

## Technical approach

The classifier checks the merge base against origin/main or main, reads path patterns from the repository definition and compares the diff. The landing table prepends this decision to the inherited story gates. Remediation can still enter implementation.

## Project structure

- [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/bundle.json`](../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/bundle.json)
- [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json`](../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json)
- [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/scripts/classify-seat.sh`](../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/scripts/classify-seat.sh)
- [`.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json`](../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [059 · Deliver a prepared story with independent reviews](../059-story-delivery/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Bring a prepared branch into the shared delivery process without asking a worker to implement it again. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4863e13` · chore: add brokkr agy recipes, adapters, and adapted charters

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

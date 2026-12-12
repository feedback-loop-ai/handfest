# Quickstart · Deliver a prepared story with independent reviews

## Setup

Use the local Brokkr library inspector and compare the composed recipe with the parent policy. This is a read-only inspection, with no worker dispatch.

Run from the root of the [recorded revision](repos.yaml).

```bash
brokkr library recipes show story-codex-heavy
```

## Expected results

- The composed recipe supplies one Sol implementer and the parent’s three review roles.
- All three exceptional transitions resolve to their declared destinations.

The local recipe inspection passed. This confirms composition and policy resolution. The run did not dispatch agents.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`.brokkr/recipes/story-codex-heavy/bundle.json`](../../.brokkr/recipes/story-codex-heavy/bundle.json) | Implementation and checks | `8c38fc6` |
| [`.brokkr/agents/bugfix-review-adversarial-carbon.json`](../../.brokkr/agents/bugfix-review-adversarial-carbon.json) | Configuration | `4863e13` |
| [`.brokkr/agents/bugfix-review-chief-astra.json`](../../.brokkr/agents/bugfix-review-chief-astra.json) | Configuration | `8c38fc6` |
| [`.brokkr/agents/bugfix-review-correctness-sol.json`](../../.brokkr/agents/bugfix-review-correctness-sol.json) | Configuration | `8c38fc6` |
| [`.brokkr/agents/charters/review-adversarial.md`](../../.brokkr/agents/charters/review-adversarial.md) | Reference | `4863e13` |
| [`.brokkr/agents/charters/review-chief.md`](../../.brokkr/agents/charters/review-chief.md) | Reference | `4863e13` |
| [`.brokkr/agents/charters/review-correctness.md`](../../.brokkr/agents/charters/review-correctness.md) | Reference | `4863e13` |
| [`.brokkr/agents/story-implementer-hydrogen.json`](../../.brokkr/agents/story-implementer-hydrogen.json) | Configuration | `4863e13` |
| [`.brokkr/agents/story-implementer-neon.json`](../../.brokkr/agents/story-implementer-neon.json) | Configuration | `4863e13` |
| [`.brokkr/agents/story-implementer-sol.json`](../../.brokkr/agents/story-implementer-sol.json) | Configuration | `8c38fc6` |
| [`.brokkr/recipes/story-astrachief-hydrogen-advcarbon-v2h-keep/bundle.json`](../../.brokkr/recipes/story-astrachief-hydrogen-advcarbon-v2h-keep/bundle.json) | Configuration | `8c38fc6` |
| [`.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/bundle.json`](../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/bundle.json) | Configuration | `8c38fc6` |
| [`.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json`](../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json) | Implementation and checks | `4863e13` |
| [`.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/scripts/ship-seat.sh`](../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/scripts/ship-seat.sh) | Implementation | `4863e13` |
| [`.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/scripts/verify-seat.sh`](../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/scripts/verify-seat.sh) | Implementation | `4863e13` |
| [`.brokkr/adapters/codex.json`](../../.brokkr/adapters/codex.json) | Configuration | `8c38fc6` |

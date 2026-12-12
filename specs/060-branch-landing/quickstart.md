# Quickstart · Classify an existing branch for landing

## Setup

Inspect the composed landing policy with Brokkr. To examine classification separately, use an isolated fixture repository and a temporary result file.

Run from the root of the [recorded revision](repos.yaml).

```bash
brokkr library recipes show landing-story-astrachief-advcarbon-v2h-keep
```

## Expected results

- The docs result enters review without an initial implementation or build.
- A checkout without the class file follows the code transition to verify.

The local recipe inspection passed. This confirms composition and policy resolution. The run did not dispatch agents.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/bundle.json`](../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/bundle.json) | Configuration | `8c38fc6` |
| [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json`](../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json) | Implementation and checks | `4863e13` |
| [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/scripts/classify-seat.sh`](../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/scripts/classify-seat.sh) | Implementation and checks | `4863e13` |
| [`.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json`](../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json) | Configuration | `4863e13` |

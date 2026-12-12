# Handfest tasks · Classify an existing branch for landing

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Recognize documentation-only work

- [X] T001 [US1] Recognize documentation-only work in [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/bundle.json`](../../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/bundle.json) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json`](../../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json) with `CLASSIFY-DOCS`.

## US2 · Verify uncertain changes

- [X] T003 [US2] Verify uncertain changes in [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json`](../../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json`](../../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json) with `CLASSIFY-CODE`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

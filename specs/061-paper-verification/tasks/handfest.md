# Handfest tasks · Review manuscript evidence through publication gates

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Check one selected manuscript

- [X] T001 [US1] Check one selected manuscript in [`.brokkr/recipes/arxiv-paper-verify/bundle.json`](../../../.brokkr/recipes/arxiv-paper-verify/bundle.json) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`.brokkr/recipes/arxiv-paper-verify/paper-target.env`](../../../.brokkr/recipes/arxiv-paper-verify/paper-target.env) with `PAPER_TEX`.

## US2 · Require a clean panel result

- [X] T003 [US2] Require a clean panel result in [`.brokkr/recipes/arxiv-paper-verify/policy.json`](../../../.brokkr/recipes/arxiv-paper-verify/policy.json) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`.brokkr/recipes/arxiv-paper-verify/policy.json`](../../../.brokkr/recipes/arxiv-paper-verify/policy.json) with `REVIEW-INTEGRITY-HOLD`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

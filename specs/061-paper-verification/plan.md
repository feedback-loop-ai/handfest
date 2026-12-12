# Implementation plan · Review manuscript evidence through publication gates

**Handfest** · Brokkr publication workflow and manuscript inputs · [Repository pin](repos.yaml)

## Technical approach

The recipe binds a reviser, five scripts, review roles covering proofs, code, citations and submission quality, and a chief. Four models per discipline yield sixteen review envelopes. The policy routes residuals back through revision and all five checks until its limit.

## Project structure

- [`.brokkr/recipes/arxiv-paper-verify/bundle.json`](../../.brokkr/recipes/arxiv-paper-verify/bundle.json)
- [`.brokkr/agents/paper-review-arxiv-astra.json`](../../.brokkr/agents/paper-review-arxiv-astra.json)
- [`.brokkr/agents/paper-review-arxiv-fable.json`](../../.brokkr/agents/paper-review-arxiv-fable.json)
- [`.brokkr/agents/paper-review-arxiv-neon.json`](../../.brokkr/agents/paper-review-arxiv-neon.json)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [056 · Reproduce the systems latency measurements](../056-latency-report/spec.md)
- [059 · Deliver a prepared story with independent reviews](../059-story-delivery/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give authors a repeatable route to check a manuscript, its citations and supporting evidence before local close-out. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`dbda42e` · docs(paper2): add Paper 2

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

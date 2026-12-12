# Implementation plan · Deliver a prepared story with independent reviews

**Handfest** · Brokkr story recipes and review agents · [Repository pin](repos.yaml)

## Technical approach

The Neon parent supplies the ordinary implement → verify → review → ship path. Hydrogen and Codex-heavy specialize implementation. The verifier checks locked tests, Clippy and formatting. Separate correctness and adversarial reviews feed the chief. Documentation-only fixes can go back to review directly.

## Project structure

- [`.brokkr/recipes/story-codex-heavy/bundle.json`](../../.brokkr/recipes/story-codex-heavy/bundle.json)
- [`.brokkr/agents/bugfix-review-adversarial-carbon.json`](../../.brokkr/agents/bugfix-review-adversarial-carbon.json)
- [`.brokkr/agents/bugfix-review-chief-astra.json`](../../.brokkr/agents/bugfix-review-chief-astra.json)
- [`.brokkr/agents/bugfix-review-correctness-sol.json`](../../.brokkr/agents/bugfix-review-correctness-sol.json)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [057 · Check the locked workspace and embedded core](../057-workspace-checks/spec.md)
- [058 · Frame and deliver a task through the starter bundle](../058-task-intake/spec.md)
- [060 · Classify an existing branch for landing](../060-branch-landing/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Let an operator switch the implementation model while preserving verification and independent review for a prepared story. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`8c38fc6` · feat(brokkr): add a Codex-heavy Handfest story recipe and map Astra to 6.3

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

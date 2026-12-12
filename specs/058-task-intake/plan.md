# Implementation plan · Frame and deliver a task through the starter bundle

**Handfest** · Brokkr starter bundle · [Repository pin](repos.yaml)

## Technical approach

The bundle resolves roles through agent definitions and adapters. Intake writes the brief under the ignored state tree. Implementation feeds locked workspace tests and Clippy. The reviewer can require verification after fixes. The shipping rules recheck drift and working tree state.

## Project structure

- [`.brokkr/bundle.json`](../../.brokkr/bundle.json)
- [`.brokkr/policy.json`](../../.brokkr/policy.json)
- [`.brokkr/realms.json`](../../.brokkr/realms.json)
- [`.brokkr/.gitignore`](../../.brokkr/.gitignore)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [057 · Check the locked workspace and embedded core](../057-workspace-checks/spec.md)
- [059 · Deliver a prepared story with independent reviews](../059-story-delivery/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Take a feature description through a recorded framing step, implementation, automated verification and protected review. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`ccf25d5` · chore: initialize .brokkr delivery bundle for handfest

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

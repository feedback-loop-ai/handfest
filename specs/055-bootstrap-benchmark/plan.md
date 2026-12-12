# Implementation plan · Verify a first run against a time budget

**Handfest** · Bash, Python and the local CLI · [Repository pin](repos.yaml)

## Technical approach

The script isolates its working area, generates disposable identities and parses the public profile with a strict JSON reader. It checks each CLI outcome before comparing the total milliseconds to the configured ceiling.

## Project structure

- [`scripts/bootstrap-bench.sh`](../../scripts/bootstrap-bench.sh)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [025 · Initialize a Handfest profile and identify principals](../025-profile-bootstrap/spec.md)
- [029 · Prepare and sign canonical terms from the CLI](../029-sign-mandate/spec.md)
- [031 · Evaluate a direct action or mapped tool call](../031-request-check/spec.md)
- [033 · Audit retained history from the CLI](../033-audit-cli/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Show that a new operator can exercise the entire local approval loop in a fresh directory within a stated time. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`1208316` · feat(packaging,scripts): 60-second bootstrap, guardrailed installer, and native Linux/macOS packaging

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

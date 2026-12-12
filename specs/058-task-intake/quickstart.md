# Quickstart · Frame and deliver a task through the starter bundle

## Setup

With Brokkr installed, compile the starter and inspect its transition table. Compilation leaves agents idle and does not exercise a live task.

Run from the root of the [recorded revision](repos.yaml).

```bash
brokkr library compile --bundle .brokkr
```

## Expected results

- The charter names one run-local file per slug and the intake rule enters implementation.
- Both terminal rules lead to stop and only review can admit work to shipping.

The local recipe inspection passed. This confirms composition and policy resolution. The run did not dispatch agents.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`.brokkr/bundle.json`](../../.brokkr/bundle.json) | Configuration | `ccf25d5` |
| [`.brokkr/policy.json`](../../.brokkr/policy.json) | Implementation and checks | `ccf25d5` |
| [`.brokkr/realms.json`](../../.brokkr/realms.json) | Configuration | `f4d4bf3` |
| [`.brokkr/.gitignore`](../../.brokkr/.gitignore) | Implementation | `ccf25d5` |
| [`.brokkr/adapters/agy.json`](../../.brokkr/adapters/agy.json) | Configuration | `4863e13` |
| [`.brokkr/adapters/claude.json`](../../.brokkr/adapters/claude.json) | Configuration | `4863e13` |
| [`.brokkr/adapters/codex.json`](../../.brokkr/adapters/codex.json) | Configuration | `8c38fc6` |
| [`.brokkr/adapters/dsh.json`](../../.brokkr/adapters/dsh.json) | Configuration | `d1969f8` |
| [`.brokkr/adapters/exec.json`](../../.brokkr/adapters/exec.json) | Configuration | `ccf25d5` |
| [`.brokkr/agents/README.md`](../../.brokkr/agents/README.md) | Reference | `ccf25d5` |
| [`.brokkr/agents/charters/implementer.md`](../../.brokkr/agents/charters/implementer.md) | Reference | `4863e13` |
| [`.brokkr/agents/charters/intake.md`](../../.brokkr/agents/charters/intake.md) | Implementation and checks | `ccf25d5` |
| [`.brokkr/agents/charters/reviewer.md`](../../.brokkr/agents/charters/reviewer.md) | Reference | `ccf25d5` |
| [`.brokkr/agents/implementer.json`](../../.brokkr/agents/implementer.json) | Configuration | `ccf25d5` |
| [`.brokkr/agents/intake.json`](../../.brokkr/agents/intake.json) | Configuration | `ccf25d5` |
| [`.brokkr/agents/reviewer.json`](../../.brokkr/agents/reviewer.json) | Configuration | `ccf25d5` |
| [`.brokkr/scripts/ship-seat.sh`](../../.brokkr/scripts/ship-seat.sh) | Implementation | `ccf25d5` |
| [`.brokkr/scripts/verify-seat.sh`](../../.brokkr/scripts/verify-seat.sh) | Implementation | `ccf25d5` |

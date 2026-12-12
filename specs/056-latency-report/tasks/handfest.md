# Handfest tasks · Reproduce the systems latency measurements

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Reproduce the component measurements

- [X] T001 [US1] Reproduce the component measurements in [`scripts/run-paper2-benchmarks.sh`](../../../scripts/run-paper2-benchmarks.sh) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`scripts/run-paper2-benchmarks.sh`](../../../scripts/run-paper2-benchmarks.sh) with `git_rev`.

## US2 · Compare enforcement with baselines

- [X] T003 [US2] Compare enforcement with baselines in [`scripts/run-paper2-benchmarks.sh`](../../../scripts/run-paper2-benchmarks.sh) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`scripts/run-paper2-benchmarks.sh`](../../../scripts/run-paper2-benchmarks.sh) with `measure_ms`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

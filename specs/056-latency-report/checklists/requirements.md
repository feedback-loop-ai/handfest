# Requirements checklist · Reproduce the systems latency measurements

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Report fields and measurement code below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Reproduce the component measurements

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The pinned harness emits 20 component entries and a Git revision.

- [`git_rev`](../../../scripts/run-paper2-benchmarks.sh#L224)
- [`microbenchmarks_us`](../../../scripts/run-paper2-benchmarks.sh#L238)

## US2 · Compare enforcement with baselines

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The report has five end-to-end series in milliseconds and a separate bootstrap total.

- [`measure_ms`](../../../scripts/run-paper2-benchmarks.sh#L47)
- [`pep_end_to_end_ms`](../../../scripts/run-paper2-benchmarks.sh#L239)
- [`bootstrap_bench_total_ms`](../../../scripts/run-paper2-benchmarks.sh#L240)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.

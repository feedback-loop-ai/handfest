# Implementation plan · Reproduce the systems latency measurements

**Handfest** · Rust release example, Bash and Python · [Repository pin](repos.yaml)

## Technical approach

The runner builds release binaries and the Rust example, then combines its JSON with the timed bootstrap and a Python driver. The latter warms up each case before measuring repeated child processes or a persistent local HTTP proxy.

## Project structure

- [`scripts/run-paper2-benchmarks.sh`](../../scripts/run-paper2-benchmarks.sh)
- [`crates/handfest-cli/examples/paper2_bench.rs`](../../crates/handfest-cli/examples/paper2_bench.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [037 · Run a permitted process with a controlled environment](../037-process-execution/spec.md)
- [040 · Authorize and forward an HTTP request](../040-http-forwarding/spec.md)
- [055 · Verify a first run against a time budget](../055-bootstrap-benchmark/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give researchers a single machine-readable report with comparable local operation, enforcement and bootstrap timings. |
| 6 · Size | PASS · The Rust example meets the file length guideline. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`33e9605` · feat(bench): add reproducible Paper 2 microbenchmark and end-to-end PEP benchmark harness

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

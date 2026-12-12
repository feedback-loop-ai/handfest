# Quickstart · Reproduce the systems latency measurements

## Setup

Use Linux with a Rust release toolchain, Bash, Python 3, Git, /bin/true and permission to bind a local loopback port. The harness creates disposable fixtures.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash scripts/run-paper2-benchmarks.sh
```

## Expected results

- The pinned harness emits 20 component entries and a Git revision.
- The report has five end-to-end series in milliseconds and a separate bootstrap total.

The selected local command passed. The report contained 20 component entries, five end-to-end series and the bootstrap total.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`scripts/run-paper2-benchmarks.sh`](../../scripts/run-paper2-benchmarks.sh) | Implementation and checks | `33e9605` |
| [`crates/handfest-cli/examples/paper2_bench.rs`](../../crates/handfest-cli/examples/paper2_bench.rs) | Implementation | `33e9605` |
| [`docs/paper2/README.md`](../../docs/paper2/README.md) | Reference | `dbda42e` |

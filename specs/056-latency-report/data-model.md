# Data model · Reproduce the systems latency measurements

## State and constraints

- The environment block records the checkout revision and host attributes. A sample series belongs to a named operation.
- The result combines `microbenchmarks_us`, `pep_end_to_end_ms` and `bootstrap_bench_total_ms`. A process baseline and direct HTTP baseline keep comparisons local.

## Observable transitions

- **US1** · Given a checkout with the Rust dependencies available, when I run the release harness, then component results carry microsecond units and revision metadata.
- **US2** · Given local test identities and a loopback service, when I collect the end-to-end results, then I can compare direct and mediated operations and read the first-run time.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

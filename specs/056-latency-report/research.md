# Design record · Reproduce the systems latency measurements

## Observed decision

The runner builds release binaries and the Rust example, then combines its JSON with the timed bootstrap and a Python driver. The latter warms up each case before measuring repeated child processes or a persistent local HTTP proxy.

## Inferred rationale

A single run shares the build across cases and attaches the same environment to each group, while keeping loopback and command overhead visible.

## Alternative and tradeoff

Combining process time with microsecond timings into one average would obscure the difference between startup and steady-state work.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

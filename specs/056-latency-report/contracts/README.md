# Contract · Reproduce the systems latency measurements

## Inputs, outputs and failures

`bash scripts/run-paper2-benchmarks.sh [--out FILE]` produces JSON on standard output or at the selected path. A failed prerequisite aborts the run. The report accompanies Paper 2.

## Examples

- **Reproduce the component measurements** · Given a checkout with the Rust dependencies available, when I run the release harness, then component results carry microsecond units and revision metadata.
- **Compare enforcement with baselines** · Given local test identities and a loopback service, when I collect the end-to-end results, then I can compare direct and mediated operations and read the first-run time.

## Compatibility

The runner consumes the existing bootstrap TOTAL output and adds a separate research schema. Preserve units and series names when comparing historical reports.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

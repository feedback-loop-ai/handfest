# Contract · Verify a first run against a time budget

## Inputs, outputs and failures

Run `bash scripts/bootstrap-bench.sh` with `HANDFEST_BIN` set to the executable if needed. The report contains a TOTAL line and a success or failure result. An invalid budget fails before the timed exercise.

## Examples

- **Complete the first approval loop** · Given a built binary and an empty working area, when I run the benchmark, then setup, formatting, signing, permission, denial and audit finish within budget.
- **Reject an invalid public profile** · Given a fixture with repeated fields or private material, when the exercise checks its generated profile, then it stops with a diagnostic that omits the offending value.

## Compatibility

The timed run wraps the existing CLI. Keep the report line stable for the research harness that reads the duration.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

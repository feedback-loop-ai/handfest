# Contract · Check the locked workspace and embedded core

## Inputs, outputs and failures

The CI workflow runs on pull requests and pushes to main. `cargo test --workspace --locked` exercises the default workspace configuration. Run the separate commands in the workflow to reproduce the remaining gates.

## Examples

- **Preserve a portable core** · Given a change to the workspace, when continuous integration checks the core, then the core builds with default features disabled for both host and embedded targets.
- **Reject inconsistent changes** · Given a pull request or push to the main branch, when the workspace job runs, then formatting, lints, tests and integration checks must succeed.

## Compatibility

The shared checks include plugin tests alongside the core and workspace jobs. Extending a feature list does not implicitly opt CI into every feature.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

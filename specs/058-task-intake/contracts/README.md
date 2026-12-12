# Contract · Frame and deliver a task through the starter bundle

## Inputs, outputs and failures

`.brokkr/bundle.json` binds intake, implement, verify, review and ship. The start result is `resolved`. The two-step close uses `ready` and `shipped`. A changed revision returns to review and a dirty tree stops.

## Examples

- **Capture the intended change** · Given the default bundle and a feature description, when the intake worker resolves the task, then the implementation worker can read the brief.
- **Require a reviewed change** · Given an implementation submitted for verification, when a required check fails or the reviewer issues a security hold, then delivery stops.

## Compatibility

The starter remains separately selectable. Story recipes accept a supplied description directly and have different retry and residual rules.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

# Contract · Prepare a reviewable downstream channel update

## Inputs, outputs and failures

`packaging/open-channel-pr.sh` accepts repository and change arguments and the option `--token-env`. A local staging or remote operation failure produces a nonzero result. The offline exercise uses the packaging suite only.

## Examples

- **Target the selected channel** · Given a repository, branch and channel file, when the proposal is prepared, then the change is scoped to the selected destination.
- **Retry after interruption** · Given an open request for the selected base and head, when the job retries, then the matching request is reused while unrelated requests remain untouched.

## Compatibility

The change leaves the parent repository untouched. The downstream project retains its ordinary review and merge process.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

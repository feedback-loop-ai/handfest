# Contract · Classify an existing branch for landing

## Inputs, outputs and failures

The landing bundle starts at `classify`. Its script takes a prompt file containing the absolute result path. `docs` goes to review and `code` to verify. Both routes converge on the shared close-out rules.

## Examples

- **Recognize documentation-only work** · Given a usable base, a class definition and a nonempty diff entirely in that class, when the classifier evaluates the paths, then the branch enters protected review.
- **Verify uncertain changes** · Given the base or class is missing, the diff is empty or some path falls outside the class, when the branch enters landing, then verification precedes review.

## Compatibility

This recipe changes the entry step for an existing branch. It inherits the ordinary story policy for subsequent work, including any repairs.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

# Data model · Classify an existing branch for landing

## State and constraints

- Inputs are a branch head, a base, changed paths and the optional docs path list in `.github/delivery-classes.json`. An empty change set cannot qualify.
- The result JSON carries docs or code and a note. Failure to locate the prompt or result destination is a driver error.

## Observable transitions

- **US1** · Given a usable base, a class definition and a nonempty diff entirely in that class, when the classifier evaluates the paths, then the branch enters protected review.
- **US2** · Given the base or class is missing, the diff is empty or some path falls outside the class, when the branch enters landing, then verification precedes review.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

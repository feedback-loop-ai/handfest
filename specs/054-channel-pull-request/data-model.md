# Data model · Prepare a reviewable downstream channel update

## State and constraints

- A channel update binds source file, destination path, repository, branch and title. Authentication is configured by the name of an environment variable.
- A lookup can return a matching open proposal, a closed proposal or no match. A fork with the same branch name has a different identity.

## Observable transitions

- **US1** · Given a repository, branch and channel file, when the proposal is prepared, then the change is scoped to the selected destination.
- **US2** · Given an open request for the selected base and head, when the job retries, then the matching request is reused while unrelated requests remain untouched.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

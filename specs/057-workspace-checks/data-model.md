# Data model · Check the locked workspace and embedded core

## State and constraints

- The workspace manifest supplies shared package settings and dependency bounds. Cargo.lock fixes concrete versions and checksums.
- The CI job has one ordered list of steps per event. The dependency policy file records review constraints independently of the commands in that job.

## Observable transitions

- **US1** · Given a change to the workspace, when continuous integration checks the core, then the core builds with default features disabled for both host and embedded targets.
- **US2** · Given a pull request or push to the main branch, when the workspace job runs, then formatting, lints, tests and integration checks must succeed.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

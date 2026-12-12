# Data model · Frame and deliver a task through the starter bundle

## State and constraints

- A task slug identifies a Markdown brief in `.brokkr/state/tasks/`. Its location travels in the intake result.
- Results select a transition in the phase table. A security residual or one above medium stops. Eligible residuals proceed flagged. The terminal outcomes are done and stop.

## Observable transitions

- **US1** · Given the default bundle and a feature description, when the intake worker resolves the task, then the implementation worker can read the brief.
- **US2** · Given an implementation submitted for verification, when a required check fails or the reviewer issues a security hold, then delivery stops.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

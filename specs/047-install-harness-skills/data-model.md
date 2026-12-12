# Data model · Install the review skills and local templates

## State and constraints

- The target root is an absolute directory selected by flag, environment or home default. Relative overrides are resolved from the working directory.
- The executable hook uses mode 0755. Skills and localized examples use 0644. The live policy is seeded only on first install.

## Observable transitions

- **US1** · Given a new absolute configuration directory, when I install the integration files, then each template refers to the same selected location.
- **US2** · Given an edited policy and a path containing punctuation, when I run the installer again, then the active policy survives and the example is refreshed.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

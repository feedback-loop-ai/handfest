# Design record · Check the locked workspace and embedded core

## Observed decision

The workflow installs Rust 1.98.0, formatting and lint components and the Thumb target on Ubuntu. It runs separate core checks before workspace linting, testing and hook checks. The manifest and lockfile describe the shared build graph.

## Inferred rationale

Separate reduced-feature and workspace builds expose accidental dependencies on host facilities that a full workspace build could hide.

## Alternative and tradeoff

Only testing the feature union would omit the constrained target and its separate build requirements.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

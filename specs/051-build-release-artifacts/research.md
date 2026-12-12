# Design record · Build and attest versioned distribution artifacts

## Observed decision

The tag workflow verifies the version, runs formatting, Clippy, tests, hooks and packaging checks, then builds locked all-feature binaries in a platform matrix. Linux jobs feed the existing files to pinned nFPM. Attestation, checksum aggregation and publication follow the build.

## Inferred rationale

Reusing build outputs reduces variation between package formats and makes a checksum traceable to a single build.

## Alternative and tradeoff

Compiling separately in each package builder would require independent provenance and reproducibility checks.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

# 014 · OpenTimestamps checkpoint adapter

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Allow an operator to stamp and verify a ledger checkpoint with OpenTimestamps while keeping individual ledger records local.

## User scenarios and testing

### US1 · Stamp a digest (P1)

As an operator, I want only a checkpoint digest sent for stamping so the witness receives no individual decision fields.

**Given** a valid checkpoint and a runner that returns a well-formed proof file, **when** I invoke the OpenTimestamps witness, **then** the runner receives a file containing the 32-byte checkpoint digest.

### US2 · Reject unusable evidence (P2)

As an auditor, I want a malformed proof or failed verification command reported so I cannot accept unverifiable evidence.

**Given** proof bytes with a truncated header or unusable payload, **when** I ask to verify the checkpoint, **then** validation or command execution returns an error.

## Functional requirements

- **FR-001** (US1) Stamping must supply only the digest file and an empty standard input to the configured program.
- **FR-002** (US1) The adapter must package the returned proof as standard base64 with its digest, witness kind and anchoring time and clean up temporary files.
- **FR-003** (US2) The adapter must reject a mismatched kind or digest, invalid base64 and proof data outside the accepted format and length bounds.
- **FR-004** (US2) A missing proof file or unsuccessful external command must surface as a witness error.

## Success criteria

- **SC-001** (US1) The fixture observes exactly 32 digest bytes and no remaining temporary directory.
- **SC-002** (US2) Every malformed proof and command failure fixture returns an error.

## Assumptions and edge cases

Proof verification relies on the configured external program and its exit status. The adapter's local timestamp records when the proof was collected.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

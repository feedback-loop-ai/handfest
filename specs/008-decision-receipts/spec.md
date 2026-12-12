# 008 · Reproducible hashes for decision receipts

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give auditors a reproducible fingerprint for each permit or denial and its position in the decision history.

## User scenarios and testing

### US1 · Reproduce a decision hash (P1)

As an auditor, I want to recompute the receipt digest so I can check the recorded decision against its fields.

**Given** the same ordered grants, actor, formatted operation, time, verdict and predecessor, **when** I recompute the digest, **then** the resulting bytes match the recorded hash.

### US2 · Record a refusal before evaluation (P2)

As an adapter developer, I want early refusals to use the same receipt format so they can be audited in sequence.

**Given** a mapping refusal with unusual characters in its request fields, **when** I build a denial receipt, **then** the escaped fields and digest agree with the common receipt encoder.

## Functional requirements

- **FR-001** (US1) The hash must include the ordered chain and the presence and value of its predecessor.
- **FR-002** (US1) The encoding must distinguish permits from denials and include the denial reason.
- **FR-003** (US2) The denial builder must apply the same field formatting and hash as the authorization path.
- **FR-004** (US2) A timestamp outside the supported UTC range must fail the denial builder.

## Success criteria

- **SC-001** (US1) Replay of the reference chain reproduces its exact expected digest.
- **SC-002** (US2) Equivalent refusal inputs produce byte-identical hashes across both paths.

## Assumptions and edge cases

A receipt omits raw facts, amount deltas and detached signatures. Authenticating a complete history requires an independently trusted reference.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

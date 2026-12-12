# 004 · Authorization of a concrete action

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give the enforcement point a reproducible decision for one actor attempting one operation through a delegation chain.

## User scenarios and testing

### US1 · Check the requested operation (P1)

As an enforcement point, I want all grants checked so a leaf can exercise only their common authority.

**Given** a verified chain whose leaf names the caller and whose terms cover the request, **when** I submit the request with its facts and current usage, **then** the decision and its receipt both indicate permission.

### US2 · Enforce proof bounds (P2)

As a grantor, I want an expired or mismatched proof rejected so a grant cannot be exercised outside its validity.

**Given** a validly formed chain with a proof whose end time has arrived, **when** I ask for runtime verification, **then** the proof window check fails.

## Functional requirements

- **FR-001** (US1) The gate must require an allowed concrete action and a matching resource at every hop.
- **FR-002** (US1) Every required predicate must hold with appropriately typed facts and `context.time` must use the supplied decision time.
- **FR-003** (US2) The gate must validate the anchor identifier and require `valid_from <= now < valid_until`.
- **FR-004** (US2) The gate must check proof signer and actor kind against the grantor, verify each delegation and bind the request actor to the final grantee.

## Success criteria

- **SC-001** (US1) A request that satisfies every hop receives a permit and a failing hop causes denial.
- **SC-002** (US2) Each invalid proof or broken delegation fixture produces a refusal even for an otherwise covered operation.

## Assumptions and edge cases

The host supplies trusted time, facts and cryptographically verified proofs. Root trust and any minimum assurance policy belong to the host.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

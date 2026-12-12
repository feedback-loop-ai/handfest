# 022 · Verify WebAuthn P-256 approvals offline

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A recipient can check that an authenticator verified a user for the specific statement under the expected WebAuthn origin.

## User scenarios and testing

### US1 · Bind the assertion to its statement (P1)

As a verifier, I want an approval to apply only to the exact grant or withdrawal the user saw.

**Given** a valid assertion over one grant, **when** the recipient verifies that grant and then changes the signed terms, **then** only the original statement verifies.

### US2 · Enforce the intended origin (P2)

As a deployment operator, I want my pinned verifier to accept only a verified user at the configured origin.

**Given** an assertion for a different origin or missing a required flag, **when** the configured verifier checks it, **then** verification refuses the assertion.

## Functional requirements

- **FR-001** (US1) Verification must reconstruct the challenge from the statement and its operation-specific prefix.
- **FR-002** (US1) Grant and withdrawal challenges must use distinct domains.
- **FR-003** (US2) Pinned verification must require both the configured relying party and origin.
- **FR-004** (US2) The signed authenticator data must indicate user presence and user verification.

## Success criteria

- **SC-001** (US1) Changing the terms or operation invalidates the assertion.
- **SC-002** (US2) Every accepted assertion satisfies both flag checks and the active origin policy.

## Assumptions and edge cases

The signed user-verification flag reports a successful check. Its meaning depends on authenticator or helper policy and cannot establish the biometric method. Deployments requiring a specific relying party must configure a pinned verifier.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

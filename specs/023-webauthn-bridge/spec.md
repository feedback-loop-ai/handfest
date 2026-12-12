# 023 · Request approval through a platform authenticator

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A principal can approve a grant or withdrawal using the configured macOS or Windows platform helper.

## User scenarios and testing

### US1 · Request a verified approval (P1)

As a principal, I want to select my platform credential by file and approve the statement with the system prompt.

**Given** a supported host and a configured credential, **when** the helper returns a valid assertion for the requested challenge, **then** the caller receives a statement that verifies through the normal registry.

### US2 · Respect a cancelled prompt (P2)

As a principal, I want cancellation or an unavailable device to end the request cleanly.

**Given** a helper cancellation, an unavailable platform or an inconsistent assertion, **when** the bridge handles the response, **then** the caller receives a refusal and no signed grant.

## Functional requirements

- **FR-001** (US1) The bridge must request user verification for the selected credential and challenge.
- **FR-002** (US1) The signer must normalize high-S results and verify the full assertion before releasing it.
- **FR-003** (US2) The bridge must report cancellation and unavailable verification as distinct failures.
- **FR-004** (US2) An incompatible host or mismatched response must prevent signing.

## Success criteria

- **SC-001** (US1) A valid helper response produces an independently verifiable low-S proof.
- **SC-002** (US2) No unsupported platform or invalid helper response yields a signed statement.

## Assumptions and edge cases

The deployment supplies an enrolled credential and a compatible external helper. For raw Secure Enclave keys the helper constructs the verification flags and the key’s access-control policy governs biometrics. Simulated helper tests cover the protocol and its validation. Physical-device behavior requires separate confirmation.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

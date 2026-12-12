# 020 · Issue grants with an OpenPGP signing key

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A principal can use a GnuPG-managed Ed25519 signing key while recipients verify a detached signature locally.

## User scenarios and testing

### US1 · Use a signing subkey (P1)

As a principal, I want my selected OpenPGP key to identify the grantor even if it is a subkey.

**Given** an exported certificate containing the chosen signing key, **when** the operator issues a grant and delegates to a local identity, **then** both signatures verify and the chain can authorize the request.

### US2 · Refuse an unsupported certificate or packet (P2)

As a recipient, I want unsupported or altered OpenPGP material to be rejected.

**Given** an unsupported selected key or a changed detached signature, **when** the adapter extracts the identity or verifies the statement, **then** the adapter returns an error.

## Functional requirements

- **FR-001** (US1) Key extraction must match the requested primary key or subkey.
- **FR-002** (US1) The registry must support a grant and withdrawal issued with the selected Ed25519 identity.
- **FR-003** (US2) A matched key must be a supported Ed25519 point.
- **FR-004** (US2) A detached packet must authenticate the complete Handfest signing payload.

## Success criteria

- **SC-001** (US1) An OpenPGP grant can serve as the first step of a mixed two-step authorization.
- **SC-002** (US2) Neither a different key type nor a changed packet yields an accepted proof.

## Assumptions and edge cases

This adapter verifies the signing key and statement. Certificate trust, card touch policy and the choice of trusted grantors remain operator decisions.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

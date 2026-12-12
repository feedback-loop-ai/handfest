# 017 · Approve grants through OpenSSH Ed25519 security keys

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A principal using an OpenSSH Ed25519 security key can issue a mandate with verifiable user presence.

## User scenarios and testing

### US1 · Recognize an OpenSSH identity (P1)

As a principal, I want to reuse my enrolled public key so I can delegate using my existing OpenSSH tooling.

**Given** a supported security-key public entry with a comment, **when** the operator selects its public file, **then** the derived identity corresponds to the enrolled public key.

### US2 · Require evidence of presence (P2)

As a recipient, I want evidence that someone interacted with the security key for the approved terms.

**Given** a response with missing user presence or an unrelated namespace, **when** the response is checked, **then** the verifier rejects it.

## Functional requirements

- **FR-001** (US1) The importer must extract the enrolled public key and application independently of the trailing comment.
- **FR-002** (US1) The signer must support a public file and its companion signing handle.
- **FR-003** (US2) A proof must include signed user presence.
- **FR-004** (US2) The signer must validate returned signatures against the expected public key and application before release.

## Success criteria

- **SC-001** (US1) Both supported path forms select the same public identity.
- **SC-002** (US2) A response missing presence yields zero verified grants.

## Assumptions and edge cases

The verifier requires the authenticator’s user-presence flag. The signer also compares the application with the configured public key.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

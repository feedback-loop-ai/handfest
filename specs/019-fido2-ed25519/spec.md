# 019 · Approve grants with a FIDO2 Ed25519 credential

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A principal can approve terms with an enrolled FIDO2 credential and pass the resulting assertion to an offline verifier.

## User scenarios and testing

### US1 · Choose a device (P1)

As an operator, I want to select a device explicitly or have the signer find my single connected device.

**Given** a public credential file and a single discovered device, **when** the operator requests a signature, **then** the signer uses that device and emits a verifiable grant.

### US2 · Check the relying party (P2)

As a recipient, I want the assertion to match the declared relying party and show user interaction.

**Given** an assertion carrying a different relying-party hash or missing presence, **when** the verifier checks the envelope, **then** the proof is refused.

## Functional requirements

- **FR-001** (US1) An explicit device must take precedence over discovery.
- **FR-002** (US1) Automatic selection must require exactly one discovered device.
- **FR-003** (US2) The verifier must compare the signed relying-party hash with the hash of the supplied identifier.
- **FR-004** (US2) The signer and verifier must require the signed user-presence flag.

## Success criteria

- **SC-001** (US1) Ambiguous discovery yields no signed grant.
- **SC-002** (US2) Only an assertion with matching party, presence and signature can reach chain authorization.

## Assumptions and edge cases

Enrollment happens outside the adapter. This profile requires user presence. User verification and attestation remain outside its proof requirements.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

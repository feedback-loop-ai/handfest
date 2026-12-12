# 024 · Create a local identity or resolve its public identifier

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A principal can provision a local identity or share the public identifier of an existing signing method.

## User scenarios and testing

### US1 · Create a private local identity (P1)

As a principal, I want a local key file whose public identifier I can share.

**Given** a local output destination, **when** the operator generates a software identity into that file, **then** the command prints its public identifier and restricts access to the file.

### US2 · Select one identity (P2)

As a grant author, I want an unambiguous identifier for a supported signing source.

**Given** a selected local key or device description, **when** the operator requests its public identifier, **then** the result identifies the scheme and key, and conflicting selections fail.

## Functional requirements

- **FR-001** (US1) File output must protect the private material on Unix.
- **FR-002** (US1) Replacing an existing readable file must restore owner-only permissions.
- **FR-003** (US2) The command must resolve the public identifier for each supported source.
- **FR-004** (US2) Conflicting selections must fail before producing an identifier.

## Success criteria

- **SC-001** (US1) The resulting file has mode 0600 and the printed identifier is usable in a grant.
- **SC-002** (US2) The two platform-authenticator aliases produce the same identifier and a conflicting selection fails.

## Assumptions and edge cases

Identifier resolution describes the selected signer. Possession, consent and validity of a signed grant are checked separately.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

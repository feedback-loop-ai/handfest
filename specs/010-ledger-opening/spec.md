# 010 · SQLite ledger creation, access modes and schema checks

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Let operators distinguish provisioning, use of an initialized ledger and inspection of an existing database.

## User scenarios and testing

### US1 · Require an initialized ledger (P1)

As an enforcement point, I want a missing or empty ledger to stop startup so an incorrect path cannot silently reset usage.

**Given** an absent path or an empty SQLite schema, **when** I open it in existing-only mode, **then** I get an error without a newly initialized ledger.

### US2 · Inspect a ledger without side effects (P2)

As an auditor, I want read-only inspection to preserve the database files and active writers' locks.

**Given** an existing database in WAL format or with a truncated header, **when** I request a read-only handle, **then** access fails without creating journal sidecars.

## Functional requirements

- **FR-001** (US1) Existing-only access must require a writable file and verify the existing schema before use.
- **FR-002** (US1) Creating a new schema must make its objects visible together and roll back partial initialization on failure.
- **FR-003** (US2) Read-only access must check the SQLite header and reject WAL state or an unresolved hot rollback journal.
- **FR-004** (US2) On Unix the file probes must preserve live in-process SQLite locks when multiple paths identify the same file.

## Success criteria

- **SC-001** (US1) Only the initialized ledger in the opening fixtures accepts a subsequent receipt through existing-only access.
- **SC-002** (US2) The read-only refusal fixtures create zero sidecars and the active lock remains effective.

## Assumptions and edge cases

A read-only open checks file conditions. Complete schema and history verification requires an audit operation on the returned handle.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

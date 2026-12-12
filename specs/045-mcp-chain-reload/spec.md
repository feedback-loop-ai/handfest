# 045 · Refresh MCP mandate files during a session

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Let operators replace a mandate chain without restarting the proxy while stopping calls whenever the replacement cannot be verified.

## User scenarios and testing

### US1 · Activate a replacement (P1)

As a delegator, I want an updated mandate to take effect on the next tool operation so that I can change a running session’s allowance.

**Given** a valid signed replacement for the same actor extends the allowance, **when** the next tool request arrives, **then** the proxy evaluates it using the verified replacement.

### US2 · Recover from an invalid replacement (P2)

As an operator, I want broken updates to block tool access until repaired so that an earlier grant cannot continue authorizing requests.

**Given** a watched mandate fails verification, **when** a client calls a tool before and after a valid repair, **then** the first call is denied with an empty chain identifier list and the repaired chain can authorize the next call.

## Functional requirements

- **FR-001** (US1) The reloader must verify the whole chain and leaf actor before activating changed files.
- **FR-002** (US1) An unchanged successful fingerprint must skip repeat signature verification.
- **FR-003** (US2) Reload failure must clear the cached fingerprint and record a tool call refusal without using stale chain identifiers.
- **FR-004** (US2) An in-flight discovery result must hide all tools if refresh fails before relay.

## Success criteria

- **SC-001** (US1) The counting verifier runs once on initial load and once on a valid replacement across repeated requests.
- **SC-002** (US2) The invalid interval produces zero forwarded calls and access resumes on a successful reload.

## Assumptions and edge cases

Refresh runs on tool operations for file-backed proxies. It watches the configured chain paths only. Policy and static revocation files are startup inputs.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

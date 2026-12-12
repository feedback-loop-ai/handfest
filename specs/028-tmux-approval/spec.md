# 028 · Route approvals to the active desktop or tmux session

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

An operator on a headless host can review an approval in an attached interactive tmux client.

## User scenarios and testing

### US1 · Select a review surface (P1)

As an operator moving between sessions, I want each prompt sent to the currently available review surface.

**Given** a headless Linux session with multiple attached clients, **when** an automatic approval request arrives, **then** the most recently active eligible interactive client receives the popup.

### US2 · Require one completed answer (P2)

As a principal, I want a closed or timed-out popup to leave the request unapproved.

**Given** a popup that closes without confirmation or receives extra input, **when** the operator’s response is checked, **then** the daemon refuses approval.

## Functional requirements

- **FR-001** (US1) Automatic selection must reevaluate display availability on each request.
- **FR-002** (US1) Client selection must skip read-only and control clients and refuse when none qualifies.
- **FR-003** (US2) Approval must require a successful popup and a valid explicit confirmation file.
- **FR-004** (US2) Discovery and popup execution must stay within the remaining approval budget.

## Success criteria

- **SC-001** (US1) Only the most recent eligible attached client is selected for one popup.
- **SC-002** (US2) A missing, invalid or late confirmation produces zero approvals.

## Assumptions and edge cases

Automatic selection depends on the daemon’s display environment and accessible tmux server. macOS automatically selects the desktop even during remote access.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

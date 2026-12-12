# 047 · Install the review skills and local templates

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give a developer one installation step for review instructions, the approval hook and editable client templates.

## User scenarios and testing

### US1 · Prepare a private configuration area (P1)

As a developer, I want my chosen configuration directory reflected in the installed templates so I can review them before activation.

**Given** a new absolute configuration directory, **when** I install the integration files, **then** each template refers to the same selected location.

### US2 · Keep local policy on upgrade (P2)

As an operator, I want to refresh integration examples without losing my existing policy.

**Given** an edited policy and a path containing punctuation, **when** I run the installer again, **then** the active policy survives and the example is refreshed.

## Functional requirements

- **FR-001** (US1) Installation must stage guidance for Antigravity, Claude Code and Codex.
- **FR-002** (US1) The workspace and its state directory must restrict access to their owner.
- **FR-003** (US2) Reinstallation must preserve an existing policy map.
- **FR-004** (US2) The service template must preserve literal dollar and percent characters in configured paths.

## Success criteria

- **SC-001** (US1) All three skill copies match their sources and both private directories have mode 0700.
- **SC-002** (US2) The active policy is byte-identical across reinstall and the service command retains the intended path.

## Assumptions and edge cases

The installer prepares local files. The operator still selects the signer, supplies public identifiers and activates the relevant client configuration.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

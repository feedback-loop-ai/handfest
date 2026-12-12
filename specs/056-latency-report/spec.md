# 056 · Reproduce the systems latency measurements

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give researchers a single machine-readable report with comparable local operation, enforcement and bootstrap timings.

## User scenarios and testing

### US1 · Reproduce the component measurements (P1)

As a researcher, I want timing samples tied to their execution environment so I can compare runs.

**Given** a checkout with the Rust dependencies available, **when** I run the release harness, **then** component results carry microsecond units and revision metadata.

### US2 · Compare enforcement with baselines (P2)

As an integrator, I want to separate process and loopback costs from enforcement costs.

**Given** local test identities and a loopback service, **when** I collect the end-to-end results, **then** I can compare direct and mediated operations and read the first-run time.

## Functional requirements

- **FR-001** (US1) The report must identify the local revision, system and architecture.
- **FR-002** (US1) The component measurements must keep their own unit.
- **FR-003** (US2) The process and HTTP measurements must include direct baselines.
- **FR-004** (US2) The report must preserve bootstrap time independently of per-operation time.

## Success criteria

- **SC-001** (US1) The pinned harness emits 20 component entries and a Git revision.
- **SC-002** (US2) The report has five end-to-end series in milliseconds and a separate bootstrap total.

## Assumptions and edge cases

Measurements describe one machine and revision. They imply no production latency guarantee or live hardware result.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)

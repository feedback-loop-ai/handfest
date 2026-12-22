# HF-110 design plan

## Approach

SQLite writers record the delivered HF-109 v2 frame as the record of each decision and apply counter changes read from that frame. A new ledger layout holds the frozen v1 history, the v2 records, an explicit coverage boundary and a ledger hash chain that carries the refusal text. Checkpoints gain one optional field that commits to that chain. One explicit command moves a v1 ledger across. [Spec](spec.md) · [Decision and alternatives](research.md) · [Data](data-model.md) · [Interface](contracts/README.md) · [Proof](quickstart.md)

The change is `072-hf-110`. Prepare pinned `873183a6e`, which contains HF-102, HF-905, HF-109 and the two-parent integration `238033ed6`. The operator ruling of 2026-12-22 stands: writers refuse an untransitioned ledger.

### Open requirement defect

FR-011 requires every earlier program to be refused on an upgraded ledger "without modifying it". That cannot be met for one revision. The first ledger build, `04f08b8`, runs `PRAGMA journal_mode = WAL` and then `CREATE TABLE IF NOT EXISTS` before it checks anything. A file that current writers can use cannot prevent that pragma. A disposable trial with the proposed layout showed that the build would then fail at its index statement with no row or schema change, but that the two journal-mode header bytes had already changed. [Trial and reproduction](research.md#earlier-programs)

This design meets FR-011 for every rollback-journal revision. It does not claim more. The finding is returned to Specify. Proposed wording: earlier rollback-journal revisions are refused without modifying the ledger, and the write-ahead-log build `04f08b8` is refused without changing any row, counter or schema object, although it rewrites the journal mode. The rest of the design does not depend on the outcome.

### Current behavior

These files exist at the planning revision.

| Path | What it does now |
| --- | --- |
| `crates/handfest-ledger/src/sqlite.rs` | Three write paths (`evaluate_and_record_atomic`, `record_denial_atomic`, `record_denial_with_revocations_atomic`) and `record_revocation_atomic`, each in one `BEGIN EXCLUSIVE` transaction. They record v1 rows. It is 791 lines, at the 800-line ceiling. |
| `crates/handfest-ledger/src/quotas.rs` | `compute_quota_updates` derives new totals from the request facts, separately from anything the receipt commits. |
| `crates/handfest-ledger/src/audit.rs` | `verify_and_project_in_conn` checks v1 rows and reconstructs call totals. `validate_quota_sum_row` checks only the shape of each sum. |
| `crates/handfest-ledger/src/schema.rs` | `verify_schema_integrity` compares exact DDL for one layout on open and before each write. |
| `crates/handfest-ledger/src/checkpoint_store.rs`, `witness.rs`, `anchored.rs` | Checkpoints commit receipt and revocation positions and tips. |
| `crates/handfest-core/src/gate.rs`, `gate/evaluation.rs` | `authorize_v2_with_revocations` returns a frame and no reason text. `LegacySink` and `V2Sink` drive the same `evaluate_decision`. |
| `crates/handfest-pep/src/engine.rs` | `GateEngine` returns `DecisionReceipt` to the command, HTTP and MCP enforcement points. |
| `crates/handfest-cli/src/main.rs`, `witness.rs`, `revoke.rs` | `check`, `audit`, `verify`, `revoke` and the stored revocation signature check. |

### Design

1. **One evaluation yields both outputs.** Add `gate::authorize_v2_with_reason`, which returns `(Verdict, ReceiptV2)` from a single run of `evaluate_decision`. Its sink records evidence and charges as `V2Sink` does and keeps the reason text as `LegacySink` does. `authorize_v2_with_revocations` delegates to it and drops the verdict, so frame bytes are unchanged. Writers never evaluate twice.
2. **Counters come from the receipt.** A permit adds each charge group of its own frame to the prior snapshot. `compute_quota_updates` stops reading facts. Overflow and the `i64` call bound keep their typed `QuotaAccounting` errors and happen before any insert. A denial has no charge group, so it cannot touch a counter.
3. **New layout.** `receipts_v1` holds the copied v1 rows. `receipts_v2` holds `frame`, `detail` and `entry_hash`. `revocation_log` holds the copied revocation chain. `coverage_boundary`, `carried_calls` and `carried_sums` hold the boundary. The old names `receipts` and `revocations` become views with no usable columns, so SQL from an earlier rollback-journal build fails on read and write even if it never checks the schema.
4. **Ledger chain.** Each v2 record has an `entry_hash` over the previous entry, the receipt hash and the refusal text. The first entry starts from the boundary hash. One 32-byte tip therefore commits to the boundary, the carried totals, every later charge and every stored reason.
5. **Audit.** Verify v1 rows and v2 frames through core's `ReceiptCursor`, then the boundary, then the ledger chain. Expected totals are the carried totals plus the committed charges. Compare both counter tables as exact key sets with canonical decimal text. Untransitioned v1 ledgers keep the present checks and report sums as not reconstructed. All of it reads one transaction.
6. **Transition.** `SqliteLedger::transition` takes one exclusive transaction and, inside it, classifies the layout, runs the full v1 audit, calls the host's revocation authentication, verifies any checkpoint log at the canonical path, rebuilds the layout, then runs the v2 audit as a postcondition and commits. Any failure drops the transaction.
7. **Checkpoints.** `LedgerCheckpoint` gains `ledger_tip_hash`. It is absent on old records, whose digest bytes are unchanged, and is hashed under a new domain prefix when present.
8. **Enforcement points.** Writable opening of a v1 ledger returns `LedgerError::TransitionRequired`. Command, HTTP and MCP proxies open the ledger at startup, so they refuse before any tool starts or credential loads. Each write transaction repeats the layout check. Receipt-returning APIs change from `DecisionReceipt` to `ReceiptV2`.

### Planned paths

[`repos.yaml`](repos.yaml) is the exact list. The new files are below. All other listed files exist.

| Proposed path | Responsibility |
| --- | --- |
| `crates/handfest-ledger/src/write.rs` | The three decision write paths and the one v2 append helper, moved out of `sqlite.rs`. |
| `crates/handfest-ledger/src/history.rs` | Ordered v1 and v2 reading, boundary and entry hashing, `RecordedDecision`. |
| `crates/handfest-ledger/src/reconcile.rs` | Expected totals, exact comparison and coverage reports, moved out of `audit.rs`. |
| `crates/handfest-ledger/src/transition.rs` | The transition and its refusals. |
| `crates/handfest-ledger/src/write_tests.rs`, `transition_tests.rs` | In-crate failure injection and process termination at each step. |
| `crates/handfest-ledger/tests/common/mod.rs` | Fixture copying, digests, chains and requests shared by the new suites. |
| `crates/handfest-ledger/tests/reconciliation_tests.rs` | US1 scenario, mixed fixture, races and tampering. |
| `crates/handfest-ledger/tests/transition_boundary_tests.rs` | v1 transition, boundary, pre-revocation refusal and writer races. |
| `crates/handfest-ledger/tests/revocation_evidence_tests.rs` | Same-ID revocation pairs against the independent oracle. |
| `crates/handfest-ledger/tests/coverage_witness_tests.rs` | Checkpoint coverage and alteration with a mock witness. |
| `crates/handfest-ledger/tests/fixtures/hf110/` files | Frozen pre-revocation and v1 ledgers, a checkpoint log, digests and the generator source. |
| `crates/handfest-cli/src/transition.rs` | `handfest transition-ledger`. |
| `transition_cli_tests.rs` in the CLI crate and `transition_required_tests.rs` in the exec, HTTP and MCP crates | Entry-point refusals, unchanged bytes and the printed command. |
| `scripts/check-hf110-prior-program.py` | Builds `873183a6e` and drives it against upgraded ledgers. |
| `docs/research/hf-110-evidence.md` | Recorded evidence, two-parent review and unverified items. |

### Requirement coverage

| ID | How the design meets it | Proof |
| --- | --- | --- |
| FR-001 | Every write path appends a v2 frame inside the transaction that reads revocations and usage and changes counters. | SC-001, SC-003 |
| FR-002 | Counter updates are a function of the frame's charge groups, including zero amounts. Denial frames have none. | SC-001 |
| FR-003 | The shared evaluator gives the same verdict and reason. Error variants and messages are kept, including the invalid-timestamp pre-gate error through one core helper. | SC-005 |
| FR-004 | Cursor, detail presence, ledger chain, boundary and exact two-way counter comparison. | SC-004 |
| FR-005 | The cursor and the boundary count refuse v1 after v2. The frame decoder refuses other versions and charged denials. One read transaction, no writes. | SC-004 |
| FR-006 | Track records use verdict, actor, leaf mandate and time, which both versions expose. | SC-004 |
| FR-007 | Exclusive transaction with audit, signature and witness checks before any DDL. A second run is refused. | SC-007 |
| FR-008 | Rows are copied column for column with their sequence numbers. No frame is produced for old rows. | SC-006 |
| FR-009 | Boundary and carried rows, their hash and the carried-plus-committed comparison. | SC-006, SC-012 |
| FR-010 | `LedgerCoverage` in every audit snapshot and CLI audit result. | SC-006 |
| FR-011 | Exclusive lock orders writers. Renamed tables and tombstone views refuse earlier rollback-journal builds. Partly unmet for `04f08b8`, see the open defect. | SC-007, SC-009 |
| FR-012 | The exact pre-revocation layout maps to `LedgerError::PreRevocation`, whose text warns about usage restarting at zero. | SC-008 |
| FR-013 | New files start in the new layout. Writable paths refuse v1 with the command and write nothing. Read-only audit accepts v1. | SC-014 |
| FR-014 | `detail` holds the reason from the same evaluation and is covered by the ledger chain. Frame bytes are unchanged. | SC-004, SC-012 |
| FR-015 | Core selection and the persisted-then-supplied merge order are unchanged. | SC-010 |
| FR-016 | The stored frame is the evaluator's own result. | SC-010, SC-011 |
| FR-017 | v1 rows stay v1 and report evidence and charges as unavailable. | SC-006, SC-011 |
| FR-018 | `ledger_tip_hash` commits to the boundary even before the first v2 record. | SC-012 |
| FR-019 | Old checkpoint encoding and digest are unchanged and the log is not rewritten. | SC-006, SC-012 |
| FR-020 | Witnessed audit reports the covered position and whether a verified checkpoint carries the ledger tip. | SC-013 |

| ID | Measurable check |
| --- | --- |
| SC-001 | `reconciliation_tests` runs the US1 amounts and the mixed fixture, then re-reads them in a child process. Each denial adds one record and no counter change. |
| SC-002 | 48 four-writer races with `TMPDIR` on disk and again on tmpfs, with every storage error printed and counted. |
| SC-003 | A named hook after each step fails or aborts. Record count, tip, counters and log bytes equal their prior values. |
| SC-004 | One mutation per FR-004 and FR-005 class. Exact `Integrity` variant, unchanged file digest and an unaltered control. |
| SC-005 | Locked format, lint and test gates for default and all features, plus LLVM line and branch reports. |
| SC-006 | No-permit, call-only and sum v1 fixtures. Compare every old cell before and after, then permit and deny. |
| SC-007 | Fail and abort at each transition step, run twice, use failing sources and race writers. |
| SC-008 | The three published digests match after each refused write, audit and transition. |
| SC-009 | The script's planning-revision programs, both newly started and already running, leave upgraded ledgers byte-identical. |
| SC-010 | Both insertion orders and storage assignments, both proof shapes and both target kinds, against `receipt_v2_oracle.rs`. |
| SC-011 | A disposable source mutation removes one observation and the digest assertion fails. The evidence document records the review of `238033ed6`. |
| SC-012 | Recompute local hashes after altering a carried amount, the boundary or a charge. A retained post-transition checkpoint refuses each. |
| SC-013 | Unwitnessed, partly witnessed and fully witnessed ledgers report exact positions. |
| SC-014 | Each entry point refuses with unchanged bytes. The printed command runs under `sh` and the same request and revocation then record. |

### Dependencies on this revision

| Assumption | Recheck if HF-107 or HF-910 merges first |
| --- | --- |
| The source layout is the current four tables, one index and `sqlite_sequence`. | The classifier, copy statements, tombstones, v1 fixtures, SC-009 base and published digests. HF-107 covers revocation proofs, so new stored proof fields would change `revocation_log`, the v1 source and the entry hashes. |
| `VerifiedAnchorProof`, `VerifiedRevocation` and evidence scopes are as now. | `authorize_v2_with_reason`, frozen vectors, the oracle, SC-010 and SC-011. |
| `evaluate_decision` and its two sinks are the only evaluator. | The single-evaluation claim and verdict and reason equality. |
| `sqlite.rs`, `audit.rs` and `witness_tests.rs` are near their ceilings. | The module split and `mcp_tests.rs`, already 2,011 lines. Edits there must not add lines. |
| Checkpoint fields and digest are as now. | The new field, both domain prefixes and monotonicity rules. |
| `LedgerError` variants and the `ReceiptLedger` signatures are as now. | Every match site, test double and enforcement point. |
| HF-910 has no brief in this checkout. | Read it against all requirements before implementation. Its effect is unknown. |
| `238033ed6` is the integration boundary. | Review later changes to the revocation evaluator and rerun SC-010 on the new base. |

## House rules

- **Seams.** Verification of revocation signatures and witnesses is supplied by the host, so the ledger gains no dependency on anchors. Enforcement points keep using `ReceiptLedger`.
- **One home.** Receipt encoding and chain linking stay in core. The timestamp refusal, the boundary hash, the entry hash and the command quoting each have one function.
- **Exception.** The ledger's refusal text names the `handfest` command so that four hosts do not each format it. This is deliberate and limited to that message.
- **Typed, closed sets.** Layout, transition refusal and coverage state are exhaustive enums. No untyped JSON value enters storage.
- **Ceilings.** The new modules keep production files under 800 lines, functions under 100 lines and parameters at seven or fewer. `mcp_tests.rs` already exceeds the test ceiling and must not grow.
- **Dependencies.** One development dependency, the workspace `sha2`, lets ledger tests use the existing independent oracle. No runtime dependency.
- **Deterministic.** Nothing is estimated or inferred. Unknown history is reported as unknown.

## Verification

Run the commands in the [quickstart](quickstart.md). Implementation may report success only with the locked format, Clippy and test gates green for default and all features, the new suites, the plugin hook tests, the prior-program script, both storage media, coverage reports and the mutation controls. Report disk lock and hot-journal failures as observed. A real OpenTimestamps confirmation stays unverified.

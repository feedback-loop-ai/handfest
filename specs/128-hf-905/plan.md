# HF-905 · Design plan

## Approach

Observe each fresh rewind ledger after the 10:25:00 UTC denial sequence and before the first 10:04:59 request on that ledger. Use the existing audited receipt listing to bind the count and exact persisted denials to the same snapshot that checks both quota tables. Keep the final audit following the rewind. Review event 1088 in `hf-102-v0-1-unify-revocation-pre-9ed4208d`, as recorded by the HF-905 brief, identified this low-severity evidence gap at the prepared revision `1f98a0ac7adc4c6bf8f0ada63d5622e8bba13d12`. The current run arrived from a clear clarification with no return finding. [HF-905 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-905.md) · [Clarified requirements](spec.md#clarifications) · [HF-102 SC-001](../064-hf-102/spec.md#success-criteria) · [HF-102 tasks T005 and T007](../064-hf-102/tasks/handfest.md)

### Existing paths to edit during delivery

| Repository path | Existing behavior and planned evidence |
| --- | --- |
| `crates/handfest-cli/tests/revocation_cli_tests.rs` | `duplicate_cutoffs::verify_and_check_agree_for_each_target_file_order_and_storage_assignment` calls `Inputs::assert_ruling` for the late denial and earlier permit on the same ledger, then audits for two receipts. Between those calls, open that path read-only and use `SqliteLedger::list_receipts` to require one verified receipt with the exact revocation denial. |
| `crates/handfest-ledger/tests/revocation_tests.rs` | `duplicate_cutoffs::both_decisions_share_the_earliest_cutoff_in_either_order_and_source` uses `Case::assert_pair` for ordinary evaluation and early denial, then rewinds with the same snapshot and audits for four receipts. Between the two pairs, use `list_receipts` on the same in-memory ledger and require both persisted verdicts to match the verified late denials. Add separate call-row and sum-row controls in this file. |

[CLI rewind loop](../../crates/handfest-cli/tests/revocation_cli_tests.rs#L485) · [Ledger rewind loop](../../crates/handfest-ledger/tests/revocation_tests.rs#L605)

### Existing interfaces and proposed paths

The CLI authenticates signed mandates and transient revocations at `cmd_verify` and `cmd_check`. The ledger fixtures enter through `SqliteLedger::evaluate_and_record_with_revocations` and `record_denial_with_revocations` with verified inputs. `RevocationSnapshot::insert` and `extend_from` retain the earliest admitted cutoff per statement ID. The audit boundary is `SqliteLedger::list_receipts`, which uses `run_verified_list_receipts` and `verify_and_project_in_conn` to check receipts and quotas in one read transaction. The new proof uses these existing interfaces. The delivery manifest declares the two existing test paths. New delivery paths and schema or data migrations are unnecessary. [CLI entry points](../../crates/handfest-cli/src/main.rs#L478) · [CLI revocation admission](../../crates/handfest-cli/src/revoke.rs#L217) · [Ledger entry points](../../crates/handfest-ledger/src/sqlite.rs#L196) · [Core selection](../../crates/handfest-core/src/revocation.rs#L403) · [Audited listing](../../crates/handfest-ledger/src/audit.rs#L112) · [Manifest](repos.yaml)

### Requirement traceability

| Requirement | Design decision |
| --- | --- |
| FR-001 | Keep the existing two targets and four source arrangements per surface. Preserve standalone assertions at 10:04:59, 10:05:00, 10:08:00, 10:10:00 and 10:15:00, and the 10:25:00 rewind case in every arrangement. The gap at 10:10 and both proof-end cases still check the same cutoff behavior. |
| FR-002 | Initialize a fresh rewind ledger for each target, arrangement and surface. Run late denial, checkpoint and rewind in sequence with the original two-hop chain, request and evidence. Reuse the CLI path and file ordering and the ledger handle and transient snapshot. Keep the hop 0, target and statement ID assertions. |
| FR-003 | Place the checkpoint inside both target/source loops immediately after the late assertions and before the rewind call. Require an integrity-verified list of exactly one CLI denial or exactly two ledger denials, all with the expected revocation reason. The CLI uses a short-lived read-only handle. The ledger reads its in-memory fixture through the existing read transaction. |
| FR-004 | Use two disposable file-backed ledger fixtures initialized with the existing mandate-target denial pair and both envelopes transient. Start with a clean audit of two verified denials in each. Insert one well-formed unsupported row in the relevant table and assert the corresponding exact `LedgerError::Integrity` diagnostic. Remove that row and require the original two verified denials. Keep the calls table empty during the sum control. |

## House rules

Use the shared audit as the source of truth for integrity and the existing signed or verified fixtures for authorization. Keep raw SQL confined to the ledger integration controls. It models unexpected storage state in a disposable test database and stays outside the production trust path. Use the real schema and valid canonical row values to reach the no-permit guard in each control. Assert exact variants, diagnostics, counts and verdicts. Use narrowly scoped test helpers and existing dependencies. Fixed UTC clocks, deterministic keys and pinned fixtures keep the evidence repeatable. [House rules](../../docs/house-rules.md) · [Audit check order](../../crates/handfest-ledger/src/audit.rs#L259) · [Schema](../../crates/handfest-ledger/src/schema.rs#L28)

The CLI fixture configures call limits on both hops. Its checkpoint still checks the entire sum table for unsupported rows. Both hops of the ledger fixture also hold sum limits and use the verified amount fact. The two controls prove the shared audit rejects unsupported call and sum rows with zero permits. This evidence establishes zero usage at the denial-only checkpoint. After a permit, the sum audit is limited to row validity and permit membership. The fixtures cover local signing and verified-input integration. Live signing hardware, live witnessing and MCP forwarding are outside the changed proof. The locked all-feature run still exercises the existing local witness tests. [CLI fixture](../../crates/handfest-cli/tests/revocation_cli_tests.rs#L39) · [Ledger fixture](../../crates/handfest-ledger/tests/revocation_tests.rs#L453) · [Sum validation](../../crates/handfest-ledger/src/audit.rs#L439)

## Verification

| Success criterion | Required evidence |
| --- | --- |
| SC-001 | Eight CLI cases each return the attributed denial, audit exactly one persisted denial read-only, then verify two hops and permit at 10:04:59. Preserve the final integrity count of two. |
| SC-002 | Eight ledger cases each return both exact denials and matching hash-valid receipts, then audit exactly two persisted denials. At 10:04:59, ordinary evaluation permits and early denial yields `unmapped tool`, with the existing exact verdict and hash checks. Preserve the final integrity count of four. |
| SC-003 | Baseline, isolated row insertion and restoration give counts of two, the exact typed unexpected-row failure, and two again on each fixture. For the call row the diagnostic binds the mandate ID and count. For the sum row it binds the mandate ID, unit and field. Both diagnostics specify the absence of persisted permits. |
| SC-004 | Record the exact tested Git revision, the 16 target/source/surface observations, control results, proof limits, and outcomes for the exact regression filters, the focused revocation suites and the locked default and all-feature workspace gates. Verify that every pre-permit assertion is inside its rewind loop and that all baseline assertions pass. |

Run the commands in the quickstart after the tasks and independent planning analysis. Put execution evidence in the delivery run notes. The original residual stays open until fresh independent review covers the correction. Review checks that disabling either no-permit rejection would allow its well-formed isolated row through and fail that control's required error. [Quickstart](quickstart.md) · [Error contract](contracts/README.md#interface) · [Delivery record](../../.brokkr/state/tasks/handfest-roadmap/HF-905.md#delivery-record)

# HF-905 · Prove that revocation denials leave the initial quotas intact before rewind

## Scope

An independent reviewer can verify that the 10:25 revocation denials left every hop at zero calls and zero amount by inspecting the fresh ledger before its first permit. HF-102 review event 1088 in `hf-102-v0-1-unify-revocation-pre-9ed4208d` identified a gap in the SC-001 rewind evidence at revision `1f98a0ac7adc4c6bf8f0ada63d5622e8bba13d12`. The two regressions already audit after the rewind, when a permit has introduced legitimate usage. [HF-905 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-905.md) · [HF-102 SC-001](../064-hf-102/spec.md#success-criteria) · [HF-102 T005 and T007](../064-hf-102/tasks/handfest.md)

The correction covers the CLI and ledger integration tests. Non-goals include changes to product behavior, storage schema, policy, fixture provenance and historical planning records. The reviewed cutoff, selection, admission, attribution, signature and quota contracts govern every case. [CLI regression](../../crates/handfest-cli/tests/revocation_cli_tests.rs) · [Ledger regression](../../crates/handfest-ledger/tests/revocation_tests.rs)

## User scenarios

### US1 Verify zero usage before replaying the earlier request (P1)

Given a fresh ledger with the later envelope stored and the earlier envelope supplied for the same key revocation, when the CLI verifies and checks at 10:25:00 UTC, then verification reports the expected revocation, the request is denied for that revocation, and a read-only audit verifies exactly one receipt. On the ledger path, ordinary evaluation and early denial each return and record the expected revocation denial. The audit then verifies exactly two receipts. Each audit takes place before either path evaluates 10:04:59.

Given that clean denial history, when the clock moves to 10:04:59 with the same chain, request and evidence, then CLI verification succeeds for both hops and the check permits. Ledger ordinary evaluation permits and early denial records the existing unmapped-tool reason. The final audits verify two CLI receipts and four ledger receipts.

Given a disposable ledger containing only denial receipts, when a well-formed call quota row is present without a supporting permit, then audit reports the integrity failure for that unexpected call row. A separate amount-only case reports the corresponding failure for the unexpected sum row. Removing the respective row restores the clean audit at the original receipt count.

## Functional requirements

- **FR-001** (US1) Preserve all HF-102 SC-001 assertions in T005 and T007 at 10:04:59, 10:05:00, 10:08:00, 10:10:00, 10:15:00 and 10:25:00 UTC. Exercise key and mandate targets in four arrangements each. Supply both envelopes transiently in early/late and late/early order, then store the early envelope and supply the late one, then store the late envelope and supply the early one.
- **FR-002** (US1) Use a fresh rewind ledger for each target, arrangement and test surface. Keep that database, chain, request and evidence across the late denial, audit and earlier request. Reuse the same transient snapshot in T007. Preserve exact verdicts and revocation attribution by hop, target and statement ID.
- **FR-003** (US1) Audit the CLI ledger read-only immediately after the 10:25 check denial. Audit the ledger fixture after verifying both 10:25 verdicts and their matching hash-valid denial receipts. Require integrity and the exact denial-only receipt count before evaluating 10:04:59. Preserve the rewind outcomes and final integrity assertions.
- **FR-004** (US1) Demonstrate that each quota check detects an unsupported row while there are zero permits. Exercise a call row and a sum row independently in disposable ledger fixtures. Require the specific integrity failure for each row and a restored passing control. [Ledger audit](../../crates/handfest-ledger/src/audit.rs)

## Success criteria

- **SC-001** (US1) In all eight CLI rewind cases the read-only audit succeeds with exactly one verified receipt between the attributed denial and the rewind. In each case the rewind yields two verified hops and a permit, and final integrity verification counts exactly two receipts.
- **SC-002** (US1) In all eight ledger rewind cases both late verdicts and both receipt verdicts equal the expected revocation denial. Integrity verification counts exactly two receipts before the rewind. The earlier ordinary permit and early mapping denial yield their exact verdicts and hash-valid receipts, and final integrity verification counts exactly four.
- **SC-003** (US1) Each independent quota control produces `LedgerError::Integrity` identifying the unexpected row and absence of persisted permits. The call diagnostic identifies the mandate and call count. The sum diagnostic identifies the mandate, unit and field. Each restored control passes integrity verification with its original denial-only receipt count.
- **SC-004** (US1) Independent review can identify the pre-permit assertion for each of the 16 target/source/surface combinations. Delivery evidence records the exact tested Git revision, per-case coverage, limits, commands and results for both named regressions below, the focused revocation suites and the locked default and all-feature workspace gates, including formatting and Clippy. All prior assertions pass. [HF-102 verification commands](../064-hf-102/quickstart.md#setup)

## Assumptions

The fixtures use disposable offline evidence, fixed UTC times and the original HF-102 inputs. “Initial quotas” means a fresh rewind ledger with zero permit receipts and no call or sum rows. The no-permit audit rejects any row in either quota table. Its success at the denial-only checkpoint establishes zero usage for every hop. This proof applies to that checkpoint and makes no claim about reconstruction of amount totals after a permit.

The named CLI regression is `duplicate_cutoffs::verify_and_check_agree_for_each_target_file_order_and_storage_assignment`. The ledger regression is `duplicate_cutoffs::both_decisions_share_the_earliest_cutoff_in_either_order_and_source`. The original finding stays open until fresh independent review covers the correction. [HF-905 acceptance and delivery record](../../.brokkr/state/tasks/handfest-roadmap/HF-905.md)

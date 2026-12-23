# Research: HF-212 replay of recorded decisions

Base `30965c255a88e464cb2a617bd68793737eaaa050`. The requirements and the answers to the eight design questions are in [the specification](spec.md#clarifications). This file records the technical choices that the plan rests on.

## Decision

Keep the signed inputs of each decision beside what each program verified, read the rest from inside the deciding transaction, and replay through the existing pure evaluators.

1. **The code lives in `handfest-pep`.** It already depends on core, anchors and ledger, and all four programs depend on it. Core is not changed: `authorize_v2_with_reason`, `TrustBinding::authorize`, `authorize_profiled_v2`, `resolve_profiled_chain` and `verify_revocations_with` are public and pure.
2. **The ledger hands out what it read.** Today `evaluate_and_record_with_revocations` returns only the verdict and receipt. A second entry point, `evaluate_and_record_with_reads`, runs the same transaction and returns the ruling together with the usage snapshot, the stored revocations and the previous hash it used. It is a pair of traits, as the trust policy entry point is, so that the witnessed ledger keeps its own hooks. No statement, row or failure point of the transaction changes, and the ledger holds nothing afterwards.
3. **The ledger hands replay its history.** A new method runs the existing reconciliation and authentication in one read snapshot and returns each entry with the running totals before it, computed by the same `compute_quota_updates` that the write path applies.
4. **Capture is an engine step, after the ledger call.** `GateEngine` installs it as it installs a trust policy, with the ledger's entry point. `handfest check` calls the ledger itself and so calls the same capture function itself.
5. **Canonical form is one comparison.** The codec parses with `exact_json`, which refuses repeated members, builds the typed record, encodes it again and requires equal bytes. Every other spelling, order, spacing or extra byte fails that one comparison.
6. **Publication is write, sync, hard link, sync.** A temporary file is created owner-only, written and synced, then linked to its final name and the directory synced. A link never replaces an existing file and never shows a partial one. It needs a filesystem with hard links, which a probe at start establishes; `rename` was not chosen because it replaces.

### The important tradeoff

Capture comes after the commit. A disk that stops accepting records therefore costs one charged, unused permit for each `check` or `handfest-exec` run and one for each start of a proxy. In exchange, a record never exists without a committed decision, refusals stay in the audit trail when the disk is full, and capture changes no ledger byte. The alternative is listed below.

### Evidence

| Claim | Evidence in this tree |
| --- | --- |
| The evaluators are pure and public | `crates/handfest-core/src/gate.rs`, `gate/profiled.rs`, `trust.rs` |
| A profiled decision already replays from recorded inputs | `crates/handfest-pep/tests/profiled_replay_tests.rs` |
| One transaction reads usage, revocations and tip | `SqliteLedger::evaluate_in_transaction` in `crates/handfest-ledger/src/write.rs` |
| An added entry point has a precedent | `TrustPolicyLedger` and `TransactionalTrustPolicyLedger` in `crates/handfest-ledger/src/lib.rs`; `InstalledTrust` in `crates/handfest-pep/src/engine.rs` |
| A new field on `SqliteLedger` would stop an existing test from building | `crates/handfest-ledger/src/sqlite_tests.rs` builds the struct by naming all five fields |
| Audit already reconciles counters and authenticates revocations in one snapshot | `reconcile` in `crates/handfest-ledger/src/reconcile.rs`, `run_full_audit_with` in `audit.rs` |
| Replay cannot use `list_receipts` plus a second read | `crates/handfest-ledger/src/sqlite_read.rs`: each call takes its own snapshot |
| The digest keeps an absent total apart from zero | sum presence in `crates/handfest-core/src/gate/evaluation/quota.rs` and `receipt/evidence.rs` |
| A trust policy rules only on what the grants permit | `authorize_v2_admitting` in `crates/handfest-core/src/gate.rs` calls the policy only after the evaluation succeeded |
| No receipt commits which policy or tenant refused | `docs/reference/decision-receipts.md`, "What a `TrustPolicy` receipt shows" |
| A multi-tenant policy and a single-tenant one can be told apart without a core change | `TrustPolicy::bind` in `crates/handfest-core/src/trust.rs` returns `TenantRequired` or `TenantForbidden`, and the policy is `Clone` |
| Coverage reports a known zero for a sum that was not carried | `describe_coverage` in `crates/handfest-ledger/src/reconcile.rs` |
| Only revocations naming a chain mandate or a `from`/`to` key are consulted | `check_chain_revocations_observed` in `crates/handfest-core/src/revocation.rs` |
| Stored before supplied, in file order, gives the live selection | `RevocationSnapshot::select_admitted`: only a strictly earlier cutoff replaces |

## Alternatives

| Choice | Alternative | Why not |
| --- | --- | --- |
| Capture and replay | **Simpler: a library replay function and a fixture, as `profiled_replay_tests.rs` does, with no capture and no command** | It repeats decisions only for a host that kept the inputs itself. No shipped program keeps them, so an operator could replay nothing and the brief's order and amount checks could not be made |
| Storage | One append-only file beside the ledger | Needs a lock shared between processes, can be left half appended, and retention must rewrite it |
| Encoding | A binary frame like the receipt's | Smaller, but an operator cannot read what is held about them |
| Order of writes | Record before the commit, roll back on failure | Spends no quota, but a full disk then removes refusals from the trail and capture changes what the ledger holds |
| Failure | Best effort: let the action run unrecorded | The operator asked for evidence; gaps are found only at audit time |
| Hook | A `ReceiptLedger` decorator that captures | It can only report through `LedgerError`, so a new variant reaches every ledger error mapping, and it does not see the policy bytes or envelopes |
| Reads | A field on `SqliteLedger` that holds the reads until they are taken | An existing test builds the struct by naming every field, so it would have to change. Held reads also need rules so that one decision never gets another's |
| Reads | A second read of the ledger after the commit | Another writer can act in between; FR-004 forbids it |
| Check | Replay each record once at capture time | A second evaluation on every decision, with new ways to refuse |
| Binding | A salted commitment for each value in the record | Nothing in the ledger holds it, so an editor replaces both |
| Trust | Believe the trust choice the record states | An editor then claims any policy |
| Report | Name only the policy identity of a reproduced entry | A permit moved between two accepted tenants of one policy would report the same choice |
| Library | A stored reason as an argument of `replay_receipt` | It replays against a held receipt; no shipped command prints a stored reason, and a host with a ledger has `replay_ledger`, which compares it |
| Document check | Require each command list as one exact line | HF-904 adds a command to the same lines, so the merged list would fail though it is true |
| Verification | Keep verifier settings, such as a relying party, in the record | An editor could relax the check |
| Carried sums | Report reproduced with a warning | The limit was judged against a number no receipt shows |

## Current behaviour

| Area | Today |
| --- | --- |
| `GateEngine::authorize_at_ruled` (`crates/handfest-pep/src/engine.rs`) | Actor mismatch records a pre-gate denial; otherwise the installed trust entry point or `evaluate_and_record_with_revocations` |
| `resolve_trust_mode` (`crates/handfest-pep/src/trust.rs`) | Reads the policy bytes, binds them, drops the bytes |
| `ChainReloader` (`crates/handfest-mcp/src/reloader.rs`) | Parses signed envelopes, verifies them, returns only verified mandates |
| `handfest check` (`crates/handfest-cli/src/check.rs`, `witness.rs`) | Verifies files, opens the ledger, calls it through `evaluate_with_witness` |
| `handfest-exec`, `handfest-mcp`, `handfest-http` | `build_proxy` loads envelopes, verifies, opens the ledger, builds the engine or proxy |
| Proxies on a ledger error | `handfest-mcp` answers and returns the error; `handfest-http` answers 500 and `serve_connection` returns the error |

## Risks

| Risk | Guard |
| --- | --- |
| The recorded inputs differ from the ones decided on | Usage, stored revocations and previous hash come out of the deciding transaction; envelopes are compared with the verified chain; SC-002 replays what each program captured |
| An evaluator change makes old records mismatch | A frozen record and receipt fixture of each kind; a change that alters them must raise the record version |
| A record discloses more than the decision read | Revocations filtered to the chain; only inputs have members; canary test |
| Replay leaks content through an error text | Replay errors are codes; ledger and parser texts are never copied into a report or line |
| A page names too few commands or links the wrong lines after a merge | The document check looks for `replay` in each list and for the code at both ends of the `write.rs` link |
| Files grow past the house limits | New modules; `engine.rs`, `write.rs` and the program files get small additions only |

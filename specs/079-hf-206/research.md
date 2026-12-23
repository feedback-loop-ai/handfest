# HF-206 research · Where window usage comes from

## Decision

A window limit is judged from the version 2 receipts that the ledger already holds. No counter, table, column or receipt field is added.

* `handfest-core` gets the one counting rule (`WindowTally`). The ledger, an embedder and an auditor feed it receipts in recorded order and hand the result to the pure gate in `QuotaSnapshot`.
* `SqliteLedger` runs it inside the exclusive transaction that already decides, records and charges. One pass over `receipts_v2` returns the frames that hold the 32 raw bytes of a windowed mandate's ID, and only those are decoded.
* The stored counters check the pass: the permits found must number `quota_calls`, and their windowed sum charges must add up to `quota_sums`. A disagreement refuses the request.
* A decision over chains with no window limit reads nothing more than today.

### The tradeoff

The gain is that the signed evidence is the only source of truth. Nothing to migrate, no second record that can drift, no change of bytes, and every earlier reader and auditor still verifies the ledger.

The price is that the work of a windowed decision grows with the ledger. The receipt table has no index by mandate or time, so the pass visits every row, and each receipt that names a windowed mandate is decoded, denials included, however old it is. That work is done under the exclusive lock, for which another writer waits at most 5 seconds (`wait_for_lock` in `crates/handfest-ledger/src/sqlite.rs`) before it is refused as busy. A refusal permits nothing, so this is a cost in availability and not in the bound. An actor who may ask can lengthen later decisions about their own grant by collecting denials.

The cost is not new in kind: every write already runs `PRAGMA integrity_check` over the whole file (`verify_schema_integrity` in `crates/handfest-ledger/src/schema.rs`). Its size is not known. Nothing was built or run while planning, because this phase has no Rust toolchain. The delivery measures it on 1,000, 10,000 and 100,000 receipts and records the numbers. A table of charges by mandate and time is the answer if they are too high; it needs a new ledger layout and so is a separate decision.

### Current behavior that the design rests on

Read at the planning base `7853add27e31511707a8bcc7044b64c310ae45e0`.

| Fact | Where |
| --- | --- |
| A permit's frame holds its time, the chain IDs as raw 32 bytes and, for each mandate, one call and each summed amount. A denial holds no charge | `ReceiptV2::timestamp`, `charges`, `chain_ids` in `crates/handfest-core/src/receipt/mod.rs`; framing and `finalize_permit` in `receipt/codec.rs` |
| Two sum limits on one `(unit, field)` stage one charge | `ChargeAccumulator::stage_sum` in `receipt/codec.rs` |
| Limits are judged in the order of the canonical lines, hops from the root | `evaluate_mandate` in `crates/handfest-core/src/gate/evaluation.rs` |
| The evidence digest has one entry for the prior usage of each limit at each hop, with an absent value possible | `observe_call_prior`, `observe_sum_prior` in `receipt/evidence.rs` |
| A call bound and a sum bound are followed only by spaces, so an earlier parser refuses ` in any ...` | `parse_quota_line`, `Cursor::expect_eol` in `crates/handfest-core/src/cnl.rs` |
| A child implies each parent limit by one limit of the same measure | `check_quotas` in `crates/handfest-core/src/lattice/mod.rs` |
| Two transactions decide with usage, and both load it with one function | `evaluate_in_transaction` in `crates/handfest-ledger/src/write.rs`, `select_and_record_atomic` in `write_select.rs`, `load_quota_snapshot` in `quotas.rs` |
| Trust-policy and witnessed writes go through those two | `sqlite_trust.rs`, `anchored.rs`, `anchored_trust.rs`, `anchored_select.rs` |
| Version 1 permits are counted in `carried_calls`; their amounts were never recorded | `crates/handfest-ledger/src/reconcile.rs`, `transition.rs` |
| The decision time is cut down to whole seconds and, on the shipped paths, read before the transaction | `crates/handfest-pep/src/clock.rs`, `engine.rs`, `select.rs` |
| MCP discovery calls no gate function with usage, so a window cannot empty the tool list | no `authorize` call in `crates/handfest-mcp/src` |

## Alternatives

### The simpler design

The smallest change would count in the ledger alone: select the permits by time in SQL and compare, with no core rule. It is rejected. An embedder and an auditor would each write the rule again, the pure gate would have nothing to refuse on, and HF-203 and HF-212 would get two more copies. The next smaller idea, a fixed window with a counter that restarts each hour, needs a new table and allows two bounds within seconds of the boundary.

### Other ways to count

| Alternative | Cost | Why not |
| --- | --- | --- |
| A table of charges by mandate and time | New ledger layout, a transition, earlier programs locked out, rechecks in every concurrent story | The commission requires a stop and report before a schema change; the receipts suffice |
| Stop the pass at the first old time | Needs decision times that rise with ledger position, so it must refuse an earlier time; honest callers that waited for the lock are refused, and nothing checks the result against the counters | FR-004 forbids that refusal |
| Stop once `quota_calls` permits are found | Shorter for a young grant | An added receipt beyond the counter goes unseen, and a long-unused grant still costs a long pass |
| A cache in the process | No help for `check`, which runs once | A second source of truth, against FR-005 |
| One filter condition for each chain, its first windowed mandate | One condition less to choose | A single chain need not be linked, so a second windowed mandate's history can be missed and reported as a contradiction |
| Read no history for an unlinked chain | One condition always | A contradiction on such a request would be recorded as a denial and not raised, against the spec's failure cases; counters raise it today |
| Count with each permit's own time | Keeps a mistyped far-future permit from using up a limit | Lets one extra bound through after a clock goes back |
| Refuse a decision time earlier than the newest charge | Simple to explain | Refuses honest callers and does not stop a jump forward |

The choices of spelling, window shape, delegation, evidence and carried history, with their alternatives, are in the [spec's clarifications](spec.md#clarifications).

### Shape of the usage that a caller supplies

| Alternative | Why not |
| --- | --- |
| A field in `MandateUsage` | A mandate with only a window limit would then need a `per_mandate` entry, which turns the absent tag of a lifetime call entry into zero and changes evidence bytes |
| `Option<WindowLength>` inside `Quota::Calls` and `Quota::Sum` | Every existing match and constructor changes, and a match that ignores the field reads a window limit as a lifetime limit |
| A second argument to every gate function | Changes signatures that HF-203 and HF-212 call |
| **Taken:** two new `Quota` variants and a `windows` map beside `per_mandate` | An exhaustive match must name them. A struct literal of `QuotaSnapshot` stops building, which forces the recheck in code that has one |

### Where the time is read

Outside the transaction, as today. The guarantee on decision times holds for any order of readings. Reading inside would tighten the true-time guarantee by at most the lock wait, would not apply to `check --now` or `authorize_at`, and would change signatures that two unmerged stories also change.

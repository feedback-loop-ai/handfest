# Plan: list and search authorization with per-row filtering (HF-204)

Planning base: `0c6879fb957f544b66edcb10811ffd7184ab5341`. Change `077-hf-204`. The approved
requirements are `spec.md`. Related: `research.md`, `data-model.md`, `contracts/README.md`,
`quickstart.md`, `repos.yaml`.

## Approach

Add one list judgment in `handfest-core`, one list write path in `handfest-ledger` and one
`ListGate` in `handfest-pep`, each in new modules beside the resource gate of HF-203. The server
hands over rows of one collection, their facts, their fields and a match function. The gate alone
filters, orders, pages, charges and returns.

No ledger schema change, no new receipt field, frame, scope or refusal code, no change of existing
evidence bytes and no new dependency. The design therefore needs no operator decision.

### The important tradeoff

Filtering before ordering and paging means that the server must hand over every candidate, and
that the gate judges each of them on every call. One call is bounded to 1,000 candidates, and a
larger collection must be split into fixed partitions. The cheaper design, where the server
queries, cuts and pages and then asks the gate about the rows of one window, leaks: short pages,
gaps and continuation cursors all move with hidden rows. A simpler wrapper, one `ResourceGate`
call per row, publishes one receipt per row and charges per row. Both are compared in
`research.md`.

### The ten design questions

1. **The two checks.** The call check asks once, for the list action on the collection ID: tenant,
   grants, clock, proofs, actor key, revocations, request, vocabulary, the list action and each
   read field's action in every grant's `ALLOW`, the collection in every `ON`, the policy, and the
   `context.time` conditions. Its facts are the clock and the gate's totals. The row check asks,
   for each read field's action on the row ID: every `ALLOW` and `ON`, the vocabulary, the policy,
   then every condition on the facts observed for that row. Today's grammar and profiles suffice:
   `ALLOW` names field actions and the list action, `ON` names the collection and the rows, `WHERE`
   holds row conditions, `LIMIT` the unit.
2. **The order.** Visibility, match, sort by order value then row ID, drop up to the cursor
   position, take the page. The safe order is the easy one because the server is given no point at
   which to cut: its view returns all candidates, `matches` sees permitted searchable fields of one
   row and no ID, and `order_value` sees one permitted value. The server still owes: rows chosen
   without regard to term or cursor, one consistent state, independent rows, IDs without sequence.
3. **Hidden rows.** The adapter prevents any dependence of page, page size, cursor, refusal, error
   and charge on hidden rows, shown with paired collections. Stated limits: timing and contention,
   row 12 (more than 1,000 candidates), the public totals of summed fields, the difference between
   the remaining budget and a page total, the order value and ID inside a cursor, shared-sequence
   IDs, and whatever server code does outside the gate. The full table is in `spec.md`.
4. **Unknown and failed rows.** The row is left out. Refusing the call would let one hidden row
   change every answer. The call record lists it with a typed cause that separates a defect (fact
   unknown, stale, contradictory, field unreadable, duplicate ID) from a denial. The caller sees
   nothing of it.
5. **Projection.** A row is its ID and exactly the asked fields. A field outside `ALLOW`, or not
   declared by the collection, refuses the whole call before the collection is opened. A field
   excluded only for particular rows leaves those rows out. Nothing is masked or dropped.
6. **Cursors.** A tag under the server's cursor key over caller key, tenant, chain mandate IDs,
   list action, collection, term, fields, order field and position. It grants nothing: each page is
   a new full call. It binds no policy, collection version or page limit, so a changed grant or
   collection applies to the next page. Only the order value and ID of the last returned row are
   inside it, both already shown or orderable by the caller's own permitted data.
7. **Quota.** `calls` counts one per permitted list call. `sum(field)` charges the exact total over
   returned rows. A per-row unit is a sum of the description's row-count field, which the gate
   counts as one per returned row. Charged in the permit transaction before any row is released. A
   page over a limit refuses the whole call and is never cut. Hidden rows are never summed.
8. **The receipt.** One receipt per call. The evidence blinding of a list receipt is
   HMAC-SHA-256(call secret, canonical statement of scope, candidates, outcomes, returned values
   and positions). The existing evidence digest therefore binds them, and no one without the secret
   can confirm a guess. An auditor re-runs `authorize_list` over the kept call record, secret,
   cursor key and server inputs and compares receipt bytes.
9. **Bounds.** At most 1,000 candidates, page limit 1 to 100, 1 to 16 fields, term 256 bytes, field
   value 65,536 bytes, order value and row ID 256 bytes, cursor 2,048 characters. Work is bounded
   by candidates times read fields times grants. A larger collection is split into partitions that
   are collections of their own.
10. **Single actions.** The list modules call the existing judgment through two small crate-private
    seams. Receipt bytes, reasons and charges of the single gate and evaluators are frozen from the
    planning base before those seams are cut.

Choices with a second defensible answer, the safer one taken: rows with defects are left out, not
refused; over-limit pages are refused, not cut; a disallowed field refuses the call, not omitted;
signed conditions are row conditions, not collection conditions; a cursor binds no collection
version. Each alternative is recorded in `research.md`.

### Judgment in handfest-core (proposed, FR-002, FR-003, FR-005 to FR-008, FR-013 to FR-015)

New `crates/handfest-core/src/gate/list.rs` with the submodules below, declared by `mod list;` and
a `pub use` in the existing `crates/handfest-core/src/gate.rs`.

| Proposed file | Holds |
|---|---|
| `gate/list/description.rs` | Collection description and its validation against the definition (FR-001, FR-004) |
| `gate/list/row.rs` | `admit_row` and `judge_row` (FR-003, FR-013) |
| `gate/list/page.rs` | Duplicate IDs, order, position, page, limit totals (FR-005, FR-007, FR-008) |
| `gate/list/statement.rs` | Canonical statement and blinding derivation (FR-014, FR-015) |
| `gate/list/cursor.rs` | Cursor codec and tag (FR-011, FR-012) |
| `gate/list/mac.rs` | HMAC-SHA-256 over the existing `sha2`, checked with RFC 4231 vectors |

Shared edits, all additive:

- `gate/evaluation.rs`: one `pub(crate) use quota::evaluate_quota;`.
- `gate/profiled.rs`: a `pub(super) fn seal_ruling` that takes the check as a closure;
  `evaluate_and_seal` delegates to it.
- `receipt/evidence.rs`: `encode_supplied` becomes `pub(crate)`; `EvidenceBlinding` gains a
  crate-private reader. No public accessor and no change of encoded bytes.

Call check (FR-002, FR-004). Rows 1 to 8 reuse `screen_resource` with the list action on the
collection. A refusal of rows 1 to 5 is returned as it is. Then, in order: list request validity
(rest of row 5); the screen's vocabulary and scope refusals (rows 6, 7); field actions in `ALLOW`
(row 7, after list action and collection of every grant, by `check_profiled_scope` on a request
for the field action on the collection); the screen's policy refusal (row 8);
`context.time` conditions (row 9); the cursor (row 10). Every `RefusalCause` is matched without a
wildcard. Rows 11 and 12 are `refuse_list_source`, which repeats rows 1 to 10 first.
`authorize_list` refuses more than 1,000 candidates itself, so a caller of core cannot skip the
bound.

Row check (FR-003). In order: row ID form; for each read field action the vocabulary, `ALLOW`,
`ON` and policy; then facts. The judgment drops any supplied row-count fact and supplies the value
one itself, runs `check_required_facts`, requires every condition of every grant to be known true,
and refuses a negative summed value. A test compares it with `authorize_resource` under a grant
without limits.

Charge (FR-008). For every grant and limit, an exhaustive match on `Quota`: calls go to
`evaluate_quota` unchanged; for sums the gate adds the returned rows with checked decimals, puts
the totals in one synthetic fact set and calls `evaluate_quota`, which stages the charges. A new
`Quota` variant does not compile until the list judgment handles it.

Receipt (FR-014, FR-015). `authorize_list` is pure and is also the replay function. Refusals of
rows 3 to 9 use the call statement as blinding input; permits and row 13 use the full statement,
which adds the starting position, every candidate with supplied facts, outcome, order value and
match, the returned rows and the next position. Rows 1 and 2 keep the existing digest-free
receipts.

### Write path in handfest-ledger (proposed, FR-009, FR-010)

New `src/list.rs` (seam: `ListCall`, `ListLedger`, `TransactionalListLedger`), new
`src/write_list.rs` declared inside the existing `src/write_resource.rs` so that it reuses the
private read of revocations, tip, usage and clock and the one append and charge of `write.rs`, and
new `src/anchored_list.rs` declared inside `src/anchored_resource.rs`. `src/lib.rs` gains the
modules and exports. One `BEGIN EXCLUSIVE` transaction per call; no server match, order, fact or
field code runs inside it. Screening writes nothing when clear. A version 1 ledger is refused at
screening. Permits are anchored like resource permits.

### Entry point in handfest-pep (proposed, FR-001, FR-005, FR-006, FR-009, FR-012, FR-013)

New `src/list.rs` and `src/list/record.rs`: `ListGate::new(policy, reference, definition,
description, ledger, clock, cursor_key)`, `list`, `refuse_unverified`. The call takes an `open`
function that returns a view with `candidates`, `facts`, `field`, `order_value` and `matches`.
Order of one call: screen; open; read candidates; refuse rows 11 or 12; for each candidate
`admit_row` (no fact is asked for a row outside grant or policy), facts, clock, `judge_row`, then
read the asked and order fields and match; commit; build the page from the committed permit. The
view is held until the call returns. `src/lib.rs` gains exports and its module text; two comments
in `src/chain.rs` name the list gate.

### Reference adapter (proposed, FR-016, FR-017)

New `crates/handfest-pep/examples/list_server/` with `main.rs`, `server.rs` and
`mailbox-list-v1.json` (definition `mailbox.list.v1`): an in-memory synthetic mailbox, list action
`mail.message.search` on `folder`, field actions `mail.code.read`, `mail.headers.read`,
`mail.body.read` and `mail.date.read` on `message`, facts `message.label` and `message.count`
(decimal, unit `rows`), newest first through `order_value`. The owner signs the root and a
narrowed code-only child for label `signin`. The order field's action must be in `ALLOW` even when
it is not asked for. Existing definitions and their digests are untouched, and the existing
`examples/resource_server` stays byte for byte.

### Trust boundaries (FR-011, FR-013, FR-018)

- Caller to server: term, field names, limit and cursor are untrusted and bounded before use. The
  caller receives the page and cursor, or a fixed reason and code, and never the call record.
- Server to gate: the server is trusted for the verified chain, caller identity, tenant, the
  candidate set, facts, fields, a consistent state, the cursor key and each call's blinding secret.
  Nothing checks these.
- Gate to server code: `matches` and `order_value` receive permitted values of one row. No type
  stops server code from reading its own store; that is a duty, not a guarantee.
- Gate to ledger: the receipt carries no row ID, value, fact or term. Page totals of summed fields
  are public in it.
- Operator: the call record holds row IDs, facts and outcomes. Its debug form is redacted.

### Errors (FR-002, FR-004, FR-012)

Rows 1 to 9 and 13 keep the existing codes and reasons; a field action outside `ALLOW` gives the
existing `profile_action_not_allowed` with code 14. Code 1 carries `invalid_list_request`, `cursor_mismatch`, `resource_unavailable` and
`too_many_candidates`. Ledger failures are `LedgerError` as in HF-203 and release no row. New
typed causes are `ListCause`, `RowCause`, `ListRequestError` and `ListDescriptionError`; they hold
declared field names and hop numbers, never caller or row values. `RefusalCause` is not changed.

### Compatibility and migration

Additive public API only. No schema, frame, code or digest change, so earlier readers read list
receipts, subject to the profile codes they already need. No migration and no new data at rest in
Handfest. Embedders that decided lists with `ResourceGate` under a list action keep working, and
that gate still filters no row.

### Affected paths

Existing files, additive edits only:

- `crates/handfest-core/src/gate.rs`, `crates/handfest-core/src/gate/evaluation.rs`,
  `crates/handfest-core/src/gate/profiled.rs`, `crates/handfest-core/src/receipt/evidence.rs`
- `crates/handfest-core/src/gate/resource.rs`, `crates/handfest-core/src/receipt/mod.rs` (comments)
- `crates/handfest-ledger/src/lib.rs`, `crates/handfest-ledger/src/write_resource.rs`,
  `crates/handfest-ledger/src/anchored_resource.rs` (module lines and exports)
- `crates/handfest-pep/src/lib.rs`, `crates/handfest-pep/src/chain.rs` (exports and comments)
- `scripts/check-hf203-documents.py` (one restated statement, see the exceptions)
- the documents in the table below

Proposed source: `crates/handfest-core/src/gate/list.rs`,
`crates/handfest-core/src/gate/list/description.rs`,
`crates/handfest-core/src/gate/list/row.rs`, `crates/handfest-core/src/gate/list/page.rs`,
`crates/handfest-core/src/gate/list/statement.rs`,
`crates/handfest-core/src/gate/list/cursor.rs`, `crates/handfest-core/src/gate/list/mac.rs`,
`crates/handfest-ledger/src/list.rs`, `crates/handfest-ledger/src/write_list.rs`,
`crates/handfest-ledger/src/anchored_list.rs`, `crates/handfest-pep/src/list.rs`,
`crates/handfest-pep/src/list/record.rs`,
`crates/handfest-pep/examples/list_server/main.rs`,
`crates/handfest-pep/examples/list_server/server.rs`,
`crates/handfest-pep/examples/list_server/mailbox-list-v1.json`.

Proposed tests, checks and records: `crates/handfest-core/tests/single_action_frozen_tests.rs`,
`crates/handfest-core/tests/list_judgment_tests.rs`,
`crates/handfest-core/tests/list_statement_tests.rs`,
`crates/handfest-core/tests/common/list_cases.rs`,
`crates/handfest-ledger/src/write_list_tests.rs`,
`crates/handfest-ledger/tests/list_ledger_tests.rs`,
`crates/handfest-ledger/tests/common/list.rs`, `crates/handfest-pep/tests/common/list_gate.rs`,
`crates/handfest-pep/tests/list_gate_tests.rs`, `crates/handfest-pep/tests/list_paired_tests.rs`,
`crates/handfest-pep/tests/list_order_tests.rs`,
`crates/handfest-pep/tests/list_example_tests.rs`,
`crates/handfest-cli/tests/list_audit_cli_tests.rs`, `scripts/check-hf204-documents.py`,
`docs/reference/list-gate-delivery.md`.

### Documents and comments this story makes false or incomplete

Found by searching all tracked Markdown, Rust sources, examples and scripts for the resource
gate's names, "only", "every version 2 permit", per-row and list wording and `HF-204`. The
implementing tasks repeat the search on the finished tree.

| Place | Statement today | Change |
|---|---|---|
| `docs/reference/decision-receipts.md:7` | Only the resource gate's ledger methods record a profile-aware decision; the producer list names no list function | False. Restate with both gates and add the list functions |
| `docs/reference/decision-receipts.md:15` | Resource functions bullet is the only embedding write path | Add the list functions |
| `docs/reference/decision-receipts.md:111` | History of writers ends before lists | Add HF-204 |
| `docs/reference/decision-receipts.md:141` | A sum records the delta "evaluated on a mandate for this decision" | Add that a list delta is the total over returned rows |
| `docs/reference/decision-receipts.md:199` | `TrustPolicy` comes after a permit or, in the resource gate, before observation | False for the list gate. Name it |
| `docs/reference/decision-receipts.md:203` | Codes 31 to 47 come from the resource gate's ledger methods | Add the list gate |
| `docs/reference/decision-receipts.md:237` | Digest scope of policy and scope denials names the resource gate only | Add the list gate |
| `docs/reference/decision-receipts.md:244` | Scopes 21 to 23 by producer | Add the list gate: 21 and 22, never 23 |
| `docs/reference/decision-receipts.md:264-270` | Replay inputs table has no list decision | Add the call record, secret and cursor key and `authorize_list` |
| `docs/reference/decision-receipts.md:291-294` | The host's blinding value is the digest blinding | False for lists. State the derivation |
| `docs/reference/trust-policy.md:178` | The policy is asked before the resource is opened | False for row rules of a list. Add a list bullet |
| `docs/reference/trust-policy.md:258` | Names `ResourceGate` and its functions as the profiled calls under a policy | Incomplete. Add the list gate |
| `docs/guides/embedding-facts.md:11` | Enforcement goes through the resource gate | Keep the sentence; the next sentence sends lists and searches to the list gate. Add the list section |
| `docs/guides/embedding-facts.md:111` | A receipt publishes each permitted request's cost | Incomplete. Add the page total |
| `docs/guides/domain-profiles.md:20,25,246` | The resource gate is the one enforcing entry for embedders | Add the list gate |
| `docs/guides/README.md` | Task table has no list task | Add it |
| `docs/security-model.md:149,150` | Embedding enforcement ends at the resource gate | Add an HF-204 bullet with the limits |
| `docs/status.md:14,70` | The crate row and feature rows name one gate | Add the list gate |
| `ARCHITECTURE.md:48,50,51,131,158,169` | "beside it a gate"; component and write path lists | False at 169. Add the list judgment, write path and `ListGate` |
| `crates/handfest-core/src/gate/profiled.rs:142-143` | Every version 2 permit of a profiled request comes from `evaluate_and_seal` | False. Name `seal_ruling` and both callers |
| `crates/handfest-core/src/gate/profiled.rs:184-185` | Only two functions permit | False. Add `authorize_list` |
| `crates/handfest-core/src/gate/resource.rs:1` | "The one judgment" of an embedding server | False. Say it judges one action |
| `crates/handfest-core/src/receipt/mod.rs:210-211` | As `decision-receipts.md:199` | Name the list gate |
| `crates/handfest-core/src/receipt/evidence.rs:68` | "There is ... no accessor" | False. Say no public accessor and that the list judgment derives from it |
| `crates/handfest-pep/src/lib.rs:3-4` | "beside it the gate" of an embedding server | False. Two gates |
| `crates/handfest-pep/src/chain.rs:56,116` | Envelope-only verification feeds `ResourceGate` | Incomplete. Add `ListGate` |

Searched and left unchanged: `README.md`, `docs/reference/cli.md`, the quickstart and folder
guides and the plugins (their `calls` wording stays true), `crates/handfest-ledger/src/resource.rs:55`
(it speaks of the resource gate only), `crates/handfest-ledger/src/write.rs:80` and
`crates/handfest-pep/src/facts.rs:51` (true as written), and the delivery records of earlier
stories, which are history.

Left stale on purpose, refreshed once before the release rehearsal: `docs/product-brief.md` rows at
lines 137 (HF-204 proposed), 252 (contract question), 272, 274, 275 (core, ledger and gate members
name no list support), 278 (list filtering proposed) and 288 (embedded authorization);
`docs/reference/p256-review-packet.md` checksum rows for `crates/handfest-core/src/gate.rs` (lines
172 and 218) and `crates/handfest-core/src/gate/evaluation.rs` (lines 173 and 219). Neither file is
edited.

### Recheck list

| Story | Recheck when it merges with this one |
|---|---|
| HF-103 | It owns the load-sensitive `hf903_http_tests`. Repeat the concurrent and busy-ledger list tests under its deadline changes |
| HF-206 | The exhaustive match in the list totals must handle `WindowCalls` and `WindowSum`. `write_list.rs` must load window usage for the chain before judging, or window limits refuse every list. Its `sum_key` in `profile/validation.rs` must name the fields totalled. Its `evaluate_quota` and `write.rs` changes must keep `seal_ruling` and the append used by `write_list.rs`. The call record and replay must carry window usage. No signed limit may be ignored |
| HF-207 | A list call has no operation identity. Its schema upgrade, history entry hash, audit and reconcile changes must accept list receipts and their charges. Its visibility changes in `receipt/codec.rs` and `receipt/evidence.rs` overlap ours |
| HF-208 | A wait or stream must not treat a cursor or a returned page as authority and must recheck each page. This story adds no event |
| HF-211 | A broker must decide lists through the list gate or refuse them, never through the single gate, which filters no row |
| HF-212 | Replay must reach `authorize_list` with the call record, secret and cursor key, or say that list decisions are not captured. Stored records must commit with the receipt on plain and witnessed ledgers for every appending list method, redacted like the call record. `lib.rs` and write path conflicts, and the sentence in its replay reference |

HF-209 builds on this story's cases. HF-210 pilots are out of scope.

## House rules

- SOLID and DRY: the list path is new modules; it reuses the screen, the scope, vocabulary, fact,
  quota, seal and append functions instead of copying them. `ListLedger` is its own narrow trait.
  Description, clock, policy and server code are injected.
- One home for each security rule: statement, cursor and MAC each have one module.
- Config over code: the definition and policy stay closed schemas; the description is typed; no
  `serde_json::Value` enters core or the gate.
- YAGNI: one list action, one order, one match function, no server cursor state, no direction flag.
- Exhaustive matches without wildcards over `RefusalCause`, `Quota` and every new enum.
- Core stays `no_std`, with no clock, randomness or I/O; secrets and keys come from the server.
- Zero unsafe, typed errors, `#[expect]` with reasons only, limits of 100 lines per function, 800
  per production file and 2,000 per test file. No new dependency; MIT OR Apache-2.0.
- Fail closed: unknown rows are left out, unsupported descriptions are refused at construction,
  uncertain commits release no page.

Exceptions, stated:

1. `scripts/check-hf203-documents.py` requires the sentence of `decision-receipts.md:7` that this
   story makes false. Its required text is replaced by the longer sentence naming both gates, and
   `scripts/check-hf204-documents.py` lists the old sentence as false. No other statement, test or
   assertion changes: every other required sentence of the HF-202, HF-203 and HF-205 checks is
   kept word for word, and list text is added beside it.
2. HMAC-SHA-256 is written in core over `sha2` to keep the dependency set unchanged, and checked
   against published vectors.

## Verification

`scripts/check-hf204-documents.py` also refuses print and log macros in the new library files.

Commands, run from a clean tree: `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`,
`cargo test --workspace --locked`, the same clippy and test with `--all-features`, the
`handfest-core` `--no-default-features` and `thumbv7em-none-eabihf` steps of CI, and
`python3 -I scripts/check-hf204-documents.py` with `--self-test`, then the HF-202, HF-203 and HF-205
document checks. Line and branch coverage of added and changed production lines must be 100 percent
with default and all features, measured as in the HF-203 delivery record. Coding starts by freezing
single-action values at the planning base, before any shared file is edited. Each guard is removed
once on a disposable copy, its test must fail, and the delivery record names both. Disposable copies
use their own `CARGO_TARGET_DIR` and are deleted. Concurrency uses barriers and observed state.

| Requirement | Design | Evidence |
|---|---|---|
| FR-001 | `ListGate`, description validated at construction, no caller-supplied time, usage or judgment | `list_gate_tests` |
| FR-002 | Call check over the screen, list action on the collection | `list_judgment_tests`, `list_gate_tests` |
| FR-003 | `admit_row` and `judge_row`, limits never consulted | differential test against `authorize_resource` |
| FR-004 | Description and request validation before open; rows are ID plus asked fields | `list_gate_tests` |
| FR-005 | Fixed order in `page.rs`; server sees one permitted row or value | `list_order_tests` |
| FR-006 | Hidden rows enter only the blinded digest | `list_paired_tests` |
| FR-007 | Page and cursor computed from visible matching rows only | `list_paired_tests` |
| FR-008 | Exhaustive quota totals and the gate's own row count | `list_order_tests`, `list_judgment_tests` |
| FR-009 | One exclusive transaction, no server match or field code inside, refuse not cut | `write_list_tests`, `list_order_tests` |
| FR-010 | Current layout, plain and witnessed, version 1 refused at screening | `list_ledger_tests`, `list_audit_cli_tests` |
| FR-011 | Keyed tag over caller, grants, query and position, 2,048 limit, constant-time compare | `list_statement_tests` |
| FR-012 | Each page is a full call | `list_order_tests`, `list_gate_tests` |
| FR-013 | Typed `RowCause` in the call record; redacted debug forms | `list_gate_tests` canaries |
| FR-014 | Derived blinding over the canonical statement | `list_statement_tests` |
| FR-015 | `authorize_list` as the replay function | `list_statement_tests`, `list_ledger_tests` |
| FR-016 | `examples/list_server` | `list_example_tests` |
| FR-017 | Frozen values, unchanged existing tests | `single_action_frozen_tests` |
| FR-018 | Guide section, references, recheck and stale rows | `check-hf204-documents.py` |

| Criterion | Deterministic check; it fails when the named guard is removed |
|---|---|
| SC-001 | Mixed folder under condition, `ON` selector, policy row rule and narrowed child; refused field, undeclared field, unsupported description; term only in an unreadable field. Guard: each row check |
| SC-002 | One differing case per row 1 to 13 with reason, code, one denial, no charge, no rows, open count for rows 1 to 10, and adjacent pairs for order. Guard: each call check |
| SC-003 | Paired collections differing in hidden rows of every left-out kind, matching, first, last, between, sharing a visible ID; whole traversals at several page sizes; receipts equal except digest, receipt hash, previous hash. Guard: filtering removed or moved after match, sort or page |
| SC-004 | Page lengths and cursor at, below and above boundaries; all hidden equals empty; recorded arguments of `matches` and `order_value`. Guard: the take and the argument filter |
| SC-005 | Exact charges for full, partial and empty pages on both hops; row count the server cannot state; smallest overflow refuses without charge, smaller limit passes; hidden large values have no effect. Guard: totals over returned rows |
| SC-006 | One call or unit left while a second call completes inside the first one's observation; revocation, time and aged fact between observe and commit; failure after each write step and at commit yields no page. Guard: rejudging in the transaction |
| SC-007 | Traversal visits each visible row once, ties included; each binding changed, a byte changed, another key, overlong cursor give row 10; hidden inserts and removals change nothing. Guard: each tag input |
| SC-008 | Every left-out cause in the record with an unchanged answer; canaries absent from receipts, reasons, errors, display and debug. Guard: each cause and redaction |
| SC-009 | Permits and evaluated denials reproduced byte for byte; altering each bound part changes the digest; two secrets differ. Guard: each statement member |
| SC-010 | The reference adapter and tests run offline, name no socket |
| SC-011 | Frozen receipt bytes, reasons and charges from the planning base; existing tests unchanged |
| SC-012 | Document check with self-test; format, lint, tests for default and all features; coverage of new and changed code |

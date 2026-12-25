# HF-209 design · One table of read and wait cases, run through two local adapters

## Approach

Add one example to `handfest-pep`, `examples/mail_conformance`. It holds a synthetic mail server core over the three existing gates, two adapters that only translate wire bytes, the published fixtures with one case table, and a runner that replays every case through both adapters. Tests, one document check and three reference pages sit beside it. There is **no library change**, no new crate, dependency, frame, receipt field, refusal code or ledger layout, no socket, and no existing definition or fixture changes. [Specification](spec.md) · [Alternatives](research.md) · [Data](data-model.md) · [Interfaces](contracts/README.md) · [Proof](quickstart.md)

No statement of this story says that Swarmail supports, has agreed or passes any of it. No Swarmail build was run or contacted.

This phase has no Cargo toolchain, so nothing below is a build or test result. Source was read at `45bc33ed` and again at `08acaa72`, and the nine `check-hf2*-documents.py` scripts passed at both. No requirement defect was found. The design needs no operator decision under the commission's stop rule.

The analysis at `3934f940` returned six design findings. This revision corrects them: published grants all verify and the runner damages the presented one; a fourth tamper states an unknown operation; the adapter seam is `parse` and `frame` everywhere; IDs with `/` and `*` have named proofs; every fixture value carries a marker and the table states what each session sees; and each claim of SC-003 and SC-006 has a guard.

The analysis at `2c7d4d50` returned two more design findings. This revision corrects them: [the time of a notice](data-model.md#state-and-constraints) is defined for a clock that goes back, with two cases; and a test proves that a push is written inside the use. Rechecking the artifacts for this revision also found that no step could state a fact 29 seconds old, that the expected bytes of a page named no source for its cursor and that the diff command of the quickstart matched no library file. All three are corrected. The task list is to be regenerated from these files.

### Current behavior (existing files)

| Path | Symbols and present behavior |
| --- | --- |
| [pep `resource.rs`](../../crates/handfest-pep/src/resource.rs) | `ResourceGate::new`, `enforce`, `refuse_unverified`, `Operation`, `Caller`. The signed `ALLOW` and `ON` terms and the trust policy are judged before `open`. `ViewUnavailable` records `resource_unavailable` and charges nothing. |
| [pep `list.rs`](../../crates/handfest-pep/src/list.rs) | `ListGate::new`, `list`, `refuse_unverified`, `ListView` (`candidates`, `facts`, `field`, `order_value`, `matches`), `ListRecord::left_out`. No total. A row whose asked field gives `None` is left out as `row_unreadable`. |
| [pep `wait/`](../../crates/handfest-pep/src/wait/mod.rs) | `WaitGate::new`, `register`, `deliver`, `check`, `canceller`; `WaitLimits`, `MonotonicClock`, `ServerRevocations`. One call at a time. `deliver` and `check` return every ending; an exhausted call limit is found by a delivery only. |
| [ledger `sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs) | `SqliteLedger::record_denial`, `record_revocation`, `list_receipts`. A ledger file that is overwritten answers each call with an error, as the run broker's tests show. |
| [pep example `resource_server`](../../crates/handfest-pep/examples/resource_server/main.rs) and its neighbours | `resource_server`, `list_server`, `wait_server`, `run_broker`, each with its own definition. None has a table of cases, pushes to a caller or an identity rule. |
| [`mailbox-read-v1.json`](../../crates/handfest-pep/examples/resource_server/mailbox-read-v1.json), [`mailbox-list-v1.json`](../../crates/handfest-pep/examples/list_server/mailbox-list-v1.json), [`mail-v1.json`](../../docs/examples/domain-profiles/mail-v1.json) | The three mail definitions. None has both a search action and the two facts, and none may be edited. |
| [`handfest-mcp`](../../crates/handfest-mcp/Cargo.toml), [`handfest-http`](../../crates/handfest-http/Cargo.toml) | No profile definitions: a profiled grant is refused with `profile_context_required` ([guide](../../docs/guides/domain-profiles.md#1-where-profiles-work)). |

### Design answers

The specification's [clarifications](spec.md#clarifications) give the choices for the ten commissioned questions and their alternatives. In code they become:

1. **Profile.** `suite/mail-access-v1.json`, ID `mail.access.v1`, pinned by the SHA-256 of its exact bytes. [Data](data-model.md#the-definition).
2. **Code only.** One function of the store, `Message::code`, returns a code only for 4 to 12 ASCII letters and digits. The direct read, the list field, the search term and the choice of events all go through it. Replies are one closed enum.
3. **Identity.** One module, `identity.rs`, is the only maker of a mailbox ID from an address. The core calls it for every operation, so both adapters get it. [Data](data-model.md#the-directory-and-the-identity-rule).
4. **Adapters.** `rest.rs` and `mcp.rs` are stateless functions from wire bytes to `Option<Operation>` and from a `Reply` to wire bytes. They are never given the server, so they hold no state and no decision. [Interfaces](contracts/README.md#adapters).
5. **Cases.** `suite/cases.json`, version `handfest.mail-conformance/v1`. [Data](data-model.md#the-case-table).
6. **Facts.** The store's view states `message.from.domain` as `mail.store` and `message.auth.dmarc` as `mail.authenticator`, for the resource of the question. A fault step changes one of them in one of five named ways, or states how long ago it was read, which gives the sixth fault, `stale`, and its accepted control.
7. **Waits.** `events.rs` keeps, beside the wait gate, one entry for each registration: caller, watched folder, part, kind and the deadline for its notice. [Data](data-model.md#state-and-constraints).
8. **Agreement.** The runner compares each adapter's bytes with the bytes that the table's expected reply must have, and then the two traces with each other: operations, replies, receipts, reasons, left-out rows, opened messages and endings.
9. **Mapping.** `docs/reference/mail-conformance-mapping.md`, checked against the table. [Planned rows](data-model.md#the-mapping).
10. **Home.** The example and its tests. A request refused before a gate is recorded through the ledger's `record_denial` with fixed words, as `run_broker` does.

### Readings that design fixes

The specification leaves these to design. Each takes the safer side; [research](research.md#alternatives) has the alternatives.

* **A ledger failure while an event is delivered sends nothing.** The specification's `Server fault` row is the reply to a request. A fault sent for an event would tell the subscriber that something arrived. The operator's notes get the fault and the registration stays.
* **The REST routes use no query.** Lists, waits and subscriptions take a JSON body, so no percent-decoding exists anywhere. A path with a query is badly formed.
* **A subscription or wait that opens sends nothing.** The closed set has no acknowledgement. The request is answered by its event, or by the notice that it ended.
* **The server's folders are a fixed set.** A list of another folder is refused as unavailable. A registration on one opens and never gets an event, as the wait gate judges a registration without opening anything.
* **A clock that goes back does not hasten a notice.** The gate ends every registration at once; the server still waits until the lifetime has passed on a clock that did not go back, or until a set-back clock has passed its registration reading by the lifetime.
* **A published fixture key is drawn at random and never written.** `generate` signs a whole new set and drops the keys. The table names no key, so it holds for every set.
* **A reason that quotes a generated ID is stated as a template,** such as `{mandate:alpha-code}`, which the runner fills from the published files.

### Design

All paths are under `crates/handfest-pep/`.

| Proposed path | Holds | Line budget |
| --- | --- | --- |
| `examples/mail_conformance/.gitattributes` | `suite/*.json text eol=lf`, so that a checkout cannot change the pinned bytes | 2 |
| `examples/mail_conformance/main.rs` | Modules; with no argument, replays the table on both adapters and prints one line for each case; `generate <dir>` | 80 |
| `examples/mail_conformance/closed.rs` | `Operation`, `Part`, `Field`, `Reply`, `Row`, `Channel`, `Adapter`: all that an adapter may name | 120 |
| `examples/mail_conformance/identity.rs` | Address form, `Directory`, `DirectoryError`, forms of mailbox, folder and message IDs | 180 |
| `examples/mail_conformance/store.rs` | Messages, the code form, [the served values](data-model.md#messages-markers-and-hidden-values), the fact view and its faults, the observation hook | 250, built 356 |
| `examples/mail_conformance/server.rs` | `Server::request`: identity, then the resource or list gate, and the refusals recorded before a gate | 350, built 432 |
| `examples/mail_conformance/events.rs` | Registration, `arrive`, `tick`, `Outlet`, notices, the operator's notes | 300 |
| `examples/mail_conformance/rest.rs`, `mcp.rs` | The two `Adapter` values | 180 each |
| `examples/mail_conformance/fixtures.rs` | Reads the published files, refuses unknown versions and members, verifies what it loads | 250 |
| `examples/mail_conformance/generate.rs` | The grant texts, the revocations, the trust policy and their signing | 350 |
| `examples/mail_conformance/table.rs` | The typed form of `cases.json` | 250, built 524 |
| `examples/mail_conformance/client.rs` | `Client`: for each adapter the request bytes of a step and the exact bytes of an expected reply, written apart from the adapter | 250, built 310 |
| `examples/mail_conformance/runner.rs` | One run for each case and adapter, the controlled clock, the comparisons, `RunError` | 600, built 771 |
| `tests/mail_conformance/` | One test target: `main.rs` with `adapters.rs`, `disclosure.rs`, `identity.rs`, `facts.rs`, `waits.rs`, `runner.rs`, `published.rs` | 2,000 each at most |

The `suite/` files are published fixtures that `generate` and hand edits make and that are checked in; they are not build output, so `repos.yaml` lists them. The test target takes the example's modules by `#[path]`, as the other example tests do; its `identity.rs` and `runner.rs` share a name with a module of the example and are declared there as `identity_proof` and `runner_proof`. Its `main.rs` also holds the run of the whole table, and its `runner.rs` requires every case ID that the two pages write out.

**Order of a request in the core.** (1) No operation: record `bad_request`, reply `BadRequest`. (2) Address, folder or message ID not of an accepted form: the same. (3) The directory, within the caller's tenant, gives no mailbox: record `resource_unavailable`, reply `Refused`. (4) Verify the envelopes; a failure is the gate's `refuse_unverified`. (5) Call the gate. Every gate refusal is `Refused`; a `LedgerError` is `Unavailable`. Nothing else decides.

**The three gates** are `ResourceGate` for reads, `ListGate` for lists and searches and a `WaitGate` over its own `ResourceGate`, under one definition, one policy and one ledger file, each with its own handle and the revocation authenticator. The wait gate has `ServerRevocations::StoredOnly` and a maximum revocation age of one second.

**Events.** `arrive` stores the message and, in registration order, offers it to each open registration of its folder whose part the message carries, each with `deliver`. The use calls `Outlet::send` with the reply, so the push is written inside the use and nothing is queued. After a `Used` outcome a wait is cancelled and forgotten. Endings are noted for the operator and send nothing. `tick` calls `check`, notes its endings and then sends `Ended` for each entry whose notice [is due](data-model.md#state-and-constraints): by the greater elapsed time of two clocks, a clock that reads below its registration reading counting as zero. The core reads those two readings after `register` has returned, so they are never earlier than the gate's.

**Proof that nothing is queued.** `Canceller` reports `use_may_be_running` only from the last judgment until the delivery returns ([table](../../crates/handfest-pep/src/wait/table.rs)). `Server::canceller(handle)` gives an operator the canceller and the registration's ID, and a test's `Outlet` cancels its own registration while `send` runs: the answer must be true, for a wait and for a subscription. A push written after `deliver` returns gets false. The test alone calls this method, so the example target states the expected dead-code lint for it with its reason.

**Errors.** `DirectoryError` (`DuplicateAddress`, `DuplicateMailbox`, `AddressForm`, `MailboxForm`), `FixtureError` (unreadable file, malformed member, unknown version, profile digest, signature, unknown name) and `RunError` (`Mismatch`, `Disagreement`, `Unsupported`, `NotRun`, setup). No error type holds message content.

**Trust boundaries.** Wire bytes are untrusted and end at an adapter. The caller's key, tenant and presented grants come from the session, which the table states and no wire form can. The fixtures are operator configuration, checked at loading. Grants and revocations are trusted only as far as their signatures and the policy allow. The server is trusted to keep the duties of the [embedding guide](../../docs/guides/embedding-facts.md#your-duties-to-the-gate); nothing checks that.

**Compatibility and migration.** No shipped interface, ledger, receipt or definition changes, so nothing migrates. `mail.access.v1` is new; the three existing mail definitions stay byte for byte. A change to a published file needs a new table version.

### Requirements

| Requirement | How the design meets it |
| --- | --- |
| FR-001 | The new definition file, pinned by digest in the table; a publication test compares its actions, kinds, facts, producers and ages with the specification's and checks the three other definitions unchanged |
| FR-002 | Reads, lists and events each use their gate; a reply with data is built only inside a gate's use or from a committed page |
| FR-003 | Cases `read.*` and `deny.*`, each denial beside a control that differs in one member |
| FR-004 | `Adapter` gives `parse` and `frame` over `closed` types alone, `frame` with a `Channel` for a reply or a push; a source check holds its imports to them |
| FR-005 | Exact bytes against the table, then trace against trace |
| FR-006 | Cases `read.code*`, `list.code-only`, `search.*`, `wait.*`, `push.*` under the code-only grants |
| FR-007 | A closed `Reply`, exact expected bytes, paired worlds and a marker search against what [the table says each session sees](data-model.md#messages-markers-and-hidden-values) |
| FR-008 | Worlds `paired-a` and `paired-b`; a marker in every value of every message of every world; random message IDs |
| FR-009 | `Message::code` is the one reader of the stored code |
| FR-010 | `identity.rs` in the core; `DirectoryError` at loading; pre-gate refusals with fixed words |
| FR-011 | The loader passes signed texts and the policy bytes unchanged; cases `id.grant-address` and `id.grant-other-id` permit nothing |
| FR-012 | The store's view and the fault steps; cases `fact.*` for six faults on a read, a list and a wait |
| FR-013 | `Operation` has no caller, tenant or fact; adapters refuse unknown members and operations; cases `wire.*` with [four tampers](data-model.md#operations-and-tampers) |
| FR-014 | Cases `push.*`, `revoke.*`, `age.*`, `fact.*.wait` with hooks at observation, commit and use |
| FR-015 | Deadline notices in `events.rs`; twin cases `notice.*` |
| FR-016 | The controlled clock and three hooks; no thread, sleep or time limit |
| FR-017 | [The case table](data-model.md#the-case-table), its relational members, and the version's pinned digest |
| FR-018 | The runner counts every adapter, case and step; `Unsupported` is an error; an adapter is reached through `Adapter` and `Client` alone |
| FR-019 | `docs/reference/mail-conformance.md` |
| FR-020 | `docs/reference/mail-conformance-mapping.md` |
| FR-021 | `docs/reference/mail-conformance-delivery.md` and the document check |
| FR-022 | [The table of sentences](#sentences-and-comments-that-this-story-makes-false) and [the recheck list](#recheck-list) |

### Sentences and comments that this story makes false

Found by searching `README.md`, `ARCHITECTURE.md`, `specs/architecture.md`, `docs/guides`, `docs/reference`, `docs/status.md`, `docs/security-model.md`, `docs/product-brief.md` and the comments under `crates` for mail, adapter, transport, fixture, example, conformance, the story numbers and the mail definitions' names. The tasks phase and the implementer repeat the search on their tree.

| File | Sentence or place | Change |
| --- | --- | --- |
| [`docs/status.md`](../../docs/status.md) | Opening paragraph, which lists what was added since `ef40b08` and ends "and the recheck of waits, streams and queued effects (HF-208) added since" | Restated to name this suite too, before those words, which the HF-208 document check holds; a new row beside the others |
| [product brief](../../docs/product-brief.md) | v0.2 milestone row for HF-209: both adapters "return the expected denial reason" | **Not edited.** Here the reason is in the operator's record. Stale until the refresh |
| product brief | HF-209 story row, "Proposed" | Not edited |
| product brief | Open question "What contract does an embedded resource server get?", which names HF-209 | Not edited |
| product brief | External check "Swarmail pilot": "None yet. HF-209 proposes the fixtures." | Not edited |

Examined and still true, so unchanged: the four "no adapter uses" sentences of [`lib.rs`](../../crates/handfest-pep/src/lib.rs) and the "no shipped enforcement point uses it" sentences of the status page, the architecture page and the security model, which speak of the crate's shipped adapters and enforcement points; the three "Example" paragraphs of the embedding guide; "two complete pairs" of the domain profile guide. No source comment becomes false. **The [P-256 review packet](../../docs/reference/p256-review-packet.md) lists no file that this story edits.**

New entries, none replacing another: a row in the status matrix and in the guide index, and one bullet in section 4 of the security model that states the limits of the specification.

### Recheck list

| Story | Files and places |
| --- | --- |
| HF-210 | `docs/status.md` (opening paragraph and section 4), `docs/guides/README.md` (task table), `docs/security-model.md` (section 4): keep both entries. It takes its own definition or a new revision and never edits `mail-access-v1.json`; an edit would fail the publication test. The mapping row for exact drafts may gain a reference. This story adds no dependency and no library change to `handfest-pep`. |
| HF-103 | The same three documents. `tests/mail_conformance/` uses controlled clocks and no thread; recheck it under its changes. `hf903_http_tests` stays its own. |
| HF-204, HF-207 | Both in review. Recheck quoted wording, `ListGate`, `ListView` and `RowCause` texts on the landed tree; the table states `RowCause` texts exactly. |

After the review this story also adds one duty to the list gate's duties in the embedding guide, beside the others. It edits nothing else there and nothing in `ARCHITECTURE.md` or the domain profile guide, where HF-210 or HF-103 may also write. On a tree that holds both, repeat the search of the table above over those three. The quickstart's diff command compares with this story's planning base, so on a merged tree it is read against that tree's base instead.

## House rules

* **Tests with every change.** `fmt`, `clippy` with `-D warnings` and `test`, default and all features.
* **No unsafe code, no new dependency or crate, no lock file change, no `#[allow]`.** An `#[expect]` has a reason, as the shared test modules do.
* **Ceilings.** The line budgets above are under 800 for each code file; functions, nesting, parameters and complexity keep `clippy.toml`. `cases.json` is one table and data; it is written with one step or record on a line and was planned with under 2,000 lines. The reviews raised it to about 3,300.
* **Typed values.** Wire and table forms are parsed into structs with `deny_unknown_fields`; no `serde_json::Value` leaves a loader or an adapter.
* **The format of the files.** `docs/reference/mail-conformance-format.md` was added by the reviews and is checked with the other pages.
* **One home.** Identity, the code form and the reply set exist once. `client.rs` states each wire form a second time on purpose: it is the oracle, and sharing code with an adapter would let a wrong framing pass itself.
* **Coverage.** 100% of lines and branch arms that this story adds, with written reasons for what is not reached. Expected: the argument handling of `main.rs` and a failed read of the system's random source.
* **Deterministic.** No model, heuristic, real clock or random value in a run of the table. Randomness is used by `generate` alone.

## Verification

Commands are in the [quickstart](quickstart.md). Each success criterion has a test that fails when the named guard is removed on a disposable copy.

| Criterion | Test (proposed) | Guard to remove | Measure |
| --- | --- | --- | --- |
| SC-001 | `every_case_runs_on_both_adapters_and_they_agree`; `an_adapter_that_drops_adds_alters_or_answers_fails` | Drop `next` from the REST page | Cases times 2 runs, equal receipt bytes, no mismatch |
| SC-002 | `each_part_and_each_denial_has_its_record`; `an_adapter_source_names_only_closed_types` | Widen a policy rule to `mailbox/*`; add `use crate::store` to an adapter | Stated reason, code, charges |
| SC-003 | `paired_worlds_give_equal_bytes_and_no_marker`; `no_case_shows_a_hidden_value` | One trial each: match the term against the body for every caller; offer a message without the part; `order_value` returns the row's subject in place of its reference; the value of a code is served with the subject after it | Equal bytes in the paired cases; in every case no hidden marker or ID in replies or decoded cursors, no marker in the ledger's files, and the control finds a served code |
| SC-004 | `a_code_reader_cannot_tell_no_code_from_no_message` | Remove the code form check; then move each length bound by one | One reply, one uncharged record; 4 and 12 served, 3 and 13 not |
| SC-005 | `accepted_spellings_decide_once_and_others_never`; `an_ambiguous_directory_is_refused`; `an_id_of_a_refused_form_is_refused` (identity unit test); `a_slash_is_refused_by_both_transports` | Lower the local part; follow an alias; remove the duplicate check; one trial each for allowing `/` and `*` in an ID | Equal receipts; zero opens and charges |
| SC-006 | `each_fact_fault_is_named_on_read_list_and_wait`; `a_claim_changes_nothing`; `an_unknown_member_or_operation_is_refused_at_every_level` | Answer a missing fact with a default; one trial each for accepting an unknown member in the REST body and in the MCP `arguments`, which is how a stated caller, tenant or fact would enter; take an unknown tool as `mail_list` | Six codes on three paths; each claim gives `bad_request` and one uncharged record |
| SC-007 | `each_row_of_waits_and_pushes`; `a_notice_never_comes_early`; `a_push_is_written_inside_its_use` | One trial each: send the notice when the ending is found; take the gate's measure for a notice, a negative clock being over every bound; write the push after `deliver` returns; hold every push until all registrations were offered the event | Record, charge, reply, registration state; age at 1 s used, 1 s and 1 ns withheld; no notice at the tick after a clock is set back; `use_may_be_running` true inside `send` |
| SC-008 | `a_skipped_unsupported_missing_or_unversioned_case_fails` | Remove the completeness count | Each of the five mutations returns its `RunError` or load error |
| SC-009 | `published_files_stand_alone` | Skip one signature check; drop one name from `keys.json` | Every signature verifies from the files alone |
| SC-010 | `scripts/check-hf209-documents.py --self-test` | Built in: each statement removed and each false sentence restored | Every trial fails |
| SC-011 | Workspace gates; the `git diff` of libraries, manifests and lock; a source check for socket types in the example and test | Not a guard of this story | Empty diff; no `std::net` |
| SC-012 | Delivery record | Not a guard of this story | Each guard trial uses its own target directory and is deleted |

A guard that cannot be removed without a compile error is replaced by the nearest one that still compiles, and the record says which.

## Exceptions and limits

* The adapters are not conforming HTTP or MCP servers: no connection, handshake, discovery or authentication.
* **A code in another part is shown with that part, and the page must say so.** Real mail often holds its code in the subject or the text, so a grant for headers or for body then shows it. The server serves parts as stored and redacts nothing. Fixture messages keep the parts apart, so no case shows this. Alternative: a server that cuts the code it extracted out of the other parts. It depends on the extraction, which this story does not define, and it changes what those grants show.
* The limits of the [specification](spec.md#limits-that-the-documents-must-state) stand: timing is not hidden, and the suite shows no property of a server it did not run.
* **One more, to be stated on the page:** notices that wait for their deadline take memory. Their number is bounded only by how often a caller's registrations end within one lifetime. A real server bounds it.
* If an existing gate behaves otherwise than the table above states, the implementer records it and reports it to HF-204 or HF-208 instead of changing the gate.

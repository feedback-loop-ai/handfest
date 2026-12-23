# HF-902 · Use one canonical encoding for signed and stored revocation fields

## Scope

Story HF-902. An operator or embedding caller can rely on actor kind, assurance and signature text being spelled, accepted and refused by one definition, in anchor envelopes and in stored revocation records, with existing records keeping their exact bytes and errors. [Source brief](../../.brokkr/state/tasks/handfest-roadmap/HF-902.md)

In scope are the three field encodings at every existing boundary that reads or writes them: grant and revocation envelope signing and verification, revocation row writes and reloads, the reconstruction of a signed envelope from a stored record, and the actor-kind value accepted by `handfest revoke --by-kind`. In scope too are the proof that nothing observable changed and the reconciliation of the encoding findings of review `04a41978`. [Review evidence](../../.brokkr/state/tasks/handfest-roadmap/REVOCATION-REVIEW.md)

Signature text means the string carried as `signature_hex`. Its shared syntax is separate from the contents and length that a particular signature scheme requires.

**Non-goals.** Any product change: this story adds proof and records only, and changes no shipping source, manifest, lockfile, schema or fixture. Verifier or registry selection and authentication of stored revocations (HF-903), new labels, aliases or lenient parsing, new or changed schemes and length limits, `KeyId` syntax, wire format or ledger schema changes, database migration, changes to revocation authority or cutoffs, changes to HF-107 evidence behavior, live signing, hardware, network calls and publication. [HF-903 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-903.md)

**Assumptions.**

- HF-107 is a prerequisite for implementation and delivery, and it has shipped. The planning revision is `379b2ac76dbca0d1c0b8dc67ebb93bf40dd015e2`, whose product tree is main `77b81c18d7a02b0979e6d5b4a2559ae901d36a36` with HF-102, HF-104, HF-105, HF-107, HF-109, HF-901, HF-905 and HF-906. It differs from that main commit by the nine planning files alone. By operator decision of 2026-12-22, the draft was first planned on the then unmerged HF-107 revision `3581cdd17c04b903e9ad92de7793b7aff8d96f6c`; the [planning rows](#assumptions-that-depend-on-the-planning-revision) are now rechecked. The delivery starts on a later head, and [what depends on its new tests](#recheck-on-main-da3579c) is rechecked.
- The single public `human` and `local_key` record carried by HF-107 is the only signed input the cross-revision proof needs. No new live signature is created. Disposable local test signers, as the existing tests use, may produce signature text for encoding checks.
- The definitions are already shared, and the delivery proves and pins them. It adds proof and records and changes no product. If the merged source contains a second definition of one of the three rules, or a product defect emerges, the delivery stops and reports it.

## Observed state at the planning revision

These are source observations, first made on `3581cdd17` and rechecked on the planning revision `379b2ac76`, read without building or running the product. They direct the plan and count as no delivery evidence.

| Subject | Observation |
| --- | --- |
| Shared definitions | [`handfest-core` envelope module](../../crates/handfest-core/src/envelope.rs) holds one formatter and parser for actor kind and for assurance, and the signature syntax check. HF-107 added it. |
| Ledger consumer | [Stored revocations](../../crates/handfest-ledger/src/revocations.rs) delegates to those definitions and adds its own typed errors. |
| Anchor consumers | [Public anchor codecs](../../crates/handfest-anchors/src/lib.rs) and [signature decoders](../../crates/handfest-anchors/src/lower_hex.rs) delegate to them. |
| Signature writers | [Grant signing](../../crates/handfest-anchors/src/signer.rs) and [revocation signing](../../crates/handfest-anchors/src/revocation.rs) produce signature text with a general hex encoder. |
| Historical copies | At `f49a673`, before HF-107, the ledger and anchors each spelled the labels and the syntax rule themselves. Those spellings match the current ones. |
| Existing proof | HF-107's [`hf107_typed_spellings`](../../crates/handfest-core/tests/evidence_tests.rs) compares all nine labels with literals in both directions at the shared definition. It was present at `3581cdd17` and the draft did not list it. The [anchor compatibility tests](../../crates/handfest-anchors/tests/verified_evidence/compatibility.rs) read the four assurance literals other than `local_key` on both acts, and on merged main refuse `LOCAL_KEY` and `robot` on both acts through direct Ed25519 verification, the registry and the postconditions, reporting actor kind where both are unknown. |
| Proof gaps | The anchor round-trip test compares a formatter with its own parser. The ledger label matrix compares decoded values and pins no stored column text. Stored column literals are pinned for `human` and `local_key` alone. The existing proof above covers no stored text, no `--by-kind` value, not the full refusal list and not every place that decides an order, so SC-001, SC-002 and SC-010 stand. |
| Another encoding of actor kind | HF-109 added a [receipt evidence commitment](../../crates/handfest-core/src/receipt/evidence.rs) that writes the typed actor kind of a mandate proof as a one-byte tag, `0` to `3`, [documented](../../docs/reference/decision-receipts.md) with the receipt format. It reads and writes no label text, assurance or signature text and appears in no anchor envelope or stored revocation. It is therefore not a second definition of the three rules in this story. |
| Fixed values | An independent recomputation from the [public fixture](../../crates/handfest-anchors/tests/fixtures/hf107-v1-revocation.json) gives a 455-byte signing input with the SHA-256 recorded in the [baseline](../../.brokkr/state/tasks/handfest-roadmap/HF-902-BASELINE.md). |

## Assumptions that depend on the planning revision

Every row below was rechecked on the planning revision `379b2ac76` by reading source and running Git queries. The quickstart search block passed there. The scope block also passed: its controls report the changes since `f49a673`, while its final comparison, of that revision with itself, proves nothing yet. The implementation rechecks the rows on its prepared revision before it starts. A changed row returns to the phase that owns the affected artifact.

| ID | Assumption from `3581cdd17` | Recheck on merged main | Outcome on `379b2ac76` |
| --- | --- | --- | --- |
| RD-01 | The shared definitions are in `handfest-core` and have the names, signatures and error variants observed here. | The merged HF-107 result kept, moved or renamed them after its review. | Holds. The core envelope module is unchanged since `3581cdd17`. |
| RD-02 | Ledger revocation reads and writes delegate to them, with the current error texts and the ledger check orders under FR-004. | Delegation, every message and the order of checks. | Holds. No ledger shipping source changed since `3581cdd17`. |
| RD-03 | Anchor codecs and decoders delegate to them, the two signing paths are the only shipping writers of signature text, and the anchor check orders under FR-004 hold. | Delegation, public entry points, any added writer or parser, and every place that decides an order, including each scheme verifier. | Holds. No anchor shipping source changed; HF-105 added tests alone. No writer or parser was added, and every deciding function is present. |
| RD-04 | The other consumers are the CLI revocation paths, the approver and the HF-107 evidence views. | Search the merged tree for every consumer and every literal spelling. | Holds for label and signature text. The CLI, approver and evidence shipping sources are unchanged, the MCP and PEP adapters pass envelopes to anchor verifiers, and the only new label literals are in two HF-105 test modules. See RD-09 for the typed actor kind. |
| RD-05 | The HF-107 JSON and SQL fixtures exist with the values in SC-004. | Fixture paths, bytes, revocation ID, entry hash and signing input. | Holds. Both fixtures are unchanged. Revocation ID, entry hash, signing-input length and digest were recomputed from the JSON fixture and match SC-004. |
| RD-06 | The stored row layout, entry-hash input and signing-byte layout are unchanged by the pending merge. | Compare schema, hash input and payload construction. | Holds. The schema is unchanged since `f49a673`, and hash input and payload construction since `3581cdd17`. |
| RD-07 | The ledger depends on core and has no dependency on anchors. | The crate dependency graph and feature sets. | Holds by reading manifests and lockfile: the ledger depends on core, not on anchors, and its features add no dependency. The seat that rechecked this row has no Rust toolchain. That limits the seat, not the workspace: the review of `befb953`, whose product tree is that of the planning revision, reports that one of its seats built offline with cargo 1.98.0. That build records no command or result here, so the dependency tree stays delivery evidence. |
| RD-08 | The existing tests named above exist, and the test files that would take new cases are below 2,000 lines. | Test inventory, gap list and file sizes, including `crates/handfest-core/tests/evidence_tests.rs` at 1,751 lines and `crates/handfest-cli/src/main_tests.rs` at 1,991, which has no room for new cases. | Counts corrected from 1,750 and 1,994. The named tests exist, the gap list is corrected above, and the eight planned paths are free. |
| RD-09 | Main changes absent from this checkout, including the receipt work of HF-109, add no consumer of these fields. | Diff current main against this revision for the files and symbols above. | **Changed.** HF-109 is merged and adds one consumer of the typed actor kind, the receipt commitment above. It adds no reader or writer of label or signature text and no second definition. Requirements are unchanged. The design consumer map and search classification [now name it](#returned-to-design-and-tasks). |
| RD-10 | Gate status is unknown: no gate was run for planning. One planning review compiled the affected crates offline, which is not gate evidence, and the baseline refers to compilation and test failures in `POST-65.md`, which this checkout lacks. | Run the SC-009 gates on the prepared revision before any change, and report any failure there separately from HF-902 changes. | **Open** for the implementer. No gate was run and no test result is recorded. Offline builds reported by review seats are not gate evidence. [HF-105's record](../../docs/reference/p256-conformance.md) says four ledger tests can fail on this host's disk and that HF-910 owns the defect. `POST-65.md` is still absent. |

### Design assumptions

The `DA-01` to `DA-07` rows of the [plan](plan.md#assumptions-tied-to-the-planning-revision) were rechecked with them.

| ID | Outcome on `379b2ac76` | Open for the implementer |
| --- | --- | --- |
| DA-01 | Holds. The hexadecimal-rule hits are those of `3581cdd17`; the label hits add lines in two HF-105 test modules alone. | Repeat on the prepared revision. |
| DA-02 | The named functions are present in source. | Compile the tests and the public driver. |
| DA-03 | The static premise holds: manifests, lockfile and the ledger's `schema.rs`, `sqlite.rs`, `preflight.rs` and `preflight_open.rs` are identical at `f49a673` and `379b2ac76`. Other ledger sources differ: `lib.rs`, `quotas.rs`, `revocations.rs` and `sqlite_tests.rs`. | Build the driver on `f49a673` and run both historical directions. |
| DA-04 | Nothing to check without a build. | Capture the pair values from the prepared revision. |
| DA-05 | Holds: all eight paths are free. | Repeat on the prepared revision. |
| DA-06 | Holds: the files that word the refusals and decide the orders are unchanged. | Repeat on the prepared revision. |
| DA-07 | Holds: `exercise_authenticated_pair` still supplies a malformed proof with `0G`. | Run the test. |

### Recheck on main `da3579c`

The delivery starts from `a786f2ba6bcb4fe45d64bdc6210364aad7471c9a`, which merges main `da3579c7eb8f700b513bb7a7286756432deb276b` into the story. A Git diff from `379b2ac76` to it, leaving the planning directory out, names three test files: the [anchor](../../crates/handfest-anchors/tests/revocation_tests.rs), [CLI](../../crates/handfest-cli/tests/revocation_cli_tests.rs) and [ledger](../../crates/handfest-ledger/tests/revocation_tests.rs) revocation tests. They gain four HF-107 guard tests. Shipping sources, manifests, lockfile and fixtures are unchanged, so only what depends on those files was rechecked, by reading. Nothing was built or tested. The implementation still records its own prepared revision and rechecks every row on it.

| Depends on those files | Outcome |
| --- | --- |
| Existing proof and proof gaps | One literal revocation signature, `ab` repeated 64 times, is now asserted from `sign_revocation_with` for a scripted signer. It covers one of the two signing paths and does not replace SC-003. The ledger test `rehashed_revocation_row_with_invalid_proof_binding_is_refused_not_dropped` writes the stored actor kind `agent` with SQL and expects the binding refusal that names it, so that one label is now read from a column. No column text written by the product is newly pinned. SC-001, SC-002, SC-003 and SC-010 stand. |
| `--by-kind` proof (Q5) | The new CLI test refuses `--out` paths and passes no `--by-kind`. The answer stands. |
| Test inventory and preservation (RD-08, FR-010, SC-009) | The four tests are existing tests that the delivery preserves. The three files have 575, 1,693 and 1,359 lines. The planned cases go to new files, and the eight planned paths are free. |
| On-disk ledgers (HF-910) | The new ledger test uses on-disk databases, so the existing ledger selection now runs it and can meet the recorded lock timeouts there too. |

### Unmerged stories

| Story | Plan statements that depend on it |
| --- | --- |
| [HF-110](../../backlog/stories/HF-110.md) | The SC-005 historical control and DA-03 need a candidate ledger that `f49a673` opens. FR-005, RD-06, the unchanged schema in the data model and the absence of migration in the contracts describe a tree without HF-110's storage migration. If the prepared revision contains it, FR-005 still bars changes made by HF-902, but the schema and historical-control rows must be rechecked, and a ledger that `f49a673` cannot open is reported upstream as DA-03 requires. |
| HF-910 | SC-009 and its gate tasks expect passing workspace tests, and RD-10 records unknown gate status. Tests, cross-revision runs and controls that use an on-disk ledger can meet the recorded lock timeouts. Such a failure is reported separately and is neither fixed nor waived here. HF-105's record says an operator decision keeps the verification gate's temporary test files in memory; a passing run there says nothing about slow disks. This checkout has no HF-910 brief. If it merges first, recheck RD-10 and the gates on the new prepared revision, and, where it changes ledger shipping source, RD-02, RD-06, DA-03 and DA-06. |
| [HF-907](../../backlog/stories/HF-907.md) | No requirement depends on it. The consumer maps under RD-04, in the plan and research, include the approver daemon; recheck that entry if the prepared revision contains HF-907. |
| [HF-904](../../backlog/stories/HF-904.md) | None. It concerns installed guidance and templates, which this plan does not change. |
| [HF-908](../../backlog/stories/HF-908.md) | No requirement depends on it. It keeps wide-interval quota tests working with HF-107 verified evidence. If it merges first, take the test inventory from a prepared revision that contains it, recheck the line counts under RD-08, and confirm that the HF-107 evidence tests of SC-007 are those of that revision. Where it changes shipping source, repeat the searches and recheck RD-02, RD-03 and DA-06. |

### Returned to design and tasks

The specification recheck on `379b2ac76` found these statements before the design and tasks were rechecked. All are corrected and none is left open. The rows are kept as history.

| Owner | Statement found then | Corrected in |
| --- | --- | --- |
| Design | The plan and research called `3581cdd17` the planning revision and the HF-107 merge pending, including two rejected alternatives in the research, and DA-03 compared `f49a673` with that revision. The quickstart called it the planning revision too; its scope control still ran, because the commit is an ancestor of the planning revision. | `f5a2cc7` |
| Design | The consumer map and search classification omitted the HF-109 receipt tag. The evidence list omitted the existing proof under [Observed state](#observed-state-at-the-planning-revision). | `f5a2cc7`, `00021e6` |
| Tasks | The task list called HF-107 unmerged, and it and the requirements checklist named `3581cdd17` alone as the source they were judged on. | `302361d`, `af5351e` |

## User scenarios

### US1 Get the same spelling and refusal at both boundaries (P1)

Given the assurance label `substantial_eidas`, when it is written into a signed envelope and into a stored revocation record, then both carry that exact text and both read it back as the same level. Given `LOCAL_KEY` in either place, when it is read, then each consumer refuses it with its existing typed error naming that input.

Given signature text `0A`, when the ledger or an anchor verifier reads it, then each refuses it under its existing error. Given `00`, when the ledger records it, then it is accepted as text, while an Ed25519 verifier refuses it for its length.

### US2 Keep existing signed and stored records (P1)

Given the public signed revocation written by the pre-change revision, when the new revision reopens that ledger, then every signed field, the identity, the signature text, the signing bytes, the entry hash and the chain agree with the fixed expectations. Given the same record written by the new revision, when the pre-change revision reopens it, then the same values agree.

### US3 Never mistake a well-spelled record for a verified one (P1)

Given a stored revocation with valid labels, a consistent chain and signature text of the right shape that does not verify, when the ledger loads it, then the load reports stored data alone. When a verifier checks the same record, then it returns the typed signature refusal and no verified result or evidence.

### US4 Trace the earlier finding to current proof (P2)

Given findings A31 and C8 of review `04a41978`, when a reviewer reads the delivery evidence, then the reviewer can locate each shared definition, follow both ledger and anchor use of it, find the test and see what remains for HF-903.

## Failure cases

| Case | Required outcome |
| --- | --- |
| Unknown, differently cased, padded or wrong-category label in an envelope | The existing anchor actor-kind or assurance error carrying the literal input, with no verified result. |
| The same in a stored row | The existing ledger integrity error, with no records returned and no row changed. |
| Invalid `--by-kind` value | The existing CLI refusal, with no signature, output file or ledger row. |
| Empty, odd-length or non-lowercase-hex signature text on a ledger write | The existing ledger integrity error, with rows and chain tip unchanged. |
| Signature text refused by a scheme | The existing anchor signature error for that scheme and fault. |
| Several faulty fields at once | The same field is reported first as before the change, at each consumer, as listed under FR-004. |
| Well-spelled but inauthentic record | Structural loading stays distinct from verification. Verification refuses. |
| The merged source holds a second definition of one of the three rules, or a product defect emerges | The delivery stops and reports it. No product change is made under this story. |
| A cross-revision value differs from its expectation | The delivery stays open. The expectation is not adjusted to the observed value. |

## Functional requirements

- **FR-001** (US1) Actor-kind spelling, assurance spelling and signature-text syntax each have one canonical definition. Every in-scope reader of these fields, and every writer of the two labels, in anchors, ledger and their callers takes its result from that definition. Signature text from both signing paths conforms to the canonical syntax, proven under SC-003, with no new encoder or signing-time check required. The exact-length and bounded-length validators in core are scheme rules under FR-004 and keep their own check order. No second independent definition remains in shipping code.
- **FR-002** (US1) The accepted actor kinds are exactly `human`, `org`, `agent` and `service`. The accepted assurance labels are exactly `local_key`, `crypto_wallet`, `passkey`, `substantial_eidas` and `qualified_qes`. Matching is case-sensitive with no trimming, aliases or normalization, and formatting each value yields the same text that parsing accepts.
- **FR-003** (US1) Canonical signature text is a non-empty, even number of bytes, each `0`–`9` or `a`–`f`. A syntax fault is classified as empty, then odd length, then the offset of the first invalid byte. Everything signing produces satisfies this rule. Exact and maximum lengths required by a scheme remain that verifier's rule.
- **FR-004** (US1) Each consumer keeps its typed error variant, its message and its order of checks, including the orders listed under the requirements below. A shared definition does not force the consumers' errors to become the same.
- **FR-005** (US2) Preserve the exact v1 signing input for both acts, serialized spellings, envelope JSON codecs, public encoding entry points and their source-level contracts, the stored row layout, revocation IDs, entry hashes, and duplicate and conflict outcomes. No migration is introduced.
- **FR-006** (US2) Crate layering stays acyclic. The shared definitions sit where both consumers can use them without the ledger depending on anchors. Core stays free of I/O, clock and randomness, and no external dependency is added.
- **FR-007** (US2) A signed record written on either side of the change is read identically on the other. The evidence names both tested revisions. The pre-change revision is the implementation's prepared revision, which contains the merged HF-107, and the new revision is the reviewed candidate.
- **FR-008** (US3) Accepting a spelling, decoding a row or finding a correctly shaped signature never yields a verified signature, verified attribute or authenticated claim. HF-107 claim, evidence and binding behavior is unchanged.
- **FR-009** (US4) The delivery evidence reconciles A31 and C8, keeping each original severity (medium) and observation. Their recorded text is preserved under [Review observations](#review-observations), so a checkout without the untracked review file can complete the quotation. For each it states where the definitions live, how ledger and anchor consumers use them, the test, the revision and the remaining limitation. It records verifier selection as open work for HF-903 and makes no claim on other findings of the review.
- **FR-010** (US4) Record the evidence for each of the brief's four acceptance criteria, preserve existing tests and assertions, and meet the repository's house rules. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. Mutation controls run on disposable copies outside the tracked tree, and each must fail for its intended reason alone. [House rules](../../docs/house-rules.md)

### Check orders preserved by FR-004

Source observations, unchanged on `379b2ac76` under RD-02 and RD-03. "Signature" means reading the signature text and then verifying it.

| Consumer | First reported comes first |
| --- | --- |
| Direct envelope verification, both acts | After canonical words and proof shape: actor kind, assurance, signer key, signature. Each scheme verifier reads the signature itself, after the shared envelope checks. |
| Registry verification, both acts | Signer key syntax and scheme support before the direct order. |
| Verifier postconditions, both acts | Signer key (it parses and matches the proof), actor kind, assurance. |
| Evidence attachment, both acts | Signer key syntax, actor kind, assurance, signature text. |
| Evidence binding after postconditions, both acts | Assurance, then signature text. Evidence authentication always reads the text. The two postcondition functions read it only for a result that carries an evidence attachment. |
| Stored-row load | After the row's earlier chain, identity and words checks: assurance, actor kind, signer key, signature text, entry-hash comparison. |
| Ledger write | Proof validation, then signature text. |
| Exact-length decoder | Length, then digits. |
| Bounded decoder | Empty, odd length, limit, digits. |
| Canonical syntax check | Empty, odd length, first invalid byte. |

## Success criteria

- **SC-001** (US1) All four actor kinds and all five assurance labels are compared, in both directions, against literal expectations written independently of the code under test, at the shared definition, at the anchor boundary and in the stored column text and reload at the ledger boundary. All four actor kinds are also accepted by `handfest revoke --by-kind`. Changing any one spelling makes a named test fail.
- **SC-002** (US1) Both consumers refuse, for each field, at least an empty value, a case variant, leading and trailing whitespace, an embedded NUL, a hyphen or truncated variant, a non-ASCII lookalike and a label of the other category. Each refusal asserts the exact variant and literal input or message, and shows no verified result or changed row. `handfest revoke --by-kind` also refuses every actor-kind case that a process argument can carry, which excludes an embedded NUL, with `invalid --by-kind: ` followed by the anchor actor-kind error, and writes no output file or ledger row.
- **SC-003** (US1) Syntax checks cover accepted text of two bytes and longer, empty, odd length, uppercase, a non-hex letter, surrounding whitespace and a multibyte character, asserting the classification and offset. Ledger writes and reloads assert the exact integrity refusal. For the exact-length schemes, lengths either side of 128 are covered. For FIDO2 and WebAuthn, the decoded limit of 16,710 and 20,816 bytes and one byte over are covered. Each variable-length scheme's refusals are covered for grants and revocations. Signature text produced by both signing paths passes the shared rule. An input that shows odd length reported ahead of a byte limit has at least 33,423 characters for FIDO2 and 41,635 for WebAuthn, so that its decoded byte count exceeds the limit. Removing a guard breaks a test.
- **SC-004** (US2) The public record matches these fixed values: actor `human`, assurance `local_key`, validity `1795543200` to `1795568400`, revocation ID `sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7`, entry hash `sha256:c86b5d08377fef7ae391e80344c8cfbbe8c164872e58aeddab71b3753a8c3cb0`, a 455-byte signing input with SHA-256 `3a9d4e47f9b8cee3cfb8943a1de2ab20274834cf73ddf90fdbf82af15fb5d85f`, and the fixture's anchor ID, signer key, canonical words and signature text unchanged.
- **SC-005** (US2) Offline, with disposable databases, the pre-change revision writes and the new revision reads, and the reverse. In both directions every signed field, identity (revocation ID, actor kind, name and key), signature text, signing bytes and entry hash equal the SC-004 expectations, the existing row and stored chain verify after reopening, and reading leaves database content unchanged. The same record is also checked with `f49a673` as a historical control. That run exercises `human` and `local_key` alone, so this delivery claims no run comparison of its own with `f49a673` for the other seven spellings. Any statement about those rests on reading that revision's sources, or cites the earlier codec probes of the baseline as such, and says which. The evidence names the full commit of every revision tested.
- **SC-006** (US2) All 20 combinations of actor kind and assurance are written and reloaded in both directions between the pre-change and new revisions, with identical column text, decoded proof, revocation ID and entry hash. These records use placeholder signature text and are reported as encoding evidence alone. Their expected revocation IDs and entry hashes are pinned from a run in a disposable copy of the pre-change revision with only the new test source added, never from a candidate run.
- **SC-007** (US3) A well-spelled stored record with an inauthentic, well-shaped signature loads as stored data and is refused by verification with the typed cryptographic error. The valid public record verifies only through a verifier call. A decoded row reports no HF-107 verified or claimed property. The existing HF-107 evidence tests pass with their assertions unchanged. The product's own reconstruction of a signed envelope from a stored record is exercised through the binary for all four actor kinds: valid records verify again, and the inauthentic record is refused with the error that names its revocation ID.
- **SC-008** (US4) The reconciliation has one complete entry each for A31 and C8 with every item in FR-009, and each named test or command reproduces on the reviewed candidate.
- **SC-009** (US4) On the reviewed candidate, formatting, locked all-target Clippy, and locked workspace tests with default and with all features succeed. The dependency graph shows no new edge from ledger to anchors and no new external dependency. Affected guards meet the line and branch coverage rule, existing tests are all present, and changed files stay within the size ceilings. From the pre-change revision to the candidate, no shipping source, manifest, lockfile or fixture changes, and no line of an existing test file or in-source test module is removed or changed, and none is added inside an existing function. Each acceptance criterion of the brief has recorded evidence.
- **SC-010** (US1) In the FR-004 orders, every adjacent pair of listed steps that involves actor kind, assurance or signature text (an opening "After …" clause is context and adds no step) has an input faulty in both that yields exactly the first fault's variant and message. Reversing such a pair in a disposable copy, at any place in shipping code that decides it, makes a named test fail. Labels ahead of the signature are shown for every scheme on both acts with a faulty label and malformed signature text, so that reading the signature first is seen. Signer key ahead of actor kind is shown at both postcondition functions, with a key that does not parse, with one that differs from the proof, and with one that the proof matches but the canonical words do not name, so that an actor kind read between the two signer matches is seen. It is also shown at both evidence attachment functions. The one exempt pair is empty then odd length, in the canonical syntax check and the bounded decoder: empty text has even length, so no input is faulty in both and reversing the pair changes nothing observable. SC-003 still proves each of the two guards. The measure is the order of the listed steps. Where one step makes several checks, such as reading a label and then comparing it, SC-010 claims no detection of another step moved between them, apart from the signer-match case above. The delivery records that with its limitations.

## Clarifications

No question needs an operator ruling. The answers below come from the commission, the recorded operator decision or repository evidence. None adds an operator approval.

### Questions and answers

**Q1. May planning use the unmerged HF-107 revision?**
Yes, for planning alone. The HF-107 prerequisite still holds for implementation and delivery, and the RD rows are rechecked after the merge. HF-107 has since merged and the rows were rechecked on `379b2ac76`.
Source: operator decision of 2026-12-22, stated in the commission.

**Q2. Is a delivery of proof and records enough if the shared definitions already exist?**
Yes. The brief asks for a resulting state and asks the delivery to show where the definitions live and how both consumers use them. The delivery commission now states that the story adds proof and records only, with no product change, and that a second definition or a product defect stops it.
Source: brief Outcome and acceptance criterion 1; the delivery commission; house rule 5 in [the house rules](../../docs/house-rules.md).

**Q3. Must the signing paths produce signature text through a new shared encoder?**
No. They must produce text the canonical syntax accepts, and SC-003 proves it. [Grant signing](../../crates/handfest-anchors/src/signer.rs) and [revocation signing](../../crates/handfest-anchors/src/revocation.rs) refuse empty signer output and hex-encode the rest, which yields non-empty, even, lowercase text. A new encoder or a later check would change nothing observable.
Source: those two files; brief Outcome (preserve public codecs and error behavior); house rules 5 and 10.

**Q4. Are the length-specific validators second definitions of signature text?**
No. They are scheme rules. They sit in the [core envelope module](../../crates/handfest-core/src/envelope.rs), use its digit rule and return their own errors in their own order, which FR-004 preserves.
Source: that module and the [anchor decoders](../../crates/handfest-anchors/src/lower_hex.rs); brief acceptance criteria 2 and 4.

**Q5. Does `--by-kind` need its own proof?**
Yes. It is a place where an operator's spelling is interpreted, and no CLI test passes the option today. SC-001 and SC-002 now measure it.
Source: brief acceptance criterion 2; [revoke command](../../crates/handfest-cli/src/revoke.rs); search of the CLI tests.

**Q6. Which revisions are compared?**
The implementation's prepared revision, which contains the merged HF-107, and the reviewed candidate. `f49a673` is an added historical control. Earlier baseline runs are observations and do not count as delivery evidence.
Source: brief acceptance criterion 3; [baseline](../../.brokkr/state/tasks/handfest-roadmap/HF-902-BASELINE.md).

**Q7. Does the reconciliation close A31 and C8?**
The delivery supplies the evidence and independent review decides. Verifier selection, which both observations also mention, belongs to HF-903 and is recorded as a limitation, not as HF-902 work.
Source: [review evidence](../../.brokkr/state/tasks/handfest-roadmap/REVOCATION-REVIEW.md) (historical rulings stay open pending a superseding decision); brief acceptance criterion 1 and delivery record.

**Q8. Must SC-010 show the order of the empty and odd-length checks?**
No. Empty text has length zero, which is even, so no input trips both checks and reversing them changes no result. The pair is exempt. Each guard is still proven by its removal under SC-003, and every other listed pair keeps its requirement.
Source: `validate_signature_hex` and `validate_lower_hex_bounded` in the [core envelope module](../../crates/handfest-core/src/envelope.rs).

**Q9. Do the preserved orders include the signature text that evidence binding reads after the postconditions?**
Yes. Both evidence authentication functions check the labels before the signature text, and both postcondition functions do the same for a result that carries an evidence attachment. HF-107 evidence behavior is unchanged under FR-008, so FR-004 now lists this order and SC-010 measures it. The plan, contracts, quickstart and tasks carry it.
Source: [anchor evidence](../../crates/handfest-anchors/src/evidence.rs), `verify_verifier_postconditions_header` in [anchor codecs](../../crates/handfest-anchors/src/lib.rs) and its [revocation counterpart](../../crates/handfest-anchors/src/revocation.rs), and the checked envelope views in [core evidence](../../crates/handfest-core/src/evidence.rs).

**Q10. Does the merged source hold a second definition of any of the three rules?**
No. The HF-109 receipt commitment writes a one-byte tag from the typed actor kind. The brief asks for one definition across anchor envelopes and stored revocation records, and the tag is in neither and reads or writes no label text. Some mismatch errors also print the typed values with Rust's `Debug` form, such as `Human`. That is diagnostic text: it is not a field encoding, and FR-004 keeps those messages. The quickstart search patterns are unchanged, and their label and hex hits on the merged tree add only lines in two HF-105 test modules.
Source: brief Outcome; [receipt evidence commitment](../../crates/handfest-core/src/receipt/evidence.rs); [core revocation errors](../../crates/handfest-core/src/revocation.rs); [anchor errors](../../crates/handfest-anchors/src/error.rs); searches of shipping source.

**Q11. Which branch carries the delivery?**
The brief names `delivery/125-hf-902`. The delivery run's checkout has `planning/125-hf-902`, the story's own branch, at `a786f2b`, and no local `delivery/125-hf-902`. What FR-007 and SC-009 depend on is a clean prepared revision that contains HF-107, on a branch holding this story's work. The delivery therefore stays on the checked-out branch, commits locally, records the branch it used and the difference from the brief's name, and does not stop on the name alone. This is a reading of the commission, which places the implementation in this checkout, not a separate operator ruling. The [quickstart](quickstart.md#setup) setup and T001 in the [task list](tasks/handfest.md) still name `delivery/125-hf-902`, and T001 makes it a condition with a stop. The design and tasks phases carry this answer there.
Source: delivery commission; brief Delivery record; Git branch list and head of the checkout.

### Checked with no open question

| Area | What was checked |
| --- | --- |
| Actor and authority | The story changes no one's authority to sign, record or revoke. |
| Trust inputs | Envelope JSON, stored rows and command arguments stay untrusted. A spelling or a consistent row proves no signature (FR-008). |
| Normal and refusal paths | The orders under FR-004 were compared with the envelope validators, every scheme verifier, the postconditions, evidence authentication and attachment, the ledger write and the stored-row decoder. |
| Boundaries | The FIDO2 and WebAuthn limits in SC-003 match the constants in the two verifiers. |
| Concurrency | The codecs are pure. A revocation write stays inside one exclusive [ledger transaction](../../crates/handfest-ledger/src/sqlite.rs). The story changes neither the schema nor the stored format. |
| Compatibility | The row layout, entry-hash input and signing-byte layout are preserved (FR-005). |
| Delivery prerequisites | HF-107 is merged and the planning rows are rechecked; the open ones close on the prepared revision. The delivery has all nine artifacts and independent analysis first; its branch is answered under Q11. |
| Measurable success | The SC-004 signing-input length, digest and entry hash were recomputed from the public fixture and match. The coverage bar is house rule 10; design chooses how to measure it. |

### Confirmed on the continued run

Run `hf-902-planning-only-follow-brok-c24c43ee` repeated the source checks at head `40dfdb3575b916cbf854cfe68c03ab62eabf459b`, whose shipping sources, manifests and fixtures are those of the planning revision `379b2ac76`. The planning revision is unchanged. Nothing was built or tested, so the rows left open for the implementer stay open. No new question arose.

| Checked | Result |
| --- | --- |
| Second definition | The quickstart search block passed with its patterns unchanged. Its hits and the delegating call sites show no second definition. The only new envelopes that take signature text from a signer come from the two signing functions. |
| Fixed values | Recomputed from the public fixture: the 455-byte signing input and its SHA-256, the revocation ID and the entry hash equal SC-004. |
| Files | The counts in RD-08 hold and the eight planned paths are free. |
| Answers of `d776e32` | Both hold. The shipped verifiers return `local_key` or `passkey` alone, and no gate is claimed to have run. |
| Unmerged stories | The statements under [Unmerged stories](#unmerged-stories) stand for HF-110, HF-910, HF-907 and HF-904. |
| Signer-match input of SC-010 | Both acts can be given it: the legacy result constructors and the proof fields are public. |

The return on `befb953` is later than the `0d4fdbc` review and stays on record. Its design and tasks changes were made in `251bf2d` and `dbc81ce`: the signer-match input and control, persistent scratch in place of `mktemp`, and the remaining toolchain and compile wording.

### Confirmed on the delivery run

Run `hf-902-delivery-follow-brokkr-st-6c68e62e` confirmed by reading, at `a786f2b`, the answers of `f4ee85b` to the review of `dbc81ce`, which returned two low findings and one informational one. Nothing was built or tested.

| Answer | Result |
| --- | --- |
| Test gates in memory without fail-fast | The [quickstart](quickstart.md#setup) gate block sets a private `TMPDIR` under `/dev/shm` for both workspace test runs and passes them `--no-fail-fast`; the coverage run does both too. Focused runs, cross-revision runs and controls keep the default temporary directory and fall under the HF-910 row. |
| Coverage exception | The [plan](plan.md#house-rules) lists the `map_err` closure on `CheckedRevocationEnvelopeView::new` in `record_revocation_tx`. It is unreachable: the same function first applies the core `validate_signature_hex` rule to the same text, and the [constructor](../../crates/handfest-core/src/evidence.rs) fails on that rule alone. |
| Record of the `befb953` return | The record under [Second review return](#second-review-return) says the changes were made, and `251bf2d` and `dbc81ce` are in the history. |

The clarify phase of the same run repeated checks at `4dd9dbf33e055dc685aed90e9695adbada960150`, which differs from `a786f2b` in this specification alone. No clarification marker was found in the planning directory. The diff from `379b2ac76` outside that directory is the three test files, with four added tests. The label and hexadecimal-rule searches over shipping source paths show no hit outside the classes of the [research](research.md#search-for-a-second-definition), and `--by-kind` is still read at one place. Nothing was built or tested. No new question arose.

## Review observations

Decision 164 of review `04a41978` followed the 22 observations of event 163. A31 is the adversarial reviewer's note line 31 and C8 the correctness reviewer's note line 8. The [review evidence](../../.brokkr/state/tasks/handfest-roadmap/REVOCATION-REVIEW.md) is not tracked by Git, so its two entries are copied here. The quoted text is that file's "Evidence and remaining work" column, a recorded summary and not the reviewers' original wording. The source lines are in the HF-102 checkout at `c303d44`.

| ID | Severity | Subject and cited source | Recorded text | Cited test |
| --- | --- | --- | --- | --- |
| A31 | medium | Canonical codecs. Ledger `revocations.rs` lines 76 and 120, CLI `revoke.rs` line 221 | "Open. Ledger and anchor spellings have separate implementations. Require common canonical behavior for actor kind, assurance and signature spelling. Handle verifier selection in the stored-verification work." | `ed25519_revocation_round_trip_and_serde_deny_unknown_fields` |
| C8 | medium | Canonical codecs. Ledger `revocations.rs` lines 76 and 120, CLI `revoke.rs` line 221 | "Open. Ledger and anchor spellings have separate implementations. Require common canonical behavior for actor kind, assurance and signature spelling. Handle verifier selection in the stored-verification work." | `ed25519_revocation_round_trip_and_serde_deny_unknown_fields` |

## Spec review return

The review of commit `f297351` found no specification defect and seven gaps in proof and wording. Each is now stated as a requirement here and carried by the design and the tasks named below. They state planned proof. None of it has been run.

| Finding | Severity | Required by | Carried by |
| --- | --- | --- | --- |
| `anchor-postcondition-signer-key-order-unbound` | medium | FR-004, SC-010 | Plan check orders, contracts check-order table, T006, T007 and the reordering controls run by T011 |
| `anchor-validation-labels-before-signature-unbound` | medium | FR-004, SC-010 | Plan check orders, contracts check-order table, T006 and the signature-first controls run by T011 |
| `historical-control-claim-overbroad` | low | SC-005 | Plan approach, T015 and the closing note of the task list |
| `existing-assertion-preservation-unchecked` | low | SC-009 | Quickstart preservation check and T019 |
| `odd-over-limit-char-count-trap` | info | SC-003 | Quickstart required inputs and T005 |
| `a31-c8-quote-source-untracked` | info | FR-009 | Review observations above, plan and T018 |
| `pair-id-capture-sequencing-wording` | info | SC-006 | Quickstart capture wording and T012 |

The later review at `0d4fdbc` found nothing above information level. Commit `d776e32` answered its two points, and both answers hold on `379b2ac76`. The coverage reason for the reconstruction function now covers valid records only, which is right because the shipped verifiers return `local_key` or `passkey` alone. The statements about compilation agreed: no gate was run, and one planning review's offline compile is not gate evidence.

## Second review return

The review of commit `befb953` found no specification defect and no security finding, and four points at information level. This specification answers its own two and states what the other two require. The plan, quickstart, research, task list and checklist belong to the design and tasks phases, which made the changes of the last column in `251bf2d` and `dbc81ce`. The rows are kept as history. None of the proof has been run.

| Finding | Answer here | Change asked of a later phase, since made |
| --- | --- | --- |
| `postcondition-actor-kind-move-between-signer-checks` | Each postcondition function matches the signer key twice, against the envelope and then against the canonical words, before it reads the actor kind. A control that moves the read above both matches does not show a move between them. SC-010 now requires the input that does, and states what else it does not measure. | Design: for both acts, add the input and a control that moves the actor-kind read between the two matches. A result built with the public legacy constructor can carry the second key. Tasks: T007, T011 and the limitation in T018. |
| `quickstart-mktemp-scratch-not-persistent` | Confirmed in the seat that wrote this section: a `/tmp` directory made by one command was gone in the next, and shell variables do not carry over. What a later command reads, the prepared revision, test inventory and pair capture among them, must persist, as the evidence for SC-005, SC-006 and SC-009 depends on it. | Design: keep such state, and any disposable copy used across commands, in the ignored `.brokkr/state/hf902`, never in `.brokkr/state/scratch`; set its path in every block that reads it; reconcile the rules that keep archive trees and databases outside the repository. Tasks: T001 and the tasks that run controls. |
| `toolchain-reachability-understated` | RD-07 and RD-10 now limit the missing toolchain to the authoring seat. | Design, then tasks: make the same correction wherever the plan, task list or checklist says that no toolchain is reachable or that nothing was compiled on the planning revision. |
| `da03-sqlite-ledger-sources-wording` | DA-03 now names the identical files and the ledger sources that differ. | None. The plan already states the precise premise. |

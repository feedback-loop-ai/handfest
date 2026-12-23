# Revocation field encoding evidence

HF-902 shows that signed envelopes and stored revocations use one definition for three text fields: actor kind, assurance and signature text. It adds tests and this record. No shipping source, manifest, schema or fixture changed, because HF-107 had already moved the definitions into `handfest-core`. The [plan](../../specs/125-hf-902/plan.md) gives the design and the [quickstart](../../specs/125-hf-902/quickstart.md) every command.

| Name | Revision | Full SHA |
| --- | --- | --- |
| P | Prepared revision, before any HF-902 test | `b836cce398c67d5d2e2fc6b8633655aa356f9b6e` |
| T | First test commit | `c677b2a35d77a649e68ca2c73392c9519efe8aec` |
| R | Repair test commit after the first review | `ad5e3f901442a5b2baa258012fc88ee735a7b2fe` |
| L | Label repair test commit after the second review | `8dc3fa3e752282d26c08daa9a3487519978e0ce0` |
| S | Reader repair test commit after the third review, the last change to any test file | `d425119899daa10ee00ae1097e64912ddcb71a5d` |
| H | Historical control, before HF-107 | `f49a673035cf1cc217d08e74ba1a41781357225f` |

Results below were observed at T unless a row says otherwise. Between T and R the story took two merges of main, described under [integration](#integration-with-main), then the [review repair](#review-repair) and the [label repair](#label-repair). After L it took [one more merge](#second-merge) and the [reader repair](#reader-repair). After S only this file changes. The gates and the cross-revision block are repeated on the final commit, whose SHA is in the run notes because a file cannot name its own commit. All dispositions are the implementer's. The second review read R, and the third read L with main merged. No independent review had run on S when this was written.

Three existing tests outside this story failed under load during the work. Main has corrected all three. See [gate failures](#gate-failures-outside-this-story).

The work was done on `planning/125-hf-902`. The brief names `delivery/125-hf-902`, which this checkout does not have.

## Result

| Acceptance criterion | Evidence | Outcome |
| --- | --- | --- |
| 1. Reconcile A31 and C8: where the definitions live, and how ledger and anchors use them | [Definition and consumer map](#definition-and-consumer-map), [A31 and C8](#a31-and-c8), 24 mutation controls on the shared module | Met. Verifier selection stays open for HF-903. HF-903 has since settled it: see [authentication of stored revocations](revocation-authentication.md). |
| 2. Pin every label independently, with invalid spellings, signature boundaries and typed errors | The core, anchor and ledger `hf902_encoding_tests`, `hf902_check_order_tests` and the two `hf902_by_kind_` tests | Met |
| 3. Round-trip a signed record across a pre-change ledger and the new code, in both directions, against fixed values | `hf902_public_record_round_trip` and `hf902_pairs_round_trip` in the [cross-revision runs](#cross-revision-runs) | Met, within the [limits](#limits) stated for H |
| 4. Keep encoding separate from verification, and keep HF-107 behavior and stored records | `hf902_stored_records_verify_through_binary`, `hf902_inauthentic_row_loads_but_never_verifies`, the unedited HF-107 tests, the [scope check](#scope-and-layering) | Met |

## Definition and consumer map

All definitions are in [`handfest-core/src/envelope.rs`](../../crates/handfest-core/src/envelope.rs).

| Rule | Definition |
| --- | --- |
| Actor kind: `human`, `org`, `agent`, `service` | `format_actor_kind`, `parse_actor_kind` |
| Assurance: `local_key`, `crypto_wallet`, `passkey`, `substantial_eidas`, `qualified_qes` | `format_assurance`, `parse_assurance` |
| Signature text: not empty, even length, digits `0-9a-f` | `validate_signature_hex` |
| Scheme rules on top: exact length, or a byte limit | `validate_lower_hex_exact`, `validate_lower_hex_bounded`. They share one digit table, `decode_lower_hex_nibble`. |

Every reader and writer below was read on P.

| Consumer | Reads | Writes |
| --- | --- | --- |
| Ledger [`revocations.rs`](../../crates/handfest-ledger/src/revocations.rs), through five private wrappers | `reconstruct_and_verify_revocation_row`: both labels and signature text | `record_revocation_tx`: both labels. It checks the signature text before storing it. `StoredRevocation::with_envelope_fields`: both labels, for every verifier. |
| Anchor codecs in [`lib.rs`](../../crates/handfest-anchors/src/lib.rs) | `parse_actor_kind` and `parse_assurance`, called by `validate_envelope_metadata` and `enforce_proof_identity_postconditions` | `format_actor_kind`, `format_assurance` |
| Anchor [`revocation.rs`](../../crates/handfest-anchors/src/revocation.rs) | `validate_revocation_metadata`, `enforce_revocation_identity_postconditions` | `sign_revocation_with`: labels and signature text |
| Anchor [`signer.rs`](../../crates/handfest-anchors/src/signer.rs) | | `sign_mandate_with`: labels and signature text |
| Anchor [`evidence.rs`](../../crates/handfest-anchors/src/evidence.rs) | `parse_signed_header_fields`, the two authenticate and two attach functions | |
| Anchor [`lower_hex.rs`](../../crates/handfest-anchors/src/lower_hex.rs) | Three decoders. Each validates through core, then decodes. All seven schemes use them. | |
| Core [`evidence.rs`](../../crates/handfest-core/src/evidence.rs) | Both checked envelope views apply `validate_signature_hex`. | `compute_binding_digest` of both views writes both labels. |
| Core [`evidence/properties.rs`](../../crates/handfest-core/src/evidence/properties.rs) | | The wrong-actor-kind refusal formats the actor kind. |
| Core [`cnl.rs`](../../crates/handfest-core/src/cnl.rs) | Actor kind in canonical words | Actor kind in canonical words |
| CLI [`revoke.rs`](../../crates/handfest-cli/src/revoke.rs) | `--by-kind` | - |
| Approver [`daemon.rs`](../../crates/handfest-approver/src/daemon.rs) | | Both labels, in its response size probe |

The ledger `revocations.rs` and CLI `revoke.rs` rows describe the code after HF-903. Every other row was read on the revision this record names.

Three neighbours are not second definitions:

* `encode_actor_kind` in the HF-109 [receipt evidence commitment](../../crates/handfest-core/src/receipt/evidence.rs) uses the typed actor kind. It writes a one-byte tag, `0` to `3`, and neither reads nor writes label text.
* The approver's [`protocol.rs`](../../crates/handfest-approver/src/protocol.rs) checks that these fields are single-line. It accepts no spelling.
* Some mismatch messages print the typed value with `Debug`, such as `Human`. No consumer parses them as a field.

The quickstart search ended in `search controls passed` on P. It found the definitions in `envelope.rs`, and it found the old ledger and anchor copies at H. Every other hit is test code, a doc comment, an actor name default, a resource kind, a fingerprint or slot rule, or JSON and HTTP parsing, as [research](../../specs/125-hf-902/research.md#search-for-a-second-definition) classifies them. A separate reading of typed uses found no second definition.

## A31 and C8

The two entries come from review `04a41978` at decision 164: A31 is adversarial note line 31 and C8 correctness note line 8. The untracked review file is present in this checkout, and both rows match the copy in the [specification](../../specs/125-hf-902/spec.md#review-observations). The quotation is that file's recorded summary, not the reviewers' original wording. Source lines are from the HF-102 checkout at `c303d44`.

### A31

| Item | Record |
| --- | --- |
| Severity | Medium, unchanged |
| Observation | Canonical codecs. Ledger `revocations.rs` lines 76 and 120, CLI `revoke.rs` line 221. "Open. Ledger and anchor spellings have separate implementations. Require common canonical behavior for actor kind, assurance and signature spelling. Handle verifier selection in the stored-verification work." |
| Cited test | `ed25519_revocation_round_trip_and_serde_deny_unknown_fields` |
| Definitions | `format_actor_kind`, `parse_actor_kind`, `format_assurance`, `parse_assurance` and `validate_signature_hex` in core `envelope.rs` |
| Ledger use | `record_revocation_tx` and `reconstruct_and_verify_revocation_row`, through wrappers that only delegate and map the error |
| Anchor use | The four label functions in `lib.rs`, the three decoders in `lower_hex.rs` and both signing functions |
| Tests | `hf902_labels_match_literal_tables`, `hf902_envelope_labels_written_and_read`, `hf902_row_labels_written_and_read`. Changing any one of the nine spellings in core failed all three. |
| Revision | T |
| Disposition | The separate implementations are gone, and tests pin the common behavior. |
| Limitation | Which verifier handles a stored record is not settled here. It stays open for HF-903. HF-903 has since settled it: see [authentication of stored revocations](revocation-authentication.md). |

### C8

| Item | Record |
| --- | --- |
| Severity | Medium, unchanged |
| Observation | Canonical codecs. Ledger `revocations.rs` lines 76 and 120, CLI `revoke.rs` line 221. "Open. Ledger and anchor spellings have separate implementations. Require common canonical behavior for actor kind, assurance and signature spelling. Handle verifier selection in the stored-verification work." |
| Cited test | `ed25519_revocation_round_trip_and_serde_deny_unknown_fields` |
| Definitions | The same five functions in core `envelope.rs`, and the scheme rules `validate_lower_hex_exact` and `validate_lower_hex_bounded` beside them |
| Ledger use | As for A31. Refused text gives one integrity message on write and on reload. |
| Anchor use | As for A31. Each scheme decoder reports the core rule's refusal as `InvalidSignature` with its own message. |
| Tests | `hf902_labels_refuse_noncanonical`, `hf902_signature_syntax_classification`, `hf902_envelope_labels_refused`, `hf902_exact_length_signature_schemes`, `hf902_variable_length_signature_schemes`, `hf902_rows_refuse_noncanonical_labels`, `hf902_row_writes_refuse_signature_text`, `hf902_row_reloads_refuse_signature_text`. Loosening a core parser or guard failed the tests at each boundary that uses it. The refusal of misspelled labels and malformed signature text after verification is in `hf902_postcondition_check_order`, `hf902_binding_check_order` and `hf902_attachment_check_order`. |
| Revision | T, and S for the tests that the repairs changed |
| Disposition | As for A31 |
| Limitation | As for A31. A row that loads is well formed, not authenticated. Since HF-903, structural reads still do not authenticate, while `load_revocations` and enforcing operations do. |

Both entries reproduce with the first three commands under [Reproduce](#reproduce). This record makes no claim about any other finding of that review.

## Prepared revision

P descends from main `77b81c18d7a02b0979e6d5b4a2559ae901d36a36`, which has HF-107, and from main `da3579c7eb8f700b513bb7a7286756432deb276b`, which adds four guard tests. The tree was clean. No gate failed on P. Three tests that P already has failed later under load, as [recorded below](#gate-failures-outside-this-story).

| Gate on P | Result |
| --- | --- |
| `cargo fmt --all -- --check`, Clippy with `-D warnings` | Exit 0 |
| Default-feature tests | 1,107 passed, 0 failed, 0 ignored |
| All-feature tests | 1,119 passed, 0 failed, 0 ignored |
| All-feature inventory | 1,117 tests, the four guard tests among them |

Pass counts here and below add every `test result` line. They include two child test runs that existing tests start, so they exceed the inventory by two.

| Row | Outcome on P |
| --- | --- |
| RD-01 to RD-03 | Hold. The definitions, the ledger and anchor delegation and the two signing paths are as listed. |
| RD-04, RD-09 | Hold. The consumers are those in the map, with the HF-109 receipt tag as a typed use alone. |
| RD-05, RD-06 | Hold. The fixtures give the fixed values, and the schema has no difference from H. |
| RD-07 | Holds. See [scope and layering](#scope-and-layering). |
| RD-08 | Holds. `evidence_tests.rs` has 1,751 lines and `main_tests.rs` 1,991. The three files with guard tests have 575, 1,693 and 1,359. |
| RD-10 | Closed by the gates above. |
| DA-01 | Holds. The search controls passed. |
| DA-02 | Holds. The new tests compile at T and both drivers compile on P. The public driver compiles on H. |
| DA-03 | Holds. Manifests, lockfile, `deny.toml`, `schema.rs`, `sqlite.rs`, `preflight.rs` and `preflight_open.rs` have no difference from H, and both historical directions ran. |
| DA-04 | Done. The pair values were captured from an archive of P. |
| DA-05 | Holds. All eight paths were free. |
| DA-06 | Holds. Every function in the mutation table exists and decides its order. No other deciding place was found. |
| DA-07 | Holds. `exercise_authenticated_pair` supplies a malformed proof with `0G`. |

The `f4ee85b` answers to the review of `dbc81ce` hold on P. The gate and coverage blocks keep temporary files in memory and pass `--no-fail-fast`. The uncovered arm in `record_revocation_tx` is the listed one. `251bf2d` and `dbc81ce` are in the history.

None of the five stories below is in P. If one merges before HF-902, recheck its row.

| Story | Recheck |
| --- | --- |
| HF-110 | RD-02, RD-06, DA-03 and DA-06, the ledger write order, both runs against H and the absence of a migration. A ledger that H cannot open is reported upstream. (Done at the [merge with HF-110](#merge-with-hf-110).) |
| HF-910 | The gates and every run that uses an on-disk ledger. Where it changes ledger source, also RD-02, RD-06, DA-03 and DA-06. |
| HF-907 | The approver row of the consumer map |
| HF-904 | The search hits, because it can touch CLI `init.rs` |
| HF-908 | RD-08 line counts and the HF-107 evidence tests. Where it changes shipping source, also RD-02, RD-03 and DA-06. |

## Tests and gates

| Gate at T | Result |
| --- | --- |
| Format and Clippy | Exit 0 |
| Default-feature tests | 1,131 passed, 0 failed, 0 ignored |
| All-feature tests | 1,143 passed, 0 failed, 0 ignored |
| Inventory | 1,141 tests. All 1,117 from P are present. The 24 added are the HF-902 tests. |

| Selection at T | Passed |
| --- | --- |
| core `hf902_encoding_tests` | 3 |
| anchors `hf902_encoding_tests` | 5 |
| anchors `hf902_check_order_tests` | 5 |
| ledger `hf902_encoding_tests` | 5 |
| ledger `hf902_revocation_compat_tests` | 1 |
| CLI `hf902_revocation_compat_tests` | 1 |
| CLI `hf902_revocation_cli_tests` | 4 |
| CLI `revocation_cli_tests hf107_` | 10 |
| CLI `revocation_cli_tests valid_file_cannot_hide` | 1 |
| core library `hf107_` | 6 |
| core `evidence_tests` | 24 |
| anchors `verified_evidence_tests` | 50 |
| ledger `revocation_tests` | 16 |

The new test files have 125 to 660 lines at S.

### Gate failures outside this story

Three tests that P already has could fail when the host was loaded. Main corrected all three, as the [integration record](#integration-with-main) shows. The accounts below describe the tests before that.

#### Popup with a missing display file

`tmux_internal_popup_binary_rejects_nul_and_missing_display`, in the approver [prompt tests](../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs), failed in the second review's gates on `cdd78bb196aab9b7042451bd48ec74c3efe53bcb`. Its default-feature gate gave 1,130 passed and 1 failed. Two of its three all-feature runs under load gave 1,142 passed and 1 failed, and the third passed 1,143.

* **Observed.** Each failure is `write stdin: Os { code: 32, kind: BrokenPipe, message: "Broken pipe" }` at line 461, then the failed assertion at line 526. Repeated alone at L, 0 of 200 runs failed with no load added and 178 of 200 with 64 busy loops on 8 cores. All 178 gave these two messages.
* **Cause, by reading.** In its last case the test removes the display file, starts the popup and then writes `yes` to it. The popup exits as soon as it finds no file. If it exits before the write, the write fails and the test stops before it checks the refusal. A failed run therefore shows nothing about that refusal.
* **Not caused by HF-902.** `crates/handfest-approver` is identical at main `a5c4eb9` and at L. The test is outside the approved paths, so it is unedited here.
* **Disposition.** Corrected on main in `945ea94`. The failed gates stay on record and are not waived.

#### Deadline and end-of-input tests

The account below is that of the implementation, before main corrected both tests.

| Test | Gate failure | Repeated alone, 200 runs each |
| --- | --- | --- |
| `tmux_internal_popup_binary_times_out_when_yes_arrives_with_less_than_25ms_remaining`, approver [prompt tests](../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs) line 858 | Verification gate at `35e1ddfc94ae86d6430447f62f45041a5466ed7c`, default features. The implementer's gates had passed on that commit. | 0 failures with no load added, 26 with 64 busy loops on 8 cores |
| `round8_eof_behind_64_notifications_aborts_tools_call_in_o1_without_burning_quota`, MCP [`round7_tests.rs`](../../crates/handfest-mcp/tests/round7_tests.rs) line 842 | Implementer's gate at `76d5107cabec92c208700ccafa09784988d82428`, all features: 1,142 passed, 1 failed. The default-feature gate passed 1,131. | 0 failures with no load added, 6 with 64 busy loops |

HF-902 did not cause either: `crates/handfest-approver` and `crates/handfest-mcp` are identical at P and at both commits.

* **Popup test.** It starts the popup with a 15 ms timeout, writes `yes` 12 ms later and `no` 5 ms after that. The popup's clock starts only when the child process runs. On a loaded host both lines can be waiting before its first read, and it then refuses them as ambiguous input, with exit 0 and the result `denied` where the test expects exit 143. With both lines queued before the start, the popup did this in 100 of 100 runs. With `yes` alone it timed out in 100 of 100. With the test's own timing, 400 runs with no load added all exited 143. With 64 busy loops, 251 of 400 exited 143 and 149 exited 0, each with the result `denied`. The full verification log also shows exit 0 for 143. The test stops before it reads the result, but a 15 ms timeout cannot approve: `read_popup_approval_reply` refuses to approve with under 25 ms remaining.
* **MCP test.** The second reply had a null `id` where the test expects `2`. By reading, the fixture announces the end of input from inside its `read` call, before the reader thread can publish it, so the proxy can relay a queued notification first. This cause was not tested by a controlled run.

HF-103 is queued to make the approval deadline test deterministic, and its references list the ordering behind 64 notifications. HF-902 may not change a line of an existing test file, so both tests are unedited here.

## Cross-revision runs

One driver source runs in disposable `git archive` trees. It writes a database on one revision and reads it on the other. Each of the 12 invocations at T printed its role and path and reported `1 passed`.

| Record | Written on | Read on |
| --- | --- | --- |
| Public signed record | P, then T | T, then P |
| Public signed record | H, then T | T, then H |
| 20 actor and assurance pairs | P, then T | T, then P |

* The public record keeps revocation ID `sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7` and entry hash `sha256:c86b5d08377fef7ae391e80344c8cfbbe8c164872e58aeddab71b3753a8c3cb0`. Its signing input is 455 bytes with SHA-256 `3a9d4e47f9b8cee3cfb8943a1de2ab20274834cf73ddf90fdbf82af15fb5d85f`. The test also compares every signed field, the actor identity, the chain after reopening, the database bytes before and after a read, and duplicate and conflict outcomes on a copy.
* The pairs carry placeholder signatures, so they are evidence of encoding alone. The 20 IDs and entry hashes were captured from an archive of P to which only the driver was added.
* As a control, one digit of a pinned value was changed in a copy of each reader. All three read runs then failed on that value: the public record from P and from H, and the pairs from P.

## Scope and layering

The scope block ended in `scope check passed` at T. After the merges it must compare with main instead of P, as [integration](#integration-with-main) explains. Its controls first reported the source and fixture changes that HF-107 made since H. From P to T:

* shipping sources, manifests, `Cargo.lock`, `deny.toml` and fixtures are identical;
* the only change under `crates/` is seven added test files, so no existing test changed;
* there is no migration;
* the all-feature dependency tree of `handfest-ledger` names `handfest-core` and no `handfest-anchors`.

## Coverage

Measured at T with `cargo-llvm-cov` 0.9.1 and branch instrumentation on nightly rustc `7189d39d9` (2026-10-22). All 1,139 tests in that run passed. The all-feature gate has four more because it also runs doctests. The measurement was repeated at R, L and S with the same tools: 1,139 passed at R and L, 1,141 at S with the two tests of HF-909, and every count below is the same. A dash means the function has no branch.

| File | Function | Lines | Branches |
| --- | --- | --- | --- |
| core `envelope.rs` | `format_actor_kind` | 7/7 | - |
| core `envelope.rs` | `parse_actor_kind` | 11/11 | 8/8 |
| core `envelope.rs` | `format_assurance` | 8/8 | - |
| core `envelope.rs` | `parse_assurance` | 13/13 | 10/10 |
| core `envelope.rs` | `decode_lower_hex_nibble` | 6/6 | - |
| core `envelope.rs` | `validate_lower_hex_digits` | 7/7 | 2/2 |
| core `envelope.rs` | `validate_signature_hex` | 9/9 | 4/4 |
| core `envelope.rs` | `validate_lower_hex_exact` | 12/12 | 2/2 |
| core `envelope.rs` | `validate_lower_hex_bounded` | 17/17 | 6/6 |
| ledger `revocations.rs` | `format_actor_kind` | 3/3 | - |
| ledger `revocations.rs` | `parse_actor_kind` | 4/4 | - |
| ledger `revocations.rs` | `format_assurance` | 3/3 | - |
| ledger `revocations.rs` | `parse_assurance` | 4/4 | - |
| ledger `revocations.rs` | `validate_signature_hex` | 7/7 | - |
| ledger `revocations.rs` | `record_revocation_tx` | 77/78 | 6/6 |
| ledger `revocations.rs` | `reconstruct_and_verify_revocation_row` | 84/84 | 6/6 |
| anchors `lower_hex.rs` | `decode_lower_hex_fixed` | 9/10 | - |
| anchors `lower_hex.rs` | `decode_lower_hex_vec` | 8/8 | - |
| anchors `lower_hex.rs` | `decode_lower_hex_var` | 9/9 | - |
| anchors `lib.rs` | `parse_actor_kind` | 4/4 | - |
| anchors `lib.rs` | `format_actor_kind` | 3/3 | - |
| anchors `lib.rs` | `parse_assurance` | 4/4 | - |
| anchors `lib.rs` | `format_assurance` | 3/3 | - |
| anchors `lib.rs` | `validate_envelope_metadata` | 44/44 | 8/8 |
| anchors `lib.rs` | `verify_verifier_postconditions_header` | 25/25 | 2/2 |
| anchors `lib.rs` | `enforce_proof_identity_postconditions` | 55/55 | 12/12 |
| anchors `revocation.rs` | `validate_revocation_metadata` | 45/45 | 8/8 |
| anchors `revocation.rs` | `verify_revocation_verifier_postconditions_header` | 25/25 | 2/2 |
| anchors `revocation.rs` | `enforce_revocation_identity_postconditions` | 55/55 | 12/12 |
| anchors `revocation.rs` | `sign_revocation_with` | 37/37 | 4/4 |
| anchors `signer.rs` | `sign_mandate_with` | 37/37 | 4/4 |
| anchors `evidence.rs` | `parse_signed_header_fields` | 12/12 | - |
| anchors `evidence.rs` | `authenticate_mandate_evidence` | 26/26 | - |
| anchors `evidence.rs` | `authenticate_revocation_evidence` | 26/26 | - |
| anchors `evidence.rs` | `attach_mandate_evidence` | 20/20 | - |
| anchors `evidence.rs` | `attach_revocation_evidence` | 20/20 | - |
| core `evidence.rs` | `CheckedMandateEnvelopeView::new` | 12/12 | - |
| core `evidence.rs` | `CheckedRevocationEnvelopeView::new` | 12/12 | - |
| CLI `revoke.rs` | `verify_stored_revocations_signatures` | 22/22 | - |

The `--by-kind` arm of `cmd_revoke` is fully covered. The rest of that function is outside this story and has 11 uncovered lines and one uncovered branch. They are error returns, the `--valid-from` argument arm and the refusal of an empty validity window.

The uncovered parts of the listed functions are the arms the plan names as unreachable:

| Arm | Why it cannot run |
| --- | --- |
| `LengthNotRepresentable` in `decode_lower_hex_fixed` | Callers pass small constant sizes, so doubling cannot overflow. |
| The `hex` crate error closure in each of the three decoders | The core rule has already required an even number of lowercase digits, and the fixed decoder the exact length. |
| The error closure on `CheckedRevocationEnvelopeView::new` in `record_revocation_tx` | The constructor fails only on signature text, and the same rule has just accepted it. |

## Integration with main

The operator merged main `a5c4eb9fea6bb54c58dc34999d622922454ceba4` into this story on 23 December 2026, at `09af3ef`, and wrote this section. The first independent review ran on the next commit, `faaddf9`. The implementer then corrected the statements marked in the [review repair](#review-repair).

Main corrected the three tests that failed, described under [gate failures](#gate-failures-outside-this-story), each without changing an assertion:

| Test | Correction on main | Observed there |
| --- | --- | --- |
| Popup deadline | `874c7a7`. The reply and the end of input wait in the pipe before the popup starts. | Under load 0 of 400 runs failed, the old test 21 of 100. |
| End of input behind 64 notifications | `a5c4eb9`. The MCP transport drops its finished reader after it records the end of input, and the test waits for that. | With the gap held open for 20 ms 0 of 40 runs failed, the old test 40 of 40. Under load 0 of 600, the old test 4 of 600. |
| Popup with a missing display file | `945ea94`. The reply and the end of input wait in the pipe before the popup starts. | With 60 ms before the next step 0 of 40 runs failed, the old test 40 of 40. With 64 copies at once on 8 CPUs 0 of 600, the old test 344 of 600. With the refusal of a missing display file removed, the new test fails. |

The first merged gate, at `73513e9` with main `874c7a7`, still failed the second test once with all features: the ledger held one receipt where the test expects none. The other gates passed. That result stands, and the gate was not repeated until main had the correction. This checkout keeps no log of that failed gate or of the runs counted in the first two rows above, and only 40 of the failed runs of the third (`.brokkr/state/hf902/popup3-main`). Those figures are the operator's report and were not checked again.

| Gate at `09af3ef` | Result |
| --- | --- |
| Format, Clippy with default and all features | Exit 0 |
| Default-feature tests | 1,131 passed, 0 failed |
| All-feature tests | 1,143 passed, 0 failed |
| Core without default features: tests, Clippy, `thumbv7em-none-eabihf` check | 229 passed, exit 0, exit 0 |
| Hook suite | Exit 0 |

Temporary test files were in memory, so these runs say nothing about slow disks.

* **Scope.** Against main `a5c4eb9`, `crates/` differs in the seven added HF-902 test files alone. Manifests, the lockfile and `deny.toml` are those of main. Every default-feature test of main `874c7a7` is present at `73513e9`, plus the 24 HF-902 tests.
* **Comparison base.** The operator ruled on 23 December 2026 that main `a5c4eb9` takes the place of P when shipping sources are compared, because main changed sources after P. The approved texts still name P: SC-009, T019 and the quickstart scope block. As written, that block exits 1 on the merged story, on changes that main made. With `a5c4eb9` in place of P it ends in `scope check passed`, also at R.
* **Other changes from main.** HF-908 brought tests only. rusqlite 0.41.1 with SQLite 3.54.1, serde_json 1.0.157 and minimum Rust 1.89 also came with main. In shipping source main changed the read-only check in `sqlite.rs` and the end-of-input handling in the MCP `transport.rs`. DA-03 therefore no longer holds to the letter for three of its files: the workspace `Cargo.toml`, `Cargo.lock` and `sqlite.rs` now differ from H. The crate manifests, `deny.toml`, `schema.rs`, `preflight.rs` and `preflight_open.rs` still do not. No function in the consumer map changed.
* **Cross-revision runs.** All 12 invocations passed at `73513e9`, whose crates differ from `09af3ef` only in `handfest-mcp`. P and H used SQLite from rusqlite 0.32 and the merged revision SQLite 3.54.1, so both directions also hold between those versions.
* **Not repeated at the merge.** Coverage and the 79 mutation controls stood at T then. Both were repeated at R.

### Second merge

The operator then merged main `945ea944f8bc243c4a507c9cf61552d534f2c7cb` after the [label repair](#label-repair). Since `a5c4eb9` main gained HF-909 (two tests in the anchors SSH test file), HF-101 (documentation) and the third test correction. Shipping sources, manifests, the lockfile and `deny.toml` did not change. Main `945ea94` is now the comparison base in place of P and of `a5c4eb9`: against it `crates/` differs in the seven HF-902 test files alone.

| Gate on the merged tree | Result |
| --- | --- |
| Format, Clippy with default and all features | Exit 0 |
| Default-feature tests | 1,133 passed, 0 failed |
| All-feature tests | 1,145 passed, 0 failed |
| Core without default features: tests, Clippy, `thumbv7em-none-eabihf` check | 229 passed, exit 0, exit 0 |
| Hook suite | Exit 0 |

HF-909's two tests are the only difference in the counts. Coverage and the mutation controls stand at L, because no listed function and no HF-902 test changed. The cross-revision block runs again on the commit that holds this text, and its log is in the run notes.

HF-908 is now merged and its row is done: the line counts of RD-08 are unchanged. HF-110, HF-910, HF-907 and HF-904 are not, and their rows stay open.

## Review repair

The review of `faaddf983c17df6b595e4b77bc7973ff0e8a532a` found no fault in shipping code and reported six findings. They stay on record with the severity it gave them.

| Finding | Severity | Disposition |
| --- | --- | --- |
| `hf902-whitespace-hex-guard-untested` | Medium | Closed by tests. The whitespace rows, such as ` 0a0`, had odd length once trimmed, so a reader that trimmed its input still refused them. The ledger tests and the tests of all seven schemes now also refuse text that would be canonical once trimmed. The two evidence views had the same gap, which the review did not name: with both trimming, all 1,143 tests passed. `hf902_binding_check_order` now covers them. |
| `hf902-stale-post-merge-scope-wording` | Low | Corrected in this file. The specification, quickstart and task list are approved text and unchanged. The comparison base under [integration](#integration-with-main) governs how to read them. |
| `hf902-anchors-test-harness-duplicated` | Low | Open. The two anchor test files each hold the envelope and signer helpers. Sharing them needs a third test file, which the approved paths do not include. |
| `hf902-unretained-gate-load-figures` | Info | The integration section now says that no log is kept. |
| `hf902-da03-wording-understated` | Info | Corrected in the integration section. |
| `hf902-check-order-doc-overclaims` | Info | Closed by a test. The one second fault not asserted alone, an invalid assurance through the registry, now is. |

| Gate at R | Result |
| --- | --- |
| Format and Clippy | Exit 0 |
| Default-feature tests | 1,131 passed, 0 failed, 0 ignored |
| All-feature tests | 1,143 passed, 0 failed, 0 ignored |
| Inventory | 1,141 tests, all 1,117 from P among them |

The repair adds rows to existing HF-902 tests and no new test, so the counts match T. No assertion was removed or relaxed.

## Label repair

The review of `cdd78bb196aab9b7042451bd48ec74c3efe53bcb` found no fault in shipping code and reported three findings.

| Finding | Severity | Disposition |
| --- | --- | --- |
| `hf902-label-refusal-unbound-at-postconditions-and-attachment` | Medium | Closed by tests. The postcondition and attachment functions read both labels again after a verifier has, and the tests gave them only `robot` and `LOCAL_KEY`. With all six reads trimming their input, the review saw every all-feature test pass. For both acts the tests now give the two postcondition, two authentication and two attachment functions each label empty, in upper case, with a leading and a trailing space, with a NUL, truncated, with a Cyrillic lookalike, and with the label of the other field. Each refusal is asserted with its exact variant and text. |
| `hf902-third-load-dependent-gate-failure` | Medium | Corrected on main in `945ea94`. Recorded under [gate failures](#gate-failures-outside-this-story). |
| `hf902-anchors-test-harness-duplicated` | Low | Open, as in the [review repair](#review-repair). The new inputs are derived from the valid label, so the refusal tables of the other file are not copied. |

| Check at L | Result |
| --- | --- |
| Format and Clippy | Exit 0 |
| Default-feature tests | 1,131 passed, 0 failed, 0 ignored |
| All-feature tests | 1,143 passed, 0 failed, 0 ignored |
| Inventory | 1,141 tests, all 1,117 from P among them |
| [Cross-revision runs](#cross-revision-runs) | 12 invocations, each `1 passed` |
| Scope against main `a5c4eb9` | `scope check passed` |

The repair adds rows to three existing HF-902 tests and no new test. No assertion was removed or relaxed.

The first run of the new rows failed on unedited source. The review had built its trimming copy into this checkout's `target` directory, and Cargo took that library for current. After `cargo clean` of the workspace crates the same tests passed. Give every edited copy its own `CARGO_TARGET_DIR`, as the quickstart says.

## Reader repair

The third review read `e8a9b18f48c36f46b218983b83ce190454a9302f` and returned the story with medium as its highest severity. The text of its findings is not in this checkout. The gaps below are read from the edits and probes it left in `.brokkr/state/hf902` (`adv3`, `chief3` and `rev-correctness`). None shows a fault in shipping code. As in the two repairs before, the tests gave the refusals to some readers and not to others.

| Gap | Seen by | Disposition |
| --- | --- | --- |
| Padded or uppercase signature text at the two attachment functions, at the postconditions of a result with an attachment, and through the registry. The tests gave those four functions only `0G`, and the registry nothing. | The review | Closed by tests |
| Padded labels at the OpenPGP, ssh-sk P-256, FIDO2 and WebAuthn verifiers, on both acts. The tests gave them only `robot` and `LOCAL_KEY`. | The review | Closed by tests |
| Labels and signature text through `verify_chain`, `verify_revocation` and `verify_revocations`, which select the verifier for a caller | This repair | Closed by tests |
| Signature text at the ledger writers in front of the shared check: the `ReceiptLedger` trait, and the witness decorator without and with a policy | This repair | Closed by tests |
| The two anchor test files each hold the envelope and signer helpers (`hf902-anchors-test-harness-duplicated`, low) | The first review | Open, as in the [review repair](#review-repair). The owner decides. |

The tests no longer sample readers:

* **Envelopes.** Every misspelled label and every malformed signature text goes to all seven schemes on both acts, along every path to that scheme: the verifier itself, the default registry, and `verify_chain` for a grant or `verify_revocation` and `verify_revocations` for a revocation.
* **Evidence.** For both acts, authentication, attachment and the postconditions of an attached result each get every misspelled label and 11 malformed signature texts: empty, odd, padded in five ways, uppercase, non-hex and two with a multibyte letter. Each refusal is asserted with its class and its length or offset.
* **Ledger writes.** Every malformed text goes to four writers. Each refusal leaves the rows unchanged and never reaches the witness.

To find what was open, each reader in shipping code was edited to trim or to lowercase its input, one edit at a time. That gave 105 edits. With the tests of `e8a9b18`, 40 of them passed every all-feature test of the core, anchors, ledger and CLI packages. With the tests of S, all 105 fail. The [table](#reader-repair-controls) names them.

| Check at S | Result |
| --- | --- |
| Format, Clippy with default and all features | Exit 0 |
| Default-feature tests | 1,133 passed, 0 failed, 0 ignored |
| All-feature tests | 1,145 passed, 0 failed, 0 ignored |
| Inventory | 1,143 tests, all 1,117 from P among them |
| Core without default features: tests, Clippy, `thumbv7em-none-eabihf` check | 229 passed, exit 0, exit 0 |
| Hook suite | 34 passed |
| [Cross-revision runs](#cross-revision-runs) | 12 invocations, each `1 passed` |
| Scope against main `945ea94` | `scope check passed` |

The repair adds rows to existing HF-902 tests and no new test. No assertion was removed or relaxed. `hf902_envelope_labels_refused` now lists all its mismatches in one assertion, so that one scheme does not hide another.

## Final additions

The fourth review read `4a72b95b320c6f5fa56710c81757a77f09dc0245` and found no fault in shipping code. It reported three low and three informational findings. A separate run by the operator made 432 single edits that trim or lowercase one field in one reader, and found that no test called two verifier types on their own.

| Finding | Severity | Disposition |
| --- | --- | --- |
| `hf902-cli-envelope-files-refusal-unbound` | Low | Closed by `hf902_verify_refuses_noncanonical_text_in_files`. `handfest verify` refuses a grant file and a revocation file with a padded or uppercase label or signature text. |
| `hf902-duplicate-write-stored-text-unbound` | Low | Closed by `hf902_repeated_write_refuses_noncanonical_stored_text`. A record whose stored text was altered is a conflict when it is recorded again. |
| `hf902-anchors-test-harness-duplicated` | Low | Open, as in the [review repair](#review-repair). The owner decides. |
| `hf902-hyphen-label-missing-at-evidence-readers` | Info | Closed by a hyphenated row in `hf902_check_order_tests.rs` |
| `hf902-unnamed-leniencies-unbound` | Info | Closed by rows with a trailing newline in labels and a trailing NUL in signature text |
| `hf902-third-review-record-incomplete` | Info | The third review reported `hf902-signature-refusal-unbound-attach-binding` and `hf902-scheme-label-refusal-only-two-spellings`, both medium, and one informational finding. The [reader repair](#reader-repair) answers all three. |
| Labels at `Ed25519Verifier` and `PivEd25519Verifier` used without the registry | Operator run | Closed. Every label and signature row of the seven schemes now also goes to the scheme's verifier type. |

Each addition was checked with an edit it must notice, in a copy with its own target directory. All 21 edits passed the HF-902 tests of `4a72b95` and fail the extended ones, and the unedited source passes. The edits trim or lowercase a label at the two verifier types, the text of the two CLI files and the three stored columns, drop a trailing newline or NUL in the ledger, the signature decoders and the evidence views, and read a hyphen as an underscore in the evidence header.

The additions are two new tests and rows in existing ones. No assertion was removed or relaxed, and no shipping source changed. They were made on the merge of main `096e08746ea79b0a279100f48628b1ef6c7570bf`, which joined without conflict.

## Mutation controls

Each control is one edit in a disposable copy. The 79 of the plan ran at T and again at R, where the eight of the [review repair](#review-repair-controls) joined them. At L the 41 whose test is in the changed file ran again, each with the same observation, and the 16 of the [label repair](#label-repair-controls) joined them. The tables give the values at R, and at L for the last 16. They differ from T only in the number of rows listed by four controls that the added rows also trip: 12, 28, 8 and 8 rows at T, 30, 44, 24 and 20 at R. The first of these is `validate_signature_hex` without digit check, whose entry shows the core test instead. At S all 103 ran again and failed as intended, and the 105 of the [reader repair](#reader-repair-controls) joined them. Because each envelope is now read along three or four paths, the anchor controls list more rows at S than the tables show, and four report another row first: the two that let core also accept `Human` or `LOCAL_KEY`, and the two that trim in the checked envelope views. For all 208, the named tests passed first (the restored pass of one control can serve as the first pass of the next), failed on the intended assertion with the edit, and passed again after the copy was restored and `diff -ru` was empty. None was a compile error or an empty selection. "Observed" is what the first named test reported, as found value for expected value, with long values cut.

* The signature-first control of each scheme verifier failed on both label rows and on the `00` key row, for that scheme and act alone. The Ed25519 functions also serve `piv-ed25519`, so they list six rows.
* Moving the actor-kind read between the two signer matches failed on the input whose proof matches the envelope key alone, on each act.
* The order of the empty and odd-length checks has no control, because no text is both. Each guard has a removal control.
* One control was first logged as open: the ledger write check moved above proof validation. The test had failed as intended, but the driver script expected text that the test does not print. The script's pattern was corrected and the control run again. No test changed.

### Shared module, `envelope.rs`

| Edit | Failing tests | Observed |
| --- | --- | --- |
| `human` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read`<br>CLI `hf902_by_kind_accepts_canonical_actor_kinds` | `"humanz"` for `"human"` |
| `org` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read`<br>CLI `hf902_by_kind_accepts_canonical_actor_kinds` | `"orgz"` for `"org"` |
| `agent` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read`<br>CLI `hf902_by_kind_accepts_canonical_actor_kinds` | `"agentz"` for `"agent"` |
| `service` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read`<br>CLI `hf902_by_kind_accepts_canonical_actor_kinds` | `"servicez"` for `"service"` |
| `local_key` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read` | `"local_keyz"` for `"local_key"` |
| `crypto_wallet` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read` | `"crypto_walletz"` for `"crypto_wallet"` |
| `passkey` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read` | `"passkeyz"` for `"passkey"` |
| `substantial_eidas` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read` | `"substantial_eidasz"` for `"substantial_eidas"` |
| `qualified_qes` respelled | core `hf902_labels_match_literal_tables`<br>anchors `hf902_envelope_labels_written_and_read`<br>ledger `hf902_row_labels_written_and_read` | `"qualified_qesz"` for `"qualified_qes"` |
| `parse_actor_kind` also accepts `Human` | core `hf902_labels_refuse_noncanonical`<br>anchors `hf902_envelope_labels_refused`<br>ledger `hf902_rows_refuse_noncanonical_labels`<br>CLI `hf902_by_kind_refuses_noncanonical_actor_kinds` | `Some(Human)` for `None` |
| `parse_assurance` also accepts `LOCAL_KEY` | core `hf902_labels_refuse_noncanonical`<br>anchors `hf902_envelope_labels_refused`<br>ledger `hf902_rows_refuse_noncanonical_labels` | `Some(LocalKey)` for `None` |
| `validate_signature_hex` without empty guard | core `hf902_signature_syntax_classification`<br>ledger `hf902_row_writes_refuse_signature_text`<br>ledger `hf902_row_reloads_refuse_signature_text`<br>anchors `hf902_variable_length_signature_schemes` | `Ok(())` for `Err(Empty)` |
| `validate_signature_hex` without odd-length guard | core `hf902_signature_syntax_classification`<br>ledger `hf902_row_writes_refuse_signature_text`<br>ledger `hf902_row_reloads_refuse_signature_text`<br>anchors `hf902_variable_length_signature_schemes` | `Ok(())` for `Err(OddLength { bytes: 1 })` |
| `validate_signature_hex` without digit check | core `hf902_signature_syntax_classification`<br>ledger `hf902_row_writes_refuse_signature_text`<br>ledger `hf902_row_reloads_refuse_signature_text`<br>anchors `hf902_variable_length_signature_schemes` | `Ok(())` for `Err(InvalidDigit { offset: 1 })` |
| `validate_signature_hex` digits above odd length | core `hf902_signature_syntax_classification` | `Err(InvalidDigit { offset: 1 })` for `Err(OddLength { bytes: 3 })` |
| `validate_lower_hex_exact` without length comparison | anchors `hf902_exact_length_signature_schemes` | 44 rows listed, first `ed25519 Grant 00: Err(InvalidSignature("Invalid string length"))` |
| `validate_lower_hex_exact` without digit check | anchors `hf902_exact_length_signature_schemes` | 8 rows listed, first `ed25519 Grant 5CF94280…: Ok(VerifiedAnchorProof { anchor_id: "hf902", assurance: LocalKey, signer_key: KeyId { scheme: "ed25519", value: "0d755075…" }` |
| `validate_lower_hex_exact` digits above length | anchors `hf902_exact_length_signature_schemes` | 24 rows listed, first `ed25519 Grant 0A: Err(InvalidSignature("expected lowercase hexadecimal digits only"))` |
| `validate_lower_hex_bounded` without empty guard | anchors `hf902_variable_length_signature_schemes` | 4 rows listed, first `fido2-ed25519 Grant "" of 0: Err(InvalidSignature("truncated FIDO2 assertion envelope version"))` |
| `validate_lower_hex_bounded` without odd-length guard | anchors `hf902_variable_length_signature_schemes` | 12 rows listed, first `fido2-ed25519 Grant "0" of 1: Err(InvalidSignature("Odd number of digits"))` |
| `validate_lower_hex_bounded` without limit | anchors `hf902_variable_length_signature_schemes` | 8 rows listed, first `fido2-ed25519 Grant "00000000" of 33422: Err(InvalidSignature("unsupported FIDO2 assertion envelope version 0"))` |
| `validate_lower_hex_bounded` without digit check | anchors `hf902_variable_length_signature_schemes` | 20 rows listed, first `fido2-ed25519 Grant "0A" of 2: Err(InvalidSignature("unsupported FIDO2 assertion envelope version 10"))` |
| `validate_lower_hex_bounded` limit above odd length | anchors `hf902_variable_length_signature_schemes` | 4 rows listed, first `fido2-ed25519 Grant "00000000" of 33423: Err(InvalidSignature("hex payload length 16711 bytes exceeds maximum 16710 bytes"))` |
| `validate_lower_hex_bounded` digits above limit | anchors `hf902_variable_length_signature_schemes` | 4 rows listed, first `fido2-ed25519 Grant "00000000" of 33422: Err(InvalidSignature("expected lowercase hexadecimal digits only"))` |

### Ledger, `revocations.rs`

| Edit | Failing tests | Observed |
| --- | --- | --- |
| Ledger write without signature check | ledger `hf902_row_writes_refuse_signature_text` | `expected an integrity refusal, got a result` |
| Ledger load without signature check | ledger `hf902_row_reloads_refuse_signature_text` | `"revocation seq 1: entry_hash mismatch (stored sha256:6686b2ff…, computed sha256:0628931f…)"…` for `"invalid revocation signature_hex: expected non-empty even lowercase hex"` |
| Ledger write signature check above proof validation | CLI `hf107_authenticated_writes_fido2_and_claims_only` | `Integrity("invalid revocation signature_hex: expected non-empty even lowercase hex")` |
| Ledger load actor kind above assurance | ledger `hf902_row_check_order` | `"unknown revocation actor_kind 'robot'"` for `"unknown revocation assurance 'LOCAL_KEY'"` |
| Ledger load signer key above actor kind | ledger `hf902_row_check_order` | `"revocation seq 1: invalid signer_key: invalid key id: expected '<scheme>:<value>'"` for `"unknown revocation actor_kind 'robot'"` |
| Ledger load signature check above signer key | ledger `hf902_row_check_order` | `"invalid revocation signature_hex: expected non-empty even lowercase hex"` for `"revocation seq 1: invalid signer_key: invalid key id: expected '<scheme>:<value>'"` |
| Ledger load signature check below entry hash | ledger `hf902_row_check_order` | `"revocation seq 1: entry_hash mismatch (stored sha256:6686b2ff…, computed sha256:12cb733e…)"…` for `"invalid revocation signature_hex: expected non-empty even lowercase hex"` |

### Anchors

| Edit | Failing tests | Observed |
| --- | --- | --- |
| `validate_envelope_metadata` assurance above actor kind | anchors `hf902_envelope_check_order` | `InvalidAssurance("LOCAL_KEY")` for `InvalidActorKind("robot")` |
| `validate_envelope_metadata` signer key above assurance | anchors `hf902_envelope_check_order` | `InvalidPublicKey("invalid KeyId 'not-a-key': invalid key id: expected '<scheme>:<value>'")` for `InvalidAssurance("LOCAL_KEY")` |
| `validate_revocation_metadata` assurance above actor kind | anchors `hf902_envelope_check_order` | `InvalidAssurance("LOCAL_KEY")` for `InvalidActorKind("robot")` |
| `validate_revocation_metadata` signer key above assurance | anchors `hf902_envelope_check_order` | `InvalidPublicKey("invalid KeyId 'not-a-key': invalid key id: expected '<scheme>:<value>'")` for `InvalidAssurance("LOCAL_KEY")` |
| `enforce_proof_identity_postconditions` assurance above actor kind | anchors `hf902_postcondition_check_order` | `Err(InvalidAssurance("LOCAL_KEY"))` for `Err(InvalidActorKind("robot"))` |
| `enforce_proof_identity_postconditions` actor kind above both signer matches | anchors `hf902_postcondition_check_order` | `Err(InvalidActorKind("robot"))` for `Err(ProofSignerMismatch { source: Envelope, expected: "ed25519:8320a519…", actual: "ed25519:750826c2…" })…` |
| `enforce_proof_identity_postconditions` actor kind between the signer matches | anchors `hf902_postcondition_check_order` | `Err(InvalidActorKind("robot"))` for `Err(ProofSignerMismatch { source: Mandate, expected: "ed25519:750826c2…", actual: "ed25519:8320a519…" })…` |
| `verify_verifier_postconditions_header` actor kind above `KeyId` parse | anchors `hf902_postcondition_check_order` | `Err(InvalidActorKind("robot"))` for `Err(InvalidPublicKey("invalid KeyId 'not-a-key': invalid key id: expected '<scheme>:<value>'"))` |
| `verify_verifier_postconditions_header` signature syntax above identity postconditions | anchors `hf902_binding_check_order` | `Err(EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 1 })))` for `Err(InvalidAssurance("LOCAL_KEY"))` |
| `enforce_revocation_identity_postconditions` assurance above actor kind | anchors `hf902_postcondition_check_order` | `Err(InvalidAssurance("LOCAL_KEY"))` for `Err(InvalidActorKind("robot"))` |
| `enforce_revocation_identity_postconditions` actor kind above both signer matches | anchors `hf902_postcondition_check_order` | `Err(InvalidActorKind("robot"))` for `Err(ProofSignerMismatch { source: Envelope, expected: "ed25519:8320a519…", actual: "ed25519:750826c2…" })…` |
| `enforce_revocation_identity_postconditions` actor kind between the signer matches | anchors `hf902_postcondition_check_order` | `Err(InvalidActorKind("robot"))` for `Err(ProofSignerMismatch { source: Revocation, expected: "ed25519:750826c2…", actual: "ed25519:8320a519…" })…` |
| `verify_revocation_verifier_postconditions_header` actor kind above `KeyId` parse | anchors `hf902_postcondition_check_order` | `Err(InvalidActorKind("robot"))` for `Err(InvalidPublicKey("invalid KeyId 'not-a-key': invalid key id: expected '<scheme>:<value>'"))` |
| `verify_revocation_verifier_postconditions_header` signature syntax above identity postconditions | anchors `hf902_binding_check_order` | `Err(EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 1 })))` for `Err(InvalidAssurance("LOCAL_KEY"))` |
| `AnchorRegistry::verify` actor kind above `KeyId` parse | anchors `hf902_envelope_check_order` | `InvalidActorKind("robot")` for `InvalidPublicKey("invalid KeyId 'not-a-key': invalid key id: expected '<scheme>:<value>'")` |
| `AnchorRegistry::verify_revocation` actor kind above `KeyId` parse | anchors `hf902_envelope_check_order` | `InvalidActorKind("robot")` for `InvalidPublicKey("invalid KeyId 'not-a-key': invalid key id: expected '<scheme>:<value>'")` |
| `parse_signed_header_fields` assurance above actor kind | anchors `hf902_attachment_check_order` | `InvalidAssurance("LOCAL_KEY")` for `InvalidActorKind("robot")` |
| `parse_signed_header_fields` actor kind above `KeyId` parse | anchors `hf902_attachment_check_order` | `InvalidActorKind("robot")` for `InvalidPublicKey("invalid KeyId 'not-a-key': invalid key id: expected '<scheme>:<value>'")` |
| `attach_mandate_evidence` signature syntax first | anchors `hf902_attachment_check_order` | `EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 1 }))` for `InvalidAssurance("LOCAL_KEY")` |
| `authenticate_mandate_evidence` signature syntax above postconditions | anchors `hf902_binding_check_order` | `Err(EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 1 })))` for `Err(InvalidAssurance("LOCAL_KEY"))` |
| `attach_revocation_evidence` signature syntax first | anchors `hf902_attachment_check_order` | `EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 1 }))` for `InvalidAssurance("LOCAL_KEY")` |
| `authenticate_revocation_evidence` signature syntax above postconditions | anchors `hf902_binding_check_order` | `Err(EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 1 })))` for `Err(InvalidAssurance("LOCAL_KEY"))` |
| `verify_ed25519_for_scheme` decodes the signature first | anchors `hf902_scheme_fault_order` | 6 rows listed, first `ed25519 Grant actor kind: invalid anchor signature: expected 128 lowercase hex chars, got 2` |
| `verify_revocation_ed25519_for_scheme` decodes the signature first | anchors `hf902_scheme_fault_order` | 6 rows listed, first `ed25519 Revocation actor kind: invalid anchor signature: expected 128 lowercase hex chars, got 2` |
| `verify_openpgp_ed25519` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `openpgp-ed25519 Grant actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_revocation_openpgp_ed25519` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `openpgp-ed25519 Revocation actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_ssh_sk_ed25519` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `ssh-sk-ed25519 Grant actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_revocation_ssh_sk_ed25519` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `ssh-sk-ed25519 Revocation actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_ssh_sk_p256` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `ssh-sk-p256 Grant actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_revocation_ssh_sk_p256` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `ssh-sk-p256 Revocation actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_fido2_ed25519` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `fido2-ed25519 Grant actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_revocation_fido2_ed25519` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `fido2-ed25519 Revocation actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| WebAuthn `verify` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `webauthn-p256 Grant actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| WebAuthn `verify_revocation` decodes the signature first | anchors `hf902_scheme_fault_order` | 3 rows listed, first `webauthn-p256 Revocation actor kind: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_ssh_sk_p256` decodes the signature above the key | anchors `hf902_scheme_fault_order` | `ssh-sk-p256 Grant 00 key: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `verify_revocation_ssh_sk_p256` decodes the signature above the key | anchors `hf902_scheme_fault_order` | `ssh-sk-p256 Revocation 00 key: invalid anchor signature: expected lowercase hexadecimal digits only` |
| WebAuthn `verify_envelope` decodes the signature above the key | anchors `hf902_scheme_fault_order` | 2 rows listed, first `webauthn-p256 Grant 00 key: invalid anchor signature: expected lowercase hexadecimal digits only` |
| `sign_mandate_with` without empty-output guard | anchors `hf902_signing_paths_produce_canonical_signature_text` | `Ok(Envelope { act: Grant, fields: SignedMandate { canonical_words: "HANDFEST v1\nFROM human \"Signer\" (key: e…` for `Err(InvalidSignature("signer returned empty signature"))` |
| `sign_revocation_with` without empty-output guard | anchors `hf902_signing_paths_produce_canonical_signature_text` | `Ok(Envelope { act: Revocation, fields: SignedMandate { canonical_words: "HANDFEST REVOKE v1\nBY human \"Signer…` for `Err(InvalidSignature("signer returned empty signature"))` |

### CLI

| Edit | Failing tests | Observed |
| --- | --- | --- |
| `--by-kind` trims its input | CLI `hf902_by_kind_refuses_noncanonical_actor_kinds` | exit 0 for 1 |
| `--by-kind` lowercases its input | CLI `hf902_by_kind_refuses_noncanonical_actor_kinds` | exit 0 for 1 |
| Stored record rebuilt with `human` respelled | CLI `hf902_stored_records_verify_through_binary` | exit 1 for 0, `stored revocation sha256:292f9e239a08467dde97c6a538d07f566c1c307bfa2b2d983a8224a53aa6059c failed cryptographic verification: unknown actor kind 'Human'` |
| Stored record rebuilt with `org` respelled | CLI `hf902_stored_records_verify_through_binary` | exit 1 for 0, `stored revocation sha256:f1a7eeb2c2027aa9354c43d0c381c59f5d17adafdee13bc103064feabd5a4c57 failed cryptographic verification: unknown actor kind 'Org'` |
| Stored record rebuilt with `agent` respelled | CLI `hf902_stored_records_verify_through_binary` | exit 1 for 0, `stored revocation sha256:d8cd862b1b6851f2e9bd725548e259e79775bee59899b9f7f23a382330f02ae7 failed cryptographic verification: unknown actor kind 'Agent'` |
| Stored record rebuilt with `service` respelled | CLI `hf902_stored_records_verify_through_binary` | exit 1 for 0, `stored revocation sha256:c36dcf0289f1c1883a290ba08630c56a571ba9d6a9152c4121b9fd2c939f0b17 failed cryptographic verification: unknown actor kind 'Service'` |
| Stored record rebuilt with `local_key` respelled | CLI `hf902_stored_records_verify_through_binary` | exit 1 for 0, `stored revocation sha256:292f9e239a08467dde97c6a538d07f566c1c307bfa2b2d983a8224a53aa6059c failed cryptographic verification: unknown assurance level 'LOCAL_KEY'` |
| Stored record returned without the verifier call | CLI `hf902_inauthentic_row_loads_but_never_verifies` | exit 0 for 1 |
| Test with the valid signature in place of the inauthentic one | CLI `hf902_inauthentic_row_loads_but_never_verifies` | `Ok(VerifiedRevocation { ast: RevocationAst { by: ActorDecl { kind: Human, name: "Élodie🌲", key: KeyId { scheme…` for `Err(InvalidSignature("signature error"))` |

### Review repair controls

| Edit | Failing tests | Observed |
| --- | --- | --- |
| Ledger wrapper `validate_signature_hex` trims its input | ledger `hf902_row_writes_refuse_signature_text`<br>ledger `hf902_row_reloads_refuse_signature_text` | `expected an integrity refusal, got a result` |
| `decode_lower_hex_vec` trims its input | anchors `hf902_variable_length_signature_schemes` | 18 rows listed, first `ssh-sk-ed25519 Grant " 00 " of 4: Err(InvalidSignature("truncated SSHSIG magic: needed 6 byte(s), 1 remaining"))` |
| `decode_lower_hex_var` trims its input | anchors `hf902_variable_length_signature_schemes` | 12 rows listed, first `fido2-ed25519 Grant " 00 " of 4: Err(InvalidSignature("unsupported FIDO2 assertion envelope version 0"))` |
| `decode_lower_hex_fixed` trims its input | anchors `hf902_exact_length_signature_schemes` | The padded valid signature verifies on both schemes and acts: `Ok(VerifiedAnchorProof { anchor_id: "hf902", assurance: LocalKey, …` |
| `CheckedMandateEnvelopeView::new` trims the signature text | anchors `hf902_binding_check_order` | `Ok(())` for `Err(EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 0 })))` |
| `CheckedRevocationEnvelopeView::new` trims the signature text | anchors `hf902_binding_check_order` | `Ok(())` for `Err(EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 0 })))` |
| `AnchorRegistry::verify` lowercases the assurance | anchors `hf902_envelope_check_order` | A verified mandate where a refusal is expected |
| `AnchorRegistry::verify_revocation` lowercases the assurance | anchors `hf902_envelope_check_order` | A verified revocation where a refusal is expected |

### Label repair controls

`parse_signed_header_fields` serves both attachment functions. The three controls that lowercase the assurance fail on the older `LOCAL_KEY` row, which comes first. The other 13 fail on the added rows.

| Edit | Failing tests | Observed |
| --- | --- | --- |
| `enforce_proof_identity_postconditions` trims the actor kind | anchors `hf902_postcondition_check_order` | `Ok(())` for `Err(InvalidActorKind(" human"))` |
| `enforce_proof_identity_postconditions` lowercases the actor kind | anchors `hf902_postcondition_check_order` | `Ok(())` for `Err(InvalidActorKind("HUMAN"))` |
| `enforce_proof_identity_postconditions` trims the assurance | anchors `hf902_postcondition_check_order` | `Ok(())` for `Err(InvalidAssurance(" local_key"))` |
| `enforce_proof_identity_postconditions` lowercases the assurance | anchors `hf902_postcondition_check_order` | `Ok(())` for `Err(InvalidAssurance("LOCAL_KEY"))` |
| `enforce_revocation_identity_postconditions` trims the actor kind | anchors `hf902_postcondition_check_order` | `Ok(())` for `Err(InvalidActorKind(" human"))` |
| `enforce_revocation_identity_postconditions` lowercases the actor kind | anchors `hf902_postcondition_check_order` | `Ok(())` for `Err(InvalidActorKind("HUMAN"))` |
| `enforce_revocation_identity_postconditions` trims the assurance | anchors `hf902_postcondition_check_order` | `Ok(())` for `Err(InvalidAssurance(" local_key"))` |
| `enforce_revocation_identity_postconditions` lowercases the assurance | anchors `hf902_postcondition_check_order` | `Ok(())` for `Err(InvalidAssurance("LOCAL_KEY"))` |
| `parse_signed_header_fields` trims the actor kind | anchors `hf902_attachment_check_order` | `Ok(true)` for `Err(InvalidActorKind(" human"))` |
| `parse_signed_header_fields` lowercases the actor kind | anchors `hf902_attachment_check_order` | `Ok(true)` for `Err(InvalidActorKind("HUMAN"))` |
| `parse_signed_header_fields` trims the assurance | anchors `hf902_attachment_check_order` | `Ok(true)` for `Err(InvalidAssurance(" local_key"))` |
| `parse_signed_header_fields` lowercases the assurance | anchors `hf902_attachment_check_order` | A verified mandate where a refusal is expected |
| `authenticate_mandate_evidence` trims the actor kind before the postconditions | anchors `hf902_binding_check_order` | `Ok(())` for `Err(InvalidActorKind(" human"))` |
| `authenticate_mandate_evidence` trims the assurance before the postconditions | anchors `hf902_binding_check_order` | `Ok(())` for `Err(InvalidAssurance(" local_key"))` |
| `authenticate_revocation_evidence` trims the actor kind before the postconditions | anchors `hf902_binding_check_order` | `Ok(())` for `Err(InvalidActorKind(" human"))` |
| `authenticate_revocation_evidence` trims the assurance before the postconditions | anchors `hf902_binding_check_order` | `Ok(())` for `Err(InvalidAssurance(" local_key"))` |

### Reader repair controls

Each cell is one edit of that reader: its input is trimmed, or changed to lower case. "Open" means that no test caught the edit at `e8a9b18`. "Caught" means that a test already did. Every edit in the table fails at S. A dash means that there is no such control: the function does not read the field, or an earlier table has it.

| Reader | Labels trimmed | Labels lowercased | Text trimmed | Text lowercased |
| --- | --- | --- | --- | --- |
| `verify_ed25519_for_scheme` | caught | caught | caught | caught |
| `verify_revocation_ed25519_for_scheme` | caught | caught | caught | caught |
| `verify_openpgp_ed25519` | open | caught | caught | caught |
| `verify_revocation_openpgp_ed25519` | open | caught | caught | caught |
| `verify_ssh_sk_ed25519` | caught | caught | caught | caught |
| `verify_revocation_ssh_sk_ed25519` | caught | caught | caught | caught |
| `verify_ssh_sk_p256` | open | caught | caught | caught |
| `verify_revocation_ssh_sk_p256` | open | caught | caught | caught |
| `verify_fido2_ed25519` | open | caught | caught | caught |
| `verify_revocation_fido2_ed25519` | open | caught | caught | caught |
| WebAuthn `verify` | open | caught | caught | caught |
| WebAuthn `verify_revocation` | open | caught | caught | caught |
| `AnchorRegistry::verify` | caught | caught | open | open |
| `AnchorRegistry::verify_revocation` | caught | caught | open | open |
| `verify_chain_with` | open | open | open | open |
| `verify_revocation` | open | open | open | open |
| `verify_revocations_with` | open | open | open | open |
| `authenticate_mandate_evidence` | - | - | caught | caught |
| `authenticate_revocation_evidence` | - | - | caught | caught |
| `attach_mandate_evidence` | - | - | open | open |
| `attach_revocation_evidence` | - | - | open | open |
| `verify_attached_mandate_binding` | - | - | open | open |
| `verify_attached_revocation_binding` | - | - | open | open |
| `CheckedMandateEnvelopeView::new` | - | - | - | caught |
| `CheckedRevocationEnvelopeView::new` | - | - | - | caught |
| Core `parse_actor_kind` | caught | caught | - | - |
| Core `parse_assurance` | caught | caught | - | - |
| Anchors `parse_actor_kind` | caught | caught | - | - |
| Anchors `parse_assurance` | caught | caught | - | - |
| Ledger `parse_actor_kind` | caught | caught | - | - |
| Ledger `parse_assurance` | caught | caught | - | - |
| Ledger `validate_signature_hex` | - | - | - | caught |
| `SqliteLedger::record_revocation_atomic` | - | - | caught | caught |
| `ReceiptLedger::record_revocation` for `SqliteLedger` | - | - | open | open |
| `TransactionalLedger::record_revocation_atomic` for `SqliteLedger` | - | - | open | open |
| `AnchoredLedger::record_revocation` without a policy | - | - | open | open |
| `AnchoredLedger::record_revocation` under a policy | - | - | open | open |

| Readers | Failing tests |
| --- | --- |
| Scheme verifiers, registry, `verify_chain_with`, `verify_revocation` and `verify_revocations_with` | Labels: `hf902_envelope_labels_refused`. Text: `hf902_exact_length_signature_schemes` and `hf902_variable_length_signature_schemes`, each where the reader serves such a scheme. |
| Authentication, attached postconditions and the two views | `hf902_binding_check_order` |
| Attachment | `hf902_attachment_check_order` |
| Label parsers | Core `hf902_labels_refuse_noncanonical`, anchors `hf902_envelope_labels_refused`, ledger `hf902_rows_refuse_noncanonical_labels` |
| Ledger wrapper and writers | `hf902_row_writes_refuse_signature_text`, and for the wrapper also `hf902_row_reloads_refuse_signature_text` |

With the registry trimming signature text, the padded valid Ed25519 signature verifies. With an attachment function trimming it, the evidence attaches: `Ok(true)` for `Err(EvidenceBinding(InvalidSignatureHex(OddLength { bytes: 129 })))`. With the witness decorator trimming it under a policy, the test reports `a refused write was anchored`.

## Limits

* Loading a stored row does not authenticate it. Only a verifier call does. The inauthentic record in `hf902_inauthentic_row_loads_but_never_verifies` loads, reports all six evidence requirements as absent and fails verification. Since HF-903, structural reads still do not authenticate, while `load_revocations` and every enforcing operation do.
* Verifier selection for stored records is open work for HF-903. HF-903 has since settled it: see [authentication of stored revocations](revocation-authentication.md).
* This delivery compared H by run for `human` and `local_key` alone. The other seven were compared by reading alone: at H the ledger and the anchors each spell all nine labels as core does now, in both directions. The [baseline](../../.brokkr/state/tasks/handfest-roadmap/HF-902-BASELINE.md) records earlier probes of all nine on H, and those are not results of this delivery.
* P and T share the same shipping code, so their round trip shows stability, not agreement between two implementations.
* The 20 pairs show encoding alone.
* The check-order tests measure the listed steps. Where one step makes several checks, they do not claim to detect another step moved between them. The exception is an actor-kind read between the two signer matches.
* The reader tests cover the core, anchors, ledger and CLI packages. The PEP, MCP, HTTP and exec functions only pass an envelope on to an anchor verifier. They have no refusal rows here, because the approved paths include no test file of those packages.
* No shipped verifier accepts `crypto_wallet`, `substantial_eidas` or `qualified_qes`, so no valid stored record can carry them through `verify_stored_revocations_signatures`.
* Every gate kept temporary files in memory. That says nothing about slow disks, where HF-910 records lock timeouts.

## Reproduce

Use a clean checkout and a populated Cargo cache. Nothing here needs the network, hardware or a live signer. The [quickstart](../../specs/125-hf-902/quickstart.md) has the search, capture, cross-revision, scope, mutation and coverage blocks.

```bash
export CARGO_NET_OFFLINE=true
export TMPDIR=$(mktemp -d /dev/shm/hf902.XXXXXX)
cargo test --locked -p handfest-core --test hf902_encoding_tests
cargo test --locked -p handfest-anchors --test hf902_encoding_tests
cargo test --locked -p handfest-ledger --test hf902_encoding_tests
cargo test --locked -p handfest-anchors --test hf902_check_order_tests
cargo test --locked -p handfest-ledger --test hf902_revocation_compat_tests
cargo test --locked -p handfest-cli --test hf902_revocation_compat_tests
cargo test --locked -p handfest-cli --test hf902_revocation_cli_tests
cargo test --locked -p handfest-cli --test revocation_cli_tests hf107_
cargo test --locked -p handfest-cli --test revocation_cli_tests valid_file_cannot_hide
cargo test --locked -p handfest-core --lib hf107_
cargo test --locked -p handfest-core --test evidence_tests
cargo test --locked -p handfest-anchors --test verified_evidence_tests
cargo test --locked -p handfest-ledger --test revocation_tests
```

Cargo 1.98.0 (797e8a9bc 2026-08-05) and rustc 1.98.0 (88d9e12ae 2026-08-18) on Linux.

## Merge with HF-110

HF-110 merged main `89f36625ed24ba2af21a22095a77c3919b4ee652`, which contains this story. The definitions stay in `handfest-core/src/envelope.rs`, and the ledger's write order for a revocation is unchanged. The table is now `revocation_log`, with the same columns, and a version 1 ledger keeps `revocations` until its upgrade.

* The `hf902_*` ledger tests keep every assertion. Only the table names they read and edit changed, and the pair driver takes the name that the database has.
* The 20 pinned IDs and entry hashes hold on the new table. A database that main `89f3662` wrote is read by this revision with every value of the pair driver as pinned.
* Main `89f3662` cannot read a database that this revision wrote. It refuses with `unexpected table 'receipts_v1' in ledger schema`. The same is expected of H, which was not run again. HF-110 has no downgrade.

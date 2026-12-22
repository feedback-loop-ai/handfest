# HF-902 design plan

## Approach

Deliver proof and records. Change no shipping source, manifest, schema, fixture or existing test file. At the planning revision `379b2ac76dbca0d1c0b8dc67ebb93bf40dd015e2`, whose product tree is main `77b81c18d7a02b0979e6d5b4a2559ae901d36a36`, the merged HF-107 has placed the three field encodings in one core module, and both consumers delegate to it. What is missing is evidence that pins the spellings independently, exercises the refusals and check orders at every boundary, compares revisions and reconciles the two review findings. [Brief](../../.brokkr/state/tasks/handfest-roadmap/HF-902.md) · [Requirements](spec.md) · [Alternatives](research.md)

The tradeoff: consistency and check order stay proven by tests and mutation controls rather than enforced by new types or one shared validator. The check orders are decided in many functions, so that proof is wide: see [Check orders](#check-orders). In return there is no new public surface and no change to any signed or stored byte or reported error.

A second consequence must be stated in the evidence. The prepared revision and the candidate carry identical shipping code, so their round trip checks stability. The `f49a673` control is the one run of this delivery against independently written spellings, and it exercises `human` and `local_key` alone. This delivery compares the other seven spellings with `f49a673` by no run of its own. The [baseline](../../.brokkr/state/tasks/handfest-roadmap/HF-902-BASELINE.md) records earlier test-only probes of the anchor and ledger codecs on that revision, covering all nine spellings and 49 refusals. The evidence may cite them as baseline observations, not as delivery evidence. Any other statement about the seven rests on reading that revision's sources and says so.

This design rests on source reading and Git queries. It was first drawn on the then unmerged HF-107 revision `3581cdd17c04b903e9ad92de7793b7aff8d96f6c` and rechecked on the planning revision. The planning authors built and tested nothing. One planning review compiled the affected crates offline from an archive of `3581cdd17`, and core shipping source has changed since. The seat that wrote this design has no Rust toolchain. That limits the seat, not the workspace: the review of `befb953`, whose product tree is that of the planning revision, reports that one of its seats built offline with cargo 1.98.0. That build records no command or result here. Neither compile is gate evidence, and the gates on the prepared revision remain delivery work. The design was confirmed again for the [delivery run](#recheck-on-the-delivery-run).

### Existing source

| Subject | Existing path and symbols at `379b2ac76` |
| --- | --- |
| Canonical definitions | [`envelope.rs`](../../crates/handfest-core/src/envelope.rs): `format_actor_kind`, `parse_actor_kind`, `format_assurance`, `parse_assurance`, `validate_signature_hex`. Scheme rules in the same module: `validate_lower_hex_exact`, `validate_lower_hex_bounded`, sharing `decode_lower_hex_nibble`. |
| Ledger consumer | [`revocations.rs`](../../crates/handfest-ledger/src/revocations.rs): private wrappers of the same five names, used by `record_revocation_tx` and `reconstruct_and_verify_revocation_row`. |
| Anchor codecs | [`lib.rs`](../../crates/handfest-anchors/src/lib.rs): public `parse_actor_kind`, `format_actor_kind`, `parse_assurance`, `format_assurance`, used by grant validation and postconditions; `AnchorRegistry`. [`revocation.rs`](../../crates/handfest-anchors/src/revocation.rs): the revocation counterparts. |
| Evidence path | [Anchor `evidence.rs`](../../crates/handfest-anchors/src/evidence.rs): `parse_signed_header_fields`, the two `authenticate_*_evidence` and two `attach_*_evidence` functions. [Core `evidence.rs`](../../crates/handfest-core/src/evidence.rs): `CheckedMandateEnvelopeView::new` and `CheckedRevocationEnvelopeView::new` apply the signature syntax, and the `compute_binding_digest` method of each view writes both labels through the canonical formatters. [Core `evidence/properties.rs`](../../crates/handfest-core/src/evidence/properties.rs) formats the actor kind of its wrong-actor-kind refusal with the same formatter. |
| Signature decoders | [`lower_hex.rs`](../../crates/handfest-anchors/src/lower_hex.rs): `decode_lower_hex_fixed`, `decode_lower_hex_vec`, `decode_lower_hex_var`, each validating through core before decoding. |
| Signature writers | [`signer.rs`](../../crates/handfest-anchors/src/signer.rs) `sign_mandate_with` and [`revocation.rs`](../../crates/handfest-anchors/src/revocation.rs) `sign_revocation_with`. Both also write the two labels through the anchor formatters. |
| Other consumers | [CLI revoke](../../crates/handfest-cli/src/revoke.rs) (`--by-kind`, stored-record reconstruction), [approver daemon](../../crates/handfest-approver/src/daemon.rs) (writes both labels in its response size probe), [core CNL](../../crates/handfest-core/src/cnl.rs) (writes and reads the actor kind in canonical words). |
| Typed actor kind alone | HF-109's [receipt evidence commitment](../../crates/handfest-core/src/receipt/evidence.rs) `encode_actor_kind` writes a mandate proof's actor kind as the one-byte tag `0` to `3` in the [receipt format](../../docs/reference/decision-receipts.md). It reads and writes no label text, assurance or signature text and appears in no anchor envelope or stored revocation, so it is not a second definition of these rules. |
| Existing proof | Core [`hf107_typed_spellings`](../../crates/handfest-core/tests/evidence_tests.rs) compares all nine labels with literals in both directions. Anchor [`compatibility.rs`](../../crates/handfest-anchors/tests/verified_evidence/compatibility.rs) reads the four assurance literals other than `local_key` on both acts and refuses `LOCAL_KEY` and `robot`. CLI [`revocation_cli_tests.rs`](../../crates/handfest-cli/tests/revocation_cli_tests.rs): `hf107_write_and_read_row` and `hf107_prepare_reads_candidate` write and reread the public record and a `passkey` FIDO2 record, compare the decoded values, identity and entry hash with fixed values, assert that a decoded row carries no evidence and can take another tree's database through `HF107_NEW_DB`. `valid_file_cannot_hide_corrupt_history_or_unauthenticated_stored_signature` has `handfest verify --ledger` refuse a well-shaped non-verifying signature on one `human` record. None compares stored column text with a literal for all labels, passes `--by-kind`, or covers the full refusal list or every deciding place. The HF-107 row tests need HF-107 APIs, so they cannot run on `f49a673`, and compare no signing bytes, unchanged database bytes or duplicate and conflict outcomes. Main `da3579c` adds two partial pins: [anchor `revocation_tests.rs`](../../crates/handfest-anchors/tests/revocation_tests.rs) asserts the literal signature text of a scripted signer through `sign_revocation_with` alone, and [ledger `revocation_tests.rs`](../../crates/handfest-ledger/tests/revocation_tests.rs) writes the stored actor kind `agent` with SQL and asserts the binding refusal that names it. |

A search of shipping code found definitions of the nine labels in `envelope.rs` alone. Other occurrences sit in test code or name something else. [Search and classification](research.md)

### Proposed paths

All eight are new files. The [delivery manifest](repos.yaml) lists them.

| Path | Content |
| --- | --- |
| `crates/handfest-core/tests/hf902_encoding_tests.rs` | Literal label tables, label refusals and signature syntax classification at the shared definition. |
| `crates/handfest-anchors/tests/hf902_encoding_tests.rs` | Envelope writes and reads, label refusals, exact and variable length schemes, both signing paths. |
| `crates/handfest-anchors/tests/hf902_check_order_tests.rs` | Anchor check orders: direct, registry, postcondition, evidence attachment, evidence binding, and every scheme on both acts. |
| `crates/handfest-ledger/tests/hf902_encoding_tests.rs` | Literal labels written to and read from rows, row label refusals, signature write and reload refusals, load order, unchanged rows and tip. |
| `crates/handfest-ledger/tests/hf902_revocation_compat_tests.rs` | Cross-revision driver for the 20 actor and assurance pairs, with literal column text and pinned IDs and hashes. |
| `crates/handfest-cli/tests/hf902_revocation_compat_tests.rs` | Cross-revision driver for the public signed record, portable to `f49a673`. |
| `crates/handfest-cli/tests/hf902_revocation_cli_tests.rs` | `--by-kind` acceptance and refusal, reconstruction of stored records through the binary, and the inauthentic stored record. |
| `docs/reference/revocation-field-encoding.md` | Definition and consumer map, A31 and C8 reconciliation, acceptance evidence, limitations and reproduction commands. |

The CLI cases get their own file so that no existing file under `crates/` changes at all. That makes the SC-009 preservation rule checkable by one diff, at the price of repeating two small test helpers from [`revocation_cli_tests.rs`](../../crates/handfest-cli/tests/revocation_cli_tests.rs). The existing public fixtures are read and left unchanged.

### Requirement coverage

| Requirement | Design decision |
| --- | --- |
| FR-001 | Keep the one definition in core. Show delegation by changing one spelling or guard in a disposable copy and observing failures at core, anchor, ledger and CLI boundaries. The exact and bounded validators stay scheme rules. No encoder or signing-time check is added. Search shipping sources for a second definition, requiring hits in the canonical module and, as a control, the old copies at `f49a673`. |
| FR-002 | Literal tables written by hand in the tests, never produced by a formatter, fix the four actor kinds and five assurance labels in both directions. |
| FR-003 | Assert `SignatureHexError` variants and offsets in core, the single ledger message and each decoder message in anchors. |
| FR-004 | Assert exact variants and messages and supply a two-fault input for every order, as mapped under [Check orders](#check-orders). |
| FR-005 | Shipping sources and manifests are identical between the prepared revision and the candidate, shown by an empty diff whose pathspecs first report the changes since `f49a673`, HF-107's among them. Fixed values and cross-revision runs cover bytes, hashes, codecs, duplicate and conflict outcomes. No migration. |
| FR-006 | No dependency edge changes. The ledger tests use no anchor crate. Record the ledger dependency tree and the empty manifest diff. |
| FR-007 | Two environment-driven test drivers write on one revision and read on another. The evidence names the prepared revision, the tested code revision and, in run notes, the reviewed candidate. |
| FR-008 | An inauthentic well-shaped record loads structurally, reports every evidence property as absent and is refused by the verifier. `verify_stored_revocations_signatures` in CLI `revoke.rs` writes both labels again when it rebuilds an envelope, so `handfest verify --ledger` is run over stored records of all four actor kinds and over the inauthentic record. HF-107 evidence tests run unchanged. |
| FR-009 | One reconciliation entry each for A31 and C8 in the new reference document, quoting the observation. The review file is not tracked by Git, so a checkout without it completes the quotation from [Review observations](spec.md#review-observations) and says so. |
| FR-010 | The same document maps the four acceptance criteria to tests and commands. Run the house-rule gates and compare test inventories. |

### Check orders

Each row is an order listed under FR-004. "Places" are the shipping functions that decide it; each place gets its own reversing control in the [quickstart](quickstart.md#mutation-controls). Every two-fault input is paired with an assertion that the second fault alone yields its own error, so a second fault that cannot fire does not pass for proof.

| Order | Places | Two-fault input |
| --- | --- | --- |
| Direct: actor kind, assurance | `validate_envelope_metadata`, `validate_revocation_metadata` | Both labels invalid |
| Direct: assurance, signer key | The same two | Invalid assurance and a signer key that does not parse |
| Direct: labels and signer key, then signature | The twelve verifier functions: grant and revocation for Ed25519 (shared with PIV), OpenPGP, ssh-sk Ed25519, ssh-sk P-256, FIDO2 and WebAuthn | Signature text `0G` with, in turn, an invalid actor kind, an invalid assurance and a signer key that parses and matches the words but has the undecodable value `00`. All seven schemes, both acts. |
| Direct: P-256 key, then signature | `verify_ssh_sk_p256`, `verify_revocation_ssh_sk_p256`, WebAuthn `verify_envelope` | The `00` key with `0G`, as above |
| Registry: signer key, then the direct order | `AnchorRegistry::verify`, `AnchorRegistry::verify_revocation` | Invalid actor kind with a key that does not parse, and with an unsupported scheme |
| Postconditions: signer key, actor kind | The two `..._postconditions_header` functions (key parse) and the two `enforce_..._identity_postconditions` functions (two key matches: envelope, then canonical words) | Invalid actor kind with a key that does not parse, with a key that differs from the proof, and with a key that the proof matches but the canonical words do not name |
| Postconditions: actor kind, assurance | The two `enforce_..._identity_postconditions` functions | Both labels invalid |
| Evidence attachment: signer key, actor kind, assurance | `parse_signed_header_fields` | Each adjacent pair invalid, on both attach functions |
| Evidence attachment: assurance, signature text | `attach_mandate_evidence`, `attach_revocation_evidence` | Invalid assurance and `0G` |
| Evidence binding: assurance, signature text | The two `authenticate_..._evidence` functions and the two `..._postconditions_header` functions | Invalid assurance and `0G`: at authentication with an unattached result, and at the postconditions with a result that carries an attachment |
| Stored-row load: assurance, actor kind, signer key, signature text, entry hash | `reconstruct_and_verify_revocation_row` | Each adjacent pair |
| Ledger write: proof, signature text | `record_revocation_tx` | The existing HF-107 CLI test supplies a malformed proof with `0G` |
| Exact decoder: length, digits | `validate_lower_hex_exact` | 126 characters holding `g` |
| Bounded decoder: odd length, limit, digits | `validate_lower_hex_bounded` | Odd text of at least 33,423 characters (FIDO2) or 41,635 (WebAuthn); even over-limit text holding `g` |
| Canonical syntax: odd length, first invalid byte | `validate_signature_hex` | `0G0` |

The pair empty then odd length is exempt in the canonical syntax check and the bounded decoder: empty text has even length, so no input is faulty in both. Removal controls still prove each guard.

Both postcondition functions match the proof's signer key twice before they read the actor kind: against the envelope, then against the key the canonical words name. An envelope key that differs from the proof stops at the first match, so it cannot see a read placed between the two. The third input of that row takes the result of the unaltered envelope and gives the envelope's `signer_key` and the result's public `proof.signer_key` the same second valid key, while the words still name the first. It reports `ProofSignerMismatch` with source `Mandate` for a grant and `Revocation` for a revocation, and each act has a control that moves the actor-kind read between the matches.

The measure is the order of the listed steps. Where one step makes several checks, such as reading a label and then comparing it, no detection is claimed of another step moved between them, apart from this signer case. The evidence records that limitation.

An evidence token sealed with no verified property and no claim yields no attachment. The binding tests therefore seal one verified property, and first assert that the result carries an attachment.

### Boundaries and interfaces

Untrusted input enters as envelope JSON, stored SQLite rows and process arguments. Spelling checks and row integrity give structure alone; a verifier call is the only step that authenticates. The affected interfaces, refusals and compatibility rules are in [contracts](contracts/README.md), and state is in the [data model](data-model.md). No persisted state changes, so no migration or rollback step exists.

### Assumptions tied to the planning revision

The `RD-01` to `RD-10` rows of the [specification](spec.md) apply to this design, with their outcomes on the planning revision recorded there. The design adds these assumptions, first made on `3581cdd17`. Each was rechecked on `379b2ac76`, and the implementation rechecks them on its prepared revision before it starts.

| ID | Assumption | Recheck | If it changed |
| --- | --- | --- | --- |
| DA-01 | No shipping code holds a second label or signature-text definition. | Repeat the searches in [quickstart](quickstart.md). | Return to design: the manifest needs a product path. |
| DA-02 | The public APIs used by the tests and drivers exist with these signatures, including `VerifiedRevocation::legacy`, `inspect`, the two postcondition functions, the authenticate and attach functions, every per-scheme verify function and the ledger read methods. | Compile the tests on the prepared revision and the public driver on `f49a673`. | Return to design for the affected test. |
| DA-03 | The public driver builds on `f49a673` with that tree's own manifests, and a ledger written by the candidate opens there. Manifests, lockfile, schema DDL and ledger opening are identical at `f49a673` and `379b2ac76`. Core has changed between them, HF-109 included, so only the two historical runs can show that the premise is enough. | Diff `schema.rs` and ledger opening checks against `f49a673`, then run both historical directions. | Report upstream: the historical control of SC-005 cannot then be met as written. |
| DA-04 | The 20 pinned IDs and entry hashes are captured from the prepared revision. | Capture there, never from a candidate. | Stop: a changed value is an HF-902 failure or a merge change to explain first. |
| DA-05 | The eight planned paths are free. | Check the names. | Return to design. |
| DA-06 | Refusal texts and check orders are as listed in [contracts](contracts/README.md), and the places in [Check orders](#check-orders) are all that decide them. | Compare with merged sources, including every scheme verifier. | A changed text or order returns to the phase owning that row; a new deciding place returns to design for its control. |
| DA-07 | The HF-107 test `hf107_authenticated_writes_fido2_and_claims_only` supplies a malformed proof with malformed signature text. | Read the merged test. | Return to design: the write order needs its own case. |

#### Outcome on the planning revision

These are source and Git readings. A row with work left open is not done.

| ID | Outcome on `379b2ac76` | Open for the implementer |
| --- | --- | --- |
| DA-01 | Holds. The search controls pass. The hexadecimal-rule hits are those of `3581cdd17`; label hits differ only in test modules. | Repeat on the prepared revision. |
| DA-02 | The named functions are present. `legacy` and `inspect` are in [core `evidence.rs`](../../crates/handfest-core/src/evidence.rs), which is unchanged since `3581cdd17`, as is anchor and ledger shipping source. | Compile the tests and the public driver. |
| DA-03 | The static premise holds: no difference in manifests, lockfile, `schema.rs`, `sqlite.rs`, `preflight.rs` or `preflight_open.rs` between `f49a673` and `379b2ac76`. | Build the driver on `f49a673` and run both historical directions. |
| DA-04 | Nothing to check without a build. | Capture the pair values from the prepared revision. |
| DA-05 | Holds: all eight paths are free. | Check again. |
| DA-06 | Holds: anchor, ledger and CLI shipping source is unchanged since `3581cdd17`. Core `revocation.rs` changed which of two admitted envelopes a snapshot keeps; `validate_verified_revocation`, which the ledger write calls first, is unchanged. No new deciding place was found. | Repeat on the prepared revision. |
| DA-07 | Holds: `exercise_authenticated_pair` still supplies a malformed proof with `0G`. | Run the test. |

### Recheck on the delivery run

Made at head `6f68c247`, whose product tree is that of `a786f2ba6bcb4fe45d64bdc6210364aad7471c9a`, the merge of main `da3579c7eb8f700b513bb7a7286756432deb276b`. This seat has no Rust toolchain either, so nothing was built or tested. The implementation still records its own prepared revision and rechecks every row on it.

Outside the planning directory, the changes since `379b2ac76` are the anchor, CLI and ledger revocation test files with four HF-107 guard tests. What depends on them is the existing-proof row above, the line counts (575, 1,693 and 1,359, all under 2,000), the prepared test inventory, which includes the four tests, and the HF-910 row, because the new ledger test uses on-disk databases. No planned test, control, path or interface changes.

| Check | Result |
| --- | --- |
| DA-01 | The quickstart search block passes with its patterns unchanged. |
| DA-03 | The static premise holds: manifests, lockfile, dependency policy, `schema.rs`, `sqlite.rs`, `preflight.rs` and `preflight_open.rs` have no difference from `f49a673`. The builds and historical runs stay open. |
| DA-05 | All eight paths are free. |
| DA-06 | No shipping source changed since `379b2ac76`. |
| DA-07 | `exercise_authenticated_pair` still supplies a malformed proof with `0G`. |
| Scope block | Passes with this head in place of the prepared revision, so its final comparisons prove nothing yet. |
| DA-02, DA-04 | Open until a build. |

The answers of `f4ee85b` to the review of `dbc81ce` hold:

- The gate and coverage blocks of the [quickstart](quickstart.md) keep temporary test files in a private directory under `/dev/shm` and pass `--no-fail-fast` to both workspace test runs and the coverage run.
- The coverage exception under [House rules](#house-rules) is unreachable as stated. `record_revocation_tx` applies `validate_signature_hex` before it builds the view, and `CheckedRevocationEnvelopeView::new` fails on that core rule alone.
- The record of the `befb953` return says its changes were made, and `251bf2d` and `dbc81ce` are in the history.

The task list still names `delivery/125-hf-902` as a condition of T001, and it and the checklist omit HF-908. The tasks phase carries [Q11](spec.md#questions-and-answers), the HF-908 row below and the continued-attempt rule of the [quickstart](quickstart.md#setup) there.

### Second review return

The four points at information level that the review of `befb953` left, as recorded in the [specification](spec.md#second-review-return). The design answers them as follows. Nothing here has been run.

| Finding | Design answer |
| --- | --- |
| `postcondition-actor-kind-move-between-signer-checks` | The third input and the two controls under [Check orders](#check-orders), with the limitation for other checks inside one step. |
| `quickstart-mktemp-scratch-not-persistent` | What a later command reads stays in the ignored `.brokkr/state/hf902`, and each [quickstart](quickstart.md#setup) block that uses it sets the path again. Mutation edits are recorded with `diff -ru`, because Git does not see those copies. |
| `toolchain-reachability-understated` | The paragraph under [Approach](#approach) limits the missing toolchain to the authoring seat. The task list and checklist belong to the tasks phase. |
| `da03-sqlite-ledger-sources-wording` | No change: DA-03 here already names the identical files. |

### Unmerged stories

HF-110, HF-910, HF-907, HF-904 and HF-908 are not merged. Whichever merges first is part of the prepared revision, so the test inventory, line counts, search block and every RD and DA row are taken from that revision, as T002 does in any case. The table names what each one can change.

| Story | Recheck if it merges first |
| --- | --- |
| [HF-110](../../backlog/stories/HF-110.md) | The SC-005 historical control, DA-03, the unchanged schema in the [data model](data-model.md) and the absence of migration in [contracts](contracts/README.md) describe a tree without its storage migration. FR-005 still bars changes made by HF-902. Recheck those, RD-02, RD-06, DA-06 and the ledger write order. A ledger that `f49a673` cannot open is reported upstream. |
| HF-910 | RD-10 and the SC-009 gates; where it changes ledger shipping source, also RD-02, RD-06, DA-03 and DA-06. Until then every test, cross-revision run and control that uses an on-disk ledger can meet the recorded lock timeouts. Report such a failure separately; it is neither fixed nor waived here. The gates keep temporary test files in memory and run every target with `--no-fail-fast`, so one such failure cannot hide later targets. |
| [HF-907](../../backlog/stories/HF-907.md) | The approver daemon entry of the consumer maps here and in research, and the label writes it describes. No requirement depends on the story. |
| [HF-904](../../backlog/stories/HF-904.md) | No requirement depends on it. Its guidance work can touch CLI `init.rs`, which holds the `"agent"` name default classified in [research](research.md#search-for-a-second-definition) and calls stored-record verification: reclassify the search hits. |
| [HF-908](../../backlog/stories/HF-908.md) | No requirement depends on it. It keeps the wide-interval quota tests working with HF-107 verified evidence. Confirm that the HF-107 evidence tests of SC-007 are those of the prepared revision and recheck the RD-08 line counts. Where it changes shipping source, also RD-02, RD-03 and DA-06. |

## House rules

Core keeps `no_std` and gains no code. No production file, public item, dependency or lint suppression is added. Tests assert exact variants, values and messages, stay under 100 lines per function and 2,000 lines per file, and use disposable local data and software test signers only. No live signing, hardware, network or publication occurs. [House rules](../../docs/house-rules.md)

Coverage follows rule 10 on the functions that implement these fields, listed in [quickstart](quickstart.md#coverage), with line and branch counts reported separately. Exceptions to justify rather than cover, each a defensive arm the preceding validator or a constant makes unreachable:

| Arm | Invariant |
| --- | --- |
| The three `hex` crate `map_err` closures in `lower_hex.rs` | The core validator has already required an even number of lowercase digits, and the fixed decoder has required the exact length. |
| `ExactHexError::LengthNotRepresentable` in `decode_lower_hex_fixed` | Its callers use small constant sizes, so doubling cannot overflow. |
| The `map_err` closure on `CheckedRevocationEnvelopeView::new` in `record_revocation_tx`, `ledger/src/revocations.rs` | The constructor fails only on its signature text check, and `validate_signature_hex` has already applied the same core rule to the same text a few lines earlier. |

No other exception is planned. Missing branch data leaves the coverage evidence open.

## Verification

Commands, mutation controls and the cross-revision procedure are in [quickstart](quickstart.md).

| Criterion | Measurable check |
| --- | --- |
| SC-001 | 4 actor kinds and 5 assurance labels against literals in core, in anchor envelopes written and read for both acts, and in the stored column text and reload. 4 accepted `--by-kind` runs. Each of 9 single-spelling edits fails a named test. |
| SC-002 | For each label field and consumer, at least empty, case variant, leading and trailing whitespace, embedded NUL, hyphen or truncated variant, non-ASCII lookalike and other-category label, each with exact variant and input. CLI cases without NUL produce `error: invalid --by-kind: unknown actor kind '<raw>'`, empty stdout and neither output file nor ledger. |
| SC-003 | Core classification table; ledger write and reload refusals with unchanged count and tip; 126, 127, 129 and 130 characters for `ed25519` and `piv-ed25519`, and for both schemes on both acts an uppercased copy of a valid signature and a 128-character non-hex text, each with the exact digit message; one removal control for each guard of the three validators; refusals for the five variable-length schemes on both acts; 16,710 and 16,711 bytes for FIDO2 and 20,816 and 20,817 for WebAuthn; odd over-limit text of at least 33,423 and 41,635 characters; both signing functions' output and empty-signature refusal. |
| SC-004 | The public driver asserts every fixed value as a literal, including the 455-byte signing input and its SHA-256. |
| SC-005 | Public record written and read across prepared and candidate revisions, and across `f49a673` and candidate, in both directions, with database bytes unchanged by reads and full commit IDs recorded. The `f49a673` result is claimed for `human` and `local_key` alone. |
| SC-006 | 20 pairs across prepared and candidate revisions in both directions, against literal column text and against IDs and hashes captured from a disposable copy of the prepared revision with only the pair driver added, labelled as encoding evidence alone. |
| SC-007 | Inauthentic record loads, inspects as absent for all six requirements and fails verification with `AnchorError::InvalidSignature`; the valid record verifies through the verifier call; through the binary, stored records of all four actor kinds verify again and the inauthentic one is refused by ID; existing HF-107 evidence tests pass unchanged. |
| SC-008 | Each A31 and C8 entry has severity, observation, definitions, both uses, test names, revision and limitation, and its commands reproduce on the candidate. |
| SC-009 | Format, Clippy, default and all-feature tests pass; ledger dependency tree shows no anchor crate; shipping and manifest diff is empty; from the prepared revision the only changes under `crates/` are added files, and both diffs have controls that report differences; every prepared-revision test is present; line and branch coverage recorded; files within limits; all four brief criteria mapped. |
| SC-010 | Every row of [Check orders](#check-orders) passes, and reversing its pair at each listed place, in a disposable copy, fails a named test, as does moving either actor-kind read between the two signer matches. The exempt pair has removal controls alone. |

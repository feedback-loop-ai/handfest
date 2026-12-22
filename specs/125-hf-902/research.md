# HF-902 research

## Decision

Prove and record the existing shared definitions. Change no shipping code.

The brief asks for one canonical definition used by anchor envelopes and stored records, with layering acyclic and every observable value preserved. The merged HF-107 already meets the structural part: [`handfest-core` envelope](../../crates/handfest-core/src/envelope.rs) defines the spellings and the signature syntax, the [ledger](../../crates/handfest-ledger/src/revocations.rs) and [anchors](../../crates/handfest-anchors/src/lib.rs) delegate to it, and `handfest-ledger` depends on core and not on anchors. House rule 4 is satisfied by that arrangement, and rule 5 argues against adding a layer with no new behavior.

### Evidence from the repository

| Observation | Source |
| --- | --- |
| At `f49a673` the ledger and anchors each held their own `match` tables and signature rule, and core `cnl.rs` held its own actor-kind tables. HF-107 replaced them with delegation. | `git diff f49a673 379b2ac76 -- crates/handfest-ledger/src/revocations.rs`, and `git show f49a673:crates/handfest-anchors/src/lib.rs` |
| Schema DDL, the entry-hash function and the manifests are unchanged between those revisions. | The same diff; an empty diff of `schema.rs`, `Cargo.toml`, crate manifests and `Cargo.lock` |
| HF-107's core test compares all nine labels with literals in both directions, and the anchor compatibility tests read the four assurance literals other than `local_key` on both acts and refuse `LOCAL_KEY` and `robot`. Neither reads stored column text or passes `--by-kind`. | [`hf107_typed_spellings`](../../crates/handfest-core/tests/evidence_tests.rs); `hf107_v1_envelopes_canonical_assurances_and_actor_kinds` and `hf107_v1_envelopes_noncanonical_labels_postconditions_and_canonical_kinds` in [`compatibility.rs`](../../crates/handfest-anchors/tests/verified_evidence/compatibility.rs) |
| The four guard tests of main `da3579c` add one literal signature-text assertion through `sign_revocation_with` and one stored `agent` written with SQL. They pin no label text written by the product and pass no `--by-kind`, so the gaps and the ruling stand. | `revocation_signing_refuses_bad_input_before_the_signer_and_keeps_its_error` in [anchor tests](../../crates/handfest-anchors/tests/revocation_tests.rs); `rehashed_revocation_row_with_invalid_proof_binding_is_refused_not_dropped` in [ledger tests](../../crates/handfest-ledger/tests/revocation_tests.rs) |
| The anchor round-trip test compares each formatter with its own parser, so a changed spelling passes it. | [`multi_hop_verify_chain_and_wire_helpers`](../../crates/handfest-anchors/tests/anchors_tests.rs) |
| The 20-pair ledger test compares decoded values. Stored column literals are pinned for `human` and `local_key` alone. | [`hf107_row_compatibility_20_pairs_and_corrupt_precedence` and the SQL fixture](../../crates/handfest-ledger/tests/revocation_tests.rs) |
| Ledger refusals exist for one bad actor kind, one bad assurance and one bad signature, with assurance reported first. | `assert_corrupt_precedence` in the same file |
| HF-107's CLI row tests already write and reread the public record and a `passkey` FIDO2 record, pin the identity and entry hash of each, assert that the decoded row carries no evidence and accept another tree's database through `HF107_NEW_DB`. The `passkey` column text is pinned there as part of a digest, not as a compared literal. | `hf107_write_and_read_row` and `hf107_prepare_reads_candidate` in [`revocation_cli_tests.rs`](../../crates/handfest-cli/tests/revocation_cli_tests.rs) |
| The binary already refuses a stored `human` record whose well-shaped signature does not verify. | `valid_file_cannot_hide_corrupt_history_or_unauthenticated_stored_signature` in the same file, on main since HF-102 |
| FIDO2 and WebAuthn limit refusals already have tests. The at-limit and full per-scheme matrix is not collected for this story. | [`compatibility.rs`](../../crates/handfest-anchors/tests/verified_evidence/compatibility.rs), [`webauthn_p256_tests.rs`](../../crates/handfest-anchors/src/webauthn_p256_tests.rs) |
| The signing-input length and digest are pinned in a core unit test against a hand-built payload. | [`evidence/tests.rs`](../../crates/handfest-core/src/evidence/tests.rs) |
| The `hex` crate used after validation also accepts uppercase, so the core digit checks are what refuse an uppercased copy of a valid signature. | [`lower_hex.rs`](../../crates/handfest-anchors/src/lower_hex.rs) |
| Actor kind is read before assurance in validation, in both postcondition functions and in `parse_signed_header_fields`, so each place needs its own reordering control. | [`lib.rs`](../../crates/handfest-anchors/src/lib.rs), [`revocation.rs`](../../crates/handfest-anchors/src/revocation.rs), [`evidence.rs`](../../crates/handfest-anchors/src/evidence.rs) |
| Each postcondition function matches the proof's signer key against the envelope and then against the canonical words before it reads the actor kind. Both functions are public, and so are the result's proof fields, so a test can make the second match alone fail. | [`lib.rs`](../../crates/handfest-anchors/src/lib.rs), [`revocation.rs`](../../crates/handfest-anchors/src/revocation.rs), [core `gate`](../../crates/handfest-core/src/gate.rs), [core `revocation`](../../crates/handfest-core/src/revocation.rs) |
| No CLI test passes `--by-kind`. | Search of `crates/handfest-cli/tests` |
| Each of the twelve scheme verifier functions reads the signature text itself, after a shared envelope validator. The P-256 paths also decode the signer key after that validator and before the signature. | [`lib.rs`](../../crates/handfest-anchors/src/lib.rs), [`revocation.rs`](../../crates/handfest-anchors/src/revocation.rs), [`openpgp.rs`](../../crates/handfest-anchors/src/openpgp.rs), [`ssh_sk.rs`](../../crates/handfest-anchors/src/ssh_sk.rs), [`ssh_sk_p256.rs`](../../crates/handfest-anchors/src/ssh_sk_p256.rs), [`fido2.rs`](../../crates/handfest-anchors/src/fido2.rs), [`webauthn_p256.rs`](../../crates/handfest-anchors/src/webauthn_p256.rs) |
| The postconditions read the signature text only when the result carries an evidence attachment, and attaching a token with no property and no claim adds none. | `verify_verifier_postconditions_header`; `attach_mandate` in [core evidence](../../crates/handfest-core/src/evidence.rs) |
| The ledger write order, proof before signature text, already has a two-fault case. | `exercise_authenticated_pair`, used by [`hf107_authenticated_writes_fido2_and_claims_only`](../../crates/handfest-cli/tests/revocation_cli_tests.rs) |
| `KeyId` accepts any graphic value without commas, parentheses or quotes, so `00` parses for every scheme and fails only at public key decoding. | `is_valid_key_value` in [core `ast`](../../crates/handfest-core/src/ast/mod.rs) |

### Search for a second definition

Quoted label literals and lowercase-hex predicates were searched with `git grep` over `':(glob)crates/*/src/**'`, using the patterns in [quickstart](quickstart.md#before-any-change). The plain pathspec `'crates/*/src'` matches no file and must not be used. At `379b2ac76` the label search finds its nine definition lines in `envelope.rs` and the hex search finds the nibble table there. As a control, both searches at `f49a673` find the separate copies in ledger `revocations.rs` and in anchors `lib.rs` and `lower_hex.rs`. The patterns are unchanged since the search on `3581cdd17`; the merged tree adds label hits in test modules alone and no hexadecimal-rule hit. The block passed again at `6f68c247` on the delivery run.

| Hit | Classification |
| --- | --- |
| `handfest-core/src/envelope.rs` label and nibble tables | The canonical definitions. |
| Label literals in `handfest-anchors/src/evidence.rs`, `handfest-core/src/evidence/tests.rs`, `handfest-cli/src/sign.rs` | Test code. |
| Label literals in anchors `ssh_sk_p256_tests.rs`, `webauthn_p256_tests.rs` and `webauthn_p256_signer_tests.rs`, and CLI `main_tests.rs` and `init_tests.rs` | Test code. |
| Quoted labels at `handfest-anchors/src/lib.rs:668` | A doc comment on a parser that delegates to core. |
| `"agent"` default in `handfest-cli/src/init.rs` | An actor display name. |
| `"service"` in `handfest-exec/src/argv.rs` | A resource kind. |
| Hex handling in `core/src/exact_json.rs`, `http/src/http1_target.rs`, `http/src/http1_wire.rs` | JSON escapes and HTTP framing. |
| `is_ascii_hexdigit` in `anchors/src/openpgp.rs` and `piv.rs` | Fingerprint and slot identifiers, case-insensitive by their own rules. |
| `handfest-approver/src/protocol.rs` single-line checks on `assurance`, `actor_kind` and `signature_hex` | Frame safety. They accept no spelling on their own authority, and verification still applies the canonical rules. |

None of these is a second definition of the three fields.

The search looks for text, so it does not show where a typed field value is written in another form. The uses below were found by reading, helped by a listing of the `Debug` format strings and variant `match` arms in shipping sources. The search patterns are left as they are. No shipping format string prints a whole proof or verified result with `Debug`.

| Use | Classification |
| --- | --- |
| `encode_actor_kind` in [core `receipt/evidence.rs`](../../crates/handfest-core/src/receipt/evidence.rs), added by HF-109 | A one-byte tag, `0` to `3`, of a mandate proof's typed actor kind inside the receipt evidence commitment. It reads and writes no label text, assurance or signature text and is in no anchor envelope or stored revocation. It is not a second definition. |
| Actor-kind mismatch messages: `ActorKindMismatch` and `ProofActorKindMismatch` in [anchor `error.rs`](../../crates/handfest-anchors/src/error.rs), `ActorKindMismatch` in core [`revocation.rs`](../../crates/handfest-core/src/revocation.rs), the proof-kind refusal in core [`gate_errors.rs`](../../crates/handfest-core/src/gate_errors.rs) and `HandoffActorKindMismatch` in core [`lattice`](../../crates/handfest-core/src/lattice/mod.rs) | The typed values printed with `Debug`, such as `Human`. Diagnostic text that no consumer parses as a field. Shipping source does not change, so each message stays as it is. |
| The assurance mismatch message: `UnsupportedAssurance` in [anchor `error.rs`](../../crates/handfest-anchors/src/error.rs) | Both levels printed with `Debug`, such as `LocalKey`. The same diagnostic classification applies. |

### Cross-revision method

One integration test source per record set, driven by environment variables, is copied into disposable `git archive` trees and built offline there. This is the method the [baseline](../../.brokkr/state/tasks/handfest-roadmap/HF-902-BASELINE.md) used. The baseline runs are observations and are repeated on the real revisions.

The trees, databases and recorded values stay in the ignored `.brokkr/state/hf902`, since a `/tmp` directory made by one command can be gone in the next. Each archived tree has its own workspace root and toolchain file, so the enclosing checkout does not join its build.

HF-107's row tests are not reused as the driver. They call evidence functions that `f49a673` does not have, so they cannot build there, and they compare neither signing bytes, unchanged database bytes nor duplicate and conflict outcomes. They stay unchanged and run as existing tests.

The public driver lives in the CLI tests because it needs both anchors and the ledger without adding a dependency. It obtains its `VerifiedRevocation` from `verify_revocation_ed25519`, since the legacy constructor does not exist at `f49a673`. The 20-pair driver lives in the ledger tests because it reads column text with `rusqlite` and runs between revisions that both have the constructor.

## Alternatives

| Alternative | Tradeoff | Ruling |
| --- | --- | --- |
| Simplest: records alone, citing existing HF-107 tests | Smallest diff and no new code. It leaves the label spellings unpinned in stored text and has no `--by-kind` or full refusal evidence. The HF-107 row tests could be run across the prepared and candidate revisions, but not on `f49a673`, and compare no signing bytes. Acceptance criteria 2 and 3 fail. | Rejected. The chosen design is the smallest that measures them. |
| Remove the ledger's `format_actor_kind` and `format_assurance` wrappers and call core directly | Slightly less indirection. No observable change, and it edits shipping code for no requirement. The wrappers delegate, so they define nothing. | Rejected. |
| Add `encode_signature_hex` in core and use it in both signing functions | Makes writer and reader symmetrical in source. New public surface, identical output, already excluded by clarification Q3. | Rejected. |
| Newtypes for signature text and labels on `SignedRevocation` and `StoredRevocation` | Invalid text becomes unrepresentable. Public fields are strings by contract, so this breaks FR-005 and moves errors to decode time. | Rejected. |
| A test that scans source files for label literals | Automates the search. It depends on file layout and formatting and can pass while a second definition is spelled differently. Mutation of the one definition tests behavior instead. | Rejected. |
| Gather each check order into one shared validator, so fewer places need a control | Fewer places can drift. It rewrites every scheme verifier, the postconditions and the evidence path to preserve behavior that is already correct. | Rejected. |
| Prove one scheme per check order and infer the rest | Far fewer cases. Each verifier reads the signature in its own code, so a reorder in an unsampled one passes. SC-010 asks for every scheme and every deciding place. | Rejected. |
| Extend `revocation_cli_tests.rs` with the new CLI cases | Reuses its helpers. Preservation then needs a line-level check that nothing was changed or added inside an existing function. A new file makes that rule one diff, for two repeated helpers. | Rejected. |
| Add `rusqlite` to CLI dev-dependencies for one driver | One driver instead of two. Changes a manifest and the lockfile for test convenience. | Rejected. |

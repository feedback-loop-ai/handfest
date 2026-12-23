# HF-901 · SSH-SK Ed25519 fixture evidence

## Scope and disposition

The [approved plan](../../specs/124-hf-901/plan.md) at `c1507e989eda08d805408f826fe90b2bda3c7270` covers three fixture files and this record. The test revision was `b61c0b7b8e536a6da301aba9dadfb446f92bc156`. The historical source is Brokkr run `implement-yubikey-slice-1-ssh-sk-f4dd625f`, ruling 194, archived in `.brokkr/state/tasks/handfest-roadmap/HF-105-review-evidence.json` (SHA-256 `7d06fdb6bb7ef9ed06342139e3aa74e8274d0e4d056807653c65c115dd9ff38b`). Each heading gives a member and its note line. The historical file location belongs to that review. The linked implementation and test lines refer to the tested tree. The links open the tree at the HF-110 evidence revision `65d1e29`, where each was read again.

All five adversarial and eight correctness items have passing local evidence. Each retains its historical severity below. The local replay identified no remaining discrepancy in this scope. Independent review and the final Brokkr decision are outstanding. HF-105 must wait for that shipment. A missed control, unavailable required test or failed independent replay reopens its item at the original severity. Closure requires zero residuals.

## C6 read observations

The Unix observer armed each file after writing it, checked that access time preceded modification time, then compared metadata after lookup and before signing. Both resolvers received distinct temporary files. In each successful lookup the KeyId matched the fixture and the assurance was Passkey.

| Resolver | Direct public file | Readable handle with companion | Readable orphan without companion | Calibration in that resolver's directory |
| --- | --- | --- | --- | --- |
| `SshSkSigner::from_key_path` with a fake runner | Direct access time advanced | Companion advanced and handle stayed armed | Orphan stayed armed. InvalidPublicKey named the exact missing `orphan.pub` and handle | A discarded read advanced its timestamp. The idle file stayed armed |
| CLI `resolve_signer` with `SignerConfig::SshSk` | Direct access time advanced | Companion advanced and handle stayed armed | Orphan stayed armed. The failure included `failed to load SSH security key` and both exact paths | A separate discarded read advanced its timestamp. Its idle peer stayed armed |

On this filesystem, each measured lookup showed zero observable content reads of the dummy handle or orphan. Access time cannot detect an open without a read or count every read. A filesystem that suppresses these timestamp changes invalidates the measurement. The portable selection test has no read-observation claim.

## Ruling 194

Command names in each entry refer to the exact invocations in the replay log below. Each entry passed its listed assertions and controls on Linux with generated material.

### A3 · One public key per line

Adversarial line 3 · high · original `crates/handfest-anchors/src/ssh_sk.rs:52`

Implementation [ssh_sk.rs L321](../../crates/handfest-anchors/src/ssh_sk.rs#L322). Tests [ssh_sk_tests.rs L960](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960), [ssh_sk_tests.rs L244](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L244). Passed `anchor-05`, `anchor-01`.

Two keys separated by bare CR, a bare CR within a key and a form feed between fields all returned InvalidPublicKey with the control-character diagnostic. Valid CRLF retained the expected key identity. These cases distinguish a legal line ending from an embedded control in the fixture grammar.

### A5 · Weak and noncanonical keys

Adversarial line 5 · medium · original `crates/handfest-anchors/src/ssh_sk.rs:345`

Implementation [ssh_sk.rs L424](../../crates/handfest-anchors/src/ssh_sk.rs#L425), [lib.rs L526](../../crates/handfest-anchors/src/lib.rs#L560). Tests [ssh_sk_tests.rs L960](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960), [ssh_sk_tests.rs L244](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L244). Passed `anchor-05`, `anchor-01`.

The small-order and noncanonical encodings produced separate weak-key and non-canonical diagnostics. The valid key returned its exact bytes. Accepting either malformed encoding or returning a generic parse error fails the check. These are representative encodings.

### A7 · Point and inner framing

Adversarial line 7 · medium · original `crates/handfest-anchors/src/ssh_sk.rs:346`

Implementation [ssh_sk.rs L424](../../crates/handfest-anchors/src/ssh_sk.rs#L425), [ssh_sk.rs L453](../../crates/handfest-anchors/src/ssh_sk.rs#L454). Tests [ssh_sk_tests.rs L960](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960), [ssh_sk_tests.rs L1091](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1091). Passed `anchor-05`, `anchor-06`.

The invalid Edwards point returned the Ed25519 public-key error. The inner blob without flags and the one with a short counter failed at the FIDO2 flags and counter checks respectively. The full signed frame passed. Each diagnostic localizes the check to its field. These cases cover the named truncations.

### A9 · Path handling

Adversarial line 9 · medium · original `crates/handfest-anchors/src/ssh_sk.rs:428`

Implementation [ssh_sk.rs L553](../../crates/handfest-anchors/src/ssh_sk.rs#L554), [ssh_sk.rs L581](../../crates/handfest-anchors/src/ssh_sk.rs#L582). Tests [ssh_sk_tests.rs L960](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960), [ssh_sk_tests.rs L944](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L944), [ssh_sk_tests.rs L414](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L414). Passed `anchor-05`, `anchor-09`, `anchor-11`.

Empty and NUL paths failed validation. Unix non-UTF-8 input failed. The direct .pub dotfile yielded the expected key bytes and an ordinary handle resolved via its companion. Treating the dotfile as a handle would lose the positive control. Raw path bytes were exercised on Linux only.

### A11 · Absent token and empty encoding

Adversarial line 11 · low · original `crates/handfest-anchors/src/ssh_sk.rs:487`

Implementation [ssh_sk.rs L321](../../crates/handfest-anchors/src/ssh_sk.rs#L322), [ssh_sk.rs L601](../../crates/handfest-anchors/src/ssh_sk.rs#L602), [base64.rs L43](../../crates/handfest-core/src/base64.rs#L43). Tests [ssh_sk_tests.rs L284](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L284), [ssh_sk_tests.rs L578](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L578), [base64.rs L115](../../crates/handfest-core/src/base64.rs#L115). Passed `anchor-02`, `anchor-07`, `base64`.

An absent public blob gave `missing base64 key blob in OpenSSH .pub file`. No armor body gave `invalid SSHSIG PEM armor delimiters`. A blank interior line gave `SSHSIG PEM body must not contain blank lines`. The core empty vector encoded and decoded successfully. Swapping the SSH errors fails these assertions. Empty input remains valid at the generic codec boundary.

### C2 · Opaque public comments

Correctness line 2 · medium · original `crates/handfest-anchors/src/ssh_sk.rs:90`

Implementation [ssh_sk.rs L67](../../crates/handfest-anchors/src/ssh_sk.rs#L67), [ssh_sk_p256.rs L417](../../crates/handfest-anchors/src/ssh_sk_p256.rs#L423), [keyid.rs L219](../../crates/handfest-cli/src/keyid.rs#L219), [signer.rs L199](../../crates/handfest-approver/src/signer.rs#L199). Tests [ssh_sk_tests.rs L267](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L267), [ssh_sk_tests.rs L960](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960), [cli_tests.rs L1399](../../crates/handfest-cli/tests/cli_tests.rs#L1406), [cli_tests.rs L1536](../../crates/handfest-cli/tests/cli_tests.rs#L1543). Passed `anchor-03`, `anchor-05`, `binary`.

The Ed25519 loader read a temporary .pub with raw 0xff in the comment and returned the KeyId derived from the verifying key. The in-memory parser also accepted that comment. Separately, unified CLI keyid and sign returned the expected identifier on disk and in the signed envelope. Whole-file UTF-8 conversion would fail here. Embedded controls remain subject to the independent A3 checks.

### C3 · Single bare CR between fields

Correctness line 3 · medium · original `crates/handfest-anchors/src/ssh_sk.rs:65`

Implementation [ssh_sk.rs L321](../../crates/handfest-anchors/src/ssh_sk.rs#L322). Tests [ssh_sk_tests.rs L960](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960), [ssh_sk_tests.rs L244](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L244). Passed `anchor-05`, `anchor-01`.

Replacing only the first separator of one valid key with bare CR triggered the control-character error. A complete CRLF at the end succeeded. This single-key control isolates field separation independently of the two-key case in A3.

### C4 · UP with UV

Correctness line 4 · medium · original `crates/handfest-anchors/tests/ssh_sk_tests.rs:685`

Implementation [ssh_sk.rs L274](../../crates/handfest-anchors/src/ssh_sk.rs#L275). Tests [ssh_sk_tests.rs L1091](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1091), [ssh_sk_tests.rs L414](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L414), [ssh_sk_tests.rs L707](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L707). Passed `anchor-06`, `anchor-11`, `anchor-12`.

Flags 0x05 verified with the expected Passkey identity, UP alone verified and missing UP failed. A check requiring equality with 0x01 would reject the first control. This records software verifier behavior for the fixture flags only.

### C5 · Strict verification and error propagation

Correctness line 5 · medium · original `crates/handfest-anchors/src/ssh_sk.rs:271`

Implementation [ssh_sk.rs L245](../../crates/handfest-anchors/src/ssh_sk.rs#L248), [ssh_sk.rs L274](../../crates/handfest-anchors/src/ssh_sk.rs#L275). Tests [ssh_sk_tests.rs L1063](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1063), [ssh_sk_tests.rs L1091](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1091), [ssh_sk_tests.rs L1203](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1479), [ssh_sk_tests.rs L1285](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1561). Passed `anchor-04`, `anchor-06`.

The valid signed counter 7 passed. Changing only that counter to 8 retained the key, signature bytes, payload, framing and flags. InvalidSignature matched the diagnostic derived by verifying the changed signed data with the original key. Valid-key runtime cases can agree across verification modes. The source assertion extracts the unique `verify_ssh_sk_ed25519` and `verify_sshsig_blob` definitions with balanced-brace matching and compares both complete whitespace-normalized functions from signature to closing brace, binding the executed mandate path through signed data, `verify_strict` and propagated `InvalidSignature` mapping with no earlier return or alternate verifier branch. All four non-vacuous in-memory controls failed the assertion as required: replacing `verify_strict` with `verify`, removing `?` error propagation, inserting an early UP+UV (`(parsed.flags & 0x04) != 0`) ordinary-`verify` branch before the `verify_strict` suffix in `verify_sshsig_blob`, and inserting an early bypass before `verify_sshsig_blob` in `verify_ssh_sk_ed25519`. Revisit this structural check after any refactor.

### C6 · Public selection, reads and handle forwarding

Correctness line 6 · medium · original `crates/handfest-anchors/tests/ssh_sk_tests.rs:419`

Implementation [ssh_sk.rs L128](../../crates/handfest-anchors/src/ssh_sk.rs#L128), [ssh_sk.rs L167](../../crates/handfest-anchors/src/ssh_sk.rs#L167), [ssh_sk.rs L553](../../crates/handfest-anchors/src/ssh_sk.rs#L554), [ssh_sk_p256.rs L480](../../crates/handfest-anchors/src/ssh_sk_p256.rs#L486), [sign.rs L34](../../crates/handfest-cli/src/sign.rs#L34), [signer.rs L199](../../crates/handfest-approver/src/signer.rs#L199). Tests [main_tests.rs L560](../../crates/handfest-cli/src/main_tests.rs#L534), [main_tests.rs L637](../../crates/handfest-cli/src/ssh_sk_read_observer_tests.rs#L38), [main_tests.rs L695](../../crates/handfest-cli/src/ssh_sk_read_observer_tests.rs#L96), [ssh_sk_tests.rs L414](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L414), [ssh_sk_tests.rs L491](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L491). Passed `selection`, `observe`, `anchor-11`, `anchor-08`.

Both entry points passed the independent controls in the read-observation table above. The portable check established selection and assurance. The anchor fake recorded one call with `-Y sign -f <temp>/id_ed25519_sk -n handfest-v1-envelope` and stdin exactly equal to `signing_payload(&signed)`. The fourth argument equalled the original handle and differed from `id_ed25519_sk.pub`, so substitution fails both comparisons. The envelope verified as Passkey. The separate direct command passed. The measurement ends before signing and only covers observable content reads.

### C7 · Shared fixture encoding

Correctness line 7 · medium · original `crates/handfest-cli/tests/cli_tests.rs:1375`

Implementation [base64.rs L13](../../crates/handfest-core/src/base64.rs#L13). Tests [base64.rs L115](../../crates/handfest-core/src/base64.rs#L115), [ssh_sk_tests.rs L46](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L46), [ssh_sk_tests.rs L134](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L134), [ssh_sk_tests.rs L341](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L341), [main_tests.rs L547](../../crates/handfest-cli/src/main_tests.rs#L521), [cli_tests.rs L1399](../../crates/handfest-cli/tests/cli_tests.rs#L1406), [cli_tests.rs L1450](../../crates/handfest-cli/tests/cli_tests.rs#L1457). Passed `base64`, `builders`, `removed`, `anchors`, `selection`, `binary`.

The public lines in all three suites, the two armor builders and malformed anchor fixtures called the shared encoder directly. The search found no remaining definitions or uses under the three old names. Independent literal checks gave `foo → Zm9v`, `fo → Zm8=` and `f → Zg==`, distinguishing each padding case even if a matching decoder shared an error. The search covers only these fixture files and names.

### C8 · Typed option failures

Correctness line 8 · medium · original `crates/handfest-cli/src/main_tests.rs:225`

Implementation [main.rs L87](../../crates/handfest-cli/src/main.rs#L89), [keyid.rs L65](../../crates/handfest-cli/src/keyid.rs#L65). Tests [main_tests.rs L365](../../crates/handfest-cli/src/main_tests.rs#L339), [main_tests.rs L438](../../crates/handfest-cli/src/main_tests.rs#L412). Passed `options`.

Both CLI filters passed together. Valid single-source parsing and keyid selection passed. Conflicting and absent sources returned ArgumentConflict and MissingRequiredArgument respectively. An arbitrary parse error cannot satisfy the typed checks. This covers argument parsing, independent of file loading.

### C9 · Literal paths in the CLI fake

Correctness line 9 · low · original `crates/handfest-cli/tests/cli_tests.rs:1496`

Implementation [sign.rs L63](../../crates/handfest-cli/src/sign.rs#L63), [ssh_sk.rs L167](../../crates/handfest-anchors/src/ssh_sk.rs#L167). Tests [cli_tests.rs L1456](../../crates/handfest-cli/tests/cli_tests.rs#L1463), [cli_tests.rs L1502](../../crates/handfest-cli/tests/cli_tests.rs#L1509), [cli_tests.rs L1516](../../crates/handfest-cli/tests/cli_tests.rs#L1523), [cli_tests.rs L1536](../../crates/handfest-cli/tests/cli_tests.rs#L1543), [cli_tests.rs L1605](../../crates/handfest-cli/tests/cli_tests.rs#L1612). Passed `binary`.

With `cache` removed from the sign child environment, the fake checked argument count before positions, all six ordered values including the public path with literal `$cache` after `-f`, and exact stdin. It emitted armor. Keyid, the signed identity, verify, check and audit passed. The same six arguments and input plus a seventh argument produced exit 42 and empty stdout. Expansion would change the expected literal, and accepting extra arguments would defeat the control. This exercises the Unix fake only.

## Replay log

From the repository root, set `CARGO_NET_OFFLINE=true` with the locked dependencies already cached. The [quickstart](../../specs/124-hf-901/quickstart.md) describes the temporary filesystem and feature requirements. All named filters ran the intended tests. Test counts sum Cargo test summaries, including nested subprocess reports. Both Unix-only filters ran. Hardware, a live OpenSSH command, a network witness and other operating systems were outside this run.

```bash
export CARGO_NET_OFFLINE=true
# base64  exit 0, 1 passed
cargo test -p handfest-core --locked --no-default-features base64::tests::rfc4648_vectors_and_all_byte_values_round_trip
# anchors  exit 0, 13 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests
# anchor-01  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests parse_openssh_pub_derives_key_id_and_handles_comments_and_apps -- --exact
# anchor-02  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests parse_openssh_pub_rejects_malformed_inputs_and_trailing_bytes -- --exact
# anchor-03  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_ed25519_loads_public_file_with_opaque_comment -- --exact
# anchor-04  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_mandate_propagates_strict_verification_errors -- --exact
# anchor-05  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv -- --exact
# anchor-06  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation -- --exact
# anchor-07  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_signer_fails_closed_on_command_error_bad_pem_or_mismatched_output -- --exact
# anchor-08  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_signer_invokes_exact_ssh_keygen_args_and_verifies_heterogeneous_chain_end_to_end -- --exact
# anchor-09  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_signer_rejects_non_utf8_key_path -- --exact
# anchor-10  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_signer_signs_and_verifies_revocation_via_registry -- --exact
# anchor-11  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_signer_uses_original_handle_for_signing -- --exact
# anchor-12  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests verifier_rejects_missing_up_bit_wrong_namespace_reserved_hash_magic_version_and_trailing_bytes -- --exact
# anchor-13  exit 0, 1 passed
cargo test -p handfest-anchors --locked --test ssh_sk_tests verifier_rejects_tampered_envelope_wrong_assurance_hex_encoding_and_truncation -- --exact
# selection  exit 0, 1 passed
cargo test -p handfest-cli --locked --no-default-features --bin handfest resolve_signer_loads_ssh_sk_pub_and_companion_pub
# observe  exit 0, 1 passed
cargo test -p handfest-cli --locked --no-default-features --bin handfest ssh_sk_companion_lookup_observes_reads_at_both_entry_points
# options  exit 0, 2 passed
cargo test -p handfest-cli --locked --no-default-features --bin handfest cli_sign_flags
# binary  exit 0, 1 passed
cargo test -p handfest-cli --locked --no-default-features --test cli_tests ssh_sk_end_to_end_keyid_sign_verify_check_and_audit
# builders  exit 0
rg -n 'encode_standard|fn format_openssh_pub|fn wrap_sshsig_pem|fn build_ssh_sk_fixtures|fn resolve_signer_loads_ssh_sk_pub_and_companion_pub' crates/handfest-anchors/tests/ssh_sk_tests.rs crates/handfest-cli/src/main_tests.rs crates/handfest-cli/tests/cli_tests.rs
# removed  exit 1, no matches expected
rg -n 'encode_base64|encode_b64_fixture|encode_test_b64' crates/handfest-anchors/tests/ssh_sk_tests.rs crates/handfest-cli/src/main_tests.rs crates/handfest-cli/tests/cli_tests.rs
# format  exit 0
cargo fmt --all -- --check
# clippy  exit 0
cargo clippy --workspace --all-targets --locked -- -D warnings
# workspace-build  exit 0 (single-invocation `cargo test --workspace --locked` hit the 30s runner timeout, exit 124, in handfest-ledger witness_tests.rs)
cargo test --workspace --locked --no-run
# workspace-other  exit 0, 625 passed
cargo test --workspace --locked --exclude handfest-ledger
# workspace-ledger  exit 0, 170 passed (625 + 170 = 795 total passed)
cargo test -p handfest-ledger --locked
# workspace-doc  exit 0, 0 passed
cargo test --workspace --locked --doc
# cli-default  exit 0, 81 passed
cargo test -p handfest-cli --locked --no-default-features
# cli-witness  exit 0, 86 passed
cargo test -p handfest-cli --locked --features witness-ots
# lint-full  exit 0
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
# workspace-full-build  exit 0
cargo test --workspace --all-features --locked --no-run
# workspace-full-other  exit 0, 630 passed
cargo test --workspace --all-features --locked --exclude handfest-ledger
# workspace-full-ledger  exit 0, 177 passed (630 + 177 = 807 total passed)
cargo test -p handfest-ledger --all-features --locked
```

## Delivery boundary

The test revision `b61c0b7b8e536a6da301aba9dadfb446f92bc156` differs from the prior reviewed revision `d08bbdd` only in `crates/handfest-anchors/tests/ssh_sk_tests.rs`. From the analysis revision `c1507e9` through `HEAD`, compare `git diff --name-only c1507e9 HEAD` to [the four manifest paths](../../specs/124-hf-901/repos.yaml) plus [the task checklist](../../specs/124-hf-901/tasks/handfest.md). The checklist permits only completion marks. Recheck this boundary and the independent review decision on the final revision.

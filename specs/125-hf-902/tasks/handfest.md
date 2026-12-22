# HF-902 delivery tasks

Proof and records only: no shipping source, manifest, schema or fixture changes. Commands, test names and mutation controls are in the [quickstart](../quickstart.md). Nothing was built or run during planning.

## Prerequisites on the prepared revision

- [ ] T001 [US4] Confirm that HF-107 is merged into main and that delivery/125-hf-902 starts clean from a revision containing it, or stop. Before any other change, record that prepared revision in full, run formatting, locked all-target Clippy and locked workspace tests with default and all features, save the all-feature test inventory, and report failures already present separately from HF-902 (FR-010, SC-009) `docs/reference/revocation-field-encoding.md`
- [ ] T002 [US2] After T001, recheck rows RD-01 to RD-10 of the specification and DA-01 to DA-06 of the plan on the prepared revision, including the diff against current main, the repeated searches for a second definition, the schema and ledger-opening diff against f49a673 and the line counts of the planned files. Record each result. A changed row stops the work and returns to the phase that owns it (FR-005, FR-006, FR-007) `docs/reference/revocation-field-encoding.md`

## US1 Same spelling and refusal at both boundaries

- [ ] T003 [US1] After T002, test the shared definition: all four actor kinds and five assurance labels in both directions against hand-written literals; for each field refuse empty, case variant, leading and trailing whitespace, embedded NUL, hyphen or truncated variant, non-ASCII lookalike and other-category label; classify accepted signature text of two bytes and longer, empty, odd length, uppercase, non-hex letter, surrounding whitespace and multibyte input with exact variant and offset (FR-001, FR-002, FR-003, SC-001, SC-002, SC-003) `crates/handfest-core/tests/hf902_encoding_tests.rs`
- [ ] T004 [US1] After T002, test envelope labels for grants and revocations: assert the literal label written by both signing paths and read it by direct and registry verification, showing a level no scheme accepts through the unsupported-assurance error carrying the parsed level; render canonical words from constructed values so that a spelling mutation reaches the field check; assert the exact anchor error and literal input for every refusal case, with no verified result; with both fields bad, assert actor kind before assurance in validation and in postconditions (FR-001, FR-002, FR-004, SC-001, SC-002) `crates/handfest-anchors/tests/hf902_encoding_tests.rs`
- [ ] T005 [US1] After T004, add signature cases for grants and revocations: 126, 127, 129 and 130 characters for ed25519 and piv-ed25519, plus length reported before a bad digit; empty, odd, limit and digit refusals with exact messages and order for ssh-sk-ed25519, ssh-sk-p256, openpgp-ed25519, fido2-ed25519 and webauthn-p256; FIDO2 at 16710 and 16711 bytes and WebAuthn at 20816 and 20817, where the all-zero at-limit payload fails on envelope version 0; both signing functions produce text the shared rule accepts and refuse an empty signer result. Use disposable software signers and keys only (FR-001, FR-003, FR-004, SC-003) `crates/handfest-anchors/tests/hf902_encoding_tests.rs`
- [ ] T006 [US1] After T002, test the ledger: literal column text and reload for every actor kind and assurance, building revocations from constructed values; exact integrity messages for every label and signature refusal on reload, with no records returned and the edited row left as set; signature refusals on write with row count and chain tip unchanged; check order assurance, actor kind, signer key, signature text, entry hash; no receipt from an evaluation over a corrupted row (FR-002, FR-003, FR-004, SC-001, SC-002, SC-003) `crates/handfest-ledger/tests/hf902_encoding_tests.rs`
- [ ] T007 [US1] After T002, add CLI cases that use a key target and a disposable key, not the existing fixture with literal mandate words: accept all four actor kinds through --by-kind and assert the literal signed field and BY line; refuse every SC-002 actor-kind case except embedded NUL with the exact stderr text, a failure exit, empty stdout and neither output file nor ledger (FR-001, FR-002, FR-004, SC-001, SC-002) `crates/handfest-cli/tests/revocation_cli_tests.rs`

## US2 Existing signed and stored records

- [ ] T008 [US2] After T002, write the pair driver with 20 distinct revocation texts, literal column text, the write and read roles of the data model, and a printout of role, path, each revocation ID and each entry hash before asserting. Run its write role in a disposable archive of the prepared revision, then pin the 20 IDs and entry hashes from that run only, never from a candidate (FR-005, FR-007, SC-006) `crates/handfest-ledger/tests/hf902_revocation_compat_tests.rs`
- [ ] T009 [US2] After T002, write the public-record driver using only APIs also present at f49a673, with the fixture read at run time: assert every fixed value, all eight signed fields, actor identity, the 455-byte signing input and its SHA-256, revocation ID, entry hash and chain after reopening, unchanged database bytes on read, and duplicate and conflict outcomes on a copy (FR-005, FR-007, SC-004, SC-005) `crates/handfest-cli/tests/hf902_revocation_compat_tests.rs`

## US3 Loading never means verified

- [ ] T010 [US3] After T007, add the inauthentic-record case, built from the public record with only the signature text changed: a consistent row with valid labels and well-shaped non-verifying signature text loads, inspects as absent for all six evidence requirements and fails verification with the invalid-signature error and no verified result; the valid public record verifies only through a verifier call (FR-008, SC-007) `crates/handfest-cli/tests/revocation_cli_tests.rs`

## Proof

- [ ] T011 [US1] After T003, T004, T005, T006 and T007, run the focused selections with nonzero test counts, then every mutation control of the quickstart one edit at a time in a disposable copy. For each record the diff, the named assertion failure and the restored pass; a compile error, empty selection or earlier refusal leaves it open (FR-001, FR-002, FR-003, FR-004, SC-001, SC-002, SC-003) `docs/reference/revocation-field-encoding.md`
- [ ] T012 [US2] After T008, T009 and T010, with T003 to T007 complete, commit the test files and run the cross-revision block: public record between the prepared revision and candidate and between f49a673 and candidate, and the 20 pairs between prepared revision and candidate, each in both directions. Require one passed test per invocation, make a changed pinned value in a disposable reader copy fail, and record full commit IDs, labelling pairs as encoding evidence alone (FR-007, SC-004, SC-005, SC-006) `docs/reference/revocation-field-encoding.md`
- [ ] T013 [US2] After T012, record that shipping sources, manifests, lockfile, dependency policy and existing fixtures are identical between prepared revision and candidate, that no migration exists and that the ledger dependency tree with all features names no anchor crate (FR-005, FR-006) `docs/reference/revocation-field-encoding.md`
- [ ] T014 [US3] After T010, run the inauthentic-record case and the existing HF-107 evidence tests with their assertions unedited. Show in a disposable copy that substituting the valid signature makes the refusal assertion fail, restore it and record the results (FR-008, SC-007) `docs/reference/revocation-field-encoding.md`

## US4 Trace the earlier finding and close out

- [ ] T015 [US4] After T011, T012, T013 and T014, write the definition and consumer map and one entry each for A31 and C8 with medium severity, the quoted observation, definitions, ledger and anchor use, test names, revision and limitation. Leave verifier selection open for HF-903, claim nothing about other findings, state that stored rows are not authenticated by loading, that pairs show encoding alone and that prepared revision and candidate share shipping code, and reproduce each named command on the candidate (FR-009, SC-008) `docs/reference/revocation-field-encoding.md`
- [ ] T016 [US4] After T015, rerun the four gates on the candidate, require every prepared-revision test in the candidate inventory, record line and branch coverage separately for the listed functions with only the planned unreachable arms justified, check file-size ceilings and that only the evidence document and task marks changed since the test commit, and map the four acceptance criteria of the brief to tests and commands. Repeat the cross-revision block on the reviewed candidate and put its full commit in run notes. Missing coverage tooling leaves this task open (FR-010, SC-009) `docs/reference/revocation-field-encoding.md`

## Dependencies

HF-107 merged into main is the story prerequisite. T001 and then T002 precede every other task.

| Work | Order |
| --- | --- |
| Independent after T002 | T003, T004, T006, T007, T008 and T009 touch different files. |
| Shared files | T005 follows T004. T010 follows T007. |
| Proof | T011 follows T003 to T007. T014 follows T010. These two can run side by side in separate disposable copies. |
| Cross-revision | T012 needs every test task, because it runs from one committed test state. T013 follows it. |
| Close-out | T015 follows T011 to T014. T016 is last. |

US1 to US3 feed the US4 record. US2 drivers need nothing from the US1 tests.

Because shipping code is unchanged, the new tests are expected to pass on the prepared revision. The mutation controls of T011 and T014 show that they can fail, and the f49a673 runs of T012 compare the earlier independent spellings. If a test fails on the prepared revision, keep the expectation and return the contradiction to the phase that owns it. If a test file changes after T012, repeat T011, T012 and T014 where that file is involved.

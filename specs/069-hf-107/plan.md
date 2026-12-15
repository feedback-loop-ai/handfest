# HF-107 design plan

## Approach

Use `069-hf-107` from the specify result. Prepare pinned the nine drafts at `5ddfd9772654a14fe879a9bac997490c2cc15c4d`. Its parent `f49a673035cf1cc217d08e74ba1a41781357225f` supplies the product and test baseline. The diff between those pins is exactly the nine artifacts. This pass follows clarification in run `hf-107-v0-1-separate-identity-si-180e79ed`. The current run carries no return record. The four earlier design findings documented below remain regression obligations. Fresh independent analysis of all nine artifacts precedes implementation. [Brief](../../.brokkr/state/tasks/handfest-roadmap/HF-107.md) · [Clarified requirements](spec.md)

Carry private, act-bound evidence on the existing verified grant and revocation results. Trusted verifiers authenticate the assertion and supply explicit properties and claims for the complete actor. Core validates their association with the actual assertion and answers deterministic evidence inquiries. The same verified value can travel through existing consumers, with legacy comparisons and authorization rules preserved. Structural row decoding yields legacy results. CLI verification already authenticates each stored assertion and will retain the result of that authentication.

### Existing source and implementation targets

| Current behavior at prepare | Planned change |
| --- | --- |
| `gate.rs` defines `VerifiedMandate` and `VerifiedAnchorProof`. `revocation.rs` defines `VerifiedRevocation`, `validate_verified_revocation`, `RevocationSnapshot::{insert,extend_from}` and `check_chain_revocations`. `ActorDecl` and `KeyId` provide typed equality. [Grant proof](../../crates/handfest-core/src/gate.rs) · [Revocations](../../crates/handfest-core/src/revocation.rs) · [Actors and keys](../../crates/handfest-core/src/ast/mod.rs) | Add private attachment and named legacy constructors on the two result types, preserving field reads and legacy equality. Retain the existing gate and revocation decisions, and the snapshot's whole-value replacement. Export pure evidence and shared codec functions from core. |
| `AnchorRegistry::default_registry`, both verifier postcondition functions, `verify_chain_with`, `verify_revocation_with` and `verify_revocations_with` enforce the selected verifier contract. `signing_payload` and `revocation_signing_payload` share raw framing. `lower_hex.rs` holds the adapter hex decoders. [Anchors grant](../../crates/handfest-anchors/src/lib.rs) · [Anchors revocation](../../crates/handfest-anchors/src/revocation.rs) · [Hex decoders](../../crates/handfest-anchors/src/lower_hex.rs) | Add the checked seal, attach and envelope return checks through the existing trait. Share codec syntax with the ledger without changing legacy diagnostic details. Adapt adapter proof production. Only FIDO2, both SSH-SK adapters and WebAuthn supply fresh properties or claims. PIV delegates to the Ed25519 paths and needs no production edit. |
| In prepare, CNL `parse_actor_decl` and `actor_kind_str` in core, and `parse_actor_kind` / `parse_assurance` and the formatters in anchors and ledger own separate spelling tables. Grant FROM and TO and revocation BY share the CNL parser. `validate_envelope_metadata` and `validate_revocation_metadata` share the anchors parsers, and `reconstruct_and_verify_revocation_row` uses the ledger parsers before hash comparison. [CNL](../../crates/handfest-core/src/cnl.rs) · [Grant metadata](../../crates/handfest-anchors/src/lib.rs) · [Revocation metadata](../../crates/handfest-anchors/src/revocation.rs) · [Ledger row decode](../../crates/handfest-ledger/src/revocations.rs) | Put the exact case-sensitive typed lookups and const formatters in core's proposed `envelope.rs`. Route CNL, anchors and ledger through them. Keep boundary-specific typed errors and precedence, and preserve raw strings in both signed JSON types and raw payload APIs. |
| `verify_assertion_signature` and `verify_auth_data_invariants` in FIDO2, `verify_sshsig_blob` and `verify_sshsig_p256_blob` in SSH-SK, and `WebauthnP256Verifier::verify_envelope` plus `verify_assertion` already authenticate the applicable flags. [FIDO2](../../crates/handfest-anchors/src/fido2.rs) · [SSH Ed25519](../../crates/handfest-anchors/src/ssh_sk.rs) · [SSH P-256](../../crates/handfest-anchors/src/ssh_sk_p256.rs) · [WebAuthn](../../crates/handfest-anchors/src/webauthn_p256.rs) | Read the needed flags from those verified paths. Preserve scheme-specific parsing, signed input, pins and failure order. Reuse the signature check once per adapter call. |
| `verify_mandate_chain_with` calls the common postcondition. `GateEngine::replace_verified_chain` validates the replacement before assigning the entire chain. `verify_returned_mandate` checks the approver response and invokes the same postcondition, then formats verifier failures into text. MCP's adapter forwards PEP results and typed errors. [PEP chain](../../crates/handfest-pep/src/chain.rs) · [PEP engine](../../crates/handfest-pep/src/engine.rs) · [Approver](../../crates/handfest-approver/src/client.rs) · [MCP](../../crates/handfest-mcp/src/adapters.rs) | Exercise these existing calls with independent same-signer pairs. PEP and MCP already preserve the complete result and typed source. For the approver, keep the legacy failure contract and add typed propagation for new evidence binding failures in `client.rs`. Replacement receives verified results with no signed envelope available there. Observe its evidence through the stored result. |
| `record_revocation_tx` writes the six proof fields, canonical words and signature into the same row/hash format. `reconstruct_and_verify_revocation_row` checks hash and structure. `cmd_verify` inserts files, authenticates the ledger envelopes via `verify_stored_revocations_signatures`, then inserts the decoded ledger values and discards the verifier results. [Ledger](../../crates/handfest-ledger/src/revocations.rs) · [CLI verify](../../crates/handfest-cli/src/main.rs) · [CLI stored verification](../../crates/handfest-cli/src/revoke.rs) | In the writer compare any attachment to the exact proposed envelope before duplicate handling and use legacy construction on row read. In CLI verification collect fresh verified winners through the existing default registry, merge after full success, and keep typed revocation refusal context through the file and stored verification helpers until the command output boundary. Preserve the existing order and authority. |

### Proposed paths

| Purpose | New paths |
| --- | --- |
| Pure shared codec and evidence | `crates/handfest-core/src/envelope.rs`, `crates/handfest-core/src/evidence.rs`, `crates/handfest-core/src/evidence/properties.rs` |
| Checked signed-envelope adapter | `crates/handfest-anchors/src/evidence.rs` |
| Core unit and public-entry proofs | `crates/handfest-core/src/evidence/tests.rs`, `crates/handfest-core/tests/evidence_tests.rs` |
| Anchors integration and proofs | `crates/handfest-anchors/tests/verified_evidence_tests.rs`, `crates/handfest-anchors/tests/verified_evidence/assertions.rs`, `crates/handfest-anchors/tests/verified_evidence/compatibility.rs`, `crates/handfest-anchors/tests/verified_evidence/properties.rs` |
| Shared test fixtures | `crates/handfest-anchors/tests/verified_evidence/shared_fixtures.rs` |
| Pinned public test inputs | `crates/handfest-anchors/tests/fixtures/hf107-v1-grant.json`, `crates/handfest-anchors/tests/fixtures/hf107-v1-revocation.json`, `crates/handfest-ledger/tests/fixtures/hf107-v1-revocation.sql` |
| Compatibility reference | `docs/reference/verified-evidence.md` |

The other 45 delivery paths exist at the product baseline. They cover the adapter and consumer changes above, legacy constructor adaptations, and the affected tests and security-model documentation. Existing CI and `crates/handfest-mcp/tests/denial_receipt_tests.rs` provide checks from unchanged paths. The manifest excludes the change directory, generated results and personal data. [Exact delivery manifest](repos.yaml)

### Requirement coverage

| Requirement | Design decision |
| --- | --- |
| FR-001 | Query identity, ordinary signature, qualified signature, seal, UP and UV separately. Inspection has three states, and satisfaction maps only Verified to Satisfied. Each claim owns the source and subject for its property. One result can report an authenticated Identity issuer and a signed UV claim with distinct sources. |
| FR-002 | Compare each source's whole `ActorDecl` to FROM or BY before overlaying the statuses. Type and validate signature and seal combinations across both verified and claim sets. Give verified origin priority over claimed when both signature entries violate the actor-kind rule. Permit identity, UP and UV for every actor kind. |
| FR-003 | Represent ordinary and qualified signatures explicitly. Only separately verified act-specific qualification implies both requirements. Preserve eIDAS distinctions and record the trust-service and device questions outside local checks. |
| FR-004 | Seal validated output to a private, framed digest of the exact signed payload and assertion. Validate every subject while sealing. At first attachment compare the actual target transcript to the token. On subsequent returns and inquiries validate the visible fields against the retained projection before using evidence. With an external view, also compare its canonical words, signer and remaining proof fields with the result before the digest. Preserve typed field mismatch refusals and return WrongEnvelope for a signature-only difference. Consume tokens by act. Empty tokens still undergo the first check. Debug is opaque for both tokens and attached results, with legacy fields allowed only on unattached results. |
| FR-005 | Use existing registry dispatch and direct-verifier postconditions across both chains, bulk revocations, PEP, MCP and the approver. Keep the error source and hop, whole-value copies and explicit inputs. CLI retains its fresh stored-verifier result. |
| FR-006 | Reuse existing canonical CNL and proof-shape checks, validate the view and result independently, and check length representability before computing encoded lengths. The contracts describe the exact precedence at each boundary. |
| FR-007 | Retain strict v1 fields, exact raw framing, domains, canonical IDs, signatures, KeyIds, legacy equality, assurance comparisons, decisions, receipts and revocation precedence. The additional digest uses its own private domain. Use the same core spelling mappings for formatting and typed parsing at CNL, verifier and ledger boundaries. Preserve their existing diagnostics and order. The v1 JSON codecs and raw payload builders preserve literal actor and assurance strings. |
| FR-008 | Reject writes against the wrong assertion before idempotence with a distinct typed ledger error. Extend the ledger error enum, Display and source in `crates/handfest-ledger/src/lib.rs` and all three existing CLI classifiers in `crates/handfest-cli/src/main.rs` and `crates/handfest-cli/src/witness.rs`. Check each arm in `crates/handfest-cli/src/main_tests.rs`. Share typed row decoding spellings with core and retain the existing integrity diagnostics. The historical SQL data and hash remain readable. Preserve both older rows without evidence and whole winning results from freshly verified snapshots. |
| FR-009 | Keep public legacy types, field reads, existing constructors and verifier traits. Add evidence-free constructors and document migration for literals, patterns and exhaustive matches on AnchorError, approver ClientError and LedgerError. Compile downstream examples against their declared typed errors. Release-owner versioning remains open. |
| FR-010 | Document the two-act compatibility matrix and local verification limits. Cover every assurance label and registered scheme, plus the configured WebAuthn RP and origin path. |

## House rules

Core remains `no_std` with `alloc`, explicit typed inputs, and the existing SHA-256 dependency. Cryptography and verifier selection stay in anchors, persistence stays in the ledger, and human-facing rendering stays at the CLI boundary. Keep shared syntax and framing in one place. Use exhaustive matching on closed sets, typed errors, the existing complexity ceilings and no new dependencies. Split large test groups into cohesive modules within the declared scope and keep both line and branch coverage of reachable evidence paths at 100%. Independent negative and mutation controls bind each security decision. [House rules](../../docs/house-rules.md)

## Verification

Run the candidate commands and independent baseline capture in [quickstart.md](quickstart.md). A task earns completion only with its command, candidate revision and observed claim or refusal. Report lines and branches separately. Every prior finding maps to a separate proof obligation below and must carry the new task ID and independent result at closure.

| Criterion | Measurable check |
| --- | --- |
| SC-001 | Both acts, six inquiries, all three states and exact decisions. Independently authenticate each positive against the expected subject and act. Include wallet-only, ordinary plus claimed qualification, qualified only, seal-only, signed label, ordinary plus legacy top rank, combined non-signature evidence, and a second signed act for the same key. On one result per act require both full claim sources and both Unsatisfied decisions with a signed UV flag and a distinct Identity issuer. |
| SC-002 | For both acts check each full subject component on each verified property and claim, including a bad overlapping claim. Independently break either peer of Human identity+signature and Org identity+seal, reject signature+seal for all four kinds, and verify identity, UP and UV singly and together for Agent and Service. |
| SC-003 | Independently authenticate A/B with equal legacy data, compare matching and stale returns through the existing direct, registered and host paths, and assert bad cryptography on a well-shaped altered assertion. Inspect exact binding and decisions; exercise empty, mixed and reseal cases, hop 0 and hop 1, the approver and actual MCP path, and the winning or retained PEP result. |
| SC-004 | Independently perturb view and result on both acts, including assertion syntax, all header fields, malformed actor/key, malformed or changed words, both ends of each timestamp endpoint, equal endpoints and inverted intervals. Pin exact errors and precedence under simultaneous faults, including verified versus claimed wrong-kind errors with both signature levels exchanged. Separate target-only typed field mismatches, signature-only mismatches and result-only projection failures on both inquiries, including absent properties. Require one failing control per removed guard. |
| SC-005 | Compare the exact checked and optimized outcomes of length boundary tests, including maximum and wrapping inputs. Require zero panics and compare the exact ordinary and alternate opaque strings for both tokens and both attached results. |
| SC-006 | On each act prove two simultaneously active verifications inside the verifier, bounded joins and parent-enforced reaping on failure. Compare isolated results with both post-join read orders, own and peer bindings and exact Identity source and decision. Inspect every bulk entry and no partial result on failure. In both same-ID insertion and merge orders assert the winner and both independent sources by their binding, UP/UV status, source and decision. |
| SC-007 | Byte-compare pinned grant and revocation re-encoding, wire fields, raw signing payloads, signatures, IDs, KeyIds, six proof fields and rulings. Run raw noncanonical and multibyte vectors through both public adapter payloads. Assert the exact unknown-field diagnostic and typed stored CLI cryptographic refusal. |
| SC-008 | Reopen the pinned row and read the new evidence-bearing write with a prepare-revision reader. Compare fields, hashes, cutoffs, receipt and ruling. Exercise duplicate, conflict, corrupt and mismatched writes with exact outcomes and stable state. Freeze both swapped-cutoff CLI baselines independently, then check every file/ledger/combined outcome, selected assertion and flags. In both unequal-end orders, pin the actual winner's endpoint and exact envelope binding, including InconsistentProof against the peer. |
| SC-009 | Execute the direct, registered and applicable pinned matrix cells on both acts, including unrelated signed bits and explicit absences. For both acts and JSON forms require `LOCAL_KEY` to survive decode and re-encoding before exact `InvalidAssurance` on verification. Compile downstream producer, reader, constructor and error examples. Compare inventory and assertions to prepare, recording every fixture adaptation. |
| SC-010 | Record each review observation, task, check, exact command, candidate revision and independent result. Retain one complete unpartitioned serial workspace run through successful exit and separate default, all-feature and focused MCP records. Record separate line and branch hits/totals per affected path on that candidate and justify each unreachable outcome. Require an assertion failure and restored pass for each individual guard edit. Prove a single test-only fixture source and run the workspace, feature and target gates. Medium or higher residuals block shipment. |

### Findings returned from analyze at `11de3c8`

| Finding | Design evidence and planned check |
| --- | --- |
| `hf107-direct-binding-target-fields` | FR-004 / SC-004. The [binding contract](contracts/README.md#failure-order-and-details) compares target fields before the digest. T016 exercises [each target-only change](quickstart.md#target-only-changes-in-direct-binding) on both acts and reserves WrongEnvelope for the signature-only control in that matrix. T029 checks the unequal-end CLI peer. |
| `hf107-inquiry-control-scope` | FR-004 / SC-004. T016 asserts [view-free inquiry errors and restoration](quickstart.md#historical-and-binding-controls) separately from external binding and unattached controls. |
| `hf107-claim-source-per-property` | FR-001 / SC-001. T018 attaches [both authenticated claims on each act](quickstart.md#additional-paired-checks) and exercises both source substitutions on the same returned value. |
| `hf107-shared-typed-field-parsing` | FR-007 / FR-008. T002 owns the core mappings. T006 and T009 reuse them with existing errors. The [typed spelling checks](quickstart.md#typed-actor-and-assurance-spellings) exercise core, anchors and ledger with canonical and unknown strings. |

### Review 5394 proof obligations

| Observation and retained severity | Planned named proof, plus quickstart commands |
| --- | --- |
| Correctness and adversarial 1, `envelope.rs:64`, high/security | `hf107_hex_length_boundaries` (SC-005), both profiles and direct overflow examples |
| Correctness, `verified_evidence_tests.rs:223,263` and `round11_tests.rs:1112`, medium | `hf107_assertion_binding`, `hf107_forwarded_evidence` (SC-003), real matching/stale and altered assertions |
| Correctness, `verified_evidence_tests.rs:824,868`, medium | `hf107_subject_components` (SC-002), both peers and Agent/Service combinations |
| Correctness, `verified_evidence_tests.rs:704`, medium | `hf107_requirement_matrix` (SC-001), independent act/author qualification and wallet-only |
| Correctness, `verified_evidence_tests.rs:1759,1781`, medium | `hf107_concurrent_results` (SC-006), deadlines, isolated results and both read orders |
| Correctness, `verified_evidence_tests.rs:1447,1164`, medium | `hf107_bulk_and_snapshot` (SC-006), every bulk entry and source plus winner |
| Correctness, `verified_evidence_tests.rs:1829,1844,1866`, medium | `hf107_v1_envelopes` (SC-007), re-encode, public payloads and exact schema error |
| Correctness, `evidence/tests.rs:251,316`, medium | `hf107_sealing_and_binding` (SC-004), independent shapes and four out-of-range values per act. SC-010 checks the separate line and branch report |
| Adversarial 2, anchors `evidence.rs:83,136,156,176,220–223`, medium | `hf107_attachment_postconditions` (SC-004), invalid target fields at first attachment and bad syntax after an attached return |
| Adversarial 3, core `evidence.rs:485,522`, medium | `hf107_sealing_and_binding` (SC-004), changed header signer or proof and invalid result with a valid view |
| Adversarial 4, `verified_evidence_tests.rs:1866–1867` and `revoke.rs:812`, medium | `hf107_v1_envelopes` and `hf107_stored_signature_refusal` (SC-007), classify exact schema and crypto errors |
| Correctness, core `evidence.rs:205,269,330,341`, low | `hf107_opaque_debug` (SC-005), absence of each known private digest |
| Correctness, `verified-evidence.md:120`, low | `hf107_downstream_examples` (SC-009), compiler checks exact Rust snippets |
| Correctness, `denial_receipt_tests.rs:583`, info | Existing `mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons` and two workspace runs (SC-010), report original outcome and retries separately |

[Prior correctness report](../../.brokkr/state/tasks/handfest-roadmap/HF-107-prior/correctness.json) · [Prior adversarial report](../../.brokkr/state/tasks/handfest-roadmap/HF-107-prior/adversarial.json)

Supply both independently pinned cutoff cases and actual snapshot proof to HF-903 for its precedence change and joint stored-verification work. Supply the parent inventories, evidence-free constructor contract and core results to HF-908 for its wide-interval fixture, and both SSH adapters' direct and registry results, strict verification and error propagation cases to HF-909. Combined revisions get fresh integration proof in those stories. [HF-903](../../.brokkr/state/tasks/handfest-roadmap/HF-903.md) · [HF-908](../../.brokkr/state/tasks/handfest-roadmap/HF-908.md) · [HF-909](../../.brokkr/state/tasks/handfest-roadmap/HF-909.md)

## Compatibility comparisons

Use the [authoritative FIDO2 grant](quickstart.md#authoritative-cutoff-fixtures) and the historical grant as separate prepare inputs. Record both prepare writes and compare each candidate write with the prepare reader. The historical grant also supplies the [authorization comparison](quickstart.md#authorization-with-attached-grants) across all three attachment states for both public APIs. Record the exact [typed failures](contracts/README.md#malformed-assertion-results) and [paired results](quickstart.md#authenticated-paired-comparisons) for each act and each verifier mode.

## Binding and compatibility checks

Use the [binding outcome and subject order](contracts/README.md) for all direct callers and preserve existing legacy verifier postconditions. T008 completes migration of the four adapters before anchors integration proofs. T032 compiles migration snippets separately against each crate’s actual public surface. T001, T025 and T027 extend the [historical comparisons](quickstart.md#historical-and-binding-controls) to the inclusive revocation boundary, stored proof fields and unattached results.

## Planning after the fixture scope return

The [earlier panel](../../.brokkr/state/tasks/handfest-roadmap/HF-107-review-340/review-5285.json) and [review 5725](../../.brokkr/state/tasks/handfest-roadmap/HF-107-review-340/review-5725.json) apply to the parked run. Its approval 4548 covered 59 delivery paths. Keep those paths and add only `crates/handfest-anchors/tests/verified_evidence/shared_fixtures.rs`. All 35 tasks start open and need fresh proof after independent analysis. No approval or completion mark carries over. Keep the refused revision from review 5394 separate. Preserve every original regression obligation, including all security findings, even when the previous implementer reported a fix.

T008 owns the shared builder and issuer-statement helper. The six test roots and their workspace-only build contract are explicit in the [fixture procedure](quickstart.md#shared-support-and-evidence-after-the-scope-return). Normal libraries and binaries compile with the test file removed. The shared source declares zero tests. MCP and approver each provide their own expected issuer, full subject and signed act at the injected verifier. T033 proves removal, restoration and the absence of the former macro from the public anchors API. T034 records guard-specific results on the same candidate.

### Review 5285 and 5725 proof obligations

Record separate results by review number and finding ID, including each repeated ID. The six repairs reported at 5804 are unverified on this branch. T033 and T034 keep the test command, candidate revision, observed outcome and independent check for every row. [Review 5285](../../.brokkr/state/tasks/handfest-roadmap/HF-107-review-340/review-5285.json) · [Review 5725](../../.brokkr/state/tasks/handfest-roadmap/HF-107-review-340/review-5725.json) · [Scope decision 5804](../../.brokkr/state/tasks/handfest-roadmap/HF-107-review-340/scope-5804.json)

| Review and severity | Finding | Task and discriminating check |
| --- | --- | --- |
| 5285 medium | `cross-act-doctest` | T016 uses successful same-act calls and fails each swapped token for its type. |
| 5285 medium | `authenticate-and-attach-refusals` | T021 exercises issuer failures inside both callbacks, each malformed revocation target metadata field, the offset-1 hex refusal and legacy-error precedence. |
| 5285, 5725 medium | `verifier-reference-matrix` | T030 and T031 compare both matrix acts with the codec and scheme entry points, framing, limits, pins and qualification definition. |
| 5285 medium | `qualification-fixtures` | T018 authenticates issuer, act, complete subject, property and signature level. Re-sign the legacy-label control and submit the second signed act to the same verifier. |
| 5285 medium | `revocation-peer-subjects` | T019 changes either subject independently in the revocation signature and seal pairs. |
| 5285, 5725 medium | `revocation-concurrent-isolation` | T022 proves in-verifier overlap, both read orders, exact Identity outcomes, and bounded failure and reaping on both acts. |
| 5285 medium | `revocation-snapshot-replacement` | T022 inspects both insertion and merge orders, every bulk entry and both sources after merge. |
| 5285 medium | `pep-retained-chain` | T023 pins the empty-chain refusal, retained IDs, exact binding and UV source and decision on the retained result. |
| 5285, 5725 medium | `mcp-grant-forwarding` | T023 sends signature and issuer-statement faults through the injected verifier on both acts, inspects the grant inside the engine, and observes upstream traffic for matched and refused grants. |
| 5285, 5725 medium | `approver-server-cleanup` | T024 checks cleanup before connection and after a client stalls following accept, including parent kill and reap. |
| 5285 medium | `approver-paired-controls` | T024 authenticates issuer statements and inspects the actual response in each matched and swapped direction. |
| 5285 medium | `raw-envelope-test-vectors` | T025 compares complete independent payloads through both public builders, including multibyte and literal typed-field spellings. |
| 5285 medium | `direct-revocation-target-proof` | T016 isolates each target change from result edits, then combines faults and restores fields in precedence order. |
| 5285 medium | `pinned-webauthn-binding` | T030 asserts own and peer binding, absent unrelated evidence and typed Boolean and string actor attributes on both pinned acts. |
| 5285 medium | `cli-file-refusal-detail` | T026 compares the exact typed cause and complete rendered file path and detail. |
| 5285 medium | `cli-file-winner-decisions` | T029 checks both flag decisions on the file-only winner. |
| 5285, 5725 medium | `guard-mutation-evidence` | T034 records separate hits/totals and individual failure and restoration runs for every direct target and retained projection guard and each claim-source substitution. |
| 5285, 5725 medium | `serial-workspace-evidence` | T033 retains one complete serial workspace invocation, including the process exit. |
| 5285 medium | `paired-identity-authentication` | T018 and T022 authenticate the independently expected act and subject for each identity premise and claim in a pair. |
| 5285 medium | `fixture-framing-duplication` | T008 and T033 show all six targets consume one FIDO2 framing source with independent test expectations. |
| 5285 low | `envelope-codec-duplication` | T002, T006, T009 and T034 check shared raw v1 field order and typed spellings at both consumer boundaries. |
| 5285 low | `gate-file-size` | T034 checks the final production line count of core's `gate.rs` against the 800-line ceiling. |
| 5285 low | `cli-file-size` | T034 checks that CLI's `main.rs` and `revoke.rs` each meet the 800-line ceiling. |
| 5285, 5725 info | `intermittent-denial-receipt` | T033 records the focused five-response check, default, all-feature and serial runs separately, preserving each failure and retry. |
| 5285 info | `panel-routing-direction` | T034 preserves the observation as information. Routing remains engine-owned. |
| 5725 low | `fixture-macro-export` | T033 proves shipping targets build without the test source and a downstream import of the former macro fails for the named symbol. |
| 5725 low | `raw-vector-literal-nuls` | T025 checks the source contains zero literal NULs and the public payload comparisons still include exact delimiter bytes. |
| 5725 low | `registry-qualified-subject-order` | T019 repairs only Identity to expose the wrapped qualified-signature mismatch for each origin on both registry acts. |
| 5725 medium | `issuer-statement-fixture-duplication` | T008, T023, T024 and T033 share the issuer codec and authenticator and verify the caller-specific expected subjects and acts. |

# HF-201 design

## Approach

### This run

Run `hf-201-delivery-v0-2-bind-a-vers-5df8477d` pins `1dfd446639be58886e4073f08c4b02e248601dda` and keeps change `074-hf-201`. It continues `hf-201-v0-2-bind-a-versioned-dom-163fbd2c`, whose plan was approved and whose T001 to T036 were implemented at `48ec459`. The code, tests, evidence and design below stay. Specify committed `219b1b0` and clarify `e09360b`. This design pass carries five things through the set and changes no product decision.

1. **Two bases.** `fb754e0f003d5d3eb3245dfddefac0175f2a6125` stays the compatibility baseline of the two-binary replay. Main `dbc2824a124df42f990b80e2edd42c78339e1576` is the delivery base for the story's difference and coverage, and the integrated parent for a second legacy comparison.
2. **Merged code is reviewed as new code.** `9a5a308` and `c8a635d` are part of the candidate. The version 1 and version 2 gates share one evaluation, and both refuse a profiled hop ([entry points](contracts/README.md#entry-points-without-profile-context)).
3. **Coverage counts changed code only**, by the owner ruling of 2026-12-23 ([method](quickstart.md#coverage-acceptance)). Older gaps in untouched code are a separate story after v0.2. This limits the scope of T037 and SC-008. It waives no finding.
4. **Every entry point gets its own observation** (SC-007).
5. **The P-256 review packet is reissued** after the last change to a reviewed file ([steps](#review-packet-reissue)).

No Cargo toolchain was available to this pass. Apart from one run of the packet runner, every statement here about the merged tree comes from a source read at `e09360b`. None is a passing test.

### Design carried from earlier runs

The history in the next paragraph describes earlier runs and their approvals. It approves nothing in this run.

HF-201 inherits the verified HF-905 revision `fb754e0f003d5d3eb3245dfddefac0175f2a6125`. Run `hf-201-v0-2-bind-a-versioned-dom-163fbd2c` pins `d5579aac74ad03fb9d5a2dcf2f0d3c3c3f438cf5` at prepare and continues the paused run `hf-201-v0-2-bind-a-versioned-dom-e659b235` (entry 712, parked at event 2231), whose draft is unapproved. Specify kept change `074-hf-201` and committed `2020295`, and clarify recorded `clear` at `d94ca60`. Both changed only `spec.md`. The first design pass of this run (`524b812`, then `f88272e`) kept the inherited design, carried the three corrections into the requirement and verification tables, and added what a source check found missing. Analysis then judged `347bd1f` and returned `drift` with two findings. The next pass corrected the design-owned one: [coverage acceptance](quickstart.md#coverage-acceptance) still counted three walkthrough modules and omitted the capture and cleanup refusal paths. It then named all four walkthrough files and those paths. It also drops the data model's failed-close outcome, which safe Rust cannot observe. That correction is `373e58e`. The other finding belonged to tasks: its recorded design basis had to include the signer access rule of `f88272e` and `373e58e`, with `524b812` as the earlier pass. The analysis of `97a00a5` then found migration refusals without a fixed line and two undeclared command inventories, corrected in design commit `10ab534`. The analysis of `11d820c` found that the lines before signing for capture, source authentication and the comparison with the approved record were still missing, and that this paragraph did not record those passes. Design commit `13e7e8b` added those lines and their order. The analysis of `cfa46a0` found that no trial isolated the pin and parent comparisons and that four refusals before signing still had no line or place. Design commit `4001f03` stated the [cause and hop of each comparison and those lines](contracts/README.md#migration-refusal-texts). The analysis of `a527b72` found that failures on the output side of issue and of the final profile check still had no line or place. Design commit `90df7ae` added them with their [trials](quickstart.md#signing-the-reviewed-snapshot). The analysis of `23712ed` found that no rule said what happens to a staging directory with a foreign entry, and that the plan record held a verification time without an effect. Design commit `a646800` stated [one cleanup rule](contracts/README.md#cleanup-of-private-directories) and removed that time, because the commission asks for none. The analysis of `f53e6c3` found that its trial for a source outside its window let the replacement take a new window, against the rule that all six proof fields are preserved, and that one older trial contradicted the cleanup rule. Design commit `06321a9` restored the [exact signed window](contracts/README.md#local-migration-snapshot) and gave every trial with a foreign entry the same end state. The analysis of `bac8bce` found that review had no behavior for a planned window that differs from its source, and that no text said where the working directory is. This pass lets review [compare the proof operands](contracts/README.md#migration-refusal-texts) it can see and gives the [working directory](contracts/README.md#cleanup-of-private-directories) one location. Preserve the two event 5676 reports and rerun their acceptance cases against this parent. Fresh tasks, deterministic analysis and independent judgment still precede implementation approval. [Original commission](../../.brokkr/state/tasks/handfest-roadmap/HF-201.md) · [Event 5676 records](../../.brokkr/state/tasks/handfest-roadmap/HF-201-prior) · [Clarified decisions](spec.md#clarifications) · [Delivery gates](../../docs/guides/spec-delivery.md#gates-and-return-paths)

Add an optional, signed `PROFILE <id> sha256:<digest>` clause to the v1 canonical text. The digest selects the exact bytes of a local vocabulary definition. Keep syntax and signature proof, semantic verification, and authorization distinct. A verifier authenticates every envelope, checks delegation, and resolves a single immutable definition for all hops. An explicit profile-aware core gate checks the request and its trusted observations before applying the existing restrictions. The evaluation shared by version 1 and version 2 receipts applies runtime chain checks and active revocations first. It then refuses profiled input without context. The profile-aware gate uses the resolved definition to validate the request and its observations before evaluating the signed policy and constructing the receipt. Existing effectful entry points lack that context. The CLI supports profile review and signing and verifies signed profile-bound chains offline. [Brief](../../.brokkr/state/tasks/handfest-roadmap/HF-201.md) · [Clarified requirements](spec.md#clarifications) · [Interfaces](contracts/README.md)

| Requirement | Design decision |
| --- | --- |
| FR-001 | Store one typed reference in `HandfestAst` and preserve it through edits. The CNL parser and renderer own its canonical placement. The existing envelope and mandate-ID hash consume the canonical text, including the clause. |
| FR-002 | Decode a closed, typed JSON definition for each explicitly configured reference. Pin SHA-256 of exact UTF-8 bytes with the schema and ID inside those bytes. Refuse missing IDs, missing revisions, duplicate reference claims, digest mismatches, and invalid or ambiguous definitions. Resolve from a borrowed immutable snapshot. |
| FR-003 | Validate every hop's action patterns, resource scopes, predicate fields and sum quotas against the definition. Check the concrete action, action/kind pairing and resource ID at the gate. Check each required observation's trust status, producer, type and unit before projecting the validated scalars into the existing gate. Preserve authorization, revocation and quota guards. |
| FR-004 | Deliver checked-in mail and object-storage definitions and reviewable canonical grants as repository examples. A single offline integration suite signs and exercises both with fixed times and disposable keys. |
| FR-005 | Require the full optional reference to be equal at every adjacent hop in the existing attenuation path. Apply the existing parent ID, handoff, hop budget, action, selector, predicate and quota checks as well. |
| FR-006 | Dispatch all-legacy chains without loading definitions. Preserve canonical text, IDs, signatures, legacy diagnostic bytes for safe inputs and the receipt and quota formats. Use the existing `RevocationSnapshot::insert` and `extend_from` for both grant classes and retain the established authority and cutoff semantics. On the baseline and candidate, prove that legacy `verify`, ledger-backed `check`, ordinary ledger evaluation and early denial preserve attribution and receipts. Measure both hops' quota values before another request. |
| FR-007 | Deliver a local walkthrough for a nonempty ordered chain with explicit revision and per-clause issuer review. Authenticate captured sources, then in both `review` and `issue` refuse the first profiled source at its zero-based hop (hop 0 for a profiled root) before the structural validator, review acceptance, signer access, preflight or signing. Check words and labels before display, and preflight all retained replacement drafts with newly derived parent IDs. Capture one private signer file per hop before identity lookup. Hold child streams in named private files and compare all six proof operands before the first signing. Authenticate the full provisional chain, compare its actual words, IDs, pin, links and proof operands to the approved plan, then release the whole set locally. Before the publication rename require two separate facts about every private capture and diagnostic: no live descriptor, and a removed name confirmed absent. The source retains its independent identity and history. |

### Existing paths in the delivery scope

All paths in this and the next table exist at the pin. The first table names files that predate the story.

| Path | Current seam and responsibility |
| --- | --- |
| `crates/handfest-approver/src/protocol.rs` | Re-export the shared core predicate at its existing crate-private path. Keep LF valid for mandate text and forbidden for single-line input. |
| `crates/handfest-approver/src/daemon.rs` and `crates/handfest-approver/tests/daemon_tests.rs` | Reject profiled drafts in the daemon before prompting. Prove no signature is issued through the approval exchange. |
| `specs/grammar.ebnf` | Add one optional profile clause to the canonical mandate production. |
| `crates/handfest-anchors/src/lib.rs` | Document and expose `map_proof_shape_error` for profiled sign preflight. Existing `signing_payload` and `verify_verifier_postconditions` already bind canonical words and metadata. |
| `crates/handfest-core/src/lib.rs`, `crates/handfest-core/src/ast/mod.rs`, `crates/handfest-core/src/ast/mandate.rs` | Export the profile module and add the typed binding to `HandfestAst` and its builder. Share the existing SHA-256 digest codec with the profile digest type. |
| `crates/handfest-core/src/cnl.rs` | Extend `parse_mandate` and `parse_canonical` with strict profile syntax. Move the existing rendering functions into a cohesive submodule to bring the file below 800 lines. Preserve existing function exports and revocation rendering helpers. |
| `crates/handfest-core/src/lattice/mod.rs` | Extend `subsumes_with_parent_id`, the shared path used by `subsumes` and chain verification, with a typed profile inequality error. |
| `crates/handfest-core/src/gate.rs`, `crates/handfest-core/src/gate_errors.rs` | Keep `verify_chain_structure` structural. Expose a legacy-only structure validator for the PEP, and reuse one runtime and receipt path for `authorize_with_revocations` and the profile-aware entry point. Move existing per-mandate checks into a gate submodule to keep the files within the ceiling. |
| `crates/handfest-pep/src/chain.rs` | Make `validate_verified_chain` use the legacy-only validator. Its consumers include `verify_mandate_chain_with`, `GateEngine::new`, and `GateEngine::replace_verified_chain`. |
| `crates/handfest-cli/src/main.rs`, `crates/handfest-cli/src/sign.rs` | Wire local profile inputs into `sign`, `verify` and `profile-preflight`. Move `cmd_verify` to its own module. Run signing preflight before signer resolution. `cmd_fmt` remains the canonical review surface. |
| `crates/handfest-cli/src/revoke.rs`, `crates/handfest-cli/src/main_tests.rs` | Preserve typed source errors through diagnostic selection at the existing revocation loader and stored-signature verifier. Keep the existing check adapter. `main_tests.rs` was split for the 2,000-line limit. It declares `profile_dispatch_tests.rs` (command dispatch and counted reader assertions) and `hf107_cli_unit_tests.rs`, and both keep their module paths. |
| `crates/handfest-core/tests/core_tests.rs`, `crates/handfest-core/tests/lattice_tests.rs`, `crates/handfest-core/tests/revocation_tests.rs`, `crates/handfest-ledger/tests/revocation_tests.rs` | Set the new builder field to `None` in existing legacy struct literals. Preserve their existing assertions. The ledger suite also compares complete ordered call and sum rows immediately before and after each primed denial. |
| `docs/reference/cli.md` | Document the operator inputs, output and refusal codes, and the supported verification and authorization surfaces. |

The cryptographic boundary already covers the reference. `sign_mandate_with` and `signing_payload` bind the canonical words and all envelope metadata, and `verify_verifier_postconditions` checks the returned AST against those words. The daemon lacks a trusted registry and must reject any profiled request in `prepare_prompt_view` immediately after parsing. Legacy drafts retain the existing `validate_canonical_mandate_view` checks. The anchor layer continues to return signature proof. `cmd_check` reaches the same core gate through `SqliteLedger::evaluate_and_record_atomic`, including when the existing witness wrapper is used. That path records a denial for a valid profiled chain without context and leaves quotas untouched. [Signer](../../crates/handfest-anchors/src/signer.rs) · [Anchor verification](../../crates/handfest-anchors/src/lib.rs) · [Approver view](../../crates/handfest-approver/src/prompt.rs) · [Ledger evaluation](../../crates/handfest-ledger/src/sqlite.rs) · [Witness wrapper](../../crates/handfest-ledger/src/anchored.rs)

### Paths the story added, present at the pin

| Path | Responsibility |
| --- | --- |
| `crates/handfest-core/src/cnl/render.rs` | Shared CNL renderer, including the canonical profile line. |
| `crates/handfest-core/src/profile/mod.rs`, `crates/handfest-core/src/profile/decode.rs`, `crates/handfest-core/src/profile/validation.rs` | Typed reference and immutable registry, duplicate-safe definition decoding, and grant/request vocabulary and observation validation. |
| `crates/handfest-cli/src/domain_profiles.rs`, `crates/handfest-cli/src/verify.rs` | Load explicitly configured local definitions and emit profile-specific error codes. Verify signed chains with the existing anchor registry and the core semantic resolver. |
| `crates/handfest-core/tests/domain_profile_tests.rs` | Canonical vectors, registry, schema, reference and chain resolution tests. |
| `crates/handfest-core/tests/domain_profile_gate_tests.rs` | Profiled gate, observation, typed refusal, revocation and authority tests. |
| `crates/handfest-pep/tests/domain_profile_delivery_tests.rs` | Offline signed example, delegation, migration and PEP refusal evidence. |
| `crates/handfest-pep/tests/domain_profile_legacy_tests.rs` | Legacy fixture replay, verdict and hash parity, and stored-source SQLite decision evidence for SC-005. |
| `crates/handfest-pep/tests/fixtures/hf201-legacy-root.json`, `crates/handfest-pep/tests/fixtures/hf201-legacy-child.json` | Fixed signed synthetic envelopes captured with the pinned pre-change implementation. |
| `crates/handfest-cli/tests/domain_profile_cli_tests.rs` | Binary signing, verification, preflight, structured diagnostics, legacy `verify` and `check` behavior, and unchanged `check` denial and receipt behavior for profiled input without context. |
| `crates/handfest-cli/tests/domain_profile_migration/main.rs`, `crates/handfest-cli/tests/domain_profile_migration/review.rs`, `crates/handfest-cli/tests/domain_profile_migration/capture.rs`, `crates/handfest-cli/tests/domain_profile_migration/release.rs` | One Cargo test target, `domain_profile_migration`, for SC-006. `main.rs` includes the walkthrough module once and holds the shared fixtures and child-process wrapper. The submodules cover review and source refusal, private capture, and authenticated release. |
| `docs/guides/README.md`, `docs/status.md`, `ARCHITECTURE.md`, `packaging/README.md` | List the new guide in the task map and the new command in all three CLI inventories. |
| `docs/guides/domain-profiles.md`, `crates/handfest-cli/examples/domain_profile_migration.rs`, `crates/handfest-cli/examples/domain_profile_migration/walkthrough.rs` | The guide invokes the Unix example. The example uses the existing CLI and anchor APIs. The walkthrough orchestrates command order, strict preflight response decoding, authentication and signing. Local decoder unit tests exercise its typed member failures. The CLI integration tests exercise the same implementation. |
| `crates/handfest-cli/examples/domain_profile_migration/walkthrough/review.rs` | Validate per-hop review and mapping records, handle safe display and compare authenticated policy and proof operands. |
| `crates/handfest-cli/examples/domain_profile_migration/walkthrough/capture.rs` | Own the private working directories, signer copies and child stdout and stderr files, and the barrier that closes each open instance, removes each name and confirms its absence. |
| `crates/handfest-cli/examples/domain_profile_migration/walkthrough/release.rs` | Create the private stage, own the provisional file and directory handles, verify identity and membership through release, and clean the stage. |
| `crates/handfest-cli/tests/fixtures/replay_hf201_legacy.py` | Standard-library replay driver for both revision-pinned binaries. Exercise `verify` and `check` with identical signed inputs and read both hops' quota rows in a read-only SQLite connection immediately around each decision. Store generated evidence outside Git. |
| `docs/examples/domain-profiles/.gitattributes` | Preserve the exact bytes hashed by the signed mail and object-storage pins. |
| `docs/examples/domain-profiles/mail-v1.json`, `docs/examples/domain-profiles/mail-v1.handfest`, `docs/examples/domain-profiles/object-storage-v1.json`, `docs/examples/domain-profiles/object-storage-v1.handfest` | Pinned vocabularies and canonical grants shared verbatim by the guide and integration tests. |

### Existing paths the merge touched

`crates/handfest-core/src/gate/evaluation.rs` came from main (HF-109). The story adds the profiled evaluation to it, and the merge moved the predicate and quota arms into `evaluation/predicate.rs` and `evaluation/quota.rs`. The other paths differ from `dbc2824` because the story's new field or refusal reaches them.

| Path | Change against the delivery base |
| --- | --- |
| `crates/handfest-core/src/gate/evaluation.rs`, `crates/handfest-core/src/gate/evaluation/predicate.rs`, `crates/handfest-core/src/gate/evaluation/quota.rs` | `Term`, `fail_term`, `ProfiledSink` and `evaluate_profiled` beside main's `LegacySink` and `V2Sink`. |
| `crates/handfest-cli/src/profile_dispatch_tests.rs`, `crates/handfest-cli/src/hf107_cli_unit_tests.rs` | The split test modules. |
| `crates/handfest-anchors/src/ssh_sk_p256_tests.rs`, `crates/handfest-anchors/src/webauthn_p256_tests.rs`, `crates/handfest-anchors/tests/ssh_sk_tests.rs` | `profile: None` in test values. |
| `crates/handfest-anchors/tests/verified_evidence/assertions.rs`, `crates/handfest-anchors/tests/verified_evidence/compatibility.rs`, `crates/handfest-anchors/tests/verified_evidence/properties.rs`, `crates/handfest-anchors/tests/verified_evidence/shared_fixtures.rs` | `profile: None` in evidence fixtures and their assertions. |
| `crates/handfest-approver/tests/socket_and_client_tests.rs`, `crates/handfest-mcp/tests/round11_tests.rs`, `crates/handfest-pep/tests/pep_tests.rs` | `profile: None` in test values. |
| `crates/handfest-core/tests/common/receipt_v2_oracle.rs`, `crates/handfest-core/tests/receipt_v2_evidence_tests.rs`, `crates/handfest-core/tests/receipt_v2_gate_tests.rs`, `crates/handfest-core/tests/receipt_v2_refusal_tests.rs` | `profile: None` in version 2 receipt fixtures. |
| `docs/reference/decision-receipts.md` | States that the version 2 gate emits `InvalidMandate` for a profiled chain. |

### Proposed new paths

| Path | Responsibility |
| --- | --- |
| `crates/handfest-pep/tests/common/profiled_chains.rs` | One builder of the signed [chain shapes](data-model.md#chain-shapes-for-entry-point-trials), included by path from the PEP, MCP, exec, HTTP and CLI refusal trials. Each includer uses every item. |
| `crates/handfest-ledger/tests/domain_profile_refusal_tests.rs` | Ledger evaluation and early denial, plain and witnessed. The ledger has no anchor dependency, so it builds its verified mandates from core types. |
| `crates/handfest-mcp/tests/domain_profile_refusal_tests.rs`, `crates/handfest-exec/tests/domain_profile_refusal_tests.rs`, `crates/handfest-http/tests/domain_profile_refusal_tests.rs`, `crates/handfest-cli/tests/domain_profile_refusal_cli_tests.rs` | One refusal observation per enforcement point and command. The existing CLI suite has too little room under the 2,000-line limit. |
| `docs/reference/domain-profile-delivery.md` | The delivery record: integration observations, entry-point observations, coverage totals with one reason per uncovered line and arm, the recheck list and unverified items. |

### Existing paths this run adds to the scope

| Path | Reason |
| --- | --- |
| `docs/reference/p256-review-packet.md`, `docs/reference/p256-dependency-decision.md` | The HF-201 row of the decision record and the reissued packet. |
| `scripts/check-review-packet.py`, `scripts/test-review-packet.py` | The packet's two scripts. Both run. Neither is expected to change, and both are listed so that a required expectation change stays in scope. |

### Inherited interfaces and read-only evidence

| Existing path | Evidence and preserved responsibility |
| --- | --- |
| `crates/handfest-core/src/revocation.rs` | `validate_verified_revocation` runs before `RevocationSnapshot::insert` selects an entry. `insert` and `extend_from` share `select_admitted` and `eligibility_cutoff`. `check_chain_revocations_with_ids` checks authority against the ordered chain and preserves distinct statement IDs. |
| `crates/handfest-ledger/src/sqlite.rs`, `crates/handfest-ledger/src/revocations.rs`, `crates/handfest-ledger/src/lib.rs` | `evaluate_and_record_atomic` and `record_denial_with_revocations_atomic` call `verify_and_load_revocations` and merge transient evidence inside their decision transactions. The first writes usage only on `Permit`. The second uses `resolve_pre_gate_denial_reason` and writes the denial receipt. `list_receipts` verifies ledger integrity before returning the receipts. |
| `crates/handfest-cli/tests/revocation_cli_tests.rs`, `crates/handfest-ledger/src/audit.rs` | Preserve the HF-905 CLI duplicate-cutoff cases and the denial-only audit. The original CLI fixture measures call caps, so the two-binary replay exercises call and sum counters at both hops. Keep the two separate call-row and sum-row audit controls in the ledger suite. |
| `crates/handfest-cli/src/keyid.rs`, `crates/handfest-anchors/src/error.rs`, `crates/handfest-approver/src/protocol.rs` | `resolve_local_ed25519` can return a `KeyIdMismatch` containing an unchecked fixture field. The runnable walkthrough confines both subprocess streams before considering any display. Reuse the review predicate and `SignRequest::validate` for proof labels. |
| `.brokkr/state/tasks/handfest-roadmap/HF-201-prior/1797198207963949322-717ba9426a22da08e42f88aa29ea8d88dae8ed89784df703e9c6205a061fc2fa.json` and `.brokkr/state/tasks/handfest-roadmap/HF-201-prior/1797198459539375013-1a9f1ee6d12913a4a89bfc25d65a9c0ff0f88e6c892fd11963c83b13b558fd7f.json` | The two event 5676 reports supply the historical failure cases. Treat the external replay mentioned there as unverified. |

## House rules

- Test files stay at or below 2,000 lines and production files at or below 800. The SC-001 to SC-006 matrices are too large for one test file per crate, and verification refuses any undeclared path, so the split targets above are declared now. `crates/handfest-cli/tests/cli_tests.rs` already has 1,694 lines and receives no profile cases.
- Keep profile decoding at the config boundary. Reuse `ExactJson` duplicate-key rejection and the core validators for digest, action, selector and scalar syntax. A `no_std` typed core takes immutable inputs and performs zero I/O, network, clock reads or randomness.
- Preserve the pluggable anchor and ledger boundaries. Use the existing SHA-256 dependency and add zero dependencies. Keep profile definitions and producer allowlists in data. Rust hosts supply trusted observations through an explicit typed boundary. HF-202 owns observation acquisition, provenance and freshness evidence. HF-203 owns effectful GateEngine embedding across a stable resource view. [HF-202](../../.brokkr/state/tasks/handfest-roadmap/HF-202.md) · [HF-203](../../.brokkr/state/tasks/handfest-roadmap/HF-203.md)
- Apply the house complexity ceilings to touched production code and split the existing oversized CNL file without changing the legacy codec. Bind each new success and failure branch to exact variants or values and prove the security guards with local mutations. House rule 10 asks for 100% coverage. The owner ruling of 2026-12-23 sets this story's delivery proof to the lines and branch arms it changed from `dbc2824`, with a one-sentence reason for each that stays uncovered. [House rules](../../docs/house-rules.md)
- The public `HandfestAstBuilder` literal gains one source-level field. Existing callers add `profile: None` to literal construction when rebuilding. Keeping the field through `into_builder` avoids a silent downgrade. Wire and storage formats for existing grants are stable.

## Verification

| Criterion | Required evidence |
| --- | --- |
| SC-001 | In `domain_profile_delivery_tests.rs`, check exact example bytes including the final LF, exact references and IDs, test signature verification and offline permit/refusal with matching typed reason and receipt hash. Independently change only the ID and only the digest on one signed root, then remove and add a syntactically valid reference on the corresponding signed fixtures. Hold all other bytes fixed and check at the anchor before any lookup. Require `AnchorError::InvalidSignature` on each mutation. Separately keep signed bytes intact and [vary only the verifier’s returned profile](quickstart.md#returned-profile-and-shared-path). Exercise `fmt`, signing preflight and `verify` in `domain_profile_cli_tests.rs`. |
| SC-002 | In `domain_profile_tests.rs`, assert exact refusal for unknown ID, unknown digest with another revision installed, competing definitions, altered action meaning, altered resource meaning or scope, fact type, unit and producers. For each substitution, load only the changed bytes under the original reference and require a digest mismatch. Check that snapshot replacement leaves a held resolved chain pinned. |
| SC-003 | In `domain_profile_gate_tests.rs`, exercise vocabulary, trust, type and unit checks and the narrower signed ALLOW and ON restrictions separately. Check each failure against the [contract](contracts/README.md#profiled-policy-refusals) and rerun the [receipt and scope controls](quickstart.md#policy-controls) from a passing request. |
| SC-004 | Prove signed same-reference narrowing and each independently varied attenuation rule. Include the [component and link controls](quickstart.md#profile-reference-controls) before registry lookup. Compare exact hop indices and typed causes. |
| SC-005 | Record exact baseline and candidate revisions, and run both named regressions and both unexpected-quota-row controls on each. Use the two-binary replay for canonical bytes, IDs, signatures, `verify` and ledger-backed `check` under both file orders, both source assignments and fixed cutoff times, with the early proof alone and independent permit controls. Repeat this replay with `dbc2824` as its base and keep it as separate evidence. On the candidate repeat legacy verification with the matching catalog option and replay `check` in both environments. Prove the build-record digest guard using an in-place byte change with recorded executable identity intact and zero invocations. Inspect attributed hash-valid receipts and complete ordered call and sum rows immediately. At each equal-cutoff use site compare the full selected record. Verify leaves the first file incumbent, while a split-source check and the two SQLite decisions leave the stored record incumbent. Reopen SQLite to verify the persisted envelope, including its signature, also stayed the same. Separately [observe the real `check` command's own decision connection](quickstart.md#actual-cli-decision-writes) through method return for both targets, both file orders, both storage assignments and both equal-cutoff families on each revision: sixteen denials per revision, each with one receipt insert, change delta one and no quota row event, and a primed same-value quota write that must fail that check. Direct ledger observations do not stand in for these. In the profiled path test the corresponding source arrangements, invalid duplicates, equal cutoffs and third-party authority. [Shared snapshot cases](quickstart.md#shared-snapshot-regression) · [Catalog dispatch](quickstart.md#catalog-dispatch-control) |
| SC-006 | Run the guide's exact walkthrough against disposable signed sources. Run `review` and `issue` separately with an authenticated profiled source root and its matching record and require `legacy source required at hop 0`, [no signer access](quickstart.md#authenticated-migration-source), meaning no open, inspection or copy of a signer path, and no release. At entry to the publication rename observe zero live descriptors on any private capture or diagnostic, separately from confirmed name absence, while the checked envelope and release-directory handles stay open. A [delayed close with the name already removed](quickstart.md#remove-private-captures-before-publication) must pass the absence check and fail the descriptor check. Observe one capture, lookup and sign per hop on success, and zero signs for unsafe legacy sources, contained identity failures, missing mappings, invalid child vocabulary and mismatched planned proof operands. After two actual signs, replace the provisional child with an authentic same-proof narrower policy and require a hop-1 policy or ID mismatch, zero released files and cleanup. Assert the typed unknown and duplicate member errors at the actual preflight response decoder and retain the end-to-end refusals. Exercise independent anchor, start, end and invalid signature cases. Verify distinct old and new IDs, reject the old signature on the replacement and verify the original again. Require that no released envelope carries verified evidence and that a source with evidence is refused before signing. [Migration comparisons](quickstart.md#migration-comparisons-by-hop) |
| SC-007 | Run every row of the [entry-point table](contracts/README.md#entry-points-without-profile-context) with each [chain shape](data-model.md#chain-shapes-for-entry-point-trials). Require the named refusal, no quota row or charge, and nothing forwarded, run, prompted or signed. Require the unprofiled control wherever the entry point can permit, load, prompt or sign. For ledger early denial require one receipt and the existing reason precedence for both. [Commands](quickstart.md#entry-point-trials) |
| SC-008 | Run the [changed-code measurement](quickstart.md#coverage-acceptance) on the final committed candidate and record totals and every uncovered line and arm with its one-sentence reason. Keep the mutation results for the changed guards, rerun on this candidate. |
| SC-009 | Record a command or source read, its result and the revision for each row of [the rechecks](#rechecks-on-the-merged-tree). Require exit 0 with no failed block and every offline block passed from both packet scripts. Keep the [unmerged-story list](#stories-not-merged). [Commands](quickstart.md#merge-and-toolchain-rechecks) |

Run the focused Cargo suites, all workspace gates, both affected `witness-ots` feature suites, and the bare-metal core check used by CI. The quickstart gives exact commands and success conditions. Record command outcomes, guard mutations and coverage in the delivery evidence. Live hardware signers, external witness services and service integrations remain unverified. [Quickstart](quickstart.md) · [CI](../../.github/workflows/ci.yml)

## Rechecks on the merged tree

HF-107 and HF-109 are in this tree. Each row of the [specification's table](spec.md#integration-rechecks) is listed with what this design pass read at `e09360b` and what delivery still has to observe on the final candidate. A row stays open until the [delivery record](quickstart.md#delivery-record) holds its command or source, result and revision.

| Row | Read in design | Observe in delivery |
| --- | --- | --- |
| Shared gate | `evaluate_chain` runs `check_runtime_and_revocations`, then refuses `first_profiled_hop`, then reads the request. `authorize`, `authorize_with_revocations`, `authorize_v2` and `authorize_v2_with_revocations` all reach it through `evaluate_decision`. Main's order for unprofiled chains is unchanged. | SC-007 trials and the workspace gates. File ceilings of `gate.rs`, `evaluation.rs`, `gate_errors.rs` and `lib.rs`. |
| Receipt and ledger formats | The version 2 refusal table is closed and unchanged. The profiled denial is `InvalidMandate` with no charges and evaluated evidence. The decoder accepts that pair. The ledger persists version 1 receipts only, with one `receipts` insert per decision. | The merged gate test (round trip, no charges). Record that the [digest](data-model.md#version-2-profiled-denial) covers chain IDs and runtime and revocation observations, not the request's action or resource, facts or quotas. |
| HF-109's defensive code statement | The [HF-109 contract](../071-hf-109/contracts/README.md#producer-invariants-and-defensive-wire-codes) says an honest gate never emits `InvalidMandate`. That is false here. Its record stays as delivered and the receipt reference states the current behavior. A search found no test or consumer that asserts the code is unreachable. | Workspace gates, and the search repeated on the candidate. |
| Revocation selection | `select_admitted` still replaces only on a strictly earlier `eligibility_cutoff`. Equality of verified records ignores the evidence attachment. | SC-005. Full-record comparisons also require `has_evidence_attachment()` to match. |
| SC-005 names and counts | The named tests exist. The no-witness arm of `evaluate_with_witness` still decides through `evaluate_and_record_with_revocations`, and `check` has no receipt-version option. | All filters, both replays and the write observations. |
| Verified records on profiled grants | The merged gate test attaches evidence to a profiled grant and still gets `profile_context_required`. | That test, and the SC-007 trials. |
| Migration operands and anchors | The walkthrough's signer comparison requires the `ed25519:` identity that `keyid` returns, and at issue the `local_key` assurance. Only the Ed25519 adapter yields both, and it attaches no evidence. Review copies the source assurance and releases nothing. | The added SC-006 assertions. The returned-profile check and `map_proof_shape_error` tests. |
| `verify` and revocation loaders | `verify_with_clock` and the typed loaders are in `verify.rs` and `revoke.rs`. A string scan found 11 format strings of `dbc2824`'s CLI sources spelled differently after typed errors replaced them. | Match each to its replacement and compare the output bytes in the `dbc2824` replay or a named test. |
| Paths, tests and line links | No test function of `dbc2824` is missing by name. Two SSH tests of `48ec459` are gone because `33d1e71` replaced them. Line links in the design artifacts that had moved are now symbol references. | Changed paths against `repos.yaml`, gates on both feature sets, SC-008. |
| Toolchain and dependencies | The lockfile carries rusqlite 0.41. CI has no minimum-version job. | [Minimum Rust build](quickstart.md#merge-and-toolchain-rechecks), the dependency versions of each replay binary, and the observer helper against the locked rusqlite hook signature. |
| Merge commits | The CLI, gate and error resolutions above. | Review of `git show --remerge-diff` for both merges, recorded in the delivery record. |
| Reviewed set of HF-106 | The runner at `e09360b` fails `reviewed-files` on seven digests. Cargo blocks were not run here. | [Reissue](#review-packet-reissue) and both scripts. |

HF-202 owns a dedicated version 2 refusal code and a profile-aware version 2 evaluator, with the rest of the evidence interface. Until then a version 2 consumer cannot tell a missing profile context from an invalid mandate. A profile-aware version 2 path is not part of this story.

### Stories not merged

Recheck each when it merges. The delivery record repeats this list.

| Story | Recheck |
| --- | --- |
| HF-108 | Every entry point still refuses without context, required evidence does not replace it, and the packet is reissued. |
| HF-110 | A profiled refusal contributes no charge and the audit still refuses unexpected quota rows. |
| HF-902 | Earliest-cutoff and incumbent selection and the SC-005 comparisons. |
| HF-904 | The guide and CLI reference name the right locations and commands. |
| HF-907 | The approval daemon still refuses a profiled draft before any prompt. |
| HF-910 | Workspace and replay results with temporary files on disk. |
| HF-911 | The daemon still refuses a profiled draft before any prompt. |

## Review packet reissue

Follow the HF-201 row of the [decision record](../../docs/reference/p256-dependency-decision.md). Do it after the last change to any reviewed file, because the runner checks the committed bytes.

1. Run the runner and confirm that exactly the seven story files fail: `ssh_sk_p256_tests.rs`, `webauthn_p256_tests.rs` and `lib.rs` in the anchors crate, and `lib.rs`, `gate.rs`, `gate/evaluation.rs` and `gate_errors.rs` in core. A different set is a finding.
2. Reread open question 8. The `PROFILE` line is part of the canonical words that each adapter signs and verifies. Record the source read for Ed25519, SSH-SK and WebAuthn.
3. Reread both exclusion lists. `render_canonical` and `try_render_canonical` moved to `cnl/render.rs`, and `parse_canonical` now builds the types of `profile/mod.rs`. Name both among the called and out-of-scope code. Name the profile vocabulary and profiled evaluation as policy gate, out of scope.
4. Update the content revision, the seven digests and the release test count from a run on that revision. State in the decision record what changed since `0be4a67` for the reviewed files, including main's part. Keep "no independent review is known" and the owner decision text unchanged.
5. Commit, then run both scripts on the committed tree. Commit no symbolic link.

## Delivery order

Every task is open. Check each against the code, the tests and evidence gathered on this candidate before marking it. Commit each finished group, because an attempt ends after 7,200 seconds.

1. Merge review, existing suites and gates.
2. Entry-point trials.
3. Coverage tests and the three [guard extractions](research.md#coverage-of-changed-code), then the second replay baseline.
4. Packet reissue.
5. Mutations, both replays, write observations, coverage.
6. Delivery record and task marks, then the final run of gates, packet scripts, replay and coverage on the resulting HEAD. Those results go to the run notes and `.brokkr/state/hf201`, since a tracked file cannot describe the commit that contains it. The record names the code revision it measured, and `git diff --name-only` from there to HEAD may list only the record and the task list.

If a comparison, trial or measurement shows a security gap, report `security-hold`. A failing test outside the story is recorded with its output and owner and is not edited.

## Integration checks

Route the shared evaluator through the [profiled refusal contract](contracts/README.md#profiled-policy-refusals). Keep legacy rendering unchanged. Apply the [enum migration guidance](contracts/README.md#rust-compatibility) and include `crates/handfest-cli/src/main_tests.rs` and its split modules in the CLI work. Run the exact [CLI construction check](quickstart.md#additional-regression-controls).

Validate decoded review text against the WYSIWYS exclusions. Ignore any request clock entry at evaluation and use trusted gate time. Visit required fields across the entire chain in path order. Apply the [verified output contract](contracts/README.md#verified-output) and prove signed revision selection in both registry orders. Apply [coverage acceptance](quickstart.md#coverage-acceptance) to the changed code and retain the changed-path mutation results.

Preserve the examples byte-for-byte with the four [checkout rules](quickstart.md#checkout-bytes). At verification keep the failing hop while suppressing unsafe nested text. Require direct legacy constructor refusal and check each runtime revocation and sum-only fact input at its actual use site.

## Signing diagnostic ownership

In `crates/handfest-anchors/src/lib.rs` document and expose the existing `map_proof_shape_error` function for reuse by the binary. Limit the change to visibility and API documentation. The grant signer and profiled preflight must use the same conversion. This preserves existing wire text and leaves validation, signing and verification in their current crates. The new helper is additive. Include it in the compatibility notes.

## Verification and reissuance boundaries

The shared revocation snapshot accepts each authenticated occurrence through the existing validating insertion API. For CLI verification retain file order followed by stored records in sequence order. For ledger-backed decisions merge transient evidence into the integrity-verified stored snapshot in the existing transaction. Both paths use the same cutoff comparison with their respective incumbent on ties. [Revocation contract](contracts/README.md#proof-times-migration-and-source-order)

Share AST-only structural checks with the signer-free `profile-preflight` command. It returns draft IDs after review safety, full-chain attenuation and vocabulary validation. The migration example uses those IDs and independently reviewed words and proof operands before signing. It authenticates and compares the complete provisional set before local release. Test each boundary through the guide's actual invocation and use a test-owned child-process wrapper for fault injection and invocation counts. [Unsigned chain](contracts/README.md#unsigned-profile-chain) · [Migration example](contracts/README.md#local-migration-snapshot)

HF-109 is merged. Profile checks sit in the shared evaluation of [gate/evaluation.rs](../../crates/handfest-core/src/gate/evaluation.rs), reached by both receipt versions. No receipt rehearsal from before the merge is evidence for a profiled decision. [Integration decisions](../../.brokkr/state/tasks/handfest-roadmap/PROFILE-RECEIPT-NOTES.md)

The design gate verifies structure and traceability. The quickstart's Rust, binary, mutation and coverage commands establish implementation evidence once the remaining planning stages approve the change. Use the exact HF-905 pin for the compatibility replay, add the `dbc2824` replay and retain external replay, live signers and external service checks as unverified. [Verification commands](quickstart.md#setup)

The [CLI replay](quickstart.md#legacy-check-file-order-at-the-transaction) has eight actual check transactions for each start family per revision. Prove the reopened persisted proof separately in the four split cases. Keep file-order controls scoped to the four file-only cases. Before the first authenticated child read keep the original and the replacement independently single-linked on the same filesystem. For T037 retain the pinned workspace default and all-feature Clippy and test evidence in addition to the coverage reports.

Retain the clean workspace and replay evidence. Run [the decision observer](quickstart.md#observe-decision-writes) separately on disposable copies of both revisions with the existing bundled SQLite and the same lockfile. The temporary observer uses the existing rusqlite hooks feature only in those copies. No instrumentation, manifest changes or test API ships. Require separate [initial child name](quickstart.md#initial-child-name) and final release observations for the migration walkthrough.

Require [external candidate identity](quickstart.md#independent-replay-pin) before either build and before replay, including the final committed task record when it changes the revision. Keep both signed direct time families separate from projected-only and CLI checks. Observe [actual read descriptors](quickstart.md#observe-the-envelope-reader) and complete [capture removal](quickstart.md#remove-private-captures-before-publication) before publication. Leave the existing proof and verification interfaces intact.

## Observations requested at 3d1f95f

These carry over unchanged and are rerun on this candidate.

For SC-005, T028 and T029 apply the [connection observer](quickstart.md#observe-decision-writes) to both signed proof families independently of the projected ledger filter. For SC-006, T032 and T036 distinguish an [uninterrupted open instance](quickstart.md#observe-the-envelope-reader) from reuse of its descriptor number. Preserve successful removal as a separate precondition of the [absence check](quickstart.md#remove-private-captures-before-publication). Include these statements, their restored controls and branch outcomes in T037. That earlier planning correction changed neither the implementation nor its path list.

For the SC-005 calibration keep the same-chain legacy pairs. Pair each profiled denial with a separately identified legacy permit in the same disposable database. Preserve the 48 unprimed observations. For SC-006 cover the interval after the last authenticated read through rename and distinguish an existing dangling link from a confirmed missing name at the actual cleanup barrier. [Decision checks](quickstart.md#observe-decision-writes) · [File lifetime](quickstart.md#observe-the-envelope-reader) · [Removal](quickstart.md#remove-private-captures-before-publication)

T027–T029 preserve the unprimed legacy CLI trials and add a separate primed same-value calibration on each revision. Observe both the winner and connection writes. T030 and T034 distinguish authentic profiled source refusal from unsigned replacement checking. T032 and T036 distinguish capture closure at rename entry from name removal and absence. Keep the envelope and directory lifetime checks.

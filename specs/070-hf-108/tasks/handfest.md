# HF-108 tasks

[Specification](../spec.md) · [Design plan](../plan.md) · [Data model](../data-model.md) · [Contracts](../contracts/README.md) · [Verification quickstart](../quickstart.md) · [Manifest](../repos.yaml)

All tasks start open. This planning run makes no product, test or manifest edit. Implementation and delivery wait for HF-107 to be shipped and integrated into main. Fresh independent analysis of all nine artifacts precedes implementation. Every proof needs a fresh observation on the delivery revision, with disposable local keys, grants, ledgers and policies. Tests carry the hf108_ prefix. Each refusal asserts its exact variant, code or reason.

## Revision assumptions

These tasks were written on the planning branch over HF-107 candidate 3581cdd17c04b903e9ad92de7793b7aff8d96f6c, which is unmerged, still in review and does not contain current main. RA-1 to RA-11 in the specification and DA-1 to DA-9 in the design plan apply to every task. Nothing was compiled or run. The tasks add these assumptions, read from the same revision.

| ID | Assumption | Tasks | Recheck after HF-107 is on main |
| --- | --- | --- | --- |
| TA-1 | The existing ledger unit tests reach private items of the SQLite module through a glob import of their parent. Moving the transaction body leaves them unedited only if that module keeps the needed test-only imports | T009 | The imports and helper names that the unit tests use |
| TA-2 | Existing invocations of the four gated binaries and the hook are only in files named by T020 to T023, T029, T031 and T037 to T038. This came from a text search | T020, T021, T022, T023, T029, T037 | Repeat the search over tests, scripts, plugins, packaging, workflows and documents |
| TA-3 | The MCP integration test file has 2011 lines, the CLI unit test file 1994 and the hook suite 1858, against a ceiling of 2000 | T015, T021, T030 | Recount before and after each edit |
| TA-4 | The existing dependencies of the CLI, MCP, exec, HTTP and PEP test targets compile a shared case table that uses only core, anchors, serde_json, tempfile and the standard library | T013, T024, T025, T026, T027 | Each target's manifest entries. A manifest edit outside the approved paths returns to design |
| TA-5 | The exec proxy receives an already built engine, so its binary installs the binding without a change to the executor module | T017 | The exec constructor and its callers |

After HF-107 merges, T001 rechecks the seven steps of the specification, DA-1 to DA-9 and TA-1 to TA-5 before any edit. A requirement difference returns to specification. A path or interface difference returns to design. Analysis is rerun either way.

One reading needs the analysis judge's attention. The design plan asks the hook proof for one case per cause. A binding error arises only when a verified grant is altered in memory after attachment, so no binary that verifies its own chain files can produce the evidence_binding cause. T030 therefore covers the three causes the hook can reach. T007, T008 and T013 cover evidence_binding where a test supplies the verified chain, and T025 and T027 do the same through the MCP and HTTP library proxies.

## Parent recheck and baseline

- [ ] T001 [US4] Before any product edit, on a main revision that contains the shipped HF-107, record the specification recheck, DA-1 to DA-9 and TA-1 to TA-5, confirm that every manifest path still exists or is still free and that the number 070 is unused, and record the workspace and hook test name inventory. Then add the uncommitted capture script for SC-005 in `scripts/hf108-compat-capture.py`, confirm the pinned grant digest and capture the twelve steps with the unchanged parent binary. Stop on any requirement difference or missing prerequisite.

## Core policy and rule

- [ ] T002 [US1] Implement FR-001 and FR-002 after T001 in `crates/handfest-core/src/trust.rs`, `crates/handfest-core/src/trust/decode.rs` and `crates/handfest-core/src/lib.rs`. Add the closed typed policy, its single strict constructor with the size, UTF-8, duplicate-key, version, field, tenancy and non-empty checks, the tenant identifier and the binding that admits only a legal tenant pairing. Keep core free of I/O.
- [ ] T003 [US1] Implement FR-003 and FR-004 after T002 in `crates/handfest-core/src/trust.rs`. Select every rule matching tenant, resource kind, pattern and action, refuse when none does, require the root signer key in every selected owner set and unite the requirements independently of rule order.
- [ ] T004 [US2] Implement FR-005, FR-006 and FR-007 after T003 in `crates/handfest-core/src/trust.rs` and `crates/handfest-core/src/trust/decode.rs`. Decode the six requirement names and three selectors with no default, resolve selectors on the actual chain, ask each selected grant about its own evidence in sorted hop and requirement order, pass only a satisfied answer and keep a binding error as its own cause.
- [ ] T005 [US3] Implement FR-008, FR-010 and FR-011 after T004 in `crates/handfest-core/src/trust.rs`, `crates/handfest-core/src/gate.rs` and `crates/handfest-core/src/lib.rs`. Wrap the existing evaluator so that only its permit can become a denial, build that denial with the existing receipt builder, add the typed denial with its one-line cause grammar and the content digest identity, and add the discovery foreclosure inquiry.

## Core proofs

- [ ] T006 [US1] Prove FR-001, FR-002, FR-003, FR-004 and SC-001 after T005 in `crates/handfest-core/tests/trust_policy_tests.rs` and `crates/handfest-core/tests/trust_gate_tests.rs`. Use matched pairs differing in one input on one, two and three grants, covering every SC-001 case and the tests hf108_uncovered_refused, hf108_other_tenant_rules_ignored, hf108_later_hop_owner_refused and hf108_overlap_order_independent. Include a self-issued root that the parent rule permits and the policy refuses.
- [ ] T007 [US2] Prove FR-005, FR-006, FR-007 and SC-002 after T006 in `crates/handfest-core/tests/trust_gate_tests.rs`. Run six requirements in verified, claimed-only and absent states under three selectors, with differing root, middle and leaf evidence, moved and mis-bound evidence and a result decoded without fresh verification. Label the disposable verifier cases for identity, signature and seal. Include hf108_selector_matrix, hf108_claimed_and_absent_refused and hf108_misbound_evidence_refused.
- [ ] T008 [US3] Prove FR-008, FR-010, FR-011 and SC-004 at the core boundary after T007 in `crates/handfest-core/tests/trust_policy_tests.rs` and `crates/handfest-core/tests/trust_gate_tests.rs`. Assert each invalid document's typed variant, identity equality and one change per ruling field, the exact cause line for all four causes with no caller text, unchanged verdict, reason and receipt hash for every existing denial, and foreclosure that omits only certain refusals. Include hf108_unknown_and_duplicate_fields_refused, hf108_unknown_schema_refused, hf108_empty_sets_refused, hf108_existing_denial_unchanged and hf108_discovery_foreclosure.

## Ledger and engine

- [ ] T009 [US3] Implement FR-009 after T005 in `crates/handfest-ledger/src/lib.rs`, `crates/handfest-ledger/src/sqlite.rs`, `crates/handfest-ledger/src/sqlite_eval.rs`, `crates/handfest-ledger/src/anchored.rs` and `crates/handfest-ledger/src/anchored_trust.rs`. Add the two policy ledger traits without changing existing signatures, run the wrapped rule inside the existing exclusive transaction, charge only a permit and share the checkpoint staging step. Keep the existing unit tests unedited under TA-1 and every production file within 800 lines.
- [ ] T010 [US3] Prove FR-009 and SC-003 for the ledger after T008 and T009 in `crates/handfest-ledger/tests/trust_ledger_tests.rs`. For each cause observe one new receipt, unchanged counters on every hop and a passing audit, on direct and witnessed paths. Run the concurrent one-call trial with a permitted and a refused leaf under one limited root. Include hf108_refusal_uncharged_atomic and hf108_witnessed_refusal.
- [ ] T011 [US4] Prove FR-012 after T010 in `crates/handfest-ledger/tests/trust_ledger_tests.rs`. From identical prior histories, require an admitted request to give the same receipt hash, rows and quota changes with and without the policy, and run the existing library tests unedited against the T001 inventory.
- [ ] T012 [US3] Implement FR-009, FR-010 and FR-011 after T009 in `crates/handfest-pep/src/engine.rs`, `crates/handfest-pep/src/lib.rs` and `crates/handfest-pep/src/trust.rs`. Install the binding only on a supporting ledger, keep it across chain replacement, return the typed cause, and add the one flag resolver with its documented refusal order, codes and bounded non-blocking file load.
- [ ] T013 [US3] Prove FR-009, FR-010, FR-011, SC-003 and SC-004 after T008 and T012 in `crates/handfest-pep/tests/common/trust_cases.rs` and `crates/handfest-pep/tests/trust_engine_tests.rs`. Define the one shared case table so that every including target uses all of it without a lint suppression. Cover every resolver code and tenant pairing, the policy evaluated after chain replacement and the actor mismatch recorded before the policy. Include hf108_neither_choice_refused, hf108_both_choices_refused, hf108_tenant_pairing_refused, hf108_policy_load_bounds, hf108_reload_keeps_policy and hf108_wrong_actor_pre_gate.
- [ ] T014 [US4] Prove FR-013 and SC-005 across the shared cases after T013 in `crates/handfest-pep/tests/common/trust_cases.rs` and `crates/handfest-pep/tests/trust_engine_tests.rs`. Run each case unpinned from a copy of the same prior ledger and require that no request denied unpinned is permitted with the policy, and that unpinned rulings equal the parent rule.

## Binaries

- [ ] T015 [US3] Implement FR-009 and FR-011 for the check command after T012 in `crates/handfest-cli/src/main.rs`, `crates/handfest-cli/src/check.rs`, `crates/handfest-cli/src/check_tests.rs`, `crates/handfest-cli/src/main_tests.rs`, `crates/handfest-cli/src/witness.rs`, `crates/handfest-cli/Cargo.toml` and `Cargo.lock`. Move check and its unit tests out without losing a test, add the three flags, resolve them before any ledger open, add the internal PEP dependency and apply the binding on the direct, policy-map and witnessed paths.
- [ ] T016 [US3] Implement FR-009 and FR-011 for MCP after T012 in `crates/handfest-mcp/src/main.rs` and `crates/handfest-mcp/src/proxy.rs`. Resolve the flags before the ledger opens and the upstream starts, install the binding, keep it across reload and omit foreclosed tools from discovery.
- [ ] T017 [US3] Implement FR-009 and FR-011 for exec after T012 in `crates/handfest-exec/src/main.rs`. Resolve the flags before the ledger opens or a credential loads, install the binding on the engine and keep the existing error envelope.
- [ ] T018 [US3] Implement FR-009 and FR-011 for HTTP after T012 in `crates/handfest-http/src/main.rs` and `crates/handfest-http/src/proxy.rs`. Resolve the flags before the ledger opens, the listener binds or a credential loads, install the binding and return the refusal in the existing 403 reason.

## Unpinned operation and existing callers

- [ ] T019 [US4] Implement FR-013 after T015, T016, T017 and T018 in `crates/handfest-cli/src/main.rs`, `crates/handfest-cli/src/check.rs`, `crates/handfest-mcp/src/main.rs`, `crates/handfest-exec/src/main.rs`, `crates/handfest-http/src/main.rs`, `crates/handfest-core/src/gate.rs`, `crates/handfest-pep/src/engine.rs` and `crates/handfest-ledger/src/sqlite.rs`. Confirm that the unpinned option takes the existing calls with no wrapper, and state in option help and in the documentation comments of the policy-free entry points, including the mutable ledger accessor, that they establish no owner binding and no evidence requirement.
- [ ] T020 [US4] Prove FR-012 and FR-013 for existing CLI behavior after T015 by adding only the unpinned option to invocations in `crates/handfest-cli/tests/cli_tests.rs`, `crates/handfest-cli/tests/fido2_cli_tests.rs`, `crates/handfest-cli/tests/keyid_init_cli_tests.rs`, `crates/handfest-cli/tests/piv_cli_tests.rs`, `crates/handfest-cli/tests/revocation_cli_tests.rs`, `crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs`, `crates/handfest-cli/tests/webauthn_p256_cli_tests.rs` and `crates/handfest-cli/tests/witness_cli_tests.rs`. Existing assertions stay unchanged.
- [ ] T021 [US4] Prove FR-012 and FR-013 for existing MCP behavior after T016 in `crates/handfest-mcp/tests/common/mod.rs`, `crates/handfest-mcp/tests/mcp_tests.rs`, `crates/handfest-mcp/tests/mcp_bin_tests.rs`, `crates/handfest-mcp/tests/hot_reload_tests.rs`, `crates/handfest-mcp/tests/revocation_mcp_tests.rs` and `crates/handfest-mcp/tests/round12_tests.rs`. Move the binary tests and shared fixtures out of the oversized file, add only the unpinned option and match every test name to the T001 inventory.
- [ ] T022 [US4] Prove FR-012 and FR-013 for existing exec and HTTP behavior after T017 and T018 by adding only the unpinned option in `crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs` and `crates/handfest-http/tests/proxy_e2e_tests.rs`. Existing assertions stay unchanged.
- [ ] T023 [US4] Implement FR-013 for the benchmark and bootstrap callers after T019 by adding the unpinned option in `scripts/bootstrap-bench.sh` and `scripts/run-paper2-benchmarks.sh`, so that they keep measuring the parent path. Record whether each was run or only syntax checked.

## Surface proofs

- [ ] T024 [US3] Prove FR-009, FR-011, SC-003 and SC-004 for the check command after T013, T015 and T020 in `crates/handfest-cli/tests/trust_cli_tests.rs`. Run the shared cases in direct, policy-map and witnessed modes. Assert equal verdicts, causes and policy identity, one receipt, unchanged counters, a clean audit, and for every invalid combination its code and message with no ledger file created or changed.
- [ ] T025 [US3] Prove FR-009, FR-011, SC-003 and SC-004 for MCP after T013, T016 and T021 in `crates/handfest-mcp/tests/trust_mcp_tests.rs`. Run the shared cases, discovery omission and listed-then-denied controls, the binding after reload and each startup refusal. Require that a refused call never reaches the upstream sentinel and a refused startup never launches it.
- [ ] T026 [US3] Prove FR-009, FR-011, SC-003 and SC-004 for exec after T013, T017 and T022 in `crates/handfest-exec/tests/trust_exec_tests.rs`. Run the shared cases and each startup refusal, requiring no command run, no credential load, one receipt and unchanged counters on a denial.
- [ ] T027 [US3] Prove FR-009, FR-011, SC-003 and SC-004 for HTTP after T013, T018 and T022 in `crates/handfest-http/tests/trust_http_tests.rs`. Run the shared cases, each startup refusal and request headers that name a tenant or owner. Require no upstream call or credential load on a refusal and an equal policy identity.

## Hook and templates

- [ ] T028 [US3] Implement FR-011 for the hook after T015 in `plugins/claude-code/hooks/pre-tool-use.sh`. Require exactly one of a policy and the unpinned value 1, forward policy and tenant, block on every other value, on empty variables and on startup refusal codes, and exit 2 on every failure.
- [ ] T029 [US4] Prove FR-013 for existing hook behavior after T028 by setting the unpinned variable for the existing cases in `plugins/tests/test-hooks.sh`, with their assertions unchanged.
- [ ] T030 [US3] Prove FR-011, SC-003 and SC-004 for the hook after T029 in `plugins/tests/test-hooks-trust.sh`, sourced from `plugins/tests/test-hooks.sh`. Compare a permit and the three reachable causes with the check command on a copied ledger, include the case hf108 hook choice and unusable policy or tenant values, and keep the suite within 2000 lines.
- [ ] T031 [US4] Implement FR-014 templates after T028 in `plugins/trust-policy.example.json`, `plugins/install.sh`, `plugins/claude-code/mcp.example.json`, `plugins/agy/mcp.example.json`, `plugins/dsh/mcp.example.json` and `plugins/codex/config.example.toml`. Templates name a policy file and never the unpinned option. The example policy uses a well-formed placeholder owner that nobody holds, and the installer never overwrites an operator's policy.
- [ ] T032 [US4] Prove FR-014 templates after T030 and T031 in `plugins/tests/test-hooks-trust.sh` with the case hf108 template flags. Parse each installed template, require the policy flag, load the example with the shipped binary and require that it denies.

## Compatibility

- [ ] T033 [US4] Implement the FR-012 compatibility input after T002 in `crates/handfest-cli/tests/fixtures/hf108-compatible-policy.json`. Name the pinned grant issuer as owner of exactly what the baseline covers, single-tenant, with no requirement.
- [ ] T034 [US4] Prove FR-012, FR-013 and SC-005 after T001, T015, T020 and T033 in `crates/handfest-cli/tests/trust_compat_tests.rs` and `scripts/hf108-compat-capture.py`. Paste the parent capture as constants, never candidate output. Require two permits, ten denials, identical reasons, receipt hashes and quota state both unpinned and with the compatible policy, check the grant digest, and add each of the six requirements alone, requiring both permits to become uncharged denials.
- [ ] T035 [US4] Prove FR-013 and SC-005 startup refusals after T024, T025, T026, T027 and T030 in `crates/handfest-cli/tests/trust_cli_tests.rs`, `crates/handfest-mcp/tests/trust_mcp_tests.rs`, `crates/handfest-exec/tests/trust_exec_tests.rs`, `crates/handfest-http/tests/trust_http_tests.rs` and `plugins/tests/test-hooks-trust.sh`. Start each binary and the hook with neither choice and with both, over absent and existing ledgers, and require both choices named, unchanged ledger bytes and no upstream start.

## Documentation

- [ ] T036 [US4] Implement FR-013 and FR-014 after T019 and T028 in `docs/reference/trust-policy.md`. Cover format, combination, precedence, causes, codes, single-tenant and multi-tenant examples, the added setting, hook variables, the scheme matrix, restart, rollback and every limit in the specification assumptions.
- [ ] T037 [US4] Implement FR-014 after T036 in `README.md`, `ARCHITECTURE.md`, `docs/reference/cli.md`, `docs/guides/quickstart.md`, `docs/security-model.md` and `docs/status.md`. Add the required setting to every command, link the reference and state the unpinned limit wherever the option or library entry points are described. Claim no real ownership, signature qualification or legal effect.
- [ ] T038 [US4] Implement FR-014 after T036 in `plugins/README.md`, `plugins/codex/README.md` and `plugins/dsh/README.md`. Add the setting or policy to each invocation and state that installed templates are copies and that the hook and binary are updated together.
- [ ] T039 [US4] Prove FR-014 after T032, T037 and T038 by running the documented commands and both examples with disposable data against `docs/reference/trust-policy.md`, `README.md`, `docs/guides/quickstart.md`, `docs/reference/cli.md` and `plugins/README.md`, and by repeating the TA-2 search. Mark commands that need hardware or an external service as not run.

## Delivery gates

- [ ] T040 [US3] Prove SC-006 after T011, T014, T023, T034, T035 and T039 with the quickstart matrix over `Cargo.lock`, `crates/handfest-core/src/trust.rs`, `crates/handfest-core/src/trust/decode.rs`, `crates/handfest-core/src/gate.rs`, `crates/handfest-ledger/src/sqlite_eval.rs`, `crates/handfest-ledger/src/anchored_trust.rs`, `crates/handfest-pep/src/engine.rs`, `crates/handfest-pep/src/trust.rs`, `crates/handfest-cli/src/check.rs`, `crates/handfest-mcp/src/proxy.rs` and `crates/handfest-http/src/proxy.rs`. Record format, locked Clippy and tests, witness-ots tests, core no_std host and target builds, the hook suite, per-file line and branch coverage including the binary entry files, and file line counts. A check that cannot run stays open.
- [ ] T041 [US3] Prove SC-006 after T040 by applying each row of the quickstart guard-removal table in a temporary copy of `crates/handfest-core/src/trust.rs`, `crates/handfest-core/src/trust/decode.rs`, `crates/handfest-pep/src/trust.rs`, `crates/handfest-pep/src/engine.rs`, `crates/handfest-ledger/src/sqlite_eval.rs`, `crates/handfest-ledger/src/anchored_trust.rs`, `crates/handfest-mcp/src/proxy.rs`, `plugins/claude-code/hooks/pre-tool-use.sh` and `plugins/trust-policy.example.json`. Require the named failure and the restored pass, fill the acceptance trace with command, revision and output, list tested results apart from assumptions and hold shipment on any medium or higher residual.

## Dependencies

HF-107 shipped and integrated on main precedes T001, and T001 precedes every product edit. The core chain T002 to T008 is serial. Ledger work T009 follows T005, and engine work T012 follows T009. Binary work starts after T012.

Independent work, once the listed prerequisite is met:

| After | May proceed in parallel |
| --- | --- |
| T002 | The fixture T033 beside T003 |
| T012 | T013, T015, T016, T017 and T018, which edit disjoint files |
| T013 with each surface task and its caller update | The surface proofs T024, T025, T026 and T027 |
| T015 | The hook chain T028 to T030 beside the MCP, exec and HTTP tasks |
| T036 | T037 and T038 |

Adding the required choice breaks existing invocations at once. T015 lands with T020, T016 with T021, T017 and T018 with T022, and T028 with T029, so that each committed step keeps the gates green. T040 and T041 are last and run on the final candidate revision.

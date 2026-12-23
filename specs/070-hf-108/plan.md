# HF-108 design plan

[Brief](../../.brokkr/state/tasks/handfest-roadmap/HF-108.md) · [Clarified requirements](spec.md) · [Alternatives](research.md) · [Data model](data-model.md) · [Contracts](contracts/README.md) · [Verification](quickstart.md) · [Delivery paths](repos.yaml)

## Approach

One pure rule in `handfest-core` wraps the existing evaluator. It runs the existing gate first and, only when that gate permits, applies the trust policy and may replace the permit with a denial receipt. The ledger calls the wrapped rule inside the same exclusive transaction that loads revocations and quotas. Every surface installs the same validated binding of policy and tenant. Existing signatures, receipt bytes and schema do not change.

The design was first committed at `fa60fcb` on `fd9c0e0`, which is the HF-107 candidate `3581cdd17` plus three specification commits. `b4efefd` and `7b5c7f9` corrected it. `b958006` and `31d2a27` then carried into it the discovery rule of specification commit `69e2cfa` and the shared case table. The design then followed the review of the nine artifacts at `ba9aab6` and the specification commits `039f131`, `7724978` and `bd5797c`; [First review findings](#first-review-findings) records where each finding is settled. `12d3409` answered the review at `bbb4b0e`, `f13a1c1` rechecked the design against merged HF-107, `c23c5f0` answered the [analysis at `47e9542`](#analysis-findings-at-47e9542), `86c1397` answered the [analysis at `45f7696`](#analysis-findings-at-45f7696), `5197330` the [analysis at `fb645b8`](#analysis-findings-at-fb645b8) and `7fd755d` the [review at `bbf8807`](#review-findings-at-bbf8807). The present revision answers the [review at `49b7baf`](#review-findings-at-49b7baf) and moves the design to the delivery revision. Nothing was compiled for the design, and no Rust or hook test was run. Statements about existing behavior come from reading the source.

The planning revision is `66c296fc5c576d98834a63d4e45ac88495b1d6da`, which merges main `77b81c18d7a02b0979e6d5b4a2559ae901d36a36` with HF-102, HF-104, HF-105, HF-107, HF-109, HF-901, HF-905 and HF-906. The commits after it change only this change directory. The design was rechecked against that source by reading it and the Git history; [Recheck on the planning revision](#recheck-on-the-planning-revision) records what changed. Between the draft revision `3581cdd17` and main `77b81c1` no ledger, CLI, PEP or proxy product source differs, the witness and revocation forwarding code included. The one change to revocation behavior is the HF-102 cutoff rule in core.

The delivery revision is `98be79908159a39ff5a58b351b131c2d61ab1dfb`, which merges main `874c7a7547d9f02f287d8737d0e2ba544aa1bf7b` into the plan and adds HF-908. The commits after it change only this change directory. Source line numbers, line counts and assumption results below are those of the delivery revision unless a dated section says otherwise. [Recheck on the delivery revision](#recheck-on-the-delivery-revision) records what the merge changed.

### Current behavior and planned change

| Existing source | Behavior on this revision | Planned change |
| --- | --- | --- |
| `crates/handfest-core/src/gate.rs` `authorize_with_revocations`, private `build_receipt`; `gate/evaluation.rs` `evaluate_decision` | The evaluator checks chain, revocations, syntax and each hop's terms. No owner or evidence rule. `gate.rs` holds the entry points for both receipt formats; the ledger's two calls, `authorize_with_revocations` and `build_denial_receipt`, produce v1 through `build_receipt`. `authorize_v2` and `authorize_v2_with_revocations` produce `ReceiptV2` and no ledger or surface calls them | Widen `build_receipt` to `pub(crate)` and add the unpinned note to the public rustdoc, the two v2 evaluators included. The rule itself goes in a new module and leaves `gate/evaluation.rs` unedited |
| `crates/handfest-core/src/evidence.rs` `VerifiedMandate::satisfies`; `evidence/properties.rs` `EvidenceRequirement` | Answers six inquiries. The derived order of the enum equals the order under Terms in the specification | Consumed unchanged |
| `crates/handfest-core/src/ast/mod.rs` `ActionPat`, `ResourceSel`, `KeyId`; `exact_json.rs` `parse_exact_json`, `reject_unknown_keys` | Grant matching and strict JSON with duplicate-key refusal | Reused to decode and match the policy |
| `crates/handfest-ledger/src/sqlite.rs` `evaluate_and_record_atomic` | Runs the gate inside `BEGIN EXCLUSIVE`, inserts the receipt and charges on permit | Move the transaction body to a child module `sqlite_eval.rs`, declared by `#[path]` as `sqlite_tests.rs` is, that takes an optional binding and holds the [policy methods](#policy-methods-of-the-sqlite-ledger) |
| `crates/handfest-ledger/src/anchored.rs` `AnchoredLedger` | Witnessed evaluation through `TransactionalLedger`. With `WitnessPolicy::Disabled` it returns early through the inner ledger's policy-free method | Add the policy path in a child module `anchored_trust.rs`, declared the same way, whose disabled return calls the inner policy method. Its other path passes the same pre-write validation and anchoring functions as the policy-free call, as under [Witnessed write steps](#witnessed-write-steps) |
| `crates/handfest-pep/src/engine.rs` `GateEngine::authorize_at` | Records actor mismatch before the gate, otherwise calls the ledger | Add an installable binding and a method that returns the typed cause |
| `crates/handfest-cli/src/main.rs` `run`, `cmd_check` and `witness.rs` `evaluate_with_witness` | Calls the ledger directly, without `handfest-pep`. `run` is 100 lines, at the function limit. The `ots` branch is compiled only with `witness-ots` | [Extract the `check` arm](#check-command-split) into `check.rs`, add the three flags, depend on `handfest-pep` for flag resolution and apply the binding in both witness modes |
| `handfest-mcp` `proxy.rs` `is_tool_permitted`, `handle_tools_call`; `handfest-http` `proxy.rs` `handle_request`; `handfest-exec` `main.rs` `build_proxy` | Decide through `GateEngine` | Resolve flags before the ledger opens and install the binding. MCP discovery also omits foreclosed tools |
| `plugins/claude-code/hooks/pre-tool-use.sh` | Invokes `handfest check` from environment settings | Require exactly one choice, forward it and pass through the typed startup code |
| `plugins/tests/test-hooks.sh`, run by `.github/workflows/ci.yml` | Drives the hook, starts `handfest-mcp` directly twice, and `assert_mcp_args_safe` holds the MCP templates to closed flag sets | Choose unpinned for the existing cases and require a policy flag in templates, as under [Hook suite](#hook-suite) |

### Proposed new paths

| Purpose | Paths |
| --- | --- |
| Pure policy types, matching, ruling and decoding | `crates/handfest-core/src/trust.rs`, `crates/handfest-core/src/trust/decode.rs` |
| Shared transaction and ledger paths under a policy | `crates/handfest-ledger/src/sqlite_eval.rs`, `crates/handfest-ledger/src/anchored_trust.rs` |
| Flag resolution and bounded file load, one home for four binaries | `crates/handfest-pep/src/trust.rs` |
| CLI split | `crates/handfest-cli/src/check.rs`, `crates/handfest-cli/src/check_tests.rs` |
| Core, ledger and engine proofs | `crates/handfest-core/tests/trust_policy_tests.rs`, `crates/handfest-core/tests/trust_gate_tests.rs`, `crates/handfest-ledger/tests/trust_ledger_tests.rs`, `crates/handfest-pep/tests/trust_engine_tests.rs`, `crates/handfest-pep/tests/common/trust_cases.rs` |
| Disposable OpenTimestamps stub, moved so that two CLI test files share it | `crates/handfest-cli/tests/common/fake_ots.rs` |
| Surface proofs | `crates/handfest-cli/tests/trust_cli_tests.rs`, `crates/handfest-cli/tests/trust_compat_tests.rs`, `crates/handfest-mcp/tests/trust_mcp_tests.rs`, `crates/handfest-exec/tests/trust_exec_tests.rs`, `crates/handfest-http/tests/trust_http_tests.rs`, `plugins/tests/test-hooks-trust.sh` |
| MCP binary tests moved out of an oversized file | `crates/handfest-mcp/tests/mcp_bin_tests.rs` |
| Compatibility inputs | `crates/handfest-cli/tests/fixtures/hf108-compatible-policy.json`, `scripts/hf108-compat-capture.py` |
| Operator material | `plugins/trust-policy.example.json`, `docs/reference/trust-policy.md` |

All other paths in [repos.yaml](repos.yaml) exist on the delivery revision. Many of them change only because every existing invocation must now add one setting. The recheck added three documents to the manifest: `docs/guides/folder.md`, `docs/reference/decision-receipts.md` and `docs/reference/verified-evidence.md`. The review at `bbf8807` added two evidence records whose [line links](#line-links-into-edited-files) the change shifts: `docs/reference/p256-conformance.md` and `docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md`.

### Trust boundaries

| Input | Who may set it | Never taken from |
| --- | --- | --- |
| Policy file, tenant, unpinned choice | Operator, launcher or trusted embedding server, through process arguments, hook environment or library values | Tool arguments, request headers, grant text, policy maps |
| Root signer and evidence | The selected `AnchorVerifier`, after its postconditions | Actor names, attributes, kinds, assurance labels, device descriptions |
| Action and resource | The existing mapping layer, unchanged | |

An agent that can edit the launcher configuration or the policy file controls the policy. This is the same assumption as for mapping files and ledgers today, and the documentation states it.

### Requirement design

| Requirement | Design |
| --- | --- |
| FR-001 | `TrustPolicy::from_json_bytes` is the only constructor. It enforces the 1 MiB limit, UTF-8, duplicate-free JSON, the `schema` version, the closed field sets, the tenancy declaration and non-empty rules, actions and owners. It returns a whole policy or a typed `TrustPolicyError`. An owner entry containing `*` is `OwnerWildcard`, although `KeyId::parse` accepts `ed25519:*`. Patterns are `ActionPat` and `ResourceSel`, so they mean what they mean in a grant. |
| FR-002 | `TrustPolicy::bind` takes an optional `TenantId` and yields a `TrustBinding` only for a legal pairing, so a multi-tenant ruling without a tenant cannot be expressed. Tenants are compared byte for byte and their character set has no `*`. `resolve_trust_mode` reads only the three operator flags. |
| FR-003 | Applicable rules are those matching tenant, resource kind, resource pattern and action. None is a refusal. The root key must be in every applicable owner set and the requirement sets are united, so rule order cannot matter and another overlapping rule can only tighten. |
| FR-004 | The compared value is `chain[0].proof.signer_key`, which the gate has already bound to the root `FROM` key. Exact `KeyId` equality; the decoder refuses any owner entry containing `*`. The leaf actor check is unchanged. |
| FR-005 | Each requirement is a pair of one of six names and `root`, `leaf` or `every`. Both are mandatory and `require` must be present even when empty. |
| FR-006 | Selectors resolve against the actual chain length at each decision. Each selected hop is asked on its own grant's attachment only. |
| FR-007 | [Every hop](#binding-on-every-hop) is checked for binding before any requirement, whether or not a rule selects it, and the first error is the `evidence_binding` cause with the typed error. Only `EvidenceDecision::Satisfied` passes a requirement. Evidence reaches the decision because the CLI and all three enforcement points, including reload, keep the verifier's `VerifiedMandate` values whole. |
| FR-008 | The wrapper returns the existing verdict and receipt untouched unless the existing verdict is a permit. Pre-decision denial paths do not consult the policy. Policy causes are ordered by stage: no applicable rule, untrusted owner root, binding at the lowest failing hop, then unmet evidence by `(hop, requirement)` in a sorted set. |
| FR-009 | The ledger runs the wrapped rule inside the exclusive transaction. A refusal is a v2 `Deny` receipt with code 29 since HF-110, sealed by the one evaluation that the ledger's gate call uses, so the existing code skips every counter update, never reaches execution or credential loading, and audits as before. |
| FR-010 | `TrustDenial` holds the policy identity, tenant and `TrustCause`. A binding cause names its hop and no requirement. Its `Display` is the only source of the reason text and contains no caller-supplied text. The identity is the SHA-256 of the exact policy bytes. The engine and ledger return the typed value beside the decision. |
| FR-011 | One core rule, one format and one flag resolver. The engine only accepts a binding when its ledger implements `TrustPolicyLedger`, so an unsupporting backend fails to compile. The binding is held by the engine and survives chain replacement. MCP discovery omits a tool when refusal is certain in the sense FR-011 defines, by the pattern test under [Discovery foreclosure](data-model.md#discovery-foreclosure). The hook enforces the exactly-one rule itself, so an older binary cannot make it unpinned, and refuses an unrecognized unpinned value with `trust_unpinned_invalid`. Its refusals happen before it calls `handfest check`, which the [hook trust cases](#hook-trust-cases) observe. The policy applies in [every witness setting](#witness-settings), and a witnessed ledger [keeps every check and write](#witnessed-write-steps) it makes without a policy. |
| FR-012 | All additions are new items. No existing type gains a field and no existing enum gains a variant. Receipts, schema and stored rows are untouched. An admitted request returns the gate's own receipt. |
| FR-013 | Unpinned mode takes the existing calls with no wrapper. The option's help text, the reference documents and the rustdoc of the policy-free entry points say that they establish no owner binding and no evidence requirement. Those entry points are `authorize`, `authorize_with_revocations`, `authorize_v2` and `authorize_v2_with_revocations` in core `gate.rs`; the evaluation methods of `ReceiptLedger` and `TransactionalLedger` in ledger `lib.rs` and of `SqliteLedger` in `sqlite.rs`; `GateEngine::new` and `ledger_mut` in `engine.rs`; `McpProxy::new`, `from_chain_files` and `from_chain_files_with_verifier`; and `HttpProxy::new`. |
| FR-014 | `docs/reference/trust-policy.md` holds format, combination, precedence, causes, codes, both examples, the migration setting, the scheme matrix, restart and limits. README, quickstart, folder guide, CLI reference, security model, architecture, status, decision-receipt and verified-evidence references and plugin guides link to it, and those with commands add the setting to them. Adding is not enough: the security model's root-pinning statement, the architecture dependency graph and the CLI reference's error and code lists become false and are rewritten, and the descriptions of policy-free entry points gain the unpinned limit, as under [Documentation corrections](#documentation-corrections). The three MCP JSON templates and the Codex TOML name an operator policy file, the hook settings template carries no choice, and `plugins/install.sh` places only the example, among the templates, as under [Hook suite](#hook-suite) |

### Hook suite

The existing suite depends on today's invocations in three places. Each needs a stated edit, and the assertions of the existing behavior cases stay as they are.

| Place | Edit | Lands with |
| --- | --- | --- |
| Hook cases | Unset `HANDFEST_TRUST_POLICY`, `HANDFEST_TENANT` and `HANDFEST_UNPINNED` at the top, so the caller's environment cannot change a result, then export `HANDFEST_UNPINNED=1` with the other hook settings | The `check` flags |
| The two direct `handfest-mcp` calls in the tool-name parity case | Pass `--unpinned`. The binary does not read the hook variable. Without the option the accepting call fails, and the rejecting call reports `trust_choice_missing` instead of `policy_invalid` | The MCP flags |
| `MCP_REQUIRED_FLAGS`, `MCP_SINGLETON_FLAGS`, `MCP_PATH_FLAGS` | Add `--trust-policy`, so every MCP template and the Codex TOML must name one policy file outside the workspace. `--unpinned` and `--tenant` stay outside `MCP_ALLOWED_FLAGS` | The templates |

The template rule has its own self-tests. Every literal argument list there gains `--trust-policy`, including the lists that must be rejected. Otherwise each of those would be rejected for the missing flag and no longer test the guard it names. In `base_valid` the flag goes directly before `--`. Three new rejected lists cover a missing policy flag, a repeated one and `--unpinned`.

One existing list changes meaning under that edit. `missing-now-value` inserts `--now` at index 8, which is the last proxy argument today, so it reaches the `start_idx < len(proxy_args)` bounds assert in `consume_separate_flag_values`. With `--trust-policy` behind it, the list would reach the next assert instead and the bounds guard would have no negative case. Build that list as `base_valid[:sep] + ["--now"] + base_valid[sep:]`, where `sep = base_valid.index("--")`, and require its refusal text to be exactly `self-test-missing-now-value missing value after --now`. The loop today accepts any `AssertionError`, which cannot tell the two guards apart. The other index slices keep their meaning.

#### Hook trust cases

The candidate binary refuses neither and both choices with the codes the hook uses, so a run against it cannot show which of the two refused. An older binary given no flag would run unpinned. The cases `hf108 hook choice`, `hf108 empty variables` and `hf108 unpinned value` in `test-hooks-trust.sh` therefore set `HANDFEST_BIN` to a disposable stand-in, as the suite already does for broken gate output. The stand-in appends one record per call, holding its arguments, to a file and always answers with a well-formed permit and exit 0.

Each case first sets exactly one choice and requires exit 0, one record and the expected `--unpinned` or `--trust-policy` argument, so that an empty record file later means that no call was made. Every refusal then starts from an empty record file and requires exit 2, its exact code and no record. For neither and for both choices the message must also name `HANDFEST_TRUST_POLICY` and `HANDFEST_UNPINNED`. With a choice refusal removed, the stand-in records a call and the hook permits.

### Documentation corrections

Besides the new reference, links and added settings, these existing statements stop being true. Line numbers are those of the delivery revision.

| Where | Statement today | Correction |
| --- | --- | --- |
| `docs/security-model.md:124` | Multi-tenant root allowlists and minimum `AssuranceLevel` requirements are not yet enforced by the gate | With a trust policy, a root signer that is not a listed owner is refused and an action can require verified evidence. Keep the part that stays true: no requirement over `AssuranceLevel` labels is enforced, and unpinned operation and the policy-free library entry points check neither owner nor evidence |
| `ARCHITECTURE.md`, graph under "Current Workspace Dependency Graph" (`CLI -->` edges at lines 89 to 92) | `handfest-cli` depends on approver, anchors, ledger and core | Add `CLI --> PEP` |
| `ARCHITECTURE.md:176` | `tools/list` filters by chain, mapped action, resource kind, optional static ID and decidable predicates | Add the trust policy, when one is configured, to the information consulted before a call |
| `docs/reference/cli.md:5` | The structured JSON errors of `handfest check` are the mapping failure and the ledger failure | Add `trust_config_failed` |
| `docs/reference/cli.md:225`, `:252`, `:276` | Closed startup code lists for MCP, exec and HTTP | Add to each list, on its existing line, the nine codes of the [resolution table](contracts/README.md#binaries) |

`README.md` has no dependency graph and no command of a gated binary on the delivery revision, so it has no graph correction and no documentation check for one. It only gains the link and the unpinned limit.

These statements stay true but become incomplete.

| Where | Addition |
| --- | --- |
| `docs/security-model.md:17`, trusted operator inputs | The trust policy, the tenant and the unpinned choice |
| `docs/security-model.md:53`, `Ledger->>Core: authorize(...)` in the sequence diagram | The configured trust policy, on the same message line |
| `ARCHITECTURE.md:32`, the `CORE` node of the diagram "From signed text to a decision" | The diagram shows enforcement with no policy step; name the configured trust policy in that node |
| `ARCHITECTURE.md:129`, `:155`, `:167`, the gate, `SqliteLedger` and `GateEngine` bullets | The trust-policy path, and that the calls without a policy establish no owner binding and no evidence requirement |
| `docs/reference/decision-receipts.md:13`, the v2 evaluators | They take no trust policy, establish no owner binding and no evidence requirement, and a v2 receipt has no policy cause |
| `docs/reference/verified-evidence.md:37`, legacy callers | `authorize`, `authorize_with_revocations` and the `SqliteLedger` methods named there take no trust policy, with the same limit |

`docs/guides/folder.md` runs `handfest check` at lines 110 and 119 and starts `handfest-mcp` from an argument list at lines 196 to 207. All three refuse without the added setting. The four command synopses and flag descriptions of `docs/reference/cli.md` gain the new flags in the same way. [Documentation checks](quickstart.md#4-documentation-checks) fail while a false statement or a missing addition remains; the documentation proof runs them beside the documented commands.

These came from a keyword search of the architecture, README, security model, status, CLI, decision-receipt and verified-evidence references, guides and plugin guides, and a reading of the matched passages. The retrospective records under `specs/001` to `specs/062` describe their own snapshot and stay unchanged. All the files above are in [repos.yaml](repos.yaml).

#### Line links into edited files

Two delivered evidence records link to line numbers in CLI files that this change edits. `docs/reference/p256-conformance.md` holds five such links, into `tests/cli_tests.rs`, `src/main_tests.rs` and `tests/ssh_sk_p256_cli_tests.rs`. `docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md` holds twenty, into `tests/cli_tests.rs`, `src/main_tests.rs` and `src/main.rs`. Steps 4 and 8 of the [order of work](#order-of-work) edit those files.

On the final candidate, change only the `#L` number of each link whose target line moved, and its path if the target moved to another file, as HF-107 did in `b2b1741`. Link labels, plain `path:line` quotations of historical findings, recorded results and the pinned permalink in `README.md` stay as they are. The [line link check](quickstart.md#5-line-links-into-edited-files) compares the text each link points at on the parent and on the candidate.

### Binding on every hop

For a permit of the existing gate, the policy asks each hop in order, `0` to the leaf, to inspect its attached evidence before it looks at any requirement. It uses the public `VerifiedMandate::inspect` with one fixed category and discards the status: RA-1 states that the inquiry returns a binding error for any grant that carries evidence, whichever category is asked, and `inspect` returns absent without an error for a grant that carries none. A private helper in `trust.rs` is its one home, so the policy stays a consumer of the shipped HF-107 interface, and the verified-evidence module, a security boundary with its own proofs, is not edited for one caller. The requirement stage then passes a pair only on `matches!(…, Ok(EvidenceDecision::Satisfied))`. An error cannot occur there after the first stage on the same borrowed values, and if it did it would refuse as unmet, so there is no unreachable arm. The cause grammar and `TrustCause::EvidenceBinding` carry a hop and an error, no requirement.

### Order of the reported requirement

FR-003 and FR-008 require one cause whatever the order of rules and lists, so the order is bound by its own test, `hf108_lowest_unmet_reported` in `trust_gate_tests.rs`. Every requirement in these cases is unmet, the signers are `E`, and each case requires one exact hop and requirement.

| Policy | Grants | Required cause |
| --- | --- | --- |
| One rule lists `user_verification` before `user_presence`, both at `root` | E | `hop=0 requirement=user_presence` |
| One rule lists `user_presence` at `leaf` before `user_presence` at `root` | E E | `hop=0 requirement=user_presence` |
| One rule lists `user_verification` at `root` before `user_presence` at `leaf` | E E | `hop=0 requirement=user_verification` |
| Two overlapping rules, one requiring `user_presence` and one `user_verification` at `root`, in both rule orders | E | `hop=0 requirement=user_presence` |

Document order fails the first, second and fourth rows. A key that puts the requirement before the hop fails the third.

The binding pass has the same obligation across hops. `hf108_lowest_binding_hop_reported` alters hops 1 and 2 of a three-grant chain and requires `evidence_binding hop=1`.

### Witness settings

| Path | Setting | How the policy reaches it |
| --- | --- | --- |
| `AnchoredLedger` in the library | `Disabled` | `evaluate_and_record_with_trust` returns through the inner ledger's `evaluate_and_record_with_trust`. It does not copy the policy-free early return at `anchored.rs:171` |
| `AnchoredLedger` in the library | `SyncStrict`, `BatchEvery` | The inner ledger's `evaluate_and_record_atomic_with_trust`. The hooks are those of the policy-free call, as under [Witnessed write steps](#witnessed-write-steps). They see the verdict after the policy, so a refused permit is never anchored; `hf108_witnessed_refusal` also requires that no checkpoint is added |
| `check --witness none` | No decorator | One helper in `witness.rs`, generic over `TrustPolicyLedger`, chooses the pinned or unpinned call |
| `check --witness ots` | `SyncStrict` | The same helper on the `AnchoredLedger`. Compiled only with `witness-ots`, which `ci.yml` does not enable and the release workflow does |

The enforcement points construct no witnessed ledger on this revision. The witnessed `check` tests are compiled under `cfg(all(feature = "witness-ots", unix))`, run only with `--features witness-ots` or `--all-features`, and put a disposable `ots` stub on `PATH`. The stub is the script that `install_fake_ots_path` in `witness_cli_tests.rs` writes today. It moves to `tests/common/fake_ots.rs`, included by both test files through `#[path]`, so it has one home. `witness.rs` is inside coverage and guard removal.

### Witnessed write steps

A witnessed write is safe because of what `AnchoredLedger` passes around the insert, not because of the inner transaction. `load_and_validate_existing_for_write` runs as the pre-insert hook at `anchored.rs:198`. It refuses a required but missing or empty sidecar, a ledger that no longer matches a checkpoint and a sidecar tail that the policy does not allow. The pre-commit hook stages the next checkpoint, and `commit_staged_write` keeps it. The policy path calls a different inner method, so it is a second call site that the existing rollback and tamper tests do not reach.

The design keeps one definition of each step:

1. `anchored.rs` moves the body of its pre-commit closure, unchanged, into one private function `stage_permit_checkpoint(storage, witness, policy, pre_state, verdict, receipt)`.
2. The policy-free call and the policy call in `anchored_trust.rs` both pass `load_and_validate_existing_for_write` and `stage_permit_checkpoint`, and both hand the result to `commit_staged_write`. `anchored_trust.rs` defines no validation or anchoring of its own.

Sharing the functions does not show that the second call passes them, so that call is tested on its own. Each test is in `trust_ledger_tests.rs`, has one function for `SyncStrict` and one for `BatchEvery { every_n_receipts: 2, sync_revocations: true }`, uses a checkpoint sidecar file and a disposable recording witness, and calls only the policy methods. A refusal is `LedgerError::Integrity` with the message of the pre-write check, with the receipt count, quota rows and sidecar bytes unchanged.

| Tests | Steps | Required |
| --- | --- | --- |
| `hf108_strict_rollback_refused`, `hf108_batch_rollback_refused` | Spend a grant to its call limit, one call under strict and two under batched, so that the last permit writes a checkpoint. Restore the ledger file to its state before that charge and keep the sidecar. Repeat the request under the admitting policy, then under one that refuses it. The strict test also restores again, adds one denial through a plain `SqliteLedger` and repeats the request | `rollback or truncation detected`; after the added denial `receipt hash mismatch` |
| `hf108_strict_sidecar_required`, `hf108_batch_sidecar_required` | Under a three-call grant, permit until the policy requires a checkpoint, one call under strict and two under batched. Remove the sidecar and repeat the request; then truncate it to zero bytes and repeat | `missing or empty` |
| `hf108_strict_checkpoint_due`, `hf108_batch_checkpoint_due` | Two permits, counting the sidecar lines after each | 1 then 2 under strict; 0 then 1 under batched |

The message is part of each rollback assertion, not only the variant. Under `SyncStrict` a replay after a rollback by one permit would also be refused later, by the zero-progress check of `ensure_monotonic_checkpoint` when the new checkpoint is anchored, with the same variant. A test that asserted only `Integrity` could not fail there with the pre-write check gone. Under `BatchEvery` no checkpoint is due for that replay, so without the pre-write check it is permitted and charged. The added denial moves the replay past the anchored sequence, where the strict path too would permit and charge.

At `check`, `hf108_check_witnessed_permit` requires one new sidecar line. `hf108_check_witnessed_rollback_refused` spends a one-call grant, restores the ledger to its state before the charge and, separately, removes the sidecar. It requires a nonzero exit, the same two messages on `stderr` and no new receipt. Both guard the choice of ledger that `witness.rs` hands to its helper. Both need `witness-ots` on Unix.

### Policy methods of the SQLite ledger

`sqlite_eval.rs` holds one private transaction function, which takes the `AtomicEvalRequest`, an optional binding and the two existing hooks. It also implements both policy traits for `SqliteLedger`, which adds no inherent policy method. So a policy request takes exactly two steps to the transaction, and each passes the request on whole:

1. `evaluate_and_record_with_trust` calls `evaluate_and_record_atomic_with_trust` with hooks that do nothing.
2. `evaluate_and_record_atomic_with_trust` calls the transaction function with the binding.

The existing `evaluate_and_record_atomic` calls the same function without a binding. The request's fields are public, so either step could replace the supplied revocations with an empty set and still compile. Each step is therefore its own forwarding call with its own control.

`TransactionalTrustPolicyLedger` is implemented by `SqliteLedger` alone, as `TransactionalLedger` is today. `AnchoredLedger` implements `TrustPolicyLedger` over an inner `TransactionalTrustPolicyLedger`.

### Revocation forwarding

A call that passes an empty set on a policy-bound path would permit and charge a revoked grant while every other check stays green. These are the calls that carry revocations toward a permit, at their lines on the delivery revision. Each has a control in the [guard table](quickstart.md#guard-removal). Pre-gate denials and the discovery status check cannot permit, and no surface uses the v2 evaluators.

| Call | Forwarding call | Where | Named test |
| --- | --- | --- | --- |
| 1 | `check` without a witness | `crates/handfest-cli/src/main.rs:611`, `witness.rs:153` | `hf108_check_forwards_revocations` |
| 2 | `check --witness ots` | `witness.rs:174` | `hf108_check_witnessed_forwards_revocations` |
| 3 | Witnessed ledger, `Disabled` return | `crates/handfest-ledger/src/anchored.rs:172`, planned in `anchored_trust.rs` | `hf108_witness_forwards_revocations` |
| 4 | Witnessed ledger, atomic evaluation | `anchored.rs:194`, planned in `anchored_trust.rs` | `hf108_witness_forwards_revocations` |
| 5 | Recorded revocations loaded in the transaction | `crates/handfest-ledger/src/sqlite.rs:249`, planned in `sqlite_eval.rs` | `hf108_ledger_revocation_refused` |
| 6 | Supplied revocations merged with the recorded ones | `sqlite.rs:250`, planned in `sqlite_eval.rs` | `hf108_ledger_static_revocation_refused` |
| 7 | Merged set passed from the transaction to the rule | `sqlite.rs:252`, planned in `sqlite_eval.rs` | `hf108_ledger_revocation_refused`, `hf108_ledger_static_revocation_refused` |
| 8 | Rule into the existing gate | planned in `crates/handfest-core/src/trust.rs` | `hf108_rule_forwards_revocations` |
| 9 | Engine into the ledger | `crates/handfest-pep/src/engine.rs:176` | `hf108_engine_forwards_revocations` |
| 10 | Engine builder | `engine.rs:82` | `hf108_engine_forwards_revocations` |
| 10 | MCP proxy builder and binary | `crates/handfest-mcp/src/proxy.rs:123`, `main.rs:259` | `hf108_mcp_forwards_revocations`, `hf108_mcp_binary_forwards_revocations` |
| 10 | Exec binary | `crates/handfest-exec/src/main.rs:223` | `hf108_exec_binary_forwards_revocations` |
| 10 | HTTP proxy builder and binary | `crates/handfest-http/src/proxy.rs:148`, `main.rs:228` | `hf108_http_forwards_revocations`, `hf108_http_binary_forwards_revocations` |
| 11 | Supplied set passed on inside `SqliteLedger`'s policy methods, one control for each of the [two steps](#policy-methods-of-the-sqlite-ledger) | planned in `sqlite_eval.rs`; the policy-free analog rebuilds the request at `sqlite.rs:206-214` | `hf108_ledger_static_revocation_refused`, on the direct path |

The direct-path run of that test calls `evaluate_and_record_with_trust` on a `SqliteLedger` with no decorator, so it passes through both steps of call 11. Numbers follow the specification's [forwarding calls](spec.md#forwarding-calls), where 11 was added after analysis.

### Check command split

`run` in `main.rs` is 100 lines, so three more fields and a resolver call cannot stay there. `Commands::Check` becomes `Check(check::CheckCliArgs)`, a `clap` `Args` struct, as `Init`, `Request` and `Revoke` already are. The field names and `#[arg]` attributes move unchanged, so the requires and conflicts rules stay as they are, and the arm in `run` becomes one line. `check.rs` owns `CheckCliArgs`, `CheckArgs`, `CheckSource`, `resolve_check_source` and `cmd_check`, and takes a helper that only `cmd_check` uses together with its tests or leaves it where it is. A child module can reach the private helpers that stay in `main.rs`. `cmd_check` is 91 lines, so the printing of the permit or deny JSON moves into its own function in `check.rs` when flag resolution is added. No test constructs `Commands::Check`.

### Existing unit fixtures

Two unit test files inside product source directories build the argument structs that gain the new fields. They would stop compiling, and once the fields exist a fixture without a choice refuses with `trust_choice_missing` before the refusal it asserts.

| File | What it builds | Edit | Lands with |
| --- | --- | --- | --- |
| `crates/handfest-cli/src/main_tests.rs` | `CheckArgs` literals at lines 1319 and 1463, passed to `cmd_check` | Choose unpinned and name the types at their new `check` paths. Assertions unchanged, also for a test that moves to `check_tests.rs` | Step 4 |
| `crates/handfest-http/src/main.rs`, `mod tests` | `StartupFixture::base_cli`, whose `Cli` literal is at line 403, passed to `build_proxy` and `run` | Choose unpinned. Assertions unchanged | Step 6 |

The unit tests of `handfest-mcp` and `handfest-exec` `main.rs` build no `Cli` value and call neither `build_proxy` nor `run`. Both edited files are already in `repos.yaml`.

### Order of work

`.github/workflows/ci.yml` runs the Rust gates and the hook suite. Adding the required choice breaks existing callers at once, so each step below is one commit that carries the change and every edit it forces.

1. On the integrated parent, before any edit, run the recheck list below and capture the twelve-step baseline.
2. Core policy types, decoder and ruling with their tests. Additive.
3. Ledger, then engine and flag resolution, with their tests. Additive.
4. `check`: the CLI split, its flags, the `witness-ots` path, the existing CLI callers including the unit fixtures, the hook script and the hook-case edit of the suite. The suite builds `handfest` and drives the hook, so binary, hook and suite cannot be separated.
5. `handfest-mcp`: its flags, the existing MCP test callers and the two direct calls in the suite.
6. `handfest-exec` and `handfest-http` with their existing test callers, including the HTTP unit fixture.
7. Templates, example policy, installer and the template rule in the suite. A template with the new flag fails the old rule, and an old template fails the new one. Between steps 5 and 7 the shipped templates refuse to start, which fails closed and fails no gate.
8. New surface proofs, including the shared `ots` stub moved out of `witness_cli_tests.rs`, compatibility, benchmark scripts and documentation.
9. Coverage and guard-removal evidence.

## House rules

The policy rule stays in `#![no_std]` core with `alloc` and the existing SHA-256 dependency. File reading stays in `handfest-pep`, persistence in the ledger and rendering at each surface. No external crate is added; `handfest-cli` gains the internal `handfest-pep` dependency, which adds one line to the `handfest-cli` entry of `Cargo.lock` and no package. The workspace's minimum Rust is 1.89 and `rust-toolchain.toml` pins 1.98.0. Errors are typed, closed sets are matched exhaustively, and no lint suppression is planned. See the [house rules](../../docs/house-rules.md).

File ceilings on the delivery revision drive the splits. `crates/handfest-cli/src/main.rs` is 797 lines and `crates/handfest-ledger/src/sqlite.rs` 789, against 800, so `check` and the transaction body move out. `crates/handfest-ledger/src/anchored.rs` is 734, so the witnessed policy path goes in its own module. `crates/handfest-core/src/gate.rs` is 469 since its evaluator moved to `gate/`, and needs no split; the rule is a separate module for cohesion. `crates/handfest-mcp/tests/mcp_tests.rs` is already 2011 lines against 2000, so its binary tests move to `mcp_bin_tests.rs` with shared fixtures in `tests/common/mod.rs` rather than growing it. `crates/handfest-cli/src/main_tests.rs` (1991) loses its `check` tests to `check_tests.rs`. `plugins/tests/test-hooks.sh` (1858) sources the new trust script.

One stated exception to package independence: CLI, MCP, exec and HTTP tests include `crates/handfest-pep/tests/common/trust_cases.rs` by relative `#[path]`, to keep a single case table.

## Verification

Commands and the guard-removal table are in [quickstart.md](quickstart.md). Tests carry the `hf108_` prefix. Each criterion is recorded with command, candidate revision and observed output, and tested results are listed apart from assumptions.

| Criterion | Measurable check |
| --- | --- |
| SC-001 | Table in `trust_gate_tests.rs` of matched pairs differing in one input, on one, two and three grants: correct and wrong owner, actor, tenant and action; self-issued root; owner key only at a later hop; root and intermediate as requester; one resource in two tenants; overlapping rules in both orders, differing in owners and, separately, in requirements; uncovered resource, resource kind and action; omitted fact. Each denial asserts the exact `TrustCause` or the exact existing reason. |
| SC-002 | Six requirements times verified, claimed and absent times `root`, `leaf`, `every`, with root, middle and leaf differing, plus moved and mis-bound evidence. A result altered after verification is applied to each hop of a three-grant chain, under each selector and under a rule that requires nothing, with an unmet requirement on a lower hop and with two altered hops, and always gives `evidence_binding` at the lowest altered hop. Identity, signature and seal use a disposable verifier built on the public seal and attach functions, labeled as such. Signature cases need a human `FROM` and seal cases an organization `FROM` on the selected hop. |
| SC-003 | The [shared case table](#shared-case-table) runs through the core rule, `GateEngine`, `check` in direct and policy-map modes and, in a `witness-ots` build, with `--witness ots`, `handfest-mcp`, `handfest-exec` and `handfest-http`, to the reach set out under [Case reach](#case-reach). The table also runs through the shipped hook script: a Rust test in `trust_cli_tests.rs` starts it for every case it reaches and compares verdict, reason and receipt hash with `check` in policy-map mode on a copy of the same ledger. Each denial asserts one new receipt, unchanged counters on every hop, no upstream or credential access and a clean audit. Each witness setting, `Disabled`, `SyncStrict` and `BatchEvery` in the ledger and `none` and `ots` at `check`, has a permitted case and an uncharged refusal. Under each setting that keeps checkpoints, the [witnessed write tests](#witnessed-write-steps) require the integrity error for a restored ledger and for a missing sidecar, with no receipt, charge or checkpoint, and a checkpoint after a permit when one is due. The [concurrency trial](#concurrency-trial) records exactly one permit and one charge. |
| SC-004 | One test per invalid input and pairing, including an owner entry containing `*` and an unrecognized hook unpinned value with and without a policy, asserts its own typed variant, and at the binaries the code and message, that no ledger file appears or changes and that the upstream sentinel is absent. Identity equality is compared across surfaces; one edit each to owner, requirement, selector, tenant, resource and action changes it; an unknown `schema` is refused. |
| SC-005 | Capture the twelve steps with the unchanged parent binary, then require equal verdicts, reasons and quota state from the candidate with `--unpinned` and with the compatible policy, and compare the capture's hashes with v1 receipts rebuilt from the recorded decisions, since the programs record v2 receipts since HF-110: two permits, ten denials, fixture digest `d48b9c4f5dfdc39c842912084166e6d070241d9a4108498d248f5cb97768a7a4`. Add each of the six requirements alone and require both permits to become uncharged denials. Compare the two modes decision by decision from copies of the same prior ledger, which is the identical-history condition of the compatibility requirement. Start each binary and the hook with neither and with both choices. |
| SC-006 | Format, locked Clippy with default and with all features, locked workspace tests, `witness-ots` tests, core `no_std` host and `thumbv7em-none-eabihf` builds, hook suite. Separate line and branch counts for every changed decision file, including `witness.rs` and the other feature-gated code. Each row of the guard table fails its named test and passes after restore. The acceptance trace below is filled with evidence; medium or higher residuals block shipment. |

### Concurrency trial

One ledger and one root grant limited to one call, with two leaves delegated from it: one that meets the rule's `leaf` requirement and one that does not. Delegation requires both leaves to be issued by the root's `TO` key, the shipped FIDO2 verifier refuses an assertion without presence, and `handfest-ledger` has no dependency on the anchors crate. So the ledger test builds the two `VerifiedMandate` leaves itself and attaches disposable `user_presence` evidence to one of them through the public seal and attach functions of core, labeled as such. Several threads per leaf, each with its own connection, start together. Every attempt must return a decision; a ledger error fails the trial, and the existing five-second `BUSY_TIMEOUT_MS` lets writers wait. Require exactly one permit, from the meeting leaf, and one charged call at each limited hop. Every other attempt is a denial: the existing limit reason for the meeting leaf, and for the other leaf either its policy cause, if it ran before the permit, or the existing limit reason, if it ran after. Require one receipt per attempt and a passing audit.

### Shared case table

`trust_cases.rs` defines these rows and no surface may drop one except as [Case reach](#case-reach) allows. Under Grants, each letter is the signer of one hop from root to leaf: `E` is Ed25519, which carries no evidence, and `P` is FIDO2 with verified presence and claimed verification. Unless a row says otherwise, the grant and the request match, the root signer is an owner and `require` is empty.

| Case | Grants | Tenancy and policy | Expected |
| --- | --- | --- | --- |
| `permit_one` | E | Single | Permit |
| `permit_two_tenants` | E E | Multi, tenant `acme`. A rule of tenant `globex` for the same resource lists another owner | Permit |
| `permit_three_overlap` | E E E | Single, two overlapping rules that both list the root signer | Permit |
| `uncovered_resource` | E | Single, the rule covers another resource | `no_applicable_rule` |
| `uncovered_kind` | E | Single, the grant allows the same resource ID under two kinds, the rule covers one, the request names the other | `no_applicable_rule` |
| `uncovered_action` | E E | Single, the rule covers another action | `no_applicable_rule` |
| `uncovered_tenant` | E E E | Multi, the chosen tenant has no rule for the resource, the other tenant admits it | `no_applicable_rule` |
| `other_owner` | E | Single, only another key is an owner | `untrusted_owner_root` |
| `other_tenant_owner` | E E | The policy and chain of `permit_two_tenants` with tenant `globex` | `untrusted_owner_root` |
| `later_hop_owner` | E E E | Single, only the signer of hop 1 is an owner | `untrusted_owner_root` |
| `overlap_owner` | E | Single, two overlapping rules, one of which omits the root signer | `untrusted_owner_root` |
| `root_met` | P E E | Single, `user_presence` at `root` | Permit |
| `root_unmet` | E P P | Single, `user_presence` at `root` | `unmet_evidence hop=0` |
| `leaf_met` | E E P | Single, `user_presence` at `leaf` | Permit |
| `leaf_unmet` | P P E | Single, `user_presence` at `leaf` | `unmet_evidence hop=2` |
| `every_met` | P P P | Single, `user_presence` at `every` | Permit |
| `every_unmet` | P E P | Single, `user_presence` at `every` | `unmet_evidence hop=1` |
| `claimed_only` | P | Single, `user_verification` at `root` | `unmet_evidence hop=0` |
| `tenant_unmet` | E P | Multi, `user_presence` at `root` | `unmet_evidence hop=0` |
| `grant_action` | E E | The policy covers an action the grant does not allow | Existing action denial |
| `missing_fact` | E | The grant needs a fact that the request or mapping does not supply | Existing missing-fact denial |
| `limit_used` | E E | A second call under a one-call limit | Existing limit denial |
| `denied_and_untrusted` | E | The grant refuses the action and only another key is an owner | Existing action denial |
| `wrong_actor` | E E E | The requester is not the leaf's `TO` key | Existing actor denial |
| `revoked_ledger` | E E | The root grant is revoked by its signer and the revocation is recorded in the ledger | Existing revoked-mandate denial at hop 0 |
| `revoked_static` | E E | The same revocation is supplied only as a file or snapshot and is absent from the ledger | Existing revoked-mandate denial at hop 0 |
| `binding_altered` | P | Single, `user_presence` at `root`, hop 0 altered | `evidence_binding hop=0` |
| `binding_unselected` | P P P | Single, `user_presence` at `root`, hop 1 altered | `evidence_binding hop=1` |
| `binding_no_requirement` | P P | Single, hop 1 altered | `evidence_binding hop=1` |
| `binding_before_unmet` | E P | Single, `user_presence` at `root`, hop 1 altered | `evidence_binding hop=1` |
| `owner_before_binding` | P | Single, only another key is an owner, hop 0 altered | `untrusted_owner_root` |

The last five rows are the altered-result cases: a public proof field of the named hop is changed after verification. Each unmet-evidence denial also asserts its requirement name. Rows for the other four requirements are not repeated here, because no shipped verifier establishes them; SC-002 covers them in core and SC-005 covers all six at `check`. The matched-pair and state matrices of SC-001 and SC-002 remain in `trust_gate_tests.rs`.

The `P` signer is a disposable software key. It uses only existing public items: `Ed25519Keypair` as a `MandateSigner` for the raw signature, `Fido2AssertionEnvelope::encode`, `format_fido2_ed25519_key_id` and `MandateId::sha256` for the two digests. No dependency is added. The label states that no real gesture took place.

In both revoked rows the policy admits the chain, so a policy-bound call that drops the revocations turns the denial into a permit. The revocation's cutoff, the later of its `EFFECTIVE` time and the start of its proof window, is at or before the evaluation time, or HF-102's rule leaves it inactive. On a witnessed ledger `revoked_ledger` is recorded through the same witness setting that evaluates it, with `handfest revoke --witness ots` for the `ots` mode. Recorded any other way under a setting that requires a revocation checkpoint, the missing checkpoint refuses the call before any ruling and the case proves nothing about the policy. The core rule receives either revocation in its snapshot argument. Every other surface that reaches `revoked_static` passes it through its own revocation option or `with_revocations`, and the test first asserts that the ledger holds no revocation. Each witness setting runs both rows.

### Untrusted inputs

Text that a caller or a grant author controls must not reach the policy inputs. Each surface repeats `other_owner` and `other_tenant_owner` with extra text that names the admitted tenant, the listed owner key and the path of a policy that would permit, and requires the same refusal and cause as the case without it. Where a surface already rejects the extra input, the test asserts that existing refusal.

| Where | Extra text |
| --- | --- |
| Core rule and engine | The grant's actor name and attributes |
| `check` in policy-map mode, MCP and exec | Tool or command arguments named `tenant`, `owner` and `trust_policy` |
| HTTP | The same names as request headers and query parameters |
| Hook | The same names inside `tool_input` |

The test is `hf108_untrusted_policy_inputs_ignored` on each surface.

### Case reach

The altered-result cases need a supplied verified chain, because `evidence_binding` arises only when the visible grant or proof of a verified mandate differs from the copy retained at attachment (`check_retained_projection` in `crates/handfest-core/src/evidence.rs`). That takes an alteration in memory after verification, so no run that verifies its own chain files can produce it.

Existing startup checks remove one more case at one surface. `load_and_verify_chain_atomic` in `crates/handfest-mcp/src/reloader.rs` refuses a leaf whose `TO` key is not the configured actor, so the `handfest-mcp` binary never starts with that chain. The other binaries start and record the denial.

| Where the shared table runs | Cases |
| --- | --- |
| Core rule, `GateEngine`, and the MCP, exec and HTTP library proxies, which accept a supplied verified chain | Every case. An altered-result case takes a `P` hop as the shipped FIDO2 verifier returns it, with its evidence attached, then alters a public proof field that the existing checks accept, such as `proof.anchor_id` to another well-formed value. A plain Ed25519 result carries no attachment and would report absent evidence instead |
| `check` in each mode, the exec binary and the HTTP binary | Every case except the altered-result cases. The `ots` mode of `check` runs only in a `witness-ots` build |
| The hook script | Every case except the altered-result cases and `revoked_static`, because the hook has no setting for a revocation file. `revoked_ledger` reaches it through the ledger |
| The MCP binary | Every case except the altered-result cases and `wrong_actor`. `wrong_actor` has its own startup assertion: exit 1, code `chain_invalid`, no receipt and no upstream start |

Each run states its surface and asserts that the names of the cases it left out are exactly those listed here: none for a library run, the altered-result cases for `check`, exec and HTTP on files, those with `revoked_static` for the hook, and those with `wrong_actor` for the MCP binary. A filter therefore cannot silently drop coverage. The equal-verdict criterion compares every surface on the cases it reaches.

The hook run lives with the `check` run because it needs the same chain, policy and policy-map files, including the software `P` signer that a shell script cannot provide. It starts `plugins/claude-code/hooks/pre-tool-use.sh` with the built binary, a cleared environment holding only `PATH` and the hook's own variables, and a fixed `HANDFEST_NOW`. `HANDFEST_TENANT` is set exactly when the case is multi-tenant, so a hook that drops or misnames it fails `permit_two_tenants`, whose expected result is a permit. The hook already needs Bash and Python 3. If either is absent the test fails; it does not skip. `test-hooks-trust.sh` keeps the choice, variable, startup-code and template cases.

| Brief acceptance item | Evidence |
| --- | --- |
| Correct and wrong owner, actor, tenant, action and evidence, including delegation | SC-001, SC-002 |
| Denials attributable and uncharged | SC-003 |
| Policy versioning | SC-004 |
| Absence of required facts | SC-001 omitted fact; SC-002 absent and claimed evidence |
| Same rule across CLI and enforcement points | SC-003 |
| Single-tenant compatibility | SC-005 |

## Revision assumptions

The specification's RA-1 to RA-13 and its recheck list still apply. The design adds these. Each was read again on the planning revision and then on the delivery revision. Nothing was compiled or run, so a part that needs a build stays open for the implementer. A result marked **Changed** records the difference from the draft revision.

| ID | Assumption | Result on the delivery revision | Recheck on the delivery parent |
| --- | --- | --- | --- |
| DA-1 | `VerifiedMandate::satisfies` returns `Result<EvidenceDecision, EvidenceBindingError>` and `EvidenceRequirement` derives `Ord` in Terms order | Holds. `evidence.rs` and `evidence/properties.rs` did not change | Signature, variants and declaration order |
| DA-2 | `seal_mandate_evidence` and `attach_mandate` are public, so a test verifier can produce every category | Both public. **Open:** that a disposable verifier's result is accepted is shown only by running | Both still public and accept a disposable verifier's result |
| DA-3 | `verify_chain`, `verify_mandate_chain_with` and `ChainReloader` keep the verifier's values whole | Holds by reading | Follow each path again |
| DA-4 | `AtomicEvalRequest`, `TransactionalLedger` hooks and `AnchoredLedger` staging have their present shapes | Holds. The one changed ledger product line is the read-only check in `sqlite.rs`, a `rusqlite` 0.41 API change outside the transaction. HF-109 edited no ledger transaction and HF-110 is absent | HF-110 edits this transaction; redo the two splits against it |
| DA-5 | The ledger writes v1 receipts through the private `build_receipt` at `gate.rs:407`, which serves `authorize_with_revocations` and `build_denial_receipt`. `ReceiptV2` is a second format that no ledger or surface writes | **Changed** by HF-109, which the draft read as absent, with one receipt format. The policy denial uses the v1 builder | The policy denial uses the producer and version that the ledger's gate call uses |
| DA-6 | Line counts listed under House rules | **Changed:** `gate.rs` 769 to 469, `main_tests.rs` 1994 to 1991, `sqlite.rs` 791 to 789. The others hold | Recount before and after; adjust splits |
| DA-7 | The callers to update are those in `repos.yaml`, including the [unit fixtures](#existing-unit-fixtures) | **Changed:** `docs/guides/folder.md` is a new caller, now listed. The search found no other. The tests that main added since the planning revision need no edit that was not already planned: the one new CLI test runs `revoke`. `CheckArgs` literals at 1319 and 1463, the `Cli` literal at 403 | Repeat the search for `check`, `handfest-mcp`, `handfest-exec` and `handfest-http` invocations across tests, scripts, plugins and documents, and for `CheckArgs` and `Cli` literals and `cmd_check`, `build_proxy` and `run` calls in product source directories |
| DA-8 | The fixture grant and `UNIX_O_NONBLOCK` in `handfest-pep` exist | Holds. The digest matches | Digest and symbol |
| DA-9 | FIDO2 and SSH security keys verify presence; WebAuthn verifies presence and verification; no shipped scheme verifies the other four | Holds. No verifier changed | Reread verifiers and the evidence reference |
| DA-10 | CI runs the hook suite; the suite starts `handfest-mcp` directly twice and holds templates to the closed flag sets of `assert_mcp_args_safe`, and it has no other direct call of a gated binary | Holds. The suite, the plugins and `ci.yml` did not change | Repeat the search, and recheck the flag sets and CI steps |
| DA-11 | `check_retained_projection` is the only source of a binding error at decision time, `VerifiedMandate` exposes `ast` and `proof`, and no binary accepts an already verified chain | Holds by reading | Recheck the error source, the field visibility and each binary's inputs |
| DA-12 | The statements under [Documentation corrections](#documentation-corrections) are the ones this change falsifies or leaves incomplete, at the lines given. The brief cites `docs/security-model.md#L123`; the specification now cites line 124, where the root-pinning text is. The only tracked documents outside `specs/` with [line links](#line-links-into-edited-files) into edited files are the two evidence records | **Changed:** the `README.md` graph is gone, the `ARCHITECTURE.md` lines moved, the folder guide and the decision-receipt and verified-evidence references are affected, and two evidence records link into planned paths | Search the documents again, relocate each statement and the cited line, and search tracked documents outside `specs/` for line links into manifest paths |
| DA-13 | The `handfest-mcp` binary refuses a wrong-actor chain at startup and the exec and HTTP binaries do not; `glob_subsumes` is exact for `*`-only patterns; the public items named for the `P` signer exist; an agent may sign with a FIDO2 key | Holds by reading. **Open:** that the pattern test is exact and the signer is accepted is shown only by running | Reread the reloader, each `build_proxy`, the pattern functions and those items |
| DA-14 | `run` is 100 lines and `cmd_check` 91; no test constructs `Commands::Check`; `AnchoredLedger`'s disabled return is its only policy-free early return around evaluation; no enforcement point builds a witnessed ledger; the `ots` stub is private to `witness_cli_tests.rs` | Holds | Recount, reread `anchored.rs`, and search the binaries and CLI tests again |

A difference that changes a requirement returns to specification. A difference in paths or interfaces returns to design. Analysis is rerun either way.

### What must be rechecked before implementation

These run again on the delivery parent. The planning-time results above do not replace them.

1. The seven steps under [Recheck after HF-107 merges](spec.md#recheck-after-hf-107-merges).
2. DA-1 to DA-14 above, recording each result.
3. Capture the twelve-step baseline on that parent before any edit.
4. Check `repos.yaml` against the parent tree: each path listed as existing must exist, and each proposed path must still be free. On the delivery revision the 55 existing paths exist and the 24 proposed ones are free.
5. Record the test name inventory on that parent. One taken on the planning revision is out of date, because HF-107's guard tests and HF-908 added tests since.

## Recheck on the planning revision

The specification's [design rows](spec.md#design-rows) are settled as follows.

| Row | Settled by |
| --- | --- |
| D-1 | DA-5, the `gate.rs` row of [current behavior](#current-behavior-and-planned-change), FR-013, and both references added to the manifest and the [documentation corrections](#documentation-corrections) |
| D-2 | DA-6 and [House rules](#house-rules) |
| D-3 | `docs/guides/folder.md` in the manifest, the documentation corrections and a documentation check |
| D-4 | The `README.md` graph correction and its check are dropped, the `ARCHITECTURE.md` lines are corrected and both diagrams that show enforcement name the policy |
| D-5 | [Binding on every hop](#binding-on-every-hop) and [research](research.md#choices-added-after-the-first-review) give the present reason for leaving `evidence.rs` unedited |
| D-6 | [Revocation forwarding](#revocation-forwarding): a control for every call, with those for calls 6, 7, 8 and 10 added, and call 11 added after analysis |
| D-7 | [Shared case table](#shared-case-table) |
| D-8 | The [resolution table](contracts/README.md#binaries) has one row for each place `trust_tenant_forbidden` is found |
| D-9 | The planning revision is named under [Approach](#approach), in research and in the quickstart |

The [task rows](spec.md#task-rows) are for the tasks phase. It also carries the three added manifest paths, the revocation controls and their test names, and the documentation additions and checks.

Still open for the implementer, because each needs a build, a test run or a baseline: the test name inventories and capture of T001, the twelve-step baseline, the run halves of DA-2 and DA-13, the compile half of TA-1 and every proof task.

## Unmerged work

None of the stories below is merged on the delivery revision, and the plan assumes their absence. When one reaches the delivery parent, recheck what its row names before going on.

| Story | Plan statements that depend on it | If it lands first |
| --- | --- | --- |
| HF-110, persisted charge commitments | The unchanged schema, rows and v1 receipts under [Approach](#approach), FR-009, FR-010 and FR-012; the `sqlite_eval.rs` and `anchored_trust.rs` splits; DA-4, DA-5 and DA-6; calls 3 to 7 and 11 of [revocation forwarding](#revocation-forwarding); the baseline hashes of SC-005 | The policy path must persist charge commitments in the same transaction, none for a denial. Redo both splits and recheck every forwarding call and the [witnessed write steps](#witnessed-write-steps). Done by [HF-110](../072-hf-110/plan.md): the ledger writes v2 receipts, a refusal has code 29 and its cause is recorded beside the receipt. The hashes of SC-005 are compared through rebuilt v1 receipts |
| HF-910, ledger lock and journal errors on slow storage | The [concurrency trial](#concurrency-trial), where a ledger error fails the trial, the workspace tests of SC-006 and the test run at each step of the [order of work](#order-of-work) | Recheck the trial and its timeout. Until then these can fail on a slow disk for reasons outside this story |
| HF-907, popup confirmation | No planned product path | `Cargo.lock` or a shared document may need merging, and documentation line numbers may move |
| HF-904, installed guidance for a custom home | Step 7 of the order of work: `plugins/install.sh`, the templates, the plugin guides, the hook suite's template rule and the installed-template statement of [contract compatibility](contracts/README.md#migration) | Recheck those files and the installed `SKILL.md` files. The policy path that templates name must follow the selected home |
| HF-902, one encoding for signed and stored revocation fields | DA-4, calls 5 to 7 of [revocation forwarding](#revocation-forwarding), the two revoked rows of the [shared case table](#shared-case-table) and the unchanged stored rows of FR-012 | Recheck revocation decoding, merge and precedence in core and the ledger, and every revocation fixture. A changed stored or signed form returns to specification |
| HF-903, authentication of stored revocations, which needs HF-902 | Calls 5 to 7 and 11, where recorded revocations enter the transaction | The policy path loads recorded revocations as the policy-free path does. Recheck both ledger splits. Done when HF-903 merged main `0501436`: both use the one authenticating loader ([record](../../docs/reference/revocation-authentication.md#integration-with-main-0501436)) |
| HF-909, strict SSH regression through evidence integration | DA-9, the test inventory and the coverage figures of SC-006. No planned product path | Recheck the inventory and the scheme matrix. A verifier change returns to the RA-3 recheck |
| HF-106, cryptographic dependency decision | DA-9, DA-13 and the software FIDO2 signer, the fixture digest of SC-005 and the [line links](#line-links-into-edited-files) | Recheck document statements, line numbers and links. If a verifier is replaced, recheck RA-3, RA-13, the digest and the test signer |
| HF-101, product brief | The [documentation corrections](#documentation-corrections), DA-12 and the [documentation checks](quickstart.md#4-documentation-checks), for `README.md`, `ARCHITECTURE.md`, `docs/status.md` and `docs/security-model.md` | Locate each statement again, rewrite the checks that name a moved one and merge the text. Return to design if a path changes |
| HF-201, versioned domain vocabulary bound to grants | Policy patterns under [Policy document](data-model.md#policy-document), the [ruling](data-model.md#ruling), the pattern tests of [discovery](data-model.md#discovery-foreclosure), FR-012 and the baseline of SC-005 | Recheck grant parsing, action and resource meaning and `ActionRequest`. If a profile changes what an action or resource means, or adds one to the grant or request, return to specification |
| HF-103, deterministic deadline and startup tests | The workspace tests of SC-006. `round8_eof_behind_64_notifications_aborts_tools_call_in_o1_without_burning_quota` in `handfest-mcp` depends on load | Record a failure and name HF-103. Do not change that test or repeat a gate to obtain a pass. After it merges, recheck the MCP test paths |

The task list carries the [shared case table](#shared-case-table) and its reach per surface, DA-13, DA-14 and the full guard table. It also carries the [documentation corrections](#documentation-corrections), the [unit fixtures](#existing-unit-fixtures) and DA-12: the CLI and HTTP product tasks name their fixtures, the text task names each correction, its proof runs the documentation checks, and the caller inventory assumption includes both unit test files.

## Analysis findings at 47e9542

The specification records [these findings](spec.md#analysis-findings-at-47e9542). Source product files equal those of the planning revision, so no path or line changed.

| Finding | Design | Carried by the tasks |
| --- | --- | --- |
| `sqlite-ledger-wrapper-forwarding-control` | [Policy methods](#policy-methods-of-the-sqlite-ledger), call 11 of [revocation forwarding](#revocation-forwarding), two [guard rows](quickstart.md#guard-removal) and the HF-110 row | Name both steps in T009; add call 11 to the revocation controls and both controls to T041, in `sqlite_eval.rs` |
| `forwarding-status-stale-in-spec` | Nothing: the statement is in the specification | Nothing |
| `hook-empty-variable-precedence` | The order of the hook's refusals in the [hook contract](contracts/README.md#hook) | State the order in T017; `hf108 empty variables` in T029 asserts `missing_config` for an empty policy variable with and without unpinned, and for an empty tenant variable |
| `quickstart-witnessed-revocation-name` | The [quickstart](quickstart.md#2-candidate) lists the third witnessed test | Nothing: T025 already requires all three names |

## Analysis findings at 45f7696

The specification records [these findings](spec.md#analysis-findings-at-45f7696). This run also judged the rest of the design again against the source and against SC-006, which asks that removing each new guard fail a named test. The last three rows come from that reading, not from an earlier finding. None changes a requirement, an interface or a path in [repos.yaml](repos.yaml).

| Item | Design | For the tasks to carry |
| --- | --- | --- |
| `unmet-evidence-order-unproved` | [Order of the reported requirement](#order-of-the-reported-requirement) and two [guard rows](quickstart.md#guard-removal) | Add `hf108_lowest_unmet_reported` to T007 and both controls to T041 |
| `forwarding-status-stale-in-spec` | Nothing: the statement is in the specification | Nothing |
| `checklist-analysis-status-stale` | Nothing: the statement is in the checklist | Replace the stale sentence |
| The binding cause at the lowest hop was asserted by the matrix but bound to no named test or control | `hf108_lowest_binding_hop_reported` and its guard row | Add the test to T007 and the control to T041 |
| The non-blocking policy open had no control, and a check of the path before the open would have hidden it | The [contracts](contracts/README.md#binaries) put the regular-file check on the opened file; `hf108_policy_fifo_refused` and its guard row, in the manner of the existing FIFO test in `crates/handfest-pep/src/secret.rs` | Add the test to the unit tests of `trust.rs` in T013 and the control to T041 |
| Two guard rows covered more than one guard without saying so | The tenant-pairing and overlapping-rule rows now name each control. The overlap test needs a pair of rules that differ only in requirements | Name both kinds of pair in T006 |

The answers to the five points of the `bbb4b0e` review were read again and hold. The revocation calls 1 to 7, 9 and 10 of [revocation forwarding](#revocation-forwarding) are at their stated lines in the merged source, 8 and 11 are planned, and a search of the product source found no other call toward a permit. A fixed resource ID that is dropped lists the omitted example, an unbounded read changes the counted bytes, a forbidden tenant beside a single-tenant policy is `trust_tenant_invalid`, and the reload test requires a permit that meets a requirement.

DA-1 to DA-14 were read again at `b2aa0b66da903df6249478539735665eb66ddcb8`, whose tree differs from main `77b81c1` only in this change directory, with the results in [Revision assumptions](#revision-assumptions). The 53 existing and 24 proposed manifest paths, the fixture digest and the line counts match, the documentation checks of the quickstart all fail on this tree, and no local ref names a commit for HF-110, HF-910, HF-907 or HF-904. Nothing was compiled and no Rust or hook test was run.

## Analysis findings at fb645b8

The specification records [these findings](spec.md#analysis-findings-at-fb645b8). One adds the template and installer rule to FR-014, which T024 already held. None changes an interface or a path in [repos.yaml](repos.yaml).

| Finding | Design | Carried by the tasks |
| --- | --- | --- |
| `spec-owed-status-stale` | Nothing: the statement was in the specification | Nothing |
| `discovery-empty-chain-unproved` | The empty chain in [Discovery foreclosure](data-model.md#discovery-foreclosure), its example row and a [guard row](quickstart.md#guard-removal) | `hf108_discovery_empty_chain` in T008 and its control in T041 |
| `discovery-owner-control-missing` | A guard row for the owner comparison in discovery, proved by the existing covering-rule fixture | The control in T041 |
| `installer-policy-preservation-unproved` | A guard row with one control for each state of the operator's file | The hook case `hf108 installer keeps policy` in T030 and both controls in T041 |

## First review findings

The review of `ba9aab6` returned nine low and informational findings. This plan settles the design side. The last column names what the task list carries for each item.

| Finding | Design | Carried by the tasks |
| --- | --- | --- |
| `binding-scope-unselected-hop` | [Binding on every hop](#binding-on-every-hop), five altered-result rows, guard rows for the stage, its scope and its order | Replace selected-hop checking in T004; add the matrix to T007 and the rows and exclusions to T013 and T025 to T029 |
| `disabled-witness-policy-path` | [Witness settings](#witness-settings), `hf108_disabled_witness_refusal` and its guard row | Name `Disabled`, `SyncStrict` and `BatchEvery` in T009 and T010 |
| `witness-ots-coverage-gap` | Same section; `witness.rs` in coverage and guard removal; shared stub | Name the feature and stub in T025; add `witness.rs` to T040 and T041 and `tests/common/fake_ots.rs` to the task that moves it |
| `concurrency-trial-at-most-one` | [Concurrency trial](#concurrency-trial) requires exactly one | Tighten T010 |
| `hook-unpinned-value-code` | `trust_unpinned_invalid` in the [hook contract](contracts/README.md#hook) | Assert it in T017 and T029 |
| `owner-wildcard-form-undefined` | `TrustPolicyError::OwnerWildcard` for any owner entry containing `*`, `hf108_owner_wildcard_refused` | Name it in T002 and T008 |
| `check-arm-line-ceiling` | [Check command split](#check-command-split) | Carry the split in T015 |
| `hook-missing-now-guard-shift` | Under [Hook suite](#hook-suite), the list keeps `--now` last and asserts the bounds refusal text | Carry it in T024 and T041 |
| `plan-provenance-misattribution` | The provenance paragraph under [Approach](#approach) is rewritten from the commit history | Nothing |

## Review findings at bbf8807

The specification records [these findings](spec.md#review-findings-at-bbf8807). Each was read again against the artifacts and source on `7b25ada`, whose tree differs from main `77b81c1` only in this change directory. No requirement or interface changes. The manifest gains two existing documents.

| Finding | Design | For the tasks to carry |
| --- | --- | --- |
| `hook-choice-control-unobservable` (medium, security) | [Hook trust cases](#hook-trust-cases) run against a recording stand-in that permits. The [guard table](quickstart.md#guard-removal) has one control for neither and one for both, and the empty-variable and unpinned-value controls observe the same record | Use the stand-in in the three cases of T029 and in the hook part of T033, with the positive control first. T041 removes the two choice refusals separately |
| `evidence-doc-links-outside-manifest` (low) | Both records are in [repos.yaml](repos.yaml), with [Line links into edited files](#line-links-into-edited-files), DA-12 and the [line link check](quickstart.md#5-line-links-into-edited-files). `cli_tests.rs`, `main_tests.rs`, `main.rs` and `ssh_sk_p256_cli_tests.rs` are all link targets | Add both paths to T037 and the link check to T039 |
| `binding-install-controls-missing` (info) | [Guard rows](quickstart.md#guard-removal) for the engine's policy dispatch, both proxy builders and, as T041 already removes them, the installation in `check.rs` and in the three entry files, each with a named test on `other_owner` | Name `hf108_engine_shared_cases` in T013, `hf108_check_shared_cases` in T025 and the library and binary shared-case tests in T026 to T028. T041 applies each control |
| `rule-identity-order-undefined` (info) | Rules [compare their lists as sets](data-model.md#identical-rules), so a reordered copy is `Duplicate` | T002 implements it, T008 refuses one reordered copy for each list inside `hf108_duplicate_entries_refused`, and T041 has one control for each list |

The five points of the [`bbb4b0e` review](spec.md#review-findings-at-bbb4b0e) were read once more. The revocation calls 1 to 7, 9 and 10 are at the lines of [revocation forwarding](#revocation-forwarding), 8 and 11 are planned, and a search of the product source found no other call toward a policy-bound permit. Points 2 to 5 hold in the data model, contracts and guard table as recorded above. The line counts under [House rules](#house-rules) and the line numbers under [Documentation corrections](#documentation-corrections) match. The line link check passed on the unchanged tree and failed after one line was inserted into `cli_tests.rs` in a scratch clone. Nothing was compiled and no Rust or hook test was run.

## Review findings at 49b7baf

The specification records [these findings](spec.md#review-findings-at-49b7baf). Each was read again on the delivery revision. No requirement or manifest path changes.

| Finding | Design | For the tasks to carry |
| --- | --- | --- |
| `witnessed-prewrite-validation-unproved` (medium, security) | [Witnessed write steps](#witnessed-write-steps), the [contract](contracts/README.md#library) of the witnessed policy call and [guard rows](quickstart.md#guard-removal) for the pre-write check, the sidecar requirement, the due checkpoint, its commit and the ledger that `check` passes on. The finding holds. One detail differs: under `SyncStrict` the exact replay it describes is still refused when the checkpoint is anchored, with the same variant, so each test asserts the pre-write message and the strict test adds a case in which the replay would be permitted | T009 extracts `stage_permit_checkpoint` and passes the shared hooks. T010 adds the three `hf108_strict_` and three `hf108_batch_` tests. T025 adds `hf108_check_witnessed_rollback_refused` and the sidecar line of the witnessed permit. T041 applies each control |
| `engine-builder-control-missing` (info) | A [guard row](quickstart.md#guard-removal) for `GateEngine::with_trust_policy` returning the engine unchanged | T041 applies it |
| `toolchain-availability-statement` (info) | The plan, research and quickstart now say only that nothing was compiled for the design | The task list's statement says the same |
| `planning-row-status-stale` (info) | Nothing: the specification has corrected it | Nothing |

The same reading looked for other second calls that could drop an existing input. The policy rule passes usage to the gate, and the shared case `limit_used` already fails if an empty snapshot is passed; a [guard row](quickstart.md#guard-removal) now records that control. The SQLite transaction is one function for both calls, so its schema check, receipt tip, usage load and commit have no second copy.

## Recheck on the delivery revision

Read on `98be799` and the commits after it, which change only this change directory. Nothing was compiled.

| Item | Result |
| --- | --- |
| Product source since main `77b81c1` | One line: the read-only check in `crates/handfest-ledger/src/sqlite.rs`. No hook, plugin, script or workflow changed |
| Tests since then | HF-107's guard tests and HF-908 added tests and assertions under the anchors, CLI, core and ledger test directories, and a popup timing test was corrected. One `busy_handler` call in the ledger unit tests changed its type annotation. No line link targets a changed file, and the new tests need no added setting |
| Source lines | `sqlite.rs` lines after the changed check are two lower: [calls 5 to 7 and 11](#revocation-forwarding) now read 249, 250, 252 and 206 to 214. The other source and document lines quoted here were read again and hold |
| Line counts | `sqlite.rs` 789. `main.rs` 797 with `run` at 100 and `cmd_check` at 91, `anchored.rs` 734, `gate.rs` 469, `main_tests.rs` 1991, `mcp_tests.rs` 2011 and the hook suite 1858 hold |
| Dependencies and toolchain | `serde_json` 1.0.157, `serde` 1.0.230 and `rusqlite` 0.41.1 with SQLite 3.54.1 in `Cargo.lock`; minimum Rust 1.89; `rust-toolchain.toml` and CI at 1.98.0. The design uses no changed API |
| Checks run | The thirteen statement checks and the code loop of quickstart section 4 all fail on this tree, and the line link check passes with five and twenty links. The fixture digest matches, the 55 existing manifest paths exist and the 24 proposed ones are free |

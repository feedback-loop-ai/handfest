# HF-108 verification quickstart

## Setup

This verification plan is written against delivery revision `98be79908159a39ff5a58b351b131c2d61ab1dfb`, which merges main `874c7a7547d9f02f287d8737d0e2ba544aa1bf7b` with the shipped HF-107. Run the Rust matrix on the implementation revision, which must start from a main revision containing the shipped HF-107. Use the toolchain that `rust-toolchain.toml` pins, 1.98.0 on this revision with a workspace minimum of 1.89, a local dependency cache that holds the versions of the present `Cargo.lock`, the `thumbv7em-none-eabihf` target and disposable keys, grants, ledgers and policies. Keep captures, databases and coverage output outside the delivery tree.

Nothing was compiled for this design. None of the Rust, hook or capture commands below has been run for it. Test names beginning `hf108_` and the capture script do not exist yet.

The design check needs a clean commit:

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py design 070-hf-108
```

### 1. Baseline on the unchanged parent

Do this before editing anything. Build the parent binary, then run the capture script, which is added first as an uncommitted file and changes no product source:

```bash
cargo build --locked --bin handfest
python3 -I scripts/hf108-compat-capture.py target/debug/handfest
```

The script replays the [twelve steps](../../.brokkr/state/tasks/handfest-roadmap/HF-108-COMPATIBILITY.md#reproducing-the-observed-behavior) through `check` on one disposable ledger. For each step it prints the verdict, reason, receipt hash and stored quota calls, with a fresh `handfest audit`. Extra arguments are passed to `check`. Paste the parent output into `trust_compat_tests.rs` as constants; do not generate expectations from the candidate.

Run the script only with the parent's program. The capture holds v1 hashes and must not be replaced. Since HF-110 the programs record v2 receipts, and the script refuses such a program before it prints a step.

### 2. Candidate

At each commit of the [order of work](plan.md#order-of-work), not only at the end, run the locked workspace tests and the hook suite.

The commit that adds `handfest-pep` to `handfest-cli` also updates the lockfile: run `cargo check --offline -p handfest-cli` once without `--locked`, then require that `git diff --numstat -- Cargo.lock` shows one added line and none removed. Any other difference means a dependency moved and is reviewed first.

`round8_eof_behind_64_notifications_aborts_tools_call_in_o1_without_burning_quota` in `handfest-mcp` depends on load and belongs to HF-103. If it fails, record the output and name HF-103; do not change the test or repeat the gate to obtain a pass. The gate keeps temporary test files in memory, so a passing run says nothing about slow disks; HF-910 owns that.

```bash
export CARGO_NET_OFFLINE=true
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked

cargo test --locked -p handfest-ledger --features witness-ots
cargo test --locked -p handfest-cli --features witness-ots

cargo check -p handfest-core --no-default-features --locked
cargo check -p handfest-core --no-default-features --locked --target thumbv7em-none-eabihf
cargo clippy -p handfest-core --all-targets --no-default-features --locked -- -D warnings
cargo test -p handfest-core --no-default-features --locked

bash plugins/tests/test-hooks.sh

# Compares both modes with the capture. The capture script refuses this program, which records v2.
cargo test --locked -p handfest-cli --test trust_compat_tests

cargo test --workspace --all-features --locked hf108_
hf108_cov=$(mktemp -d)
cargo +nightly llvm-cov --branch --workspace --all-features --locked \
    --json --output-path "$hf108_cov/coverage.json"
```

The focused run must list the expected `hf108_` tests in each target; zero tests is missing evidence. The witnessed `check` tests exist only in a `witness-ots` build on Unix, and `ci.yml` enables no such feature, so the `-p handfest-cli --features witness-ots` run must list `hf108_check_witnessed_permit`, `hf108_check_witnessed_refusal`, `hf108_check_witnessed_forwards_revocations` and `hf108_check_witnessed_rollback_refused`. They put the disposable `ots` stub of `tests/common/fake_ots.rs` on `PATH`; no real `ots` client or calendar is used. The ledger's [witnessed write tests](plan.md#witnessed-write-steps) use their own recording witness and need no feature.

### 3. Operator walkthrough

With a disposable grant issued by a key you control, write a policy naming that key:

```json
{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[
  {"resource_kind":"repo","resource_pattern":"acme/app","actions":["git.pr.merge"],
   "owners":["ed25519:<hex of the issuer key>"],"require":[]}]}
```

Run `handfest check` with `--trust-policy`, then with another owner key, then with `"require":[{"evidence":"user_presence","hop":"root"}]` on the Ed25519 grant, then with neither option.

### 4. Documentation checks

Run from the repository root on the candidate. Each command fails on the delivery revision and must exit 0 after the [documentation corrections](plan.md#documentation-corrections). They detect stale statements only; read the rewritten text for accuracy.

```bash
! grep -qF 'multi-tenant root allowlists and minimum' docs/security-model.md
grep -qF -e '--unpinned' docs/security-model.md
grep -qE '^ *CLI --> PEP$' ARCHITECTURE.md
grep -F 'Filters `tools/list` candidates' ARCHITECTURE.md | grep -qi 'trust policy'
grep -F 'command-specific structured JSON errors' docs/reference/cli.md | grep -qF trust_config_failed
(for code in trust_choice_missing trust_choice_conflict trust_tenant_forbidden \
    trust_tenant_invalid trust_policy_unreadable trust_policy_too_large \
    trust_policy_version trust_policy_invalid trust_tenant_required; do
  test "$(grep -E '"error":"(startup_failed|exec_error)","code":"' docs/reference/cli.md \
    | grep -cF "$code")" -eq 3 || { echo "missing $code"; exit 1; }
done)
grep -F 'CORE["handfest-core' ARCHITECTURE.md | grep -qi 'trust policy'
grep -F 'Ledger->>Core:' docs/security-model.md | grep -qi 'trust policy'
grep -F 'Pure gate & cascading revocations' ARCHITECTURE.md | grep -qi 'trust policy'
grep -F '**`SqliteLedger` (exclusive transactions):**' ARCHITECTURE.md | grep -qi 'trust policy'
grep -F '**`GateEngine<C, L>`:**' ARCHITECTURE.md | grep -qi 'trust policy'
grep -qi 'trust policy' docs/reference/decision-receipts.md
grep -qi 'trust policy' docs/reference/verified-evidence.md
test "$(grep -cE -- '--unpinned|--trust-policy' docs/guides/folder.md)" -ge 3
```

### 5. Line links into edited files

Two evidence records link to line numbers that this change moves. Run this on the final candidate after [moving the links](plan.md#line-links-into-edited-files), with `HF108_PARENT` set to the parent commit of the delivery. It is not one of the checks of section 4: it passes on the unchanged parent.

```bash
python3 -I - <<'PY'
import os, re, subprocess

link = re.compile(r"\]\(\.\./\.\./(crates/handfest-cli/[^)#]+)#L(\d+)\)")
docs = ("docs/reference/p256-conformance.md",
        "docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md")


def parent(path):
    spec = os.environ["HF108_PARENT"] + ":" + path
    return subprocess.check_output(["git", "show", spec], text=True, encoding="utf-8")


def here(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def target(read, path, number):
    lines = read(path).split("\n")
    return lines[int(number) - 1] if int(number) <= len(lines) else None


bad = 0
for doc in docs:
    before, after = link.findall(parent(doc)), link.findall(here(doc))
    print(doc, len(before), "links")
    if not before or len(before) != len(after):
        print("  link count changed", len(before), len(after))
        bad += 1
        continue
    for (old, n), (new, m) in zip(before, after):
        if target(parent, old, n) != target(here, new, m):
            print(f"  {old}#L{n} -> {new}#L{m}")
            bad += 1
raise SystemExit(1 if bad else 0)
PY
```

It prints each link whose target text differs. A link is listed legitimately only when this change edits that very line; name each such link in the run record.

## Expected results

| Run | Expected |
| --- | --- |
| Baseline, `--unpinned` and compatible policy | Permits at steps 8 and 10, ten denials, the same reasons and calls used. Each captured hash equals that of the v1 receipt rebuilt from the recorded decision, and the two modes record the same v2 receipts. `trust_compat_tests` makes the comparison; the capture script refuses the candidate |
| Any one requirement added to the compatible policy | Steps 8 and 10 deny with `unmet_evidence hop=0`; calls used stays 0. Step 11 then also denies for evidence, because no quota was consumed, so its reason differs from the baseline |
| Walkthrough | Permit; `untrusted_owner_root`; `unmet_evidence … requirement=user_presence`; `trust_choice_missing` with no ledger change |
| Candidate commands | All exit 0 |
| Documentation checks | Every command exits 0; the code loop names the first missing code |
| Line link check | Five and twenty links, as on the delivery revision; exit 0, or only links whose own target line this change edits |
| Coverage | Every changed decision line and branch hit, reported per file for `trust.rs`, `trust/decode.rs`, `gate.rs`, both ledger paths, `engine.rs`, `pep/src/trust.rs`, `check.rs`, `witness.rs`, both `proxy.rs` files and the binary `main.rs` files. Hook branches are traced to named cases, not measured by llvm-cov |

### Guard removal

Apply each change in a temporary copy, require the named test to fail by assertion, restore, require it to pass. Every binary revocation control runs with a policy that admits the chain and first asserts that the ledger holds no revocation, so the only effect of the change is a permit. If one helper in `witness.rs` serves both witness modes, the two `check` revocation controls are one change that must fail both tests; the set that `check.rs` passes to that helper is a further control. A compile error proves nothing. A row with several guards is one control per guard. If a type makes a guard impossible to remove, record that with the source line instead of a failure.

| Removed or weakened guard | Failing test |
| --- | --- |
| Require a choice | `hf108_neither_choice_refused` |
| Refuse both choices | `hf108_both_choices_refused` |
| Tenant pairing, one control each for a multi-tenant policy without a tenant, a single-tenant policy with one and a tenant beside the unpinned option | `hf108_tenant_pairing_refused` |
| Unknown or duplicate field | `hf108_unknown_and_duplicate_fields_refused` |
| Schema version | `hf108_unknown_schema_refused` |
| Size limit and regular-file check | `hf108_policy_load_bounds` |
| Policy file opened without blocking, opened blocking instead (Unix) | `hf108_policy_fifo_refused`, which loads a FIFO with no writer on its own thread and requires `trust_policy_unreadable` within a bounded wait |
| Bounded read in the loader, replaced by reading to the end | `hf108_policy_read_bound`, which counts the bytes taken from an endless reader that fails past one byte over the limit |
| Empty rules, actions or owners | `hf108_empty_sets_refused` |
| No applicable rule refuses | `hf108_uncovered_refused` |
| Tenant filter | `hf108_other_tenant_rules_ignored` |
| Resource-kind filter of a rule | `hf108_rule_kind_filter`, on `uncovered_kind` |
| Resource-pattern filter of a rule | `hf108_rule_pattern_filter`, on `uncovered_resource` |
| Action filter of a rule | `hf108_rule_action_filter`, on `uncovered_action` |
| Resource-kind filter in discovery | `hf108_discovery_kind_filter`, on both kind examples of the data model |
| Tenant filter in discovery | `hf108_discovery_tenant_filter`, on both tenant examples of the data model |
| Action filter in discovery | `hf108_discovery_action_filter`, on both action examples of the data model |
| Fixed resource ID used in discovery | `hf108_discovery_static_resource`, on both fixed ID examples |
| Requirements applied in discovery | `hf108_discovery_unmet_evidence`, on both requirement examples |
| Binding checked in discovery | `hf108_discovery_binding_failure`, on both binding examples |
| Grant patterns of another kind ignored in discovery | `hf108_discovery_grant_kind`, on both grant-kind examples |
| Owner compared at the root | `hf108_later_hop_owner_refused` |
| Every overlapping rule consulted, one control each for the owner sets and the requirement sets | `hf108_overlap_order_independent`, on two overlapping rules that differ only in owners and, separately, only in requirements, in both orders |
| Each selector `root`, `leaf`, `every` | `hf108_selector_matrix` |
| Only satisfied passes | `hf108_claimed_and_absent_refused` |
| Binding stage, removed so that a failure on a selected hop reads as unmet | `hf108_misbound_evidence_refused` |
| Binding checked on every hop, narrowed to selected hops | `hf108_unselected_hop_binding_refused` |
| Binding reported before unmet evidence, moved into the requirement loop | `hf108_binding_precedes_unmet` |
| Binding pass asks hops from root to leaf, reversed | `hf108_lowest_binding_hop_reported`, on a three-grant chain with hops 1 and 2 altered, which must report hop 1 |
| Requirements asked in sorted order, replaced by document order: rules as they appear, requirements as written | `hf108_lowest_unmet_reported`, on the [ordering cases](plan.md#order-of-the-reported-requirement) |
| Sorted key of hop index then requirement, replaced by requirement then hop index | `hf108_lowest_unmet_reported`, on its case with `user_verification` at `root` and `user_presence` at `leaf` |
| Owner entry containing `*` refused | `hf108_owner_wildcard_refused` |
| Existing denial returned first | `hf108_existing_denial_unchanged` |
| Ruling inside the transaction, no charge | `hf108_refusal_uncharged_atomic` |
| Witnessed path applies the policy, one control each for `SyncStrict` and `BatchEvery` | `hf108_witnessed_refusal` |
| Disabled witness delegates to the policy method, replaced by the policy-free method | `hf108_disabled_witness_refusal` |
| [Pre-write check](plan.md#witnessed-write-steps) of the witnessed policy call: its hook loads and resolves the sidecar but skips the match and tail checks | `hf108_strict_rollback_refused` and `hf108_batch_rollback_refused` |
| Sidecar requirement of that hook: a missing or empty sidecar is read as no records, with the other checks kept | `hf108_strict_sidecar_required` and `hf108_batch_sidecar_required` |
| Due checkpoint on the witnessed policy call: its pre-commit hook stages nothing | `hf108_strict_checkpoint_due` and `hf108_batch_checkpoint_due` |
| Commit of the staged checkpoint on that call: the staged write is dropped instead | `hf108_strict_checkpoint_due` and `hf108_batch_checkpoint_due` |
| `check --witness ots` hands its helper the witnessed ledger, replaced by the bare `SqliteLedger` | `hf108_check_witnessed_permit` and `hf108_check_witnessed_rollback_refused`, run with `--features witness-ots` |
| `check --witness ots` applies the binding, replaced by the policy-free call | `hf108_check_witnessed_refusal`, run with `--features witness-ots` |
| Policy dispatch in `GateEngine::authorize_at_ruled`, replaced by the policy-free ledger call | `hf108_engine_shared_cases`, on `other_owner` |
| Binding installed by `GateEngine::with_trust_policy`, replaced by returning the engine unchanged | `hf108_engine_shared_cases`, on `other_owner` |
| Usage given by the policy transaction to the rule and by the rule to the gate, one control each for replacing it with an empty snapshot | `hf108_engine_shared_cases`, on `limit_used` |
| Binding installed by `McpProxy::with_trust_policy`, discarded | `hf108_mcp_shared_cases`, on `other_owner` through the library proxy |
| Binding installed by `HttpProxy::with_trust_policy`, discarded | `hf108_http_shared_cases`, on `other_owner` through the library proxy |
| Binding installed by `check.rs` for `check` without a witness, removed | `hf108_check_shared_cases`, on `other_owner` |
| Binding installed by each of the MCP, exec and HTTP entry files, removed, one control each | `hf108_mcp_binary_shared_cases`, `hf108_exec_binary_shared_cases` and `hf108_http_binary_shared_cases`, on `other_owner` |
| Binding kept across reload | `hf108_reload_keeps_policy`, which requires both an untrusted denial and a permit that meets an evidence requirement after a file reload |
| Actor mismatch before the policy | `hf108_wrong_actor_pre_gate` |
| Discovery omits only certain refusals: treat a refusing rule that covers neither pattern as covering | `hf108_discovery_foreclosure` |
| Refusing rule covering an admitting rule's pattern | `hf108_discovery_covering_rule` |
| Refusing rule covering the grant's pattern | `hf108_discovery_covered_grant` |
| Admitting rule with no resource in common with the grant | `hf108_discovery_disjoint_grant` |
| Foreclosure consulted by `tools/list` | `hf108_discovery_omits_tool` |
| Owner compared at the root in discovery, separately from the ruling | `hf108_discovery_covering_rule`: without the comparison the refusing rule admits and the tool is listed |
| Empty chain foreclosed, replaced by not foreclosed | `hf108_discovery_empty_chain`, with a resource from arguments and with a fixed resource ID |
| Fixed resource ID passed to foreclosure by `tools/list`, replaced by none | `hf108_discovery_omits_fixed_tool`, on one omitted and one listed tool with a fixed ID |
| Revocations passed by the rule into the existing gate (call 8), replaced by an empty snapshot | `hf108_rule_forwards_revocations`, on `revoked_static`, in `trust_gate_tests.rs` |
| Revocations passed by the engine's policy call, replaced by an empty snapshot | `hf108_engine_forwards_revocations`, on `revoked_static` |
| Set kept by `GateEngine::with_revocations` (call 10), discarded | `hf108_engine_forwards_revocations`, on `revoked_static` |
| Set passed on by `McpProxy::with_revocations`, replaced by an empty snapshot | `hf108_mcp_forwards_revocations`, on `revoked_static` through the library proxy |
| Set passed by the MCP entry file to the proxy, replaced by an empty snapshot | `hf108_mcp_binary_forwards_revocations`, on `revoked_static` with `--revocation` |
| Set passed by the exec entry file to the engine, replaced by an empty snapshot | `hf108_exec_binary_forwards_revocations`, on `revoked_static` with `--revocation` |
| Set passed on by `HttpProxy::with_revocations`, replaced by an empty snapshot | `hf108_http_forwards_revocations`, on `revoked_static` through the library proxy |
| Set passed by the HTTP entry file to the proxy, replaced by an empty snapshot | `hf108_http_binary_forwards_revocations`, on `revoked_static` with `--revocation` |
| Revocations passed by the pinned `check` call, replaced by an empty snapshot | `hf108_check_forwards_revocations`, on `revoked_static` |
| Revocations passed by the pinned `check --witness ots` call, replaced by an empty snapshot | `hf108_check_witnessed_forwards_revocations`, on `revoked_static`, run with `--features witness-ots` |
| Revocations passed by the witnessed ledger, one control each for the `Disabled` return and the atomic return | `hf108_witness_forwards_revocations`, on `revoked_static` in every witness setting |
| Recorded revocations loaded in the policy transaction, replaced by the supplied ones alone | `hf108_ledger_revocation_refused`, on `revoked_ledger` in every witness setting |
| Supplied revocations merged with the recorded ones in the policy transaction (call 6), merge removed | `hf108_ledger_static_revocation_refused`, on `revoked_static` in every witness setting |
| Merged set passed from the policy transaction to the rule (call 7), replaced by an empty snapshot | `hf108_ledger_revocation_refused` and `hf108_ledger_static_revocation_refused` |
| Supplied set passed by `SqliteLedger`'s non-atomic policy method to its atomic one (call 11), replaced by an empty snapshot | `hf108_ledger_static_revocation_refused`, on `revoked_static` on the direct path |
| Supplied set passed by the atomic policy method into the shared transaction (call 11), replaced by an empty snapshot | `hf108_ledger_static_revocation_refused`, on `revoked_static` on the direct path |
| Strict UTF-8, replaced by lossy decoding | `hf108_non_utf8_refused` |
| Tenancy declaration mandatory | `hf108_tenancy_declaration_mandatory` |
| Rule tenant required in `multi` and forbidden in `single` | `hf108_rule_tenant_declaration_refused` |
| Tenant character set and length, in a rule and in the flag | `hf108_tenant_characters_refused` for the rule, `hf108_tenant_flag_characters_refused` for the flag |
| `require` mandatory, replaced by an empty default | `hf108_require_field_mandatory` |
| `evidence` and `hop` mandatory, one control each with a default | `hf108_requirement_fields_mandatory` |
| Duplicate rule, action, owner and requirement, one control each | `hf108_duplicate_entries_refused` |
| [Rule lists compared as sets](data-model.md#identical-rules), compared in written order instead, one control each for `actions`, `owners` and `require` | `hf108_duplicate_entries_refused`, on a copy that reorders only that list |
| Invalid pattern, action, owner, evidence and hop values | `hf108_invalid_values_refused` |
| Flags resolved before the ledger opens, one control per binary with resolution moved below the open | `hf108_refusal_precedes_ledger` in the CLI, MCP, exec and HTTP trust tests |
| Hook refuses a set but empty policy or tenant variable | hook case `hf108 empty variables`, which requires no record from the [stand-in](plan.md#hook-trust-cases) |
| Hook refuses a `HANDFEST_UNPINNED` value other than `1`, `0` or empty, with `trust_unpinned_invalid`, with and without a policy | hook case `hf108 unpinned value`: with a policy the stand-in records a call, without one the code is not `trust_unpinned_invalid` |
| Hook recognizes `trust_config_failed` and its codes | hook case `hf108 startup codes` |
| Hook refuses neither choice itself | hook case `hf108 hook choice`: the permitting [stand-in](plan.md#hook-trust-cases) records a call and the hook exits 0 |
| Hook refuses both choices itself | hook case `hf108 hook choice`: the permitting stand-in records a call and the hook exits 0 |
| Hook forwards the tenant, dropped and then sent under another flag name | `hf108_hook_shared_cases`, on `permit_two_tenants` and `other_tenant_owner` |
| Hook forwards the policy, replaced by `--unpinned` | `hf108_hook_shared_cases`, on `other_owner` |
| Template rule requires a policy flag | hook suite self-test `missing-trust-policy` |
| Existing `start_idx < len(proxy_args)` bounds assert in `consume_separate_flag_values` | hook suite self-test `missing-now-value`. Without the assert the suite ends in `IndexError` instead of the required refusal text; that is the expected failure of this control |
| Templates name a policy | `assert_mcp_args_safe` on the shipped templates, and hook case `hf108 template flags` on the installed copies |
| Installer leaves the operator's policy file alone, one control each for creating an absent file and for overwriting an existing one | hook case `hf108 installer keeps policy` |

# HF-108 contracts

## Interface

### Binaries

`handfest check`, `handfest-mcp`, `handfest-exec` and `handfest-http` gain:

| Flag | Meaning |
| --- | --- |
| `--trust-policy <PATH>` | Regular file holding a `handfest.trust-policy/v1` document |
| `--tenant <ID>` | Tenant for a multi-tenant policy |
| `--unpinned` | Run with no owner binding and no evidence requirement |

Exactly one of `--trust-policy` and `--unpinned` is required. The flags are optional to the argument parser so that the refusal is typed. `handfest verify`, `audit` and `revoke` do not accept them.

Resolution happens before any ledger open, listener, upstream start or credential load, in this order:

| Condition | Code |
| --- | --- |
| neither choice | `trust_choice_missing` |
| both | `trust_choice_conflict` |
| tenant with `--unpinned` | `trust_tenant_forbidden` |
| tenant outside the allowed characters | `trust_tenant_invalid` |
| file missing, unreadable or not a regular file | `trust_policy_unreadable` |
| over 1 MiB | `trust_policy_too_large` |
| unknown `schema` | `trust_policy_version` |
| any other document fault | `trust_policy_invalid` |
| multi-tenant policy without a tenant | `trust_tenant_required` |
| single-tenant policy with a tenant | `trust_tenant_forbidden` |

A code groups related faults. `TrustConfigError` keeps the exact `TrustPolicyError` as its source and `message` is that variant's text, so each fault in the [data model](../data-model.md#policy-document) stays distinct. The last two rows are found after the document loads, so a tenant with forbidden characters beside a single-tenant policy is `trust_tenant_invalid`. With `--unpinned` any tenant is `trust_tenant_forbidden`, whatever its characters. The first two messages name both choices. The file is opened without blocking, using the existing `UNIX_O_NONBLOCK` flag, and read to at most one byte past the limit. The regular-file check is made on the opened file, with no check of the path before the open, so a FIFO reaches the open and the flag is what keeps it from stalling the start.

Each surface keeps its error envelope, on `stderr` with exit 1:

| Surface | Line |
| --- | --- |
| `handfest check` | `{"error":"trust_config_failed","code":…,"message":…}` |
| `handfest-mcp`, `handfest-http` | `{"error":"startup_failed","code":…,"message":…}` |
| `handfest-exec` | `{"error":"exec_error","code":…,"message":…}` |

Decision outputs keep their present shapes. A policy refusal appears as the existing `reason` field of the `check` JSON, MCP `-32001` data, exec `handfest_denied` line and HTTP 403 body.

### Hook

| Variable | Meaning |
| --- | --- |
| `HANDFEST_TRUST_POLICY` | Forwarded as `--trust-policy` |
| `HANDFEST_TENANT` | Forwarded as `--tenant` |
| `HANDFEST_UNPINNED` | `1` forwards `--unpinned`; unset, empty or `0` does not; any other value, including one that is not UTF-8, blocks with `trust_unpinned_invalid` |

The hook makes its trust checks in this order, all before the `handfest check` call, and the first failure wins:

1. An unrecognized unpinned value blocks with `trust_unpinned_invalid`, with or without a policy.
2. A set but empty policy or tenant variable blocks with `missing_config`, with or without the unpinned setting.
3. Not exactly one of policy and unpinned blocks with the same two choice codes, naming the variables.

It recognizes `trust_config_failed` with the codes above and reports that code. Every failure exits 2.

### Cause grammar

```text
trust-policy <sha256:hex> [tenant="<id>"] cause=no_applicable_rule
trust-policy <sha256:hex> [tenant="<id>"] cause=untrusted_owner_root
trust-policy <sha256:hex> [tenant="<id>"] cause=unmet_evidence hop=<n> requirement=<name>
trust-policy <sha256:hex> [tenant="<id>"] cause=evidence_binding hop=<n> error="<binding error>"
```

`tenant` appears only for a multi-tenant binding. The hop of a binding failure is the lowest one that has one and need not be selected by any requirement, so the line names no requirement. `<binding error>` is the fixed `Display` text of `EvidenceBindingError`; inspection can return only the inconsistent act, signer and proof variants, none of which carries input. No action, resource, actor or header text enters the line. A v2 receipt frames its action and resource as raw text, so whoever displays them escapes them. The cause line still holds no caller text. No existing denial reason begins with `trust-policy `.

### Library

```rust
// handfest_core::trust
TrustPolicy::from_json_bytes(&[u8]) -> Result<TrustPolicy, TrustPolicyError>
TrustPolicy::id(&self) -> TrustPolicyId
TrustPolicy::bind(self, Option<TenantId>) -> Result<TrustBinding, TrustPolicyError>
TenantId::parse(&str) -> Result<TenantId, TrustPolicyError>
TrustBinding::authorize(&self, GateInputs<'_>) -> TrustRuling
TrustBinding::forecloses(&self, &[VerifiedMandate], action, resource_kind, Option<&str>) -> bool

// handfest_ledger: SqliteLedger implements both traits; AnchoredLedger implements TrustPolicyLedger
trait TrustPolicyLedger: ReceiptLedger {
    fn evaluate_and_record_with_trust(&mut self, AtomicEvalRequest<'_>, &TrustBinding)
        -> Result<TrustRuling, LedgerError>;
}
trait TransactionalTrustPolicyLedger: TransactionalLedger + TrustPolicyLedger {
    // the existing pre-insert and pre-commit hooks, returning (TrustRuling, G)
    fn evaluate_and_record_atomic_with_trust(..);
}

// handfest_pep
GateEngine::with_trust_policy(self, TrustBinding) -> Self        // where L: TrustPolicyLedger
GateEngine::authorize_at_ruled(&mut self, request, facts, now)
    -> Result<(GateDecision, Option<TrustDenial>), PepError>
GateEngine::trust_forecloses(&self, action, resource_kind, Option<&str>) -> bool
resolve_trust_mode(&TrustFlags) -> Result<TrustMode, TrustConfigError>

// handfest_mcp and handfest_http
McpProxy::with_trust_policy(self, TrustBinding) -> Self
HttpProxy::with_trust_policy(self, TrustBinding) -> Self
```

`AnchoredLedger` applies the binding in every `WitnessPolicy`, `Disabled` included. Under `SyncStrict` and `BatchEvery` its policy call makes every check and write that the policy-free call makes. Before the insert, and whatever the policy would rule, a ledger behind or unlike its checkpoints and a required but missing or empty sidecar are `LedgerError::Integrity`, with no receipt, charge or checkpoint. A permit writes a checkpoint when one is due. Every `TrustPolicyLedger` implementation must rule through `TrustBinding::authorize` with revocations, usage and tip read inside the same atomic write, charge only on permit and fail closed. `authorize` and `authorize_at` on a configured engine apply the binding. A caller that writes through `ledger_mut` with the policy-free ledger methods makes a policy-free decision; the rustdoc says so.

A trusted embedding server serving several tenants holds one binding per tenant and chooses from its own authenticated context.

`TrustRuling::receipt` is the `ReceiptV2` that the ledger writes since HF-110. `authorize_v2`, `authorize_v2_with_revocations` and `build_denial_receipt_v2` take no policy. The v2 refusal table has code 29, `TrustPolicy`, for a refusal by a policy; it does not name the cause.

## Compatibility

| Item | Effect |
| --- | --- |
| Grants, revocations, KeyIds, mandate IDs, v1 receipt bytes | Unchanged |
| v2 receipt bytes, checkpoint bytes, schema, rows | The v2 receipt layout stands and its code table gains 29. The schema, rows and checkpoint bytes of a v2 ledger are those of [HF-110](../../072-hf-110/contracts/README.md) |
| v2 receipt evaluators and builder | They still take no policy. Since HF-110 the ledger and every surface that records a decision use them |
| Existing public functions, traits, structs and enum variants | Unchanged signatures and behavior |
| `handfest check`, the three enforcement points, the hook | **Breaking:** an invocation without a choice now refuses |
| Exit codes and decision JSON | Unchanged |
| Crate graph | `handfest-cli` depends on `handfest-pep` |
| Old ledgers | Since HF-110 a v1 ledger can be audited and takes no write until its transition. An earlier program refuses a transitioned or new ledger, with or without policy denials |

### Migration

Add one setting to each existing invocation: `--unpinned` (or `HANDFEST_UNPINNED=1`) to keep the old ruling, or a policy. A single-tenant policy that keeps the old decisions lists the existing grant issuer as owner of each resource and action it covers, with `"require": []`; anything it does not cover is then denied. Update the hook script and the binary together. Installed harness templates are copies and are not rewritten in place.

### Rollback

A previous binary rejects the new flags, so a rollback removes them with the downgrade. A pinned deployment loses owner and evidence checks by downgrading. There is no downgrade of a ledger: since HF-110 an earlier program refuses a transitioned or new one. A policy edit needs a process restart; the hook picks it up on its next call.

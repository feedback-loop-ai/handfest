# HF-108 data model

## State and constraints

HF-108 itself persists nothing new. With [HF-110](../072-hf-110/data-model.md) a policy denial is a v2 `Deny` receipt with code 29, `TrustPolicy`. The ledger records its reason text, which has the grammar in [contracts](contracts/README.md#cause-grammar), beside the receipt.

### Policy document

```json
{
  "schema": "handfest.trust-policy/v1",
  "tenancy": "multi",
  "rules": [
    {
      "tenant": "acme",
      "resource_kind": "repo",
      "resource_pattern": "acme/app",
      "actions": ["git.pr.merge"],
      "owners": ["ed25519:<64-hex>"],
      "require": [{ "evidence": "user_presence", "hop": "root" }]
    }
  ]
}
```

| Field | Constraint | Refusal |
| --- | --- | --- |
| document | at most 1,048,576 bytes, UTF-8, JSON without duplicate keys at any depth | `TooLarge`, `NotUtf8`, `Json` |
| `schema` | exactly `handfest.trust-policy/v1` | `UnsupportedSchema`, or `MissingField` |
| `tenancy` | required, `single` or `multi` | `MissingField`, `InvalidValue` |
| any object | no field outside those shown | `UnknownField` |
| any field shown | present with the stated JSON type; `tenant` as below | `MissingField`, `InvalidValue` |
| `rules` | at least one; no two [identical](#identical-rules) | `NoRules`, `Duplicate` |
| `tenant` | required in `multi`, forbidden in `single`; `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` | `RuleTenantMissing`, `RuleTenantForbidden`, `InvalidTenant` |
| `resource_kind`, `resource_pattern` | a valid `ResourceSel` | `InvalidValue` |
| `actions` | at least one `ActionPat`, no repeats | `NoActions`, `InvalidValue`, `Duplicate` |
| `owners` | at least one `KeyId`, no repeats, no entry containing `*` | `NoOwners`, `OwnerWildcard`, `InvalidValue`, `Duplicate` |
| `require` | array, possibly empty, no repeated pair | `MissingField`, `Duplicate` |
| `evidence` | `identity`, `human_signature`, `qualified_human_signature`, `organizational_seal`, `user_presence`, `user_verification` | `InvalidValue` |
| `hop` | `root`, `leaf`, `every` | `InvalidValue` |

Binding a policy to a tenant choice refuses with `TenantRequired` or `TenantForbidden`, and `TenantId::parse` with `InvalidTenant`. An owner key with a scheme no verifier knows is accepted and never matches. The `*` check comes before `KeyId::parse`, which accepts `ed25519:*`, so that entry, `ed25519:ab*` and a bare `*` are all `OwnerWildcard`. A test ties the six names to `EvidenceRequirement`'s `Display`.

#### Identical rules

Two rules are identical when tenant, resource kind and resource pattern are equal and each of `actions`, `owners` and `require` holds the same entries, in any order. A copy that only reorders a list is therefore `Duplicate`, as an exact copy is. Values compare as parsed, never by what a pattern matches, so `*` and `**` are different patterns. No list holds a repeat by the time rules are compared, so equal length and containment decide, and no ordering is needed on `ActionPat`. No ruling depends on this: by FR-003 an accepted copy would add no owner and no requirement.

### Transient types

| Type | Holds | Invariant |
| --- | --- | --- |
| `TrustPolicy` | rules, tenancy, `TrustPolicyId` | Exists only after full validation of one byte string. No public field or other constructor |
| `TrustPolicyId` | 32 bytes, shown as `sha256:<hex>` | SHA-256 of those bytes |
| `TenantId` | validated text | No wildcard character |
| `TrustBinding` | policy and optional tenant | Tenant present exactly when the policy is multi-tenant |
| `TrustDenial` | identity, optional tenant, `TrustCause` | `Display` is the recorded reason |
| `TrustCause` | `NoApplicableRule`, `UntrustedOwnerRoot`, `UnmetEvidence { hop, requirement }`, `EvidenceBinding { hop, source }` | Closed set |
| `TrustRuling` | verdict, receipt, optional `TrustDenial` | A denial is present exactly when the policy refused |
| `GateInputs` | the seven existing gate arguments | Borrowed only |
| `TrustMode` (pep) | `Unpinned` or `Pinned(TrustBinding)` | Comes only from `resolve_trust_mode` |
| engine installation | binding plus the ledger's policy entry point | Set once at construction, kept across chain replacement |

### Ruling

1. Run the existing gate. A denial is returned as it is.
2. Select the rules whose tenant equals the binding's tenant (absent equals absent), whose resource kind and pattern match and whose actions match. None gives `NoApplicableRule`. `ResourceSel::matches` compares the ID pattern alone, so the kind is compared separately, as the existing gate does in `gate/evaluation.rs`. One private helper compares tenant, kind and action for both the ruling and discovery.
3. If the root signer key is missing from any selected owner set, give `UntrustedOwnerRoot`.
4. For every hop from 0 to the leaf, whether or not a requirement selects it and also when every `require` is empty, inspect its attached evidence. The first error gives `EvidenceBinding` for that hop. A grant with no attachment gives no error.
5. Unite the selected requirements into a sorted set of `(hop index, requirement)`. `root` is 0, `leaf` is the last index, `every` is all of them.
6. Ask each pair in order. The first answer that is not `Ok(Satisfied)` gives `UnmetEvidence`.
7. Otherwise return the gate's permit and receipt.

The order of the sorted set is the reported order: hop index first, then the declaration order of the requirement, which is the order under Terms. Neither the order of the rules nor the order of a `require` list shows in a cause or a receipt hash.

Stage 4 finishes before stage 6 starts, so a binding failure on any hop is reported ahead of unmet evidence on a lower one. The check in stage 4 is one private helper over the public `VerifiedMandate::inspect` with a fixed category; the status is discarded.

A refusal builds its receipt from the gate's chain IDs, the raw request, the same time and previous hash, through the gate's private builder. The one evaluation seals one receipt: for a refusal that is the denial, with the gate's evidence, and no permit receipt is built first.

### Discovery foreclosure

Used only by MCP `tools/list`. With a static resource ID, apply steps 2 to 6. With a resource ID taken from arguments, take the rules that match tenant, kind and action under any pattern. Apply steps 3 to 6 to each alone, which splits them into admitting and refusing rules. For each `ON` pattern `p` of that kind in the leaf grant and each admitting rule with pattern `q`, the pair is dead when one of these holds:

- no string matches both `p` and `q`
- some refusing rule's pattern subsumes `p`
- some refusing rule's pattern subsumes `q`

A chain with a binding failure therefore has no admitting rule. Foreclose when every pair is dead, which includes having no admitting rule or no such `ON` pattern. An empty chain forecloses before any rule is read, for a fixed resource ID and for one from arguments. The engine refuses to start with an empty chain, so only a direct caller of the core library can pass one.

An omitted tool can never be permitted. A permitted resource must match some `p`, because every hop's `ON` is checked, and at least one rule, none of which refuses. So it matches some admitting `q`, and no refusing pattern matches it, which makes that pair live. The converse is not claimed. If only several refusing patterns together cover a pair, the tool stays listed and its calls are refused, as FR-011 allows.

Subsumption uses the existing `ResourceSel::subsumes`. The overlap test is a new private function in `trust.rs` for `*`-only patterns: it walks both patterns together, and a `*` in either may match any run of bytes. It compares bytes, needs memory linear in the shorter pattern and reads only the operator's policy and the signed grant.

| Example, chain rooted in Bob, resource from arguments | Result |
| --- | --- |
| Rule `*` owned by Alice, rule `acme/app` owned by Bob | Omitted, the refusing rule covers the admitting one |
| Rule `acme/*` owned by Alice, rule `acme/app` owned by Bob, grant `ON */app` | Omitted, only because the refusing rule covers the admitting one |
| Rule `acme/*` owned by Alice, rule `*` owned by Bob, grant `ON acme/app` | Omitted, the refusing rule covers the grant |
| Rule `other/*` owned by Bob, grant `ON acme/*` | Omitted, no common resource |
| Rule `acme/*` owned by Alice, rule `*` owned by Bob, grant `ON *` | Listed, `other/x` is permitted |
| Rule `acme/*` owned by Bob, grant `ON */app` | Listed, `acme/app` is permitted |
| Rule `*` of kind `repo` owned by Bob, grant `ON` `*` of kind `board`, tool mapped to `board` | Omitted, no rule of that kind |
| Rule `*` of kind `repo` owned by Alice, rule `*` of kind `board` owned by Bob, grant `ON` `*` of kind `board`, tool mapped to `board` | Listed, the refusing rule is of another kind |
| Tenant `acme` chosen, rule `*` of tenant `globex` owned by Bob | Omitted, no rule of that tenant |
| Tenant `acme` chosen, rule `*` of tenant `globex` owned by Alice, rule `*` of tenant `acme` owned by Bob | Listed, the refusing rule is of another tenant |
| Rule `*` for another action owned by Bob | Omitted, no rule for that action |
| Rule `*` for another action owned by Alice, rule `*` for the mapped action owned by Bob | Listed, the refusing rule is for another action |
| Rule `acme/*` owned by Bob, fixed resource ID `other/x`, grant `ON *` | Omitted, no rule covers the fixed ID |
| Rule `acme/*` owned by Bob, fixed resource ID `acme/x`, grant `ON *` | Listed, the rule covers the fixed ID |
| Rule `*` owned by Bob with a requirement the chain does not meet | Omitted, unmet evidence |
| Rule `*` owned by Bob with a requirement the chain meets | Listed |
| Rule `*` owned by Bob with no requirement, one hop altered after verification | Omitted, binding failure |
| Rule `*` owned by Bob with no requirement, the same chain unaltered | Listed |
| Rule `acme/*` of kind `repo` owned by Bob, grant `ON` `other/*` of kind `repo` and `acme/*` of kind `board`, tool mapped to `repo` | Omitted, the grant pattern of the other kind does not count |
| Rule `acme/*` of kind `repo` owned by Bob, grant `ON` `acme/*` of kind `repo` and `other/*` of kind `board`, tool mapped to `repo` | Listed |
| Rule `*` owned by Bob with no requirement, empty chain, resource from arguments and fixed resource ID `acme/x` | Omitted in both cases, no root grant |

With a fixed resource ID, foreclosure must equal the policy's own refusal in both directions.

Three of the pattern rows are the fixtures of the pattern clause controls, because each stays omitted through one clause alone. Removing that clause must list the tool. The kind, tenant, action, fixed ID, evidence, binding and grant-kind rows are the fixtures of the controls named for them in the [guard table](quickstart.md#guard-removal).

| Clause | Fixture | Test |
| --- | --- | --- |
| A refusing rule subsumes `q` | Rules `acme/*` and `acme/app`, grant `ON */app` | `hf108_discovery_covering_rule` |
| A refusing rule subsumes `p` | Rules `acme/*` and `*`, grant `ON acme/app` | `hf108_discovery_covered_grant` |
| No string matches both | Rule `other/*`, grant `ON acme/*` | `hf108_discovery_disjoint_grant` |

The first row of the example table cannot serve the covering-rule control: there `*` also subsumes every grant pattern.

### Consequences to document

- A `human_signature` requirement can only be met by a hop whose `FROM` is human, and `organizational_seal` by an organization. With `every`, a chain delegating through an agent can never meet them.
- No shipped verifier establishes identity, signature or seal.
- Quota counters remain keyed by mandate across tenants.
- A permit receipt records neither tenant nor policy identity.

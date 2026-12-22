# HF-108 data model

## State and constraints

Nothing new is persisted. The ledger schema, receipt encoding and stored rows are unchanged. A policy denial is an existing `Deny` receipt whose reason text has the grammar in [contracts](contracts/README.md#cause-grammar).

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
| `rules` | at least one; no two identical | `NoRules`, `Duplicate` |
| `tenant` | required in `multi`, forbidden in `single`; `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` | `RuleTenantMissing`, `RuleTenantForbidden`, `InvalidTenant` |
| `resource_kind`, `resource_pattern` | a valid `ResourceSel` | `InvalidValue` |
| `actions` | at least one `ActionPat`, no repeats | `NoActions`, `InvalidValue`, `Duplicate` |
| `owners` | at least one `KeyId`, no repeats, no wildcard form | `NoOwners`, `InvalidValue`, `Duplicate` |
| `require` | array, possibly empty, no repeated pair | `MissingField`, `Duplicate` |
| `evidence` | `identity`, `human_signature`, `qualified_human_signature`, `organizational_seal`, `user_presence`, `user_verification` | `InvalidValue` |
| `hop` | `root`, `leaf`, `every` | `InvalidValue` |

Binding a policy to a tenant choice refuses with `TenantRequired` or `TenantForbidden`, and `TenantId::parse` with `InvalidTenant`. An owner key with a scheme no verifier knows is accepted and never matches. A test ties the six names to `EvidenceRequirement`'s `Display`.

### Transient types

| Type | Holds | Invariant |
| --- | --- | --- |
| `TrustPolicy` | rules, tenancy, `TrustPolicyId` | Exists only after full validation of one byte string. No public field or other constructor |
| `TrustPolicyId` | 32 bytes, shown as `sha256:<hex>` | SHA-256 of those bytes |
| `TenantId` | validated text | No wildcard character |
| `TrustBinding` | policy and optional tenant | Tenant present exactly when the policy is multi-tenant |
| `TrustDenial` | identity, optional tenant, `TrustCause` | `Display` is the receipt reason |
| `TrustCause` | `NoApplicableRule`, `UntrustedOwnerRoot`, `UnmetEvidence { hop, requirement }`, `EvidenceBinding { hop, requirement, source }` | Closed set |
| `TrustRuling` | verdict, receipt, optional `TrustDenial` | A denial is present exactly when the policy refused |
| `GateInputs` | the seven existing gate arguments | Borrowed only |
| `TrustMode` (pep) | `Unpinned` or `Pinned(TrustBinding)` | Comes only from `resolve_trust_mode` |
| engine installation | binding plus the ledger's policy entry point | Set once at construction, kept across chain replacement |

### Ruling

1. Run the existing gate. A denial is returned as it is.
2. Select the rules whose tenant equals the binding's tenant (absent equals absent), whose resource kind and pattern match and whose actions match. None gives `NoApplicableRule`.
3. If the root signer key is missing from any selected owner set, give `UntrustedOwnerRoot`.
4. Unite the selected requirements into a sorted set of `(hop index, requirement)`. `root` is 0, `leaf` is the last index, `every` is all of them.
5. Ask each pair in order. The first unsatisfied answer gives `UnmetEvidence`; the first error gives `EvidenceBinding`.
6. Otherwise return the gate's permit and receipt.

Binding is checked where evidence is consulted. A grant on a hop no requirement selects is not asked, as today.

A refusal builds a new receipt from the gate's chain IDs, the raw request, the same time and previous hash, through the same private builder the gate uses.

### Discovery foreclosure

Used only by MCP `tools/list`. With a static resource ID, apply steps 2 to 5. With a resource ID taken from arguments, take the rules that match tenant, kind and action under any pattern, and foreclose only if every one of them would refuse by itself (true when there are none). Any non-empty subset then refuses too, so a listed tool may still be denied but an omitted one can never be permitted. An empty chain forecloses.

### Consequences to document

- A `human_signature` requirement can only be met by a hop whose `FROM` is human, and `organizational_seal` by an organization. With `every`, a chain delegating through an agent can never meet them.
- No shipped verifier establishes identity, signature or seal.
- Quota counters remain keyed by mandate across tenants.
- A permit receipt records neither tenant nor policy identity.

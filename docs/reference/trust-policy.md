# Trust Policy Reference (`handfest.trust-policy/v1`)

A signed grant shows who signed it. It does not show that the signer owns the resource it names, so anyone can sign a well-formed grant over your repository with their own key. A trust policy is the operator's answer. For each resource and action it lists the keys that may give authority and the evidence their grants must carry.

The policy is a separate file from the grants and from the tool, command and route maps. It can only turn a permit into a denial. In a list, a rule on a row leaves that row out and does not refuse the call. In the shipped programs, and wherever `TrustBinding::authorize` rules, a request that the grants refuse stays refused, for the same reason and with the same receipt. The [resource gate](#profiled-grants-in-your-own-server) of an embedding server asks the policy before the conditions and limits of the grants, so there the recorded reason can be the policy's. It still only refuses.

* [The setting every invocation needs](#the-setting-every-invocation-needs)
* [Document format](#document-format)
* [How rules combine](#how-rules-combine)
* [Order of refusals](#order-of-refusals)
* [Evidence and the shipping schemes](#evidence-and-the-shipping-schemes)
* [Causes in a denial](#causes-in-a-denial)
* [Startup codes](#startup-codes)
* [Hook variables](#hook-variables)
* [Restart, upgrade and rollback](#restart-upgrade-and-rollback)
* [Library use](#library-use)
* [Limits](#limits)

## The setting every invocation needs

`handfest check`, `handfest-mcp`, `handfest-exec` and `handfest-http` refuse to run until you choose one of these:

| Flag | Meaning |
| --- | --- |
| `--trust-policy <PATH>` | Apply the policy in this file |
| `--unpinned` | Run without a policy. This establishes no owner binding and no evidence requirement: a chain rooted in any key is accepted if its own terms allow the request |

`--tenant <ID>` goes with a multi-tenant policy and with nothing else. Giving neither choice, or both, is an error, so leaving the flag out never means unpinned.

To keep an existing deployment as it was, add `--unpinned` to each command and `HANDFEST_UNPINNED=1` to the hook's environment. To pin it instead, name the issuer of your existing grants as the owner of each resource and action you use, with `"require": []`. Those requests then give the same verdicts, reasons and quota changes as before, and the same receipt hashes as with `--unpinned`. Anything the policy does not cover is denied.

The policy, the tenant and the choice come from the operator who starts the program. Tool arguments, request headers and grant text cannot set them.

### Single-tenant example

Alice's security key must have signed the first grant of any chain used to merge, and the authenticator must have reported a touch. Reading the staging folder needs only a chain that starts with her local key.

<!-- hf108-example: single -->
```json
{
  "schema": "handfest.trust-policy/v1",
  "tenancy": "single",
  "rules": [
    {
      "resource_kind": "repo",
      "resource_pattern": "acme/*",
      "actions": ["git.pr.merge"],
      "owners": ["ssh-sk-ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
      "require": [{ "evidence": "user_presence", "hop": "root" }]
    },
    {
      "resource_kind": "path",
      "resource_pattern": "/srv/staging/*",
      "actions": ["fs.file.read"],
      "owners": ["ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
      "require": []
    }
  ]
}
```
<!-- /hf108-example: single -->

Replace each key with the `KeyId` that `handfest keyid` prints, save the file outside any directory the agent can write to, and name it:

```bash
handfest check \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --chain ~/.handfest/mandates/root.signed.json \
  --actor-key "$(jq -r .agent_key_id ~/.handfest/profile.json)" \
  --action fs.file.read \
  --resource-kind path \
  --resource-id /srv/staging/notes.txt \
  --now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --trust-policy ~/.handfest/trust-policy.json
```

### Multi-tenant example

Two customers each have a repository called `app`. The same name belongs to a different owner in each tenant.

<!-- hf108-example: multi -->
```json
{
  "schema": "handfest.trust-policy/v1",
  "tenancy": "multi",
  "rules": [
    {
      "tenant": "acme",
      "resource_kind": "repo",
      "resource_pattern": "app",
      "actions": ["git.pr.merge"],
      "owners": ["ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
      "require": []
    },
    {
      "tenant": "beta",
      "resource_kind": "repo",
      "resource_pattern": "app",
      "actions": ["git.pr.merge"],
      "owners": ["ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
      "require": []
    }
  ]
}
```
<!-- /hf108-example: multi -->

```bash
handfest check \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --chain ~/.handfest/mandates/root.signed.json \
  --actor-key "$(jq -r .agent_key_id ~/.handfest/profile.json)" \
  --action git.pr.merge \
  --resource-kind repo \
  --resource-id app \
  --now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --trust-policy ~/.handfest/trust-policy.json \
  --tenant acme
```

A process serves one tenant, the one it was started with. A chain that starts with the `acme` owner's key is denied under `--tenant beta` with `cause=untrusted_owner_root`.

## Document format

| Field | Content |
| --- | --- |
| `schema` | Exactly `handfest.trust-policy/v1` |
| `tenancy` | `single` or `multi` |
| `rules` | One or more rules. No two may be identical, and reordering a list does not make a rule different |
| `rules[].tenant` | Required in a `multi` policy, forbidden in a `single` one. 1 to 128 ASCII letters, digits, `.`, `_` or `-`, starting with a letter or digit. Compared byte for byte, with no wildcard |
| `rules[].resource_kind`, `resource_pattern` | A resource as in a grant's `ON` line, such as `repo` and `acme/*`. `*` stands for any run of characters, `/` included |
| `rules[].actions` | One or more actions as in a grant's `ALLOW` line, such as `git.pr.merge` or `git.pr.*` |
| `rules[].owners` | One or more exact `KeyId`s. An entry containing `*` is refused: there is no "any owner" |
| `rules[].require` | List of evidence requirements. Write `[]` for none |
| `require[].evidence` | `identity`, `human_signature`, `qualified_human_signature`, `organizational_seal`, `user_presence` or `user_verification` |
| `require[].hop` | `root` (the first grant), `leaf` (the last grant, addressed to the acting agent) or `every`. In a chain of one grant all three name the same grant |

Every field is required except `tenant`, which follows `tenancy`. Unknown fields, repeated fields, repeated list entries and files over 1 MiB (1,048,576 bytes) are refused. The file applies as a whole or not at all.

A policy is identified by the SHA-256 digest of its exact bytes, shown as `sha256:<hex>`. Any edit, white space included, changes the identity. `sha256sum trust-policy.json` prints the same digits.

## How rules combine

A rule applies when its tenant, resource kind, resource pattern and action all match the request.

* **No rule applies:** the request is denied. A row of a list is left out.
* **One applies:** the key that signed the first grant must be in `owners`, and every requirement must be met.
* **Several apply:** the key must be in the `owners` of **every** one, and all their requirements are added together. The order of rules does not matter.

An extra overlapping rule can therefore only narrow what is allowed. A broad rule for one key beside a specific rule for another does not mean "either owner": on the shared resources only a key listed in both is accepted. To let either of two keys act, list both in the same rule.

Only the first grant's signer counts as the owner. A key that appears at a later hop, an actor name, an actor kind or an assurance label does not make anyone an owner. Requirements belong to the resource and action, so they hold at any delegation depth, and a delegate cannot remove them or meet them for another hop.

## Order of refusals

This is the order of `TrustBinding::authorize` and of the shipped programs. The resource gate has [its own](#profiled-grants-in-your-own-server). So does the list gate.

1. The existing checks run first: the chain, revocations, the request's syntax, then each grant's actions, resources, conditions and limits. Their denials keep their own reasons. A call that cannot be mapped, or a chain that cannot be loaded or verified, is refused earlier still.
2. If they permit, the policy is asked. It reports the first of these that applies:
   1. No rule applies.
   2. The first signer is not an owner under every applicable rule.
   3. Evidence attached to a grant does not belong to that grant. **Every grant in the chain is checked**, including those that no requirement selects and those under `"require": []`. The lowest failing hop is reported.
   4. A requirement is not met. The lowest hop is reported, and on it the first unmet category in the order of the table below.

The policy is part of the same transaction as revocations and quotas. A policy denial is written as a hash-chained [v2 receipt](decision-receipts.md) with the refusal code `TrustPolicy`, together with its reason, and charges no quota at any hop. The tool, command or upstream is not called and no credential is loaded.

**Witness settings.** The policy applies whether witnessing is off, strict or batched, and for `handfest check` under both `--witness none` and `--witness ots`. A witnessed ledger is still compared with its checkpoints before anything is written, whatever the policy would say. A ledger that was rolled back behind its latest checkpoint, or that lacks a required checkpoint file, gives the same integrity error as without a policy. A permit still writes a checkpoint when one is due, and a policy denial never does.

**Tool discovery.** With a policy, `handfest-mcp` also leaves a tool out of `tools/list` when it is certain at that point that the policy would refuse every call. A listed tool can still be refused when it is called.

**Grants with a domain profile.** `handfest check` and the proxies have no profile definitions, so they refuse every grant that pins a [domain profile](../guides/domain-profiles.md), under a policy and with `--unpinned` alike. The refusal belongs to the first step, so it names no policy, and no owner or evidence can replace the missing definition. Tool discovery offers no tool on such a chain.

### Profiled grants in your own server

An embedding server can enforce a profiled grant with the [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource), which always has a policy. There is no unpinned mode. Lists and searches go through the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources), which always has a policy too.

* **What a rule means.** A rule names a resource kind, a pattern and actions. On a profiled grant these are the names of the one definition that the gate holds, with the meanings it gives them. The format, the rules and the causes are those of this page.
* **When the resource gate asks the policy.** After the signed `ALLOW` and `ON` terms, and **before the resource is opened, any fact is observed and any condition or limit is judged**. So someone who signs their own grant over your resource cannot make the server read it. A request that the facts would refuse as well records the policy's refusal.
* **When the list gate asks the policy.** For the list action on the collection, after the signed `ALLOW` and `ON` terms and before the collection is opened. For each field action on a row, after the candidates are read and before a fact of that row is asked for. A row that a rule does not admit is left out. So a policy needs a rule for the list action on the collection and for each field action on the rows.
* **Which tenant.** The gate is bound to one tenant, or to none for a single-tenant policy. A caller whose authenticated tenant differs is refused with `tenant_mismatch` before the grants are looked at.

A policy still never permits what the grants refuse. The gate judges it again in the transaction that records the decision.

## Evidence and the shipping schemes

Only evidence that the verifier checked itself counts. A claim inside the signed data does not. This is what each scheme can meet:

| Requirement | `ed25519`, `piv-ed25519`, `openpgp-ed25519` | `fido2-ed25519`, `ssh-sk-ed25519`, `ssh-sk-p256` | `webauthn-p256` |
| --- | --- | --- | --- |
| `identity` | no | no | no |
| `human_signature` | no | no | no |
| `qualified_human_signature` | no | no | no |
| `organizational_seal` | no | no | no |
| `user_presence` | no | **yes** | **yes** |
| `user_verification` | no | no, only claimed | **yes** |

**A rule that requires any of the first four denies every request it applies to** in the shipped programs, because no shipped verifier establishes them. With another verifier, `human_signature` needs a grant from a human and is also met by a qualified human signature, and `organizational_seal` needs a grant from an organization. With `every`, a chain that delegates through an agent can meet neither.

`user_presence` and `user_verification` mean that the signed flag was set and checked. That a person really touched the device or entered a PIN depends on how the key was enrolled and on the device and helper that signed. The evidence is that of the signed grant: no new touch is asked for at each request. The [verified evidence reference](verified-evidence.md) describes each scheme.

## Causes in a denial

A policy denial appears in the usual place for a reason: `reason` in the `handfest check` output, the data of an MCP `-32001` error, the `handfest-exec` denial line, the HTTP 403 body and the hook's message. The ledger records it beside the stored receipt, not in it: the receipt says only that a trust policy refused ([what the receipt shows](decision-receipts.md#what-a-trustpolicy-receipt-shows)). It is one line in one of these forms:

```text
trust-policy sha256:<hex> cause=no_applicable_rule
trust-policy sha256:<hex> cause=untrusted_owner_root
trust-policy sha256:<hex> cause=unmet_evidence hop=<n> requirement=<name>
trust-policy sha256:<hex> cause=evidence_binding hop=<n> error="<text>"
```

A multi-tenant policy adds the tenant after the identity, as in `trust-policy sha256:<hex> tenant="acme" cause=no_applicable_rule`. Hops count from 0, the first grant. No text from the request or the grant enters the line. Library callers get the same facts as a typed `TrustDenial`.

## Startup codes

The choice is settled before a ledger is opened or created, a listener or upstream is started or a credential is loaded. A refusal exits `1` with one line on `stderr`. The checks run in this order:

| Condition | Code |
| --- | --- |
| Neither `--trust-policy` nor `--unpinned` | `trust_choice_missing` |
| Both | `trust_choice_conflict` |
| `--tenant` with `--unpinned` | `trust_tenant_forbidden` |
| `--tenant` value is not a tenant name | `trust_tenant_invalid` |
| File missing, unreadable or not a regular file | `trust_policy_unreadable` |
| File over 1 MiB | `trust_policy_too_large` |
| Unknown `schema` | `trust_policy_version` |
| Any other fault in the document | `trust_policy_invalid` |
| `multi` policy without `--tenant` | `trust_tenant_required` |
| `single` policy with `--tenant` | `trust_tenant_forbidden` |

`message` says what is at fault. The line keeps each program's own form: `{"error":"trust_config_failed",...}` from `handfest check`, `{"error":"startup_failed",...}` from `handfest-mcp` and `handfest-http`, and `{"error":"exec_error",...}` from `handfest-exec`. `handfest verify`, `audit` and `revoke` make no authorization decision and do not take these flags.

## Hook variables

The Claude Code hook takes the same choice from its environment:

| Variable | Meaning |
| --- | --- |
| `HANDFEST_TRUST_POLICY` | Passed on as `--trust-policy` |
| `HANDFEST_TENANT` | Passed on as `--tenant` |
| `HANDFEST_UNPINNED` | `1` means `--unpinned`. Unset, empty or `0` means not chosen. Any other value blocks the call with `trust_unpinned_invalid` |

The hook checks them itself before it runs `handfest check`. It blocks the tool call with exit `2` on the first of these: an unrecognized `HANDFEST_UNPINNED` (`trust_unpinned_invalid`), a policy or tenant variable that is set but empty (`missing_config`), and then neither choice (`trust_choice_missing`) or both (`trust_choice_conflict`). When `handfest check` refuses with one of the [startup codes](#startup-codes), the hook blocks under that code. The settings template carries no choice, so a hook without one blocks.

## Restart, upgrade and rollback

* **Editing a policy.** `handfest-mcp` and `handfest-http` read the file once, at startup, and keep that policy for every decision, also after `handfest-mcp` reloads a changed chain. Restart them after an edit. `handfest check`, `handfest-exec` and the hook read it on each run.
* **Upgrading.** Update the hook script and the `handfest` binary together. An older hook gives the new binary no choice, so every call is blocked. A newer hook passes flags that an older binary rejects. Installed templates are copies: rerun `plugins/install.sh` and merge the new `--trust-policy` lines into your configuration yourself. The installer never writes your `trust-policy.json`.
* **Rolling back.** Older binaries reject these flags, so remove them when you downgrade. The owner and evidence checks are then gone. The ledger does not go back with them: a program from before the version 2 ledger refuses it, with or without policy denials, and there is [no downgrade](cli.md#handfest-transition-ledger---ledger-path). A program from before `handfest upgrade-ledger` likewise refuses an [upgraded ledger](operations.md#upgrade-a-ledger).

## Library use

`handfest_pep::resolve_trust_mode` applies the rules above to a set of flags. `GateEngine`, `McpProxy` and `HttpProxy` take a policy through `with_trust_policy`, and `SqliteLedger` and `AnchoredLedger` rule under one through `TrustPolicyLedger::evaluate_and_record_with_trust`. The [identified call and the check for fresh authority](operations.md) take a policy in `OperationCall::trust` and rule under it. `TrustBinding::authorize` is the pure rule under all of them. A server that embeds Handfest for several tenants holds one binding per tenant and picks it from its own authenticated context.

A policy does not replace the [authentication of stored revocations](revocation-authentication.md). The ledger authenticates every stored revocation before the policy rules, and one that fails refuses the call without a receipt or a charge. Attach a verifier with `SqliteLedger::with_revocation_authenticator`. The shipped programs do so in both modes.

Calls without a policy behave as before and need no option, and they **establish no owner binding and no evidence requirement**. These are `authorize` and `authorize_with_revocations`, the ledger methods `evaluate_and_record`, `evaluate_and_record_with_revocations` and `evaluate_and_record_atomic`, an engine or proxy on which `with_trust_policy` was not called, and an identified call or a check for fresh authority whose `OperationCall::trust` is `None`. Using one of those ledger methods through `GateEngine::ledger_mut` also passes by an installed policy.

The v2 evaluators, `authorize_v2`, `authorize_v2_with_revocations`, `authorize_v2_with_reason`, `authorize_profiled_v2` and `refuse_before_observations`, take no policy at all, with the same limit. `authorize_profiled` and `decide_profiled`, which decide on grants with a [domain profile](../guides/embedding-facts.md), take no policy either. None of these calls establishes an owner binding or an evidence requirement. For profiled grants `ResourceGate` in `handfest-pep`, and `screen_resource` and `authorize_resource` under it, [rule under a policy](#profiled-grants-in-your-own-server). So do `ListGate`, and `screen_list` and `authorize_list` under it. `TrustBinding::authorize` returns a [v2 receipt](decision-receipts.md). Its code `TrustPolicy` says that the policy refused, and the cause is in the reason that the ledger records beside it.

## Limits

* **Ownership is your statement.** Handfest checks that a listed key signed. It does not know who holds the key, or that the holder really owns the resource, works for its owner or may speak for them. A policy gives no signature a qualified status or a legal effect.
* **A permit does not name its policy.** The recorded reason of a denial names the policy identity and the tenant. No receipt does, that of a denial included, and a permit has no reason, so keep your past policy files if you need to show which one admitted a request.
* **Quotas follow the grant, not the tenant.** One chain used under two tenants on the same ledger shares its limits.
* **Resources are compared as text.** `..` and symbolic links are not resolved, as for [grants](../security-model.md#4-explicit-non-goals--remaining-assumptions).
* **The policy file is only as safe as its directory.** Handfest does not sign it or notice that an older version was put back. Keep it where the agent cannot write.
* **A policy does not protect the ledger.** Rollback detection is that of the witness setting. A witnessed ledger notices a rollback behind its latest checkpoint and not the loss of later entries alone, which under batched witnessing can include permits. Without witnessing, an older copy of the ledger file is not noticed.

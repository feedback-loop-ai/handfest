# HF-108 v0.1 · Pin trusted roots per resource and require evidence per action

## Scope

One user outcome. An operator states, in one typed and versioned trust policy, who owns each resource and what evidence each action on it needs, and every Handfest decision surface refuses a request that does not meet that statement, records an attributable denial and charges nothing. [Source brief](../../.brokkr/state/tasks/handfest-roadmap/HF-108.md)

Today a surface trusts whatever chain the launcher supplies. A validly signed chain whose root has no connection to the resource is permitted if its own terms cover the request. [Security model](../../docs/security-model.md#L123)

In scope:

- The trust policy: owner-root bindings, tenant scoping, evidence requirements, the hop each requirement applies to, and the policy's version and identity.
- The same ruling from the pure gate, the ledger-backed engine, `handfest check` (both modes), `handfest-mcp`, `handfest-exec`, `handfest-http` and the shipped Claude Code hook that calls `handfest check`.
- Compatibility for explicit single-tenant configurations and for v1 grants, receipts and ledgers.
- Documentation of the policy, its refusals and its limits.

**Non-goals.** New or stronger trust anchors, and any claim of real identity, ownership, signature qualification or legal effect. A fresh approval or gesture for each request. Evidence requirements on revocations, or changes to revocation authority and precedence. Policy rules over `AssuranceLevel` labels. "Any of" combinations of requirements. New fact requirements or fact provenance (HF-202). An operator allowlist of acting agents. A new grant, receipt, ledger or checkpoint format (HF-109 owns receipt versioning). Choosing among several chains (HF-205). The embedding example (HF-203). Teams, roles and representation (HF-505). Hot reload, distribution, signing or anti-rollback of the policy file. Changes to `handfest verify`, which checks a chain without an action or resource and makes no policy claim. Product changes in this planning run.

**Prerequisite.** HF-107 must be shipped and integrated before implementation or delivery. Planning alone uses the unmerged candidate, by the operator's decision of 2026-12-22. See [Revision assumptions](#revision-assumptions).

## Terms

- **Trust policy.** An operator-controlled document, separate from the chain and from tool, command or route mappings.
- **Rule.** One statement in the policy: a tenant (multi-tenant only), a resource kind and pattern, the actions covered, the owner root keys, and the evidence requirements.
- **Root hop** is hop 0, the grant signed by the chain's first issuer. **Leaf hop** is the last grant, addressed to the acting actor. In a one-grant chain they are the same.
- **Owner root key.** A key the operator trusts to originate authority over the resources a rule selects.
- **Evidence.** What the selected verifier established about one grant's `FROM` actor and about the act of signing that grant, as defined by HF-107. The six requirements are, in order, identity, human signature, qualified human signature, organizational seal, user presence and user verification.
- **Existing checks.** Chain validity, revocation, request syntax and each hop's actions, resources, conditions and limits, as they rule today.

## User scenarios

### US1 Accept authority over a resource only from its owner (P1)

Given a policy that names Alice's key as the owner of repository `acme/app` in tenant `acme`, when an agent presents a chain rooted in Alice's key and passing through one delegate, then the request is permitted. Given a second chain with identical terms rooted in a key the agent holds itself, when the agent makes the same request, then it is denied for an untrusted owner root and no hop is charged.

Given the same resource name bound to Alice in tenant `acme` and to Bob in tenant `beta`, when a surface configured for `beta` receives a chain rooted in Alice's key, then it denies the request. Given a resource or action that no rule covers, when any chain is presented, then the request is denied.

### US2 Require evidence for an action on a named hop (P1)

Given a rule requiring verified user presence on the root hop for `git.pr.merge`, when the root grant was signed with an authenticator whose presence flag the verifier checks, then the merge is permitted. Given an otherwise identical grant from a software key that the same rule also lists as an owner, when the merge is requested, then it is denied, naming hop 0 and user presence, even if a later hop carries verified presence.

Given a rule requiring user verification on every hop, when one hop's verifier reports it only as a claim, then the request is denied and names that hop.

### US3 Get the same attributable ruling on every surface (P1)

Given one policy, chain, request, tenant, facts, time, revocations and prior usage, when the decision is made through the library, the CLI, the MCP, command and HTTP enforcement points or the hook, then each reaches the same verdict and policy refusal. A denial leaves a hash-chained receipt that identifies the policy and the cause, leaves every quota unchanged and never reaches the protected tool or credential.

Given an operator who edits one owner key, when the next process starts, then its refusals carry a different policy identity and earlier receipts are unchanged. Given a malformed or unknown-version policy, when a surface starts, then it refuses before serving any request.

### US4 Keep an explicit single-tenant deployment working (P1)

Given the public v1 grant used by the [compatibility baseline](../../.brokkr/state/tasks/handfest-roadmap/HF-108-COMPATIBILITY.md) and a single-tenant policy that names its issuer as owner of the resources it covers and requires no evidence, when the recorded twelve-step sequence runs, then verdicts, reasons, receipt hashes and quota state equal those of the same sequence run with the explicit unpinned option on the same revision. Given the same command with neither a policy nor that option, when it starts, then it refuses to run and names both choices. Given the same policy with any one evidence requirement added, when the first otherwise permitted step runs, then it is denied and uncharged.

## Failure cases

| Situation | Required outcome |
| --- | --- |
| Policy file unreadable, over its size limit, malformed, of unknown version, with unknown or duplicate fields or values, no rules, a rule with no owner key or action, an owner entry containing `*`, or no declared tenancy | Refused as a whole, with a typed error, before any ledger write, upstream start or credential load |
| Multi-tenant policy with no tenant, single-tenant policy with a tenant, or a tenant with no policy | The same refusal as above |
| `handfest check`, an enforcement point or the hook started with neither a policy nor the explicit unpinned option, or with both | Refused with its own typed error that names the two choices, before any ledger write, upstream start or credential load. The hook blocks the tool call |
| The hook's unpinned setting holds a value that is not one of its documented on or off values, with or without a policy | The hook blocks the tool call with its own typed error, before `handfest check` runs |
| Well-formed tenant, resource or action with no applicable rule | Recorded denial, uncharged |
| Root signer is not an owner under every applicable rule, including an owner key that appears only at a later hop | Recorded denial, uncharged |
| Required evidence is claimed only or absent on a selected hop, including a result decoded without fresh verification | Recorded denial, uncharged |
| With a policy, evidence on any grant of the chain does not bind to that grant, whether or not a rule selects that hop, including under rules that require nothing | Recorded denial with the typed binding cause, never treated as merely absent or as satisfied, and uncharged |
| Existing check fails (expired, revoked, wrong actor, attenuation, action, resource, condition, missing fact, limit) | The existing denial, with its existing reason |
| Ledger or revocation integrity fails | The existing typed error. No permit |
| Tool call, command or route cannot be mapped, or the chain cannot be reloaded | The existing pre-decision denial |
| Caller arguments, request headers or grant text name a tenant, owner or policy | No effect on the policy inputs |

## Functional requirements

- **FR-001** (US1) The trust policy is a closed, typed document with an explicit format version and an explicit tenancy declaration, either single-tenant or multi-tenant. It is read once at the boundary and applies in full or not at all. Every case in the first failure row is refused. Resource patterns and action patterns mean what they mean in a v1 grant.
- **FR-002** (US1) The policy, the tenant and the choice to use them come only from the operator, the launcher or a trusted embedding server. Nothing supplied by the agent, the tool arguments, the request or the grant can set or change them. In a multi-tenant policy each rule belongs to exactly one tenant and a tenant matches exactly, with no wildcard. A single-tenant policy names no tenant. A multi-tenant policy requires a supplied tenant; a single-tenant policy, or the explicit unpinned option, refuses one. The unpinned option comes from the same trusted sources.
- **FR-003** (US1) A rule applies to a request when tenant, resource kind, resource pattern and action all match. With no applicable rule the request is refused. With several, the root signer key must be an owner under every one, and all their evidence requirements apply. Rule order never changes a ruling, and adding an overlapping rule never admits a new owner or removes a requirement.
- **FR-004** (US1) Owner trust compares the verified signer key of the root grant with the rule's keys, exactly. Actor names, attributes, kinds, assurance labels and keys appearing at later hops do not establish ownership. There is no "any owner" value: an owner entry containing `*` is refused when the policy loads. The acting actor is still determined by the leaf grant, and the existing actor checks are unchanged.
- **FR-005** (US2) Each evidence requirement names one of the six categories and one hop selector: root, leaf or every. No selector or category is implied. A rule with no requirement says so explicitly.
- **FR-006** (US2) Requirements belong to the resource and action, so they apply to every chain used for them at any delegation depth. Delegation cannot remove, weaken, add to or satisfy them on another hop's behalf. Evidence on one grant never counts for another, even from the same signer. Evidence is that of the signed grant and needs no new gesture per request.
- **FR-007** (US2) Only an independently verified property satisfies a requirement. A claim, an absence, an assurance label, a scheme name, an actor kind or a device description does not. A qualified signature also satisfies the human signature requirement, as in HF-107. With a policy, evidence attached to any grant of the chain must still bind to that grant, whether or not a requirement selects its hop, and a binding failure is a refusal. A grant that carries no evidence has nothing to bind and its evidence is absent. Evidence survives every path from verification to the decision, including chain replacement after reload.
- **FR-008** (US3) The policy is consulted for a request the existing checks would permit, and can only turn that permit into a denial. Every existing denial keeps its verdict, reason and receipt hash, and existing pre-decision denials keep their precedence. Among policy causes the order is: no applicable rule, untrusted owner root, a binding failure at the lowest hop that has one, then unmet evidence at the lowest hop, in the order listed under Terms.
- **FR-009** (US3) The policy ruling is part of the same atomic decision as revocations and quotas. A policy denial is recorded as a hash-chained receipt attributed to the actor, chain, action, resource and time, and changes no counter at any hop. The protected tool, command or upstream is not invoked and no credential is loaded. Existing audit accepts the ledger.
- **FR-010** (US3) A policy denial carries a documented, deterministic, machine-readable cause naming the policy identity, the tenant where one applies and the category, plus the hop and requirement for unmet evidence, and the hop for a binding failure, which need not be a selected one. Library callers get it as a typed value. Caller-controlled text in it is escaped. The policy identity is derived from the policy's content alone: equal content gives an equal identity on every surface, and content that rules differently gives a different one.
- **FR-011** (US3) Every surface in Scope applies one definition of the rule and accepts one policy format. A surface cannot silently ignore a supplied policy or tenant: it applies them or refuses to run. The policy applies in every decision mode of a surface, including every witness setting of a ledger that has one, from turned off to strict. A long-running enforcement point applies the policy loaded at startup to every decision, including after chain reload. With a policy, MCP tool discovery also omits a tool whose refusal is certain at discovery, as defined under Discovery certainty; the call-time ruling remains authoritative. The hook passes its operator-configured policy and tenant to `handfest check` and blocks the tool call if they are configured but unusable. `handfest check`, the three enforcement points and the hook refuse to run unless the operator supplies either a policy or an explicit option that says to run unpinned. Neither, or both, is an error. Omission never selects unpinned operation.
  **Discovery certainty.** When the tool mapping fixes the resource, refusal is certain if the policy refuses that action on that resource. When the resource comes from call arguments, consider the rules that match tenant, resource kind and action. Refusal is certain if, for every pattern the leaf grant allows for that resource kind, each of these rules that would admit the chain by itself has no effect there: either no resource matches both patterns, or one rule that refuses the chain covers every resource of the grant's pattern or of the admitting rule's pattern. With no such rule, or no grant pattern of that kind, refusal is certain. A refusal that follows only from several refusing rules taken together need not be detected. Such a tool may be listed, and its calls are refused. A tool with any permitted resource is never omitted on policy grounds.
- **FR-012** (US4) Signed v1 grants and revocations, KeyIds, mandate IDs, receipt and checkpoint encodings, ledger schema and stored rows are unchanged, and existing public library entry points keep their signatures and behavior. Over an identical prior history, a request that a policy admits produces the same receipt hash and quota changes as without the policy.
- **FR-013** (US4) With the explicit unpinned option and no tenant, `handfest check`, the enforcement points and the hook rule exactly as on the parent revision. Library entry points called without a policy also rule as on the parent revision, and need no option (FR-012). Unpinned operation establishes no owner binding and no evidence requirement, and the documentation says so wherever the option or those entry points are described.
- **FR-014** (US4) Documentation states the policy format, combination and precedence rules, every refusal, a single-tenant and a multi-tenant example, the one setting an existing invocation must add, which shipping schemes can satisfy which requirement, the restart needed after a policy edit, and the limits listed under Assumptions.

## Success criteria

- **SC-001** (US1) Permit and denial controls, each a matched pair differing in one input, cover correct and wrong owner, actor, tenant and action on one-, two- and three-grant chains. They include a self-issued root, an owner key only at a later hop, a requester who is the root or an intermediate delegate, one resource bound in two tenants, overlapping rules in both orders, an uncovered resource and action, and a required fact omitted on a chain the policy would admit, which keeps its existing reason. Every denial asserts its exact cause.
- **SC-002** (US2) All six categories are exercised in verified, claimed-only and absent states with each of the three hop selectors, on chains where the root, a middle and the leaf grant differ in evidence. Only verified permits. Evidence moved to an unselected hop, or bound to another grant, does not permit. A result altered after verification is refused as a binding failure on each hop, selected or not, including under a rule that requires nothing, and is reported ahead of unmet evidence. Categories no shipping verifier establishes are proved with a disposable test verifier and labeled as such.
- **SC-003** (US3) One shared set of cases gives equal verdicts and policy causes through every surface in Scope that can reach a decision on them. A case that a surface already refuses at startup on the parent revision is asserted there as that refusal, with no receipt and no upstream start. For each denial: exactly one new receipt, unchanged counters for every hop, no upstream invocation or credential load, and a passing audit. Concurrent requests with a one-call limit, mixing policy-permitted and policy-refused chains, permit exactly one and charge only that permit. Every decision mode of a surface, including every witness setting, is shown to apply the policy by a permitted case and an uncharged refusal.
- **SC-004** (US3) Every invalid policy and tenant combination and every unrecognized unpinned setting in the failure table is refused with its own typed error before any ledger file is created or changed and before an upstream starts. Equal policy content yields one identity on all surfaces; changing an owner, requirement, selector, tenant, resource or action changes it. An unknown format version is refused.
- **SC-005** (US4) On the integrated parent, the baseline's twelve steps are first captured without any change. The candidate then reproduces that capture both with the explicit unpinned option and with the compatible single-tenant policy: two permits, ten denials, and identical reasons, receipt hashes and quota state. The pinned grant file keeps SHA-256 `d48b9c4f5dfdc39c842912084166e6d070241d9a4108498d248f5cb97768a7a4`. Each of the six requirements added alone turns both permits into uncharged denials. Across every test case, no request denied in unpinned operation is permitted with the policy. Each binary and the hook, started with neither choice and with both, refuses before any ledger file is created or changed and before an upstream starts.
- **SC-006** (US3) Formatting, locked all-target Clippy, locked workspace tests, affected optional features and the core `no_std` build pass. Changed decision paths, including those compiled only with an optional feature, have 100% line and branch coverage, and removing each new guard fails a named test. Each acceptance criterion in the brief is traced to recorded evidence, with tested results separated from assumptions. A medium or higher residual blocks shipment.

## Assumptions

- "Owner" is the operator's statement. Handfest checks a signature from a listed key and nothing about real-world ownership, employment or representation.
- Verified presence and verification mean signed flags checked by the verifier. A real gesture still depends on enrollment and on the device or helper, as HF-107 states.
- No shipping verifier establishes identity, a human signature or an organizational seal, so a policy that requires one of these denies every request made through the shipped binaries. That is intended until a verifier that establishes it exists.
- A v1 permit receipt has no field for tenant or policy identity. An auditor can attribute policy denials from the ledger, but cannot tell which policy admitted a permit; the operator must retain policy versions. Receipt versioning (HF-109) and replay (HF-212) own that gap.
- Quota counters stay keyed by mandate, so one chain used under two tenants shares its limits.
- Resource matching is lexical, with the limits already documented for v1 grants.
- Policy file integrity and rollback protection are the operator's filesystem controls, as for mapping files today.
- The linked issues `handfest #20` and `swarmail #448` are external and were not read. These requirements rest on the brief and the repository.

## Revision assumptions

This specification was written at `3581cdd17c04b903e9ad92de7793b7aff8d96f6c`, the HF-107 candidate. It is unmerged, still in review and does not contain current main. No statement here has been checked against current main.

| ID | Assumption taken from this revision | Used by |
| --- | --- | --- |
| RA-1 | A verified grant can be asked whether it satisfies each of the six categories; only verified satisfies, and the inquiry can return a binding error for any grant that carries evidence, whichever category is asked (`VerifiedMandate::satisfies` in `crates/handfest-core/src/evidence.rs`) | FR-005 to FR-007, SC-002 |
| RA-2 | Evidence attached by the verifier is retained through chain verification in the CLI and enforcement points, registry dispatch and chain replacement | FR-007, FR-011 |
| RA-3 | FIDO2 and SSH security-key schemes verify presence and only claim verification; WebAuthn P-256 verifies both; the other schemes establish neither; no shipping scheme establishes identity, signature or seal | US2, SC-002, Assumptions |
| RA-4 | An equal legacy result without fresh verification reports every category absent | Failure cases |
| RA-5 | Receipts are v1 only, with a hashed free-text denial reason and no tenant or policy field | FR-009, FR-010, FR-012 |
| RA-6 | The gate checks chain validity, then revocations, request syntax and each hop's terms; pre-decision denials rank chain failure, then revocation, then mapping error | FR-008 |
| RA-7 | The decision surfaces are those listed in Scope; v1 grants have no tenant; no trust policy, owner pin or evidence requirement exists yet | Scope, FR-011, FR-013 |
| RA-8 | The pinned v1 grant fixture exists with the digest in SC-005 (checked here). The baseline sequence was measured on upstream `6a24078` and candidate `590fe01`, neither of which is this revision, and the upstream commit is not in this checkout | US4, SC-005 |
| RA-9 | No other roadmap delivery is present, including HF-102 revocation precedence, HF-109 receipts and HF-110 reconciliation | FR-008, FR-012, Non-goals |
| RA-10 | `specs/070-hf-108` is free. `069-hf-107` is the only newer delivery record and delivery branch visible here | Delivery record |
| RA-11 | Likely change sites are close to the 800-line ceiling: `crates/handfest-cli/src/main.rs` 797, `crates/handfest-ledger/src/sqlite.rs` 791, `crates/handfest-core/src/gate.rs` 769. `run` in the CLI `main.rs` is 100 lines, at the function limit | Design and tasks, SC-006 |
| RA-12 | A witnessed ledger can have witnessing turned off, in which case it delegates to the inner ledger's evaluation. The witnessed `check` path is compiled only with the optional `witness-ots` feature, which `ci.yml` does not enable. The release workflow builds all features | FR-011, SC-003, SC-006 |
| RA-13 | The KeyId syntax accepts `*`. The shipping verifiers inspected derive hexadecimal key values, so none can produce it | FR-004, failure cases |

## Recheck after HF-107 merges

Before implementation starts, on the main revision that contains the shipped HF-107:

1. Compare the evidence types, inquiry results, error variants and requirement names with RA-1, RA-2 and RA-4, including anything changed by HF-107 review repairs.
2. Re-establish the scheme matrix of RA-3 from the shipped verifiers and reference, and the key forms of RA-13.
3. List the changes to the gate, ledger, engine, CLI, enforcement points and hook, and recheck RA-6, RA-7, RA-12 and every planned path against them.
4. Determine which of HF-102, HF-104, HF-109, HF-110, HF-903, HF-905 and other deliveries are present. Recheck precedence, receipt format, denial attribution and quota behavior against each (RA-5, RA-9).
5. Recheck the fixture digest and rerun the twelve-step baseline on that parent before any change. Report any difference from the recorded two permits and ten denials (RA-8).
6. Recheck that the number 070 is still unused and that file-size and function-size ceilings leave room on the planned paths (RA-10, RA-11).
7. Rerun independent analysis. A difference that changes a requirement returns to specification.

## Clarifications

No question is open. Q1 was ruled by the operator on 2026-12-22.

### Operator ruling

**Q1. What does a surface do when no trust policy is supplied?** Ruled C by the operator on 2026-12-22: `handfest check`, the three enforcement points and the hook require a policy or an explicit unpinned option. Library entry points are unchanged.

The options considered:

| Option | Behavior | Consequences |
| --- | --- | --- |
| **A.** Keep today's ruling | No policy and no tenant means the parent ruling | No existing command, hook or embedder changes. A deployment that omits or loses its policy option has no owner pinning and no evidence requirement, and nothing refuses it. FR-013 stands as written. |
| **B.** Policy required | Every surface refuses without a policy. A single-tenant deployment writes one | No surface runs unpinned by accident. Every existing invocation of `check`, the enforcement points and the hook fails until configured. Library entry points change or gain an opt-out, so FR-012, FR-013, US4 and SC-005 change and the twelve-step baseline can no longer be reproduced without a policy. |
| **C.** Binaries require a choice | `check`, the three enforcement points and the hook refuse unless given a policy or an explicit option that says to run unpinned. Library entry points are unchanged | No binary runs unpinned by accident. Each existing invocation needs one added setting. Embedders calling the library remain unpinned unless they apply a policy. FR-011, FR-013, US4 and SC-005 change: "without a policy" becomes "with the explicit unpinned option". FR-012 stands. |

Reason: the house rules require refusal when in doubt ([§7](../../docs/house-rules.md)), and an omitted option must not remove protection silently. This checkout has no release tag and the packages await a [first tagged release](../../docs/status.md#L86), so the change is cheaper now than later. No installed deployment was checked. Each existing invocation needs one added setting.

Applied in US4, the failure table, FR-002, FR-011, FR-013, FR-014 and SC-005. The option's name and form belong to design.

### Resolved

These rest on the sources named. None of these is an operator ruling.

| Question | Answer | Source |
| --- | --- | --- |
| Which hop must satisfy a requirement, and how do delegated chains inherit it? | The policy names root, leaf or every for each requirement, with no default. Requirements follow the resource and action at any depth (FR-005, FR-006) | The brief delegates the definition to this story. This is a specification choice within it |
| Who is the owner, and where does the tenant come from? | The owner is the verified signer of the root grant, listed by the operator. The tenant comes from the operator, launcher or trusted embedder (FR-002, FR-004) | Brief ("typed operator policy", "owner-root bindings"); [security model](../../docs/security-model.md#L123); v1 grants carry no tenant |
| Does "wrong actor" need an actor list in the policy? | No. The leaf grant still determines the actor, and the brief's actor cases exercise that check under a policy (FR-004, SC-001) | Brief scope is owner-root bindings and evidence requirements; existing leaf check in `crates/handfest-core/src/gate.rs` |
| What does "policy versioning" cover? | An explicit format version and a content identity on denials. Permit receipts cannot record it | Brief; receipt v1 has no field (RA-5); [HF-109](../../.brokkr/state/tasks/handfest-roadmap/HF-109.md) owns receipt versioning |
| What is "the absence of required facts"? | Both an omitted condition fact, denied by the existing check, and absent or claimed-only evidence, denied by the policy (Failure cases, SC-001, SC-002) | Brief acceptance criteria |
| May a policy require evidence no shipping scheme establishes? | Yes. It denies until a verifier establishes it | [Verified evidence reference](../../docs/reference/verified-evidence.md), section 2; the brief's six categories come from HF-107 |
| May planning use the unmerged HF-107 candidate? | Planning only. HF-107 remains a prerequisite for implementation and delivery | Operator decision of 2026-12-22 |

### Review findings of 2026-12-22

The first review of the nine artifacts returned low and informational findings, with no defect in this specification. A medium or higher residual blocks shipment, and the delivery record requires every finding to be resolved before closing. The other artifacts were written before the changes above and stay stale until their phases revisit them. These are specification choices and hand-offs, not operator rulings.

| Finding | Settled here | Left for a later phase |
| --- | --- | --- |
| `binding-scope-unselected-hop` | Every grant's attached evidence must bind, selected or not (FR-007, FR-008, FR-010, SC-002). Chosen over limiting refusal to selected hops because the house rules require refusal in doubt | Design and tasks replace selected-hop-only checking, and cover an altered unselected hop. A binding cause on such a hop has no requirement to name |
| `disabled-witness-policy-path` | The policy applies with witnessing turned off (FR-011, SC-003) | Tasks name the case and design adds its guard-removal row |
| `witness-ots-coverage-gap` | Feature-gated decision paths are inside coverage and guard removal (SC-006) | Tasks add the witnessed `check` path to both, and state the feature and disposable timestamp stub its run needs |
| `concurrency-trial-at-most-one` | Exactly one permit (SC-003) | Design and tasks tighten the trial |
| `hook-unpinned-value-code` | An unrecognized value is its own typed refusal (failure cases, SC-004) | Design gives it an exact code and tasks assert it |
| `owner-wildcard-form-undefined` | Any owner entry containing `*` is refused (FR-004, failure cases) | Design and tasks name the error and prove it |
| `check-arm-line-ceiling` | Nothing: an existing gate (SC-006, RA-11) | Design plans the extraction |
| `hook-missing-now-guard-shift` | Nothing: existing guards keep their controls (SC-006) | Design and tasks keep a negative case for the bounds guard that the added template flag would shift |
| `plan-provenance-misattribution` | Nothing: the statement is in the design plan | Design rewrites it from the commit history |

### Checked

- Actor, authority and trust inputs: FR-002 to FR-004.
- Normal and refusal paths, precedence and pre-decision denials: FR-008, FR-009 and Failure cases, against `crates/handfest-core/src/gate.rs` and `crates/handfest-pep/src/engine.rs`.
- Boundaries and surfaces: Scope, against the CLI `check` command, the MCP proxy and the Claude Code hook.
- Concurrency: FR-009 and SC-003.
- Review follow-up: the binding inquiry, the KeyId syntax, the witness modes, the CI features and the length of `run` were read from source. Nothing was compiled or run.
- Compatibility: FR-012, US4 and SC-005. The fixture digest matches. The twelve-step baseline was not rerun.
- Clarification of the revised specification: all nine first-review findings have a row above, and RA-1, RA-11, RA-12 and RA-13 match source. Both `check` modes require a ledger, so each can record a denial. The every-hop binding rule agrees across the failure table, FR-007, FR-008, FR-010 and SC-002. No new question arose. Nothing was compiled or run.
- Delivery prerequisites: HF-107 and the recheck list above. Current main was not examined.
- Measurable success: SC-001 to SC-006. SC-001 now names the omitted-fact case, and the US2 example no longer implies that two key schemes can sign the same words.

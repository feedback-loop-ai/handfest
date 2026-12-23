# HF-108 v0.1 · Pin trusted roots per resource and require evidence per action

## Scope

One user outcome. An operator states, in one typed and versioned trust policy, who owns each resource and what evidence each action on it needs, and every Handfest decision surface refuses a request that does not meet that statement, records an attributable denial and charges nothing. [Source brief](../../.brokkr/state/tasks/handfest-roadmap/HF-108.md)

Today a surface trusts whatever chain the launcher supplies. A validly signed chain whose root has no connection to the resource is permitted if its own terms cover the request. [Security model](../../docs/security-model.md#L124)

In scope:

- The trust policy: owner-root bindings, tenant scoping, evidence requirements, the hop each requirement applies to, and the policy's version and identity.
- The same ruling from the policy-aware pure gate, the ledger-backed engine, `handfest check` (both modes), `handfest-mcp`, `handfest-exec`, `handfest-http` and the shipped Claude Code hook that calls `handfest check`.
- Compatibility for explicit single-tenant configurations and for v1 grants, receipts and ledgers.
- Documentation of the policy, its refusals and its limits.

**Non-goals.** New or stronger trust anchors, and any claim of real identity, ownership, signature qualification or legal effect. A fresh approval or gesture for each request. Evidence requirements on revocations, or changes to revocation authority and precedence. Policy rules over `AssuranceLevel` labels. "Any of" combinations of requirements. New fact requirements or fact provenance (HF-202). An operator allowlist of acting agents. A new grant, receipt, ledger or checkpoint format (HF-109 owns receipt versioning). A policy variant of the v2 receipt evaluators, or a policy cause in a v2 receipt. Choosing among several chains (HF-205). The embedding example (HF-203). Teams, roles and representation (HF-505). Hot reload, distribution, signing or anti-rollback of the policy file. Changes to `handfest verify`, which checks a chain without an action or resource and makes no policy claim.

**Prerequisite.** HF-107 must be shipped and integrated before implementation or delivery. It is in main, and the delivery starts from `98be799`, which merges main `874c7a7` into the plan. The draft began on the unmerged candidate, by the operator's decision of 2026-12-22. See [Revision assumptions](#revision-assumptions) and [Unmerged work](#unmerged-work).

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

Given one policy, chain, request, tenant, facts, time, revocations and prior usage, when the decision is made through the library, the CLI, the MCP, command and HTTP enforcement points or the hook, then each reaches the same verdict and policy refusal. A denial leaves a hash-chained ledger record that identifies the policy and the cause, with a receipt that shows refusal code 29, `TrustPolicy`, leaves every quota unchanged and never reaches the protected tool or credential.

Given an operator who edits one owner key, when the next process starts, then its refusals carry a different policy identity and earlier receipts are unchanged. Given a malformed or unknown-version policy, when a surface starts, then it refuses before serving any request.

### US4 Keep an explicit single-tenant deployment working (P1)

Given the public v1 grant used by the [compatibility baseline](../../.brokkr/state/tasks/handfest-roadmap/HF-108-COMPATIBILITY.md) and a single-tenant policy that names its issuer as owner of the resources it covers and requires no evidence, when the recorded twelve-step sequence runs, then verdicts, reasons, receipt hashes and quota state equal those of the same sequence run with the explicit unpinned option on the same revision. Given the same command with neither a policy nor that option, when it starts, then it refuses to run and names both choices. Given the same policy with any one evidence requirement added, when the first otherwise permitted step runs, then it is denied and uncharged.

## Failure cases

| Situation | Required outcome |
| --- | --- |
| Policy file unreadable, over its size limit, malformed, of unknown version, with unknown or duplicate fields or values, no rules, a rule with no owner key or action, an owner entry containing `*`, or no declared tenancy | Refused as a whole, with a typed error, before any ledger write, upstream start or credential load |
| Multi-tenant policy with no tenant, single-tenant policy with a tenant, or a tenant with no policy | The same refusal as above |
| `handfest check`, an enforcement point or the hook started with neither a policy nor the explicit unpinned option, or with both | Refused with its own typed error that names the two choices, before any ledger write, upstream start or credential load. The hook makes this refusal itself and blocks the tool call before `handfest check` runs |
| The hook's unpinned setting holds a value that is not one of its documented on or off values, with or without a policy | The hook blocks the tool call with its own typed error, before `handfest check` runs |
| The hook's policy or tenant setting is set but empty, with or without the unpinned setting | The hook blocks the tool call with its missing-configuration error, before `handfest check` runs. Only an unrecognized unpinned value is reported ahead of it; it is reported ahead of the neither-or-both refusal |
| Well-formed tenant, resource or action with no applicable rule | Recorded denial, uncharged |
| Root signer is not an owner under every applicable rule, including an owner key that appears only at a later hop | Recorded denial, uncharged |
| Required evidence is claimed only or absent on a selected hop, including a result decoded without fresh verification | Recorded denial, uncharged |
| With a policy, evidence on any grant of the chain does not bind to that grant, whether or not a rule selects that hop, including under rules that require nothing | Recorded denial with the typed binding cause, never treated as merely absent or as satisfied, and uncharged |
| Existing check fails (expired, revoked, wrong actor, attenuation, action, resource, condition, missing fact, limit) | The existing denial, with its existing reason |
| Ledger or revocation integrity fails | The existing typed error. No permit |
| With a policy and a witness setting that keeps checkpoints, the ledger was rolled back behind its latest checkpoint, or a checkpoint sidecar that the setting requires is missing or empty | The existing integrity error, as without a policy, whatever the policy would have ruled. No receipt, charge or checkpoint is added |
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
- **FR-011** (US3) Every surface in Scope applies one definition of the rule and accepts one policy format. A surface cannot silently ignore a supplied policy or tenant: it applies them or refuses to run. The policy applies in every decision mode of a surface, including every witness setting of a ledger that has one, from turned off to strict. Applying the policy removes no check that the same setting makes without it: a witnessed ledger is still validated against its checkpoints before anything is written, and a permit still adds a checkpoint when one is due. A long-running enforcement point applies the policy loaded at startup to every decision, including after chain reload. With a policy, MCP tool discovery also omits a tool whose refusal is certain at discovery, as defined under Discovery certainty; the call-time ruling remains authoritative. The hook passes its operator-configured policy and tenant to `handfest check` and blocks the tool call if they are configured but unusable. `handfest check`, the three enforcement points and the hook refuse to run unless the operator supplies either a policy or an explicit option that says to run unpinned. Neither, or both, is an error. Omission never selects unpinned operation.
  **Discovery certainty.** When the tool mapping fixes the resource, refusal is certain if the policy refuses that action on that resource. When the resource comes from call arguments, consider the rules that match tenant, resource kind and action. Refusal is certain if, for every pattern the leaf grant allows for that resource kind, each of these rules that would admit the chain by itself has no effect there: either no resource matches both patterns, or one rule that refuses the chain covers every resource of the grant's pattern or of the admitting rule's pattern. With no such rule, or no grant pattern of that kind, refusal is certain. A refusal that follows only from several refusing rules taken together need not be detected. Such a tool may be listed, and its calls are refused. A tool with any permitted resource is never omitted on policy grounds.
- **FR-012** (US4) Signed v1 grants and revocations, KeyIds, mandate IDs, receipt and checkpoint encodings, ledger schema and stored rows are unchanged, and existing public library entry points keep their signatures and behavior. Over an identical prior history, a request that a policy admits produces the same receipt hash and quota changes as without the policy.
- **FR-013** (US4) With the explicit unpinned option and no tenant, `handfest check`, the enforcement points and the hook rule exactly as on the parent revision. Library entry points called without a policy also rule as on the parent revision, and need no option (FR-012). They include the v2 receipt evaluators, which take no policy. Unpinned operation establishes no owner binding and no evidence requirement, and the documentation says so wherever the option or those entry points are described.
- **FR-014** (US4) Documentation states the policy format, combination and precedence rules, every refusal, a single-tenant and a multi-tenant example, the one setting an existing invocation must add, which shipping schemes can satisfy which requirement, the restart needed after a policy edit, and the limits listed under Assumptions. Each shipped MCP server configuration, that is the three MCP JSON templates and the Codex TOML template, names an operator policy file and never the unpinned option. The hook settings template carries no choice: the operator sets the hook's variable, and a hook without a choice blocks. Installation places an example policy among the templates and never creates or changes the operator's policy file.

## Success criteria

- **SC-001** (US1) Permit and denial controls, each a matched pair differing in one input, cover correct and wrong owner, actor, tenant and action on one-, two- and three-grant chains. They include a self-issued root, an owner key only at a later hop, a requester who is the root or an intermediate delegate, one resource bound in two tenants, overlapping rules in both orders, an uncovered resource and action, and a required fact omitted on a chain the policy would admit, which keeps its existing reason. Every denial asserts its exact cause.
- **SC-002** (US2) All six categories are exercised in verified, claimed-only and absent states with each of the three hop selectors, on chains where the root, a middle and the leaf grant differ in evidence. Only verified permits. Evidence moved to an unselected hop, or bound to another grant, does not permit. A result altered after verification is refused as a binding failure on each hop, selected or not, including under a rule that requires nothing, and is reported ahead of unmet evidence. When more than one requirement is unmet, on one hop or several, from one rule or overlapping rules, the cause names the lowest such hop and on it the first unmet requirement in the order under Terms, whatever the order of the rules and of the requirements in them. Categories no shipping verifier establishes are proved with a disposable test verifier and labeled as such.
- **SC-003** (US3) One shared set of cases gives equal verdicts and policy causes through every surface in Scope that can reach a decision on them. A case that a surface already refuses at startup on the parent revision is asserted there as that refusal, with no receipt and no upstream start. For each denial: exactly one new receipt, unchanged counters for every hop, no upstream invocation or credential load, and a passing audit. Concurrent requests with a one-call limit, mixing policy-permitted and policy-refused chains, permit exactly one and charge only that permit. Every decision mode of a surface, including every witness setting, is shown to apply the policy by a permitted case and an uncharged refusal. Under a policy that admits the chain, a revocation recorded in the ledger and one supplied separately each give the existing revoked-mandate denial, uncharged, on every surface that accepts that kind and in every witness setting. With a policy, under each witness setting that keeps checkpoints, a ledger restored behind its latest checkpoint and a ledger whose required sidecar is missing each give the existing integrity error with no new receipt, charge or checkpoint, and a permit adds a checkpoint when one is due.
- **SC-004** (US3) Every invalid policy and tenant combination and every unrecognized unpinned setting in the failure table is refused with its own typed error before any ledger file is created or changed and before an upstream starts. Equal policy content yields one identity on all surfaces; changing an owner, requirement, selector, tenant, resource or action changes it. An unknown format version is refused.
- **SC-005** (US4) On the integrated parent, the baseline's twelve steps are first captured without any change. The candidate then reproduces that capture both with the explicit unpinned option and with the compatible single-tenant policy: two permits, ten denials, and identical verdicts, reasons and quota state. Since HF-110 the programs record v2 receipts, so each captured hash is compared with the v1 receipt rebuilt from the decision recorded at its step, and the two modes give equal hashes. The pinned grant file keeps SHA-256 `d48b9c4f5dfdc39c842912084166e6d070241d9a4108498d248f5cb97768a7a4`. Each of the six requirements added alone turns both permits into uncharged denials. Across every test case, no request denied in unpinned operation is permitted with the policy. Each binary and the hook, started with neither choice and with both, refuses before any ledger file is created or changed and before an upstream starts. The hook does so without running `handfest check`, so its refusal does not depend on the binary it calls.
- **SC-006** (US3) Formatting, locked all-target Clippy, locked workspace tests, affected optional features and the core `no_std` build pass. Changed decision paths, including those compiled only with an optional feature, have 100% line and branch coverage, and removing each new guard fails a named test. So does replacing with an empty set the revocations that any call on a policy-bound path passes toward the gate, and, on a policy-bound witnessed path, skipping the checkpoint validation before the write or the checkpoint due after a permit. No existing test, assertion or timeout is removed, relaxed, ignored, serialized or retried. Each acceptance criterion in the brief is traced to recorded evidence, with tested results separated from assumptions. A medium or higher residual blocks shipment.

## Assumptions

- "Owner" is the operator's statement. Handfest checks a signature from a listed key and nothing about real-world ownership, employment or representation.
- Verified presence and verification mean signed flags checked by the verifier. A real gesture still depends on enrollment and on the device or helper, as HF-107 states.
- No shipping verifier establishes identity, a human signature or an organizational seal, so a policy that requires one of these denies every request made through the shipped binaries. That is intended until a verifier that establishes it exists.
- Neither a permit nor the receipt of a refusal names the tenant or the policy. An auditor can attribute policy denials from the ledger, which records the reason beside the receipt, but cannot tell which policy admitted a permit; the operator must retain policy versions. Receipt versioning (HF-109) and replay (HF-212) own that gap.
- Quota counters stay keyed by mandate, so one chain used under two tenants shares its limits.
- Resource matching is lexical, with the limits already documented for v1 grants.
- The policy adds no integrity protection. Rollback detection is that of the ledger's witness setting. A witnessed ledger detects a rollback behind its latest checkpoint and not one of later entries only, which under batched witnessing can include permits. Without witnessing, restoring an older ledger file is not detected.
- A policy ruling is recorded in the v2 receipt that the ledger writes since HF-110. The v2 receipt evaluators added by HF-109 take no policy.
- Policy file integrity and rollback protection are the operator's filesystem controls, as for mapping files today.
- The linked issues `handfest #20` and `swarmail #448` are external and were not read. These requirements rest on the brief and the repository.

## Revision assumptions

This specification was drafted at `3581cdd17c04b903e9ad92de7793b7aff8d96f6c`, the HF-107 candidate, without current main. It was then rechecked at `66c296fc5c576d98834a63d4e45ac88495b1d6da`, which merges main `77b81c18d7a02b0979e6d5b4a2559ae901d36a36`. The delivery revision is `98be79908159a39ff5a58b351b131c2d61ab1dfb`, which merges main `874c7a7547d9f02f287d8737d0e2ba544aa1bf7b` into the plan. Each row below was checked on the delivery revision by reading source and Git history, as recorded under [Recheck on the delivery revision](#recheck-on-the-delivery-revision). Nothing was compiled and no test was run.

| ID | Assumption taken from the draft revision | Used by | Result on the delivery revision |
| --- | --- | --- | --- |
| RA-1 | A verified grant can be asked whether it satisfies each of the six categories; only verified satisfies, and the inquiry can return a binding error for any grant that carries evidence, whichever category is asked (`VerifiedMandate::satisfies` in `crates/handfest-core/src/evidence.rs`) | FR-005 to FR-007, SC-002 | Holds. `evidence.rs` and `evidence/properties.rs` did not change. The declared order of the requirement names is the order under Terms |
| RA-2 | Evidence attached by the verifier is retained through chain verification in the CLI and enforcement points, registry dispatch and chain replacement | FR-007, FR-011 | Holds by reading. No anchor, PEP, MCP or CLI product source changed |
| RA-3 | FIDO2 and SSH security-key schemes verify presence and only claim verification; WebAuthn P-256 verifies both; the other schemes establish neither; no shipping scheme establishes identity, signature or seal | US2, SC-002, Assumptions | Holds. The verifiers did not change and section 2 of the [evidence reference](../../docs/reference/verified-evidence.md) agrees. That section speaks of human and organization actors. The source attaches the two authenticator flags for any signing actor kind, agents included |
| RA-4 | An equal legacy result without fresh verification reports every category absent | Failure cases | Holds |
| RA-5 | Receipts are v1 only, with a hashed free-text denial reason and no tenant or policy field | FR-009, FR-010, FR-012 | **Changed.** HF-109 added a second format, `ReceiptV2`, produced by `authorize_v2`, `authorize_v2_with_revocations` and `build_denial_receipt_v2`. It carries a closed refusal code and no reason text, tenant or policy field. No ledger or surface writes it. `SqliteLedger` still writes v1 |
| RA-6 | The gate checks chain validity, then revocations, request syntax and each hop's terms; pre-decision denials rank chain failure, then revocation, then mapping error | FR-008 | Order holds, now in `gate/evaluation.rs`. **Changed within revocation:** HF-102 applies the earliest admitted cutoff, the later of `EFFECTIVE` and the proof start, also when recorded and supplied copies of one revocation merge |
| RA-7 | The decision surfaces are those listed in Scope; v1 grants have no tenant; no trust policy, owner pin or evidence requirement exists yet | Scope, FR-011, FR-013 | Holds for the surfaces. The v2 evaluators are library functions, not surfaces |
| RA-8 | The pinned v1 grant fixture exists with the digest in SC-005 (checked here). The baseline sequence was measured on upstream `6a24078` and candidate `590fe01`, neither of which is this revision, and the upstream commit is not in this checkout | US4, SC-005 | Digest matches. **Changed:** upstream `6a24078` and candidate `590fe01` are both in this checkout now. The baseline was not rerun and stays open |
| RA-9 | No other roadmap delivery is present, including HF-102 revocation precedence, HF-109 receipts and HF-110 reconciliation | FR-008, FR-012, Non-goals | **Changed.** HF-102, HF-104, HF-105, HF-107, HF-109, HF-901, HF-905, HF-906 and HF-908 are present. HF-101, HF-103, HF-106, HF-110, HF-201, HF-902, HF-903, HF-904, HF-907, HF-909 and HF-910 are not |
| RA-10 | `specs/070-hf-108` is free. `069-hf-107` is the only newer delivery record and delivery branch visible here | Delivery record | Holds. Only this change uses 070 and no local `delivery/070-hf-108` branch exists. **Changed:** delivery records 071, 124, 128, 129 and 131 are now present |
| RA-11 | Likely change sites are close to the 800-line ceiling: `crates/handfest-cli/src/main.rs` 797, `crates/handfest-ledger/src/sqlite.rs` 791, `crates/handfest-core/src/gate.rs` 769. `run` in the CLI `main.rs` is 100 lines, at the function limit | Design and tasks, SC-006 | **Changed:** `gate.rs` is 469 lines after its evaluation code moved to `gate/`. `sqlite.rs` is 789 lines after the read-only check changed. `main.rs` 797 and `run` at 100 lines hold |
| RA-12 | A witnessed ledger can have witnessing turned off, in which case it delegates to the inner ledger's evaluation. The witnessed `check` path is compiled only with the optional `witness-ots` feature, which `ci.yml` does not enable. The release workflow builds all features | FR-011, SC-003, SC-006 | Holds. `anchored.rs` and both workflows did not change |
| RA-13 | The KeyId syntax accepts `*`. The shipping verifiers inspected derive hexadecimal key values, so none can produce it | FR-004, failure cases | Holds |

## Recheck after HF-107 merges

Before implementation starts, on the main revision that contains the shipped HF-107:

1. Compare the evidence types, inquiry results, error variants and requirement names with RA-1, RA-2 and RA-4, including anything changed by HF-107 review repairs.
2. Re-establish the scheme matrix of RA-3 from the shipped verifiers and reference, and the key forms of RA-13.
3. List the changes to the gate, ledger, engine, CLI, enforcement points and hook, and recheck RA-6, RA-7, RA-12 and every planned path against them.
4. Determine which of HF-102, HF-104, HF-109, HF-110, HF-903, HF-905 and other deliveries are present. Recheck precedence, receipt format, denial attribution and quota behavior against each (RA-5, RA-9).
5. Recheck the fixture digest and rerun the twelve-step baseline on that parent before any change. Report any difference from the recorded two permits and ten denials (RA-8).
6. Recheck that the number 070 is still unused and that file-size and function-size ceilings leave room on the planned paths (RA-10, RA-11).
7. Rerun independent analysis. A difference that changes a requirement returns to specification.

### Planning-time results of 2026-12-22

This table and the design and task rows below record what specification found before design and tasks revisited their artifacts. Counts and "today" statements in them are of that state. Design has since settled its rows in the [plan's settlement table](plan.md#recheck-on-the-planning-revision), and tasks carried theirs in `aa6f67a`. The later hand-offs under [Analysis findings at 47e9542](#analysis-findings-at-47e9542) were settled by `c23c5f0` (design) and `45f7696` (tasks). Each later analysis has its own heading below. The plan's section of the same name says what design settled and which task carries the rest.

| Step | Result on the planning revision | State |
| --- | --- | --- |
| 1 | RA-1, RA-2 and RA-4 hold. The evidence module is the one the draft read, so no review repair changed it | Done |
| 2 | RA-3 and RA-13 hold | Done |
| 3 | No ledger, CLI, PEP, MCP, exec, HTTP, anchor, hook or workflow product source differs from the draft revision. The differences are in core: the gate split, the v2 receipts of HF-109, revocation precedence of HF-102 and interval work of HF-104. RA-6 and RA-7 changed as shown, RA-12 holds. Planned paths: 50 exist and 24 proposed ones are free; with the three documents design then added, 53 exist. The documents changed, see the [design rows](#design-rows) | Done |
| 4 | RA-5 and RA-9 changed. HF-102 keeps the order of causes and changes which revocation copy applies. HF-109 leaves ledger receipts, attribution and quotas on v1. HF-110 is absent | Done |
| 5 | The fixture digest matches. The twelve-step baseline needs a build | Digest done. **Baseline open for the implementer** |
| 6 | RA-10 holds, RA-11 changed | Done |
| 7 | Analysis ran at `47e9542` and returned [findings](#analysis-findings-at-47e9542), corrected by `c23c5f0` and `45f7696`. Each later run has a dated heading, [45f7696](#analysis-findings-at-45f7696) and [fb645b8](#analysis-findings-at-fb645b8), with its findings and where they were settled. The analysis headings stop at fb645b8; the findings of later runs concern wording and are kept in the run record. Review then returned the [findings at bbf8807](#review-findings-at-bbf8807), answered by `7fd755d` and `49b7baf`, and the [findings at 49b7baf](#review-findings-at-49b7baf). The planning run was concluded after that review | Planning acceptance belongs to the delivery run's analysis and review |

The commission says that HF-107 changed the revocation and witness paths after the draft revision. This checkout does not show that for product source: between `3581cdd17` and `77b81c1` the ledger and CLI witness code is identical, and the one revocation change is HF-102 in `crates/handfest-core/src/revocation.rs`. Any HF-107 change to those paths was therefore already in the draft revision. Clarification repeated the comparison and agrees: the commits after `3581cdd17` change revocation tests under the ledger, CLI and MCP crates, but no ledger, CLI, PEP or proxy product source.

### Design rows

Design owns these. DA-1, DA-3, DA-4, DA-8 to DA-11 and DA-14 hold by reading. DA-2 and DA-13 hold as far as reading goes: the named items are public and unchanged, but that a disposable verifier and test signer are accepted, and that the pattern test is exact, is shown only by running. DA-5, DA-6, DA-7 and DA-12 changed.

| ID | Row | Correction owed |
| --- | --- | --- |
| D-1 | DA-5 | There are two receipt formats. The planned policy denial still uses the v1 builder, the private `build_receipt` at `crates/handfest-core/src/gate.rs:407`, which also serves `authorize_with_revocations` and `build_denial_receipt`, the two calls the ledger makes. Add `authorize_v2` and `authorize_v2_with_revocations` (`gate.rs:278`, `:300`) to the policy-free entry points under FR-013. `docs/reference/decision-receipts.md` describes them and is not in the manifest. `docs/reference/verified-evidence.md:37` describes `authorize` and `SqliteLedger`; decide whether it needs the same note |
| D-2 | DA-6 | `gate.rs` is 469 lines, not 769. `main_tests.rs` is 1991, not 1994 |
| D-3 | DA-7 | The new guide `docs/guides/folder.md` runs `handfest check` at lines 110 and 119 and starts `handfest-mcp` at lines 196 to 207. Add it to the manifest, the documentation work and its proof. Without the added setting all three refuse |
| D-4 | DA-12 | `README.md` has no dependency graph and no command of a gated binary now. Drop that graph correction and its documentation check, which can never pass. In `ARCHITECTURE.md` the `CLI -->` edges are at lines 89 to 92 and the `tools/list` sentence at line 176. `docs/security-model.md` lines 17 and 124 and `docs/reference/cli.md` lines 5, 225, 252 and 276 hold. A new diagram at `ARCHITECTURE.md:7` shows enforcement without a policy step; decide whether to extend it |
| D-5 | Plan and research wording | Both give HF-107's open review as a reason not to edit `evidence.rs`. HF-107 has shipped. The choice can stand on another reason |
| D-6 | Guard table | [Review finding 1](#review-findings-at-bbb4b0e) needs a control for each forwarding call. Controls are missing for calls 6, 7, 8 and 10 of the [forwarding calls](#forwarding-calls) |
| D-7 | Shared revoked rows | The cutoff must be at or before the evaluation time (HF-102). On a witnessed ledger the revocation must be recorded through the same witness setting, or the missing checkpoint refuses the call before any ruling |
| D-8 | Contracts resolution table | The single-tenant case of `trust_tenant_forbidden` is listed above `trust_tenant_invalid`, which wins for it. Split that row |
| D-9 | Revision text | Plan, research and quickstart still describe the draft revision. Name the planning revision |

The six statement checks and the code loop that the quickstart then held were run on the unchanged planning revision, and all failed. The `README.md` graph check failed because the graph is gone (D-4), not because a correction is missing. Design has since dropped that check and added others; the quickstart now holds thirteen statement checks and the code loop, and analysis found that each fails on the unchanged tree.

### Task rows

Tasks owns these. TA-1 and TA-4 to TA-9 hold by reading; whether the unit tests of TA-1 still compile after the move needs a build. TA-2, TA-3 and TA-10 changed.

| Row | Correction owed |
| --- | --- |
| TA-2 | Add the guide of D-3. The `CheckArgs` literals are at lines 1319 and 1463 of `main_tests.rs`, not 1338 and 1480. The `Cli` literal at `crates/handfest-http/src/main.rs:403` holds. The new test modules build neither |
| TA-3, TA-10 | `main_tests.rs` is 1991 lines. `mcp_tests.rs` 2011 and the hook suite 1858 hold. Line numbers move as in D-4 |
| Text | Name the planning revision, carry D-1, D-3, D-4 and D-6 into the tasks, and update the checklist's statement that current main was not examined |

Still open for the implementer, because each needs a build, a test run or a baseline: the test name inventories and capture of T001, the twelve-step baseline, the compile and run halves of DA-2, DA-13 and TA-1, and every proof task.

### Recheck on the delivery revision

The seven steps under [Recheck after HF-107 merges](#recheck-after-hf-107-merges), carried out on `98be799` by reading source and Git history. Nothing was compiled.

| Step | Result | State |
| --- | --- | --- |
| 1 | RA-1, RA-2 and RA-4 hold | Done |
| 2 | RA-3 and RA-13 hold | Done |
| 3 | From main `77b81c1` to `874c7a7` the only product source line that changed is the read-only check in `crates/handfest-ledger/src/sqlite.rs`, a `rusqlite` API change. No hook, plugin, script or workflow changed. RA-6, RA-7 and RA-12 hold. The manifest's 55 existing paths exist and its 24 proposed ones are free | Done |
| 4 | HF-908 is new. It adds a core test assertion and no product change. RA-5 and RA-9 otherwise read as above | Done |
| 5 | The fixture digest matches. The twelve-step baseline needs a build | Digest done. **Baseline open for the implementer** |
| 6 | Only this change uses 070. No local `delivery/070-hf-108` branch exists. RA-11 holds with `sqlite.rs` at 789 lines | Done |
| 7 | Independent analysis runs again on the artifacts of the delivery revision | **Open** |

What else changed between those two main revisions, for the artifacts that state it:

- Tests from HF-107's guard work and HF-908 were added under the anchors, CLI, core and ledger test directories, and a popup timing test was corrected. A test name inventory taken for the planning revision is out of date.
- `serde_json` is 1.0.157, `serde` 1.0.230 and `rusqlite` 0.41.1 with SQLite 3.54.1, so `Cargo.lock` changed. The minimum Rust version is 1.89, up from 1.88, also in `docs/status.md` and the quickstart guide.
- Line numbers in `sqlite.rs` after the changed check are two lower. The [forwarding calls](#forwarding-calls) state the present ones.

## Unmerged work

Each statement below assumes the story's absence. Recheck the named items when one of them is merged into the delivery parent.

HF-101, HF-106 and HF-909 have merged since, in main `096e08746ea79b0a279100f48628b1ef6c7570bf`, which `86442f6` brings in. Their rows were rechecked on that tree:

- **HF-909** adds two tests and changes no verifier, so the scheme matrix stands. The inventory grew by those tests alone.
- **HF-106** replaces no verifier. The fixture digest and the line links hold. Its review packet lists `Cargo.lock`, `gate.rs` and `lib.rs`, which this change edits. The packet stays valid at its own commit and is reissued once before the v0.1 rehearsal. The decision record's sentence that no production code calls `satisfies` is corrected then too.
- **HF-101** moved statements in four documents. The merge joined them, one row of `docs/status.md`, three revision notes and one check of the [quickstart](quickstart.md) were corrected after the landing review.

| Story | What depends on it | If it lands first |
| --- | --- | --- |
| HF-110, persisted charge commitments | FR-009, FR-010 and FR-012: the ledger writes v1 receipts whose denial reason carries the policy cause, and schema and rows do not change. SC-005's receipt hashes. In the design, the unchanged state of the [data model](data-model.md#state-and-constraints), the old-ledger row of [contract compatibility](contracts/README.md#compatibility), DA-4, DA-5 and both ledger splits. In the tasks, T009 to T011 and the baseline of T001 and T032. Its [brief](../../backlog/stories/HF-110.md) persists charges in the decision transaction, so the policy path would have to persist them too, with none for a denial | Delivered as [HF-110](../072-hf-110/spec.md), which is the return to specification that this row asked for. The ledger writes v2 receipts. A policy denial has code 29, and FR-010's cause is recorded beside the receipt and covered by the ledger entry hash. The unchanged encodings, schema and rows of FR-012 describe HF-108 alone. Both change the same ledger transaction |
| HF-910, ledger lock and journal errors on slow storage ([record](../../docs/reference/p256-conformance.md#failed-attempts)) | SC-003's concurrency trial, where a ledger error fails the trial, SC-006's workspace tests and the test run at each commit | Recheck the trial and the gates. Until then they can fail on a slow disk for reasons outside HF-108. The gate keeps temporary test files in memory, so a passing run says nothing about slow disks. This story neither fixes nor waives that |
| HF-907, popup confirmation | No requirement and no planned product path ([brief](../../backlog/stories/HF-907.md)) | `Cargo.lock` or a shared document may need merging, and DA-12 line numbers may move |
| HF-904, installed guidance for a custom home | The installer, template and plugin guide work of FR-014, the installed-template row of contract compatibility, and T024, T030 and T038 ([brief](../../backlog/stories/HF-904.md)) | Recheck `plugins/install.sh`, the templates, the installed `SKILL.md` files and the plugin guides. The policy path that the templates name must follow the selected home |
| HF-902, one encoding for signed and stored revocation fields ([brief](../../backlog/stories/HF-902.md)) | RA-6, FR-012 on stored rows, the revoked cases of SC-003 and calls 5 to 7 of the [forwarding calls](#forwarding-calls) | Recheck revocation decoding, merge and precedence in core and the ledger, and every revocation fixture. A changed stored or signed form returns to specification |
| HF-903, authentication of stored revocations (needs HF-902) | Calls 5 to 7 and 11 of the [forwarding calls](#forwarding-calls), where recorded revocations enter the policy transaction, and the `revoked_ledger` case | The policy path must load recorded revocations the same way as the policy-free path. Recheck both ledger splits. Done when HF-903 merged main `0501436`: both use the one authenticating loader ([record](../../docs/reference/revocation-authentication.md#integration-with-main-0501436)) |
| HF-909, strict SSH regression through evidence integration ([brief](../../backlog/stories/HF-909.md)) | RA-3 and the test inventory and coverage figures of SC-006. No planned product path | Recheck the inventory and the scheme matrix. A verifier change returns to the RA-3 recheck |
| HF-106, cryptographic dependency decision ([brief](../../backlog/stories/HF-106.md)) | No requirement. Its record may edit documents, among them the conformance reference whose line links this change moves | Recheck the documentation statements, line numbers and links. If a verifier is then replaced, recheck RA-3, RA-13, the fixture digest and the test signer of the design |
| HF-101, product brief ([brief](../../backlog/stories/HF-101.md)) | FR-014: `README.md`, `ARCHITECTURE.md`, `docs/status.md` and `docs/security-model.md`, including the root-pinning statement on line 124 | Relocate every statement to correct and every documentation check, and merge the text |
| HF-201, versioned domain vocabulary bound to grants ([brief](../../backlog/stories/HF-201.md)) | FR-001 and FR-003, where patterns mean what they mean in a v1 grant, discovery under FR-011, FR-012 and the baseline of SC-005 | Recheck grant parsing, action and resource meaning and the request type. If a profile changes what an action or resource means, or adds one to the grant or request, return to specification |
| HF-103, deterministic deadline and startup tests | SC-006's workspace tests. `round8_eof_behind_64_notifications_aborts_tools_call_in_o1_without_burning_quota` in `handfest-mcp` is known to depend on load | If it fails, record the output and name HF-103 as owner. Do not change it and do not repeat a gate to obtain a pass. After HF-103 merges, recheck the MCP test paths |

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
| Who is the owner, and where does the tenant come from? | The owner is the verified signer of the root grant, listed by the operator. The tenant comes from the operator, launcher or trusted embedder (FR-002, FR-004) | Brief ("typed operator policy", "owner-root bindings"); [security model](../../docs/security-model.md#L124); v1 grants carry no tenant |
| Does "wrong actor" need an actor list in the policy? | No. The leaf grant still determines the actor, and the brief's actor cases exercise that check under a policy (FR-004, SC-001) | Brief scope is owner-root bindings and evidence requirements; existing leaf check in `crates/handfest-core/src/gate.rs` |
| What does "policy versioning" cover? | An explicit format version and a content identity on denials. Permit receipts cannot record it | Brief; receipt v1 has no field (RA-5); [HF-109](../../.brokkr/state/tasks/handfest-roadmap/HF-109.md) owns receipt versioning |
| What is "the absence of required facts"? | Both an omitted condition fact, denied by the existing check, and absent or claimed-only evidence, denied by the policy (Failure cases, SC-001, SC-002) | Brief acceptance criteria |
| May a policy require evidence no shipping scheme establishes? | Yes. It denies until a verifier establishes it | [Verified evidence reference](../../docs/reference/verified-evidence.md), section 2; the brief's six categories come from HF-107 |
| May planning use the unmerged HF-107 candidate? | Planning only. HF-107 remains a prerequisite for implementation and delivery. It has since shipped and is integrated on the planning revision | Operator decision of 2026-12-22 |
| May existing tests change to meet the explicit choice? | Only as far as the requirements force. An existing invocation of `check`, an enforcement point or the hook gains the explicit unpinned setting, a rule over shipped templates gains the policy flag, and a test may move to another file for a size ceiling. Assertions and timeouts stay, each case still reaches the guard it tests, and none is removed, relaxed, ignored, serialized or retried (SC-006) | Operator ruling Q1 (each existing invocation needs one added setting); FR-014; the delivery commission; [house rules](../../docs/house-rules.md), section 6 |
| Do the v2 receipt evaluators take the policy? | No. They are library entry points, which rule as before (FR-013), and take no policy. Since HF-110 a v2 receipt has code 29, `TrustPolicy`, which names a trust policy as the source of the refusal and not its cause | The operator's ruling on library entry points; the receipt non-goal; [decision receipts reference](../../docs/reference/decision-receipts.md) |

### Review findings of 2026-12-22

The first review of the nine artifacts returned low and informational findings, with no defect in this specification. A medium or higher residual blocks shipment, and the delivery record requires every finding to be resolved before closing. The other artifacts were written before the changes above and were revisited by their phases. These are specification choices and hand-offs, not operator rulings.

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

### Review findings at bbb4b0e

Commits `12d3409` and `2834f36` answer the five points. Each answer was read again against the merged source. Nothing was run.

| Point | Answer on the planning revision |
| --- | --- |
| 1, medium, security: revoked chains on policy-bound paths | The shared cases `revoked_ledger` and `revoked_static` run on every surface that accepts them and in every witness setting; the hook accepts only recorded revocations. HF-109 adds no forwarding call, since no surface uses the v2 evaluators. SC-003 and SC-006 now state the outcome. Design and tasks added the controls for calls 6, 7, 8 and 10 (D-6). Analysis at `47e9542` then found call 11 of the [forwarding calls](#forwarding-calls) without a control. `c23c5f0` added one control for each of its two steps and `45f7696` carried them into the tasks, so every call now has a control. None has been run |
| 2, low: fixed resource ID in tool listing | Confirmed. With the ID dropped, the omitted example of the data model is listed, so the control can fail |
| 3, low: bounded read | Confirmed. The counting reader makes an unbounded read return another error and take more bytes |
| 4, info: invalid tenant with a single-tenant policy | Confirmed: the invalid tenant wins, stated in the contracts and tested by T013. Table wording in D-8 |
| 5, info: evidence requirement after chain replacement | Confirmed: after a reload, a denial shows that the binding still applies and a permit that meets a requirement shows that the evidence survived. Requirements cannot be lost apart from the binding, which holds the whole policy as one value |

#### Forwarding calls

Every call that carries revocations toward a permit on a planned policy-bound path, at its lines on the delivery revision. Controls are those of the [guard table](quickstart.md#guard-removal). Numbers 1 to 10 keep the order of the first list; 11 was added after analysis. Pre-gate denials and the discovery status check do not consult the policy and cannot permit, so they are not listed.

| Call | Forwarding call | Source today | Listed control |
| --- | --- | --- | --- |
| 1 | `check` without a witness, supplied files into the ledger | `cmd_check` in `crates/handfest-cli/src/main.rs:591` and `:611`; `witness.rs:153` | Yes |
| 2 | `check --witness ots` | `witness.rs:174`, feature `witness-ots` | Yes |
| 3 | Witnessed ledger, `Disabled` return | `crates/handfest-ledger/src/anchored.rs:172` | Yes |
| 4 | Witnessed ledger, atomic evaluation | `anchored.rs`, the `AtomicEvalRequest` of the same method | Yes |
| 5 | Recorded revocations loaded in the transaction | `crates/handfest-ledger/src/sqlite.rs:249` | Yes |
| 6 | Supplied revocations merged with the recorded ones | `sqlite.rs:250` | Yes |
| 7 | Merged set passed from the transaction to the rule | `sqlite.rs:252`, planned as `TrustBinding::authorize` | Yes |
| 8 | Policy rule into the existing gate | planned in `crates/handfest-core/src/trust.rs` | Yes |
| 9 | Engine into the ledger | `crates/handfest-pep/src/engine.rs:176` | Yes |
| 10 | Revocation option of each enforcement binary and `with_revocations` of the engine and proxies | `handfest-mcp` `main.rs:259`, `proxy.rs:123`; `handfest-exec` `main.rs:223`; `handfest-http` `main.rs:228`, `proxy.rs:148`; `engine.rs:82` | Yes |
| 11 | Supplied set passed on inside `SqliteLedger`'s policy methods, from the non-atomic method toward the shared transaction | planned; the policy-free analog rebuilds the request at `sqlite.rs:206-214` | Yes |

### Analysis findings at 47e9542

Independent analysis returned one low and three informational findings, none a security gap, and confirmed the answers to review points 2 to 5. It found point 1's detection gap closed and its list of controls one call short. Each finding was read again against the source; nothing was run. The last column is what each later phase was asked to do. Design did it in `c23c5f0` and tasks in `45f7696`.

| Finding | Settled here | Left for a later phase |
| --- | --- | --- |
| `sqlite-ledger-wrapper-forwarding-control` (low) | Call 11 is in the [forwarding calls](#forwarding-calls). SC-006 already requires its control | Design adds it to its forwarding table and guard table, with one control for each step the design makes between the policy method and the shared transaction: emptying the supplied set there fails `hf108_ledger_static_revocation_refused` on the direct path. It names call 11 beside calls 3 to 7 for HF-110. Tasks add it to the revocation controls and T041, with its file (`sqlite_eval.rs`, or `sqlite.rs` if the implementation stays there) |
| `forwarding-status-stale-in-spec` (info) | The status, the control column and the dated recheck records above | Nothing |
| `hook-empty-variable-precedence` (info) | The order of the refusals, under [Failure cases](#failure-cases). A specification choice, not an operator ruling | Design states the order in the hook contract. Tasks carry it in T017, and `hf108 empty variables` asserts `missing_config` for an empty policy variable with and without unpinned, and for an empty tenant variable |
| `quickstart-witnessed-revocation-name` (info) | Nothing: the statement is in the quickstart | Design adds `hf108_check_witnessed_forwards_revocations` to the names that the `witness-ots` run must list |

### Analysis findings at 45f7696

Independent analysis returned one low and two informational findings, none a security gap. It found the answers to the five points of the [bbb4b0e review](#review-findings-at-bbb4b0e) in design and tasks. This specification revision read each finding again against the artifacts and source; nothing was run.

| Finding | Settled here | Left for a later phase |
| --- | --- | --- |
| `unmet-evidence-order-unproved` (low) | SC-002 now states the outcome that FR-003 and FR-008 require when several requirements are unmet. The design's ruling already orders them in a sorted set, but no named case has two unmet requirements, so asking them in document or rule order would pass every named test. The request would still be denied and uncharged, with a cause and receipt hash that depend on rule order | Design adds a [guard row](quickstart.md#guard-removal) that replaces the sorted set with document order, and names the test that fails: two unmet requirements on one hop listed in reverse order; a leaf requirement listed before an unmet root requirement; and two overlapping rules with different unmet requirements, in both rule orders. Each case requires one exact hop and requirement. Tasks add the test to T007 or T008 and the control to T041 |
| `forwarding-status-stale-in-spec` (info) | The status of point 1, the control column of call 11 and the dated hand-off records above | Nothing |
| `checklist-analysis-status-stale` (info) | Nothing: the statement is in the [checklist](checklists/requirements.md) | Tasks replace "has not rerun" with the runs at `47e9542` and `45f7696` and say that the present revision awaits a new one |

### Analysis findings at fb645b8

Independent analysis returned two low and two informational findings, none a security gap. Nothing was run to settle them.

| Finding | Settled here | Settled elsewhere |
| --- | --- | --- |
| `spec-owed-status-stale` (info) | [Planning-time results](#planning-time-results-of-2026-12-22) no longer says that work is owed under one dated heading | Nothing |
| `discovery-empty-chain-unproved` (low) | Nothing: FR-011 already allows omission only for a certain refusal, and an empty chain is always refused | A named core test and a [guard row](quickstart.md#guard-removal), carried by T008 and T041 |
| `discovery-owner-control-missing` (info) | Nothing: SC-006 already requires the control | A guard row for the owner comparison in discovery, carried by T041 |
| `installer-policy-preservation-unproved` (low) | FR-014 now states that installation never creates or changes the operator's policy file. Until then only T024 held that rule | A hook-suite case and a guard row, carried by T030 and T041 |

### Review findings at bbf8807

Review returned one medium finding, which is security-relevant, one low and two informational ones. It found no planned fail-open and no defect in this specification, and it confirmed the answers to the five points of the [bbb4b0e review](#review-findings-at-bbb4b0e). A medium or higher residual blocks shipment. Each finding was read again against the artifacts and source on the planning revision; nothing was run.

| Finding | Settled here | Left for a later phase |
| --- | --- | --- |
| `hook-choice-control-unobservable` (medium, security-relevant) | Confirmed. With the hook's own exactly-one check removed, the hook forwards no choice or both and the candidate binary answers with the same code and exit 2, so no stated assertion of `hf108 hook choice` fails. An older binary given no flag would run unpinned, and no case would show it. The [failure table](#failure-cases) and SC-005 now require the refusal to happen before `handfest check` runs | Design makes the [guard row](quickstart.md#guard-removal) observable: the case runs the hook against a stand-in for `handfest` that records each call and permits, with neither choice and with both, and requires exit 2, the exact choice code, both variable names in the message and no recorded call. Tasks carry this into T029, T033 and T041 |
| `evidence-doc-links-outside-manifest` (low) | Confirmed. Line links in `docs/reference/p256-conformance.md` and `docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md` point into `crates/handfest-cli/tests/cli_tests.rs`, and the second also into the CLI `main.rs`; T016 and T015 move those lines, and neither document is in the manifest. A search of tracked documents outside `specs/` found no other one with a line link into a planned path | Design adds both to the manifest and to DA-12, which changes the count of existing paths from 53 to 55. Tasks add both to T037 and check the links in T039 |
| `binding-install-controls-missing` (info) | Nothing: SC-006 already requires a control for each guard | Design adds one [guard row](quickstart.md#guard-removal) for the policy dispatch in `GateEngine::authorize_at` and one for the binding installation in each of `McpProxy::with_trust_policy` and `HttpProxy::with_trust_policy`, each failing on the shared case `other_owner`. Tasks carry them into T041 |
| `rule-identity-order-undefined` (info) | Nothing: by FR-003 no ruling depends on the answer | Design states in the [data model](data-model.md#policy-document) whether two rules that differ only in list order are identical, and binds the duplicate-rule fixture to that |

### Review findings at 49b7baf

Review returned one medium finding, which is security-relevant, and three informational ones. It found no planned fail-open and no defect in this specification's requirements. A medium or higher residual blocks shipment. Each finding was read again against the artifacts and source on the delivery revision. The last column is what a later phase is asked to do; the design plan and task list show whether it is done.

| Finding | Settled here | Asked of a later phase |
| --- | --- | --- |
| `witnessed-prewrite-validation-unproved` (medium, security-relevant) | Confirmed by reading. Rollback and sidecar refusal of a witnessed ledger live in the hook that the caller of the atomic evaluation passes before the insert (`crates/handfest-ledger/src/anchored.rs:198`). The planned policy path is a second caller, which the existing rollback tests do not reach, so a hook that loaded checkpoints and skipped the checks would permit and charge a one-call grant again after a rollback with every planned test passing. The [failure table](#failure-cases), FR-011, SC-003 and SC-006 now state the outcome | Design and tasks require, on the policy-bound path under strict and batched witnessing, an integrity error with no receipt, charge or checkpoint for a ledger rolled back behind its latest checkpoint and for a required but missing sidecar, and a checkpoint after a permit when one is due, each with a guard-removal row and control |
| `engine-builder-control-missing` (info) | Nothing: SC-006 already requires a control for each guard | Design adds a guard row for `GateEngine::with_trust_policy` returning the engine unchanged, and tasks carry the control |
| `toolchain-availability-statement` (info) | Nothing: the statements are in the plan, quickstart and research | Say only that nothing was compiled for the design |
| `planning-row-status-stale` (info) | [Planning-time row 7](#planning-time-results-of-2026-12-22) records what answered the earlier findings and claims no open answer | Nothing |

An adversarial reviewer built a throwaway prototype of the core rule, discovery and the ledger split and reported no design error. That is evidence about the design only and closes no task or assumption here.

### Checked

- Actor, authority and trust inputs: FR-002 to FR-004.
- Normal and refusal paths, precedence and pre-decision denials: FR-008, FR-009 and Failure cases, against `crates/handfest-core/src/gate.rs` and `crates/handfest-pep/src/engine.rs`.
- Boundaries and surfaces: Scope, against the CLI `check` command, the MCP proxy and the Claude Code hook.
- Concurrency: FR-009 and SC-003.
- Review follow-up: the binding inquiry, the KeyId syntax, the witness modes, the CI features and the length of `run` were read from source. Nothing was compiled or run.
- Compatibility: FR-012, US4 and SC-005. The fixture digest matches. The twelve-step baseline was not rerun.
- Clarification of the revised specification: all nine first-review findings have a row above, and RA-1, RA-11, RA-12 and RA-13 match source. Both `check` modes require a ledger, so each can record a denial. The every-hop binding rule agrees across the failure table, FR-007, FR-008, FR-010 and SC-002. No new question arose. Nothing was compiled or run.
- Delivery prerequisites: HF-107, shipped, and the recheck list above, carried out against main `77b81c1` as far as reading allows.
- Clarification of the specification rechecked on the planning revision: the product diff from `3581cdd17` to `77b81c1`, the revocation forwarding calls, the reload, discovery, bounded-read and tenant-precedence answers, the manifest count of 50 existing and 24 free paths, the fixture digest and the unmerged-story briefs. The rows owed by design and tasks change no requirement. No new question arose. Nothing was compiled or run.
- Measurable success: SC-001 to SC-006. SC-001 now names the omitted-fact case, and the US2 example no longer implies that two key schemes can sign the same words.
- Clarification in the continuing run, on `d3d466e`: product source, tests and manifests equal those of the planning revision `66c296f`, and from `3581cdd17` to `77b81c1` no non-test source under the CLI, ledger, PEP, MCP, exec, HTTP or anchor crates changed. The [forwarding calls](#forwarding-calls) were listed again from source: calls 1 to 7, 9 and 10 are at the stated lines, 8 and 11 are planned, and no other call toward a permit was found. Chain replacement keeps the supplied set, and no enforcement point checks revocation at startup. The five points of the [bbb4b0e review](#review-findings-at-bbb4b0e) read as that table states. The line counts of RA-11, the fixture digest and the manifest count of 53 existing and 24 free paths match. The hand-offs under [Analysis findings at 47e9542](#analysis-findings-at-47e9542) were then still open in the design and task artifacts and passed to those phases. No new question arose. Nothing was compiled or run.
- Specification revision after analysis at `45f7696`: the changes since `66c296f` touch only this change directory. The call sites in the [forwarding calls](#forwarding-calls) were searched again in the product source: calls 1 to 7, 9 and 10 are at the stated lines, 8 and 11 are planned, and no unlisted call toward a permit was found. The guard table and task list carry a control for each call, call 11 with two. The fixture digest matches, and no commit for HF-110, HF-910, HF-907 or HF-904 is in any local ref, so [Unmerged work](#unmerged-work) stands. Nothing was compiled or run.
- Clarification after that revision, on `5ed6824`: outside this change directory the tree equals main `77b81c1`. `3581cdd17` is an ancestor of it, and the only non-test source under `crates/` that differs between them is in core. The call sites of calls 1 to 7, 9 and 10 in the [forwarding calls](#forwarding-calls) were read again at their stated places, chain replacement in the engine keeps the supplied set, and a search of the product source found no unlisted call toward a permit. The hook passes `check` no revocation option, so it reaches recorded revocations only. The answers to the five points of the [bbb4b0e review](#review-findings-at-bbb4b0e) were compared with the contracts, data model, guard table and tasks and hold as written. The line counts of RA-11, the fixture digest and the manifest count of 53 existing and 24 free paths match, and no local ref names a commit for HF-110, HF-910, HF-907 or HF-904. The hand-offs of `unmet-evidence-order-unproved` and `checklist-analysis-status-stale` under [Analysis findings at 45f7696](#analysis-findings-at-45f7696) are still open in the quickstart, task list and checklist and pass to design and tasks. No new question arose. Nothing was compiled or run; only the structural `clarify` check of the artifacts was run.
- Specification pass after review at `bbf8807`: outside this change directory the tree still equals main `77b81c1`, so the planning revision stays `66c296f`. The [forwarding calls](#forwarding-calls) were searched again in the product source: calls 1 to 7, 9 and 10 are at the stated lines, 8 and 11 are planned, and the hook passes no revocation option. The other hits record a denial, forward to the same methods, belong to the policy-free path or serve the v2 evaluators, so no unlisted call toward a policy-bound permit was found. The answers to points 2 to 5 of the [bbb4b0e review](#review-findings-at-bbb4b0e) were read in the data model, contracts, guard table and tasks and hold. The fixture digest and the manifest count of 53 existing and 24 free paths match, and the local refs show no work for HF-110, HF-910, HF-907 or HF-904. No new question arose. Nothing was compiled or run; only the structural `specify` check of the artifacts was run.
- Clarification after the specification pass at `bbf8807`, on `3416bc2`: outside this change directory the tree equals main `77b81c1`. The one behavior that pass made explicit, that the hook refuses neither or both choices itself, agrees with US4, FR-011, FR-013, SC-005 and step 3 of the [hook contract](contracts/README.md#hook), so no design behavior changes. The hook source runs `handfest` only once, after its own checks, so the refusal can precede it. The [forwarding calls](#forwarding-calls) were searched again in the product source: calls 1 to 7, 9 and 10 are at the stated places, 8 and 11 are planned, and no unlisted call toward a policy-bound permit was found. The fixture digest and the line counts of RA-11 match, and no local commit message names HF-110, HF-910, HF-907 or HF-904. The four hand-offs under [Review findings at bbf8807](#review-findings-at-bbf8807) are still open in the design and task artifacts and pass to those phases. No new question arose. Nothing was compiled or run; only the structural `clarify` check of the artifacts was run.
- Specification pass for the delivery run, on `98be799`: the merged main changes since the planning revision were read from the Git diff. The one changed product line leaves every requirement as it was. The [delivery recheck](#recheck-on-the-delivery-revision) records the results, and [Unmerged work](#unmerged-work) now covers each story that is not merged. The fixture digest, line counts and manifest counts were recomputed, the call sites in `sqlite.rs` and `anchored.rs` read again, and the unpinned write path was confirmed to return an integrity error for both a rollback and a required missing sidecar. The operator's ruling on Q1 is unchanged. No new question arose. Nothing was compiled or run.
- Clarification for the delivery run, on `28450b7`: outside this change directory the tree equals main `874c7a7`. The one changed product line, the dependency and Rust version changes, the manifest count of 55 existing and 24 free paths, the fixture digest, the line counts of RA-11 and the lines of the [forwarding calls](#forwarding-calls) and of the pre-write hook (`anchored.rs:198`) were read again and match. The sidecar and rollback refusals that the [failure table](#failure-cases) requires of the policy path are those of the existing pre-write validation in `anchored.rs`. Corrected here: the full commit ID of main `874c7a7` under [Revision assumptions](#revision-assumptions), which named no commit; two statements about a missing toolchain; and the security model citation, now line 124, where the root-pinning statement is. The [brief](../../.brokkr/state/tasks/handfest-roadmap/HF-108.md) cites line 123, and DA-12 of the design plan still says that this specification does. The brief names the branch `delivery/070-hf-108`; the run works on `planning/070-hf-108`, and the choice of branch changes no requirement. The four [findings at 49b7baf](#review-findings-at-49b7baf) ask nothing further of this specification; the first three still pass to design and tasks. No material question is open. Nothing was compiled or run; only the structural `clarify` check of the artifacts was run.

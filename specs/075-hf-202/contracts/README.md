# HF-202 contracts · Embedding, decisions, receipts and compatibility

## Interface

Signatures are the design; private helpers are free.

### Core (`handfest_core`)

```rust
// profile (re-exported from the proposed profile/observation.rs)
pub struct ProfileObservation {
    pub value: Scalar,
    pub unit: Option<String>,
    pub producer: String,
    pub resource_kind: String,
    pub resource_id: String,
    pub observed_at: i64,
    pub max_age_seconds: u64,
    pub profile: ProfileDigest,
}
pub enum Supplied { Observed(ProfileObservation), Unverified, Unknown }
impl ProfileFacts {
    pub fn insert_verified(&mut self, field: impl Into<String>, observation: ProfileObservation)
        -> Result<(), DuplicateObservation>;
    pub fn insert_unverified(&mut self, field: impl Into<String>) -> Result<(), DuplicateObservation>;
    pub fn insert_unknown(&mut self, field: impl Into<String>) -> Result<(), DuplicateObservation>;
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Supplied)>;
}
impl<'a> ResolvedProfiledChain<'a> {
    pub fn required_fields(&self) -> impl Iterator<Item = &'a str>; // ascending, no context.time
}

// receipt
pub struct EvidenceBlinding(/* private [u8; 32] */);
impl EvidenceBlinding { pub const fn new(bytes: [u8; 32]) -> Self; }

// gate (proposed gate/profiled.rs; authorize_profiled keeps its signature)
pub struct ProfiledInputs<'a> {
    pub request: &'a ActionRequest,
    pub facts: &'a ProfileFacts,
    pub usage: &'a QuotaSnapshot,
    pub revocations: &'a RevocationSnapshot,
    pub prev_receipt_hash: Option<MandateId>,
    pub blinding: EvidenceBlinding,
    pub now: i64,
}
pub struct ProfiledDecisionV2 {
    pub verdict: Verdict,
    pub receipt: ReceiptV2,
    pub refusal: Option<ProfileRefusal>,
}
pub fn authorize_profiled_v2(
    resolved: &ResolvedProfiledChain<'_>,
    inputs: &ProfiledInputs<'_>,
) -> ProfiledDecisionV2;
/// The denial of the first failing check that precedes the observations, or `None`.
pub fn refuse_before_observations(
    resolved: &ResolvedProfiledChain<'_>,
    inputs: &ProfiledInputs<'_>,
) -> Option<ProfiledDecisionV2>;
```

`verdict` carries the reason that `authorize_profiled` gives for the same inputs: the ordinary text of a runtime, revocation or syntax denial, or exactly the refusal code. `refusal` is present only for the latter. No profiled entry point takes a trust policy, so none establishes an owner binding or an evidence requirement.

`refuse_before_observations` covers runtime proof, actor, revocation, request syntax and request vocabulary. It reads neither `facts` nor `usage`. When it returns `Some`, that value equals `authorize_profiled_v2` of the same inputs, receipt bytes included. `None` is not a permit: neither the observations nor the signed grants have been judged.

### Embedding (`handfest_pep`, proposed `facts.rs`)

```rust
pub struct FactQuery<'a> {
    pub request: &'a ActionRequest,
    pub profile: &'a ProfileRef,
    pub fields: &'a [&'a str],
}
pub struct FactsUnavailable;
pub trait FactProvider {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable>;
}
pub struct HostState<'a> {
    pub usage: &'a QuotaSnapshot,
    pub revocations: &'a RevocationSnapshot,
    pub prev_receipt_hash: Option<MandateId>,
    pub blinding: EvidenceBlinding,
}
pub struct ProfiledEvaluation { pub decision: ProfiledDecisionV2, pub facts: ProfileFacts }
pub fn decide_profiled<P: FactProvider + ?Sized, C: Clock + ?Sized>(
    resolved: &ResolvedProfiledChain<'_>,
    request: &ActionRequest,
    provider: &mut P,
    clock: &C,
    state: HostState<'_>,
) -> ProfiledEvaluation;

// chain.rs
pub fn verify_profiled_mandate_chain_with<V: AnchorVerifier + ?Sized>(
    verifier: &V, signed: &[SignedMandate]) -> Result<Vec<VerifiedMandate>, PepError>;
pub fn verify_profiled_mandate_chain(signed: &[SignedMandate])
    -> Result<Vec<VerifiedMandate>, PepError>;
```

`decide_profiled` reads the clock and applies `refuse_before_observations`. On a denial it returns it, decided at that reading, with empty facts and without calling `observe`. Otherwise it calls `observe` exactly once, even for an empty field list, reads the clock again and returns `authorize_profiled_v2` at that second reading, which can still refuse on an earlier check. It records nothing, charges nothing and holds nothing still: a permit is not an enforced permit. Revocations and usage are those the host passed in, so a revocation that arrives during the lookup is not seen. `Err(FactsUnavailable)` discards whatever the source held and marks every field of the query unknown. The loader checks each envelope and its verifier postconditions, then the chain structure. The host then calls `resolve_profiled_chain` with its trusted registry. The loader does not check who may own the resource: the host passes only chains whose root signers it trusts (HF-203). Revocations come from the existing `verify_revocations_with`.

The errors are the existing `PepError::Anchor` and `PepError::ChainStructure` for loading, `ProfileChainError` for resolution and `DuplicateObservation` for insertion. A decision itself does not fail: every outcome is a receipt.

### Definition member

A fact may add `"max_age_seconds": 300`. It must be a positive integer token of at most `9223372036854775807` (`i64::MAX`), read by the existing `parse_canonical_json_int`. `0`, a negative number, a fraction, an exponent, a string, `null` and every larger integer, whatever its length, give `DefinitionError::MaxAge`. The member's form is judged first, with the other members of the fact, so a malformed member gives `MaxAge` on every field, `context.time` included. A well-formed limit on `context.time` gives `DefinitionError::Clock`. The registry reports each as `profile_invalid_definition`. The host limit on an observation is any `u64`.

### Refusals

The first failing check gives the reason, in the order of this table. Hop and field name the earliest grant that needs the field. A refusal charges nothing.

| Reason | Code | Name |
| --- | ---: | --- |
| `profile_context_required` | 30 | `ProfileContextRequired` |
| `profile_undeclared_action` | 31 | `ProfileUndeclaredAction` |
| `profile_undeclared_resource_kind` | 32 | `ProfileUndeclaredResourceKind` |
| `profile_incompatible_action_resource` | 33 | `ProfileIncompatibleActionResource` |
| `profile_resource_out_of_scope` | 34 | `ProfileResourceOutOfScope` |
| `profile_fact_missing` | 35 | `ProfileFactMissing` |
| `profile_duplicate_observation` | 36 | `ProfileDuplicateObservation` |
| `profile_fact_unverified` | 37 | `ProfileFactUnverified` |
| `profile_fact_unknown` | 38 | `ProfileFactUnknown` |
| `profile_fact_producer` | 39 | `ProfileFactProducer` |
| `profile_fact_profile` | 40 | `ProfileFactProfile` |
| `profile_fact_resource` | 41 | `ProfileFactResource` |
| `profile_fact_value` | 42 | `ProfileFactValue` |
| `profile_fact_type` | 43 | `ProfileFactType` |
| `profile_fact_unit` | 44 | `ProfileFactUnit` |
| `profile_fact_future` | 45 | `ProfileFactFuture` |
| `profile_fact_stale` | 46 | `ProfileFactStale` |
| `profile_fact_conflict` | 47 | `ProfileFactConflict` |

Signed-term refusals keep codes 14, 15, 19, 20, 21, 22, 25, 26, 27 and 28. Runtime, revocation and syntax refusals keep their codes.

### Evidence framing

The domain and entry framing of the [receipt reference](../../../docs/reference/decision-receipts.md) do not change: `u64` key length, key, tagged value, in ascending key bytes. `str` is a `u64` length and UTF-8 bytes. Tags 0 to 9 are as before.

| Scope byte | Key after it | Value |
| ---: | --- | --- |
| 21 | none | `07` and the 32-byte profile digest |
| 22 | none | `07` and the 32-byte blinding value |
| 23 | `str(field)`, `u64` index | one item |

An item is `00` (absent), `0B` (unverified), `0C` (unknown) or `0A` followed by these tagged values in order: the scalar; the unit (`00`, or `01 str`); `01 str(producer)`; `01 str(resource_kind)`; `01 str(resource_id)`; `03 i64(observed_at)`; `06 u64(max_age_seconds)`; `07` digest; the definition limit (`00`, or `06 u64`). Each part is self-delimiting. The items of a field are sorted by their bytes and numbered from 0.

A permit and a signed-term refusal also hold the entries of scopes 16 to 20 as before. A refusal before request syntax passes holds no entry of scopes 21 to 23 and is not blinded.

### Recorded inputs

To reproduce receipt bytes and digest offline, keep: the signed chain envelopes; the exact definition bytes; the four request members; every supplied item from `ProfileFacts::iter`, with all members and exact decimal and timestamp values; the signed revocations as one list in the order they were added to the snapshot, because of two proofs of one revocation with the same cutoff the first stays and the digest binds the start of its proof window; prior usage, keeping absent rows and slots absent; the decision time; the previous receipt hash; and the blinding value. Verify the envelopes, resolve, and call `authorize_profiled_v2`. A refusal that `decide_profiled` returned without asking the source replays through the same call, with no items. No clock, source or network is involved. The anchor verification policy (for WebAuthn, the relying party and origins) must be the one used at decision time. The inputs hold confidential values and the blinding value, so protect them as such.

### Documents

`docs/guides/embedding-facts.md` answers issue 20 with every statement of FR-016 and the host duties of the [clarifications](../spec.md#clarifications), among them that the receipt publishes the amount of every summed field to every holder, so a confidential value must not be summed. The receipt reference names `authorize_profiled_v2` and `refuse_before_observations` among the producers of version 2 receipts, says that a summed value is published, and gains codes 30 to 47, the rejected values `0`, `29` and `48..=255`, scopes 21 to 23, blinding, and the older-reader and replay notes. The profile guide changes its `authorize_v2` row and gains the profiled version 2, early refusal and embedding rows, the definition member with its maximum, the new codes and the API changes, the changed result of a second item for one field included. The library-use section of the trust policy reference names `authorize_profiled_v2` and `refuse_before_observations` with the version 2 evaluators that take no policy, and says that `authorize_profiled` and `decide_profiled` take none either, so none of them establishes an owner binding or an evidence requirement. The security model and status page state that an embedder can decide on a profiled grant and that no shipped command enforces one.

## Compatibility

### Bytes

No existing receipt, digest, signed text, definition or shipped example changes. Unprofiled evaluations give the same bytes. A profile-blind denial for missing context keeps its evidence digest and changes its code from 2 to 30, so the same inputs evaluated again give another receipt hash. A stored code 2 still verifies.

### Older readers and verifiers

A reader built from the planning base rejects a frame with a code from 30 to 47 as `ReceiptError::InvalidRefusalCode`. Its cursor keeps its state and it cannot verify anything after that receipt. Upgrade readers before any writer records such a code. No shipped writer on this base records version 2. An earlier verifier rejects a definition with `max_age_seconds` as `profile_invalid_definition`, so a grant that pins it cannot be resolved there. Such a definition has a new digest and needs newly signed grants.

### Library source

Callers must: state five new members of `ProfileObservation`; set `max_age_seconds` in any `FactDefinition` literal; add arms for the new `ProfileRefusalCode`, `RefusalCode` and `DefinitionError` variants. `authorize_profiled` now refuses observations that name another resource or profile, or that are future or stale.

A second item for one field changes its result too. HF-201 refused it at insertion and dropped it, so a caller that ignored `DuplicateObservation` was decided on the first item alone. Every item is now kept. Where insertion still returns the error for a field that a grant needs, `authorize_profiled` refuses with `profile_duplicate_observation`. A second producer's observation is now accepted on insertion and judged with the first: the two permit if both pass every check and agree, refuse as `profile_fact_conflict` if they differ, and refuse if either fails a check.

There is no data migration and no ledger schema change. Reverting the code restores the old behavior; receipts with new codes then cannot be read, as above.

### Shipped programs

`handfest check`, `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request` and the approver keep refusing profiled grants. `handfest verify`, `sign`, `fmt` and `profile-preflight` behave as before.

### Other unmerged stories

Check each on the tree that holds both changes, whichever merges first.

| Story | Places to repeat or recheck |
| --- | --- |
| HF-110, code table | `receipt/mod.rs`: `RefusalCode`, `from_u8`, `name`, the range comment, `EvaluatedRefusalCode` and `into_refusal_code` hold both 29 and 30 to 47. The receipt reference table and rejected values. Tests: its row 29 goes into `tests/common/receipt_v2_codes.rs` (this story moves the table there from the oracle) and the array length becomes 47; the `receipt_v2_codec_tests.rs` display list; its own skip arm. |
| HF-110, gate test | `receipt_v2_gate_tests.rs` there gains `authorize_v2_with_reason_agrees_with_v1_for_every_reachable_class_and_permits`, whose `match` on `RefusalCode` has no wildcard. It stops compiling with the new variants. The file cannot take the addition: it has 1,999 lines at `96cd317`, and 2,001 in a trial merge of `67d969e` with that head, before this story edits it. On the merged tree, move `ReasonCase`, its `impl` and that test unchanged to `tests/common/receipt_v2_reason_cases.rs`, declared from `receipt_v2_gate_tests.rs` as a child module, so that the test still runs in the same target and reaches `make_two_hop_sum_chain` through `super`. Then extend its byte range to 47 and add the variants there: `ProfileContextRequired` is reachable by that evaluator and gets a profiled case in range; codes 31 to 47 need the profiled evaluator and are named in the skip arm with that reason. No existing class or test is removed. |
| HF-110, gate | `gate.rs` imports, `authorize_v2_with_reason` and `authorize_v2_admitting` stay beside `mod profiled`. `gate/profiled.rs` uses `build_receipt`, which HF-110 makes private; a child module still sees it. In `gate/evaluation.rs` `V2Sink` gets a `(code, reason)` failure there; `ProfiledSink` is separate. The profiled evaluator already returns the version 1 reason and passes through no trust policy. |
| HF-110, trust policy | `TrustBinding::authorize` denies a profiled chain with code 30 before any rule; `forecloses` still refuses it. |
| HF-110, ledger | An evaluated decision write goes through `authorize_v2_with_reason`, or through `TrustBinding::authorize` under a policy, and both reach `authorize_v2_admitting`. So a profiled chain given to `handfest check` or a ledger call is recorded with code 30 and the stored reason `profile_context_required`. Recheck the profile-refusal tests of ledger, engine and commands. An earlier program cannot verify or audit a ledger with such a record. A `ReceiptV2` from this story fits `receipts_v2.frame`; no write path for it is added. |
| HF-110, documents | Receipt reference, security model and status page stay true. HF-110 rewrites the trust policy paragraph on version 2 evaluators to add `authorize_v2_with_reason`; the merged sentences name it and the profiled entry points. |
| HF-110, size | Recheck production files against 800 lines (`receipt/mod.rs`, `gate.rs`, `gate/evaluation.rs`) and every test file that both change against 2,000: `receipt_v2_gate_tests.rs` (the move above), `tests/common/receipt_v2_oracle.rs` (this story moves its wire table out) and `receipt_v2_codec_tests.rs`. |
| HF-907 | Guides, security model, status page, CLI reference: keep both sets of statements. A profiled request is still refused before any prompt. |
| HF-904 | CLI, installer, plugins, guides: no installed guidance claims enforcement of profiled grants. |
| HF-911 | No prompt code changes here; its statements stay. |

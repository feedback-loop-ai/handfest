# Decision Receipts Reference (`v1` and `v2`)

Handfest emits deterministic, hash-chained decision receipts for every recorded authorization decision. A [check for fresh authority](operations.md#fresh-authority) is the exception: it judges a recorded permit again, emits no receipt and records nothing. A list call has one receipt, and no judgment of a row has a receipt of its own.
`handfest-core` supports two receipt formats under a single mixed-version verification boundary:

- **`v1` (`HANDFEST-RECEIPT-v1\0`):** Unversioned historical projection (`gate::DecisionReceipt`) reconstructed from SQLite columns. Preserved intact without re-encoding or backfilling. A ledger holds them only from before its transition.
- **`v2` (`HANDFEST-RECEIPT-v2\0`):** Canonical versioned binary frame (`receipt::ReceiptV2`) recorded by every shipped SQLite writer. Only the ledger methods of the [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource) and of the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources) record one of a profile-aware decision. The frame is produced by the pure evaluators (`gate::authorize_v2`, `gate::authorize_v2_with_revocations`, `gate::authorize_v2_with_reason`), the profile-aware evaluator (`gate::authorize_profiled_v2`) with its early refusal (`gate::refuse_before_observations`), the resource functions (`gate::screen_resource`, `gate::authorize_resource`, `gate::refuse_unavailable_resource`, `gate::refuse_unverified_resource`), the list functions (`gate::screen_list`, `gate::authorize_list`, `gate::refuse_list_source`), the trust policy rule (`trust::TrustBinding::authorize`) and the pre-gate builder (`gate::build_denial_receipt_v2`).

---

## 1. Public API & Mixed-Version Verification

- **Evaluators:** `authorize_v2` and `authorize_v2_with_revocations` run the exact same authorization checks and first-refusal order as `authorize` / `authorize_with_revocations`, returning an immutable sealed `ReceiptV2`. `authorize_v2_with_reason` also returns the verdict with its reason, from the same evaluation. They take no [trust policy](trust-policy.md), so they establish no owner binding and no evidence requirement.
- **Evaluator for profiled grants:** `authorize_profiled_v2(resolved, inputs)` decides on a chain that is resolved against its pinned [domain profile](../guides/domain-profiles.md), with the same checks, first refusal and charges as `authorize_profiled`. It returns the receipt together with the version 1 reason and the typed refusal. `refuse_before_observations` takes the same inputs and runs only the checks that need no observation. A refusal it returns equals the one of the complete evaluator, receipt bytes included. If it returns `None`, nothing has been permitted. Neither takes a trust policy or stores anything. A server that wants to supply its own facts uses [`decide_profiled`](../guides/embedding-facts.md).
- **Resource functions:** The ledger of the [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource) judges with these. `screen_resource` runs every check that needs no observation: the caller's tenant, the grants, the evaluator's early checks, the signed `ALLOW` and `ON` terms of every grant, and the trust policy. If it returns `Clear`, nothing has been permitted. `authorize_resource` runs the same checks and then the observations, conditions and limits. A permit has exactly the bytes that `authorize_profiled_v2` gives for the same inputs. `refuse_unavailable_resource` is for a resource that could not be opened, and `refuse_unverified_resource` for envelopes that did not verify. The refusals of the tenant, of the grants, of an unavailable resource and of an unverified envelope have code 1. Every refusal of a verified chain names each grant that was given, in that order. An unverified envelope names none.
- **List functions:** The ledger of the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources) judges with these. `screen_list` runs every check that needs no row: those of `screen_resource` for the list action on the collection, the form of the request, the signed `ALLOW` terms for the action of each field that the call reads, conditions on `context.time`, and the cursor. If it returns a clear screen, nothing has been permitted. `authorize_list` runs the same checks, judges every row, takes the page and applies the limits to its totals. `refuse_list_source` is for a collection that could not be read or has more than 1,000 candidates. The refusals of the request's form, of the cursor and of the collection have code 1. A row that is left out appears in no receipt.
- **Trust policy:** `TrustBinding::authorize` runs the same evaluation once and lets the operator's policy rule on its permit. `screen_resource` and `screen_list` ask the policy before any observation, and `authorize_resource` and `authorize_list` ask it again. A refusal by the policy is a `v2` denial with the code `TrustPolicy` (29), no charge groups and the evidence digest of the gate's own evaluation. The receipt does not name the cause or the policy. Both are in the denial text that the ledger records with the receipt and binds in its entry hash.
- **Pre-gate denials:** `build_denial_receipt_v2(chain_ids, request, timestamp, prev_receipt_hash)` produces a `RefusalCode::PreGate` denial with zero charge groups and `EvidenceState::NotEvaluated`, rejecting out-of-range timestamps with `ReceiptError::InvalidReceiptField(ReceiptField::Timestamp)`. It accepts no free-form diagnostic string.
- **Codec & cursor:**
  - `ReceiptV2::encode(&self) -> Vec<u8>` produces the canonical body followed by its 32-byte SHA-256 trailer.
  - `ReceiptV2::decode(bytes: &[u8]) -> Result<ReceiptV2, ReceiptError>` validates version, bounded framing, canonical domain shape, and trailer digest in that strict order.
  - `ReceiptCursor` and `verify_receipt_chain` accept explicit typed `ReceiptInput::V1(&DecisionReceipt)` or `ReceiptInput::V2(&[u8])` entries. Failed appends never mutate cursor state (`last_hash`, `last_version`).
  - `ReceiptCursor::verify_tip(expected_tip: Option<MandateId>)` checks exact equality against an independently trusted tip without mutating the cursor.

### Version Boundaries & Availability Model

| Capability | Historical `v1` projection | `v2` Permit | `v2` Evaluated Denial | `v2` Pre-Gate Denial |
| --- | --- | --- | --- | --- |
| Explicit wire version header | None (projected from unversioned row) | `HANDFEST-RECEIPT-v2\0` | `HANDFEST-RECEIPT-v2\0` | `HANDFEST-RECEIPT-v2\0` |
| Charge commitment (`ChargeKnowledge`) | `Unavailable` | `Known(groups)` (non-empty) | `Known([])` (verified empty) | `Known([])` (verified empty) |
| Evidence commitment (`EvidenceKnowledge`) | `Unavailable` | `Evaluated(digest)` | `Evaluated(digest)` | `NotEvaluated` |
| Predecessor transitions allowed | Genesis or `v1 -> v1` | Genesis, `v1 -> v2`, or `v2 -> v2` | Genesis, `v1 -> v2`, or `v2 -> v2` | Genesis, `v1 -> v2`, or `v2 -> v2` |

A `v1` record cannot follow a `v2` record (`ReceiptError::VersionRegression`). Reading, verifying, or extending a historical `v1` prefix with a `v2` suffix preserves every original `v1` field, raw SQLite cell, and hash verbatim.

### Strict Verification Order & Redacted Diagnostics

- **Header & version framing:** `ReceiptV2::decode` compares available prefix bytes against `HANDFEST-RECEIPT-v` before checking length (`ReceiptError::InvalidHeader` vs `ReceiptError::MalformedFraming(FramingError::Truncated)`), requires a canonical non-leading-zero decimal version before `\0` (`UnsupportedVersion` for canonical versions other than `2`, `InvalidHeader` for non-canonical syntax), and verifies exact body exhaustion (`FramingError::TrailingBytes`) before comparing the 32-byte SHA-256 trailer (`HashMismatch`).
- **Pre-allocation bounds:** Every wire count and UTF-8 string length is checked against `usize` conversion, wire-width minimum bytes, remaining body bytes, and `core::alloc::Layout::array::<T>` before reserving or copying bytes (`FramingError::LengthOverflow` or `FramingError::Truncated`).
- **Mixed-cursor `v1` precedence:** Appending a `v1` projection checks projection shape first (`EmptyPermitChain`), then `verify_hash()` (`HashMismatch`), then monotonicity (`VersionRegression` if the cursor already accepted a `v2` frame), and finally predecessor linkage (`PredecessorMismatch`). Failed appends never mutate `last_hash` or `last_version`.

The binary receipt preserves the exact request fields, including invalid input on a denial. The mixed reader preserves a historical reason through `as_v1()`. Use typed accessors only where those values may be disclosed. Both Debug forms of receipt input, v2 receipts, verified views and their resource and verdict projections omit the payload. This leaves v1 serialization and hashes unchanged.

- **Redacted error contract:** All `ReceiptError` variants — including `InvalidHeader`, `InvalidEvidencePresence`, `InvalidReceiptField`, `InvalidChargeKey`, and `InvalidChargeDecimal` — emit fixed typed diagnostics whose `Display` and `Debug` never echo raw untrusted input values and return `None` from `core::error::Error::source()`.

### Worked Mixed-Chain Example (`v1` Prefix to `v2` Suffix)

The reference mixed chain verified in `crates/handfest-ledger/tests/receipt_version_compatibility_tests.rs` extends the frozen two-record `v1` SQLite prefix from `hf109_v1_receipts.json` with an asymmetric two-hop `v2` permit (`mixed_asymmetric_permit`, 519 bytes, in `hf109_v2_reference.txt`):

1. **Frozen `v1` prefix (from `SqliteLedger::list_receipts`, with `receipt().as_v1()` of each recorded decision):**
   - Receipt 1 (`v1` permit): `sha256:15f6acc0e115ae32bb0c611c5bd3634c1eeabd9c0038d013b16aac5cd1d53191`
   - Receipt 2 (`v1` denial linked to Receipt 1): `sha256:4e453393f45c021a881cb260ea49de66cebb7134e82ab513ac943988eed4b070`
   - Appending both `v1` projections into a fresh `ReceiptCursor` confirms `ReceiptVersion::V1`, `ChargeKnowledge::Unavailable`, `EvidenceKnowledge::Unavailable`, and tip `sha256:4e453393f45c021a881cb260ea49de66cebb7134e82ab513ac943988eed4b070`.
2. **Produce & append the linked `v2` permit:**
   - Pass `Some(frozen_v1_tip)` (`4e453393...`) to `authorize_v2_with_revocations` using the two-hop `alice -> ops -> bot` chain (`payment.transfer` on `account "acct-1"`, `resource.amount = 2.0` USD, `resource.fee = 1.5` EUR, empty usage and revocation snapshots, timestamp `2026-11-24T18:01:30Z`).
   - Encode the returned `ReceiptV2` (519 bytes) and append it as `ReceiptInput::V2(&v2_frame)`. The verified view exposes `prev_receipt_hash == Some(4e453393...)`, ordered `chain_ids`, `ChargeKnowledge::Known` with two mandate groups sorted by raw `MandateId` (`1` call + `2.0 USD` on root; `1` call + `1.5 EUR` and `2.0 USD` on child), and `EvidenceKnowledge::Evaluated`.
3. **Verify against the independently pinned final tip and check rollback refusal:**
   - Calling `cursor.verify_tip(Some(old_v1_tip))` with `4e453393...` returns `Err(ReceiptError::TipMismatch)` without modifying `cursor.last_hash()` or `cursor.last_version()`.
   - Calling `cursor.verify_tip(Some(trusted_final_tip))` with the independently pinned `mixed_asymmetric_permit` tip `sha256:735c8b0f314a95fe9b38aa3f2edabcff133e46b04b4ac276fcc349104fc829e7` succeeds, and all historical `v1` SQLite rows and hashes remain byte-for-byte unchanged.

```rust
use handfest_core::ast::MandateId;
use handfest_core::gate::{
    authorize_v2_with_revocations, ActionRequest, DecisionReceipt, QuotaSnapshot,
    RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::receipt::{
    ChargeKnowledge, EvidenceKnowledge, ReceiptCursor, ReceiptError, ReceiptInput, ReceiptVersion,
};

fn extend_and_verify_mixed_chain(
    historical_v1_prefix: &[DecisionReceipt], // [15f6acc0..., 4e453393...]
    chain: &[VerifiedMandate],
    request: &ActionRequest,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    revocations: &RevocationSnapshot,
    now: i64,
    trusted_final_tip: MandateId, // pinned 735c8b0f... (never read from v2_frame)
) -> Result<(), ReceiptError> {
    let mut cursor = ReceiptCursor::new();
    for v1 in historical_v1_prefix {
        let view = cursor.append(ReceiptInput::V1(v1))?;
        debug_assert_eq!(view.version(), ReceiptVersion::V1);
        debug_assert_eq!(view.charges(), ChargeKnowledge::Unavailable);
        debug_assert_eq!(view.evidence(), EvidenceKnowledge::Unavailable);
    }
    let frozen_v1_tip = historical_v1_prefix.last().map(|r| r.receipt_hash);
    cursor.verify_tip(frozen_v1_tip)?;

    let v2_receipt = authorize_v2_with_revocations(
        chain, request, facts, usage, revocations, now, frozen_v1_tip,
    );
    let v2_frame = v2_receipt.encode(); // 519 bytes for mixed_asymmetric_permit
    let v2_view = cursor.append(ReceiptInput::V2(&v2_frame))?;
    debug_assert_eq!(v2_view.version(), ReceiptVersion::V2);
    debug_assert_eq!(v2_view.prev_receipt_hash(), frozen_v1_tip);
    debug_assert!(matches!(v2_view.charges(), ChargeKnowledge::Known(_)));
    debug_assert!(matches!(v2_view.evidence(), EvidenceKnowledge::Evaluated(_)));

    // Stale v1 tip is refused as TipMismatch without changing cursor state.
    debug_assert_eq!(cursor.verify_tip(frozen_v1_tip), Err(ReceiptError::TipMismatch));
    cursor.verify_tip(Some(trusted_final_tip))
}
```

### Migration & Persistence Boundary (HF-110 / HF-202 / HF-207 / HF-212)

- **HF-109 (this contract):** Pure `no_std` + `alloc` evaluator, canonical binary `v2` codec, evidence commitment, and mixed-version in-memory chain verification. The SQLite writers record `v2` since HF-110.
- **HF-110 (delivered):** Atomic `v2` persistence with its quota counters, reconciliation in audit and checkpoint coverage of the whole mixed chain. A `v1` ledger is refused by every writer until [`handfest transition-ledger`](cli.md#handfest-transition-ledger---ledger-path) has run. The transition keeps each `v1` row and hash and binds them, with the counters they led to, in one boundary entry that the first `v2` receipt follows. `v1` receipts do not record amounts, so sums carried over the boundary are reported as not reconstructed.
- **HF-202:** Decisions on profiled grants with facts from the embedding server, codes 30 to 47, and the evidence entries for observations. No ledger write path.
- **HF-203:** The ledger write path of the resource gate, in the same tables. It records profile-aware decisions with their charges, plain or witnessed. No new code, scope or frame.
- **HF-204 (delivered):** The ledger write path of the list gate, in the same tables. It records one decision for each list call, with one call and the totals of the returned rows as its charges. No new code, scope or frame.
- **HF-207 (delivered):** [Operation identities](operations.md) in a table of their own, on a ledger that `handfest upgrade-ledger` has upgraded. No receipt field, code or frame changes, and the receipt of an identified decision has the bytes that it would have without an identity. The ledger's entry hash of such a decision commits the identity and the keyed commitment.
- **HF-212 (delivered):** With `--capture`, the inputs of each evaluated decision are kept beside the ledger, and [`handfest replay`](decision-replay.md) repeats them offline. The receipt format is unchanged.

---

## 2. Canonical `v2` Binary Wire Format

All multi-byte integers are big-endian. Strings are UTF-8 prefixed with a `u64` byte length. Keys encode `(scheme, value)` as two framed strings using `KeyId` grammar. Mandate IDs and digests are 32 raw bytes. Optional values use one tag byte (`0x00` absent, `0x01` present followed by payload). Decimals are length-framed canonical `Decimal::Display` ASCII strings (28-place precision, canonical zero `"0.0"`, nonnegative for charges).

The serialized `v2` frame is `body || SHA-256(body)`, where `body` contains:

1. Exact 20-byte domain header: `HANDFEST-RECEIPT-v2\0`.
2. Optional 32-byte `prev_receipt_hash` (`0x00` or `0x01 || [u8; 32]`).
3. `u64` chain length followed by ordered root-to-leaf 32-byte `MandateId`s.
4. `actor_key` (framed `scheme`, framed `value`).
5. Raw UTF-8 framed `action`, `resource_kind`, and `resource_id` (no legacy escaping).
6. Signed 64-bit Unix timestamp (`i64`, big-endian).
7. Verdict: `0x00` for `Permit`, or `0x01 || code_u8` for `Deny`.
8. `u64` charge group count followed by groups sorted strictly ascending by raw 32-byte `MandateId`:
   - 32-byte `mandate_id`
   - `u64` call increment (always `1` on permits)
   - `u64` sum count followed by sum rows sorted strictly ascending by raw UTF-8 `(unit, field)` byte tuple:
     - framed `unit` (`is_valid_ident`)
     - framed `field` (`is_valid_field_path`)
     - framed canonical nonnegative `Decimal` display string
9. Optional 32-byte `EvidenceDigest` (`0x00` for `PreGate`, `0x01 || [u8; 32]` for permits and evaluated denials).

### Charge Rules

- A permitted chain commits one charge group per distinct `MandateId` on the chain (preserving `chain_ids` order separately), with `calls = 1` even when a hop declares no `Calls` limit.
- Each distinct declared `(unit, field)` sum key evaluated on a mandate records the exact nonnegative decimal delta assessed for this decision (`0.0` when a declared sum evaluates to zero; absent when undeclared). For a list call the delta is the total over the returned rows. Prior totals and quota limits are never substituted for increments. A receipt therefore publishes the amount of every summed field, also when the amount came from an observation. Do not sum a confidential value.
- Every denial — including late-hop failures after an earlier hop staged charges and pre-gate refusals — discards all staged charges and encodes zero charge groups.

### Decisions over Several Candidate Chains

`handfest check --candidate`, `handfest_pep::authorize_candidates`, the ledger's `select_and_record` and the [identified call](operations.md) `authorize_operation` decide one request over [several chains](cli.md#several-candidate-chains). They choose with the pure rule `handfest_core::select::select` and append one record. There is no new receipt field, code or frame, so a reader and an auditor from before this choice verify a ledger that was not [upgraded](operations.md#upgrade-a-ledger). An earlier auditor refuses an upgraded one.

- **Permit.** The receipt has the bytes that the chosen chain alone would have given at that position, and only the mandates of that chain are charged. The caller gets the chosen mandate IDs. **The ledger does not show whether other candidates were offered**, and it stores no reason for a permit.
- **No match.** When none of two or more candidates permits the request, the ledger records one denial with the code `PreGate`, an empty chain ID list, no charge and no evidence digest. It names no chain as selected, and **the receipt of a no match commits no candidate's evidence**.
- **Reason of a no match.** The stored reason is `no_eligible_grant`, a space and a JSON list of the candidates in the order of the choice. Each entry has the `chain_ids`, the name of the refusal `code` and, for `TrustPolicy` only, the policy's `denial` text. It is built from codes, so it quotes no fact and no condition. The entry hash covers it and the receipt hash does not.
- **One candidate.** The record equals the one of the single-chain call, a denial included.
- **Another actor.** A request of an actor for whom the set was not built is denied before a chain is judged. For two or more candidates the record has the code `PreGate`, no chain IDs and the reason of the mismatch.

**The candidate set is not recorded.** To repeat a choice, keep the candidates, request, facts, usage, revocations, time, trust policy and previous receipt hash, and call `select` with them. From the ledger alone an auditor can confirm what was charged, but not that no earlier chain was eligible.

### Closed Refusal Code Table

| Code | Name | Code | Name |
| ---: | --- | ---: | --- |
| 1 | `PreGate` | 15 | `ResourceOutsideMandate` |
| 2 | `InvalidMandate` | 16 | `MissingPredicateFact` |
| 3 | `EmptyChain` | 17 | `InvalidPredicateFactType` |
| 4 | `InvalidTime` | 18 | `InvalidPredicateTimestamp` |
| 5 | `InvalidRoot` | 19 | `PredicateFailed` |
| 6 | `InvalidProof` | 20 | `CallCounterOverflow` |
| 7 | `Attenuation` | 21 | `CallQuotaExhausted` |
| 8 | `ActorMismatch` | 22 | `InvalidSumLimit` |
| 9 | `RevokedMandate` | 23 | `MissingSumFact` |
| 10 | `RevokedKey` | 24 | `InvalidSumFactType` |
| 11 | `InvalidAction` | 25 | `NegativeSumFact` |
| 12 | `InvalidResourceKind` | 26 | `NegativePriorSum` |
| 13 | `InvalidResourceId` | 27 | `SumOverflow` |
| 14 | `ActionOutsideMandate` | 28 | `SumQuotaExceeded` |
| | | 29 | `TrustPolicy` |

Codes 30 to 47 belong to grants that pin a [domain profile](../guides/domain-profiles.md). Each one has exactly one version 1 reason:

| Code | Name | Version 1 reason |
| ---: | --- | --- |
| 30 | `ProfileContextRequired` | `profile_context_required` |
| 31 | `ProfileUndeclaredAction` | `profile_undeclared_action` |
| 32 | `ProfileUndeclaredResourceKind` | `profile_undeclared_resource_kind` |
| 33 | `ProfileIncompatibleActionResource` | `profile_incompatible_action_resource` |
| 34 | `ProfileResourceOutOfScope` | `profile_resource_out_of_scope` |
| 35 | `ProfileFactMissing` | `profile_fact_missing` |
| 36 | `ProfileDuplicateObservation` | `profile_duplicate_observation` |
| 37 | `ProfileFactUnverified` | `profile_fact_unverified` |
| 38 | `ProfileFactUnknown` | `profile_fact_unknown` |
| 39 | `ProfileFactProducer` | `profile_fact_producer` |
| 40 | `ProfileFactProfile` | `profile_fact_profile` |
| 41 | `ProfileFactResource` | `profile_fact_resource` |
| 42 | `ProfileFactValue` | `profile_fact_value` |
| 43 | `ProfileFactType` | `profile_fact_type` |
| 44 | `ProfileFactUnit` | `profile_fact_unit` |
| 45 | `ProfileFactFuture` | `profile_fact_future` |
| 46 | `ProfileFactStale` | `profile_fact_stale` |
| 47 | `ProfileFactConflict` | `profile_fact_conflict` |

Codes `0` and `48..=255` are rejected with `ReceiptError::InvalidRefusalCode`. A failed signed term of a profiled grant keeps its code from the first table: 14, 15, 19 to 22 or 25 to 28. `InvalidMandate` (2) and `InvalidSumLimit` (22) remain assigned in the wire table even though safe public AST constructors reject invalid mandates and negative sum bounds before evaluation. `TrustPolicy` (29) comes only from an operator's [trust policy](trust-policy.md). The list gate gives it for the collection, after the signed `ALLOW` and `ON` terms and before the collection is opened. Otherwise it comes after a permit of the grants, or, in the resource gate, after the signed `ALLOW` and `ON` terms and before any observation. The resource gate also gives 14 and 15 before any observation. The list gate gives them before the collection is opened.

`authorize_v2`, `authorize_v2_with_revocations`, `authorize_v2_with_reason` and `TrustBinding::authorize` have no definition, so they return code 30 for an otherwise valid, unrevoked chain that pins one. That denial charges nothing. Before codes 30 to 47 existed they returned `InvalidMandate` there. A receipt that holds the old code still verifies. If the same inputs are evaluated again, the code and so the receipt hash differ, and the evidence digest is the same.

**Earlier readers.** A reader from before these codes rejects a receipt with one of them as `InvalidRefusalCode`. Its cursor does not move, so it cannot verify that receipt or anything after it. Upgrade every reader before a writer records such a code. `handfest check --chain` and the `evaluate_and_record` calls of the ledger record code 30 for an otherwise valid, unrevoked chain that pins one definition. The ledger methods of the resource gate are given a definition and record codes 31 to 47. Those of the list gate record codes 31 to 34 and never 35 to 47: such a fault of a row's facts leaves the row out. The three proxies refuse such a chain at start without a record, and `handfest-mcp` records a failed reload as `PreGate`. An earlier program cannot audit or verify a ledger that holds one of the codes 30 to 47. It cannot write while that record is the latest one, and may write again after a later record, so do not run both versions on one ledger.

---

## 3. Private Evaluated-Evidence Commitment (`HANDFEST-RECEIPT-EVIDENCE-v1\0`)

Every evaluated `v2` decision (permit or evaluated denial) seals **exactly one** 32-byte SHA-256 digest over the set of inputs that the evaluator recorded through the decision's completion or first failing check. For a decision on one request that is every input actually consulted. For a list call, the rows, their facts and the result enter it only through the derived blinding value. No per-item digest list, inclusion proof, or item count is published in the receipt.

### Private Preimage Framing

1. Exact domain header: `HANDFEST-RECEIPT-EVIDENCE-v1\0`.
2. For each unique observation sorted in ascending lexical order of its complete encoded key bytes:
   - `u64` key byte length, raw key bytes, then tagged value bytes.

| Scope | Observation | Key components after 1-byte scope |
| ---: | --- | --- |
| 0 | Chain presence at runtime check | none |
| 1 | Canonical mandate ID from validation | `hop: u64` |
| 2 | Clock at runtime time check | none |
| 3–7 | Proof `signer_key`, `actor_kind`, `valid_from`, `valid_until`, `anchor_id` | `hop: u64` |
| 8–11 | Request `actor_key`, `action`, `resource_kind`, `resource_id` | none |
| 12 | Revocation query match presence | `hop: u64`, `role: u8` (`0`=mandate, `1`=issuer, `2`=grantee), `subject` (32-byte ID or framed key) |
| 13–15 | Revocation `effective_at`, `proof.valid_from`, `by.key` | query identity + 32-byte `RevocationId` |
| 16–17 | Predicate fact lookup (`16`) or `context.time` clock (`17`) | `hop: u64`, `ordinal: u64`, framed `field` |
| 18 | Call prior lookup | `hop: u64`, `ordinal: u64` |
| 19–20 | Sum fact (`19`) or sum prior (`20`) lookup | `hop: u64`, `ordinal: u64`, framed `unit`, framed `field` |
| 21 | Pinned profile digest | none |
| 22 | Blinding value | none |
| 23 | One item supplied for a required field | framed `field`, `index: u64` |

Value tags: `0` absent (no payload), `1` framed UTF-8 string, `2` `i64`, `3` timestamp `i64`, `4` framed canonical decimal string, `5` bool (`0x00`/`0x01`), `6` `u64`, `7` 32-byte digest, `8` framed `KeyId`, `9` `ActorKind` (`Human=0`, `Org=1`, `Agent=2`, `Service=3`), `10` observation, `11` unverified claim (no payload), `12` unknown answer (no payload).

- For [presence checks](../../specs/071-hf-109/contracts/README.md), a nonempty chain (scope 0) or a revocation for the queried target (scope 12) uses Boolean true (`05 01`). An empty chain or a query with no matching target uses the absent tag (`00`, no payload). Neither check uses Boolean false. A matching target alone does not establish that the revocation applies.
- An evaluated `EmptyChain` denial records only the scope 0 key and the absent tag. A `PreGate` denial skips evaluation and carries `NotEvaluated`.
- A `TrustPolicy` denial of `TrustBinding::authorize` and the shipped programs carries the digest of the complete gate evaluation, as the permit would have. One of the resource gate covers only the checks before the observations, and so do its denials with the codes 14 and 15. A denial of the list gate with one of these three codes covers only the checks before the collection is opened. What the policy itself read (its rules, the tenant and the evidence attached to the grants) is not in the digest. See [what a `TrustPolicy` receipt shows](#what-a-trustpolicy-receipt-shows).
- A missing fact or prior row also uses the absent tag. An explicit zero retains its type (`u64(0)` or `Decimal("0.0")`). A skipped check contributes no entry.
- For scope 20 in an existing usage row, a missing sum slot encodes the absent tag `00` with no payload. An explicit decimal zero encodes tag `04` followed by the big-endian eight-byte byte length `3` and the UTF-8 bytes `0.0`. For a lifetime limit, both priors act as arithmetic zero. Scope 18 depends on the separately observed call count, and a skipped sum check contributes no scope 20 observation. For a [limit over a period](windowed-limits.md), the entry of scope 18 or 20 holds what still counts in that period, zero included. There the absent tag means that the usage is unknown, and the gate refuses. If the total of the grant cannot take the amount, the gate refuses with `SumOverflow` and the entry of scope 20 holds that total instead.
- Empty revocation snapshots and snapshots containing only disjoint targets produce identical scope-12 absent observations when revocation evaluation is reached, and zero revocation observations if evaluation fails earlier.

### Entries of a Profiled Decision

`authorize_profiled_v2` adds scopes 21 to 23. The resource functions add them too, with scope 23 only once an observation is judged. The list functions add scopes 21 and 22 and never 23. Everything else stays as above.

- **Scopes 21 and 22** hold tag `7` and 32 bytes each. They are added once the form of the request has passed. A refusal before that has neither of them and is not blinded.
- **Scope 23** holds the items of each required field, in ascending order of the fields, up to and including the first refused one. A field for which nothing was supplied has one entry with index 0 and the absent tag. Fields that no grant needs, and `context.time`, have no entry.
- **An observation** is tag `10` followed by nine tagged values: the value; the unit (`1`, or absent); the source (`1`); the resource kind (`1`); the resource ID (`1`); the time of observation (`3`); the host's limit in seconds (`6`); the profile digest (`7`); the definition's limit (`6`, or absent).
- **Order.** The items of one field are sorted by their encoded bytes and numbered from 0, so the order in which they were supplied leaves no trace. Two identical items keep two entries.

### Recorded Inputs of a Profiled Decision

Keep all of these to reproduce a decision of `authorize_profiled_v2` or `decide_profiled` byte for byte with `authorize_profiled_v2`, without a clock, a source or a network:

- the signed envelopes of the chain, and the exact bytes of the definition;
- the four members of the request: actor key, action, resource kind and resource ID;
- every item from `ProfileFacts::iter`, with all its members and exact decimals and times. A refusal that `decide_profiled` returned without asking the source has none and replays with none;
- the signed revocations **in the order in which they were added**. Of two proofs of one revocation with the same cutoff the first one stays, and the digest covers the start of its proof window;
- the prior usage, with absent rows and sums kept absent, and for each [limit over a period](windowed-limits.md) what still counted, or that it was unknown;
- the decision time, the previous receipt hash and the blinding value.

Verify the envelopes with the same anchor verification policy as at decision time. For WebAuthn that is the relying party and the origins. The recorded inputs hold confidential values and the blinding value, so protect them. `handfest_pep::profiled_record` makes one [decision record](decision-replay.md) from them, and the host stores it.

**A decision of the resource gate** also needs the exact bytes of the trust policy, the tenant for which the policy was bound, and the tenant of the caller. `GateRecord` returns the observations, revocations and usage that its judgment read. The time and the previous hash are in the receipt. The outcome tells which function reproduces it:

| Decision | Reproduce with |
| --- | --- |
| A permit, or a refusal by any check before or after the observations | `authorize_resource` |
| A resource that could not be opened | `refuse_unavailable_resource` |
| Envelopes that did not verify | `refuse_unverified_resource`, with no grants |

A refusal of the gate with code 1 carries no evidence digest, and `build_denial_receipt_v2` builds the same receipt.

**A decision of the list gate** needs the signed chain, the definition, the policy and both tenants as above, and also the description of the collection, the query, the call record, the call secret and the cursor key. The query is the request with its cursor. `ListRecord` is the call record: it holds the candidates with each set of facts under the action it was asked for, the fault of the source if there was one, the causes of the rows that were left out, and the revocations and usage that were read. The time and the previous hash are in the receipt.

| Decision | Reproduce with |
| --- | --- |
| A refusal before the collection was opened | `screen_list` |
| A collection that could not be read, or has too many candidates | `refuse_list_source`, with the recorded fault |
| A refusal at the decision that the opened collection had not met yet, such as a new revocation or a closed time window | `screen_list` or `authorize_list` |
| A permit, or a refusal by a limit | `authorize_list` |
| Envelopes that did not verify | `refuse_unverified_resource`, with no grants |

The evidence digest of a list receipt is checked this way, by rebuilding the derived value with the list function. The evidence entries alone are not enough.

---

## 4. Disclosure, Privacy & Trust Limitations

### What a `TrustPolicy` receipt shows

Someone who holds only a receipt with code 29 sees the previous receipt hash, the mandate IDs of the chain, the actor key, the action, the resource, the time, that a trust policy denied the request, that nothing was charged, the evidence digest and the receipt hash.

They do not see which policy it was, the tenant, the cause, the hop or the requirement. Two policies, or two tenants of one policy, that refuse the same request on the same history give the same bytes and the same hash, so receipts alone do not tell them apart.

- **Where the reason is.** The ledger records the reason beside the receipt. It names the policy identity, the tenant where there is one, and the cause. No `handfest` command prints a stored reason. Read it through the library, with `reason()` of a decision from `SqliteLedger::list_receipts`.
- **How far it is protected.** The ledger's entry hash covers the reason and the receipt hash does not. Someone who can write the ledger file can change the reason and recompute the local hashes. A retained receipt hash does not show that. Only a checkpoint that was retained after the record does, and a refusal writes no checkpoint itself.
- **Older readers.** A `v2` reader whose code table ends at 28 rejects the receipt with `ReceiptError::InvalidRefusalCode`.

### Disclosure and limits

- **Intentional disclosures:** A `v2` receipt publicly discloses version, predecessor hash, ordered `MandateId`s, actor `KeyId`, action, resource kind/ID, timestamp, verdict/closed refusal code, assessed charge keys (`unit`, `field`) and exact nonnegative decimal deltas, and the optional aggregate evidence digest.
- **Excluded data:** Raw confidential fact values, credential material, anchor proof bodies/IDs, unused facts, unused prior counters, and unrelated revocation entries never enter the public `v2` receipt frame, `ReceiptV2` debug output, or `ReceiptError` diagnostic text. The amount of a summed field is the exception. The permit of one request [publishes it](#charge-rules). A permitted list publishes the total over the returned rows, also of a field that the caller may not read.
- **Offline comparison:** An auditor who possesses a candidate complete set of evaluated inputs encodes the private `HANDFEST-RECEIPT-EVIDENCE-v1\0` preimage in sorted key-byte order, hashes it once with SHA-256, and checks exact equality with the receipt's `EvidenceDigest` offline and without network access. For a decision on one request this needs no gate re-execution. For a list, the derived blinding value must first be rebuilt from the call record with the list function.
- **Linkability & guessing:** Because the evidence digest is deterministic and unkeyed to support offline comparison, two decisions that consult the exact same complete evaluated set produce identical evidence digests (repeated-set linkability). An adversary who can narrow low-entropy evaluated inputs can perform offline dictionary guessing against the digest.
- **Blinding of profiled decisions:** `authorize_profiled_v2` requires a 32-byte blinding value from the host and binds it with the observations. So does the resource gate. A list receipt binds a value derived from the call secret and the statement of the call, so all of this holds for the call secret. Without that value nobody can confirm a guess, and equal evidence is not linkable between decisions that used different values. The host must draw a fresh, unpredictable value for each decision. Handfest cannot check that it did.
- **Provenance & chain authenticity:** A matching evidence digest proves consistency with the supplied evidence set; it does not by itself prove who supplied a runtime fact or when it was fetched. For a profiled decision it covers the source and the time that the host stated, and the host alone vouches for them. For a list, the source and time of a row's facts are covered only through the derived blinding value. The receipt does not hold that evidence. [Decision records](decision-replay.md) do, where capture is on. Detecting history substitution or rollback requires comparing the verified cursor tip against an independently trusted tip or witness checkpoint. A checkpoint of a v2 ledger also binds the ledger's own entry hash. Its digest has the domain `handfest-v2-checkpoint\0`, and that of a checkpoint from a v1 ledger `handfest-v1-checkpoint\0` ([how to recompute one](cli.md#handfest-audit---ledger-path-options)).

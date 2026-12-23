# HF-202 design · Trusted resource facts and their provenance

## Approach

Extend HF-201's observation so that it binds where a value came from, judge all of it in `handfest-core`, record it in the one version 2 evidence digest, and give `handfest-pep` one call that applies the checks preceding the observations, asks a server-implemented source and then decides. There is no second fact or profile model, no ledger write path, no schema change, no new dependency and no network access. [Specification](spec.md) · [Alternatives](research.md) · [Data](data-model.md) · [Interfaces](contracts/README.md) · [Proof](quickstart.md)

This design rests on source reading at `7922090` (planning base `896b7b23d393e97cd0a7a4a8ed08d57b5d7f1d50`), with the points returned by analysis read again at `67d969e`, and the call order, replay inputs, published charges and HF-110 write path read again at `cd5760b`. No Cargo toolchain was available to this pass, so no statement about behavior here is a test result.

### Current behavior (existing files)

| Path | Symbols and present behavior |
| --- | --- |
| [core `profile/mod.rs`](../../crates/handfest-core/src/profile/mod.rs) | `ProfileObservation { value, unit, producer }` derives `Debug`, which prints the value. `ProfileFacts` holds one entry for each field and drops a second one. `ProfileRefusalCode` has no code for resource, time or disagreement. |
| [core `profile/validation.rs`](../../crates/handfest-core/src/profile/validation.rs) | `resolve_profiled_chain` binds a chain to its definition. `check_request` checks the vocabulary and each required field (`required_fields`, ascending path order, earliest hop) through `check_observation`, then projects scalars into `VerifiedFacts`. |
| [core `gate.rs`](../../crates/handfest-core/src/gate.rs) | `authorize_profiled` returns a version 1 `ProfiledDecision`. `authorize_v2_with_revocations` takes `VerifiedFacts` only. |
| [core `gate/evaluation.rs`](../../crates/handfest-core/src/gate/evaluation.rs) | `evaluate_decision` (profile-blind) and `evaluate_profiled` share the runtime, revocation, syntax and grant checks through `EvalSink`. `ProfiledSink` records no evidence and no charges. |
| [core `gate_errors.rs`](../../crates/handfest-core/src/gate_errors.rs) | `ChainStructureError::to_v2_refusal_code` sends `ProfileContextRequired` to `InvalidMandate`. |
| [core `receipt/mod.rs`](../../crates/handfest-core/src/receipt/mod.rs) | `RefusalCode` is closed at `1..=28`. The file has 762 of its 800 lines. |
| [core `receipt/evidence.rs`](../../crates/handfest-core/src/receipt/evidence.rs) | `EvidenceRecorder` seals keyed, tagged entries with scopes 0 to 20, in key order. |
| [pep `chain.rs`](../../crates/handfest-pep/src/chain.rs) | `verify_mandate_chain_with` verifies each envelope and its postconditions, then refuses a profiled chain through `validate_verified_chain`. |
| [core `revocation.rs`](../../crates/handfest-core/src/revocation.rs) | `RevocationSnapshot` keeps one proof for each revocation; of two with the same cutoff the first inserted stays. [`verify_revocations_with`](../../crates/handfest-anchors/src/revocation.rs) inserts in list order. |
| [pep `clock.rs`](../../crates/handfest-pep/src/clock.rs) | `Clock::now_unix` is the existing time seam. |
| [pep `engine.rs`](../../crates/handfest-pep/src/engine.rs) | `GateEngine::authorize` takes `VerifiedFacts`. It stays as it is. |
| [review walkthrough](../../crates/handfest-cli/examples/domain_profile_migration/walkthrough/review.rs) | The only surface that prints a fact's type, unit and producers for review. |

### The six design questions

1. **Where the interface lives.** `handfest-core` owns the data, every judgment and the digest. `handfest-pep` owns `FactProvider`, the trait a server implements, and `decide_profiled`. `ProfiledInputs.facts` has the type `ProfileFacts`; `ProfileFacts::insert_verified` takes only a `ProfileObservation`; `ActionRequest` has no fact member; no `From` or `TryFrom` produces either type. So a `VerifiedFacts`, a scalar, a request field or a policy-map fact cannot be passed. The call asks the source only after the core's own checks that precede the observations have passed. A server author can still copy an argument into an observation. That stays a host duty and the guide says so.
2. **What one observation binds.** Value, unit, producer, resource kind, resource ID, observation time, host limit and profile digest, all public members of one struct with no `Default` and no constructor, so none can be left out. The host always sets a limit. A definition may set `max_age_seconds`. The smaller one applies. A grant cannot set one. The resource must equal the request's kind and ID byte for byte and the digest must equal the chain's pin.
3. **Defective evidence.** Each field keeps everything supplied for it, duplicates included. One ordered table of checks gives the first failing reason, so supply order cannot matter. Sources conflict when observations that each pass every check carry unequal typed values.
4. **Evidence digest.** A profiled decision adds three new scopes (profile digest, blinding value, supplied observations) to the existing single digest. Scopes 0 to 20 and their encoding do not change.
5. **Confidentiality.** Debug output of the observation types and the blinding value is redacted, refusals carry code, hop and field only, and the host must supply a 32-byte blinding value that enters the digest. Without it, a value from a small set could be confirmed by trying each one. A fresh random value, kept and protected with the recorded inputs, is the host's duty. A published sum charge stays visible.
6. **What cannot be proved.** That a source told the truth, that a clock was right, that the source was asked, that a producer name belongs to whoever supplied the value, or that the resource stayed unchanged. The guide states each.

### Design

**Observation model (proposed `crates/handfest-core/src/profile/observation.rs`).** Move `ProfileObservation`, `ProfileFacts` and `DuplicateObservation` here and re-export them from `profile`, so public paths stay. `ProfileFacts` becomes `BTreeMap<String, Vec<Supplied>>`, with `enum Supplied { Observed(ProfileObservation), Unverified, Unknown }`. `insert_verified`, `insert_unverified` and the new `insert_unknown` always keep the item and return `DuplicateObservation` when the field is then duplicated. An ignored error therefore changes nothing: duplication is computed from the kept items. A field is duplicated when two observations share a producer, when it has two unverified or two unknown items, or when an unverified item stands beside anything else. `iter` returns every item so that a host can record the inputs.

The checks of one field run in this order, each over all items before the next: absent, duplicate, unverified, unknown, then over the observations producer, profile, resource kind and ID, value validity, scalar type, unit, future, stale and conflict. The eight per-observation checks are one array of `(code, predicate)` pairs, so the order has one home. Time uses `i128`, so no input overflows: future is `observed_at > now`; stale is `now >= observed_at + min(host limit, definition limit)`. There is no skew allowance. The projected scalar is the canonical form of the agreed value.

**Definition limit.** `FactDefinition` gains `max_age_seconds: Option<u64>`. `decode_fact` accepts the optional member `max_age_seconds` only as a positive integer token of at most `i64::MAX`, read by `parse_canonical_json_int` (new `DefinitionError::MaxAge`), and not on `context.time` (`DefinitionError::Clock`). A malformed or too large member gives `MaxAge` before the clock rule is judged ([contracts](contracts/README.md#definition-member)). A definition without it decodes as before from the same bytes. The walkthrough prints the limit when there is one and is otherwise unchanged.

**One profiled evaluation for both receipt versions.** `ProfiledSink` gains optional evidence and charge recorders and the blinding value. `authorize_profiled` passes none. `authorize_profiled_v2` passes all. Both run the same `evaluate_profiled`, so checks, first refusal, reason and charges cannot differ. `evaluate_profiled` is split in two stages. The first, `check_before_observations`, records the mandate IDs as `evaluate_decision` does, checks runtime proofs, attenuation, actor and revocations, then request syntax, records the profile digest and blinding value, and checks the request's vocabulary; `check_request` in `profile/validation.rs` is split to match, into `check_request_vocabulary` and the required-field loop. So a runtime, revocation or syntax refusal forms its digest as before, unblinded and without observations, and a vocabulary refusal holds the profile digest and blinding value and no field. The second stage records each required field up to and including the first refused one and then judges the signed grants. `ProfileRefusalCode::to_v2_refusal_code`, an exhaustive match in `gate_errors.rs`, is the one mapping from reason to code. Proposed `gate/profiled.rs` holds the entry points and their types.

**Checks before the observations.** The new public `refuse_before_observations` takes the same `ProfiledInputs` as `authorize_profiled_v2`, runs only the first stage, reads neither facts nor usage, and returns the sealed denial or `None`. It calls the same stage function and the same sealing helper, so for one set of inputs `Some(decision)` is byte for byte what `authorize_profiled_v2` returns. There is no second copy of a check.

**Version 2 codes.** The eighteen codes of the [failure table](spec.md#failure-cases) are 30 to 47, with `ProfileContextRequired` at 30. 29 stays unassigned. `ChainStructureError::to_v2_refusal_code` returns 30 for missing context, which changes no evidence entry. To keep `receipt/mod.rs` under its limit, the verified view and cursor move unchanged to proposed `receipt/reader.rs`. The code tables stay in `mod.rs`, where HF-110 edits them.

**Embedding call (proposed `crates/handfest-pep/src/facts.rs`).** `decide_profiled` runs in four steps:

1. Read the `Clock` and call `refuse_before_observations` at that time with empty facts. On a denial, return it: the source is not asked, the decision time is this reading and the facts returned are empty.
2. Collect the required fields through the new `ResolvedProfiledChain::required_fields` and call `FactProvider::observe` once with the request, the pinned reference and those fields.
3. Read the `Clock` again.
4. Call `authorize_profiled_v2` at the second reading. It repeats every check from the start, so a proof that expired, or a supplied revocation that became effective, between the two readings refuses there.

The call asks the source once even when no grant needs a field; a failure then marks nothing and changes nothing. A provider that fails returns `FactsUnavailable`, a unit type, so no source error text can reach Handfest; every required field is then unknown. The call returns the decision, the facts as supplied and, inside the receipt, the decision time. It has no ledger argument, records nothing and charges nothing. `HostState` requires usage, revocations, previous receipt hash and blinding value. The call borrows usage and revocations, so both are as the host supplied them before the lookup. The signed `ALLOW` and `ON` terms are judged after the observations, so the source can still be asked about a request the grant then refuses: a lookup must change and reveal nothing.

**Loading a profiled chain.** `chain.rs` gets one private envelope-verification helper, used by the existing loader and by proposed `verify_profiled_mandate_chain_with` and `verify_profiled_mandate_chain`. The new pair runs `verify_chain_structure` instead of the legacy check. A host therefore cannot forget the verifier postconditions. The existing loader, `GateEngine` and every shipped program keep refusing profiled chains: after this story an embedder can decide on them and no shipped command can enforce them.

### Requirements

| ID | Design decision and evidence |
| --- | --- |
| FR-001 | Data and rules in core; `FactProvider` and `decide_profiled` in `handfest-pep`; clock, `refuse_before_observations`, the source once, the clock again; receipt, refusal and supplied facts returned; rustdoc says nothing is recorded or charged. Embedding tests. |
| FR-002 | Distinct types, no conversions, no fact in `ActionRequest`, no other profiled entry point. Paired `compile_fail` doctests. |
| FR-003 | Eight required members, checked by the one check array for both receipt versions. |
| FR-004 | `max_age_seconds` on the definition, host limit on each observation, minimum applies, half-open window. Decoder, boundary and walkthrough tests; earlier-verifier probe. |
| FR-005 | `HostState` and `ProfiledInputs` have no `Default`; the profiled loader shares the envelope checks; the guide shows envelopes to resolved chain. |
| FR-006 | The ordered check table, one code for each row, no charge on refusal. |
| FR-007 | Typed `Scalar` equality after all other checks (decimals compare as exact numbers); duplication computed from kept items. |
| FR-008 | `FactsUnavailable` carries no text; unknown for every required field; other fields and `context.time` are never read. |
| FR-009 | `authorize_profiled_v2` shares `evaluate_profiled` and takes no trust policy. |
| FR-010 | One changed match arm in `gate_errors.rs`; evidence digest of that denial is equal to before. |
| FR-011 | New codes only; no existing byte changes; the reference states what an earlier reader does; a reader built from the planning base proves it. |
| FR-012 | New scopes 21 to 23 in `EvidenceRecorder`, items in byte order. |
| FR-013 | The [recorded inputs](contracts/README.md#recorded-inputs), the order of the revocations and the anchor verification policy included, and framing; a committed replay fixture and a test-only encoder. |
| FR-014 | Manual redacted `Debug` for `ProfileObservation` and `EvidenceBlinding`; refusals carry no value; canary tests. |
| FR-015 | `EvidenceBlinding` is a required member of `ProfiledInputs`; the guide and reference state the host's duties. |
| FR-016 | Proposed `docs/guides/embedding-facts.md`, the published amount of every summed field included; the document check holds each statement. |
| FR-017 | Receipt reference, profile guide, security model, status page and the proposed delivery record with the recheck list; the trust policy reference, which names the version 2 evaluators that take no policy; stale documents listed and untouched. |

### Order of work

Commit each group when its tests pass, so that a time limit loses little: (1) observation model, definition limit, check order and the existing call sites; (2) version 2 codes, reader split and code 30; (3) evidence scopes, the two evaluation stages, `authorize_profiled_v2` and `refuse_before_observations`, oracle and frames; (4) embedding call, loader and replay; (5) documents, check scripts, coverage and guard trials.

## House rules

| Rule | How the design meets it |
| --- | --- |
| Sound abstractions, dependency inversion | One narrow trait, `FactProvider`, a seam the [house rules](../../docs/house-rules.md) name. It uses the existing `Clock`. |
| Configuration over code | Producers and limits come from definitions and the host. No harness or provider name appears. |
| DRY, one model | HF-201's types are extended. One check table, one code mapping, one envelope helper, one evaluation for both versions, whose first stage the embedding call reuses. |
| YAGNI | No convenience constructor, no accessor for the blinding value, no stored-inputs format. |
| Complexity and size | New modules keep files under 800 lines and test files under 2,000. The wire table moves out of the 1,994-line test oracle. No `#[allow]`. |
| Pure core, fail closed | No clock, I/O or randomness in core. Every defect refuses. CI's `no_std` and `thumbv7em` checks stay. |
| Determinism | Exact typed comparisons, byte-order sorting, no heuristics. |
| Zero new dependencies | `Cargo.toml` and `Cargo.lock` do not change. |

Exceptions: none to a house rule. HF-201's observation literal, `FactDefinition` literals and exhaustive matches on `ProfileRefusalCode`, `RefusalCode` and `DefinitionError` break at compile time. A second item for one field can change what `authorize_profiled` returns. The repository has no release tag, and the [compatibility notes](contracts/README.md#compatibility) list each.

## Verification

Commands and the guard-removal procedure are in the [quickstart](quickstart.md). Proposed files are named in [repos.yaml](repos.yaml). Each row names the guard whose removal on a disposable copy must fail the named test.

| ID | Deterministic evidence | Guard removed |
| --- | --- | --- |
| SC-001 | `profiled_embedding_tests`: both examples permit and verify; the source sees exactly the request's resource, once; a source with an advancing clock is accepted; for a revoked chain, an expired chain, another actor's key, a malformed request field and a resource outside the vocabulary the source is not asked and the receipt equals the one `authorize_profiled_v2` gives at the first reading; a chain that expires during the lookup is refused at the second. | Decide at the first reading; drop the `refuse_before_observations` call. |
| SC-002 | Rustdoc pairs on `ProfileFacts` and `ProfileObservation`, each an accepted program and a `compile_fail` twin that differ in one expression (the rejected one converts with `.into()`, so that an added conversion makes it compile): `VerifiedFacts`, scalar, request field, policy-map fact, a request with facts, each of the eight missing members and a defaulted literal. | Add each conversion or a `Default`, or remove the member. |
| SC-003 | `profiled_observation_tests`: ages limit-1, limit, limit+1, zero limit, each side stricter, equal, one second ahead; definition limit 9223372036854775807 accepted and 9223372036854775808 refused as `MaxAge`; on `context.time` a malformed member gives `MaxAge` and a well-formed one `Clock`; example digests equal the recorded ones. | `>=` to `>`; drop the definition limit; drop the future check; read the member as `u64`; judge the clock rule before the member's form. |
| SC-004 | One case for each failure row against a permitted control: reason, hop, field, code, no charge; through `decide_profiled` where a source can produce it, and for the vocabulary rows through it with the source not asked. | Each row's check, one at a time. |
| SC-005 | All orders of three items give equal bytes; the 14 adjacent pairs of the [failure table](spec.md#failure-cases) that one request can violate together, not the three that exclude each other; future before stale with a future-dated and a stale observation; stale before conflict with two current sources that differ and a stale third; agreeing and differing sources; ignored duplicate error. | Item sort; two adjacent rows swapped; conflict check; keeping the second item. |
| SC-006 | Every byte 0 to 255 with names; every profiled reason against its code; every profile-blind version 2 evaluator gives 30. | Any arm of the mapping or table; code 30 back to 2. |
| SC-007 | Existing frozen vector tests unchanged; `profiled_receipt_v2_tests` requires production to produce each frame of `hf202_code_frames.txt`, and the prior-reader script reads those frames with a tree of `896b7b2`. | Add a new code to the old tree's table. |
| SC-008 | `profiled_replay_tests` reproduces from the fixture a permit, a fact denial and a revocation denial, the last with two proofs of one revocation at one cutoff, whose reversed order changes the digest; `profiled_receipt_v2_tests` compares with the independent encoder and changes one part at a time. | Each encoded part, the profile entry and the blinding entry. |
| SC-009 | Canaries in each value position and in the blinding value, searched raw and hex in receipts, reasons, refusals, errors and both debug forms; no print or log macro in changed production files. | Derive `Debug` on either type; put the value in a reason. |
| SC-010 | Existing refusal tests of core, ledger, PEP, MCP, exec, HTTP, approver and CLI; `check-hf202-documents.py` and its `--self-test`; added lines naming HF-907 or HF-911 reviewed. | Each listed statement removed from a copy of its document. |
| SC-011 | Format, lint and tests with default and all features; line and branch coverage of changed lines; the rows above. | Recorded for each row in the delivery record. |

Existing expectations restated, each at least as strict: the three `InvalidMandate` expectations for missing context in `domain_profile_gate_tests.rs` become code 30; observation builders in core, PEP and CLI tests state the new members, stamping the request's resource and the decision time so that each case still tests its own defect; the code tables gain rows. `a_field_can_be_observed_only_once` stays true unchanged.

The [integration rechecks](spec.md#integration-rechecks) apply; the [contracts](contracts/README.md#other-unmerged-stories) name every place to repeat. Two paths in [repos.yaml](repos.yaml) are edited only on a tree that already holds HF-110: core `receipt_v2_gate_tests.rs` and the proposed `tests/common/receipt_v2_reason_cases.rs`, which takes its reason cases so that the file stays within 2,000 lines. The task that names them is complete either way: it makes the move, or carries it into the recheck list. Stale and left alone: [product brief](../../docs/product-brief.md) lines 115, 128, 245, 265, 268, 280 and 281 at the planning base, including the `gate.rs` line links that shift; [P-256 review packet](../../docs/reference/p256-review-packet.md) digest and expected-result rows for core `gate.rs`, `gate/evaluation.rs` and `gate_errors.rs`, so `scripts/check-review-packet.py` fails until it is reissued. Core `lib.rs` is not edited.

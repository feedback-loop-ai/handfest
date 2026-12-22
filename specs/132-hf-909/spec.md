# HF-909 · Keep the strict SSH-SK verification guard effective after evidence integration

## Scope

A release reviewer can tell, from evidence rather than from a green run, that SSH-SK Ed25519 grants and revocations are accepted only after strict signature verification succeeds on the revision that joins HF-901, HF-105 and HF-107. [HF-909 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-909.md)

The delivery covers the SSH-SK strict verification guard in `crates/handfest-anchors/tests/ssh_sk_tests.rs` and a committed evidence record. It changes the guard only where the proof shows that protection is missing.

**Non-goals.** Production code, cryptography, public interfaces, dependencies, fixtures of other stories, earlier specifications, live devices, network access, publication and pushes. Other verifiers and other schemes are outside this story. A product defect stops the delivery and goes to a separate story.

## Starting point

These revisions were read from the repository on the prepared checkout.

| Role | Revision |
| --- | --- |
| Joined baseline, merge of pull request #69 | `77b81c18d7a02b0979e6d5b4a2559ae901d36a36` |
| First parent of the pull request merge, with HF-105 and HF-901 | `552f6662922a54398e3e20124a4b0cbf60648f4e` |
| Second parent of the pull request merge, same tree as the baseline | `b2b17411e12abec256ae405cf1fbacb3ab8a1574` |
| Commit that first joined the two lines and edited the guard | `2345706` |
| HF-107 line before the join, without HF-901 | `d019384f8c525799eda24d2c3949e63fba760fce` |
| Common ancestor of the two lines | `f49a673035cf1cc217d08e74ba1a41781357225f` |

The two parent inventories for this story are `552f666` and `d019384`. The second parent of the pull request merge already contains the join, so it cannot serve as an independent inventory.

The following observations come from reading source and Git history, plus a text-only re-evaluation of the guard's comparisons. No Rust test was run while specifying, so the delivery must confirm each one.

- The join changed the pinned entry function text and rewrote the early-bypass control for the evidence-free constructor. The pinned strict verifier text is unchanged, and so are the other three controls.
- The guard from `552f666` rejects the joined entry function and accepts the joined verifier function.
- The guard compares the grant entry and the shared verifier. It does not look at the SSH-SK Ed25519 revocation entry. The search of the anchors tests found no case that gives that entry a well-formed assertion whose signature fails strict verification.
- The step that attaches authenticator flags checks that the envelope and result agree. It performs no signature verification of its own.

## User scenarios

### US1 Earn the pass from the approved contracts (P1)

A reviewer can follow each line of the intended behavior to HF-901, HF-105 or HF-107 without relying on the production text.

Given the guard as it stood before the join and the joined sources, when the reviewer reads the evidence record, then every changed line of the pinned text has a plain explanation and a named contract clause. A line with no supporting clause is reported as a discrepancy and the pass is not accepted.

### US2 Refuse every way of weakening strict verification (P1)

A maintainer who weakens verification on the grant path or the revocation path gets a failing check that names the weakness.

Given a disposable copy where ordinary verification replaces strict verification, when the guard runs, then it fails. Given a copy that returns success early, or discards the verification error and continues, on either act, then a named check fails for that reason. Given the untouched sources, the same checks pass.

Given a copy that discards the verification error before evidence is attached, when a well-formed envelope with an invalid signature is presented, then the record shows whether it is accepted and which check refuses the change.

### US3 Accept the joined revision with a complete account (P1)

A release owner can close the story knowing no test from either parent was lost and the joined suites pass.

Given the two parent inventories and the joined inventory, when they are compared, then every difference is listed by name with the change that caused it. Given a failing test or gate, when results are recorded, then it is reported as a failure and compared with the same check on each parent.

## Failure cases

- The guard accepts a weakened source, or a control fails for a reason other than the defect it introduces. The story stays open.
- A control no longer alters the source, or the altered source cannot be built in a trial. It proves nothing and is recorded as open.
- The derivation finds production behavior that contradicts an approved contract, including success where strict verification failed. Delivery stops, the finding is reported with security hold when it is a security gap, and no expectation is adjusted to fit it.
- A parent test is missing without a named replacement, or a gate fails. The story does not ship.
- A required command is unavailable. The dependent claim is recorded as unproven.

## Functional requirements

- **FR-001** (US1) State the required behavior of the SSH-SK Ed25519 grant path from the approved contracts before comparing it with the source. It covers header checks for the scheme and passkey rank, decoding of the signature, the grant signing payload, key match, required user presence, strict Ed25519 verification of the security-key signed data, return of every refusal before any verified result exists, and a result bound to the exact assertion with presence verified and user verification claimed only when the signed bit is set. State the revocation path the same way. It differs only in the revocation header checks and the revocation signing payload, and uses the same `handfest-v1-envelope` namespace and shared strict verifier. [HF-901 contract](../124-hf-901/contracts/README.md) · [HF-107 compatibility matrix](../069-hf-107/contracts/README.md#compatibility)
- **FR-002** (US1) Explain each added, removed and replaced line of the pinned text relative to `552f666` in plain language with its contract clause. Account for the entry point, strict verification and error propagation covered by the HF-901 review, and state what HF-105 does and does not require of this path. No expected text may be generated from production source, and copying it without a line-by-line justification is not evidence. [HF-105 specification](../067-hf-105/spec.md)
- **FR-003** (US2) Retain every existing negative control of the guard. For each, including the rewritten one, show that it alters the source, that the alteration can be built, and that the guard refuses it only because of the function it alters while the other comparison and the untouched source still pass. Show that the rewritten control expresses the same bypass as the one it replaced.
- **FR-004** (US2) On both the grant and the revocation path, a named check must fail for each of ordinary verification in place of strict verification, a success return that skips verification, and a discarded verification error. Include a conditional early return that the existing valid fixtures would not exercise.
- **FR-005** (US2) Determine by trial whether the revocation entry is already protected. Add protection only for defects that no existing check refuses, with the same strength as the grant guard and no more. New expected behavior is justified under FR-001 and FR-002. If nothing is missing, the record says so and the test file stays unchanged.
- **FR-006** (US2) Answer whether evidence attachment can return success for an assertion that strict verification would refuse. Separate what the attachment step checks itself from what its callers guarantee, for grants and revocations, and show it with a disposable trial.
- **FR-007** (US2) Run every trial on a disposable copy outside the tracked tree. Each introduces one defect, adds only what building it requires, records the exact failing check and message, and is paired with the same command passing on the unaltered copy.
- **FR-008** (US3) Keep every existing test, assertion, control and timeout. Nothing is removed, relaxed, ignored, serialized or retried to obtain a pass. The SSH and WebAuthn P-256 test blocks and the HF-107 evidence tests stay as they are.
- **FR-009** (US3) Compare the test inventories of both parents with the delivered revision, for the whole workspace and for the SSH test file, using the test runner's own listing under default and all features. Name every test that is added, removed, renamed or moved and the change responsible.
- **FR-010** (US3) On the delivered revision run the exact strict verification test, each existing control, the HF-901 fixture regressions, the HF-107 evidence tests for grants and revocations, and the HF-105 conformance checks. Reconcile the conformance records and summary counts with the independently pinned values.
- **FR-011** (US3) Run workspace formatting, all-target Clippy, locked default and all-feature tests and the packaging checks. Keep temporary test files in memory. Record failures separately from results on either parent. The house size and complexity ceilings continue to hold.
- **FR-012** (US3) The evidence record states the parent revisions, commands, results, limitations and original regression names. It states what must be rechecked if HF-110, HF-910, HF-907 or HF-904 merges before this story.

## Success criteria

- **SC-001** (US1) The record maps 100% of the changed lines in the pinned entry text to a contract clause, shows the verifier text against `552f666`, and lists zero unexplained lines. Every line of any newly pinned text is mapped the same way.
- **SC-002** (US2) All four existing controls are recorded individually with the altered function, a buildable trial, the refusal observed and the passing original.
- **SC-003** (US2) A two by three matrix of act (grant, revocation) and defect (ordinary verification, early success, discarded error) has a named failing check in all six cells and a passing original for each. Cells that no existing check covered at the baseline are marked.
- **SC-004** (US2) The record gives a yes or no answer to FR-006 for both acts, with the observed result for an invalid signature with and without the discarded-error defect. On the delivered production sources both acts return `AnchorError::InvalidSignature`.
- **SC-005** (US3) The inventory account has zero unnamed differences. A static scan of test attributes, to be confirmed by the runner listing, found three parent entries absent from the baseline at the same location.
  - `ssh_sk_signer_from_key_path_resolves_pub_and_companion_without_reading_private_key` in the anchors SSH test file, present in `d019384` and replaced on the HF-901 line.
  - `resolve_signer_loads_ssh_sk_pub_and_companion_pub_without_reading_private_key` in the CLI unit tests, present in `d019384` and replaced on the HF-901 line.
  - `ssh_sk_companion_lookup_observes_reads_at_both_entry_points`, moved from `main_tests.rs` to `ssh_sk_read_observer_tests.rs` in the CLI.
- **SC-006** (US3) The five HF-105 checks `p256_conformance_nist_sigver`, `p256_conformance_wycheproof_p1363`, `p256_conformance_fixture_integrity`, `p256_conformance_ssh_sk` and `p256_conformance_webauthn` emit 297 records per run including five summaries, with zero unexpected verdicts, and the MCP revocation check passes. [Conformance record](../../docs/reference/p256-conformance.md#result)
- **SC-007** (US3) Every command in FR-010 and FR-011 has a recorded result on one delivered revision. All gates pass with zero failed and zero newly ignored tests, and the delivery changes no production file.

## Assumptions

- HF-901, HF-105 and HF-107 are approved and shipped. Their specifications, contracts and fixtures are the authority for expected behavior.
- The guard is a source-text check because valid fixtures cannot tell strict from ordinary verification. Its reach stays that of the HF-901 check, which binds named functions on the verification path. It does not prove the behavior of everything they call or of the dispatch that calls them. A behavioral check that can see a defect counts toward FR-004 as well.
- The controls inside the test alter text only and never compile it. The trials under FR-007 supply the buildable form.
- A missing check on correct production code is a test gap, which this story closes under FR-005. A security hold applies to production behavior that can accept what strict verification refuses, or to a gap this story cannot close.
- "The five adapter checks" in the brief means the five named in SC-006, which together account for the 297 records.
- HF-110, HF-910, HF-907 and HF-904 are not in the baseline. This checkout has no HF-910 brief, so its effect cannot be assessed here. If any of them merges first, recheck the base and parent revisions, the three blob identities below, the test inventory and all gates. A change to either production file also reopens FR-001 to FR-006.

| Baseline file | Git blob |
| --- | --- |
| `crates/handfest-anchors/src/ssh_sk.rs` | `5b459ceaa7eff919b4ac59452d98dba2f9fffae7` |
| `crates/handfest-anchors/src/evidence.rs` | `078a063adcb28e72a3b76ec8693978b0d94ff374` |
| `crates/handfest-anchors/tests/ssh_sk_tests.rs` | `efc823be84195b9cbe05f1592392a8f7ec2100ef` |

## Clarifications

No question is left open, and the operator was not asked for a further ruling. The answers below come from the commission of this run, the briefs, the approved contracts and the repository.

- **Which two revisions are the parents for the inventories?** `552f666` and `d019384`. The merge `77b81c1` has parents `552f666` and `b2b1741`. `b2b1741` has the same tree as the merge, so it already holds the joined tests. The HF-107 line without HF-901 is the first parent of the join `2345706`, which is `d019384`. The brief's trial revision `0d08549` is not an ancestor of the baseline and is not used as a parent. Git history on the prepared checkout.
- **May protection pin function text when copying production text into expectations is forbidden?** Yes, if the behavior is first derived from the contracts and every pinned line is mapped to a clause. A matching comparison alone is not evidence. HF-901 approved whole-function comparison because valid fixtures cannot separate strict from ordinary verification. A behavioral test also cannot find a conditional early return that its inputs never take. The design chooses the smallest form that satisfies FR-004. [Brief, acceptance criterion 1](../../.brokkr/state/tasks/handfest-roadmap/HF-909.md) · [HF-901 clarification](../124-hf-901/spec.md#clarifications) · [HF-901 record C5](../../docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md#c5--strict-verification-and-error-propagation)
- **What does the revocation path have to do?** Both acts use SSHSIG framing under `handfest-v1-envelope`, match the embedded key to the signer key, require user presence and verify strictly. Both report verified presence, and user verification as claimed only when the signed bit is set. FR-001 now states this, so FR-005 has a contract to cite. [HF-107 compatibility matrix](../069-hf-107/contracts/README.md#compatibility)
- **Is a missing revocation check a security gap that calls for security hold?** Not when the production code is correct and this story adds the check. The commission asks for the revocation path to be examined and for what is missing to be added. It reserves a stop for product defects and a security hold for security gaps. The house severity table rates an untested security branch medium and reserves security hold for behavior such as a fail-open path or a weakened refusal boundary. This reading is ours and not a separate operator ruling. [House rules, severity table](../../docs/house-rules.md#reviewer-severity-table)
- **Is it a defect that evidence attachment verifies no signature?** No. The approved contract says a postcondition is not authentication, and both flag helpers are private to the crate. FR-006 asks whether their callers can reach them after a failed verification. [HF-107 compatibility boundaries](../069-hf-107/contracts/README.md#compatibility-boundaries) · [Evidence source](../../crates/handfest-anchors/src/evidence.rs)
- **Must the guard also cover the trait dispatch?** No. The baseline guard does not, and the commission asks only for what is missing on the entry point, the strict verifier, error propagation and the revocation path of the same verifier. The record states this limit. [HF-901 record C5](../../docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md#c5--strict-verification-and-error-propagation)

Also checked without raising a question: actor and authority (independent review, with pushes and merges left to the operator), trust inputs (synthetic software keys only), refusal paths and boundaries, concurrency (no shared mutable state, default parallel test runner, trials on separate copies), compatibility (no production change), prerequisites (`552f666` and `d019384` are both ancestors of the baseline) and measurable success.

A text-level re-evaluation during clarification agreed with the starting observations. The `552f666` guard rejects the joined entry function and accepts the joined verifier. The current guard still passes when an early return is inserted into the revocation entry in memory. A static attribute scan found the three entries named in SC-005. These are not Rust builds or test runs, and the delivery must confirm them.

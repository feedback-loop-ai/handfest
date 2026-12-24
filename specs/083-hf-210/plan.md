# HF-210 design · Exact-draft approval and send-intent semantics

## Approach

A local example of `handfest-pep`, `examples/draft_send`, its tests and one guide. It composes interfaces that exist: an unprofiled one-use mandate, a trust policy, `authorize_operation` and `check_fresh_authority`. There is no library change, ledger schema change, receipt field, refusal code, change of an evidence byte, new crate, dependency or network access. The commission's condition for an operator decision is not met. [Specification](spec.md) · [Alternatives](research.md) · [Data](data-model.md) · [Interfaces](contracts/README.md) · [Proof](quickstart.md)

No requirement defect was found. Source was read at the base `038eacac7dc6b30572283941eaf3b4012b2c21e6` and the later specification commits, which change the change directory only. This phase has no Cargo toolchain (`cargo` is not found), so no statement here is a build or test result. The document checks of HF-202, HF-203, HF-205, HF-206, HF-207, HF-208 and HF-212 were run with their self-tests on the unchanged tree and passed.

### Current behavior (existing files)

| Path | Symbols and present behavior |
| --- | --- |
| [pep `operation.rs`](../../crates/handfest-pep/src/operation.rs) | `authorize_operation`, `check_fresh_authority`. Both pass the clock to the ledger. |
| [ledger `operations.rs`](../../crates/handfest-ledger/src/operations.rs) | `OperationCall`, `Authorization`, `DispatchAuthority` (cannot be built or cloned outside the crate), `OperationRecord`, `OperationError`, `FreshAuthorityError`. |
| [ledger `write_operation.rs`](../../crates/handfest-ledger/src/write_operation.rs) | One exclusive transaction for each call. The check judges the recorded chain and leaves the operation's own charge out of the usage. |
| [core `operation.rs`](../../crates/handfest-core/src/operation.rs) | `OperationId` (1 to 128 bytes; `.` and `..` are valid ones), `Payload::Digest`, `CommitmentKey`. The commitment binds actor, tenant, request, facts, payload and chain IDs, not signatures or windows. |
| [core `select.rs`](../../crates/handfest-core/src/select.rs) | `CandidateSet::new` refuses a chain that pins a profile. |
| [core `trust.rs`](../../crates/handfest-core/src/trust.rs) | `TrustBinding::authorize` is pure: the gate, then the policy. It records nothing and gives the typed `TrustDenial`. |
| [core `exact_json.rs`](../../crates/handfest-core/src/exact_json.rs) | `parse_exact_json` refuses a repeated key with its own variant; `reject_unknown_keys`. |
| [pep `resource.rs`](../../crates/handfest-pep/src/resource.rs), [`wait/`](../../crates/handfest-pep/src/wait/mod.rs) | Enforce profiled grants only, and take no operation identity. A registration of `WaitGate` lives in memory. |
| [outbox fixture](../../crates/handfest-pep/tests/common/outbox.rs) | One operation, a text payload, authority before the claim, a file provider without keys. HF-207's proofs and mutation records use it. |

### Design answers

1. **The canonical draft.** A magic string, the version 1, the identity, 32 blinding bytes, the sender, three counted recipient lists (to, cc, bcc), subject, body and a counted list of attachments with name, media type, SHA-256 and length. Every integer is 8 bytes big-endian and every text carries its length, so no two drafts share bytes. The domain is lower-cased, the local part kept, each recipient list sorted by bytes and attachments kept in order. Two drafts are equal exactly when their bytes are. A decoder accepts only bytes that it would write again itself, and every value that holds attachment content has verified each content against the length and digest in those bytes. The [data model](data-model.md#canonical-draft) has the layout, the bounds and each refusal. Bcc addresses are inside the bytes, so they are bound; they appear in the review, the outbox and the handoff and nowhere else.
2. **The approval.** The sender signs the one mandate text that the host renders with `try_render_canonical` from its configured actors, the draft's mailbox and `WHERE draft.sha256 == "sha256:..."`, with `DELEGATION max 0 hops`, `ALLOW mail.send` and `LIMIT 1 call`. The signing means are the existing ones for unprofiled grants. A profile is preferred by the commission and cannot be used: identified calls refuse profiled grants, and the gates that enforce them take no identity. The review shows the draft from the digested bytes, the text and the window. A digest tells a reader nothing about recipients or content, and Handfest cannot show that anyone read them.
3. **An edit** changes the bytes, so the digest, so the one accepted text. Other attachment content under unchanged bytes would pass that text, so admission first verifies the count, length and SHA-256 of every content against the bytes and refuses before it looks up or keeps an intent. The host compares the signed canonical text byte for byte before anything is kept. A grant without the digest is another text, whatever its wildcards. Handfest's own judgment denies another digest through the signed condition.
4. **The intent.** The identity is `send-` and 32 hex digits drawn by the host, and it is inside the draft. The payload is `Payload::Digest` of the canonical bytes. The intent is one directory, published once by a rename, and its inputs never change. A retry reads them again, gets the recorded decision and pays nothing. A second identity is a second draft, which needs its own approval; `LIMIT 1 call` refuses a second charge on one approval in one ledger. Nobody prevents a sender from approving the same message twice as two drafts.
5. **The dispatch.** Intent, identified call, claim, fresh check, comparison of bytes, handoff, answer. The path is `authorize_operation` with `check_fresh_authority`. `WaitGate::handoff` is not used: it takes profiled grants only, keeps its one attempt in memory and has no identity, so a retry after a restart is a new decision. It offers a bounded age of revocations, a monotonic clock and a judgment after the commit, which this path does not have. Both on one send would need two approvals and charge twice. A host that has both uses the identified path for a send and never calls `handoff` for it. The unprofiled approval cannot pass the resource gate at all.
6. **The changed data.** After the claim and the check the bytes to hand over are read from the outbox once. They must decode, hold the intent's identity, give the signed text, equal the permit's payload and carry attachments of the declared length and digest. The checked value is what the provider gets, by move, and nothing is read again. A kept draft or attachment that was changed before the run loads it is already refused at step 2 of the order: that run records and claims nothing, and a permit and charge of an earlier run stand. A change before the read of step 6 stops the send; a change after it has no effect.
7. **The revoked intent.** A revocation of the mandate, the sender's key or the agent's key, an expiry and a policy that no longer admits the send stop it at the latest in the check of step 5, which runs after the claim in every run. The last moment is that check's clock reading under the ledger's lock, for extra revocations and policy the reading just before it. After it nothing stops the handoff, a clock that was set back is not detected, and after the handoff only the provider knows. A policy or a revocation source that cannot be read stops the send too, before the identified call with nothing recorded and after the claim as not handed off. It is never read as no policy or as no revocation.
8. **The provider.** A trait with one method in the example, and fakes in memory: one in the example that accepts and honors keys, one in the tests with acceptance, refusal, a lost answer and a crash before and after the effect, with and without keys. The [contract](contracts/README.md#portable-contract-and-provider-responsibilities) separates the host's duties from what only a provider gives. No exactly-once delivery is claimed.
9. **The home.** An example and a guide. No reader of an authorization API needs a mail encoding, an outbox or a provider trait in the library. The outbox fixture does not fit: its order is authority then claim, it holds one operation with a text payload, and HF-207's recorded proofs name its lines. It stays unchanged; its techniques (durable write, `create_new` claim, a child process that dies) are reused.

### Design

New files under `crates/handfest-pep/examples/draft_send/`, each below 800 lines:

| File | Holds |
| --- | --- |
| `draft.rs` | Addresses, the bounds, `Draft` and its one validating constructor, `DraftRefusal` |
| `codec.rs` | The canonical bytes and their strict decoder, the one verification of contents, `Parcel` |
| `proposal.rs` | The agent's JSON input, read with `handfest_core::exact_json` |
| `approval.rs` | The configured parties, the approval text, the request and committed fact of a digest, the check of a signed approval, the policy screen |
| `review.rs` | The screen that the sender reads |
| `outbox.rs` | Intent, claim and outcome files, their modes and syncs |
| `host.rs` | `admit` and `dispatch`, the comparison before the handoff, the provider trait, the source of policy and revocations and the step observer |
| `outcome.rs` | `Refusal`, `AdmitError`, `HostFailure`, `Outcome`, `Cause` and the stored forms |
| `provider.rs` | The accepting fake provider of the demonstration |
| `flow.rs` | The demonstration as a function that returns its lines |
| `main.rs` | Temporary directory, system random bytes and printing |

The guide is `docs/guides/exact-draft-approval.md`. `docs/reference/exact-draft-delivery.md` records the evidence of each criterion, the guard trials, the coverage and the recheck list. `scripts/check-hf210-documents.py` requires the statements of the guide and each correction of the table below, refuses the old status lead, and shows with `--self-test` that each of these checks can fail. The evidence checks of earlier stories require some sentences word for word, so three corrections add to a sentence and do not replace it.

Tests are one target, `crates/handfest-pep/tests/hf210/main.rs`, that includes the example's modules by path, so that no item needs a suppression, with its cases in submodules.

**The order** of `dispatch`, from the kept intent alone:

1. Load the intent. A claimed one returns its recorded outcome, else `Unknown`, and nothing else happens.
2. Build the parcel of the kept draft and attachments, which verifies each content, require the intent's identity in it and check the kept approval's text and signature. A failure records and claims nothing. Then sync the outbox directory, because the attempt that published the intent can have failed or died before its own sync. A failure ends the run.
3. Read the trust policy, then the host's extra revocations, then the commitment key from the file that `key-ref` names, which must hold exactly 32 bytes. One that cannot be read ends the run with its own host failure: nothing is recorded, claimed or handed off. Then call `authorize_operation`. A denial, new or replayed, is returned. A replayed permit goes on. The authority of a committing call is dropped, and only its record is kept.
4. Create the claim with `create_new`, sync it and its directory. A claim that exists returns as in step 1.
5. Read policy and revocations again, call `check_fresh_authority` with the key of step 3. A reading that fails closes the intent as `not handed off` with its cause; no check is made with an empty or an earlier value.
6. Read the draft and attachments once and compare, as in answer 6.
7. Hand over the checked value with the idempotency key.
8. Write the answer. No answer writes nothing: a claim without an outcome is `Unknown`.

A stop at 5 or 6 writes `not handed off` with its cause. The claim is never removed.

**Admission** (`admit`, steps 1 and 2 of the specification) takes the canonical bytes, the attachment contents and the approval as they are offered, and checks them every time, in this order:

1. Build the parcel: decode the bytes and verify that there is one content for each attachment entry, each of the declared length and SHA-256. A failure is `Refusal::Draft` with the content count or content position cause.
2. Check the approval's text and signature.
3. Look up the intent of the draft's identity. Where none exists yet, ask the trust policy whether it admits this approval: `TrustBinding::authorize` with the committed fact, no usage, no revocations and the approval's own `valid_from`. This records and charges nothing and reads no clock. A refusal by the policy is `Refusal::Policy`. A refusal by the gate itself, which only an empty validity window causes here, is `Refusal::Signature`.
4. Publish the intent, or compare the canonical bytes with the kept ones.

A refusal is `AdmitError::Refused` and keeps and records nothing. A failure of the outbox is `AdmitError::Failed(HostFailure::Store)`; it says nothing about the draft, and the same call is made again. The screen of step 3 makes "signed by the owner that the policy names" hold before Handfest is asked to decide (FR-002). Expiry, revocation and usage are left to the decision. A policy that changes later is judged by the call and the check.

### Sentences and comments that this story makes false

Found on the base with these searches over all guides, references, architecture pages, README files, scripts and everything under `crates/`, sources, examples and tests included, and by reading the sections and comments that they name. A pathspec with `*` in the middle needs `:(glob)` and `**`: `crates/*/src` alone matches no file.

```bash
scope=(docs ARCHITECTURE.md README.md ':(glob)specs/*.md' plugins packaging scripts ':(glob)crates/**')
drafts='outbox\|draft\|send intent\|one-shot\|fake provider\|HF-210\|recipient\|sends\? mail\|idempoten\|exactly.once'
sends='\bsend\b\|\bsends\b\|\bsent\b\|queued\|hand.\?off\|the provider\|\bmail\b\|payload'
lists='added since\|examples/\|queued effect'
for words in "$drafts" "$sends" "$lists"; do git grep -n -i "$words" -- "${scope[@]}"; done
# The source comments among them: lines that begin with a comment mark.
for words in "$drafts" "$sends" "$lists"; do
  git grep -n -i "$words" -- "${scope[@]}" | grep -E '^[^:]+\.(rs|py|sh|bash|toml):[0-9]+:\s*(//|/\*|\*|#($|[^![]))'
done
```

The second loop gives, on the base, 66 lines in 38 files for the first words, 219 in 77 for the second and 2 in 2 for the third.

| Place | Sentence or gap | What this story changes | Correction |
| --- | --- | --- | --- |
| [status page](../../docs/status.md), lead | "…decision records with offline replay (HF-212) and the recheck of waits, streams and queued effects (HF-208) added since." | The list of what was added is no longer whole | Name "an example of exact-draft approval (HF-210)" before "and the recheck", which keeps the words that HF-208's check requires |
| [status page](../../docs/status.md), feature table | No row | A proof exists | Add a row: example only, sends no mail |
| [embedding guide §10](../../docs/guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects) | "**A queued effect that cannot be taken back**, such as a send, is one `handoff`. It is attempted at most once." | A reader takes every send for a handoff. A send that keeps one decision over a restart is not one | Keep the sentence and add that a registration lives in memory, link the guide, and say that one send never uses both |
| [operations](../../docs/reference/operations.md#what-the-host-does-around-the-calls) | "**Get authority just before the claim.**" | It is no longer the only order shown | Keep it, because HF-207's check requires it, and add that a host that must notice what changes while it claims asks again after the claim, with the link |
| [guide index](../../docs/guides/README.md), "By Task" | No row | A new guide exists | Add the row |

Read and judged still true, so not changed: the crate documentation of `handfest-pep` and the comments of `operation.rs`, `operations.rs` and `wait/` (a handoff can send a queued message); [`ARCHITECTURE.md`](../../ARCHITECTURE.md) and [`specs/architecture.md`](../architecture.md); the [security model](../../docs/security-model.md) on identified operations and legal weight; [domain profiles](../../docs/guides/domain-profiles.md) section 1; the outbox sentence of the operations reference. [`specs/coverage.md`](../coverage.md) maps the retrospective baseline and lists no newer example. The mandate drafts of the plugin skills and the quickstart are other drafts. The delivery records of [HF-207](../../docs/reference/operation-delivery.md) and [HF-206](../../docs/reference/windowed-limits-delivery.md) name HF-210 as a recheck of their day and are history.

**Source comments.** None of them is false. By what they speak of:

| Hits | What they speak of | Judged |
| --- | --- | --- |
| `draft`, `one-shot`, `idempotent`, `exactly once` in the approver, anchor, CLI, core and ledger sources and tests, `plugins/tests` and `scripts` | Unsigned mandate drafts and draft chains, staged tmux files, the popup submission, repeated revocations, a clock or signer that is called once | Other things under the same words. True |
| `payload` in the anchors, core `envelope.rs` and `receipt`, ledger `lib.rs`, `ots.rs` and `witness.rs`, the MCP mapping, packaging and hook tests | Signed bytes, receipt and package contents, test inputs | True |
| `send`, `queued`, `handoff`, `mail` in the approver, MCP, HTTP, CLI and core sources and tests | Socket, terminal and JSON-RPC transport, delegation handoffs, the installer's handoff, test inputs | True |
| core `operation.rs`, ledger `operations.rs` with its compiled examples, `operation_read.rs` and their tests | The payload digest, the authority and the outbox of an identified call | True. The example does what they say |
| [`operation.rs:18–26`](../../crates/handfest-pep/src/operation.rs) | The host duties around an identified call | True, and the example meets each |
| `operation.rs:36–42` | The check for fresh authority | Not false. See below |
| pep `lib.rs`, `wait/` and `examples/wait_server` | A wait gate's handoff can send a queued message | True of the wait gate, which this story does not use |
| pep `resource.rs`, core `profile/observation.rs` | `mail.*` names in documentation examples of profiled grants | True |
| pep tests: `common/outbox.rs`, `hf207_outbox_tests.rs`, `wait_gate_handoff_tests.rs` and others | Their own fixtures, fake providers and cases | True of those files, which stay unchanged |

Two lines of one comment read as incomplete and are left unedited. [`operation.rs:39`](../../crates/handfest-pep/src/operation.rs) says that `recorded` is "the permit that the host holds from a replay or from `find_operation`". The example also passes the record inside the authority that the committing call gave. This story does not make the sentence false: that record is [`DispatchAuthority::record`](../../crates/handfest-ledger/src/operations.rs), the check has accepted it since HF-207, whose own [tests](../../crates/handfest-pep/tests/operation_tests.rs) pass it, and the sentence does not call its two sources the only ones. Line 41 says to claim and send without delay after the answer, or to ask again: the example claims, asks and then sends without delay, which that allows. A reader can still take either line for the only way. An edit would change a library source, which this story does not do (FR-015), so the delivery record names the comment as a follow-up for the owner of HF-207's interface. When the stories were joined, both lines were completed; no code changed.

### Recheck list

| Story | Places | Recheck |
| --- | --- | --- |
| HF-204 (`refs/operator/hf-204`) | Shared files: `docs/guides/README.md`, `docs/guides/embedding-facts.md`, `docs/status.md`. It also changes pep `chain.rs`, `facts.rs`, `lib.rs`, `resource.rs`, ledger `lib.rs` and `resource.rs`, the security model and domain profiles | Build and run the `hf210` target against them. `dispatch_cases::the_resource_gate_refuses_the_approval` still refuses. No list gate decides a send. Repeat the searches above |
| HF-211 (`refs/operator/hf-211`) | Shared files: `docs/guides/README.md`, `docs/status.md`. Its `examples/run_broker/` | A broker that sends for a run uses this order or states that it does not send. In the status lead keep both new names and HF-208's required words |
| HF-103 | `hf903_http_tests`; the `hf210` cases with barriers, a child process and a busy ledger | It owns the load-sensitive HTTP target, which this story does not change. Recheck `retry_cases::` and the busy ledger case under its changes |
| HF-209 | Its mail profile and `docs/examples/domain-profiles` | A profiled `mail.send` grant is not an approval of a draft here. Nothing of its reading or waiting is read as sending |

### Stale documents left alone

| Document | Stale |
| --- | --- |
| [product brief](../../docs/product-brief.md), line 143 | HF-210 reads "Proposed" |
| [P-256 review packet](../../docs/reference/p256-review-packet.md) | It names no file of this story. `python3 scripts/check-review-packet.py` already fails `reviewed-files` on the unchanged base for files that other stories changed |

### Requirements

| ID | How the design meets it |
| --- | --- |
| FR-001 | One encoder and one decoder in `codec.rs`, lengths and counts everywhere, frozen vectors written independently of the encoder |
| FR-002 | Byte comparison with the one rendered text, `verify_mandate_chain`, and the policy screen at admission |
| FR-003 | `review.rs` builds the parcel from the bytes and contents it received, refuses a time that it cannot write, escapes everything, wraps itself, ends every label with a colon, and renders the text and window |
| FR-004 | Errors name positions, never values; redacted `Debug`; the providers record digests; random blinding; outbox mode 0700 and files 0600; the guide calls outbox and handoff confidential |
| FR-005 | `DraftRefusal` is closed and typed; a refused input gives no `Draft`, so no digest or intent |
| FR-006 | The content verification and then the exact text at admission, before anything is kept; the signed condition in Handfest's judgment; `LIMIT 1 call` |
| FR-007 | `checked()` builds the only value that a provider accepts, from one read, against the signed text and the permit's payload |
| FR-008 | Host-drawn identity inside the draft; intent published once and durable before the call; the first approval kept |
| FR-009 | `create_new` claim, synced, looked for before anything else, never removed |
| FR-010 | The order above, policy passed to call and check, a source that fails never read as empty, typed `Cause` |
| FR-011 | The example names no resource gate and no wait gate, and the approval cannot pass one |
| FR-012 | The fake of the tests, in memory, five behaviors times two key modes |
| FR-013 | `Refusal`, `Outcome` and `Cause`; `AdmitError` keeps a store failure apart from a refusal; `Unknown` is a claim without a stored outcome; a permit is never returned as an outcome |
| FR-014 | `docs/guides/exact-draft-approval.md` |
| FR-015 | Example, tests, guide, record and check script; the table above; no library or manifest file in the paths |

## House rules

* **Seams and SOLID (1, 3).** The provider, the host's policy and revocation source, with one fallible reading for each, and the clock are small traits; `dispatch` is generic over `OperationLedger`, so a witnessed ledger fits. Cryptography is reached through `verify_mandate_chain` and the signer, never a scheme.
* **Configuration (2).** The two actors with their kinds, the policy bytes and the key file are configuration. No harness, provider or trust root is coded in.
* **One home (4).** JSON goes through `exact_json`, the mandate text through `try_render_canonical`, digests through `MandateId::sha256`. The draft encoding is new and lives in `codec.rs` alone; the receipt writers are private to the core and stay so.
* **YAGNI (5).** Every item of the example is used by the demonstration itself; fault behaviors live with the tests.
* **Ceilings and errors (6, 10).** Functions within the limits of `clippy.toml`, typed errors, exact assertions, every guard bound by a case below.
* **Fail closed (7).** An unreadable intent, outcome, policy, revocation source, key file or answer never leads to a handoff; a claim is kept on every doubt.
* **Deterministic (8, 9).** Host, agent and sender are typed actors; clock and random bytes are injected.
* **Dependencies (11).** None added. `serde_json` of the crate reads and writes the stored `SignedMandate`, as the outbox fixture does.

**Exceptions.** The example and its tests are for Unix, because they sync directories and set file modes, as the outbox test is. `main.rs` holds the system random source and printing, which only the quickstart run reaches; coverage states it. No test can show that a file or directory was synced: the delivery record names the syncs as unproved. Three branches cannot arise and are stated in the coverage record: `Authorization::ActorMismatch`, because the request's actor is the configured agent that the approval names; a permit verdict on the receipt of a denial; and an error of the builder or renderer of the approval text, because the two actors and the address are validated before. The last is answered as `Refusal::NotThisApproval`. Nothing is added to `ARCHITECTURE.md` or the security model, which HF-204 also changes.

## Verification

Every case is in the target `hf210` unless named. Each guard is removed on a disposable copy with its own `CARGO_TARGET_DIR`, and the case must fail. Cases are ordered by the step observer and barriers, never by sleeps.

| ID | Cases | Guard removed |
| --- | --- | --- |
| SC-001 | `draft_cases::frozen_vectors`; `dispatch_cases::one_send_one_permit_one_charge`; `approval_cases::the_agents_or_another_keys_signature_sends_nothing`; `approval_cases::another_kind_name_or_attribute_is_refused`; `approval_cases::a_policy_with_another_owner_refuses_at_admission`; `approval_cases::an_empty_window_is_a_signature_refusal` | A length prefix; the text comparison; the policy screen |
| SC-002 | `review_cases::every_bound_item_and_the_window`; `review_cases::imitation_and_unprintable_text_stay_inside_their_field`; `review_cases::a_long_mailbox_makes_no_label` (a 256-byte mailbox that holds label words: the exact lines, and only the fixed labels end with a colon); `leak_cases::markers_appear_nowhere_forbidden`; `leak_cases::outbox_modes`; `draft_cases::blinding_changes_the_digest`; `review_cases::a_time_that_cannot_be_written_gives_no_screen` (one second before the first and one second after the last RFC 3339 time, each as start and as end: `Refusal::Window`) | Escaping; wrapping; the final colon of a label; a redacted `Debug`; the file mode; the blinding bytes; the time refusal, by writing the time unchecked |
| SC-003 | `draft_cases::each_item_changes_the_digest`; `draft_cases::order_and_domain_case_do_not`; `approval_cases::each_edit_is_refused_with_nothing_changed`; `approval_cases::other_content_under_the_approved_bytes_is_refused` (one byte changed, one content more, one fewer, and bytes that declare a wrong length beside the right digest; with and without a kept intent; exact cause, ledger and outbox unchanged) | Encoding of one item; sorting; lower-casing; at admission the count, the length and the digest of a content, each alone |
| SC-004 | `change_cases::no_stage_lets_a_changed_item_through` (a change before the first run loads is refused and uncharged, a later one in that run is not handed off); `change_cases::a_change_between_two_runs_keeps_the_earlier_charge` (stopped after the permit, changed and run again: refused, one receipt and one charge as before, no claim); `change_cases::a_change_after_the_comparison_is_not_read`; `change_cases::each_comparison_alone`; `approval_cases::a_grant_without_a_digest_is_refused`; `approval_cases::handfest_denies_another_digest`, which judges the request and fact that `approval.rs` builds, under the approval and under a wildcard grant, each with a permitted control | Each of the four comparisons; the verification of contents at load; the single read; the condition in the approval text |
| SC-005 | `draft_cases::each_refused_input_has_its_cause`; `draft_cases::bounds_and_one_beyond` (an address of 5 bytes is accepted and one of 4 refused with the length fault); `draft_cases::a_proposal_cannot_name_identity_or_blinding`; `draft_cases::two_drafts_of_one_proposal_differ` | Each refusal and bound |
| SC-006 | `retry_cases::a_stop_after_each_step`; `retry_cases::a_dead_process_after_each_step`; `retry_cases::two_attempts_one_call`; `retry_cases::two_admissions_one_intent`; `retry_cases::a_second_publication_changes_nothing` (the publication function twice, without the lookup); `retry_cases::intent_is_durable_before_the_first_call`; `retry_cases::an_unusable_outbox_is_a_store_failure` (the outbox path is a regular file); `retry_cases::a_dispatch_without_an_intent_is_named`; `retry_cases::a_claim_that_cannot_be_made_sends_nothing` (the intent directory is removed after the permit); `retry_cases::an_unwritable_outcome_is_not_sent_again` (from the handoff on, a directory stands at `outcome`: `NotRecorded`, then `Unknown`); `retry_cases::an_unusable_key_file_records_nothing` (missing, a directory in its place, 31 and 33 bytes: `HostFailure::Key`, no receipt, claim or call; with the file restored the same call sends) | The claim lookup; `create_new`; publication by rename; going on after another claim error; reporting an answer that was not recorded; a key in place of a file that cannot be read; cutting a longer file to 32 bytes |
| SC-007 | `approval_cases::another_identity_is_another_draft`; `retry_cases::other_content_under_a_used_identity`; `retry_cases::a_second_identity_is_denied_and_uncharged`; `retry_cases::a_later_signature_does_not_revive` | The identity bytes; the intent comparison; `LIMIT 1 call`; keeping the first approval |
| SC-008 | `revoke_cases::each_withdrawal_at_each_point` (mandate, sender key, agent key, expiry, policy; before the call, after the permit, between claim and check; stored and extra revocations); `revoke_cases::after_the_check_it_is_too_late`; `revoke_cases::a_check_that_fails_sends_nothing`; `revoke_cases::an_unreadable_source_sends_nothing` (policy and revocations each, before the identified call: the host failure, nothing recorded or claimed; and after the claim: not handed off with its cause; an unreadable policy is a failed reading, bytes that do not parse and a multi-tenant policy, and at admission it is `Refusal::PolicyUnreadable` with nothing kept) | The check after the claim; the policy or revocations of the check; closing on an error; an unreadable revocation source read as an empty set, at each of the two readings; an unreadable policy passed as no policy |
| SC-009 | every world asserts at most one permit; `dispatch_cases::the_resource_gate_refuses_the_approval`; `leak_cases::the_example_names_no_gate_and_no_socket` | An added gate use. The call limit is removed under SC-007: only a case that offers a second identity can show it, and `retry_cases::a_second_identity_is_denied_and_uncharged` then fails on the second permit |
| SC-010 | `provider_cases::each_behavior_with_and_without_a_key`; `provider_cases::a_restored_outbox_sends_twice` | Recording an answer; no record for no answer; the stable key |
| SC-011 | `example_cases::prints_exactly_these_lines`; `scripts/check-hf210-documents.py --self-test`; the unchanged-library check and the gates of the [quickstart](quickstart.md) | A required statement; a restored sentence; a changed or added library source |

Measurable checks: the vectors reproduce; each case states provider calls, effects, receipts and charges as numbers; the diff against the base holds no file under `crates/*/src`, no manifest and no lock file; line and branch coverage of the example's files except `main.rs` is complete, with a written reason for each line that is not reached.

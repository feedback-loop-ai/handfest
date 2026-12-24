# HF-210 · Exact-draft approval and send-intent semantics

## Scope

A sender approves one exact draft, and what a host hands to a provider is that draft, at most once, or nothing. [HF-210 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-210.md) · [Public story](../../backlog/stories/HF-210.md) · [Issue 60](https://github.com/feedback-loop-ai/handfest/issues/60) · origin: swarmail [#460](https://github.com/feedback-loop-ai/swarmail/issues/460), [#461](https://github.com/feedback-loop-ai/swarmail/issues/461), [#462](https://github.com/feedback-loop-ai/swarmail/issues/462) and [#464](https://github.com/feedback-loop-ai/swarmail/issues/464)

This is a local proof with synthetic drafts and a fake provider. Swarmail is the origin of the requirement. Nothing here says that Swarmail supports any of it.

In scope: one canonical encoding of a draft and its digest; what a person approves; the refusal of every edit; one durable send intent for each approved draft; the order from intent to handoff; the checks against changed data, revocation, expiry and a changed trust policy; a fake provider in memory; a local example with its tests; and a guide that separates the portable contract from what only a provider can give.

Non-goals:

* Sending mail, opening a socket, or a mail, SMTP or provider adapter.
* A new crate, dependency or library change, a ledger schema change, a new receipt field or refusal code, or a change of any existing evidence byte. If design finds that one is needed, it stops and reports the alternatives and their costs, because the operator decides.
* Reading, searching and waits for the mail profile (HF-209), list and search authorization (HF-204) and the run broker example (HF-211).
* An outbox as a product, scheduled or queued delivery, retries toward a provider, or any claim of exactly-once delivery.
* Operation identities on the resource gate or the wait gate, and identified calls on profiled grants.
* Tests that fail under load (HF-103).

## Terms

* **Draft:** one message that a sender may approve, with everything listed in [The canonical draft](#the-canonical-draft).
* **Digest:** the SHA-256 of the canonical bytes of a draft.
* **Approval:** a mandate that the sender signs and that names one digest.
* **Intent:** the host's durable record that one approved draft is to be sent. There is at most one for each operation identity.
* **Claim:** the durable, exclusive right of one attempt to hand an intent to the provider. It is never given twice and never returned.
* **Handoff:** the one call that gives the bytes of a draft to the provider.
* **Unknown:** a claimed intent for which the host holds neither an answer nor proof that nothing was handed off.

## Assumptions

* The base is `038eacac7dc6b30572283941eaf3b4012b2c21e6`: main with HF-207, HF-208, HF-203, HF-206, HF-212, HF-205, HF-202, HF-201, HF-110 and HF-108. HF-207 is in its landing review and its interfaces are taken as settled.
* The host is trusted Rust code. It authenticates the sending agent, holds the commitment key, the outbox and the ledger, supplies the clock, the revocations and the trust policy, and is the only holder of the provider credential. The agent can propose drafts and can write none of these.
* The sender's signing key and the screen on which the sender reads the draft are outside the agent's reach.
* One outbox and one ledger serve a sending mailbox. The ledger has had the [upgrade](../../docs/reference/operations.md#upgrade-a-ledger) for identified calls.
* The four swarmail issues were not read. Their requirement is taken from the commission.
* HF-204 and HF-211 are finished in other checkouts and are not merged.
* Tests use addresses under `example.org` and `example.net`, disposable keys and ledgers, and fixed clocks. No live mailbox, service, signing or publication is used.

## User scenarios

### US1 Approve one exact draft and hand off only that draft (P1)

Given a synthetic draft with a sender, a to, a cc and a bcc recipient, a subject, a body and one attachment, when the sender reviews it, then every bound item is shown, the bcc recipient included, together with the text to be signed, which names the digest and holds no recipient, subject or body.

Given the signed approval, when the host sends, then the ledger records one permit and one charge, and the provider receives the approved bytes once.

Given an approval signed by the agent itself, or by a key that does not own the mailbox, when the host sends, then nothing is handed off.

### US2 Every edit needs a fresh approval (P1)

Given an approval for draft A, when a draft that differs from A in any one bound item is offered with it, then it is refused before anything is recorded, and the provider is not called.

Given draft A approved and permitted, when an item is changed after the permit, after the claim or after the fresh check, then the bytes are not handed off.

Given a grant that allows `mail.*` or every mailbox and names no digest, when it is offered as the approval of a draft, then it is refused.

Given two drafts that differ only in the order of the recipients of one role, or in the letter case of a domain, when their digests are computed, then they are equal and one approval covers both, because they are one draft.

### US3 Retries give one intent, one charge and at most one handoff (P1)

Given an approved draft, when the host stops after any step and starts again, or two attempts run at the same moment, then there is one intent, one decision, one charge and at most one handoff.

Given an intent that was claimed and has no recorded answer, when the host restarts, then it reports the outcome as unknown and hands nothing off.

Given an approved draft that was sent, when the same message is offered under a second operation identity, then it is another draft and the approval does not cover it.

### US4 A revoked, expired or no longer admitted intent is not dispatched (P1)

Given a permitted intent that is not yet handed off, when the approval, the sender's key or the agent's key is revoked, or the approval expires, or the trust policy no longer admits it, then the next attempt hands nothing off and names the cause.

Given the same change after the claim and before the fresh check, when the check runs, then nothing is handed off and the intent is recorded as not handed off.

Given a revocation recorded after the fresh check, when the handoff runs, then it is not stopped. The guide and a test state this window.

### US5 Report honestly what a provider did (P2)

Given a fake provider that accepts or refuses, when it answers, then the answer is recorded and nothing is handed off again.

Given a provider that loses its answer, or fails before or after its effect, when the host restarts, then it reports unknown in all three cases and hands nothing off again.

Given a second handoff of the same intent that reaches the provider outside the contract, for example from a restored outbox, when the provider honors idempotency keys, then there is one effect, and when it does not, then there are two.

### US6 Read what is portable and what only a provider can give (P2)

Given the guide and the example, when an embedder runs the example offline, then it shows one approved send, one refused edit and one revoked intent, and prints no bcc address, subject or body outside the review that the sender reads.

## The canonical draft

The digest covers one versioned, domain-separated encoding in which every text and list carries its length or count. No two fields are joined into one string. Its bytes are pinned by frozen vectors.

| Bound item | Rule | Equal when |
| --- | --- | --- |
| Format version | One version is known. Any other is refused | Same version |
| Operation identity | The identity form of [operations](../../docs/reference/operations.md#identity). One draft, one intended send | Byte for byte |
| Blinding value | 32 fresh unpredictable bytes for each draft | Byte for byte |
| Sender | One address. It is the mailbox of the request | After normalization |
| Recipients | Three roles, to, cc and bcc, each a list. At least one recipient over all three | The same addresses in the same role, in any order |
| Subject | UTF-8 with no control character, also no carriage return or line feed. It may be empty | Byte for byte |
| Body | UTF-8. It may be empty | Byte for byte, line endings included |
| Attachments | A list, each with a name, a media type and the SHA-256 and length of its content | The same entries in the same order |

**Addresses.** One plain `local@domain` form in ASCII: the local part of letters, digits, `.`, `_`, `+` and `-`, the domain of letters, digits and hyphens in at least two labels. The domain is turned to lower case. The local part is kept. Display names, quoted forms, comments, `*`, spaces, non-ASCII characters and empty labels are refused.

**What the host sets.** The host draws the operation identity and the blinding value before the review. The agent supplies neither.

**Duplicates.** Two recipients that are equal without regard to letter case, in one role or in two, are refused.

**Attachments.** A name is non-empty, has no path separator and no control character, and appears once. A media type is a lower-case `type/subtype` without parameters.

**Refused.** An unsupported version, a missing, unknown or repeated member of the input, a malformed or duplicate recipient, an empty recipient set, a malformed name, type or identity, and any count or length above the bound that the data model states. A refused draft has no digest.

No other normalization is applied. Any change of canonical bytes is another draft.

## The approval

**What a person signs.** One root mandate of exactly this content and nothing else: from the sender's key to the sending agent's key, `DELEGATION max 0 hops`, `ALLOW mail.send`, `ON` the one mailbox of the sender, one condition that a committed draft digest equals this digest, and `LIMIT 1 call`. No wildcard, profile, parent or further term. The two actors, each with its kind, name and key, come from the host's configuration and carry no further attribute. The host builds this one text itself and compares the signed canonical text with it byte for byte. It is signed with an existing signing means for unprofiled grants, together with a validity window that the signer sets. A trust policy names the sender's key as the owner of the mailbox.

**What the person sees.** The draft, shown from the same bytes that are digested, with every bound item, the text to be signed and the validity window that is signed with it. Every character that is not printable ASCII is shown as an escape, and no line of the body can pass for another field.

**What the digest alone does not say.** The signed text shows who may send, from which mailbox, how often and which digest. The validity window is signed beside the text and is not part of it. The signed data does not show the recipients, the content or the attachments. Handfest cannot show that the person read the draft, or that the screen showed the bytes that were digested. The person relies on the review tool, so it must run on the sender's side and not on the agent's.

## The order of a send

| Step | What happens | Stops it |
| --- | --- | --- |
| 1 | The draft is encoded and the approval is checked against it | A refused draft, a text that is not the approval of this draft, a signature that does not verify. Nothing is kept or recorded |
| 2 | The intent is made durable: identity, canonical bytes, attachment content, approval and a reference to the key | Another draft under the same identity |
| 3 | An identified call, [`authorize_operation`](../../docs/reference/operations.md), records one decision and charge, or replays it | A denial, a conflict or a ledger error |
| 4 | The claim is made durable for one attempt | A claim that exists |
| 5 | [`check_fresh_authority`](../../docs/reference/operations.md#fresh-authority), also in the run that committed the permit, with revocations and policy read just before | A revocation, an expiry, a policy refusal or any error |
| 6 | The bytes to hand over are read once and their digest is compared with the signed one and with the permit's payload | Any difference |
| 7 | Exactly those bytes are handed to the provider | |
| 8 | The answer is made durable | |

A stop at step 5 or 6 is recorded as not handed off. The claim stays.

**The last moment.** A revocation stops the send if it is recorded in the ledger, and in effect, when the check of step 5 takes the ledger's lock. Expiry is judged at the clock reading of that check. A policy and revocations of the host count as they were read before it. After that reading nothing in Handfest stops the handoff, and a clock that was set back is not detected on this path. After the handoff, only the provider knows whether the message was sent, and a revocation recalls nothing.

## Failure cases

* **Nothing recorded and no intent:** everything that stops step 1.
* **Intent without a permit:** a recorded denial is final for its identity. A new attempt is a new draft with a new identity and a new approval.
* **Ledger error at step 3:** no claim is made. The same attempt is made again and replays or decides.
* **Error or refusal at step 5 or 6**, a busy ledger included: nothing is handed off, and the intent is closed as not handed off. A new draft and approval are needed. The charge stands.
* **Host stops between claim and answer:** unknown, also where it stopped before the handoff. Nothing is handed off again.
* **The provider refuses:** recorded. Nothing is handed off again. The charge stands.
* **The provider gives no answer:** unknown.
* **A lost or restored outbox, or a restored or new ledger:** the duties of [retention](../../docs/reference/operations.md#retention-restored-copies-and-new-ledgers) apply. A host that cannot show that an intent was never claimed does not send it.

## Portable contract and provider responsibilities

| The host owes, with any provider | Only a provider can give |
| --- | --- |
| The canonical encoding and the review on the sender's side | A message that is built from exactly the bytes received |
| Accepting only the exact approval of this draft | Keeping the bcc recipients from the other recipients |
| One durable intent before the first call, and a secret commitment key | One effect for one idempotency key, and a refusal of that key with other content |
| One exclusive, durable claim, then the fresh check, then the comparison of bytes | A truthful answer, and a way to ask what became of a key |
| No second handoff of a claimed intent | Refusing every caller but the host |
| Current revocations and policy, one outbox and one ledger for a mailbox, and both calls through the witness of a witnessed ledger | What "accepted" means. It is not delivery to a recipient |

The handoff carries an idempotency key that is stable for one intent, differs between intents and reveals no bound item. A host does not rely on it: it may not exist. **Neither Handfest nor this contract claims exactly-once delivery.**

## Functional requirements

- **FR-001** (US1) A draft must have exactly one canonical byte form and one digest, as [The canonical draft](#the-canonical-draft) states. Two drafts that differ in a bound item must not share an encoding, and frozen vectors must pin it.
- **FR-002** (US1) Only a verified mandate with exactly the content of [the approval](#the-approval), signed by the owner of the mailbox that the trust policy names, may count as the approval of a draft. Anything else must be refused before Handfest is asked to decide.
- **FR-003** (US1) The review must show every bound item from the bytes that are digested, and the text to be signed with its validity window, so that no item is hidden and no content can pass for another field.
- **FR-004** (US1) No recipient, subject, body, attachment content or blinding value may appear in a mandate text, receipt, ledger row, error, debug form, provider log or output of this story, except in the review that the sender reads. The sender address, which names the mailbox, may. The draft digest, held without the draft, must not confirm a guess at a bound item. The outbox and the handoff hold the draft, and the guide must call them confidential.
- **FR-005** (US2) A draft input that [the canonical draft](#the-canonical-draft) refuses must be refused with a typed cause, without a digest, intent, record or handoff.
- **FR-006** (US2) An approval must cover one digest and no other. A draft that differs from the approved one in any bound item must be refused before anything is kept or recorded, and Handfest's own judgment of the approval must also deny another digest. A grant that names no digest must not count, whatever its wildcards.
- **FR-007** (US2) The bytes handed to the provider must be the bytes that were compared, immediately before the handoff, with the digest of the signed approval and with the payload of the permit. Nothing of the draft may be read again in between.
- **FR-008** (US3) The operation identity must come from the approved draft alone, and the host, never the agent, must draw it and the blinding value. One intent exists for each identity, it is durable before the first identified call, and its inputs never change. The intent keeps the signed approval of its first attempt, and another signature of the same text must not replace it. A retry must use the inputs unchanged and get the recorded decision, with one charge. A second charge under the same approval must be refused.
- **FR-009** (US3) A handoff must need a durable claim that one attempt holds, ever. A claimed intent must never be handed off again, also after a restart, a lost answer or a refusal, and also where the provider takes an idempotency key.
- **FR-010** (US4) A send must follow [the order](#the-order-of-a-send). The fresh check must follow the claim in every run, also in the run that committed the permit. A revocation of the approval, of the sender's key or of the agent's key, an expiry and a trust policy that no longer admits the send, each in force at that check, must stop the handoff with its typed cause. The host must give its trust policy to the identified call and to the check.
- **FR-011** (US4) One send must have one decision path: the identified call with its fresh check. It must not also be decided or charged by the resource gate or the wait gate.
- **FR-012** (US5) The fake provider must live in memory, open no socket and show: acceptance, refusal, a lost answer, a failure before its effect and after it, each with and without an idempotency key.
- **FR-013** (US5) The outcome of an intent must be told apart as types: refused before anything, denied, not handed off with its cause, accepted, refused by the provider, and unknown. An unknown outcome must never be reported as sent or as not sent, and a permit must never be reported as a send.
- **FR-014** (US6) A guide must state the canonical draft, the approval and its limits, the order, the last moment a revocation counts, what stays unknown, the host duties and the provider responsibilities of the [table](#portable-contract-and-provider-responsibilities), and that the proof sends no mail. No statement may say or imply that Swarmail, or any service, supports it.
- **FR-015** (US6) The proof must be a local example with tests and that guide, with no new crate, dependency or library change, and no change to the ledger layout, receipt format or evidence bytes. Every document sentence and source comment that it makes false must be found by a search of all guides, references, architecture pages and source comments, listed in one table of the plan and corrected, except in the [files that are left alone](#stale-documents).

## Success criteria

Every criterion is shown by a deterministic test or reproducible check that fails when its guard is removed on a disposable copy. Concurrent cases are ordered by barriers or observed state. Where two guards stop the same case, each has a test that only it satisfies.

- **SC-001** (US1) Frozen vectors reproduce the canonical bytes and digest. A permitted send leaves one intent, one permit and one charge, and the provider receives the approved bytes once. An approval signed by the agent or by another key, and one whose text differs only in an actor's kind, name or attribute, hands nothing off.
- **SC-002** (US1) The review of a draft with every item, with text that imitates another field and with characters outside printable ASCII, shows each one unambiguously, and the validity window. Synthetic marker values in bcc, subject, body and attachment appear in none of the places of FR-004, and equal drafts with different blinding values have different digests.
- **SC-003** (US2) Each bound item changed alone, a recipient moved between roles and two attachments swapped included, gives another digest and is refused with the ledger, the outbox and the provider unchanged. Reordered recipients and a changed domain case give the same digest.
- **SC-004** (US2) Each bound item changed after approval, after the permit, after the claim and after the fresh check reaches the provider in no case. A grant with `mail.*` or every mailbox and no digest is refused, and Handfest's judgment denies another digest under a wildcard grant that names one.
- **SC-005** (US2) Each refused input of [the canonical draft](#the-canonical-draft) is refused with its exact cause. Each bound is accepted at its value and refused one beyond it. A proposal that names an identity or a blinding value is refused, and two drafts made from one proposal differ in both.
- **SC-006** (US3) A host stopped after each step and started again, and attempts that run together on separate ledger handles, leave one intent, one receipt and one charge, and at most one provider call. A process death is among the cases.
- **SC-007** (US3) A draft that differs only in its identity is refused under the earlier approval. Other content under a used identity is refused. An identified call with a second identity on a used approval is denied and charges nothing. A later signature of the same approval text does not revive an intent whose kept approval has expired.
- **SC-008** (US4) Revocation of the approval, of the sender's key and of the agent's key, expiry and a changed policy, each before the first call, after the permit and between claim and check, leave the provider untouched with the exact cause. A revocation recorded after the check does not stop the handoff, which shows the stated window. Removing the check after the claim fails a case.
- **SC-009** (US4) No send takes a second decision or charge: the ledger of every case holds at most one permit for one approval.
- **SC-010** (US5) Every provider case of FR-012 gives the stated provider calls, effects and typed outcome, and after a restart no further call. A forced second handoff gives one effect with a key and two without.
- **SC-011** (US6) The example runs offline and its output is checked. A document check fails when a required statement of the guide is removed or a corrected sentence is restored. Format, lint and tests pass for default and all features. Coverage counts only code this story adds or changes. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried.

## Decisions and alternatives

These answer the commission's design questions where the answer changes what an embedder sees. The safer choice is taken. They are planning choices and not operator approvals. Design gives the full reasons.

| Question | Choice | Alternative and why not |
| --- | --- | --- |
| What does a person approve? | An unprofiled one-use mandate with a condition on a digest that the host commits as a fact | A domain profile and typed observations are preferred by the commission, but identified calls and `handfest request` refuse profiled grants, and the gates that enforce them take no operation identity. The cost of the choice: no signed definition fixes the meaning of the fact, and only the host keeps tool arguments out of it |
| Which grants count? | Exactly the stated text | Any grant that permits and carries the condition. More grant shapes to reason about, delegation by the agent among them |
| Which path dispatches? | `authorize_operation` with `check_fresh_authority` | `WaitGate::handoff` attempts once for each registration, which lives in memory: after a restart a retry is a new decision, and a one-call limit only gives a second denial. It does offer a bounded age of revocations, a monotonic clock and a last judgment, which the chosen path lacks |
| Both on one send? | No. One identified decision, and the wait gate is not used | A handoff that wraps an identified call needs two approvals and charges twice |
| Where does the fresh check stand? | After the claim | Before it, which misses what changes while the claim is made |
| Is a claim ever returned? | No | Returning it after an error that preceded the handoff saves an approval and needs proof that nothing was handed off |
| Resend with an idempotency key? | No | Sending the same key and bytes again after a new check, which rests on a promise of the provider |
| Why a blinding value? | So that the signed digest confirms no guess at a hidden recipient | A digest of the content alone, which anyone who has seen the message could test against candidate bcc addresses |
| How are drafts compared? | Recipients as a set for each role, attachments in order, local parts with their case, text byte for byte, every unprintable or non-ASCII character escaped in the review | Folding local parts, sorting attachments or showing Unicode as written, each of which lets something change or mislead unseen |
| Where does the code live? | An example of `handfest-pep`, its tests and one guide, reusing the outbox fixture where it fits | A library module. No reader of an authorization API needs a mail encoding in it |

**Who prevents a second identity for one draft?** The identity is a bound item of the draft, so a second identity is a second draft that needs its own approval. The one-call limit refuses a second charge on one approval in one ledger. Nothing prevents a sender from approving the same message twice as two drafts.

**One approval text has one identity.** Signing the same text again gives the same mandate ID, so it shares the used call and any revocation. To try again, the host makes a new draft.

## Clarifications

Checked before design: actor and authority, trust inputs, normal and refusal paths, boundaries, concurrency, compatibility, delivery prerequisites and measurable success. No question is left open. The commission tells planning to take the safer answer where more than one is defensible and to record the other. Its stop condition, a change of the ledger layout, a receipt field or existing evidence bytes, is not met. The answers here and under [Decisions and alternatives](#decisions-and-alternatives) are planning choices and not operator approvals.

**Can the chosen path be built without a library change?** Yes. An identified call binds every fact and the payload digest, an unprofiled grant takes a condition on a fact and a call limit, and the check for fresh authority takes the recorded permit, which the committing run also holds, and leaves the operation's own charge out of the usage. Candidate chains of an identified call pin no profile. Sources: [operations](../../docs/reference/operations.md), [`OperationCall`](../../crates/handfest-ledger/src/operations.rs), [candidate sets](../../crates/handfest-core/src/select.rs) and [where profiles work](../../docs/guides/domain-profiles.md#1-where-profiles-work).

**Who makes the identity and the blinding value?** The host (FR-008). The host guidance says that a model or a requesting actor supplies none of the inputs of an identified call, and a blinding value that the agent chose could be a known one. Source: [operations](../../docs/reference/operations.md), the `OperationCall` paragraph. Alternative: the agent proposes an identity, which lets it name one that is already used or reuse one across drafts.

**Which exact text is the approval?** The one text that the host builds from its own configuration, the draft's mailbox and its digest (FR-002). Actor names and attributes are free text in a grant, so without this rule two hosts could read "exactly" differently, and a name could carry draft content into the mandate text. The kinds are configuration and not fixed in code. Sources: commission question 2 and [house rules](../../docs/house-rules.md), sections 2 and 8. Alternative: accept any kind and name for the right keys, which accepts more grant texts.

**Is the validity window part of what a person approves?** Yes. It is not in the canonical text, but a signature covers it, so the review shows it (FR-003). Sources: [house rules](../../docs/house-rules.md), section 1, on envelope metadata; [`handfest sign`](../../docs/reference/cli.md), which takes both times; and the approver's [prompt](../../crates/handfest-approver/src/prompt.rs), which shows both beside the text. Handfest sets no longest window here, and the commission asks for none.

**Can a new signature of the same text extend an intent?** No (FR-008). The commitment of an operation binds neither signatures nor validity windows, and both signatures give one mandate ID, so only the host can hold the first one. Source: [what the commitment binds](../../docs/reference/operations.md#what-the-commitment-binds). Alternative: take the newest valid signature, which lets a send that expired go out later without a new draft.

**What are the grant, the key and the approval that a revocation names?** The approval is the grant: one mandate. The keys are the sender's, which issued it, and the agent's, which holds it. A check for fresh authority refuses a revoked mandate or key of the chain. Source: [fresh authority](../../docs/reference/operations.md#fresh-authority).

**What is a changed policy?** A policy given to the call or the check that no longer admits the send. A host that passes none gets no policy check, so FR-010 requires it on both. A changed tenant is a changed bound value and gives a conflict, which also stops the handoff. Source: [operations](../../docs/reference/operations.md#what-the-commitment-binds).

**Does the claim before the fresh check agree with the host guidance?** Yes, and it is stricter. The guidance says to claim and send without delay after authority, or to ask again. Here the authority that is used for the handoff is always asked after the claim, and the authority of the committing call is not used to send. Source: [what the host does around the calls](../../docs/reference/operations.md#what-the-host-does-around-the-calls).

**What about a witnessed ledger?** Both calls go through its witness, as the host guidance requires. The portable contract states it. Source: [what the host does around the calls](../../docs/reference/operations.md#what-the-host-does-around-the-calls).

**Which bounds does a draft have?** Design states each number in `data-model.md`, and SC-005 tests each at the bound and one beyond. No number is taken from a provider or a mail standard here, and the guide must not present them as one.

**Are the prerequisites met?** HF-207 and HF-208 are in the base. HF-207 is still in its landing review, and the commission says that its interfaces are settled. The swarmail issues and issue 60 were not read, so no statement here rests on their text.

## Integration rechecks

Each row is repeated on the tree that holds both changes, whichever merges first. No code of another story is copied. Design names the files of each row.

| Story | Recheck |
| --- | --- |
| HF-204 | It changes the profiled loaders, the resource gate and shared documents. Build the example against them and repeat the document search, also in the embedding guide, security model, status page and guide index |
| HF-211 | A broker that sends for a run must use this order or state that it does not send. Recheck the guide index, the status page and the set of examples |
| HF-103 | It owns `hf903_http_tests` and other load-sensitive tests. Recheck this story's concurrent and process tests under its changes |
| HF-209 | It owns reading, search and waits for the mail profile. Recheck that nothing there is read as sending |

## Stale documents

These are refreshed once before the release rehearsal and are not edited by this story: the [product brief](../../docs/product-brief.md), whose HF-210 row (line 143) then reads as proposed, and the [P-256 review packet](../../docs/reference/p256-review-packet.md), for which design lists any file of this story that it names, or records that there is none.

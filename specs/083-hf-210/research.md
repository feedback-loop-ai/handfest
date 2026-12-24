# HF-210 research

[Plan](plan.md)

## Decision

An example of `handfest-pep` with tests and a guide. The sender approves one unprofiled mandate that names the digest of one canonical draft. The host sends on one identified call, claims, checks again, compares the bytes and hands over once.

The main tradeoff: this path gives one decision and one charge over restarts, and gives up what the wait gate offers. The profile-aware path fixes the meaning of a fact with a signed definition and bounds the age of revocations, but it takes no operation identity, so a retry would be a new decision. Here no signed definition fixes what `draft.sha256` means, and only the host keeps tool arguments out of the facts. Recovering both needs identities on the resource gate, which is a library change outside this story.

Evidence: [`operations.md`](../../docs/reference/operations.md) (which calls take an identity, what the commitment binds, what a replay is), [`CandidateSet::new`](../../crates/handfest-core/src/select.rs), [`WaitGate`](../../crates/handfest-pep/src/wait/mod.rs), [domain profiles §1](../../docs/guides/domain-profiles.md#1-where-profiles-work) and the [outbox fixture](../../crates/handfest-pep/tests/common/outbox.rs). Nothing was built in this phase.

## Alternatives

### A simpler proof: extend the outbox fixture

Give `Prepared.payload` a draft digest and add cases to `hf207_outbox_tests`. It is smaller. It proves retries and one charge and nothing about what a person approved, the recipient set, edits, the review or a change between claim and check. It would also move the lines that HF-207's recorded mutations name. Rejected.

### Approval

| Alternative | Cost |
| --- | --- |
| A domain profile and typed observations | Preferred by the commission. Refused by identified calls and `handfest request`; needs `ResourceGate`, which has no identity |
| The digest as the resource ID in `ON` | No facts needed. The mailbox would no longer be the resource that the trust policy assigns an owner to |
| Only the payload digest, under a grant for the mailbox | The signature then covers no draft: any draft could be sent on it |
| Any grant that permits and carries the condition | More shapes to judge, delegation by the agent and two-digest `IN` sets among them |
| A new grammar clause for a payload digest | A change of signed bytes and of the core, for what a condition already says |

### Dispatch

| Alternative | Cost |
| --- | --- |
| `WaitGate::handoff` | One attempt per registration, in memory. After a restart a second decision, which a one-call limit turns into a denial that loses the recorded permit. Profiled grants only |
| Both: identified call inside a handoff | Two approvals and two charges |
| Fresh check before the claim, as the fixture does | What changes while the claim is made is not seen |
| One reading that gives the policy and the extra revocations together | One cause for two sources, so an operator cannot tell which one failed. Two readings, each with its own cause, are chosen |
| Return the claim after a stop that preceded the handoff | Saves an approval; needs proof that nothing left, and a second path that can send twice if it is wrong |
| Send again with the same idempotency key | Rests on a promise that a provider may not give |

### Draft encoding

| Alternative | Cost |
| --- | --- |
| Canonical JSON | A second canonical JSON writer with its escaping and number rules |
| The MIME message itself | Many byte forms for one message, and a mail library |
| The receipt codec of the core | Private to the core; publishing it is a library change for an example |
| No blinding value | Anyone who saw the message can test bcc candidates against the signed digest |
| Fold local parts, sort attachments, show Unicode as written | Each lets something change or mislead unseen |

### Attachment content at admission

| Alternative | Cost |
| --- | --- |
| Verify contents only before the handoff | The approved bytes beside other content pass the text comparison, so that content would be kept, permitted, charged and claimed before the intent closed as changed. FR-006 asks for refusal before anything is kept |
| `admit` takes a ready `Parcel` | The type alone carries the check, and no case can show admission refusing with the ledger and outbox unchanged. In a real host the draft comes back to it from another side |

Chosen: `admit` and `review` take bytes and contents and build the parcel through its one verifying constructor.

### Intent storage

A directory per identity that one `rename` publishes. A rename onto a directory that holds files fails, so exactly one of two attempts publishes, and no reader sees a part. A file written in place with `create_new` can be read half written; a `rename` onto a file replaces it, which would let a later approval take the place of the first. A SQLite table would need a second schema and `rusqlite` in the example.

### Home

| Alternative | Cost |
| --- | --- |
| A module of `handfest-pep` | A mail encoding, outbox and provider trait in an authorization API, without a reader who needs them |
| A new crate | Forbidden by the commission, for the same content |
| Tests only | An embedder has nothing to run or read |

A library module can follow when a second consumer needs the encoding.

# Approve One Exact Draft

An agent writes a message, a person approves it, and the message leaves later. Between the approval and the send the draft can change, the approval can be revoked and the host can stop. This guide shows how a host lets exactly the approved bytes out, at most once for each durable claim, or nothing.

**It is an example and no product.** `crates/handfest-pep/examples/draft_send` holds the code, and `crates/handfest-pep/tests/hf210` its proofs. Its provider lives in memory. **The proof sends no mail and opens no connection.** The draft format is the example's own and no stable format, and Handfest has no mail encoding. Nothing here says that a mail service or another product supports this order.

```console
cargo run --offline --locked -p handfest-pep --example draft_send
```

The example prints what the sender reads, one accepted send, the same send asked for again, an edited draft that is refused and a send that is revoked after its claim. It needs Unix.

## Who does what

| Party | Holds | Does |
| --- | --- | --- |
| Agent | Nothing that counts | Proposes the items of a message as JSON, with the contents of its attachments |
| Host | The commitment key, the ledger, the outbox, the trust policy and the way to the provider | Draws the operation identity and the blinding value, keeps the intent, asks Handfest, compares and hands off |
| Sender | The signing key | Reads the review on its own side and signs |
| Provider | What it was handed | Acts, and answers |

The agent must reach nothing of the other three. It chooses neither the identity nor the blinding value: a proposal that names one is refused.

## The canonical draft

One draft has one canonical byte form, and its SHA-256 is what the sender approves. The bytes begin with a name of the format and its version. Every text carries its length and every list its count, so no two drafts share bytes.

| Bound item | Rule | Bound |
| --- | --- | --- |
| Operation identity | Drawn by the host. One draft, one intended send | 1 to 128 bytes |
| Blinding value | 32 fresh unpredictable bytes for each draft | |
| Sender, recipients | `local@domain` in ASCII, without a display name. The domain is kept in lower case and the local part as given | 5 to 256 bytes each |
| To, cc and bcc | Three lists whose order does not count. No address twice, whatever the letter case | 1 to 64 recipients together |
| Subject | UTF-8 without a control character | 1,024 bytes |
| Body | UTF-8, byte for byte | 65,536 bytes |
| Attachments | In order. Each has a name, a media type and the SHA-256 and length of its content | 16, with names and types up to 128 bytes and contents up to 1,048,576 bytes |

**These bounds are choices of this example. No provider or mail standard is the source of a number.** A proposal has at most 1,048,576 bytes. A draft outside the rules is refused with its cause and has no digest.

**Every change of an item is another draft**, a recipient moved from cc to bcc and two swapped attachments included. It needs another approval.

## The approval

The sender signs one mandate with exactly this text:

```text
HANDFEST v1
FROM human "Dana Example" (key: <the sender's key>)
TO agent "desk-agent" (key: <the agent's key>)
DELEGATION max 0 hops
ALLOW mail.send
ON mailbox "desk@example.org"
WHERE draft.sha256 == "sha256:<the digest of the draft>"
LIMIT 1 call
```

The host builds this text itself, from its own configuration, the draft's sender address and the digest. **Nothing but this text approves the draft.** A grant that permits more, such as `mail.*` or every mailbox, approves no draft, and neither does the same text with another name or a further attribute. The host commits the digest as the fact `draft.sha256`, so Handfest's own judgment refuses another digest too. The trust policy names the sender's key as the owner of the mailbox.

### What the sender reads

The review shows every item of the draft, the text to be signed and the validity window that is signed with it. It computes the digest from the bytes that it shows and takes neither the digest nor the text from anyone. Each value stands in quotes on lines of its own, and every character outside printable ASCII is shown as an escape, so no content can pass for another field.

* **The signed text alone does not show the message.** It names who may send, from which mailbox, how often and a digest. It does not tell the recipients, the content or the attachments, and neither do `handfest sign` and the approval daemon.
* **Run the review on the sender's side and not on the agent's.** Handfest cannot show that the sender read the draft, or that the screen showed the bytes that were digested.
* **An attachment is shown by its name, type, length and digest, and not by its content.** A sender who must judge the content opens it separately.
* **The blinding value hides the message from whoever sees only the digest.** Without it, anyone who knows the rest of the message could test guesses at a hidden recipient. The draft itself reveals everything.
* **One message can be approved twice, as two drafts.** Each has its own identity, digest and approval, and both can leave. Nothing in Handfest notices that they say the same.

## The order

| Step | What happens | What stops it |
| --- | --- | --- |
| 1. Check | The host decodes the draft, verifies the contents and compares the signed text and signature | A refused draft or approval. Nothing is kept or recorded |
| 2. Keep | One durable intent: the draft, the contents, the signed approval and the path of the commitment key file | Another draft under the same identity |
| 3. Decide | [`authorize_operation`](../reference/operations.md) records one decision and one charge, or replays them | A denial, which is final, or an error |
| 4. Claim | One attempt creates a file that must not exist and that nothing removes | A claim that exists |
| 5. Check again | [`check_fresh_authority`](../reference/operations.md#fresh-authority), with the policy and revocations read again | A revocation, an expiry, a policy that no longer admits the send or any error |
| 6. Compare | The kept bytes are read once and compared with the identity, the signed text, the payload of the permit and the declared contents | Any difference |
| 7. Hand off | Exactly the compared bytes go to the provider, with an idempotency key | |
| 8. Record | The answer is written | |

A stop at step 5 or 6 closes the intent as not handed off. The claim stays, the permit keeps its charge, and another try needs a new draft and a new approval. **A retry takes nothing but the identity**, so that it uses the inputs of the first attempt. A later signature of the same text changes nothing, also where the first has expired.

**One send has one decision path.** It uses the identified call and its check, and never a [`ResourceGate` or `WaitGate`](embedding-facts.md#10-recheck-waits-streams-and-queued-effects) beside them, which would decide and charge a second time. A registration of a wait gate lives in memory, so it keeps no decision over a restart.

### The last moment a revocation counts

**A revocation stops the send if it is in effect and recorded in the ledger when the check of step 5 takes the ledger's lock.** Expiry is judged at the clock reading of that check. The policy and the revocations that the host adds count as they were read just before it. **After the check nothing in Handfest stops the handoff**, and after the handoff a revocation recalls nothing. A clock that was set back is not detected on this path.

**A policy or revocation source that cannot be read stops the send.** It is never taken as empty and never replaced by an earlier reading. Before step 3 the run ends with nothing recorded, and the same call is made again. After the claim the intent is closed as not handed off.

## What stays unknown

**A claim without a recorded answer is unknown.** The host may have stopped before the handoff or after it, or the provider may have lost its answer. The host reports it as unknown, neither as sent nor as not sent, and hands nothing off again. Only the provider or a person can settle it. **It is also unknown while another attempt is still at work**, which may yet be accepted: settle it only once no attempt for this send runs.

**Accepted is not delivered.** It is the provider's answer to one handoff. **A permit is no send**: it says that a send was allowed.

**Neither Handfest nor this order claims exactly-once delivery.** An outbox that was restored from before a claim has forgotten it, and a second handoff follows. With a provider that honors the idempotency key there is then one effect, and with any other there are two.

## Your duties and the provider's

Handfest checks none of these.

| The host owes, with any provider | Only a provider can give |
| --- | --- |
| The canonical encoding and the review on the sender's side | A message that is built from exactly the bytes received |
| Accepting only the exact approval of this draft | Keeping the bcc recipients from the other recipients |
| One durable intent before the first call, and a secret commitment key that never changes | One effect for one idempotency key, and a refusal of that key with other content |
| One exclusive, durable claim, then the fresh check, then the comparison of bytes | A truthful answer, and a way to ask what became of a key |
| No second handoff of a claimed intent | Refusing every caller but the host |
| Current revocations and policy, one outbox and one ledger for a mailbox, and both calls through the witness of a witnessed ledger | What "accepted" means. It is not delivery to a recipient |

* **The outbox and the handoff are confidential.** They hold the hidden recipients, the subject, the body, the contents and the blinding value. The example keeps the outbox readable by its owner alone, and a dead host can leave an unfinished directory there with the same content. The ledger, the signed text, every error and the outcomes hold none of it. The sender address, which names the mailbox, is in the signed text.
* **The idempotency key is a help and no guarantee.** It is the same for every handoff of one intent, differs between intents and shows no item of the draft. A host does not rely on it.
* **After a restored or lost outbox, or with a restored or new ledger**, the [retention duties](../reference/operations.md#retention-restored-copies-and-new-ledgers) apply. A host that cannot show that an intent was never claimed does not send it.
* The identity and the blinding value are in the handed bytes and are no part of the message.

The [delivery record](../reference/exact-draft-delivery.md) says what was proved, how, and what was not.

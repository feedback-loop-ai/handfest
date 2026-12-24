# HF-210 contracts

[Plan](../plan.md) · [Data model](../data-model.md)

## Interface

No library interface is added or changed. The names below are those of the example, all `pub(crate)`. They are what a reader of the example and of the guide sees.

### Calls

| Call | Inputs | Result |
| --- | --- | --- |
| `Proposal::parse(json, contents)` | The agent's bytes | A proposal, or `DraftRefusal` |
| `Host::draft(proposal, entropy)` | Host-drawn identity and blinding value | `Parcel`, or `DraftRefusal` |
| `Parcel::new(canonical, contents)` | Bytes and contents as received | A `Parcel` whose contents match its bytes, or `DraftRefusal` |
| `review(parties, canonical, contents, valid_from, valid_until)` | On the sender's side, what that side received | The screen and the text to sign, or `Refusal`, `Window` among them |
| `Host::admit(canonical, contents, approval)` | The offered draft and a `SignedMandate` | The `OperationId` of the durable intent, or `AdmitError` |
| `Host::dispatch(identity, provider, observe)` | The kept intent only | `Outcome`, or `HostFailure` |
| `Provider::send(checked_parcel, key)` | The checked bytes, by move | `Some(Accepted)`, `Some(Refused)` or `None` for no answer |

The host is built from the configured parties, an `OperationLedger`, a `Clock`, the outbox, the path of the key file and a source of the current trust policy bytes and extra revocations. The source has one fallible reading for each, `policy()` and `revocations()`. A failed reading is never an empty value and never an earlier one. Bytes that are not a policy of single tenancy count as an unreadable policy. `observe` is told each durable step: `IntentDurable`, `Authorized`, `Claimed`, `Checked`, `Compared`, `HandedOff`, `Recorded`. It changes nothing by itself.

`dispatch` reads the key file that the intent's `key-ref` names once, after the kept intent has checked and before the identified call, and uses those bytes for the call and the check. The file holds exactly 32 bytes. A claimed intent reads no key, policy or revocation.

`review` and `admit` take bytes and contents, and no value that another side vouches for. Each builds the `Parcel` first, so each content is verified against its declared length and digest before anything else happens, and `admit` does so before it looks up or publishes an intent.

`review` takes the draft and its contents alone. It computes the digest and builds the text itself, and takes neither from the agent or the host. In the demonstration the sender signs with `Ed25519Keypair::sign_mandate`; `handfest sign` and `handfest request` with the approval daemon sign the same text, and both show the digest and not the draft.

### Outcomes

| Type | Value | Recorded in the ledger | Kept in the outbox | Provider |
| --- | --- | --- | --- | --- |
| `AdmitError::Refused` from `admit` | Refused before anything | Nothing | Nothing new | Not called |
| `AdmitError::Failed` from `admit` | The outbox failed | Nothing | Possibly a published intent | Not called |
| `Outcome::Refused(Refusal)` | A kept intent no longer checks | Nothing by this run. A permit and charge of an earlier run stand | Unchanged | Not called |
| `Outcome::Denied(code)` | A recorded denial, final | The denial, uncharged | The intent | Not called |
| `Outcome::NotHandedOff(Cause)` | Stopped after the claim | The permit and its charge | Claim and cause | Not called |
| `Outcome::Accepted` | | The permit | Claim and answer | Called once by this host |
| `Outcome::ProviderRefused` | | The permit | Claim and answer | Called once by this host |
| `Outcome::Unknown` | Claimed, no answer and no proof | The permit | Claim | Called or not |

None of them says that a message was delivered. A permit is never returned as a send.

### Refusals and failures

| Type | Variants | Meaning |
| --- | --- | --- |
| `DraftRefusal` | Too large or over a bound (which), syntax, repeated, unknown or missing member, wrong kind of value, version, address (role, position, fault), duplicate recipient (role, position), no recipient, subject, attachment name, media type or content (position), content count, identity, encoding | No draft, digest or intent |
| `Refusal` | `Draft(DraftRefusal)`, `NotThisApproval`, `Signature`, `Policy(cause)`, `PolicyUnreadable`, `OtherDraft`, `IdentityMismatch`, `Window` | Nothing new is kept or recorded |
| `AdmitError` | `Refused(Refusal)`, `Failed(HostFailure)`, the latter only with `Store` | What `admit` returns instead of an identity |
| `Cause` | `Refused(RefusalCode)` (revoked mandate, revoked key, invalid proof for expiry, and the rest), `Policy(cause)`, `PolicyUnreadable`, `RevocationsUnreadable`, `CheckFailed` (a busy or failing ledger included), `Changed(draft, approval, payload, attachment or unreadable)` | Closed as not handed off |
| `HostFailure` | `NoIntent`, `Store`, `Policy` and `Revocations` (unreadable before the identified call), `Key` (the key file is missing, unreadable or not 32 bytes), `Undecided(OperationError)`, `NotRecorded` | Says nothing about a send. `Policy`, `Revocations` and `Key` record and claim nothing. The same call is made again: `dispatch` replays, decides, returns the outcome that the outbox holds or reports `Unknown`; `admit` publishes, or finds the intent, compares and syncs |

`Signature` means that the envelope does not verify, or that the policy screen's gate itself, and not the policy, refuses the approval at its own start time. An empty validity window causes the latter. An inverted window, or a time outside the range of RFC 3339, does not verify.

`Window` is the review's alone: the start or the end is a time that RFC 3339 cannot express, so it cannot be shown, and no screen or text is returned. The review writes both with `try_format_rfc3339_utc` of core. In `DraftRefusal`, content without the declared length or digest is named by its position, and another number of contents than of entries by the content count.

No variant, `Display` or `Debug` holds a recipient, subject, body, content or blinding value, or a name that the input chose: members are named only where the name is one of the fixed ones. The reason text of a ledger's refusal is not kept.

### Trust boundaries

| Party | Holds | Cannot |
| --- | --- | --- |
| Agent | Proposals | Write the outbox, ledger, policy, key or provider; choose identity or blinding value |
| Sender | Signing key and the review screen, out of the agent's reach | |
| Host | Commitment key, outbox, ledger, clock, policy, revocations, provider credential | It is trusted. Handfest checks none of its duties |
| Provider | The handed bytes | Is not reached by another caller |

### Portable contract and provider responsibilities

| The host owes, with any provider | Only a provider can give |
| --- | --- |
| The canonical encoding and the review on the sender's side | A message built from exactly the received bytes, every envelope value from them |
| Only the exact approval of this draft | Bcc recipients hidden from the other recipients |
| One durable intent before the first call; a secret, unchanged commitment key | One effect for one idempotency key; a refusal of the key with other content |
| One exclusive durable claim, then the fresh check, then the comparison of bytes | A truthful answer and a way to ask about a key |
| No second handoff of a claimed intent | Refusing every caller but the host |
| Current revocations and policy; one outbox and one ledger for a mailbox; both calls through the witness of a witnessed ledger | What "accepted" means. It is not delivery |

The blinding value and the identity are in the handed bytes and are no part of a message. **Neither Handfest nor this contract claims exactly-once delivery.** A restored or lost outbox, or a restored or new ledger, falls under the [retention duties](../../../docs/reference/operations.md#retention-restored-copies-and-new-ledgers): a host that cannot show that an intent was never claimed does not send it.

## Compatibility

Additive. This story changes no file under `crates/*/src`. When it was joined with the stories before it, one comment in `crates/handfest-pep/src/operation.rs` was completed and no code changed. No manifest and no lock file changes. So no public API, wire format, ledger layout, receipt, fixture or shipped command behaves differently. There is no migration of data or code. A ledger used by the example needs `handfest upgrade-ledger` or `SqliteLedger::upgrade`, as every identified call does. The draft format is the example's own, marked with its version; another format is another version and needs new approvals. The guide states that the example is no product and no stable format. `outbox.rs` of the tests and HF-207's proofs are unchanged.

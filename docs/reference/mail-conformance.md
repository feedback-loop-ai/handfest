# Mail conformance suite

This suite (HF-209) states, case by case, what a mail server that decides with Handfest shows, records and charges when an agent reads, lists, searches or waits for mail. The cases are data: [`suite/`](../../crates/handfest-pep/examples/mail_conformance/suite) in the example [`mail_conformance`](../../crates/handfest-pep/examples/mail_conformance/main.rs). Here they run against one synthetic server in memory, through a REST-shaped and an MCP-shaped adapter.

**The profile is a proposal.** No mail project has agreed it, and nothing here was run against a mail product. [What it covers of four Swarmail issues](mail-conformance-mapping.md) is a page of its own. The two adapters have no connection, handshake, discovery or authentication: they are not a conforming HTTP or MCP server.

```bash
cargo run --offline --locked -p handfest-pep --example mail_conformance
cargo test --offline --locked -p handfest-pep --test mail_conformance
```

The first command prints one line for each case and adapter and stops at the first difference. With `-- generate <dir>` it signs a new set of grants, revocations and policy with new keys.

## The profile

[`mail.access.v1`](../../crates/handfest-pep/examples/mail_conformance/suite/mail-access-v1.json) is a [domain profile](../guides/domain-profiles.md). A grant names it by ID and SHA-256.

| Action | On | Shows |
| --- | --- | --- |
| `mail.code.read` | `message` | The one-time code, and nothing else |
| `mail.headers.read` | `message` | Sender, recipient, subject and date |
| `mail.body.read` | `message` | The text, and any preview cut from it |
| `mail.ref.read` | `message` | The opaque reference, which is the message ID. A list is in the order of these references, not of arrival |
| `mail.message.search` | `folder` | Nothing by itself. It allows a list or a search of the folder |

A folder is `mailbox/<mailbox ID>/<folder>` and a message is `mailbox/<mailbox ID>/<folder>/<message ID>`.

| Fact | Producer | Meaning |
| --- | --- | --- |
| `message.from.domain` | `mail.store` | Domain of the sender address that the store recorded |
| `message.auth.dmarc` | `mail.authenticator` | Result of the DMARC check that the server recorded on arrival |

**A fact is refused from the age of 30 seconds.** One read 29 seconds ago is accepted, and one read 30 seconds ago is stale. The age is that of the server's reading of its own record, not that of the message.

## One mailbox has one name

A request names a mailbox by address, and the server turns it into a mailbox ID. Grants, policy and receipts name only the ID.

* An address is `local@domain` in ASCII. The local part is 1 to 64 lower-case letters, digits, `.`, `_` or `-`, with no leading, trailing or double dot. The domain has at least two labels of letters, digits and inner hyphens, each of 1 to 63 characters, and at most 253 characters in all.
* **The one change is to lower the ASCII letters of the domain.** Everything else is refused and never repaired: an upper-case local part, a subaddress, a trailing dot, a blank, a percent-encoding, a domain literal, a quoted local part and any byte outside ASCII. A label in `xn--` form is ordinary ASCII and is not decoded.
* The address is looked up in the server's directory within the caller's tenant. An alias, an unknown address and another tenant's address are not resolved. All three get the reply of a mailbox that no grant covers.
* Mailbox IDs, folders and message IDs are 1 to 64 (a folder 1 to 32) of `a-z`, `0-9` and `-`, compared byte for byte. So none can hold `/` or `*`.
* A directory with a repeated address or ID, or with an entry outside these forms, is refused when it is loaded.
* No grant or policy is changed. A pattern that writes an address, or another spelling of an ID, matches nothing.

**Never use a mailbox ID again for another mailbox.** An address that moves takes no grant with it.

## A grant for the code alone

`mail.code.read` alone serves a direct read, a wait and pushes. A list or search also needs `mail.message.search` and `mail.ref.read`, and is refused if either is missing.

| Way | What the caller gets |
| --- | --- |
| Read of the code | The message ID and the code |
| Read of headers, body or preview | The fixed refusal, whether or not the message exists |
| List or search | The message ID and the code, only for messages that carry a code and meet the grant's conditions. The term is matched against the code alone. No total |
| List or search that also asks for another field | The refusal of the whole call |
| List that asks for the reference alone | `bad_request`, for every caller and before any grant is looked at. Such a list would show the messages that have no code |
| Cursor | A position. It holds the reference and resource ID of the last returned row |
| Wait or push | The message ID and the code, only for an event that passes every check |

**A code is served only if it is 4 to 12 ASCII letters and digits.** A sign-in link or a stretch of text that was stored as a code is no code. A message without a code gives the same refusal and the same uncharged record as a message that does not exist.

**What a code can reveal.** It is a secret that may open an account. Its length, prefix and alphabet can show which service sent it. Its arrival shows that a sign-in, a reset or a confirmation happened, and a push shows roughly when. Under a condition it shows that its message met the sender and authentication terms. It may also hold what its issuer put into it.

**A code that is written into a subject or a text is shown under a grant for headers or body.** Parts are served as stored, and nothing is redacted. A server that cuts the code out of the other parts would change what those grants show.

## Replies

A caller gets one of: the data of one read, one page, one push, the notice that a wait ended, `refused`, `bad_request` or `unavailable`. Beside the permitted data none holds a receipt, hash, charge, count, time, duration, sequence number or reason. **The reason of a refusal is in the operator's ledger, and never in the reply.**

## Waits and notices

Each event is one delivery of the [wait gate](../guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects), with its own decision, receipt and charge. A wait ends after its first shown event, and its place is free for the next registration at once. A subscription goes on.

| Between a registration and a push | Recorded | Charged | Shown | Registration |
| --- | --- | --- | --- | --- |
| Condition not met, or a fact not usable | A denial | Nothing | Nothing | Stays |
| Revocation recorded before the commit or during the observation | A denial | Nothing | Nothing | Ends |
| Window of the grant or proof passed before the commit | A denial | Nothing | Nothing | Ends |
| Window of the grant or proof passed between the commit and the use | The permit | As the receipt says | Nothing | Ends |
| Lifetime of the registration passed, or a clock went back, between the commit and the use | The permit | As the receipt says | Nothing | Ends |
| Call limit used up | A denial | Nothing | Nothing | Ends |
| Reading of the revocations older than one second at the use | The permit | As the receipt says | Nothing | Stays |
| The ledger fails at the event | Nothing in the suite, whose ledger fails as a whole. A ledger that fails only after its commit can hold the permit | As recorded | Nothing, and the caller is not told | Stays |
| Revocation recorded during the use | The permit | As the receipt says | That event, and no later one | Ends at the next event or tick |

A message that does not carry the watched part is offered to nobody and leaves no record.

**When the notice is due.** At the first tick at which the registration's lifetime has passed, whatever ended it, and with no cause. For each clock take the reading at the tick less the reading at the registration, and count it as zero where it is negative. The notice is due when the greater of the two has reached the lifetime. So a clock that goes back can delay a notice and never hastens one, although the wait gate ends the registration at once. The operator is told at once, with the cause.

## The files

Version `handfest.mail-conformance/v1`. A test pins one digest over the names and SHA-256 values of all seven files, so any change to one of them needs a new version.

| File | Content |
| --- | --- |
| `mail-access-v1.json` | The definition |
| `keys.json` | Names of public keys. No private key is kept |
| `grants.json`, `revocations.json` | Signed envelopes by name. Every one verifies |
| `policy.json` | The trust policy, which names the owner of each mailbox in rules for that mailbox alone |
| `mailboxes.json` | The directory, its aliases, the folders, the messages of each world and the directories to refuse |
| `cases.json` | The start values, the sessions and the cases |

**[The format page](mail-conformance-format.md) defines every member and word of these files:** the served values, the operations, the changed wire forms, the faults, the points inside a step, the order of what is compared, and the causes. A reader refuses an unknown or repeated member and another version. A session states a key, a tenant, its grants, optionally `damaged` grants, and what it `sees`. A case states its world, its steps, the message IDs that stay `unseen`, and in `same_replies_as` the case whose bytes it must repeat.

**What each session sees is stated in the table and not worked out by the server.** Everything is hidden from a session except the parts in `sees` of the messages of that mailbox that `unseen` does not name. A message that has none of those parts is hidden as a whole, its ID included, also where `unseen` does not name it. Each value of each message carries a marker of its own, so one search over all bytes finds a leak. Two values carry none, because they are what is tested: a sender that is only `example.org`, and an empty body. Leave these two out of the search.

A step has one `action`: `request`, `arrive`, `tick`, `advance`, `revoke`, `fault`, `clear_fault` or `load`. It can have a `during`, which does one thing at a point inside the action: `observation` on a request or an arrival, `commit` and `use` on an arrival alone. It can have a `ledger_fault`. An expectation that is absent means none.

| Members | Compared |
| --- | --- |
| `replies`, `left_out`, `opened`, `endings`; of each record the verdict, code, reason, actor, action, kind, resource, grants, time, charges and whether evidence was evaluated | **Exactly** |
| Receipt hashes | By relation: each is made again from its receipt, and names the one before |
| Evidence digest | Present exactly where `evaluated` is true |
| Cursor | Present exactly where `next` is true, equal on both adapters, and opaque |
| `{mandate:N}`, `{revocation:N}`, `{key:N}`, `{policy}` in a reason | Stand for the IDs and the digest of the published files |

A point that is never reached, a skipped case or step, and an operation that a transport cannot state each fail the run.

## The cases

| Group | Shows | Cases |
| --- | --- | --- |
| Parts | Each part under a grant for that part, the other parts refused, and a message refused through a folder or a mailbox that does not hold it | `read.code`, `read.headers`, `read.body`, `read.preview`, `read.code-only`, `read.headers-only`, `read.body-only`, `read.elsewhere` |
| Denials | Each denied read is beside a permitted read that differs in one respect. The lists and searches differ from the permitted list in more than one: they ask for ten rows and not for one, a search has a term as well, and some of `deny.widened-child` and `deny.envelope` differ further. The reason in the record tells which check refused. `deny.root-unowned` to `deny.expired` in the order here deny a read, a list, a search, a wait and a subscription. In the two that end in `-observation` the authority ends while the facts are read | `deny.root-unowned`, `deny.root-other-owner`, `deny.actor`, `deny.mailbox`, `deny.widened-child`, `deny.envelope`, `deny.revoked`, `deny.revoked-child`, `deny.revoked-later`, `deny.expired`, `deny.expired-observation`, `deny.revoked-observation`, `deny.calls`, `deny.ledger-fault`, `deny.later` |
| Codes | What is no code, and the bounds of its length | `code.none`, `code.bounds`, `code.form`, `code.kinds` |
| Lists and searches | Fields, pages, cursors, bounds, and a search for a hidden text | `list.code-only`, `list.headers`, `list.headers-only`, `list.body-only`, `list.other-field`, `list.needs-both`, `list.other-folder`, `list.pages`, `list.cursor-foreign`, `list.cursor-revoked`, `list.cursor-calls`, `list.cursor-expired`, `list.bounds`, `list.unknown-folder`, `list.empty-folder`, `search.code`, `search.hidden-text`, `search.other-parts` |
| Paired mailboxes | Two worlds with equal codes and facts and different hidden content, which must give equal bytes | `paired.reads.a`, `paired.reads.b`, `paired.lists.a`, `paired.lists.b`, `paired.waits.a`, `paired.waits.b` |
| Identity | Accepted and refused spellings, and refused directories | `id.domain-case`, `id.local-case`, `id.subaddress`, `id.trailing-dot`, `id.blank`, `id.percent`, `id.literal`, `id.quoted`, `id.unicode`, `id.look-alikes`, `id.idn-ascii`, `id.alias`, `id.second-mailbox`, `id.unknown`, `id.unknown-names`, `id.form-first`, `id.near`, `id.lengths`, `id.form`, `id.other-tenant`, `id.names`, `id.grant-address`, `id.grant-other-id`, `id.directory` |
| Facts | Senders whose domain only looks like that of the condition. Six faults on a read, in a list, in an answered wait and on a stream, each for a code, headers, a body and a preview. A false condition for the same | `fact.missing.read`, `fact.missing.list`, `fact.missing.wait`, `fact.unknown.read`, `fact.unknown.list`, `fact.unknown.wait`, `fact.unverified.read`, `fact.unverified.list`, `fact.unverified.wait`, `fact.stale.read`, `fact.stale.list`, `fact.stale.wait`, `fact.producer.read`, `fact.producer.list`, `fact.producer.wait`, `fact.other-message.read`, `fact.other-message.list`, `fact.other-message.wait`, `fact.condition.read`, `fact.condition.list`, `fact.condition.wait`, `fact.condition.parts`, `fact.condition.preview-event`, `fact.condition.wait-parts`, `fact.missing.wait-parts`, `fact.unknown.wait-parts`, `fact.unverified.wait-parts`, `fact.stale.wait-parts`, `fact.producer.wait-parts`, `fact.other-message.wait-parts`, `fact.missing.push`, `fact.unknown.push`, `fact.unverified.push`, `fact.stale.push`, `fact.producer.push`, `fact.other-message.push`, `fact.missing.push-parts`, `fact.unknown.push-parts`, `fact.unverified.push-parts`, `fact.stale.push-parts`, `fact.producer.push-parts`, `fact.other-message.push-parts`, `fact.sender-domain`, `fact.dmarc`, `fact.senders.list`, `fact.fresh` |
| Wire form | Requests that no operation has, and requests that state a caller, a tenant or a fact | `wire.unknown-member`, `wire.repeated-member`, `wire.array-shape`, `wire.unknown-operation`, `wire.states-caller`, `wire.states-tenant`, `wire.states-fact` |
| Waits and pushes | Each row of the table above, and the notices | `wait.event`, `wait.parts`, `wait.beside`, `wait.no-code`, `wait.refused`, `wait.not-opened`, `wait.clock-back`, `wait.monotonic-back`, `wait.other-part`, `wait.unknown-folder`, `push.unknown-folder`, `wait.place-freed`, `push.places-freed`, `wait.end-found-late`, `wait.ledger-fault`, `push.ledger-fault`, `push.two`, `push.headers`, `push.body`, `push.preview`, `push.parts`, `push.other-folder`, `push.expired`, `push.expired-observation`, `push.expired-in-use`, `push.lapsed-in-use`, `push.clock-back-in-use`, `push.withheld-beside`, `push.calls`, `revoke.before-event`, `revoke.observation`, `revoke.observation-read`, `revoke.observation-list`, `revoke.use`, `revoke.later`, `age.at-limit`, `age.over`, `age.over-wall`, `wait.withheld`, `idle.revoked`, `idle.revoked-child`, `idle.revoked-beside`, `idle.revoked-later`, `idle.expired`, `notice.lapse`, `notice.beside`, `notice.arrivals`, `notice.after-fact`, `notice.after-ledger-fault`, `notice.after-withheld`, `notice.late`, `notice.ledger-fault`, `notice.late-lapse`, `notice.calls.quiet`, `notice.revoked.quiet`, `notice.expired.quiet`, `notice.calls.busy`, `notice.revoked.busy`, `notice.expired.busy`, `notice.calls.wait-quiet`, `notice.calls.wait-busy`, `notice.revoked.wait-quiet`, `notice.revoked.wait-busy`, `notice.expired.wait-quiet`, `notice.expired.wait-busy`, `notice.clock-back`, `notice.clock-back-late`, `notice.monotonic-back` |

## Checking your own server

**The suite checks a server that decides with Handfest's Rust gates.** The gates are a Rust library, and no binding for another language, service or command offers them. A server in another language can read the files and write its own runner, and then still needs those gates to decide.

A server under test must supply:

* the published directory, messages, policy and definition, loaded as they are;
* the sessions as its authentication would establish them. Where a session names a `damaged` grant, replace the last character of its `signature_hex` by `0`, or by `1` where it is `0`, before the grant is taken as presented;
* a wall clock and a monotonic clock that the runner sets, both ways;
* a way to record a revocation, to tick, to let a message arrive and to fail the ledger for one step;
* a hook when its fact source is asked, one inside the committing transaction and one inside the use;
* control of what its fact source answers for one message;
* one cursor key and the same sequence of blinding values in every case and on every adapter. With one key a case can repeat the cursor bytes of another one. With the same blinding values both adapters make equal receipts; no reply holds one. This is for the test alone;
* the ledger, and its operator's notes of rows left out, messages opened and registrations ended.

A Rust server can use the runner here. It implements `Adapter` and `Client` for its transport in place of the two that are there. `Client` states the wire form a second time and by hand, so that an adapter cannot confirm its own mistakes.

## Duties of the server

Nothing checks these, and the suite does not show that a server keeps them.

* Authenticate every caller, and take the tenant from that and never from the request.
* Take both facts from your own records, and state when you read them.
* Send every way to a message through a gate, also exports, logs, previews and notifications.
* Extract codes yourself, and apply the form above in one place.
* Write a push inside the gate's use, and queue nothing after it.
* Tick at least once in each maximum revocation age.
* Never tell a caller why or when its wait ended, or that an event was withheld.
* Set the bound on all open registrations well above what your callers use together, or give tenants wait gates of their own.
* Refuse a list that asks for references alone.
* Draw message IDs unpredictably. A number that counts, or one that holds the time of arrival, shows a caller which messages it does not get, and when they came.
* Bound the notices that wait for their time.
* Outside a test, draw the blinding values and the cursor key unpredictably.
* Keep the [duties to the gates](../guides/embedding-facts.md).

## Limits

* **Response time and its variation are not hidden.** The time of a list grows with the number of messages in the folder, hidden ones included.
* A caller learns its own message IDs, and from a cursor the mailbox ID. The gates do not see what an ID gives away: where IDs count, a gap between two rows shows that there is a message in between.
* A folder with more than 1,000 candidates refuses the list, which shows that there are that many.
* A wait that ended frees its place among the caller's registrations before the caller is told. A caller at the highest number could notice this by registering again, and learn that something ended it, an event after a used-up limit among the causes.
* **The bound on all open registrations is shared by all callers.** Near it, a caller whose registration is refused, and later accepted, can learn that someone else waited and that this wait ended, in another mailbox or tenant too. A bound for each tenant is not something that the wait gate has.
* A call limit on a grant is shared by everyone whose chain holds that grant. A caller who is refused under it can infer that others used it up.
* A revoked or expired caller is not told at once. Its wait stays silent until the lifetime ends.
* A permit whose use is withheld spends a call for an event that the caller was allowed to see and did not get.
* **Notices that wait for their time take memory.** Their number is bounded only by how often a caller's registrations end within one lifetime.
* A transport that buffers adds its own delay after a push was written.
* **While the ledger fails, a wait can tell an address of the caller's tenant that is not resolved from one that is.** The first gets `unavailable`, because its refusal is recorded first. The second gets the usual refusal wherever the wait gate refuses before it asks the ledger: the caller holds as many waiting requests as it may, all callers together hold as many as there may be, or the wall clock, or the monotonic clock against its contract, went back. In the last two states any authenticated caller of the tenant can learn this if it presents at least one grant and the envelopes of all that it presents verify. No grant is judged further by then, so one that is expired, revoked, for another address or issued to someone else is enough. The caller needs no wait of its own. No message is read for either.
* **A damaged ledger tells apart what a whole one hides.** Not every refusal reads the same parts of the ledger, so a damaged part makes some requests `unavailable` while others are still `refused`. Only somebody who can write to the ledger file can bring this about, and no message is disclosed. The known cases:
  * *A stored revocation that no longer verifies.* The gates check every stored revocation and fail. The refusal of an address that is not resolved is recorded without that check. So an address of the caller's tenant that is resolved gets `unavailable` and one that is not gets `refused`, for reads, lists, searches, waits and subscriptions. A wait or a subscription that the wait gate refuses before it asks the ledger gets `refused` for both. Any authenticated caller of the tenant can learn this if it presents at least one grant and the envelopes of all that it presents verify.
  * *A usage count that cannot be read.* Only the final decision reads what a grant has used. A caller whose grant covers a message gets `unavailable` for one that has the part but that a condition hides, and `refused` for one that does not exist or lacks the part. It must know or guess the message ID.
* A wall clock outside the years that a receipt can carry does the same with a whole ledger: an address that is resolved gets `refused` and one that is not `unavailable`, if the caller presents grants that form a sound chain, for whatever actor or address they are. With any other grants, and with none, both get `unavailable`.
* The suite shows what a server that keeps its duties decides and discloses. It does not show that a server keeps them.

The [delivery record](mail-conformance-delivery.md) holds what was run, and what stays unverified.

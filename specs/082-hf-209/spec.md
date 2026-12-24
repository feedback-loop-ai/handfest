# HF-209 · Check what a mail server shows on reads and waits against one table of cases

## Scope

A maintainer of a mail server can check what a caller is shown on reads, searches, waits and pushes against one versioned table of cases and fixtures, and can see which Swarmail acceptance criteria those cases cover and which they do not. [HF-209](../../backlog/stories/HF-209.md) · [HF-209 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-209.md) · [Issue 59](https://github.com/feedback-loop-ai/handfest/issues/59) · origins: swarmail [#446](https://github.com/feedback-loop-ai/swarmail/issues/446), [#447](https://github.com/feedback-loop-ai/swarmail/issues/447), [#448](https://github.com/feedback-loop-ai/swarmail/issues/448) and [#457](https://github.com/feedback-loop-ai/swarmail/issues/457), and [handfest #20](https://github.com/feedback-loop-ai/handfest/issues/20)

**Swarmail supports and passes none of this today. No Swarmail build was run or contacted.** The suite is proven here on two local adapters over one synthetic server that this story builds.

In scope: a new versioned mail profile; synthetic mailboxes, messages, grants and a trust policy; one table of cases; the rule by which the server fixture names a mailbox; a local REST adapter and a local MCP adapter; the checks that compare them; a page that states the case format and what a server must supply; a page that maps the Swarmail criteria; and a delivery record.

Non-goals:

* Drafts, approval and sending (HF-210).
* A product surface: a server, a command, a proxy or a public library interface. The adapters are example and test code. They are not a conforming HTTP server or MCP server: no handshake, tool discovery or authentication of callers.
* A way for a server in another language to call Handfest. The table is readable by it. The decisions it describes are those of Handfest's Rust gates, and no shipped binding, service or command offers them.
* Changes to `handfest-mcp`, `handfest-http` or any shipped command.
* A network connection to anything, and a socket of any kind.
* Protocols a mail server also has, such as IMAP and SMTP, and attachments, threads, export, administration and webhooks.
* Cancellation of a wait by its caller. HF-208 proves it for the wait gate, and the table has no case for it.
* A new grammar, profile schema, receipt field, frame, refusal code, ledger schema, dependency or crate, or a change to any existing receipt, digest or evidence byte. **If design finds that the safe design needs one, it stops and reports it with the alternatives and their costs.**

## Terms

* **Server under test:** a server that decides with Handfest and is checked against the table. Here it is the **server fixture**: synthetic messages in memory with the three gates, one for single reads, one for lists and searches, one for waits.
* **Core:** the part of the fixture that both adapters share. **Adapter:** the part that turns one wire form into an operation and a reply into that wire form.
* **Operation:** one of a closed set of requests: read one part of a message, list or search a folder, wait for one event, or subscribe to pushes.
* **Table:** the versioned list of cases. A **case** is a sequence of steps. A step is an operation, or a change on the server's side such as a new message, a revocation, a clock that moves or a fault of the fact source.
* **Code-only grant:** a grant whose only action that reads message content is `mail.code.read`. One that also serves lists and searches holds `mail.message.search` and `mail.ref.read` beside it.
* **Caller:** the actor key and tenant that the server established by its own authentication. **Operator:** who runs the server and reads its ledger.
* **Reply:** everything that an adapter sends to the caller.
* **Mailbox ID:** the server's own stable name of a mailbox. It is not an address.
* **Wait:** a registration that serves at most one event. **Push:** one event that a subscription sends without a further request.
* **Tick:** one run of the wait gate's check by the server.
* **Paired mailboxes:** two states of one mailbox, with one mailbox ID, each loaded on its own fresh server.
* **Hidden content:** every part of a message that the caller's grant does not let them read, and every message they may not see.

## The mail profile

One new definition, `mail.access.v1`, named by ID and SHA-256. The names, meanings and producers are what a signer reads, so they are part of this specification.

| Action | Resource kind | What it lets a caller read |
| --- | --- | --- |
| `mail.code.read` | `message` | The one-time code that one stored message carries, and nothing else of it |
| `mail.headers.read` | `message` | Its header lines: sender, recipient, subject and date |
| `mail.body.read` | `message` | Its text and any preview cut from the text |
| `mail.ref.read` | `message` | Its opaque reference, which says nothing about it. A list is in the order of these references |
| `mail.message.search` | `folder` | To list or search one folder. It shows of a message only what the read actions of the grant allow |

| Resource kind | Resource ID |
| --- | --- |
| `folder` | `mailbox/<mailbox ID>/<folder>` |
| `message` | `mailbox/<mailbox ID>/<folder>/<message ID>` |

| Fact | Meaning | Producer | Refused from this age |
| --- | --- | --- | --- |
| `message.from.domain` | Domain of the sender address that the store recorded | `mail.store` | 30 seconds |
| `message.auth.dmarc` | Result of the DMARC check that the server recorded when the message arrived | `mail.authenticator` | 30 seconds |

A fact that is 30 seconds old or older is refused, so the oldest accepted one is 29 seconds old in the whole seconds of the gate's clock. The age is that of the read from the server's state, not of the check the value records. No grant may name a fact outside this table. A grant without a condition reads no fact, so producer evidence protects nothing for it.

This profile is proposed. No mail project has agreed it. It edits no existing definition: `mailbox.read.v1`, `mailbox.list.v1` and `mail.delivery.v1` stay as they are.

## The identity of a mailbox

The request names a mailbox by address. The server turns it into a mailbox ID, and grants, policy and receipts name only the ID.

1. An address is accepted only as `local@domain` in ASCII. The local part is 1 to 64 lower-case letters, digits, `.`, `_` or `-`, with no leading, trailing or double dot. The domain has at least two labels of letters, digits and inner hyphens, 1 to 63 each, 253 in all.
2. The one change the server makes is to lower the case of ASCII letters in the domain.
3. Everything else is refused and never repaired: an upper-case letter in the local part; a blank, tab or line break anywhere; a subaddress (`+`); a trailing dot; a domain literal; a quoted local part, comment, display name or angle brackets; a percent sign or percent-encoded form; any byte outside ASCII, so no Unicode normalization or look-alike mapping happens. A domain label in `xn--` form is ordinary ASCII and is not decoded. An adapter decodes its own format once and nothing else: a JSON escape belongs to that format, a percent-encoding in a path is refused.
4. An accepted address is looked up in the server's own directory, within the caller's tenant. Each mailbox there has one ID and one primary address. An alias, an unknown address and a mailbox of another tenant are not resolved, and give the caller the same reply as a mailbox that no grant covers.
5. A directory with two mailboxes of one address or one ID, with an address outside rule 1 or with an upper-case letter in its domain, or with a mailbox ID outside its fixed form, is refused when it is loaded. So the directory holds only the form that rule 2 yields.
6. Mailbox IDs, folder names and message IDs are compared byte for byte and have a fixed form without `/` or `*`, so that no ID can reach into another mailbox or folder. Nothing about them is folded or trimmed.
7. The server never changes a grant or a policy. A pattern that names an address, or another spelling of an ID, matches nothing.

So each accepted spelling gives one mailbox ID or none, and all accepted spellings of one mailbox give the same request and the same decision. A mailbox ID must never be used again for another mailbox. An address that moves to another mailbox takes no grant with it.

**Who may grant on a mailbox.** The fixture's trust policy names the owner key of each mailbox in rules for that mailbox alone, over `mailbox/<mailbox ID>/*`, one for each resource kind. No rule spans mailboxes. So a chain that the owner of one mailbox signs for another is refused, as is one from a key that owns none.

## What a caller with a grant for the code alone sees

A grant of `mail.code.read` alone serves a direct read, a wait and pushes. A list or search also needs `mail.message.search` and `mail.ref.read`, which show nothing of a message beyond the ID that every row has.

| Way | What the reply holds |
| --- | --- |
| Direct read of the code | The message ID and the code |
| Direct read of headers, body or preview | The fixed refusal. The message is not opened, and the reply is the same whether it exists |
| List row | The message ID and the code, only for messages that carry a code and that the grant's conditions admit. No total and no hit count |
| List that asks for the opaque reference and nothing else | The refusal of a badly formed request, whoever asks. Such rows would show the messages that carry no code |
| Search | The same rows. The term is matched against the code alone |
| List or search that also asks for another field | The whole call is refused and no code is returned |
| Cursor | A further position. A caller can decode from it the reference and the resource ID of the last returned row, and nothing else of any row |
| Push or wait | The message ID and the code, only for an event that carries a code and passes every check |
| Refused or withheld event | Nothing |

A message without a code gives a direct read of the code the same reply and the same uncharged refusal as a message that does not exist. A wait is not offered it, and a list leaves it out.

**A code is served only if it is 4 to 12 ASCII letters and digits.** A stored value of any other form, such as a sign-in link or a piece of the text, is treated as no code.

**What a code itself can reveal.** It is a secret that may open an account. Its length, prefix and alphabet can show which service sent it. Its arrival shows that a sign-in, a reset or a confirmation happened, and a push shows roughly when. Under a condition, the code shows that its message met the sender and authentication terms. A code may hold what its issuer put into it. The form above narrows this and does not remove it.

**Caller-visible replies are a closed set:** the data of one read, one page, one push, a notice that a wait ended with no cause, one fixed refusal, one fixed refusal of a badly formed request, and one fixed answer for a server fault. Beside the permitted data, none holds a receipt, a hash, a charge, a timestamp, a duration, a sequence number or a reason. The reason is in the operator's ledger.

## Assumptions

* The base is `1aa0cb7d273bb5d7e416e6f4efdb95a5c234e435`: main with HF-207, HF-911, HF-204, HF-208, HF-203, HF-211, HF-206, HF-212, HF-205, HF-202 and HF-201. HF-204 and HF-207 are in review. Their interfaces are taken as settled.
* The server is trusted as the embedding guide's server is: it authenticates callers, holds its data, takes the facts from its own state and is the only path to it. Handfest checks none of this.
* The fixture states who is calling. Times are those of controlled clocks, and keys and data are synthetic and disposable, with addresses under `example.org` and `example.net`.
* The server extracts the code and stores it as a part of its own. How a real server extracts it is not decided here.
* The Swarmail issue texts are those of a local copy read on 2026-12-24. This phase has no network access. They are treated as data.

## User scenarios

### US1 Get the same disclosure and the same record through REST and MCP (P1)

Given a grant narrowed to the code of one mailbox, when the caller reads the code through the REST adapter and, on an equal fresh server, through the MCP adapter, then both replies carry the same data, both ledgers hold the same receipt bytes and the same reason, and the call is counted at every grant of the chain.

Given that grant, when the caller reads the headers or the body, names another mailbox, or presents a chain from another signing root, a chain made out to another actor or a child that widens its parent, then each call is refused with its own recorded reason, one receipt and no charge.

Given a grant for headers and one for the body, when each holder reads, then each sees their own field and no other.

### US2 Learn nothing hidden through what you may see (P1)

Given two mailboxes with the same allowed facts and codes and different hidden content, with more hidden messages in one, when the same caller performs the same reads, searches, pages, waits and pushes on both, then every reply is byte for byte the same.

Given a code-only grant, when its holder searches for a text that occurs only in a body or a header, then the reply is the one for a text that occurs nowhere.

Given any case of the table, when every byte of every reply is searched, then no hidden marker of the fixtures appears.

### US3 Name one mailbox in one way (P1)

Given a mailbox with a grant, when the caller names it with its domain in another letter case, then the same mailbox is decided on in the same way.

Given the same mailbox, when the caller names it with another local-part case, a subaddress, a trailing dot, surrounding blanks, an alias, a percent-encoding or a look-alike character, then no message is opened, nothing is charged and nothing is shown.

Given a grant that writes an address or a differently spelled ID, when the mailbox is read, then the grant permits nothing.

### US4 Decide on what the server vouches for (P1)

Given a grant with a condition on the sender domain and the DMARC result, when a fact is missing, unknown, unverified, too old, from another producer or about another message, then a direct read is refused with that cause, a list leaves the message out, and a wait shows nothing and stays open.

Given the same grant, when the request itself states a fact, a caller or a tenant, then it is refused and the statement decides nothing.

### US5 Stop waits and pushes when the authority ends (P1)

Given a subscription to codes, when two matching messages arrive, then each push has its own decision, receipt and charge.

Given a subscription, when the grant is revoked, expires or uses up its call limit between two pushes or during the observation of an event, then the later event is not shown.

Given an idle wait, when its grant is revoked and the server ticks, then the registration ends and its denial is recorded, and the caller receives nothing until the registration's lifetime has passed, when it is told that the wait ended.

Given a subscription whose call limit is used up, when further messages arrive or none does, then the caller receives the same bytes.

### US6 Take the table to your own server (P2)

Given the published table and the page about it, when a maintainer writes their own adapter, then they find the fixtures to load, what their server must supply, which members to compare exactly and which by relation, and which steps need a hook in their server.

Given a runner in which one adapter skips a case or a step, when the suite runs, then it fails.

### US7 Read what is covered and what only a Swarmail build can answer (P2)

Given the mapping page, when a reader looks up a criterion of the four Swarmail issues, then they find the cases for it or the words that it is not covered, and a separate list of checks that only a Swarmail build can answer.

Given any document of this story, when a reader looks for Swarmail's state, then none says or implies that Swarmail supports or passes anything here.

## Waits and pushes

Every event is one delivery of HF-208's wait gate on a registration that watches one folder for one action, with its own decision, receipt and charge. A wait cancels its registration after the first event that it shows. The server offers only events that carry the registered field, so a message without it costs nothing and leaves no record.

| Between a registration and a push | Recorded | Charged | Shown | Registration at the server |
| --- | --- | --- | --- | --- |
| Condition not met, or a fact not usable | A denial | Nothing | Nothing | Stays |
| Revocation recorded before the commit, or during the observation | A denial | Nothing | Nothing | Ends |
| Grant or proof window passed before the commit | A denial | Nothing | Nothing | Ends |
| Grant or proof window passed between the commit and the use | The permit | As the receipt says | Nothing | Ends |
| Call limit used up | A denial | Nothing | Nothing | Ends |
| Reading of the revocations too old at the use | The permit | As the receipt says | Nothing | Stays |
| Revocation recorded during the use | The permit | As the receipt says | That event, and no later one | Ends at the next event or tick |

**The bound within which a revocation counts is the same on both adapters.** An event whose committing transaction starts after the revocation was recorded and is in effect is not shown. No event is written on a reading of the revocations older than the maximum revocation age, which is one second in the suite. An idle wait ends at the first tick after the revocation is recorded and in effect. An adapter writes a push inside the wait gate's use and queues nothing. A transport that buffers would add its own delay, and only a build of that server can bound it.

**When a caller is told that a wait ended.** At the first tick at or after the end of the registration's lifetime, and never earlier, whatever ended the registration and whether or not anything arrived. The notice gives no cause. A wait that has shown its event is finished and gets none. The server ends, records and frees a registration as soon as the wait gate does; only the notice waits. So its time depends on nothing that happened to the mailbox or the grant.

## Agreement between the adapters

Each adapter runs every case on its own fresh server with the same fixtures, clocks and blinding values.

| Compared | Required |
| --- | --- |
| The operation that each adapter hands the core | Equal to the one of the step |
| Reply data, rows, cursors and pushes, taken out of their framing | Equal |
| Every receipt of the ledger | Equal byte for byte |
| Recorded reasons and the operator's record of rows left out | Equal |
| The step at which an event is first not shown, the tick at which an ending is recorded and the tick at which it is told | Equal |

**Allowed differences are those of framing only:** the status line of REST against the result or error flag of MCP, the JSON-RPC envelope and request ID, the path or tool name that states an operation, and the syntax of a pushed frame. Each adapter's framing is itself checked against the exact expected bytes, so that nothing hides in it.

## The case table

The table is data in one open format that a program in any language can read. It carries the version `handfest.mail-conformance/v1`, names the profile by ID and digest, and is published with its fixtures: the definition, the signed grants and signed revocations under short names with their public keys, the trust policy, the directory, the mailboxes and messages, and the clock values. No private key is needed to run it. A reader refuses an unknown version or member. Any change to a case, a fixture or the profile is a new version.

Each step states its input and what must follow: the reply, and for each receipt added the verdict, code, recorded reason, actor, action, resource kind, resource ID, grants, time and charges. A list step also states why each row was left out, as the operator's record names it.

| Compared exactly | Compared by relation |
| --- | --- |
| Reply kind and data, verdict, code, reason where it quotes nothing generated, actor, action, resource kind and ID, grants by name, decision time, charges and the number of receipts | Receipt hash (recomputed from the receipt), previous hash (that of the receipt before), evidence digest (present exactly when evaluated, never a stated value), cursors (opaque, only handed back), framing |

**A server under test must supply:** its own adapters for the operations; a way to load the fixture mailboxes and grants; authentication that yields the stated actor and tenant; a wall clock and a monotonic clock that the runner controls; a way to record a revocation, to tick and to make an event arrive; the fact faults of US4; points at which a step can act during an observation, during a commit and during a use; and read access to its receipts, reasons and list records.

## Intended mapping to the Swarmail criteria

The issues were read on 2026-12-24 from a local copy. All four were then open: #446 last updated 2026-12-06T17:03:57Z, #447 at 17:03:59Z, #448 at 17:04:00Z and #457 at 17:04:17Z of the same day. The published page states, for each row, the case IDs.

| Criterion | Coverage here |
| --- | --- |
| #446: permitted and denied read and wait cases agree on REST and MCP and are auditable | Partly: on the two local adapters only |
| #446: the contract is exercised against a released Swarmail fixture | Not covered |
| #447 first: mailbox and actor identity, fact producers, code-only reads, wait registration, unknown evidence | Partly: stated and shown on the fixture |
| #447 first: the inputs that identify an exact draft | Not covered (HF-210) |
| #447 second: a test-key read through a facade over Swarmail's published interfaces | Not covered. The grants here are signed with test keys, and no Swarmail interface is used |
| #448 first: code-only returns one fact; wrong root, actor, mailbox and widened child are denied with receipts | Partly: on the fixture |
| #448 second: after revocation a later matching event shows nothing within the bound | Partly: with the bound of the wait gate and in-memory adapters |
| #448 second: all agent entry points cross the gate | Not covered |
| #457 first: paired mailboxes compared in fields, hits, counts, previews, order, pages and events | Partly: on the fixture. There is no total to compare |
| #457 second: new decision at each delivery, resumed waits, every disclosure recorded | Partly: a wait does not survive a restart, a resumed wait is a new registration, a list records one receipt for its page and not one for each row, and no receipt shows delivery |
| #457 second: only bounded lookups where set semantics are unresolved | Partly: the list gate's bounds |

Checks that only a Swarmail build can answer, listed apart on the page: authentication of its callers; the extraction of codes and the DMARC check that produce its facts; that every entry point, IMAP, administration, export, logs and notifications included, crosses the gate; that its store query holds still and filters what it hands over; response times and other side channels; buffering and delivery in its transports and push provider; mailboxes over 1,000 messages; restarts, several hosts, one ledger and real clocks; reuse of mailbox IDs; and whether this profile fits its product.

## Failure cases

| Case | Recorded | Charged | Caller's reply |
| --- | --- | --- | --- |
| A request that is not one of the operations, has an unknown or repeated member, or states a caller, tenant or fact | One denial with fixed words and none of the request's text | Nothing | Badly formed |
| An address, folder or message ID of a form that is not accepted, or a list that asks for references alone | The same | Nothing | Badly formed |
| An address the directory does not resolve, aliases included | The same, with the reason of an unavailable resource | Nothing | Refused |
| A grant, root, actor, mailbox, action, policy or revocation refusal | The gate's denial | Nothing | Refused |
| A message that does not exist or has no such part | The gate's `resource_unavailable` denial | Nothing | Refused |
| A fact that is not usable, or a condition that does not hold, on a direct read | The gate's denial | Nothing | Refused |
| The same for a row of a list | Only in the operator's list record | The call | A page without that row |
| A call limit that is used up | The gate's denial | Nothing | Refused |
| A registration that the wait gate does not open for its limits on the number of registrations, its clocks or its revocation source | Nothing | Nothing | Refused |
| A permit whose use is withheld | The permit | As the receipt says | Nothing |
| The ledger fails | Unknown | Unknown | Server fault. No data |

## Limits that the documents must state

* Response time and its variation are not hidden. The time of a list grows with the number of messages in the folder, hidden ones included.
* A caller learns its own message IDs, and from a cursor the mailbox ID.
* A folder with more than 1,000 candidates refuses the list, which shows that there are that many.
* A wait that ended frees its place among the caller's registrations before the caller is told. A caller at the highest number could notice this by registering again, and learn that something ended it, an event after a used-up limit among the causes.
* The bound on all open registrations is shared by all callers, and a call limit is shared by everyone whose chain holds the grant. Near either, a caller can learn that others waited or called.
* A revoked or expired caller is not told at once. Its wait stays silent until the lifetime ends.
* A permit whose use is withheld spends a call for an event that the caller was allowed to see and did not get.
* The suite shows what a server that keeps its duties decides and discloses. It does not show that a server keeps them.

## Functional requirements

- **FR-001** (US1) There must be one new definition, `mail.access.v1`, with exactly the actions, resource kinds, facts, producers and ages of [the mail profile](#the-mail-profile). No existing definition may change.
- **FR-002** (US1) The server fixture must decide every read through HF-203's resource gate, every list and search through HF-204's list gate and every wait and push through HF-208's wait gate, under one definition, one trust policy and one ledger file. Nothing of a message may reach a caller without a committed permit of one of these gates. Neither the fixture nor an adapter may permit or charge on its own; before a gate the fixture may only refuse or offer less.
- **FR-003** (US1) The table must permit reads of code, headers and body each under a grant for that part alone, and refuse the other parts. It must show that another signing root (a key that owns nothing, and the owner of another mailbox), another actor, another mailbox and a widened child grant are each refused with their own recorded reason, one receipt and no charge, beside a permitted control that differs in that respect alone.
- **FR-004** (US1) Both adapters must run every case of the table. An adapter must do no more than turn its wire form into one of the closed operations, or into the core's one refusal of a badly formed request, and a released reply into its wire form. It must have no way to reach a message, a gate, the ledger, the policy or the directory.
- **FR-005** (US1) The adapters' results must be compared as [agreement between the adapters](#agreement-between-the-adapters) states. Each case must also be checked against the table itself, so that two adapters that are wrong alike do not pass.
- **FR-006** (US2) Under a grant for the code alone, a caller must receive what [the code-only case](#what-a-caller-with-a-grant-for-the-code-alone-sees) states and nothing more, on a direct read, a list, a search, every page, a wait and a push.
- **FR-007** (US2) No byte that an adapter sends may hold hidden content, a part of it, or a value derived from it, also in refusals, faults, notices and log messages sent to the caller. Beside the permitted data, no reply may carry a receipt member, reason, charge, count, timestamp, duration or sequence number.
- **FR-008** (US2) The fixtures must contain [paired mailboxes](#terms) with equal allowed facts and codes and different hidden content and numbers of hidden messages, and a distinct marker in every hidden value. Their message IDs must show no sequence.
- **FR-009** (US2) The server must serve as a code only a value of the stated form, and must make a message without such a code indistinguishable to a code reader from a message that does not exist: an uncharged refusal on a direct read, absent from a list, and not offered to a wait.
- **FR-010** (US3) The server must name a mailbox from a request by [the identity rule](#the-identity-of-a-mailbox) alone, in the core and so for both adapters. Every refused spelling must open no message, charge nothing and be recorded without the request's text. The directory must refuse an ambiguous configuration, and an entry outside the accepted forms, when it is loaded.
- **FR-011** (US3) No grant, pattern or policy may be changed, folded or normalized by the fixture.
- **FR-012** (US4) The fixture must supply both facts from its own state, each with its producer, the resource it is about, the time it was read and the definition's digest. The table must show the outcomes of a missing, unknown, unverified, stale, wrong-producer and other-message fact on a direct read, in a list and in a wait.
- **FR-013** (US4) Nothing in a request may become a fact, a caller or a tenant, and a request that states one must be refused.
- **FR-014** (US5) The table must cover, during a wait and between two pushes, an event decided anew with its own receipt and charge, a revocation before the event, during its observation and during its use, a passed window, a used-up call limit, a fact fault and a withheld permit, as [waits and pushes](#waits-and-pushes) states.
- **FR-015** (US5) The caller must be told that a wait ended only at the time and in the words that [waits and pushes](#waits-and-pushes) states. A refused or withheld event must cause no byte to the caller and no change of when a later notice comes.
- **FR-016** (US5) Order in tests must come from the controlled clocks of the wait gate, from hooks at the observation, the commit and the use, and from observed state. No test may rest on a sleep or a short time limit.
- **FR-017** (US6) The table and its fixtures must follow [the case table](#the-case-table): one versioned open format, readable without Rust and without a private key, with the exact and relational members stated. A check must fail when a published file changes without a new version.
- **FR-018** (US6) The suite must fail when any step of any case is not run on either adapter, when an adapter reports an operation as unsupported, and when a case that the pages name is absent. The runner must reach an adapter only through one small seam, so that another adapter can be checked by the same comparisons.
- **FR-019** (US6) The page about the suite must state the profile, the identity rule, the code-only case, the waits, the case format, what a server under test must supply, its duties, and [the limits](#limits-that-the-documents-must-state). It must say that the suite checks a server that decides with Handfest and that no binding for another language exists.
- **FR-020** (US7) One page must map each acceptance criterion and completion criterion of swarmail 446, 447, 448 and 457 to case IDs or say that it is not covered, mark partial coverage and what is missing, list the checks that only a Swarmail build can answer apart, quote sparsely and name the state and date in which the issues were read.
- **FR-021** (US7) No tracked file may say or imply that Swarmail supports, implements, has agreed or passes any part of this. A delivery record must list, for each acceptance criterion, what ran here, apart from assumptions, from what stays unverified and from outstanding operator decisions.
- **FR-022** (US7) The plan must list in one table every document sentence and source comment that this story makes false, found by a search of all guides, references, architecture pages and source comments, and each must be restated. In files that other stories also change, this story must add new entries beside existing ones, and the plan must name each such place in a recheck list for HF-210 and HF-103.

## Success criteria

Every criterion is shown by a deterministic test or a reproducible check that fails when its guard is removed on a disposable copy.

- **SC-001** (US1) Every case runs on both adapters and matches the table. For each case the two ledgers hold equal receipt bytes and reasons, and the replies are equal once taken out of their framing. Changing one adapter so that it drops, adds or alters a member, or refuses or answers a request by itself, fails the suite.
- **SC-002** (US1) The three parts and the four denials of FR-003 give the stated reason, code and charges beside their permitted controls. A check fails when an adapter's source can name a gate, ledger, policy, directory or message store.
- **SC-003** (US2) On the paired mailboxes, every reply of every read, list, search, page, wait and push is byte for byte equal, and no hidden marker, whole or in part, occurs in any reply, decoded cursors included, or in the ledger file. Letting the fixture offer, search, order or serve one hidden value makes the check fail.
- **SC-004** (US2) A code reader gets one reply and one uncharged record for an unknown message and for a message without a code. A link and a stretch of text stored as codes are served on no path. Codes of 4 and 12 characters are served, and of 3 and 13 are not.
- **SC-005** (US3) Each accepted spelling of one mailbox gives the same request, receipt members and reply. Each refused form of rule 3, an alias, an unknown address and another tenant's address open no message and charge nothing, on both adapters. Each ambiguous directory, and one with an entry outside the accepted forms, is refused at loading. A grant that writes an address permits nothing.
- **SC-006** (US4) Each of the six fact faults gives its own recorded code on a direct read, leaves the row out of a list with its cause in the operator's record, and shows nothing on a wait that then serves a later good event. A fact 29 seconds old is accepted, and one 30 seconds old is refused as stale. A request that claims a passing result, another actor or another tenant changes no outcome.
- **SC-007** (US5) Each row of the table of waits and pushes is produced on both adapters with its record, charge, reply and registration state. The revocation age is shown at exactly one second and just over it with a controlled clock. With a used-up limit, and with a revocation and with a passed window, a run with further matching events and a run without them give equal bytes to the caller at the same steps, and no notice comes before the lifetime has passed.
- **SC-008** (US6) Removing one step from one adapter's run, marking one operation unsupported, deleting a case that a page names, changing a fixture without a version and adding an unknown member to the table each fail the suite.
- **SC-009** (US6) A check reads the published files without the Rust types of the fixture and verifies that every grant and revocation verifies with its stated public key, that every name a case uses is defined and that the pages state each required item of FR-019.
- **SC-010** (US7) A reproducible document check fails when a criterion has neither cases nor the words that it is not covered, when a named case does not exist, when a required statement of the pages or of the delivery record is removed, when a sentence of the plan's table is restored, and when the mapping page no longer says that Swarmail supports and passes none of this.
- **SC-011** (US7) Format, lint and tests pass for default and all features. Coverage counts only code that this story adds or changes, with a written reason for anything unreached. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. No library source changes except comments that the story makes false, the lock file gains no dependency, and no test opens a socket.
- **SC-012** (US7) Disposable copies use their own `CARGO_TARGET_DIR` outside this checkout's target directory and are deleted. A failure of a test outside the story is recorded with its output and owner. Every medium or higher finding is resolved.

## Integration rechecks

Each row is checked on the tree that holds both changes, whichever merges first. No code of another story is copied. The plan names the files and places.

| Story | Recheck |
| --- | --- |
| HF-210 | Both stories add entries to the status page, the guide index, the architecture page, the security model, the embedding guide or the domain profile guide: keep both. `mail.access.v1` has no draft or send action. One that HF-210 adds takes a definition of its own or a new revision, never an edit of this one. The mapping row for exact drafts may gain a reference. |
| HF-103 | It owns tests that fail under load, `hf903_http_tests` among them. Recheck this story's tests under its changes, and the same document places. |
| HF-204, HF-207 | Both are in review. Recheck quoted wording and interfaces on the landed text. |

## Stale documents

The [product brief](../../docs/product-brief.md) is refreshed once before the release rehearsal and is not edited by this story. These of its statements go stale: the v0.2 milestone row, the HF-209 row, the open question on the contract of an embedded resource server and the "Swarmail pilot" row of the external checks ("None yet. HF-209 proposes the fixtures"). The milestone row speaks of the expected denial reason that both fixtures return; here the reason is returned to the operator's record and not to the caller. The [P-256 review packet](../../docs/reference/p256-review-packet.md) is left alone as well; design names any row of it that lists a file this story edits.

## Clarifications

Answers to the commission's design questions. Where more than one answer is defensible, the safer one is taken and the other recorded. These are planning choices and not operator approvals. None needs a ledger schema change, a new receipt field or a change of evidence bytes.

**1. Which profile, and how does it relate to the existing ones?** A new `mail.access.v1` as in [the mail profile](#the-mail-profile), with a new name and digest. None of the three existing mail definitions fits. `mailbox.read.v1` has no search action and states no authentication fact. `mailbox.list.v1` orders by date under `mail.date.read`, so a code reader must also be allowed to read when messages arrived and receives that time inside every cursor; it has no authentication fact either. `mail.delivery.v1`, the mail fixture of HF-201, has one send action on a mailbox and reads no message, and HF-201's other fixture is about object storage. All stay unedited. The two facts are those that issue 20's example grant names, each with its own producer, so that a wrong producer is a real case. A preview is part of the body, because it is cut from it. A list's order needs a field that an action reads, and Handfest refuses the list action for that, so `mail.ref.read` reads an opaque reference. The list is then in no order of arrival; an agent that waits for a code uses a wait. Alternatives: order by date, newest first, which is what mail users expect and shows arrival times; order by the code field itself, after which a reader of headers alone could not list; or one list gate for each field, each with its own order, which needs no extra action and adds two gates and their handles. Sources: [list description](../../crates/handfest-core/src/gate/list/description.rs), [cursor](../../crates/handfest-core/src/gate/list/cursor.rs), [list definition](../../crates/handfest-pep/examples/list_server/mailbox-list-v1.json), [read definition](../../crates/handfest-pep/examples/resource_server/mailbox-read-v1.json), [domain profiles](../../docs/guides/domain-profiles.md), [HF-201 mail fixture](../../docs/examples/domain-profiles/mail-v1.json).

**2. What does a code reader see, and how is absence shown?** As in [the code-only case](#what-a-caller-with-a-grant-for-the-code-alone-sees). Absence is shown in two ways. Every hidden value holds its own marker, and every byte to the caller and the ledger file is searched for it. That finds a copy and not a derived value, so paired mailboxes must also give equal bytes, and each reply must equal an exact expected form, which leaves no room for a further member, header, log line or timing statement. None of this covers response time. A caller gets one fixed refusal for every cause, because a cause such as a failed condition would tell that a message exists. Alternative: return the recorded reason, or those reasons that are judged before the message is opened, as the shipped proxies return reasons. It helps an agent ask for the right grant. A message without a code is treated as absent for a code reader, so that no call is charged for it. Alternative: the earlier example's "no such part" after a charged permit, which tells the reader that the message exists and has no code.

**3. How is a mailbox named?** As in [the identity rule](#the-identity-of-a-mailbox). The identity is the server's mailbox ID and not the address, so that an address which is later given to another mailbox takes no earlier grant with it, and no address enters a receipt. The cost: a signer must know which ID is which mailbox, so IDs are readable names that the operator chooses. Only the domain's case is folded, because the domain name system ignores it. Local parts are case-sensitive in the mail standard, so folding them would be a guess. Alternatives: name the resource by the canonical address, as issue 20's example does, which a signer reads more easily and which passes old grants to whoever holds the address next; fold the local part for a server whose mail delivery ignores its case; resolve an alias with one target to the mailbox it reaches, which is safe for the decision and gives a second spelling; or cut a subaddress, which assumes how mail is delivered. The grant is never normalized, because a signature covers its exact text.

**4. What are the two adapters?** Both work in memory on wire text and open no socket. The REST adapter takes a method, a path with its query and an optional body and returns a status and a body; a subscription writes frames to the caller's stream. The MCP adapter takes one JSON-RPC message for a tool call and returns its result; a push is a notification. Each alone parses and frames. The core alone holds the identity rule, the closed operations, the gates, the store, the choice of events, the closed replies and the notices of ended waits. That neither adapter decides is shown by what it can reach, by equal operations handed to the core, by equal receipts and by checking each against the exact expected bytes. `handfest-mcp` and `handfest-http` cannot be used: they have no profile definitions and refuse a profiled grant with `profile_context_required`, and they forward calls to an upstream server, with no projection of fields, list of rows or wait. Giving them these would be a product change. Alternative transport: loopback sockets, which exercise connections and buffering, where no decision is made, and add parsing code and timing to every test. Sources: [domain profiles](../../docs/guides/domain-profiles.md#1-where-profiles-work), [resource example](../../crates/handfest-pep/examples/resource_server/main.rs).

**5. What is the case format?** As in [the case table](#the-case-table). Operations are stated apart from REST and MCP, so that a server with its own routes and tool names can use them. Grants and revocations are shipped signed, so that a server needs no key of the suite. Times are exact because a server must supply a controlled clock: expiry and freshness cannot be checked without one. A server in another language reads the table and writes its own runner; the repository's runner proves the table on the two local adapters. Alternative: a checker that reads what such a server observed from a file and judges it, which is a second format and a tool to maintain.

**6. Who vouches for which fact?** The server for both, each under the producer of the profile, read from its own state for the message at hand. It also vouches for the caller's key and tenant and for the mailbox ID, which are not facts of the profile. A fact that is missing, unknown, unverified, too old, of another producer or about another message refuses a direct read with its own code, leaves a row out of a list and withholds an event. Handfest cannot check that the named producer supplied the value or that the value is true.

**7. How do waits and pushes end?** As in [waits and pushes](#waits-and-pushes). HF-208's rules are used unchanged. Two choices are this story's. A message without the registered field is not offered to the gate, so that hidden mail spends no calls and leaves no receipt; alternative: offer it and let the use find nothing, which charges a call that the caller cannot explain. And every notice of an ended wait is held back until the registration's lifetime has passed. An ending that an event found, told sooner than one that nothing found, shows that a message arrived. Alternative: tell an ending at the tick whose check found it, and hold back only those that an event found. That wakes a revoked idle caller at once, which is what the wait gate's duty to wake callers is for, and it shows an arrival whenever an event comes between a revocation, or a used-up limit, and the tick. The wait gate is unchanged: it reports each ending to the server at once, and the server chooses when to speak.

**8. How is agreement judged?** As in [agreement between the adapters](#agreement-between-the-adapters). Only framing may differ, because it is how a transport states the same operation and reply and carries no decision; the exact expected bytes of each framing keep anything else out of it. Equal receipt bytes are possible because both runs have equal keys, clocks, blinding values and ledger history. The moment of revocation is compared as a position in the case's steps and not as an elapsed time.

**9. What does the mapping claim?** As in [the intended mapping](#intended-mapping-to-the-swarmail-criteria). "Partly" means that the behavior is shown on the synthetic fixture and not on Swarmail. No row is marked covered without qualification.

**10. Where does the code live?** In a new example of `handfest-pep`, beside the resource, list and wait examples, with its definition, fixtures and table, and its tests in that crate. The pages live under `docs/reference`. No new crate, dependency or public library interface is needed: the three gates, their seams and `record_denial` of the ledger suffice. A request refused before a gate is recorded through that public call with fixed words, as HF-211's adapter does. Alternatives: a crate or library module for conformance, which would publish an interface that no server uses yet; or files under `handfest-mcp` and `handfest-http`, which do not enforce these grants. Sources: [run broker specification](../084-hf-211/spec.md), [ledger](../../crates/handfest-ledger/src/sqlite.rs).

The four questions below came from the clarification check of the draft.

**11. Whose key may grant on which mailbox?** Each mailbox's owner, for that mailbox alone, as in [who may grant on a mailbox](#the-identity-of-a-mailbox). A grant shows who signed it and not that the signer owns the resource, and swarmail 448 asks for mailbox-root binding. One rule over `mailbox/*` with one owner would refuse a foreign root and would not show that binding. Alternative: one owner for all mailboxes, as the single-mailbox example has, for a server where one organization owns every mailbox. Sources: [trust policy](../../docs/reference/trust-policy.md), [resource example](../../crates/handfest-pep/examples/resource_server/server.rs), the local copy of swarmail 448.

**12. Can the revocation steps run without a private key?** Only with signed revocations among the fixtures: the ledger authenticates every stored revocation, so a server cannot make one up. Alternative: publish disposable private keys, which invites their reuse. Sources: [wait example](../../crates/handfest-pep/examples/wait_server/server.rs), [embedding guide](../../docs/guides/embedding-facts.md#your-duties-to-the-gate).

**13. Can the directory or an ID bring a second spelling back?** Not under rules 5 and 6. A directory entry with an upper-case domain letter would be a second form of an address that no request reaches, and a `/` in an ID would let a pattern for one mailbox or folder cover another. Both are refused. Alternative: lower the directory's domains at loading, which repairs configuration instead of refusing it. Source: design question 3 of the commission.

**14. What does a caller get when a wait is not opened?** The fixed refusal. The wait gate records a refusal of the grants at registration, and records nothing when it declines for its own numbers, clocks or revocation source; the fixture adds no record of its own. A ledger failure is the server fault of the last row of [the failure cases](#failure-cases). Source: [wait gate](../../crates/handfest-pep/src/wait/mod.rs).

**Is one outcome asked for?** Yes. The profile, fixtures, adapters, table and pages serve one check of one server's disclosure, and none is useful alone. No scope split is needed.

**What was checked, and from which sources?**

| Subject | Finding | Source |
| --- | --- | --- |
| Gates | All three decide on one definition and policy and can share one ledger file, each with its own handle | [embedding guide](../../docs/guides/embedding-facts.md#9-enforce-on-your-own-resource) |
| List disclosure | No total; a page holds only asked fields of visible rows; the order field must be allowed; a cursor is readable and protected against change | [embedding guide](../../docs/guides/embedding-facts.md#11-list-and-search-your-own-resources), [cursor](../../crates/handfest-core/src/gate/list/cursor.rs) |
| Waits | An exhausted call limit is found at a delivery and not by a check; an ending is returned to the server, which tells its callers | [embedding guide](../../docs/guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects), [HF-208](../081-hf-208/spec.md) |
| Facts | Each observation names producer, resource, read time, age and definition; the refusal codes of US4 exist | [profile refusal codes](../../docs/reference/decision-receipts.md#closed-refusal-code-table) |
| Unmerged work | HF-210 and HF-103 have no ref. HF-204 and HF-207 are in this base | the commission |
| Actor and authority | The caller is the server's own authentication and never the request; authority is a verified chain under the owner rules of question 11 | [embedding guide](../../docs/guides/embedding-facts.md#your-duties-to-the-gate) |
| Normal and refusal paths | A part that is not allowed is refused before the message is opened; a message that cannot be opened is an uncharged refusal, which serves the missing code | [resource gate](../../crates/handfest-pep/src/resource.rs) |
| Disclosure through a list | A row whose asked field cannot be read is left out; a cursor holds only the last returned row's order value and ID | [row judgment](../../crates/handfest-core/src/gate/list/row.rs), [cursor](../../crates/handfest-core/src/gate/list/cursor.rs) |
| Fact faults | Each of the six has its own refusal code and can be supplied by a server's fact source | [observations](../../crates/handfest-core/src/profile/observation.rs), [refusal codes](../../docs/reference/decision-receipts.md#closed-refusal-code-table) |
| Boundaries and concurrency | A revocation age of exactly one second is accepted and a longer one is not; a wait gate serves one call at a time and holds no ledger lock while the server's code runs | [wait clocks](../../crates/handfest-pep/src/wait/time.rs), [embedding guide](../../docs/guides/embedding-facts.md#how-soon-a-revocation-counts) |
| Compatibility and prerequisites | HF-204 and HF-208 are in this base; no existing definition, receipt or ledger layout changes; the example's crate already depends on a JSON reader | [crate manifest](../../crates/handfest-pep/Cargo.toml) |
| Measurable success | Each FR is covered by SC-001 to SC-012, each with a check that fails when its guard is removed | [success criteria](#success-criteria) |

Not read or not run in this phase: issue 59, and issue 20 and the Swarmail issues on their hosts, for lack of network access, so the commission's copy of issue 20 and of the four Swarmail issues is what this rests on; and no Cargo build or test. No question is left open for the operator.

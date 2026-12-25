# HF-209 data model · Fixtures, identity, table and state

[Plan](plan.md) · [Interfaces](contracts/README.md)

Everything here is proposed and synthetic. Paths starting `suite/` are under `crates/handfest-pep/examples/mail_conformance/`.

## The definition

`suite/mail-access-v1.json`, `handfest.domain-profile/v1`, ID `mail.access.v1`.

| Member | Content |
| --- | --- |
| Actions on `message` | `mail.code.read` "Read the one-time code that one stored message carries, and nothing else of it." · `mail.headers.read` "Read the header lines of one stored message: sender, recipient, subject and date." · `mail.body.read` "Read the text of one stored message and any preview cut from that text." · `mail.ref.read` "Read the opaque reference of one stored message, which says nothing about it. A list is in the order of these references." |
| Action on `folder` | `mail.message.search` "List or search the messages of one folder. It shows of a message only what the read actions of the grant allow." |
| `folder` | "One folder of one mailbox: mailbox/<mailbox ID>/<folder>. The mailbox ID is the server's own name of the mailbox and not an address." Scope `mailbox/*` |
| `message` | "One stored message: mailbox/<mailbox ID>/<folder>/<message ID>." Scope `mailbox/*` |
| `message.from.domain` | `str`, producers `mail.store`, `max_age_seconds` 30. "Domain of the sender address that the mail store recorded for the message." |
| `message.auth.dmarc` | `str`, producers `mail.authenticator`, `max_age_seconds` 30. "Result of the DMARC check that the server recorded when the message arrived." |

The opaque reference is the message ID itself: the field `ref` returns it, and the list orders by it. No second identifier exists.

## The directory and the identity rule

`suite/mailboxes.json` has `mailboxes` (`id`, `tenant`, `address`), `aliases` (`address`, `target`), `folders`, `worlds` (name to messages, [below](#messages-markers-and-hidden-values)) and `refused_directories`. **The resolver never reads `aliases`;** they are there so that following one can fail a test.

| Value | Accepted form |
| --- | --- |
| Address | `local@domain`, ASCII only. Local part 1 to 64 of `a-z 0-9 . _ -`, no leading, trailing or double dot. Domain at least two labels of `A-Z a-z 0-9` and inner `-`, each 1 to 63, 253 in all |
| Mailbox ID, message ID | 1 to 64 of `a-z 0-9 -` |
| Folder | 1 to 32 of `a-z 0-9 -` |

Resolving lowers the ASCII letters of the domain and looks the whole address up among the mailboxes of the caller's tenant. Loading refuses a repeated address or ID across all tenants, an address outside the form or with an upper-case domain letter, and an ID outside its form; among the refused directories are a mailbox ID with `/` and one with `*`. A folder and a message ID come from a request and are checked by the same module, which the identity unit test calls with `/` and `*` among the refused forms. The directory holds `m-alpha` (`acme`, `pilot@example.org`), `m-bravo` (`acme`, `second@example.net`), a mailbox of tenant `beta`, and one with an `xn--` label.

## Messages, markers and hidden values

A message, in a world or in an `arrive` step, has `id`, `folder` (in a world), `sender_name`, `sender`, `recipient_name`, `subject`, `date`, `body`, optional `code` and `dmarc`. Its recipient address is the mailbox's own. The served values are fixed, so that a server in another language can give the same bytes:

| Part | Value |
| --- | --- |
| `headers` | `From: <sender_name> <<sender>>`, `To: <recipient_name> <<recipient>>`, `Subject: <subject>` and `Date: <date>`, joined by one line feed, the inner `<` `>` written as they stand |
| `body` | `body` |
| `preview` | the first 32 characters of `body` |
| `code` | `code`, where it has the accepted form |
| `ref` | `id` |

The sender domain fact is what follows the first `@` in `sender`, and empty where there is none.

**Every message of every world and every `arrive` step carries markers**, not those of the paired worlds alone. `sender_name`, the local part of `sender` (in lower case), `recipient_name`, `subject`, `date`, `body` and `code` each hold their own marker: `QZ` and ten random letters and digits, fixed in the file. A code is a marker cut or lengthened to its length, so a code of 3, 4, 12 or 13 characters starts with `QZ` too, and the refused link and stretch of text hold one. One arriving message has a code of ten digits without `QZ`, which is its own marker. A value is a fixed text, the same in every message, and then its marker; `body` starts with its marker, so its preview holds it. No value of a fixture message holds a value of another part. Two values hold no marker, because they are the test: a `sender` that is only `example.org`, the domain of the condition, and an empty `body`.

The search takes every window of six bytes of a marker, or the whole marker where it is shorter or of digits alone. No searched window of one value occurs in a different value, which the publication test checks. A message ID has at least 8 characters and is searched whole.

**What is hidden is stated in the table, not computed by the server.** A session states `sees`: one mailbox ID and a set of `code`, `headers` and `body`, or nothing. A case states `unseen`: the message IDs of which its sessions may see nothing, such as one that a condition or a fact fault excludes, one that arrives after the authority ended and one that a code reader cannot read. For a reply, push or notice to a session, everything is hidden except the values of the parts in `sees` of the messages of that mailbox that `unseen` does not name; a code outside the accepted form is hidden from all. The ID of a message in `unseen`, or of another mailbox than the one in `sees`, is hidden too; for a session that sees nothing, every ID is. No byte to the caller, a hex-decoded cursor included, may hold a hidden marker or ID. No file in the ledger's directory may hold any marker at all, seen or not. A positive control requires the same search to find the marker of a served code.

## Grants, policy and keys

`suite/keys.json` maps a name to a public key ID. `suite/grants.json` maps a name to a signed mandate envelope, and `suite/revocations.json` to a signed revocation. `suite/policy.json` is the trust policy, `tenancy` `multi`, with two rules for each `acme` mailbox and no rule across mailboxes: `folder`, `mailbox/<ID>/*`, `mail.message.search`; and `message`, `mailbox/<ID>/*`, the four read actions. Each names that mailbox's owner alone.

| Group | Chains |
| --- | --- |
| Roots | `alpha-root` by owner A and `bravo-root` by owner B, each `ALLOW mail.*` on its mailbox's folders and messages, one hop, to an assistant |
| Parts | children of `alpha-root` for code, for headers and for body; code with `mail.message.search` and `mail.ref.read` on the inbox; headers and body with the same two |
| Conditions | a child and a list child for codes, for headers and for bodies, each with `WHERE message.from.domain == "example.org" AND message.auth.dmarc == "pass"` |
| Denials | a root by a key that owns nothing; a root by owner B over `m-alpha`; a narrow root with a child that widens it, one that widens it to lists, and the same child without the widening; a grant that writes `mailbox/pilot@example.org/*`; one that writes `mailbox/M-ALPHA/*` |
| Ends | a child whose proof window ends 30 seconds after the start, and a list child with the same window; a child with `LIMIT 1 call`, and a list child with the same limit; one with `LIMIT 2 calls`; a revocation of `alpha-root` in effect at the start, and one of it in effect 30 seconds later; one of `alpha-code` and one of `alpha-code-list` by the assistant, both in effect at the start |

**Every published grant and revocation verifies.** `deny.envelope` presents a published chain with a changed signature: its session names one of its grants in `damaged`, and the server under test replaces the last character of that envelope's `signature_hex` by `0`, or by `1` where it is `0`, before it takes the grant as presented. The control session presents the same chain unchanged. The loader and the publication test need no exception.

## State and constraints

**Persisted:** only the gates' SQLite ledger, unchanged in layout, in a temporary directory, one for each run. The published files are read and never written by a run.

**Transient, in the server:**

| State | Members | Rules |
| --- | --- | --- |
| Messages | by resource ID: sender, recipient, subject, date, body, stored code, DMARC result | Immutable once arrived, so a view is one version. An ID is never used again. A message with an ID outside the form, or for a folder that the server does not have, is not stored |
| Code | derived | Served only if 4 to 12 ASCII letters and digits, else no code |
| Fact faults | resource ID, field, one of `missing`, `unknown`, `unverified`, `producer`, `other-message`, or a read time `{"read_seconds_ago":N}` | Set and cleared by steps, also before the message arrives. A read 30 seconds ago is the sixth fault, `stale`; one 29 seconds ago is the accepted control |
| Registrations | handle, wait gate ID, caller, mailbox, folder, part, `wait` or `subscribe`, both clocks as read when it opened, ended | Removed when a wait is used or its notice is sent. The order of handles is the order of offering and of notices |
| Operator's notes | left-out rows with `RowCause`, opened messages, endings with cause, ledger faults | Never reach an adapter |

In the runner, which stands for the connection layer, the request ID of each waiting handle is kept, because the adapters keep nothing.

**The transitions of a registration.** Not opened: `Refused`, or `Unavailable` on a ledger failure, and no entry. Open: ended by a refusal at a delivery or a check, by lifetime or by a clock that went back, with no byte. Open or ended: notice at the first tick at which it is due, then removed. Open wait after a `Used` delivery: cancelled and removed.

**When a notice is due.** For each clock, take the reading at the tick less the reading at which the registration opened, and count it as zero where it is negative or cannot be computed. The notice is due when the greater of the two is at least `max_lifetime_seconds`. This is not the wait gate's own measure, which counts such a clock as over every bound and so would send the notice at the tick after a clock was set back. A clock that goes back can delay a notice and never hastens one. Where both read below the registration's readings, nothing has elapsed until one of them has passed its own reading by the lifetime. A wall clock set forward makes the notice due, as it ends the registration in the gate.

**Clock and hooks.** A shared controlled wall clock in whole seconds and a monotonic clock. Three hooks: the server calls one on each observation (the resource gate and the wait gate ask the view on every decision that opens it, with an empty field list where the grants need no fact; the list gate asks a row only where a fact is needed); a step "during commit" arms the clock so that its next monotonic reading after an observation, which is the one inside the committing transaction, is followed by the advance; the outlet is the use. The last two exist for an event alone. A direct read and a list read only the wall clock at their commit, so a step there has no such points. The runner records a revocation through a ledger handle of its own.

**Blinding and cursor key.** Both come from a counter and a constant of the run, so that two runs seal equal bytes. A real server draws them unpredictably.

## The case table

`suite/cases.json`. Every object of a published file refuses unknown and repeated members, the names in a map of keys, grants or sessions included, and a reader refuses another `version`.

| Member | Content |
| --- | --- |
| `version` | `handfest.mail-conformance/v1` |
| `profile` | `id`, `sha256` |
| `start` | `time` 1795600000 (the wall clock), `monotonic_seconds` 1000 (the monotonic clock), `max_open` 3, `max_open_per_caller` 2, `max_lifetime_seconds` 60, `max_revocation_age_seconds` 1 |
| `sessions` | name to `key`, `tenant`, `grants` (names), optional `damaged` (names among them) and `sees` |
| `cases` | `id`, `world`, optional `same_replies_as` and `unseen`, `steps` |

A step has exactly one action, an optional `during` (`point`: `observation`, `commit` or `use`; one `revoke` or `advance`, and `advance` alone at `commit`, where the ledger is locked). `observation` is allowed on a `request` and on an `arrive`. `commit` and `use` are allowed on an `arrive` alone, and a reader refuses them on any other step: only the wait gate reads the monotonic clock inside the committing transaction and delivers inside a use that the server can enter. A point that a step does not reach is reported as `NotRun` and fails the case. It also has an optional `ledger_fault` (the ledger fails for this step alone; the repository's runner overwrites the file with zeros and then restores it) and its expectations. An absent expectation means **none**, and is compared as that.

| Action | Content |
| --- | --- |
| `request` | `session`, `operation`, optional `name`, optional `tamper`, [below](#operations-and-tampers) |
| `arrive` | `mailbox`, `folder`, `message`, a [message](#messages-markers-and-hidden-values) without its `folder` |
| `tick` | none |
| `advance` | `wall_seconds`, `monotonic_nanos`; either may be negative |
| `revoke` | a revocation name |
| `fault`, `clear_fault` | a message's fact and, for `fault`, one [fault or read time](#state-and-constraints) |
| `load` | a name of `refused_directories`, with the expected refusal |

| Expectation | Content |
| --- | --- |
| `replies` | `to` (the request's name), `reply`: one of `data`, `page`, `event`, `ended`, `refused`, `bad_request`, `unavailable`. `data` and `event` state `message`, `part` and `value`; `page` states `rows`, each with `message` and the asked fields, and `next` as true or false. A page's cursor is never stated as a value |
| `records` | `verdict`, `code`, `reason`, `actor` (key name), `action`, `kind`, `resource`, `grants` (names), `time`, `charged` (grants, one call each), `evaluated` |
| `left_out`, `opened`, `endings` | row and cause; resource IDs; registration and cause |

### Operations and tampers

`operation` is an object with one member, which names it:

| Form | Members |
| --- | --- |
| `{"read":{…}}` | `address`, `folder`, `message`, `part` |
| `{"list":{…}}` | `address`, `folder`, `fields`, `limit`, optional `term` and `cursor`; `cursor` is `{"of":"<request name>"}`, the cursor of that request's page, or `{"text":"…"}`, as written |
| `{"wait":{…}}`, `{"subscribe":{…}}` | `address`, `folder`, `part` |

The reader of the table refuses `/` and `?` in an `address`, `folder` or `message`, because a path segment cannot state them. [The adapters](contracts/README.md#adapters) say what each transport does with them, and the adapter tests prove it.

`tamper` changes the wire form of the operation and nothing else. The operation's object is the REST body or the MCP `arguments`.

| Tamper | Wire form | Cases |
| --- | --- | --- |
| `{"add":{"name":N,"value":V}}` | the member N with the string V is added to the object; a REST read, which has no body, gets a body with that member alone | `wire.unknown-member` on a list and on a read; `wire.states-caller` (`caller`), `wire.states-tenant` (`tenant`), `wire.states-fact` (`message.auth.dmarc`, `pass`) |
| `{"repeat":N}` | the member N of the object is written twice with one value | `wire.repeated-member`, on a list |
| `"array"` | the object is written as an array of its values, in the order of the contracts | `wire.array-shape`, on a list |
| `"unknown_operation"` | REST replaces the last path segment by `purge`; MCP replaces the tool name by `mail_purge` | `wire.unknown-operation`, on a list and on a read |

An adapter answers each with its `bad_request`, and the core records it. A tamper that a client cannot write for its transport is `Unsupported`, which fails the run.

**Exact:** all of the above. **By relation:** each receipt's hash is recomputed from it and its previous hash is that of the receipt before; its evidence digest is present exactly where `evaluated`; a cursor is opaque and present exactly where `next` is true: the repository's runner takes it from the core's reply, its client writes it into the expected bytes, the two adapters' cursors must be equal, and a later step hands it back; a reason's `{mandate:N}`, `{revocation:N}`, `{key:N}` and `{policy}` stand for the IDs and the digest of the published files.

**The version's digest.** A test pins, for `handfest.mail-conformance/v1`, the SHA-256 over the sorted names and SHA-256 values of the seven files of `suite/`. A changed file fails it until the version and the pin change together.

### Cases

The IDs below are the planned table. The pages name them, and a missing one fails the suite.

| Group | Cases |
| --- | --- |
| Parts | `read.code`, `read.headers`, `read.body`, `read.preview`, `read.code-only`, `read.headers-only`, `read.body-only`, `read.elsewhere` |
| Denials, each with its control | `deny.root-unowned`, `deny.root-other-owner`, `deny.actor`, `deny.mailbox`, `deny.widened-child`, `deny.envelope`, `deny.revoked`, `deny.revoked-child`, `deny.revoked-later`, `deny.revoked-observation`, `deny.expired`, `deny.expired-observation`, `deny.calls`, `deny.ledger-fault`, `deny.later` |
| Codes | `code.none` (unknown message, no code, link, stretch of text, 3, 13), `code.bounds` (4, 12), `code.form` (a hyphen, a blank and a letter outside ASCII at an accepted length), `code.kinds` (digits alone with a zero first, and letters of both cases) |
| Lists | `list.code-only`, `list.headers`, `list.headers-only`, `list.body-only`, `list.other-field`, `list.needs-both`, `list.other-folder`, `list.pages`, `list.cursor-foreign`, `list.cursor-revoked`, `list.cursor-calls`, `list.cursor-expired`, `list.bounds`, `list.unknown-folder`, `list.empty-folder`, `search.code`, `search.hidden-text`, `search.other-parts` |
| Paired | `paired.reads.a`, `paired.reads.b`, `paired.lists.a`, `paired.lists.b`, `paired.waits.a`, `paired.waits.b` |
| Identity | `id.domain-case`, `id.local-case`, `id.subaddress`, `id.trailing-dot`, `id.blank`, `id.percent`, `id.literal`, `id.quoted`, `id.unicode`, `id.look-alikes`, `id.idn-ascii`, `id.alias`, `id.second-mailbox`, `id.unknown`, `id.unknown-names`, `id.form-first`, `id.near`, `id.lengths`, `id.form`, `id.other-tenant`, `id.names`, `id.grant-address`, `id.grant-other-id`, `id.directory` |
| Facts | `fact.F.read`, `fact.F.list`, `fact.F.wait` for each `F` of `missing`, `unknown`, `unverified`, `stale`, `producer`, `other-message`, `condition`; `fact.F.push`, `fact.F.wait-parts` and `fact.F.push-parts` for each fault; `fact.condition.parts`; `fact.condition.preview-event`; `fact.condition.wait-parts`; `fact.fresh` (`read_seconds_ago` 29); `fact.sender-domain` (a subdomain, a second at sign, a longer name with the same ending, a capital letter, a dot or a blank at the end, no at sign); `fact.dmarc` (`none`, `temperror`, `bestguesspass`, `PASS`, and `pass` with a blank after it); `fact.senders.list` (all of these but `PASS` in a list, and `permerror`) |
| Wire | `wire.unknown-member`, `wire.repeated-member`, `wire.array-shape`, `wire.unknown-operation`, `wire.states-caller`, `wire.states-tenant`, `wire.states-fact` |
| Waits | `wait.event`, `wait.parts`, `wait.beside`, `wait.no-code`, `wait.refused`, `wait.not-opened`, `wait.clock-back`, `wait.monotonic-back`, `wait.other-part`, `wait.unknown-folder`, `push.unknown-folder`, `wait.place-freed`, `push.places-freed`, `wait.end-found-late`, `wait.ledger-fault`, `push.ledger-fault`, `push.two`, `push.headers`, `push.body`, `push.preview`, `push.parts`, `push.other-folder`, `push.expired`, `push.expired-observation`, `push.expired-in-use`, `push.lapsed-in-use`, `push.clock-back-in-use`, `push.withheld-beside`, `push.calls`, `revoke.before-event`, `revoke.observation`, `revoke.observation-read`, `revoke.observation-list`, `revoke.use`, `revoke.later`, `age.at-limit`, `age.over`, `age.over-wall`, `wait.withheld`, `idle.revoked`, `idle.revoked-child`, `idle.revoked-beside`, `idle.revoked-later`, `idle.expired`, `notice.lapse`, `notice.beside`, `notice.arrivals`, `notice.after-withheld`, `notice.after-ledger-fault`, `notice.after-fact`, `notice.ledger-fault`, `notice.late`, `notice.late-lapse`, `notice.calls.quiet`, `notice.calls.busy`, `notice.revoked.quiet`, `notice.revoked.busy`, `notice.expired.quiet`, `notice.expired.busy`, `notice.calls.wait-quiet`, `notice.calls.wait-busy`, `notice.revoked.wait-quiet`, `notice.revoked.wait-busy`, `notice.expired.wait-quiet`, `notice.expired.wait-busy`, `notice.clock-back`, `notice.clock-back-late`, `notice.monotonic-back` |

`revoke.use` opens two subscriptions for one folder and lets one message arrive: the revocation is recorded during the first use, so that the first push is shown and the second delivery is refused with its own record. A further message then finds the first subscription refused too.

The clock cases show [when a notice is due](#state-and-constraints). Each of the two in the table opens a subscription and expects, at the tick after the clock is set back, the ending `ClockWentBack` with no record and no reply.

| Case | Set back | Then | Notice |
| --- | --- | --- | --- |
| `notice.clock-back` | `wall_seconds` -120 and `monotonic_nanos` -1,000,000,000 | the monotonic clock alone advances, first to 59 seconds past its reading at registration, then to 60 | none at the tick of the ending or at 59; at 60 |
| `notice.monotonic-back` | `monotonic_nanos` -1,000,000,000 | the wall clock alone advances, first by 59 seconds, then by 1 | none at the tick of the ending or at 59; at 60 |

`notice.clock-back-late` has a wait and a subscription. The wall clock goes back by one second and mail arrives before the next tick. That arrival finds both endings and gives nothing to the caller. The notices come when the monotonic clock has advanced by 60 seconds.

`id.names` sends, in folders and message IDs, the refused forms that both transports can state. A read takes each of the message IDs: one with an upper-case letter, one with a blank, `*`, `a%2Fb` and 65 characters. A read, a list, a wait and a subscription take each of the folders: `Inbox`, `in box`, `inbox*`, `in%62ox` and 33 characters. Each gives `bad_request`, one record with the fixed words, no charge and no opened message.

The sessions of the paired cases hold code-only grants. `paired.*.b` has more hidden messages, and other bodies, subjects, sender and recipient names, local parts of senders, dates and hidden codes; the facts and the served codes are equal. So that an order by a hidden value shows, both worlds show at least two rows, and among them the markers of each hidden part sort in the order of the references in `.a` and in the reverse order in `.b`. `paired.lists` asks for references alone, which is refused before the gate, and searches for a body marker of a message of world `a`. It names `.a` in `same_replies_as`, and a `busy` case names its `quiet` twin. **Twins have the same number of steps and must give equal bytes at each step;** where one side has a further arrival, the other has a tick.

## The mapping

| Criterion | Cases here | What the page says is missing |
| --- | --- | --- |
| #446 completion: consistent REST and MCP, auditable | `read.*`, `deny.*`, `wait.*`, and every case run on both | Partly: two in-memory adapters over one synthetic server |
| #446: released Swarmail fixture | none | Not covered |
| #447 first: identity, producers, code-only, wait registration, unknown evidence | `id.*`, `fact.*`, `read.code-only`, `wait.*` | Partly: stated and shown on the fixture |
| #447 first: inputs that identify an exact draft | none | Not covered (HF-210) |
| #447 second: test-key read through a facade over Swarmail | none | Not covered |
| #448 first: code only; wrong root, actor, mailbox, widened child | `read.code-only`, `deny.*` | Partly: on the fixture |
| #448 second: nothing after revocation, within the bound | `revoke.*`, `age.*`, `idle.revoked` | Partly: the wait gate's bound, in memory |
| #448 second: every agent entry point crosses the gate | none | Not covered |
| #457 first: paired mailboxes | `paired.*` | Partly: no total exists to compare |
| #457 second: reauthorize at delivery, record every disclosure | `push.*`, `wait.*`, `list.*` | Partly: no resume across a restart, one receipt for a page, none shows delivery |
| #457 second: only bounded lookups | `list.bounds`, `list.pages` | Partly: the list gate's bounds |

The page writes every case ID out, with no pattern. The list of downstream checks on the page is the one in the [specification](spec.md#intended-mapping-to-the-swarmail-criteria).

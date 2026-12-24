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

`suite/mailboxes.json` has `mailboxes` (`id`, `tenant`, `address`), `aliases` (`address`, `target`), `folders`, `worlds` and `refused_directories`. **The resolver never reads `aliases`;** they are there so that following one can fail a test.

| Value | Accepted form |
| --- | --- |
| Address | `local@domain`, ASCII only. Local part 1 to 64 of `a-z 0-9 . _ -`, no leading, trailing or double dot. Domain at least two labels of `A-Z a-z 0-9` and inner `-`, each 1 to 63, 253 in all |
| Mailbox ID, message ID | 1 to 64 of `a-z 0-9 -` |
| Folder | 1 to 32 of `a-z 0-9 -` |

Resolving lowers the ASCII letters of the domain and looks the whole address up among the mailboxes of the caller's tenant. Loading refuses a repeated address or ID across all tenants, an address outside the form or with an upper-case domain letter, and an ID outside its form. The directory holds `m-alpha` (`acme`, `pilot@example.org`), `m-bravo` (`acme`, `second@example.net`), a mailbox of tenant `beta`, and one with an `xn--` label.

## Grants, policy and keys

`suite/keys.json` maps a name to a public key ID. `suite/grants.json` maps a name to a signed mandate envelope, and `suite/revocations.json` to a signed revocation. `suite/policy.json` is the trust policy, `tenancy` `multi`, with two rules for each `acme` mailbox and no rule across mailboxes: `folder`, `mailbox/<ID>/*`, `mail.message.search`; and `message`, `mailbox/<ID>/*`, the four read actions. Each names that mailbox's owner alone.

| Group | Chains |
| --- | --- |
| Roots | `alpha-root` by owner A and `bravo-root` by owner B, each `ALLOW mail.*` on its mailbox's folders and messages, one hop, to an assistant |
| Parts | children of `alpha-root` for code, for headers and for body; code with `mail.message.search` and `mail.ref.read` on the inbox; headers with the same two |
| Conditions | a code child and a code-list child with `WHERE message.from.domain == "example.org" AND message.auth.dmarc == "pass"` |
| Denials | a root by a key that owns nothing; a root by owner B over `m-alpha`; a narrow root with a child that widens it and the same child without the widening; an envelope with a changed signature; a grant that writes `mailbox/pilot@example.org/*`; one that writes `mailbox/M-ALPHA/*` |
| Ends | a child whose proof window ends 30 seconds after the start; a child with `LIMIT 1 call`; one with `LIMIT 2 calls`; a revocation of `alpha-root` in effect at the start, and one of it in effect 30 seconds later |

## State and constraints

**Persisted:** only the gates' SQLite ledger, unchanged in layout, in a temporary directory, one for each run. The published files are read and never written by a run.

**Transient, in the server:**

| State | Members | Rules |
| --- | --- | --- |
| Messages | by resource ID: sender, recipient, subject, date, body, stored code, DMARC result | Immutable once arrived, so a view is one version. An ID is never used again |
| Code | derived | Served only if 4 to 12 ASCII letters and digits, else no code |
| Fact faults | resource ID, field, one of `missing`, `unknown`, `unverified`, `stale` (read 30 seconds ago), `producer`, `other-message` | Set and cleared by steps |
| Registrations | handle, wait gate ID, caller, mailbox, folder, part, `wait` or `subscribe`, deadline on both clocks, ended | Removed when a wait is used or its notice is sent. The order of handles is the order of offering and of notices |
| Operator's notes | left-out rows with `RowCause`, opened messages, endings with cause, ledger faults | Never reach an adapter |

**The transitions of a registration.** Not opened: `Refused`, or `Unavailable` on a ledger failure, and no entry. Open: ended by a refusal at a delivery or a check, by lifetime or by a clock that went back, with no byte. Open or ended: notice at the first tick at or after the deadline, then removed. Open wait after a `Used` delivery: cancelled and removed.

**Clock and hooks.** A shared controlled wall clock in whole seconds and a monotonic clock. Three hooks: the server calls one on each observation; a step "during commit" arms the clock so that its next monotonic reading after an observation, which is the one inside the committing transaction, is followed by the advance; the outlet is the use. The runner records a revocation through a ledger handle of its own.

**Blinding and cursor key.** Both come from a counter and a constant of the run, so that two runs seal equal bytes. A real server draws them unpredictably.

## The case table

`suite/cases.json`. Every object refuses unknown members, and a reader refuses another `version`.

| Member | Content |
| --- | --- |
| `version` | `handfest.mail-conformance/v1` |
| `profile` | `id`, `sha256` |
| `start` | `time` 1795600000, `max_open` 3, `max_open_per_caller` 2, `max_lifetime_seconds` 60, `max_revocation_age_seconds` 1 |
| `sessions` | name to `key`, `tenant`, `grants` (names) |
| `cases` | `id`, `world`, optional `same_replies_as`, `steps` |

A step has exactly one action, an optional `during` (`point`: `observation`, `commit` or `use`; one `revoke` or `advance`), an optional `ledger_fault` (the ledger fails for this step alone; the repository's runner overwrites the file with zeros and then restores it) and its expectations. An absent expectation means **none**, and is compared as that.

| Action | Content |
| --- | --- |
| `request` | `session`, `operation`, optional `name`, optional `tamper` (add a member, repeat one, or write an object as an array) |
| `arrive` | `mailbox`, `folder`, `message` |
| `tick` | none |
| `advance` | `wall_seconds`, `monotonic_nanos`; either may be negative |
| `revoke` | a revocation name |
| `fault`, `clear_fault` | a message's fact and fault |
| `load` | a name of `refused_directories`, with the expected refusal |

| Expectation | Content |
| --- | --- |
| `replies` | `to` (the request's name), `reply`: one of `data`, `page`, `event`, `ended`, `refused`, `bad_request`, `unavailable`. A page's cursor is stated only as present, and a later operation hands it back by naming the request |
| `records` | `verdict`, `code`, `reason`, `actor` (key name), `action`, `kind`, `resource`, `grants` (names), `time`, `charged` (grants, one call each), `evaluated` |
| `left_out`, `opened`, `endings` | row and cause; resource IDs; registration and cause |

**Exact:** all of the above. **By relation:** each receipt's hash is recomputed from it and its previous hash is that of the receipt before; its evidence digest is present exactly where `evaluated`; a cursor is opaque; a reason's `{mandate:N}`, `{revocation:N}`, `{key:N}` and `{policy}` stand for the IDs and the digest of the published files.

**The version's digest.** A test pins, for `handfest.mail-conformance/v1`, the SHA-256 over the sorted names and SHA-256 values of the seven files of `suite/`. A changed file fails it until the version and the pin change together.

### Cases

The IDs below are the planned table. The pages name them, and a missing one fails the suite.

| Group | Cases |
| --- | --- |
| Parts | `read.code`, `read.headers`, `read.body`, `read.preview`, `read.code-only`, `read.headers-only`, `read.body-only` |
| Denials, each with its control | `deny.root-unowned`, `deny.root-other-owner`, `deny.actor`, `deny.mailbox`, `deny.widened-child`, `deny.envelope`, `deny.revoked`, `deny.expired`, `deny.calls`, `deny.ledger-fault` |
| Codes | `code.none` (unknown message, no code, link, stretch of text, 3, 13), `code.bounds` (4, 12) |
| Lists | `list.code-only`, `list.headers`, `list.other-field`, `list.pages`, `list.cursor-foreign`, `list.bounds`, `list.unknown-folder`, `search.code`, `search.hidden-text` |
| Paired | `paired.reads.a`, `paired.reads.b`, `paired.lists.a`, `paired.lists.b`, `paired.waits.a`, `paired.waits.b` |
| Identity | `id.domain-case`, `id.local-case`, `id.subaddress`, `id.trailing-dot`, `id.blank`, `id.percent`, `id.literal`, `id.quoted`, `id.unicode`, `id.idn-ascii`, `id.alias`, `id.unknown`, `id.other-tenant`, `id.names`, `id.grant-address`, `id.grant-other-id`, `id.directory` |
| Facts | `fact.F.read`, `fact.F.list`, `fact.F.wait` for each `F` of `missing`, `unknown`, `unverified`, `stale`, `producer`, `other-message`, `condition`; `fact.fresh` (29 seconds) |
| Wire | `wire.unknown-member`, `wire.repeated-member`, `wire.array-shape`, `wire.unknown-operation`, `wire.states-caller`, `wire.states-tenant`, `wire.states-fact` |
| Waits | `wait.event`, `wait.no-code`, `wait.refused`, `wait.not-opened`, `wait.ledger-fault`, `push.two`, `push.expired`, `push.calls`, `revoke.before-event`, `revoke.observation`, `revoke.use`, `revoke.later`, `age.at-limit`, `age.over`, `idle.revoked`, `idle.expired`, `notice.lapse`, `notice.calls.quiet`, `notice.calls.busy`, `notice.revoked.quiet`, `notice.revoked.busy`, `notice.expired.quiet`, `notice.expired.busy` |

`paired.*.b` has more hidden messages, and other bodies, subjects, sender names and hidden codes. Each hidden value holds a marker: `QZ` and ten random letters and digits, or a code-shaped one. It names `.a` in `same_replies_as`, and a `busy` case names its `quiet` twin. **Twins have the same number of steps and must give equal bytes at each step;** where one side has a further arrival, the other has a tick.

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

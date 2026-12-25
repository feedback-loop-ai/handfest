# Mail conformance suite and four Swarmail issues

This page maps the criteria of swarmail issues 446, 447, 448 and 457 to the cases of the [mail conformance suite](mail-conformance.md) (HF-209).

**Swarmail supports and passes none of this.** It has not agreed the profile, and no Swarmail build was run or contacted. The cases ran here on two local adapters over one synthetic server in memory. "Partly" says what those cases show about that server, and what is missing.

The issues were read on 2026-12-24 from a local copy. All four were then open. The criteria below are in short form and in our words.

| Issue | Last updated |
| --- | --- |
| #446 | 2026-12-06T17:03:57Z |
| #447 | 2026-12-06T17:03:59Z |
| #448 | 2026-12-06T17:04:00Z |
| #457 | 2026-12-06T17:04:17Z |

## Criteria

| Criterion | Coverage | Cases | Missing |
| --- | --- | --- | --- |
| #446: permitted and denied reads and waits agree on REST and MCP and can be audited | Partly | `read.code`, `read.headers`, `read.body`, `read.preview`, `read.code-only`, `read.headers-only`, `read.body-only`, `read.elsewhere`, `deny.root-unowned`, `deny.root-other-owner`, `deny.actor`, `deny.mailbox`, `deny.widened-child`, `deny.envelope`, `deny.revoked`, `deny.expired`, `deny.calls`, `deny.ledger-fault`, `wait.event`, `wait.no-code`, `wait.refused`, `wait.not-opened`, `wait.ledger-fault`. Every other case also runs on both adapters | Real transports: both adapters are in memory, over one synthetic server |
| #446: the contract is exercised against a released Swarmail fixture | Not covered | | All of it |
| #447, first: mailbox and actor identity, fact producers, code-only reads, wait registration, unknown evidence | Partly | `id.domain-case`, `id.local-case`, `id.subaddress`, `id.trailing-dot`, `id.blank`, `id.percent`, `id.literal`, `id.quoted`, `id.unicode`, `id.look-alikes`, `id.idn-ascii`, `id.alias`, `id.unknown`, `id.unknown-names`, `id.form-first`, `id.near`, `id.lengths`, `id.form`, `id.other-tenant`, `id.names`, `id.grant-address`, `id.grant-other-id`, `id.directory`, `deny.actor`, `read.code-only`, `wait.not-opened`, `wait.other-part`, `fact.missing.read`, `fact.unknown.read`, `fact.unverified.read`, `fact.stale.read`, `fact.producer.read`, `fact.other-message.read`, `fact.unknown.list`, `fact.unknown.wait`, `fact.fresh` | Agreement: it is stated here and shown on the fixture |
| #447, first: the inputs that identify an exact draft | Not covered | | All of it in this suite. A separate synthetic example, [exact-draft approval](../guides/exact-draft-approval.md) (HF-210), states such inputs. Swarmail has not agreed those either |
| #447, second: a read with a test key through a facade over Swarmail's published interfaces | Not covered | | All of it. The grants here are signed with test keys, and no Swarmail interface is used |
| #448, first: a code-only grant returns one fact, and a wrong root, actor, mailbox or widened child is denied with a receipt | Partly | `read.code-only`, `list.code-only`, `code.none`, `code.bounds`, `deny.root-unowned`, `deny.root-other-owner`, `deny.actor`, `deny.mailbox`, `deny.widened-child` | A real store: it is shown on the fixture |
| #448, second: after a revocation a later matching event shows nothing within the bound | Partly | `revoke.before-event`, `revoke.observation`, `revoke.use`, `revoke.later`, `age.at-limit`, `age.over`, `idle.revoked`, `idle.revoked-child`, `idle.revoked-later`, `deny.revoked-child`, `deny.revoked-later` | The bound is the wait gate's, on controlled clocks and in memory. A transport adds its own delay |
| #448, second: every entry point of an agent crosses the gate | Not covered | | All of it. Only a build can show it |
| #457, first: paired mailboxes compared in fields, hits, counts, previews, order, pages and events | Partly | `paired.reads.a`, `paired.reads.b`, `paired.lists.a`, `paired.lists.b`, `paired.waits.a`, `paired.waits.b`, `search.hidden-text` | A count: no reply holds a total, so there is none to compare. It is shown on the fixture |
| #457, second: a new decision at each delivery, waits that resume, every disclosure recorded | Partly | `push.two`, `push.expired`, `push.calls`, `wait.event`, `wait.refused`, `list.code-only`, `list.pages` | A wait does not survive a restart, and one that resumes is a new registration. A list records one receipt for its page and not one for each row. No receipt shows that anything was delivered |
| #457, second: only bounded lookups where the meaning of a set is not settled | Partly | `list.bounds`, `list.pages`, `list.cursor-foreign`, `list.unknown-folder` | The bounds are those of the list gate |

## Checks that only a Swarmail build can answer

* Whether its callers are authenticated, and with which tenant.
* How it extracts codes, and how it comes to the DMARC result that it would state as a fact.
* Whether every entry point crosses the gate: IMAP, administration, export, logs and notifications included.
* Whether its store query holds still during a decision, and filters what it hands over.
* Response times and other side channels.
* Buffering and delivery in its transports and in a push provider.
* Mailboxes with more than 1,000 messages in a folder.
* Restarts, several hosts, one ledger for all of them, and real clocks.
* Whether a mailbox ID is ever used again.
* Whether this profile fits the product at all.

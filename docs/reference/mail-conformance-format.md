# Mail conformance suite: the format of the files

This page says what every member and word of the [mail conformance suite](mail-conformance.md) means, so that a runner can be written from the published files and these two pages alone. How a request reaches the server under test, and how a reply is read, belongs to that server: its runner brings the transport. The version is `handfest.mail-conformance/v1`.

**The server under test is one server of the tenant `acme`,** and `policy.json` is bound to that tenant when it is loaded. The directory also holds a mailbox of the tenant `beta`, and one session is of `beta`: neither gets a policy of its own.

All JSON objects refuse unknown and repeated members. Every value is synthetic.

## The mailboxes and the definition

`profile` in `cases.json` names the definition by its `id` and by the `sha256` of the file's bytes. Every grant and the server use that one.

`mailboxes.json` holds what the server is given.

| Member | Content |
| --- | --- |
| `mailboxes` | The directory: the `id`, `tenant` and `address` of each mailbox |
| `aliases` | An `address` and its `target`, a mailbox ID. **A server must not follow them.** They are here so that following one fails a case |
| `folders` | The folders that every mailbox has. A list of another folder reaches the gate, cannot be opened, and is refused with the gate's `resource_unavailable`. A wait or a subscription for another folder is held like any other: it takes a place, gets no event, and no reply says that the folder is missing |
| `worlds` | By name, the messages that each mailbox ID holds at the start of a case |
| `refused_directories` | By name, directories that must be refused when they are loaded |

## What is served of a message

A message states `id`, `folder` (in a world; one that arrives gets it from its step), `sender_name`, `sender`, `recipient_name`, `subject`, `date`, `body`, `dmarc` and optionally `code`. Its recipient address is that of its mailbox.

| Part or field | Value |
| --- | --- |
| `code` | `code`, if it is 4 to 12 ASCII letters and digits. Otherwise the message has no code |
| `headers` | Four lines, joined by one line feed and with none at the end: `From: <sender_name> <<sender>>`, `To: <recipient_name> <<recipient address>>`, `Subject: <subject>`, `Date: <date>`. The inner pair of `<` and `>` around each address is written |
| `body` | `body`, also when it is empty |
| `preview` | The first 32 characters of `body`. A character is one Unicode scalar value, and neither a byte nor a UTF-16 unit. The preview of an empty `body` is empty |
| `ref` | `id`. A list alone has this field |

The fact `message.from.domain` is everything that follows the first `@` in `sender`, unchanged, and empty where `sender` has no `@`, and `message.auth.dmarc` is `dmarc`. A value that holds a control character, such as a line feed, is no value that the library accepts, and is refused as `ProfileFactValue` before any condition is looked at.

A search term is compared byte for byte. A row matches if one of the asked `code`, `headers`, `body` and `preview` values contains it. A term never matches `ref`.

## Start and sessions

`start` holds the wall clock in Unix seconds (`time`), the monotonic clock (`monotonic_seconds`) and the bounds of the wait gate: `max_open` registrations for all callers together, `max_open_per_caller`, `max_lifetime_seconds` and `max_revocation_age_seconds`. Each case starts with a new server, a new ledger and these clocks.

A session is one authenticated caller: `key` (a name in `keys.json`), `tenant`, and `grants` in the order of the chain, the root first. The [suite page](mail-conformance.md#checking-your-own-server) says how to change a `damaged` grant. `sees` names the one `mailbox` and the `parts` (`code`, `headers`, `body`) of which this caller may see anything.

A case has an `id`, the `world` of `mailboxes.json` whose messages the server holds at the start, its `steps`, and optionally `unseen` and `same_replies_as`. The [suite page](mail-conformance.md#the-files) explains these two.

## Requests

`operation` has one member, which names it.

| Operation | Members |
| --- | --- |
| `read` | `address`, `folder`, `message`, `part` |
| `list` | `address`, `folder`, `fields`, `limit`, optional `term` and `cursor`. The cursor is `{"of": NAME}`, the one that the request NAME got, or `{"text": TEXT}`, sent as written. `limit` is a whole number from 0 to 4294967295, written in digits alone: anything else is `bad_request`. The gate then refuses every limit outside 1 to 100 |
| `wait`, `subscribe` | `address`, `folder`, `part` |

A request states its `session`, its `operation`, and optionally `name` and `tamper`. `name` is how later steps refer to it. No address, folder or message ID of the table holds `/` or `?`.

`tamper` changes how the request is written on the wire. The answer to every such request is `bad_request`.

| Tamper | Change of the object that holds the members of the request |
| --- | --- |
| `{"add": {"name": N, "value": V}}` | One more member N with the text V. A request that has no such object, like a REST read, gets one with that member alone |
| `{"repeat": N}` | The member N is written twice with the same value |
| `"array"` | An array of the values stands in place of the object, in the order of the table above |
| `"unknown_operation"` | None. The request names an operation that the server does not have. The clients here ask for `purge` and `mail_purge` |

In the object, REST leaves out what its path already states, and MCP has every member.

Three rules hold for every transport, and only the Rust tests of the adapters ask for them. The name of a part, of a field or of an operation is a JSON text: an object that holds the word, such as `{"code":null}`, is a `bad_request`. An optional member that is `null` counts as left out. A `limit` is written in digits alone, without a fraction or an exponent, and is at most 4294967295. Everything else, `1e2` and `2.0` among it, is a `bad_request`, and nothing is cut down to fit.

## Other actions

| Action | Meaning |
| --- | --- |
| `arrive` | `message` is stored in `folder` of the mailbox ID `mailbox`, which must exist, and is then offered as one event to each open registration of that folder whose part it carries |
| `tick` | The server checks its registrations, and then sends each notice that is due |
| `advance` | The clocks move by `wall_seconds` and `monotonic_nanos`. Either can be negative |
| `revoke` | The revocation of that name is recorded in the ledger |
| `fault` | The fact source changes its answer for the fact `fact` of the message `resource`, also before that message arrives |
| `clear_fault` | The change is taken back |
| `load` | A new directory is loaded from the entry `directory` of `refused_directories`. It must be refused for the reason `refusal` |

| Fault | What the fact source answers |
| --- | --- |
| `missing` | Nothing for this fact |
| `unknown` | The fact is stated as unknown |
| `unverified` | The fact is stated as unverified |
| `producer` | The right value, stated by the producer of the other fact |
| `other-message` | The right value, stated for another resource ID |
| `{"read_seconds_ago": N}` | The right value, read N seconds before now |

| Refusal | The directory has |
| --- | --- |
| `AddressForm` | An address outside the form, or with an upper-case letter |
| `MailboxForm` | A mailbox ID outside its form |
| `DuplicateAddress` | One address twice, in one tenant or in two |
| `DuplicateMailbox` | One mailbox ID twice |

`during` does one `revoke` or `advance` at a `point` inside the action: the first time that the action reaches the point, and only then. An arrival reaches each point once for each registration that it is offered to.

| Point | When |
| --- | --- |
| `observation` | While the fact source is asked, after it has read its values |
| `commit` | Inside the committing transaction, right after the monotonic clock was read there. The ledger is locked, so only `advance` is possible |
| `use` | Inside the use of the permit, right after the push was written |

With `ledger_fault` the ledger can be neither read nor written during this one step, and is whole again afterwards. The server must note exactly one failure of its ledger for its operator in such a step, and none in any other. A registration whose lifetime has not passed stays open, and its caller is told nothing. One whose lifetime has passed ends at the tick, and its caller gets the notice, as at any other tick.

## Expectations

An expectation that is absent means that there is none. **Every list is compared in its order,** but for `charged`.

| Member | Content |
| --- | --- |
| `replies` | What was sent during the step: `to` names the request, and `reply` is one of the seven below |
| `records` | The receipts that the ledger gained |
| `left_out` | The rows that a list left out by its decision, by `resource`, with the `cause` |
| `opened` | The resource ID of each message of which something was read for a decision |
| `endings` | The registrations that ended, `of` which request, with the `cause` |

**The order.** An event is offered to the registrations in the order in which they opened, and each offer is finished before the next one starts. Replies, records, `opened` and `endings` follow that order. Notices are sent in the same order. A list opens and leaves out rows in the order of their resource IDs.

**What counts as opened.** A read or an event opens the message only if it carries the asked part. A list opens each row of which it asks a field, also one that then proves to have no code. A row that fails a condition is not opened.

| Reply | Meaning |
| --- | --- |
| `data` | The answer to a read: `message`, `part` and `value` |
| `page` | The answer to a list: `rows`, each with `message` and the asked fields in the order asked, and `next`, whether there is a cursor |
| `event` | One event of a wait or a subscription, with the members of `data` |
| `ended` | The notice that a wait or subscription ended |
| `refused`, `bad_request`, `unavailable` | The three fixed refusals |

| Record member | Content |
| --- | --- |
| `verdict` | `permit` or `deny` |
| `code`, `reason` | For a denial alone: Handfest's refusal code and the recorded reason. The names in braces are filled in as the [suite page](mail-conformance.md#the-files) states |
| `actor` | The name of the key of the session |
| `action`, `kind`, `resource` | What was asked. A wait is registered on the folder with a `/` at the end |
| `grants` | The names of the chain in its order, or none where it did not verify |
| `time` | The wall clock at the decision |
| `charged` | The grants that were charged one call each. Their order says nothing |
| `evaluated` | Whether the receipt holds an evidence digest |

**A request that never reaches a gate** has a record all the same, with the action `conformance.refused`, the kind and the resource `unresolved`, no grants and no charge. None of the request's own words are in it.

| Reason | When | Reply |
| --- | --- | --- |
| `bad_request` | The request has no accepted form, a name in it has none, or a list asks for `ref` and nothing else | `bad_request` |
| `resource_unavailable` | The address is not resolved in the caller's tenant | `refused` |

These are checked in this order, and before the grants. Every other reason and code comes from a gate.

| Cause of a row left out | Meaning |
| --- | --- |
| `row_unreadable` | The row does not have one of the asked fields |
| `row_condition` | A condition of the grant is false. `action=` names the read action of the first asked field that is refused for it, in the order of the request |
| `row_fact` | A fact cannot be used. The words after it name the action, chosen in the same way, and what is wrong |

| Cause of an ending | Meaning |
| --- | --- |
| `Refused CODE` | A refusal with that code, whose denial is in the ledger |
| `Unrecorded CODE` | The same without a denial in the ledger. In this table it always comes between the commit and the use, so the permit of that registration is in the ledger. Permits for other registrations can follow it in the same step. The gate also reports it where a denial could not be written, which no case reaches |
| `Lapsed` | The lifetime has passed |
| `ClockWentBack` | A clock read less than before |

A registration that is refused for want of a place, or because a clock reads less than before, gets `refused` and leaves no record.

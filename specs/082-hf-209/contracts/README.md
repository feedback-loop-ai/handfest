# HF-209 contracts · Core operations, the two wire forms and refusals

[Plan](../plan.md) · [Data](../data-model.md)

These are interfaces of example code. None is a public library interface or a product surface.

## Interface

### Core

| Item | Contract |
| --- | --- |
| `Operation` | `Read{address, folder, message, part}`, `List{address, folder, fields, limit, term, cursor}`, `Wait{address, folder, part}`, `Subscribe{address, folder, part}`. `part`: `code`, `headers`, `body`, `preview`. `fields`: those and `ref`. No member for a caller, tenant or fact |
| `Reply` | `Data{message, part, value}`, `Page{rows, next}`, `Event{message, part, value}`, `Ended`, `Refused`, `BadRequest`, `Unavailable`. Nothing else is ever sent |
| `Session` | `Caller` and the presented signed grants, from the server's authentication |
| `Server::request(session, Option<&Operation>)` | A reply now, or `Waiting(handle)` with no bytes |
| `Server::arrive(mailbox, folder, message, outlet)`, `Server::tick(outlet)` | Events and notices through `Outlet::send(handle, Channel, &Reply)`; a wait's are `Answer`, a subscription's are `Stream` |
| Operator | `take_notes()`, the ledger file, `on_observe`, and `canceller(handle)`, which gives the wait gate's `Canceller` and the registration's ID. An `Outlet` uses them to show that it is called [inside the use](../plan.md#design) |
| `Adapter` | Types `Input`, `Output` and `Id` (the MCP request ID, empty for REST); `parse(&Input) -> (Id, Option<Operation>)` and `frame(&Id, Channel, &Reply) -> Output`, with `Channel` `Answer` or `Stream`. No other method and no state: whoever holds the connection keeps the `Id` of a waiting request |

`code` is read under `mail.code.read`, `headers` under `mail.headers.read`, `body` and `preview` under `mail.body.read`, `ref` under `mail.ref.read`. A list and a search use `mail.message.search` on `mailbox/<ID>/<folder>`; a search is a list with a term, matched against the asked `code`, `headers`, `body` and `preview` of visible rows. A wait or subscription watches `mailbox/<ID>/<folder>/` for the part's action on `message`.

### Adapters

**REST.** The input is a method, a path and an optional body; the output is a status and a body, or a stream frame. No query, and a `GET` with a body is badly formed. The path is split at every `/`, and a route is matched by the number of its segments and the fixed words among them. A value segment is taken as written, an empty one included, and then judged by the core. So a folder or message ID with `/` cannot be stated: its path has another number of segments and is no operation. MCP hands such a value to the core, which refuses its form. Both record the same `bad_request` and answer it, and the adapter tests require that of each.

| Request | Body |
| --- | --- |
| `GET /v1/mailboxes/{address}/folders/{folder}/messages/{message}/{part}` | none |
| `POST /v1/mailboxes/{address}/folders/{folder}/list` | `{"fields":[…],"limit":n}` with optional `term`, `cursor` |
| `POST /v1/mailboxes/{address}/folders/{folder}/wait` or `/subscribe` | `{"part":"code"}` |

A reply is a status and a body: 200 for data, a page, an event and an ended wait; 403 `{"error":"refused"}`; 400 `{"error":"bad_request"}`; 503 `{"error":"unavailable"}`. On `Stream` a subscription writes `data: <JSON>\n\n` for each event and `event: ended\ndata: {}\n\n` at its end. A request that is refused at once is an `Answer`.

**MCP.** The input is one JSON-RPC 2.0 message: `{"jsonrpc":"2.0","id":ID,"method":"tools/call","params":{"name":N,"arguments":{…}}}` with `N` one of `mail_read` (`address`, `folder`, `message`, `part`), `mail_list` (`address`, `folder`, `fields`, `limit`, optional `term`, `cursor`), `mail_wait` and `mail_subscribe` (`address`, `folder`, `part`). A reply is `{"jsonrpc":"2.0","id":ID,"result":{"content":[{"type":"text","text":T}],"isError":E}}`, `E` true for the three error bodies. A push is `{"jsonrpc":"2.0","method":"notifications/mail/event","params":{"requestId":ID,"content":[{"type":"text","text":T}]}}`. A wait is answered by its event or its end, a subscription by its end: an `Event` on `Stream` is a notification, and `Ended` is the call's response on either channel. `ID` is an integer or a string, and `null` where none could be read.

**Both.** The JSON of a body or of `T` is the same: `{"message":M,"code":V}` for one part (`code` replaced by the part's name), `{"rows":[{"message":M,…}],"next":C}` with `next` absent on the last page and fields in the asked order, `{"ended":true}`. Requests are parsed from the bytes into types with unknown and repeated members refused at every level; the shared [tampers](../data-model.md#operations-and-tampers) reach the body and the `arguments`, and the adapter tests reach the other levels of the MCP message. A JSON escape is decoded once, by the JSON reader; nothing else is decoded. **Every object must be written as an object:** a derived Rust reader also takes an array for a struct, by position, so the adapters refuse that shape themselves.

### Refusal behavior

| Case | Record | Charge | Reply |
| --- | --- | --- | --- |
| No operation: wrong shape, unknown or repeated member, a stated caller, tenant or fact | `record_denial`: action `conformance.refused`, kind and ID `unresolved`, reason `bad_request` | none | `bad_request` |
| Address, folder or message ID not of the accepted form | the same | none | `bad_request` |
| A list that asks for `ref` and nothing else, whoever asks. It would show a code reader the messages without a code | the same | none | `bad_request` |
| Address not resolved in the caller's tenant, aliases included | the same words, reason `resource_unavailable` | none | `refused` |
| Envelope, tenant, grants, proof, actor, revocation, vocabulary, scope, policy, list request, cursor, call limit | the gate's denial | none | `refused` |
| Unknown message or folder, or no such part or code | the gate's `resource_unavailable` | none | `refused` |
| Fact fault or false condition on a read | the gate's denial | none | `refused` |
| The same for a list row | `left_out` only | the call | the page without it |
| Registration not opened by the wait gate | the gate's record, or none | none | `refused` |
| Event refused | the gate's denial | none | nothing |
| Event withheld | the permit | as the receipt says | nothing |
| Ledger failure on a request | unknown | unknown | `unavailable` |
| Ledger failure on an event or check | unknown | unknown | nothing; an operator's note |

No reply holds a receipt, hash, charge, count, time, duration, sequence number or reason. A cursor is the list gate's and holds what that gate states.

### Commands

`cargo run -p handfest-pep --example mail_conformance` replays the table on both adapters, prints one line for each case and adapter, and exits non-zero on the first mismatch. With `-- generate <dir>` it writes `keys.json`, `grants.json`, `revocations.json` and `policy.json` of a new set into `<dir>`.

## Compatibility

* No crate's public API, command, frame, receipt, refusal code, ledger layout or existing definition changes. Cargo discovers the example and the test target, so no manifest changes.
* The table is version `handfest.mail-conformance/v1`. Any change to a published file or the profile is a new version. A reader refuses an unknown version or member.
* `mail.access.v1` has no draft or send action. A change to its bytes is a new revision with a new digest and new grants.
* A server in another language reads `suite/`, loads the fixtures, authenticates the stated sessions, changes a presented signature where a session says so, supplies the clock, revocation, tick, arrival, fault and hook controls of the [data model](../data-model.md#the-case-table), and writes its own runner. It decides with Handfest's Rust gates; **no binding, service or command offers them to another language.**
* The repository's `Client` and `Adapter` are the seam for a third adapter. A skipped case or step, or an operation that an adapter cannot express, fails the run.

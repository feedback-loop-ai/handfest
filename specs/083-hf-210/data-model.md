# HF-210 data model

[Plan](plan.md) · [Contracts](contracts/README.md)

## State and constraints

Nothing changes in the ledger layout, the receipts or the stored rows. The ledger is an upgraded `SqliteLedger`. All state below belongs to the example's host. The demonstration writes its commitment key file with mode 0600.

### Bounds

Chosen for this example. No provider or mail standard is the source of a number.

| Value | Bound |
| --- | --- |
| Proposal input | 1,048,576 bytes |
| One address | 3 to 256 bytes |
| Recipients over the three roles | 1 to 64 |
| Subject | 0 to 1,024 bytes |
| Body | 0 to 65,536 bytes |
| Attachments | 0 to 16 |
| Attachment name | 1 to 128 bytes |
| Media type | 3 to 128 bytes |
| One attachment's content | 0 to 1,048,576 bytes |
| Operation identity | As `OperationId`: 1 to 128 bytes |

### Field rules

| Field | Rule |
| --- | --- |
| Address | `local@domain`, one `@`. Local: 1 or more of `A-Z a-z 0-9 . _ + -`. Domain: two or more labels of `A-Z a-z 0-9 -`, none empty. The domain is stored in lower case, the local part as given |
| Recipients | No two equal under ASCII case folding, in one role or two. Each list sorted by bytes |
| Subject | UTF-8 without any `char::is_control` character |
| Body | Any UTF-8 |
| Attachment name | UTF-8, not empty, no `/`, `\` or control character, unique byte for byte |
| Media type | `type/subtype`, both parts non-empty, of `a-z 0-9 . + -`, no parameters |

### Canonical draft

`u64` is 8 bytes big-endian. `str` is a `u64` byte length and that many UTF-8 bytes. In order:

| Field | Encoding |
| --- | --- |
| Magic | The bytes `HANDFEST-EXAMPLE-DRAFT` and one zero byte |
| Format version | `u64` 1 |
| Operation identity | `str` |
| Blinding value | 32 bytes |
| Sender | `str` |
| to, cc, bcc | For each: `u64` count, then that many `str` |
| Subject, body | `str`, `str` |
| Attachments | `u64` count, then for each: `str` name, `str` media type, 32 bytes SHA-256 of the content, `u64` content length |

The digest is SHA-256 of all of it. Attachment content is not in the bytes; its digest and length are. The decoder refuses a wrong magic, another version, a truncated or trailing byte, a count or length above its bound before it reserves anything, and any bytes that differ from the encoding of what it read (an unsorted list or an upper-case domain). It uses the same constructor as the proposal, so one place holds every rule.

`Parcel` is the canonical bytes and the contents of the attachments, in order. `CheckedParcel` has the same content and is built only by the comparison before the handoff.

### Proposal

A JSON object with exactly `version` (the number `1`), `from`, `to`, `cc`, `bcc`, `subject`, `body` and `attachments`, each entry of which has exactly `name` and `type`. All members are required. The contents are passed beside it, one byte string for each entry. There is no member for the identity or the blinding value.

### Host-drawn values

`entropy: FnMut() -> [u8; 32]` gives unpredictable bytes. The identity is `send-` and the lower-case hex of the first 16 bytes of one draw. The blinding value is a second draw. The example reads the system's random source; tests give a counter.

### Approval text

```text
HANDFEST v1
FROM <kind> "<sender name>" (key: <sender key>)
TO <kind> "<agent name>" (key: <agent key>)
DELEGATION max 0 hops
ALLOW mail.send
ON mailbox "<sender address>"
WHERE draft.sha256 == "sha256:<64 hex>"
LIMIT 1 call
```

It is rendered by `try_render_canonical` from a `HandfestAstBuilder` with no profile, parent or actor attribute. The committed fact is `draft.sha256`, a string with the same text as in the condition. The request is the agent's key, `mail.send`, `mailbox` and the sender address. The trust policy is single-tenancy. `approval.rs` builds the fact and the request in one place, which the screen, the call and the check use.

### Intent, claim and outcome

`<outbox>/<hex of OperationId::digest()>/`, directories mode 0700 and files 0600. The identity is never a path component by itself, since `..` is a valid identity.

| File | Content | Written |
| --- | --- | --- |
| `draft` | Canonical bytes | At publication |
| `attachment-<n>` | Content of entry n | At publication |
| `approval.json` | The `SignedMandate` of the first admitted attempt | At publication |
| `key-ref` | Path of the commitment key file, not the key | At publication |
| `claim` | Empty | `create_new`, file and directory synced |
| `outcome` | One line | By the claim holder, temporary file, sync, rename, directory sync |

Publication writes a directory with a name that starts with `.` and is unique to the attempt, syncs every file and the directory, and renames it. If the target exists, the attempt removes its own and compares. Every successful return of `admit`, the one that found an intent included, comes after a sync of the outbox directory. A left temporary directory of a dead host is ignored and holds a draft, so it is as confidential as the rest.

`outcome` is one of `accepted`, `provider-refused`, `not-handed-off refused <code byte>`, `not-handed-off policy <name>`, `not-handed-off policy-unreadable`, `not-handed-off check-failed` and `not-handed-off changed <name>`. Any other content reads as `Unknown`.

### States of one identity

| State | Holds | Next |
| --- | --- | --- |
| No intent | Nothing | `admit` |
| Intent | The four inputs | `dispatch`: a denial leaves it here and replays; a ledger error leaves it here |
| Claimed | `claim` | Only the attempt that created it goes on |
| Closed | `claim` and `outcome` | Nothing. `dispatch` returns the outcome |
| Unknown | `claim` without a readable `outcome` | Nothing automatic. A person or the provider settles it |

### Review screen

Labels start in column 0. Every value is on lines of its own, `  "<chunk>"` for the first and `  +"<chunk>"` for a continuation, or `  (none)`. Inside a chunk `\` is `\\`, `"` is `\"`, line feed, carriage return and tab are `\n`, `\r` and `\t`, and every other character outside `0x20..=0x7E` is `\u{X}`. A chunk has at most 72 characters and no escape is split. The body is one value for each line, ending with its `\n`.

The sections are, in order: a first line naming the format and version, `Operation`, `Blinding value`, `From`, `To`, `Cc`, `Bcc`, `Subject`, `Body`, one section for each attachment with its name, media type, length and SHA-256, `Approval digest`, `Text to be signed` with each line of the text after `| `, not wrapped, `Valid from` and `Valid until` in RFC 3339. A terminal narrower than 80 columns can still wrap a line.

In the signed text only a character outside `0x20..=0x7E` other than the line feed is replaced, as `\u{X}`; everything else is shown as it is signed. The canonical text writes a backslash of a name as two, so a single `\u{` is always the review's own.

The line of an actor or a condition in the signed text can be longer than 80 columns. These lines come from the host's configuration and a hex digest; the one value of the draft in them, the mailbox, has no space or colon and so cannot look like a label.

### Fake providers

In memory: the list of calls and of effects, each as the digests of the canonical bytes and of each attachment, and a map from idempotency key to those digests. The key is the hex SHA-256 of `HANDFEST-EXAMPLE-IDEMPOTENCY-v1`, one zero byte and the identity. With keys, a known key with equal digests is accepted without an effect and with other digests refused. The fault behaviors (refuse, lose the answer, crash before the effect, crash after it) and the mode without keys are in the tests' fake. A crash is a panic of the call.

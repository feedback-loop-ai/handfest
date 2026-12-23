# HF-207 research

Facts come from the source at the planning base `7853add27e31511707a8bcc7044b64c310ae45e0`, and from `git show` of `refs/operator/hf-203` (`5fca98d`) and `refs/operator/hf-212` (`caa5b11`). No build or test ran. [Plan](plan.md) · [Spec](spec.md)

## Decision

**Storage, for the operator to rule.** Keep version 2 receipts. Add one table, `operations`, to the ledger behind an explicit `handfest upgrade-ledger`, after 0.1 (C1). Write the identity row, the receipt and the charges in the one exclusive transaction, and put the identity digest and commitment into the ledger's entry hash of that decision.

What forces a layout change:

| Source | Fact |
| --- | --- |
| `crates/handfest-ledger/src/schema.rs`, `classify_schema_rows` | A version 2 ledger must hold exactly the known objects. An extra table is an integrity error |
| `history.rs`, `require_reason_on_denials_only` | A permit has no reason text, so a permit cannot carry an identity there |
| `reconcile.rs` | Every counter row must follow from the receipts |
| `crates/handfest-core/src/receipt/codec.rs` | The frame is closed and has no nonce or identity |

The same facts give C its compatibility: a 0.1 program refuses the whole upgraded ledger, when it opens it and again inside every write, so a program that was running during the upgrade cannot write past it.

**Other decisions.**

* The lookup key is the authenticated actor and an unkeyed digest of the identity. The commitment is HMAC-SHA-256 under a host key.
* The identified call shares the choice and the record step with `select_and_record`, in a transaction of its own. The HF-205 plan expected the lookup inside `write_select.rs`. A sibling keeps the existing function's behavior and signature and gives the lookup, the verification and the replay their own place.
* Each identified call verifies the whole ledger before it decides.
* The fresh check writes nothing and needs the recorded permit.
* Authority is a type that only `handfest-ledger` can build.

**Trade to weigh.** Full verification makes an identified call cost time in proportion to the history, and it holds the exclusive lock for that time, so a large ledger makes other writers wait and may reach their 5 second limit. Witnessed writes already do this. It buys that a lost identity row is refused instead of charged again. Nothing was measured; the delivery records the time.

## Alternatives

### Storage

| Alternative | Cost | Verdict |
| --- | --- | --- |
| **A. Existing columns** | None to the layout | Not possible, for the four facts above. A value hidden in the action or resource would change what grants judge and what receipts say |
| **B1. A file beside the ledger, two commits** | No layout change | Unsafe in both orders. Identity first leaves an unknown outcome that receipts cannot settle; ledger first leaves a charge that the retry pays again |
| **B2. A second SQLite file attached, one commit** | No layout change; earlier programs keep writing. A second file to configure, keep, back up and restore as one with the ledger | A lost, older or wrongly configured file is not detected: the retry is charged and permitted again. Audit and checkpoints do not cover it. Fails FR-006 and FR-013. The atomic commit is documented SQLite behavior that was not tried |
| **C1. One table, explicit upgrade after 0.1** (recommended) | A second current layout; all programs of an upgraded ledger upgraded together; a new command; 0.1 refuses the ledger; no way back | Recommended. 0.1 ships unchanged |
| **C2. The same table in version 2 before 0.1** | Holds 0.1 until this story ships, changes what the release rehearsal tests, and pre-release ledgers need an upgrade | One layout for every released user |
| **D. A receipt field** | All of C, plus a frame version that every existing reader and auditor refuses, and a changed HF-109 and HF-205 contract | Buys only that a holder of receipts sees the identity. Not recommended |

Within C, new columns on `receipts_v2` were compared with a table. Columns need `ALTER TABLE` on the table that holds every decision, leave three nulls on each other row and need a partial unique index. The table leaves existing rows and their DDL untouched, so the upgrade is one `CREATE TABLE`.

Creating new ledgers with the table was compared with leaving them version 2. It is left out, so that a new ledger stays readable by 0.1 until its operator asks for identities.

### Lookup and commitment

| Question | Simpler or other choice | Why not |
| --- | --- | --- |
| Verify only the entry that was found, in constant time | Faster | A removed identity row goes unnoticed until an audit, and the retry is charged again |
| Store the identity text | A person can read it | It may come from a message ID; the digest is enough to look it up |
| Key the identity digest too | Hides guessable identities | A changed key would miss the record and charge again, where it must conflict |
| Unkeyed commitment | An auditor can recompute it | Guesses at low-entropy facts and payloads could be confirmed from the file |
| Compare the receipt hash instead of a commitment | No key | The receipt does not hold the payload, all facts or the candidates, and it holds the decision time |
| Bind only descriptive facts | A moved live value does not conflict | The host's marking would decide what is the same request |
| Scope by tenant and actor, or one scope for the ledger | | The first charges twice when a tenant changes between attempts; the second lets one actor block another |
| An HMAC crate | Less code | A new dependency. About twenty lines over `sha2`, pinned by RFC 4231 |

### Replay, authority and retention

| Question | Other choice | Why not |
| --- | --- | --- |
| A denial leaves the identity free | No new identity after a passing cause | One operation could be reported denied and then permitted |
| A conflict records a denial | An auditor sees attempts | A caller could grow the ledger, and one identity would have two records |
| No fresh check | No authority from an old record | A host that died before the handoff pays again under a new identity |
| A claim in the ledger that gives authority once | The ledger stops a second claim | More state and it still cannot make the provider call happen once. The outbox needs a claim anyway |
| The fresh check without the recorded permit | A simpler signature | FR-010 names a recorded permit. It also shows that the caller and the ledger mean the same record |
| Public constructors for authority | Other backends could implement the trait | Any replayed record could be made into authority, against FR-009 |
| Expiry of identities with a marker | Smaller ledger | A clock in the rule, for little space |
| Check the checkpoint log during the upgrade | Stricter | The upgrade records nothing that a log covers, existing checkpoints stay valid and every later witnessed write checks the log |
| `handfest check` with an identity | For hosts not written in Rust | A key on a command line and output that a script could take for authority. The operator may ask for it |

### The simpler design as a whole

The smallest change that looks similar is a host-side table of identities beside an unchanged ledger. It is B1: it cannot say after a crash whether a charge was made. Nothing smaller than one transaction over both answers the brief.

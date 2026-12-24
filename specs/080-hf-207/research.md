# HF-207 research

Facts come from the source at the planning base `7853add27e31511707a8bcc7044b64c310ae45e0`, and from `git show` of `refs/operator/hf-203` (`12d1066`) and `refs/operator/hf-212` (`ee1a8c8`). No build or test ran. [Plan](plan.md) · [Spec](spec.md)

## Decision

**Storage, ruled by the operator on 23 December 2026.** Keep version 2 receipts. Add one table, `operations`, to the ledger behind an explicit `handfest upgrade-ledger`, after 0.1 (C1). Write the identity row, the receipt and the charges in the one exclusive transaction, and put the identity digest and commitment into the ledger's entry hash of that decision. Verify the whole ledger before every identified call and fresh check.

What forces a layout change:

| Source | Fact |
| --- | --- |
| `crates/handfest-ledger/src/schema.rs`, `classify_schema_rows` | A version 2 ledger must hold exactly the known objects. An extra table is an integrity error |
| `history.rs`, `require_reason_on_denials_only` | A permit has no reason text, so a permit cannot carry an identity there |
| `reconcile.rs` | Every counter row must follow from the receipts |
| `crates/handfest-core/src/receipt/codec.rs` | The frame is closed and has no nonce or identity |

The same facts give C its compatibility: a 0.1 program refuses the whole upgraded ledger, when it opens it and again inside every write, so a program that was running during the upgrade cannot write past it.

**Other decisions.**

* The lookup key is the authenticated actor and an unkeyed digest of the identity. The commitment is HMAC-SHA-256 under a key derived from the host's key for that identity.
* The identified call shares the choice and the record step with `select_and_record`, in a transaction of its own. The HF-205 plan expected the lookup inside `write_select.rs`. A sibling keeps the existing function's behavior and signature and gives the lookup, the verification and the replay their own place.
* The verification comes before the actor check and the lookup, so no answer comes from a ledger that fails.
* The identified call and the fresh check take the host's clock and read it once under the lock, after the verification and the lookup and just before the choice (ruled by the operator). A replay, a conflict and a refusal do not read it.
* The fresh check writes nothing and needs the recorded permit.
* The commitment is written with the receipt module's writers for text, keys, counts and typed values, made visible inside the crate.
* Authority is a type that only `handfest-ledger` can build.

**Why the identity enters the MAC key.** With one key for all operations, equal requests have equal commitments. A reader of the ledger who knows the payload of one operation could then confirm that another carried the same payload, which FR-004 forbids. A key for each identity removes that, costs one more HMAC and leaves the encoding exactly the bound items.

**Trade to weigh.** Full verification makes an identified call cost time in proportion to the history, and it holds the exclusive lock for that time, so a large ledger makes other writers wait and may reach their 5 second limit. Witnessed writes already do this, and each plain write already runs `PRAGMA integrity_check`. It buys that a lost identity row is refused instead of charged again. Nothing was measured; the delivery records the time.

The stored commitment is compared without a constant-time guarantee. It is no credential: a caller cannot choose or see the value computed from its request without the key.

## Alternatives

### Storage

| Alternative | Cost | Verdict |
| --- | --- | --- |
| **A. Existing columns** | None to the layout | Not possible, for the four facts above. A value hidden in the action or resource would change what grants judge and what receipts say |
| **B1. A file beside the ledger, two commits** | No layout change | Unsafe in both orders. Identity first leaves an unknown outcome that receipts cannot settle; ledger first leaves a charge that the retry pays again |
| **B2. A second SQLite file attached, one commit** | No layout change; earlier programs keep writing. A second file to configure, keep, back up and restore as one with the ledger | A lost, older or wrongly configured file is not detected: the retry is charged and permitted again. Audit and checkpoints do not cover it. Fails FR-006 and FR-013 |
| **C1. One table, explicit upgrade after 0.1** (ruled) | A second current layout; all programs of an upgraded ledger upgraded together; a new command; 0.1 refuses the ledger; no way back | 0.1 ships unchanged |
| **C2. The same table in version 2 before 0.1** | Holds 0.1 until this story ships, changes what the release rehearsal tests, and pre-release ledgers need an upgrade | Not taken |
| **D. A receipt field** | All of C, plus a frame version that every existing reader and auditor refuses, and a changed HF-109 and HF-205 contract | Buys only that a holder of receipts sees the identity. Not taken |

Within C, new columns on `receipts_v2` were compared with a table. Columns need `ALTER TABLE` on the table that holds every decision, leave three nulls on each other row and need a partial unique index. The table leaves existing rows and their DDL untouched, so the upgrade is one `CREATE TABLE`.

Creating new ledgers with the table was compared with leaving them version 2. It is left out, so that a new ledger stays readable by 0.1 until its operator asks for identities.

### Lookup, verification and commitment

| Question | Simpler or other choice | Why not |
| --- | --- | --- |
| Verify only the entry that was found, in constant time | Faster | A removed identity row goes unnoticed until an audit, and the retry is charged again. The operator ruled for full verification |
| Verify once for a witnessed call | Saves one pass | It changes the order of the existing witness checks, which decides which refusal a caller gets |
| Store the identity text | A person can read it | It may come from a message ID; the digest is enough to look it up |
| Key the identity digest too | Hides guessable identities | A changed key would miss the record and charge again, where it must conflict |
| Unkeyed commitment | An auditor can recompute it | Guesses at low-entropy facts and payloads could be confirmed from the file |
| One MAC key for all identities | One HMAC less | Equal requests show as equal |
| Compare the receipt hash instead of a commitment | No key | The receipt does not hold the payload, all facts or the candidates, and it holds the decision time |
| Bind only descriptive facts | A moved live value does not conflict | The host's marking would decide what is the same request |
| Scope by tenant and actor, or one scope for the ledger | | The first charges twice when a tenant changes between attempts; the second lets one actor block another |
| An HMAC crate | Less code | A new dependency. About twenty lines over `sha2`, pinned by RFC 4231 |
| Writers of its own in `operation.rs`, as a recorded exception to the one-home rule | The receipt module stays untouched | A second copy of a canonical encoding. Widening four visibilities changes no byte |

### Replay, authority and retention

| Question | Other choice | Why not |
| --- | --- | --- |
| A denial leaves the identity free | No new identity after a passing cause | One operation could be reported denied and then permitted |
| A conflict records a denial | An auditor sees attempts | A caller could grow the ledger, and one identity would have two records |
| No fresh check | No authority from an old record | A host that died before the handoff pays again under a new identity |
| A claim in the ledger that gives authority once | The ledger stops a second claim | More state and it still cannot make the provider call happen once. The outbox needs a claim anyway |
| The fresh check without the recorded permit | A simpler signature | FR-010 names a recorded permit. It also shows that the caller and the ledger mean the same record |
| The time as a number, as other calls take it, for either call | One signature style | The wait for the lock and the verification would lie between the clock and the judgment, and a grant that expired meanwhile would give authority. The operator ruled this out |
| Read the clock at the start of the transaction, or before the lookup | One place for both calls and replays | The verification, which grows with the history, would lie between the clock and the judgment |
| The host supplies revocations and policy through calls made under the lock | A revocation outside the ledger that arrives during the wait is seen | More host code runs under the lock, for what a stored revocation already does. Rechecks during waits are HF-208 |
| Each backend has its own authority type, as an associated type of the trait | A backend of another crate can be added | Every consumer of the trait carries a second type and a second public trait, for no backend that exists. It can be opened later, as a source change |
| A public constructor for authority | The simplest way to open the trait | Any replayed record could be made into authority, against FR-009 |
| Expiry of identities with a marker | Smaller ledger | A clock in the rule, for little space |
| Check the checkpoint log during the upgrade | Stricter | The upgrade records nothing that a log covers, existing checkpoints stay valid and every later witnessed write checks the log |
| `find_operation` answers "no record" on a ledger without the table | It is true of that file | A host that restored a copy from before the upgrade would take it as leave to start again |
| `handfest check` with an identity | For hosts not written in Rust | A key on a command line and output that a script could take for authority. The operator may ask for it |

### The simpler design as a whole

The smallest change that looks similar is a host-side table of identities beside an unchanged ledger. It is B1: it cannot say after a crash whether a charge was made. Nothing smaller than one transaction over both answers the brief.

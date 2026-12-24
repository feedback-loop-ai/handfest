# Domain Profiles

A grant such as `ALLOW mail.send` leaves the meaning of `mail.send` to whoever reads it. A domain profile fixes that meaning: it is one JSON definition of the actions, resources and facts a grant may use, and the grant names it by ID and SHA-256 in a signed `PROFILE` clause. A different definition has a different digest, so nobody can change what an existing grant says.

A grant without a `PROFILE` clause keeps its original meaning, bytes and results everywhere.

---

## 1. Where profiles work

| Surface | Profiled grant |
| --- | --- |
| `handfest fmt` | Prints the canonical text, or refuses text that is unsafe to review |
| `handfest profile-preflight` | Checks unsigned drafts against the definition, without a signer |
| `handfest sign`, `handfest verify` | Require the exact pinned definition with `--profile` |
| `resolve_profiled_chain`, `authorize_profiled` (Rust, offline) | Decide a request with typed observations and a version 1 receipt |
| `authorize_profiled_v2` (Rust, offline) | Makes the same decision with a version 2 receipt, whose digest covers the definition and the observations |
| `refuse_before_observations` (Rust, offline) | Returns the refusal of the checks that need no observation, or `None`, which is not a permit |
| `decide_profiled` (Rust, `handfest-pep`) | Asks your server's own source for the observations and decides. It records, charges and holds nothing. See [Decide in Your Own Server](embedding-facts.md) |
| `ResourceGate` (Rust, `handfest-pep`) | Enforces a profiled grant on a resource that your server owns: it decides before the resource is opened, records and charges the decision, and then runs your use. See [Enforce on your own resource](embedding-facts.md#9-enforce-on-your-own-resource) |
| `ListGate` (Rust, `handfest-pep`) | Enforces a profiled grant on a list or search of rows that your server owns: it returns only rows whose fields the caller may read, and records and charges one decision for each call. See [List and search your own resources](embedding-facts.md#11-list-and-search-your-own-resources) |
| `WaitGate` (Rust, `handfest-pep`) | Holds callers who wait on such a resource, and decides, records and charges every event, stream item and queued effect anew through a `ResourceGate`. See [Recheck waits, streams and queued effects](embedding-facts.md#10-recheck-waits-streams-and-queued-effects) |
| `handfest check`, `handfest-mcp`, `handfest-exec`, `handfest-http`, and the `evaluate_and_record` calls of `handfest-ledger` | Refuse, because they have no trusted definition yet. The reason is `profile_context_required` when every grant pins the same definition and the time window, the actor key and the revocations raise no earlier refusal. It is an attenuation mismatch when only some grants are pinned or two pins differ. A ledger caller that records a denial before the grants are judged keeps its own reason. The version 2 receipt of a judged chain has code 30, `ProfileContextRequired`, for the first reason and `Attenuation` for the second |
| `authorize_v2` and its variants (Rust) | Refuse with code 30, `ProfileContextRequired`, when every grant pins the same definition and no such earlier refusal applies. A chain with missing or different pins fails the structure check first and gives `Attenuation` |
| `handfest request`, `handfest-approver` | Refuse with `invalid_mandate` and `profile_context_required` before any prompt |

So a profiled chain can be reviewed, signed, verified and decided today, offline or inside your own server. An embedder can decide on a profiled grant, and no shipped command enforces one. A server that embeds the [resource gate](embedding-facts.md#9-enforce-on-your-own-resource) does. So does one that embeds the [list gate](embedding-facts.md#11-list-and-search-your-own-resources), for lists and searches. The shipped policy enforcement points refuse it. They need `--trust-policy` or `--unpinned` to start, but neither [choice](../reference/trust-policy.md) makes them accept a profiled grant.

## 2. Write a definition

[`docs/examples/domain-profiles`](../examples/domain-profiles) has two complete pairs: [mail delivery](../examples/domain-profiles/mail-v1.json) with [its grant](../examples/domain-profiles/mail-v1.handfest), and [object storage](../examples/domain-profiles/object-storage-v1.json) with [its grant](../examples/domain-profiles/object-storage-v1.handfest).

* The object is closed: `schema`, `id`, `actions`, `resources` and `facts`, with no other or repeated members at any level.
* Each action has a `meaning` and the `resource_kinds` it applies to. Each resource kind has a `meaning` and an `id_scope`, the widest selector a grant may use.
* Each fact has a `meaning`, a `type` (`str`, `int`, `decimal`, `bool` or `timestamp`), a `unit` or `null`, and the `producers` whose observations count.
* A fact may also have `max_age_seconds`, a whole number from 1 to 9223372036854775807. An observation as old as that, or older, is refused. The server that supplies the observation states its own limit too, and the smaller one applies. `context.time` cannot have one. The member is part of the digest that a grant signs, so a definition that gains it needs new grants. A verifier from before this member refuses such a definition with `profile_invalid_definition`.
* `context.time` is the gate's own clock. If a grant uses it, declare it as a `timestamp` with `null` unit and the only producer `handfest.clock`.

The digest covers the exact bytes of the file. The `.gitattributes` file beside the examples keeps Git from changing line endings; do the same for your own definitions.

## 3. Check, sign and verify

`--profile` takes `<id>@sha256:<digest>=<path>` and can be repeated. The reference must be the one in the grant.

```bash
cd docs/examples/domain-profiles
digest=$(sha256sum mail-v1.json | cut -d ' ' -f 1)
mail="mail.delivery.v1@sha256:$digest=mail-v1.json"

handfest fmt mail-v1.handfest
handfest profile-preflight --profile "$mail" -- mail-v1.handfest
```

The preflight prints one line with the IDs that the signed grants will have:

```json
{"draft_ids":["sha256:699df702cf2177ece02c1cbbe6b6ec879ef1cbc1d491d017dcc3a4a4dbaba22f"]}
```

To sign, put your own key IDs into a copy of the grant and pass the same operand:

```bash
handfest sign --mandate my-mail.handfest --key issuer.json --profile "$mail" \
    --valid-from 2026-11-26T10:00:00Z --valid-until 2026-11-26T20:00:00Z --out my-mail.json
handfest verify --profile "$mail" my-mail.json
```

`verify` adds one `profile` object with the signed `id` and `digest` to its result. For a delegated chain, give the files root first. Every grant in one chain needs the same reference, and a child can only narrow its parent.

### What the two examples decide

Offline, at a time inside the proof window, with one verified observation:

| Grant | Request | Observation | Result |
| --- | --- | --- | --- |
| Mail | `mail.send` on `mailbox "mailbox/dispatch"` | `message.size` 32 bytes from `mail.gateway` | Permit |
| Mail | the same | 65 bytes from `mail.gateway` | `profile_predicate_failed` |
| Mail | the same | 32 bytes from `caller.claim` | `profile_fact_producer` |
| Object storage | `object.read` on an object under `objects/pilot/` | `object.size` 32 bytes from `storage.inventory` | Permit |
| Object storage | the same | 65 bytes from `storage.inventory` | `profile_predicate_failed` |
| Object storage | the same | none | `profile_fact_missing` |

The reason in the receipt is the code alone. It never repeats a value. Reproduce the table with disposable keys and no network:

```bash
cargo test --offline --locked -p handfest-pep --test domain_profile_delivery_tests checked_in_examples
```

## 4. Refusal codes

Profile failures of the CLI exit 1 with one JSON object on stderr, `{"code":…,"message":…}`, and a zero-based `hop` where one grant is at fault. Text that is unsafe to show is replaced by a fixed message.

| When | Codes |
| --- | --- |
| Operands and catalog | `profile_invalid_argument`, `profile_duplicate_reference`, `profile_read_failed`, `profile_digest_mismatch`, `profile_invalid_definition` |
| Finding the definition | `profile_context_required`, `profile_binding_required`, `profile_unknown_id`, `profile_unknown_revision`, `profile_mismatch` |
| Grant against definition | `profile_undeclared_action`, `profile_undeclared_resource_kind`, `profile_incompatible_action_resource`, `profile_selector_out_of_scope`, `profile_undeclared_field`, `profile_predicate_type`, `profile_sum_type_or_unit`, `profile_unsafe_review_text` |
| Request | `profile_undeclared_action`, `profile_undeclared_resource_kind`, `profile_incompatible_action_resource`, `profile_resource_out_of_scope` |
| Observations, in the order of the checks | `profile_fact_missing`, `profile_duplicate_observation`, `profile_fact_unverified`, `profile_fact_unknown`, `profile_fact_producer`, `profile_fact_profile`, `profile_fact_resource`, `profile_fact_value`, `profile_fact_type`, `profile_fact_unit`, `profile_fact_future`, `profile_fact_stale`, `profile_fact_conflict` |
| Signed terms | `profile_action_not_allowed`, `profile_resource_not_matched`, `profile_predicate_failed`, `profile_calls_exhausted`, `profile_calls_overflow`, `profile_sum_exceeded`, `profile_sum_overflow`, `profile_sum_negative_limit`, `profile_sum_negative_delta`, `profile_sum_negative_usage` |

Signatures, chain structure and active revocations are settled before any of these. The [receipt reference](../reference/decision-receipts.md#closed-refusal-code-table) has the version 2 code of each reason.

## 5. Move an existing chain to a profile

An existing grant cannot gain a profile. Its issuer signs a replacement, and so does every later issuer in the chain. The repository has a local example that does this safely: `review` shows what the replacement would mean, and `issue` signs it only if it matches a record the issuer approved separately.

> [!IMPORTANT]
> The example is for Unix, one operator and disposable `handfest keygen` keys. It takes no hardware key and does not talk to the approver daemon.

The commands below make a chain of three grants and replace it. Run them in one shell, from the repository root. They need `jq`.

### 5.1 Prepare the old chain and the drafts

```bash
cargo build --offline --locked -p handfest-cli --bin handfest --example domain_profile_migration
handfest=$PWD/target/debug/handfest
migrate=$PWD/target/debug/examples/domain_profile_migration
definition=$PWD/docs/examples/domain-profiles/mail-v1.json
digest=sha256:$(sha256sum "$definition" | cut -d ' ' -f 1)

umask 077
cd "$(mktemp -d)"
private=$(mktemp -d)
from=2026-11-26T10:00:00Z until=2026-11-26T20:00:00Z
for n in 0 1 2 3; do "$handfest" keygen --out "key-$n.json" > "id-$n"; done

# grant HOP HEADER TERMS: hop N is issued by key N to key N+1
grant() {
    kind=agent; [ "$1" = 0 ] && kind=human
    printf 'HANDFEST v1\n%bFROM %s "P%d" (key: %s)\nTO agent "P%d" (key: %s)\n' \
        "$2" "$kind" "$1" "$(cat "id-$1")" "$(($1 + 1))" "$(cat "id-$(($1 + 1))")"
    printf 'DELEGATION max %d %s\n%b\nLIMIT %d calls\n' \
        "$((2 - $1))" "$([ "$1" = 1 ] && echo hop || echo hops)" "$3" "$((5 - $1))"
}
old='ALLOW smtp.send\nON box "mailbox/*"\nWHERE bytes <= 64'
new='ALLOW mail.send\nON mailbox "mailbox/*"\nWHERE message.size <= 64'
old_parent= new_parent=
for n in 0 1 2; do
    grant $n "$old_parent" "$old" > "old-$n.handfest"
    old_parent="PARENT $("$handfest" sign --mandate "old-$n.handfest" --key "key-$n.json" \
        --anchor-id "desk-$n" --valid-from $from --valid-until $until --out "old-$n.json")\n"
    grant $n "PROFILE mail.delivery.v1 $digest\n$new_parent" "$new" > "new-$n.handfest"
    new_parent="PARENT sha256:$(sha256sum "new-$n.handfest" | cut -d ' ' -f 1)\n"
done
"$handfest" verify old-0.json old-1.json old-2.json
```

The ID of a grant is the SHA-256 of its canonical text, so each draft can name its new parent before anything is signed. A draft that still names the old parent is refused.

### 5.2 Propose a mapping and review it

`working.json` lists the inputs of each hop, root first. Every clause of the old grant is mapped to the clause that replaces it, with its meaning in one line.

```bash
jq -n --arg profile "mail.delivery.v1@$digest=$definition" --arg from $from --arg until $until '
    ["Same delegation depth", "SMTP submission is sending one message", "The same mailboxes",
     "The size limit counts the encoded message", "Same number of calls"] as $meanings
    | {$profile, hops: [range(3) as $n | {
        source: "old-\($n).json", draft: "new-\($n).handfest", key: "key-\($n).json",
        anchor_id: "desk-\($n)", valid_from: $from, valid_until: $until,
        proposed_mapping: [$meanings | to_entries[] | {
            source_occurrence: .key, source_member: 0,
            target_occurrence: .key, target_member: 0, meaning: .value}]}]}' > working.json
"$migrate" review --handfest "$handfest" --plan working.json
```

* **Occurrences** number the clauses of the canonical text from 0: `DELEGATION`, `ALLOW`, `ON`, then each `WHERE` predicate and each `LIMIT` quota. **Members** number the items inside `ALLOW` and `ON`; every other clause has only member 0. Canonical text sorts both lists, so take the numbers from the text and not from the order you wrote.
* Each old item is mapped exactly once, and each new item must be reached. Two old items may become one new item. An addition cannot be mapped: issue such a grant separately.
* `anchor_id` is required even if it is the default. It and both times must equal those of the old proof. A migration never moves a window, so an expired grant is replaced by an expired grant.

The review first checks signatures, the chain, the definition's digest and the drafts, and only then prints. For each hop it shows both texts, the proposed meanings, and separately what the definition itself says. A wildcard such as `mail.*` is listed with **every** action it matches in this definition, so read that list in full. Review opens no key and approves nothing.

### 5.3 Approve every clause

The issuer writes `approved.json` from their own copy of the old and new texts, not from `working.json`. Otherwise a mistake in the proposal approves itself. Go through each hop, clause by clause, and settle every difference before you write its entry.

| Member of a hop | Approved value |
| --- | --- |
| `source_words`, `source_id` | Old canonical text and its ID |
| `draft_words`, `draft_id` | New canonical text and its ID |
| `parent` | ID of the new parent, `null` for the root |
| `signer`, `actor_kind`, `assurance` | Key ID, kind in `FROM`, and `local_key` |
| `anchor_id`, `valid_from`, `valid_until` | Proof values of the old grant |
| `approved_mapping` | Same form as `proposed_mapping`, with the approved meanings |

Here one person plays both parts, so the record is made from the texts that were just written:

```bash
for n in 0 1 2; do
    jq -n --arg n $n --arg signer "$(cat "id-$n")" --arg from $from --arg until $until \
        --rawfile old "old-$n.handfest" --rawfile new "new-$n.handfest" \
        --arg old_id "sha256:$(sha256sum "old-$n.handfest" | cut -d ' ' -f 1)" \
        --arg new_id "sha256:$(sha256sum "new-$n.handfest" | cut -d ' ' -f 1)" '
        def entry($at; $meaning): {source_occurrence: $at, source_member: 0,
            target_occurrence: $at, target_member: 0, $meaning};
        {source_words: $old, source_id: $old_id, draft_words: $new, draft_id: $new_id,
         parent: ([$new | match("PARENT (.*)").captures[0].string] | first), $signer,
         actor_kind: (if $n == "0" then "human" else "agent" end), assurance: "local_key",
         anchor_id: "desk-\($n)", valid_from: $from, valid_until: $until,
         approved_mapping: [entry(0; "Same delegation depth"),
            entry(1; "SMTP submission is sending one message"), entry(2; "The same mailboxes"),
            entry(3; "The size limit counts the encoded message"), entry(4; "Same number of calls")]}'
done | jq -s --arg digest "$digest" \
    '{profile: {id: "mail.delivery.v1", $digest}, hops: .}' > approved.json
```

### 5.4 Compare, then sign

This command is the comparison. It reads every input again and compares it with `approved.json`. It starts the first signature only when nothing differs, so never replace it with separate `handfest sign` calls.

<!-- hf201 comparison: begin -->
```bash
"$migrate" issue --handfest "$handfest" --plan working.json --reviewed approved.json \
    --out "$private/released"
```
<!-- hf201 comparison: end -->

A difference ends the run with status 1 and one line, such as `policy mismatch at hop 1`, `clause mapping mismatch at hop 1` or `end mismatch at hop 0`. The first hop is 0. No line repeats a file name, a value or a command's own output. In every such case nothing was published.

What happens in between:

1. The old chain is authenticated. A source that already has a profile is refused with `legacy source required at hop N`, before any key is opened.
2. Texts, IDs, profile, parents and both mappings are compared with the approval.
3. Each key is copied into a private directory and identified from that copy. A failed or malformed reply gives `key identification failed at hop N`; another valid key gives `signer mismatch at hop N`. Then anchor and times are compared, and `profile-preflight` checks the drafts. The tool checks them again itself, here and in `review`, so another program given as `--handfest` cannot approve a draft that the definition does not allow.
4. The retained drafts are signed in order. A failed signature stops the run there.
5. The whole new chain is authenticated and only then compared with the approval and checked against the definition.
6. The private copies are removed, and the complete chain is published by one rename.

`--out` must not exist, not even as an empty directory or a broken link, and its parent must be a directory that only you can use. The files are named by position, `hop-0.json`, `hop-1.json` and so on, even if several inputs have the same base name. With more than ten hops, `hop-10.json` comes before `hop-2.json` in a listing, so pass the files by number:

```bash
"$handfest" verify --profile "mail.delivery.v1@$digest=$definition" \
    "$private/released/hop-0.json" "$private/released/hop-1.json" "$private/released/hop-2.json"
"$handfest" verify old-0.json old-1.json old-2.json
```

A single root works the same way with one entry in each record, and needs only its own issuer's key. A chain needs an entry for every hop: a new child cannot follow an old root.

### 5.5 Retire the old chain

Both chains verify now. The replacement does not end the old one.

* **Usage is separate.** Quotas are counted per mandate ID. The replacement starts at zero, and until you revoke the old chain both budgets can be spent.
* **Revoking a mandate is separate.** Revoke the old root with `handfest revoke --target-mandate <old ID>`; the replacement stays valid.
* **Keys are shared.** Revoking an issuer's or a holder's key stops both chains, because both name it. To retire only the old chain, target its ID.

No shipped command enforces a profiled chain (see [section 1](#1-where-profiles-work)). The resource gate does, in a server that embeds it. Keep the old chain in service for `check` and the shipped enforcement points, and revoke it only when they no longer need it. For lists and searches the list gate does the same.

## 6. Rust API changes

Unprofiled grants keep their behavior, but code that builds against the crates may need these edits:

* `HandfestAstBuilder` has a new public field, `profile`. Set it to `None` in struct literals.
* `NarrowError::ProfileMismatch` is new. Exhaustive matches need an arm; it carries the parent's and the child's reference.
* `ChainStructureError::ProfileContextRequired { hop }` is new. Exhaustive matches need an arm; it is returned by `verify_legacy_chain_structure`.
* `handfest_anchors::map_proof_shape_error` is now public, so that a caller can report a bad proof window before it opens a signer.

Decisions with observations changed again after that:

* `ProfileObservation` has five new required members: `resource_kind`, `resource_id`, `observed_at`, `max_age_seconds` and `profile`. `authorize_profiled` checks them too. It now refuses an observation of another resource, of another definition, from the future or too old.
* `FactDefinition` has a new public field, `max_age_seconds`. Set it to `None` in struct literals.
* `ProfileRefusalCode`, `RefusalCode` and `DefinitionError` have new variants. Exhaustive matches need arms.
* `authorize_v2` and its variants return code 30 where they returned `InvalidMandate` for a chain that is pinned to one definition. The evidence digest of that refusal stays the same.
* A second item for one field is no longer dropped. Before, code that ignored `DuplicateObservation` was decided on the first item alone. Now a second item from the same source fails with `profile_duplicate_observation`: a decision on one request is refused, and a list leaves the row out. An observation from a second source is accepted on insertion and judged with the first: both must pass every check and agree.

These are source-breaking changes for the next release notes. Existing signed files, definitions and receipts and the ledger format do not change, but a ledger can now hold code 30, which [an earlier program cannot read](../reference/decision-receipts.md#closed-refusal-code-table). The move to the version 2 ledger is a separate change and needs [`handfest transition-ledger`](../reference/cli.md#handfest-transition-ledger---ledger-path).

## 7. Reproduce the proof

Everything runs offline with disposable keys:

```bash
cargo test --offline --locked -p handfest-core --test domain_profile_tests --test domain_profile_gate_tests
cargo test --offline --locked -p handfest-core --test profiled_observation_tests --test profiled_receipt_v2_tests
cargo test --offline --locked -p handfest-pep --test domain_profile_delivery_tests --test domain_profile_legacy_tests
cargo test --offline --locked -p handfest-pep --test profiled_embedding_tests --test profiled_replay_tests
cargo test --offline --locked -p handfest-cli --test domain_profile_cli_tests --test domain_profile_migration
```

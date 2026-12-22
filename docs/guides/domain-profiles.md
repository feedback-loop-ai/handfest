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
| `resolve_profiled_chain`, `authorize_profiled` (Rust, offline) | Decide a request with typed observations |
| `handfest check`, `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest-ledger` | Refuse with `profile_context_required`; they have no trusted definition yet |
| `handfest request`, `handfest-approver` | Refuse with `invalid_mandate` and `profile_context_required` before any prompt |

So a profiled chain can be reviewed, signed, verified and decided offline today. It cannot yet be enforced by the policy enforcement points.

## 2. Write a definition

[`docs/examples/domain-profiles`](../examples/domain-profiles) has two complete pairs: [mail delivery](../examples/domain-profiles/mail-v1.json) with [its grant](../examples/domain-profiles/mail-v1.handfest), and [object storage](../examples/domain-profiles/object-storage-v1.json) with [its grant](../examples/domain-profiles/object-storage-v1.handfest).

* The object is closed: `schema`, `id`, `actions`, `resources` and `facts`, with no other or repeated members at any level.
* Each action has a `meaning` and the `resource_kinds` it applies to. Each resource kind has a `meaning` and an `id_scope`, the widest selector a grant may use.
* Each fact has a `meaning`, a `type` (`str`, `int`, `decimal`, `bool` or `timestamp`), a `unit` or `null`, and the `producers` whose observations count.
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
| Observations | `profile_fact_missing`, `profile_fact_unverified`, `profile_fact_producer`, `profile_fact_type`, `profile_fact_value`, `profile_fact_unit` |
| Signed terms | `profile_action_not_allowed`, `profile_resource_not_matched`, `profile_predicate_failed`, `profile_calls_exhausted`, `profile_calls_overflow`, `profile_sum_exceeded`, `profile_sum_overflow`, `profile_sum_negative_limit`, `profile_sum_negative_delta`, `profile_sum_negative_usage` |

Signatures, chain structure and active revocations are settled before any of these.

# Mail conformance suite delivery record

HF-209 publishes a [suite of cases](mail-conformance.md) for reads, lists, searches and waits on mail under a proposed profile, and [what it covers of four Swarmail issues](mail-conformance-mapping.md). This record holds what was observed, what is assumed, what stays unproved, what an operator still has to decide and what other stories must recheck.

**No Swarmail build was run or contacted, and nobody there has agreed the profile.** Everything below was seen on two local adapters over one synthetic server in memory.

| Revision | Full SHA |
| --- | --- |
| Planning base | `1aa0cb7d273bb5d7e416e6f4efdb95a5c234e435` |
| Pages, and most guard trials | `e852c95ae1a210c5674fb0dbbd7de51c6804b799` |
| Coverage, and the last change before the join and the reviews | `28a1c10c34f416fb14e5f5fe2a94ffad494778b9` |

Every result was observed on 24 December 2026 by the implementer, with synthetic messages, disposable keys and no network. The commits after that change the example server, the cases, the tests and these pages, as [What the review changed](#what-the-review-changed) tells. Coverage was not measured again.

## Result

The tests are in `crates/handfest-pep/tests/mail_conformance`.

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `every_case_runs_on_both_adapters_and_they_agree`, `an_adapter_that_drops_adds_alters_or_answers_fails`, `a_difference_between_the_adapters_is_named` |
| SC-002 | Met | `each_part_and_each_denial_has_its_record`, `an_adapter_source_names_only_closed_types`, `a_failing_ledger_gives_one_fixed_reply_and_no_data` |
| SC-003 | Met | `no_case_shows_a_hidden_value`, `paired_worlds_give_equal_bytes_and_no_marker`, `an_order_by_a_hidden_value_would_show_in_the_paired_worlds` |
| SC-004 | Met | `a_code_reader_cannot_tell_no_code_from_no_message` |
| SC-005 | Met | `accepted_spellings_decide_once_and_others_never` and the unit tests of `identity.rs` |
| SC-006 | Met | `each_fact_fault_is_named_on_read_list_and_wait`, `a_claim_changes_nothing` |
| SC-007 | Met | `each_row_of_waits_and_pushes`, `a_push_is_written_inside_its_use`, `a_notice_never_comes_early` |
| SC-008 | Met | `a_skipped_unsupported_missing_or_unversioned_case_fails`, `a_table_that_breaks_a_rule_is_not_read` |
| SC-009 | Met | `published_files_stand_alone`, `each_value_has_a_marker_that_no_other_value_holds`, `a_new_set_of_keys_passes_the_same_table` |
| SC-010 | Met | `scripts/check-hf209-documents.py`, also with `--self-test` |
| SC-011 | **Met but for lint** | Lint fails on one function that this story did not write: see [below](#lint-fails-outside-this-story) |
| SC-012 | Met | [Guard trials](#guard-trials) and [failures outside this story](#a-test-outside-this-story-that-failed) |

The table then held 105 cases with 581 steps, and each ran on both adapters. [The review](#what-the-review-changed) found that SC-003 and SC-004 were not met at that revision. They are met since.

## Gates

| Command | Revision | Exit | Result |
| --- | --- | ---: | --- |
| `cargo fmt --all -- --check` | `28a1c10c` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline --keep-going -- -D warnings` | `28a1c10c` | **101** | One error, outside this story |
| The same with `--all-features` | `28a1c10c` | **101** | The same one error |
| `cargo test --workspace --locked --offline` | The tree just before `e852c95a` | 0 | 2,759 tests passed |
| `cargo test --workspace --all-features --locked --offline --no-fail-fast` | `e852c95a` | **101** | One test failed, outside this story |
| `cargo test --offline --locked --all-features -p handfest-approver --lib` | `28a1c10c` | 0 | 190 passed |
| `cargo test --offline --locked --all-features -p handfest-pep` | `28a1c10c` | 0 | 409 passed |
| `cargo test --offline --locked -p handfest-pep` | `28a1c10c` | 0 | 409 passed |
| `cargo run --offline --locked -p handfest-pep --example mail_conformance` | `28a1c10c` | 0 | 211 lines: one for each case and adapter, and a total |
| `python3 -B scripts/check-hf209-documents.py`, also with `--self-test` | This record's commit | 0 | |
| Each other `scripts/check-hf2*-documents.py`, unchanged | `28a1c10c` | 0 | |

**The whole workspace was not tested again after `e852c95a`.** Between that revision and `28a1c10c` only `cases.json` and test files of this suite changed.

### Lint fails outside this story

```text
error: this function has too many lines (104/100)
   --> crates/handfest-core/tests/list_judgment_tests.rs:920:1
920 | fn hf206_a_page_is_held_to_limits_over_a_period() {
```

The file and `clippy.toml` are the same blobs as at the planning base, and clippy fails there with the same error. The function came in with `1aa0cb7d`, the merge into HF-204, which owns it. This story may not edit an existing test, so the error stands until HF-204 splits the function. With `--keep-going` clippy checked every other target and reported nothing else.

### A test outside this story that failed

`tmux::attempt_tests::tmux_caller_returns_by_cutoff_with_held_owner` in `handfest-approver` failed in the workspace run with all features, at `crates/handfest-approver/src/tmux_attempt_tests.rs:870:9`, with `evaluate: 597.723662ms`. That run shared the machine with three guard trials and the coverage run. The test holds a deadline. It passed in the run of its crate listed above. This story changes no approver file. The deadline tests of the approver belong to HF-103.

### What stayed the same

The diff command of the story's quickstart prints nothing and exits 0 against the planning base. It covers library sources, manifests, the lock file, `deny.toml`, `clippy.toml`, existing tests, definitions and examples. No test, assertion or timeout was removed, relaxed, ignored, serialized or retried. No file of the example or of its tests names a socket type, which `no_file_names_a_socket` checks.

## Coverage

Measured at `28a1c10c` with `cargo +nightly-2026-10-22 llvm-cov --branch` over all targets of `handfest-pep` and a run of the example, once with default and once with all features. Both gave the same numbers: **1,796 of 1,804 lines and 177 of 180 branch arms** of the code this story adds. All 13 code files of the example hold a function body and have a record. None holds declarations only.

| File | Lines | Branch arms |
| --- | ---: | ---: |
| `client.rs` | 189 of 190 | 12 of 12 |
| `closed.rs` | 31 of 31 | 2 of 2 |
| `events.rs` | 126 of 128 | 7 of 8 |
| `fixtures.rs` | 77 of 77 | 4 of 4 |
| `generate.rs` | 153 of 153 | 2 of 2 |
| `identity.rs` | 62 of 62 | 28 of 28 |
| `main.rs` | 23 of 26 | 0 of 2 |
| `mcp.rs` | 58 of 58 | 8 of 8 |
| `rest.rs` | 61 of 61 | 4 of 4 |
| `runner.rs` | 475 of 476 | 74 of 74 |
| `server.rs` | 260 of 261 | 10 of 10 |
| `store.rs` | 176 of 176 | 10 of 10 |
| `table.rs` | 105 of 105 | 16 of 16 |

| Not reached | Why |
| --- | --- |
| `main.rs:41`, 42 and 45, and both arms of 41 | Argument handling. The measured run gives no argument. A test calls the generator itself |
| `events.rs:212` (one arm) and 215 | An ending of a registration that the server does not hold. The server enters each one before the wait gate can report its end |
| `events.rs:230` | An ending that the ledger could not record. It needs a ledger that can be read and not written, and the suite's fault fails both |
| `client.rs:266` | The change "unknown operation" is handled before this match, which must still name it |
| `server.rs:109` | The error path of a call that sets up the gates from files that were already checked |
| `runner.rs:400` | An input or output error of the run's own temporary ledger file |

## Guard trials

Each trial removed one guard on a clone of the revision outside this checkout, with a target directory of its own. Every changed copy compiled, and `cargo test --offline --locked -p handfest-pep --test mail_conformance` exited 101. One copy served several trials, one after another, with its source restored between them. All copies and their target directories were deleted.

40 trials ran. The location is that of the first listed failure.

| Guard removed, in file | Edit | Revision | Failing test | Failing assertion |
| --- | --- | --- | --- | --- |
| REST page without `next`, `rest.rs` | `let body = serde_json::to_string(reply)` becomes `let reply = &match reply { Reply::Page { rows, .. } => Reply::Page { rows: rows.clone(), next: None }, othe...` | `e852c95a` | `a_difference_between_the_adapters_is_named`, 7 more | `adapters.rs:427:57` |
| Policy rule of one mailbox widened to `mailbox/*`, `suite/policy.json` | `"resource_kind": "message", "resource_pattern": "mailbox/m-bravo/*"` becomes `"resource_kind": "message", "resource_pattern": "mailbox/*"` | `e852c95a` | `a_failing_ledger_gives_one_fixed_reply_and_no_data`, 17 more | `main.rs:108:23` |
| An adapter imports the store, `mcp.rs` | `use crate::closed::{` becomes `use crate::store::Store; use crate::closed::{` | `e852c95a` | `an_adapter_source_names_only_closed_types` | `adapters.rs:44:9` |
| A term matches the body for every caller, `store.rs` | `values.iter().any(\|(_, value)\| value.contains(term))` becomes `values.iter().any(\|(_, value)\| value.contains(term)) \|\| self.rows.iter().any(\|(_, stored)\| stored.message.b...` | `e852c95a` | `no_case_shows_a_hidden_value`, 4 more | `main.rs:108:23` |
| A message without the part is offered, `events.rs` | `&& store.carries(resource_id, registration.part)` becomes `&& (store.carries(resource_id, registration.part) \|\| true)` | `28a1c10c` | `a_code_reader_cannot_tell_no_code_from_no_message`, 6 more | `main.rs:108:23` |
| A list is ordered by the subject, `store.rs` | `reference.to_string()` becomes `let row = self.rows.iter().find(\|(id, _)\| last_part(id) == reference); row.map_or_else(String::new, \|(_, st...` | `e852c95a` | `a_difference_between_the_adapters_is_named`, 8 more | `adapters.rs:427:57` |
| A code is served with the subject after it, `store.rs` | `Part::Code => self.code().map(str::to_string),` becomes `Part::Code => self.code().map(\|code\| format!("{code}{}", self.subject)),` | `e852c95a` | `a_failing_ledger_gives_one_fixed_reply_and_no_data`, 16 more | `main.rs:108:23` |
| No check of the form of a code, `store.rs` | `is_code.then_some(code)` becomes `(is_code \|\| true).then_some(code)` | `e852c95a` | `a_difference_between_the_adapters_is_named`, 11 more | `adapters.rs:427:57` |
| A code of 3 characters is served, `store.rs` | `(4..=12)` becomes `(3..=12)` | `e852c95a` | `a_difference_between_the_adapters_is_named`, 8 more | `adapters.rs:427:57` |
| A code of 13 characters is served, `store.rs` | `(4..=12)` becomes `(4..=13)` | `e852c95a` | `a_difference_between_the_adapters_is_named`, 7 more | `adapters.rs:427:57` |
| The local part is lowered, `identity.rs` | `let (local, domain) = text.split_once('@')?;` becomes `let text = &text.to_ascii_lowercase(); let (local, domain) = text.split_once('@')?;` | `e852c95a` | `no_case_shows_a_hidden_value`, 4 more | `main.rs:108:23` |
| The domain is not lowered, `identity.rs` | `domain.to_ascii_lowercase()` becomes `domain` | `e852c95a` | `no_case_shows_a_hidden_value`, 5 more | `main.rs:108:23` |
| An alias is followed, `identity.rs` | `let found = self.0.get(address)?;` becomes `let address = if address == "helpdesk@example.org" { "pilot@example.org" } else { address }; let found = se...` | `e852c95a` | `no_case_shows_a_hidden_value`, 4 more | `main.rs:108:23` |
| No check of a repeated address, `identity.rs` | `if known.is_some() {` becomes `if false && known.is_some() {` | `e852c95a` | `no_case_shows_a_hidden_value`, 4 more | `main.rs:108:23` |
| `/` allowed in an ID, `identity.rs` | `b'0'..=b'9' \| b'-')) }` becomes `b'0'..=b'9' \| b'-' \| b'/')) }` | `e852c95a` | `a_slash_is_refused_by_both_transports`, 5 more | `adapters.rs:137:13` |
| `*` allowed in an ID, `identity.rs` | `b'0'..=b'9' \| b'-')) }` becomes `b'0'..=b'9' \| b'-' \| b'*')) }` | `e852c95a` | `no_case_shows_a_hidden_value`, 5 more | `main.rs:108:23` |
| A missing fact is answered with its value, `store.rs` | `Some(Fault::Missing) => Ok(()),` becomes `Some(Fault::Missing) => facts.insert_verified(field, observation),` | `e852c95a` | `no_case_shows_a_hidden_value`, 3 more | `main.rs:108:23` |
| Unknown members accepted in the REST body, `rest.rs` | `#[serde(deny_unknown_fields)] struct ListBody` becomes `struct ListBody` | `e852c95a` | `an_unknown_member_or_operation_is_refused_at_every_level_of_rest`, 4 more | `adapters.rs:198:9` |
| Unknown members accepted in the MCP arguments, `mcp.rs` | `#[serde(deny_unknown_fields)] struct ListArguments` becomes `struct ListArguments` | `e852c95a` | `no_case_shows_a_hidden_value`, 3 more | `main.rs:108:23` |
| An unknown tool is taken as `mail_list`, `mcp.rs` | `rename = "mail_list"` becomes `rename = "mail_list", alias = "mail_purge"` | `e852c95a` | `no_case_shows_a_hidden_value`, 2 more | `main.rs:108:23` |
| An array is taken for an object, `closed.rs` | `deserializer.deserialize_map(Members(PhantomData))` becomes `let _ = Members::<T>(PhantomData); T::deserialize(deserializer).map(Object)` | `e852c95a` | `an_unknown_member_or_operation_is_refused_at_every_level_of_mcp`, 4 more | `adapters.rs:239:9` |
| The notice is sent when the ending is found, `events.rs` | `wall.max(monotonic.saturating_sub(self.opened.1)) >= lifetime` becomes `self.ended \|\| wall.max(monotonic.saturating_sub(self.opened.1)) >= lifetime` | `e852c95a` | `a_difference_between_the_adapters_is_named`, 5 more | `adapters.rs:427:57` |
| A negative clock counts as over every bound, `events.rs` | `wall.unwrap_or(0)` becomes `wall.unwrap_or(u64::MAX)` | `e852c95a` | `no_case_shows_a_hidden_value`, 3 more | `main.rs:108:23` |
| A push is written after `deliver` returns, `events.rs` | `let push = \|view` becomes `let mut late = None; let push = \|view`; `outlet.send(handle, channel, &reply); Ok` becomes `late = Some(reply); Ok`; `self.waits.deliver(id, event, open, push);` becomes `self.waits.deliver(id, event, open, push); if let Some(reply) = late { outlet.send(handle, channel, &reply); }` | `e852c95a` | `a_push_is_written_inside_its_use` | `waits.rs:64:9` |
| Pushes held until every registration was offered the event, `events.rs` | `for (handle, id, part, channel) in` becomes `let mut held = Vec::new(); for (handle, id, part, channel) in`; `outlet.send(handle, channel, &reply); Ok` becomes `held.push((handle, channel, reply)); Ok`; `Outcome::LedgerUnknown(_) => notes.ledger_faults += 1, } }` becomes `Outcome::LedgerUnknown(_) => notes.ledger_faults += 1, } } for (handle, channel, reply) in held { outlet.se...` | `e852c95a` | `no_case_shows_a_hidden_value`, 4 more | `main.rs:108:23` |
| No count of the steps, `runner.rs` | `if run.steps.len() != case.steps.len() {` becomes `if false && run.steps.len() != case.steps.len() {` | `28a1c10c` | `a_skipped_unsupported_missing_or_unversioned_case_fails` | `runner.rs:117:9` |
| The signature of a revocation is not required, `fixtures.rs` | `let verified = verify_revocation(revocation); let verified = verified.map_err(\|_\| FixtureError::Signature(n...` becomes `let Ok(verified) = verify_revocation(revocation) else { continue };` | `e852c95a` | `fixtures_that_do_not_hold_together_are_not_used` | `runner.rs:341:5` |
| One name dropped from `keys.json`, `suite/keys.json` | Drop the entry `stranger` | `e852c95a` | `a_failing_ledger_gives_one_fixed_reply_and_no_data`, 20 more | `main.rs:68:88` |
| A failed ledger is answered with the refusal, `server.rs` | `Reply::Unavailable` becomes `Reply::Refused` | `e852c95a` | `a_failing_ledger_gives_one_fixed_reply_and_no_data`, 3 more | `main.rs:108:23` |
| A file names a socket, `store.rs` | `use std::fmt;` becomes `use std::fmt; use std::net::TcpStream;` | `e852c95a` | `no_file_names_a_socket` | `adapters.rs:78:9` |
| Replies are not compared, `runner.rs` | `!= sent.written {` becomes `!= sent.written && false {` | `e852c95a` | `an_adapter_that_drops_adds_alters_or_answers_fails`, 1 more | `adapters.rs:304:18` |
| Receipts of the adapters are not compared, `runner.rs` | `(one.receipts != other.receipts,` becomes `(false,` | `e852c95a` | `a_difference_between_the_adapters_is_named` | `adapters.rs:430:13` |
| Receipts are not compared with the table, `runner.rs` | `if !is_same { return Err("record");` becomes `if !is_same && false { return Err("record");` | `e852c95a` | `every_expectation_is_compared` | `runner.rs:97:18` |
| A slash is accepted in the table, `table.rs` | `if text.contains(['/', '?']) {` becomes `if false && text.contains(['/', '?']) {` | `e852c95a` | `a_table_that_breaks_a_rule_is_not_read` | `runner.rs:262:22` |
| A failed revocation goes unnoticed, `runner.rs` | `if !recorded {` becomes `if false && !recorded {` | `e852c95a` | `a_table_that_names_nothing_stops_the_run` | `runner.rs:387:9` |
| The definition lets a fact age for 31 seconds, `suite/mail-access-v1.json` | `"max_age_seconds": 30` becomes `"max_age_seconds": 31` | `e852c95a` | `a_failing_ledger_gives_one_fixed_reply_and_no_data`, 22 more | `main.rs:68:88` |
| One value holds the marker of another, `suite/mailboxes.json` | Give one subject the marker of its text | `28a1c10c` | `each_value_has_a_marker_that_no_other_value_holds`, 1 more | `published.rs:302:5` |
| Two hidden subjects in the other order, `suite/mailboxes.json` | Exchange two subjects of the second paired world | `e852c95a` | `an_order_by_a_hidden_value_would_show_in_the_paired_worlds`, 1 more | `published.rs:327:13` |
| The text of a failure changes, `store.rs` | `a message ID is used twice` becomes `a message is used twice` | `28a1c10c` | `each_failure_says_what_and_where` | `runner.rs:537:5` |
| The generator signs other terms, `generate.rs` | `LIMIT 1 call"` becomes `LIMIT 2 calls"` | `e852c95a` | `a_new_set_of_keys_passes_the_same_table` | `published.rs:346:5` |

Where the plan's guard could not be removed on its own, the nearest edit that compiles was taken:

* "An adapter reaches the store" is an unused import. Handing an adapter a gate would need a new signature through the whole core.
* "Pushes held until every registration was offered the event" and "A push is written after `deliver` returns" move the write and leave the gate alone.
* **The server's own filter on the watched folder has no trial.** The wait gate also refuses an event outside the watched resource without a record, so removing the filter changes nothing that can be seen.

The first trial of "One value holds the marker of another" failed the version pin alone. The marker test was made stricter in `28a1c10c`, and the trial was run again there.

## Assumptions

* The issues are those of a local copy read on 24 December 2026. They may have changed since.
* A server states its facts, its callers and their tenants truthfully. Handfest cannot check that.
* A mailbox ID is never used again for another mailbox.

## What stays unproved

* Everything about a real mail server, and the ten questions at the end of the [mapping](mail-conformance-mapping.md#checks-that-only-a-swarmail-build-can-answer).
* **Any delay that the buffering of a real transport adds after a push was written inside its use.** Here a write is an entry in memory.
* Response times and other side channels. They are not hidden and not measured.
* Restarts, several hosts, real clocks and folders with more than 1,000 messages.
* That a server in another language can pass. No such runner exists.

## Decisions left to an operator

These choices change what an embedder or its callers see. The safer one was taken each time. None is an operator's approval.

| Choice | Taken | Alternative |
| --- | --- | --- |
| Profile | A new `mail.access.v1`. The three earlier mail definitions stay as they are | Extend one of them, which changes its digest |
| Order of a list | By opaque reference, under `mail.ref.read` | By date, newest first, which shows a code reader when mail arrived. By code, after which a headers reader could not list. One list gate for each field |
| Reason of a refusal | In the operator's record alone | Return it, which helps an agent ask for the right grant and tells it that a message exists |
| List of references alone | Refused for every caller, before any grant is looked at | Judge each row for the code as well, which would need a list gate that reads a field nobody asked for |
| Message without a code | Same reply and record as no message, uncharged | A charged "no such part", which shows that the message exists |
| Name of a mailbox | The server's own ID | The address, which signers read more easily and which passes old grants to its next holder |
| Spelling of an address | The domain's case is lowered, and all else is refused | Lower the local part, follow an alias with one target, or cut a subaddress |
| Code inside a subject or text | Shown with that part | Cut it out, which changes what those grants show |
| Message without the watched part | Not offered to the wait gate | Offer it, which charges a call that the caller cannot explain |
| Notice that a wait ended | When the registration's lifetime has passed | At the tick that finds the ending, which wakes a revoked caller sooner and can show an arrival |
| Pending notices | Not counted against a caller's registrations | Count them, which uses less memory and closes one channel |
| Transports | In memory | Loopback sockets, which add timing to every test |

Two decisions are outside this repository: whether the Swarmail project accepts the profile, and whether a pilot is run.

## Sentences that this story touched

| Place | Treatment |
| --- | --- |
| [Embedding guide](../guides/embedding-facts.md#your-duties-to-the-list-gate), duties to the list gate | One duty added after the review. Nothing replaced |
| [Status](../status.md), opening paragraph | Names the suite. A new row stands beside the others |
| [Guide index](../guides/README.md) and [security model](../security-model.md), section 4 | One new entry each. Nothing replaced |
| [Product brief](../product-brief.md), v0.2 milestone row for HF-209: both adapters "return the expected denial reason" | Stale, not edited. Here the reason is in the operator's record alone |
| Product brief, HF-209 story row, "Proposed" | Stale, not edited |
| Product brief, open question "What contract does an embedded resource server get?", which names HF-209 | Stale, not edited |
| Product brief, "Swarmail pilot": "None yet. HF-209 proposes the fixtures." | Not edited. There is still no pilot |

The search was repeated over the README, the architecture pages, the guides, the status page, the security model and the product brief for the story, conformance, adapters, transports, fixtures, examples and the mail definitions. It found no other place. The [P-256 review packet](p256-review-packet.md) lists no file of this story. The product brief and the packet are refreshed once, before the release rehearsal.

## Rechecks with other stories

| Story | What to recheck |
| --- | --- |
| HF-210 | Status (opening paragraph and matrix), guide index and security model section 4: keep both entries. It takes its own definition and never edits `mail-access-v1.json`. The mapping row for exact drafts may gain a reference |
| HF-103 | The same three documents, and `tests/mail_conformance` under its changes. The failed deadline test above is its own |
| HF-204 | The function that fails lint. The texts of `RowCause`, `ListGate` and `ListView`, which the case table states exactly |
| HF-207 | The same texts and any quoted wording on the landed tree |

On a tree that holds HF-210 or HF-103 too, repeat the search over [ARCHITECTURE.md](../../ARCHITECTURE.md), the [embedding guide](../guides/embedding-facts.md) and the [domain profile guide](../guides/domain-profiles.md). There, read the diff command against that tree's own base.

## On the joined tree

The story was then joined with `main` at `5aae241c`, which holds HF-204 in its final form and HF-210. This part was written by the operator.

| Recheck | Result |
| --- | --- |
| HF-210 | Both stories have their entries in the status page and the guide index, and HF-210 has none in section 4 of the security model. The mapping row for exact drafts names its example. `mail-access-v1.json` is unchanged |
| HF-204 | Its function that failed lint was split before it was merged. Clippy no longer reports it |
| HF-207 | Merged, with nothing further to change |
| HF-103 | Open. It is not merged |

The diff command of the quickstart, read against `5aae241c`, still prints nothing: no library source, manifest, lock file, existing test or other example differs. The guard trials and the coverage above were not repeated here.

## What the review changed

Twenty-three independent reviews of the joined tree, at `426e28ce`, `bd9d1da2`, `32fe68fd`, `359e8f84`, `3bfd21ea`, `4a0c1324`, `f0816d63`, `b4ac85cd`, `705c33ab`, `cf10c566`, `923fedd1`, `911cf557`, `f1071eb0`, `11383b5b`, `d0472718`, `f9026bae`, `8cc46614`, `92207e1b`, `7c522216`, `aa2dba92`, `5eb8c19d`, `c4ffa996` and `55dec242`, led to the repairs below. The first found a disclosure in the example server and in its table. No library source was wrong. The operator repaired it and wrote this part.

| Finding | Repair |
| --- | --- |
| **A caller with a grant for codes could list references alone and so learned which messages have no code.** The table stated that page as the right answer, and the search for hidden values left those messages out | The server refuses such a list before a gate, whoever asks. `list.code-only` and `paired.lists.a` and `.b` ask for it. The search now hides every message that has no part which the session may see, whatever the case states. The [embedding guide](../guides/embedding-facts.md#your-duties-to-the-list-gate) names the trap for every user of the list gate |
| A runner could not be written from the pages alone | [The format page](mail-conformance-format.md). A test requires that the pages define every member and every word of a closed set that the table uses |
| The bound on open registrations is shared by all callers and shows when a wait of someone else ended | Named in the suite page and in the security model, with a duty |
| No case let the window of a grant pass between the decision and the use | `push.expired-in-use`. Its first form also made the reading of the revocations too old, which alone withheld the push. A second review noticed that. The window now passes one second after the commit, at a reading of exactly the highest age, and a test requires that the last judgment withheld the push |
| Nothing required that an answered wait gives its place back to the wait gate | `wait.place-freed`, with three waits in a row at two places for each caller |
| The refusal of references alone was tested with one reference | `list.code-only` also asks for two |
| **No case pushed anything but a code**, so a server that pushed the code to a subscriber for headers passed | `push.headers`, `push.body` and `push.preview` |
| The server stored an arriving message with any ID and in any folder. No request reaches this | Both are refused, in `store.rs`, with two changes of the table in `runner.rs` |
| The suite page did not say that a message without any visible part is hidden as a whole, and gave a wrong reason for equal blinding values | `mail-conformance.md` |
| No case showed that a search compares exact bytes | `search.code` also asks in lower case |
| The operator then changed the server and the adapters in 152 small ways, one at a time. 140 of these built, and 13 went unnoticed. Eight of the 13 showed five gaps: searches of headers, text and references; a search over two fields; a code of an accepted length with a hyphen or a blank; an ending that a new registration finds; and three characters of the address form | `search.other-parts`, `code.form`, `wait.end-found-late` and one more accepted address in `identity.rs` |
| Both adapters took an object with the word as its one member, as in `{"code":null}`, for a part, a field or a tool name. It gave the operation that the word gives | A word must be a JSON text. `adapters.rs` asks for each |
| No folder name began with the name of another one, so a server that finds the messages of a folder by a name prefix passed | The folder `inbox-old` and `list.other-folder` |
| Every published text was ASCII, so a server that cuts a preview by bytes passed | `push.preview` holds other characters, and the format page says what a character is |
| **No stored code held a letter outside ASCII**, so a server with a Unicode test for letters passed | `code.form`; the search for hidden values counts letters in the same way |
| No wait, but only a subscription, was shown to stay after a withheld event | `wait.withheld` |
| A list of references alone was asked without a term only, and the greatest lengths of an address were in no case | `list.code-only` and `id.lengths` |
| **Only the grant for codes was asked for other parts in a list, a search, a wait and a subscription**, so a server that showed bodies or previews to a caller of headers passed | Every grant for one part now asks for each other part in every operation: `list.headers-only`, `list.body-only`, `wait.other-part` and new steps in `search.hidden-text`. The set of keys and grants is new, with one more grant, `alpha-body-list` |
| **No list and no search was asked under authority that had ended or was never held**, so a server whose lists read a stopped clock passed | Every such denial, and the two grants that name the mailbox in another way, now also ask for a list, a search, a wait and a subscription, beside a permitted list. `deny.calls` adds the list and the search only: the wait gate accepts a registration under a used-up call limit and refuses its events. The set of keys and grants is new again, with three more grants for lists: one with a window, one with a limit of one call and a widened child |
| No page said what happens to a wait on a folder that no mailbox has | The format page, and `wait.unknown-folder` |
| The fixture listed the words of the parts twice | `Part::named` is their one home |
| No page said that a message ID must show neither a count nor the time of arrival. A server that numbers its messages shows a caller of codes the gap where a hidden one lies | A duty and a limit in the suite page, and a sentence in the security model. The published IDs are random |
| No case asked for a message that exists through a folder or a mailbox that does not hold it, so a server that finds a message by its ID alone passed | `read.elsewhere`, for each part and in both directions |
| No full page had only hidden messages behind it, so a server that offers a next page for messages that the caller may not see passed | `list.pages`, with a list, a search and a third page, and `paired.lists.a` and `.b`. `search.code` has a full page with visible messages behind it that do not match |
| No term spanned two asked fields, so a server that joins the values before it searches passed | `search.other-parts` |
| No request was refused before the gates after the clock had moved, so a server that dates every such record alike passed | `deny.later` |
| A revocation during the observation was tested with an event only | `revoke.observation-read` and `revoke.observation-list` |
| Every registration that a revocation, a passed window or a used-up limit ended was a subscription, so a server that gives a waiting caller its notice at the next tick, and so tells it that mail arrived, passed | `notice.calls.wait-quiet`, `notice.calls.wait-busy` and the same two for a revocation and for a window |
| All hidden mail arrived at the moment of a registration, so a server that starts the time of a notice again when mail arrives passed | `notice.arrivals` |
| The check of a sender was only ever `pass` or `fail`, so a server that takes every other word for `pass` passed | `fact.dmarc` |
| One address outside ASCII was tested, so a server that turns full-width letters, an ideographic full stop, a character without width or the Kelvin sign into ASCII passed | `id.look-alikes` |
| Four stated rules had no case: a term is no pattern and is not trimmed, a short body is its own preview, and a sender domain keeps its capitals | `search.code`, `read.preview` and `fact.sender-domain` |
| No mail arrived after the lifetime and before the next tick, so a server that gives the notice at that arrival, and so shows that mail came, passed | `notice.late` for a registration that a revocation ended, `notice.late-lapse` for one that its lifetime alone ends |
| Hidden mail during a lifetime came to the watched folder only | `notice.arrivals`, now also with mail to another folder and to another mailbox |
| Four values were never tried with their limits: a sender domain with a dot or a blank at its end, a stored code between blanks, a header in other letters, and an empty term with the cursor of a list without one | `fact.sender-domain`, `code.form`, `search.other-parts` and `list.cursor-foreign` |
| A sender with another result of the check, or with a domain that is only like the one of the condition, was in reads and subscriptions only, so a server whose list decides by itself passed | `fact.senders.list` |
| A preview was pushed to a wait only, every event came from the folder `inbox`, and no term with a blank inside had to match | `push.preview`, `push.other-folder` and `search.other-parts` |
| Of the characters that no code has, only a hyphen, a blank and a letter outside ASCII were tried at an accepted length | `code.form`, also with `_`, `.` and `/` |
| No sender was without an at sign, and no page said what its domain is, so a server that then takes the whole text as the domain passed | `fact.sender-domain` and `fact.senders.list`, and a sentence in the format |
| No mail arrived between a clock that went back and the next tick, so a server that gives the notice at that arrival passed | `notice.clock-back-late` |
| The list lacked a domain with a capital letter and one with a blank at its end, although the data model named them | `fact.senders.list` |
| Every other result of the check lacked the word `pass`, so a server that looks for that word, or ignores its case, passed | `fact.dmarc` and `fact.senders.list` |
| No body was empty, so a server that takes an empty text for a missing part passed | `read.preview` |
| No case listed or watched a folder that exists and holds nothing, so a server that refuses one, and so tells an empty folder from one with a message without a code, passed | `list.empty-folder` |
| References alone were never asked with a cursor, so a server that refuses them only without one passed | `list.cursor-foreign` |
| Both revocations were of a root, so a server that looks at the first grant of a chain alone passed | `deny.revoked-child` and `idle.revoked-child`. The four signed files are a new set with two more revocations |
| No good cursor was given back after a revocation, so a server that skips that check for a cursor passed | `list.cursor-revoked` |
| No list grant was used on another folder of its own mailbox | `list.other-folder` |
| An empty term was asked with a cursor only, and headers were read in one mailbox only, so a server that finds nothing for an empty term and one that writes the same recipient everywhere passed | `list.code-only` and `read.headers` |
| An empty body was only read, so a server that offers no event for it, and one that leaves it out of a list, passed | `push.body` and `list.body-only` |
| A revocation known before it counts was tried with an event alone | `deny.revoked-later` and `idle.revoked-later` |
| **An address that nobody has was only asked with names in the right form**, so a server that looks an address up before it checks the other names passed. It answers `bad_request` for an address of the tenant and `refused` for one that does not exist, which tells a caller without a grant which addresses there are | `id.unknown-names`: six malformed requests for an unknown address, and the same six for one that no grant covers |
| A sender fact that cannot be used, and a false condition, were tried in a list without a term only. A server that skips either for a search, or for the next page of one, passed | `fact.*.list`: a search for the hidden code, and the next page of a search after the fact went bad |
| **No tick followed an event that was withheld or refused**, so a server that ends the registration at the next tick, and so tells the caller that mail came, passed | A tick in `age.over`, `wait.withheld`, `push.expired-in-use` and after both refused events of the six `fact.*.wait` cases with a fault. The notice of `push.expired-in-use` comes with the lifetime |
| A failing ledger was never met by a badly formed request or by a subscription with good grants | `deny.ledger-fault` and `wait.ledger-fault` |
| The page says that the form is checked before the grants, and no case had both wrong | `id.form-first`, for a read, a list, a wait and a subscription |
| Only reads and lists used a spelling with a capital letter in the domain | `id.domain-case`, with a wait and a subscription |
| No cursor had an empty text, so a server that takes one for no cursor passed | `list.cursor-foreign` |
| A caller with as many waiting requests as it may hold is refused before the ledger is asked, and an address that is not resolved is recorded first. With a failing ledger the two replies differ | Said in the limits of the suite page. The order inside the gates is not changed |
| Only reads had an answer from a second mailbox | `id.second-mailbox`: a list, two searches, a wait and a subscription |
| Only grants for codes had a condition, so a server that skips it for headers and bodies passed | `fact.condition.parts`. The four signed files are a new set with four more grants |
| A preview of an empty body was only read and listed | `push.preview` |
| A search over two fields had its hit in the first, so a server that searches that one alone passed | `search.other-parts` |
| 103 small changes of the server were made by a script, one at a time, and run against the table. Of those that compile, three showed that no accepted address had a local part of one letter, a digit in it or a label of one letter. Run again on the present table, 87 of the 103 compile and 82 fail in it. Three more fail in the Rust tests: two loosen what counts as a call in `mcp.rs`, and one lets a message arrive in a folder that does not exist. The last two change nothing that a caller sees: the store lets a fact count for 31 seconds, where the definition still ends it at 30, and the address is split at the last at sign, where a second one is refused in either part | `id.near` |
| No case had a grant that does not verify while the ledger fails, so a server that answers `refused` and reports nothing passed | Two more steps in `deny.ledger-fault` and two in `wait.ledger-fault` |
| **No two callers waited for different parts when one message arrived**, so a server that sends each of them the text of the first passed. Waits for headers and for a body were only ever refused | `push.parts` and `wait.parts` |
| **Every served code was in capitals and began with `QZ`**, so a server that takes the usual code of digits for no code, or that changes its letters, passed | `code.kinds` |
| No sender had a subdomain, a longer name with the same ending or a second at sign, so a server that cuts the domain short passed | `fact.sender-domain`, and the format page says which at sign counts |
| No case asked for an address that is only close to one of a mailbox, so a server that drops dots, or that falls back to the parent domain, passed | `id.near`, in reads, lists, waits and subscriptions |
| Some rules of the address form were in the Rust tests only | `id.form` |
| Only callers of codes asked for references alone | `list.code-only` also asks with the grants for everything, for headers and for bodies |
| Two rules of the wire were in the adapters and in no page: a word written as an object, and an optional member written as `null` | The format page, and a test of the second in `adapters.rs` |
| No page named the tenant of the policy, or that a call limit on a shared grant shows its use by others | Both are named |
| **The limit with a failing ledger was stated too narrowly.** It named only a caller at its own highest number. The shared bound and a clock that went back have the same effect, and then for any authenticated caller of the tenant | Both pages name all three. The order inside the gates is not changed |
| No grant had only one of the two actions that a list needs beside the field | `list.needs-both`, with two more grants, so the four signed files are a new set. A grant without the search action covers messages alone, because one that also names a folder is not valid. Servers without either check fail there |
| A preview was read and listed under a false condition, but no wait or subscription asked for one | `fact.condition.preview-event`. A server that takes the check as passed for preview events alone fails there |
| Every case with a fault in a fact asked for a code, so a server that heeds such a fault for codes alone passed | New steps in the six `fact.*.read` and six `fact.*.list` cases, and six new `fact.*.wait-parts` cases, for headers, a body and a preview. Servers that do so in reads, in lists and in events fail there |
| Headers and bodies were asked with a fault for answered waits alone, and with a false condition for streams alone | Six new `fact.*.push-parts` cases and `fact.condition.wait-parts`. A server that ignores a fault on such a stream and one that takes the condition as passed for such a wait fail there |
| **Nothing registered a wait after a clock went back.** A server that answers `unavailable` there tells every caller of the tenant which addresses exist, and it passed | `wait.clock-back` and `wait.monotonic-back`, for a known and an unknown address, with a caller that no grant covers among them. The example server was right. The format page says that this refusal leaves no record |
| No case showed that the end of one registration, or one withheld push, leaves the others alone | `idle.revoked-beside` and `push.withheld-beside` |
| No search text held a line feed, so a server that searches the headers line by line passed | A step in `search.other-parts` |
| The limit with a failing ledger said "without a grant". A caller that presents no grant gets the same reply for both addresses, and the monotonic clock counts as well | Both pages say that a grant is needed and name both clocks. The next review showed that its envelopes need only verify: one that is expired, revoked or issued to someone else is enough, and both pages now say so |
| **The six faults in a fact were asked of a code in answered waits alone,** so a server that ignores them for a code on a stream passed. The suite page said that both were covered | Six `fact.*.push` cases |
| A ledger that fails at an event or a tick was tried with an answered wait only, and the page of the waits did not name it. A server that then tells a subscriber `unavailable` shows that a message came which the grant hides | `push.ledger-fault`, and a row in the table of the suite page |
| No case showed that an answered wait or a lapse leaves the other registrations, their events and the times of their notices alone | `wait.beside` and `notice.beside` |
| A subscription for a folder that no mailbox has was stated and not tried | `push.unknown-folder` |
| No code, message ID or folder ended in a line feed, which a pattern that ends in `$` accepts in some languages | Steps in `code.form` and `id.names` |
| The format page said that a withheld permit is the last record. In `push.withheld-beside` it is the first of two | Corrected. The page also says that `during` acts the first time its point is reached |
| **Only the last grant of a chain was ever presented with a changed signature.** A server that checks that one alone takes a root that anybody wrote in the name of the owner, and it passed | Two more sessions, with the first grant damaged, and five steps in `deny.envelope`. The library checks every grant |
| The time never moved while the facts were read, so a server that decides at the time of the request passed | `deny.expired-observation`, `deny.revoked-observation` and `push.expired-observation` |
| No case showed that a fact that is not usable, a ledger that fails or a withheld use leaves the time of the notice alone | `notice.after-fact`, `notice.after-ledger-fault` and `notice.after-withheld` |
| The format page did not say which action the cause of a left-out row names. The operator noticed it while writing a case | It names the first asked field that is refused |
| No notice fell due at a tick at which the ledger fails | `notice.ledger-fault` |
| The format page said that an open registration stays so when the ledger fails, whatever its lifetime. `notice.ledger-fault` states the opposite, and is right | Corrected |
| No body, preview, code or search text ended in a blank, a line feed or a carriage return where the others did not already, so a server that trims a body passed | Steps in `read.preview`, `code.form` and `search.code` |
| No read named a folder that no mailbox has. A server that refuses it before the gate gives the same reply and another record | A step in `read.elsewhere` |
| The planned table of the data model left out 17 of the cases | All are in it |
| A server that takes its own cursor in capitals or small letters alike passes | Not changed. The table does not know the text of a cursor, so it cannot state another spelling of it. Such a cursor stands for the same place, caller and request, and shows nothing more |
| The suite page named only some of the denied lists that differ from the permitted one in more than one respect | It names what all of them differ in |
| No result of the DMARC check had a blank beside it, so a server that trims it passed | `fact.dmarc` and `fact.senders.list` |
| No good cursor was given back after the call limit was used up or the window had passed | `list.cursor-calls` and `list.cursor-expired` |
| Another accepted spelling of the address was asked for the code alone, so a server that writes the asked spelling into the headers passed | A read, a list and a subscription for headers in `id.domain-case` |
| No stored value held a double quote or a backslash, though anybody can send such mail. An adapter that does not escape them, and so lets a sender forge members of a reply, passed | Messages in `read.headers`, `read.body` and `search.other-parts` that hold them, with blanks at both ends of header values, characters outside ASCII and a body of more than 300 characters. The sender domain and the result of the DMARC check are tried with a line feed at the end |
| The page had no row, and the table no case, for a lifetime that passes or a clock that goes back between the commit and the use | The row, `push.lapsed-in-use` and `push.clock-back-in-use` |
| The reading of the revocations never grew too old by the wall clock alone | `age.over-wall` |
| No case showed that a place is free again once a used-up limit ended a registration, before its notice, or that a search text of exactly 256 bytes is accepted | `push.places-freed` and steps in `list.bounds` |
| The format page asked for a whole number as `limit`, which `1e2` is, and the test refuses it | The page asks for digits alone, without a fraction or an exponent. The test also refuses `2.0` |
| The page named too wide a condition for the wall clock outside the years of a receipt | The grants must form a sound chain. The review tried it on the server: otherwise both addresses get `unavailable` |
| **The pages named one state of a damaged ledger and left out two others that tell requests apart.** A usage count that cannot be read shows that a message exists which a condition hides, and a wall clock outside the years of a receipt shows which addresses exist | Both pages give the rule behind them, that not every refusal reads the same parts of the ledger, and all three states. The review tried both on the server. Not changed in the server or the ledger |
| Nothing asked for a `limit` above 4294967295, so a server that cut it down to its lowest 32 bits passed | `a_limit_that_does_not_fit_is_refused_and_not_cut_down`, for both adapters. The format page says that only the Rust tests ask for it |
| **The pages did not name a stored revocation that no longer verifies.** The gates then fail, and the refusal of an address that is not resolved is still recorded, so the two replies tell which addresses exist | Both pages name it. Tried on a copy with such a revocation: a read, a list, a search, a wait and a subscription each got `unavailable` for the known address and `refused` for the unknown one, on both adapters. Not changed in the server: a check before each request would also have to cover a ledger that can be read and not written |
| No read asked for the beginning of a stored message ID, or for one with a character more, so a server that takes either passed | Six reads in `read.elsewhere`, two of them with a folder that is only close |
| No served value held a carriage return, which ends a line of an event stream | Carriage returns in the messages with quotes, and terms with both line ends in `search.other-parts` |
| A search that takes a letter with an accent for the plain letter, or ignores a hyphen, passed | Three terms in `search.other-parts` |
| No address had a tab or a carriage return beside it | Three reads in `id.blank` |
| The format page did not give the range of `limit` | It does |
| A search text of six characters that are all hexadecimal stood in a digest by chance, with the new signed files | Four values were changed, and `no_case_shows_a_hidden_value` refuses such a text |
| Without `!registration.ended` in `events.rs` all tests pass | Not changed. The wait gate knows no such registration any more and refuses without a record, so the condition saves a call and guards nothing that can be seen |

The table now holds 196 cases with 1,669 steps. It had not been published before, so its version is still `v1`, with a new digest.

Guards that were removed on a copy of the repaired tree, each with exit 101:

| Guard removed | Failing tests |
| --- | --- |
| The refusal of references alone, `server.rs` | `every_case_runs_on_both_adapters_and_they_agree`, `paired_worlds_give_equal_bytes_and_no_marker`, 4 more |
| Its exception for an empty list of fields, which the gate refuses | `every_case_runs_on_both_adapters_and_they_agree`, 2 more |
| The release of an answered wait's place, `events.rs` | `every_case_runs_on_both_adapters_and_they_agree`, at `wait.place-freed` |
| The refusal of two references, `server.rs` | The same test, at `list.code-only` |
| 13 small changes that had gone unnoticed, one at a time | Eight now fail. No caller can see the other five with the values of the suite, and the first and the last of them change only the evidence digest of a receipt, which no case states: the server's own limit for the age of a fact, which the definition sets again at 30 seconds; one second for a clock that went back; the number of the first handle and the step between two; and `registration.ended` |
| A `limit` read with 64 bits and cut down to 32, in the REST or in the MCP adapter | `a_limit_that_does_not_fit_is_refused_and_not_cut_down` |
| Six more after the twenty-first: a message found by the beginning of its ID, or by a longer one; a carriage return written raw by the REST adapter, or dropped from a body; accents, and hyphens, ignored in a search | The same test, at `read.headers`, `read.body`, `read.elsewhere` and `search.other-parts` |
| One word of the format page | `the_format_page_defines_every_word_of_the_table` |
| Ten changes after the twentieth review, one at a time: subject and sender name trimmed; a body cut at 100 characters, or without its characters outside ASCII; quotes not escaped by the REST adapter; the asked spelling written into the headers; no call limit where a cursor is given; no look at the lifetime, at a clock that went back or at the wall clock at the use; a line feed cut from a fact | `every_case_runs_on_both_adapters_and_they_agree`, each at a case that was added or extended for it |
| The withholding by a failed last judgment, in the library's `wait/table.rs` | `every_case_runs_on_both_adapters_and_they_agree`, at `push.expired-in-use` alone |

Coverage was not measured again.

No gate behaved otherwise than the plan states. No finding of medium or higher severity is known to be open in this story's files.

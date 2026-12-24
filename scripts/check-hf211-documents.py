#!/usr/bin/env python3
"""Require the statements that HF-211 promises, and that the one it made false stays away.

Each statement must occur in its document, whatever the line breaks. The introduction of the status page
is held only by the words that name HF-211, so that another story can add to it. --self-test removes each
statement and restores the false one, one at a time in a temporary copy, and requires a failure for each.
A line that is added to a section in HELD later is not held.
"""

import argparse
from pathlib import Path
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
GUIDE = "docs/guides/run-broker.md"
INDEX = "docs/guides/README.md"
CONTRACT = "docs/reference/run-broker-contract.md"
RECORD = "docs/reference/run-broker-delivery.md"
STATUS = "docs/status.md"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


REQUIRED = [
    # The contract is proposed.
    Statement(CONTRACT, "proposed", "**Proposed. Brokkr does not support this contract, and nothing consumes it.** The server it describes does not exist."),
    Statement(CONTRACT, "unchecked", "**Handfest checks none of these duties.**"),
    # The guide: what exists, and the narrowing.
    Statement(GUIDE, "no server", "**No such server exists.**"),
    Statement(GUIDE, "no support", "Brokkr does not support it."),
    Statement(GUIDE, "two children", "It signs **two child grants** for the host's key, each with no further delegation:"),
    Statement(GUIDE, "claim grant", 'ALLOW broker.queue.claim ON queue "realm/alpha/queue/*" LIMIT 2 calls'),
    Statement(GUIDE, "append grant", 'ALLOW broker.run.append ON run "realm/alpha/run/*" LIMIT 100 calls'),
    Statement(GUIDE, "claims alone", "The first is for claims alone, in the queues of one realm, and its limit in calls is the number of claims."),
    Statement(GUIDE, "one chain", "The host presents one of the two chains for each call."),
    Statement(GUIDE, "one shared limit", "**One grant with both actions and one call limit counts appends as claims.**"),
    Statement(GUIDE, "lifetime", "**A limit is for the lifetime of the grant,** unless its text names a [period](../reference/windowed-limits.md). `LIMIT 100 calls` with `AND 2 calls in any 1 hour` below it gives two claims in every hour and 100 in all."),
    Statement(GUIDE, "limit of a parent", "**A parent's call limit counts the calls of all its children, appends included.** It also obliges every child to carry a call limit that is no higher."),
    Statement(GUIDE, "actions by resources", "**Each action that a grant allows applies to every resource of its kind that the grant selects.**"),
    Statement(GUIDE, "broker's pick", "**So a grant whose condition the front entry does not meet is refused on every claim from that queue,** until another host takes the entry."),
    Statement(GUIDE, "stop a host", "**To stop a host, revoke both of its grants.** If you revoke only the claim grant, the host still appends to the runs that are assigned to it."),
    # The guide: what the narrowed host is refused.
    Statement(GUIDE, "refusal: Claims a third time", "| Claims a third time | `profile_calls_exhausted` | 21 |"),
    Statement(GUIDE, "refusal: Claims in `beta`", "| Claims in `beta` | `profile_resource_not_matched` | 15 |"),
    Statement(GUIDE, "refusal: Cancels a run", "| Cancels a run | `profile_action_not_allowed` | 14 |"),
    Statement(GUIDE, "refusal: Presents a child with another realm, mor", "| Presents a child with another realm, more actions or a higher limit than the operator has | `attenuation_failed` | 1 |"),
    Statement(GUIDE, "refusal: Claims after its grant, or the operator'", "| Claims after its grant, or the operator's, was revoked | The revocation and the grant it names | 9 |"),
    # The guide: names.
    Statement(GUIDE, "one name", "A pattern without `*` covers one resource."),
    Statement(GUIDE, "whole realm", "A pattern that writes a whole realm name and the `/` after it before any `*` covers no other realm."),
    Statement(GUIDE, "kinds", "A grant for a queue never covers a run, or the reverse, whatever its pattern matches."),
    Statement(GUIDE, "early star", "**A pattern whose `*` comes before the `/` after a realm name covers more than one realm.**"),
    Statement(GUIDE, "two guards", "Each of the two refuses by itself."),
    # The guide: one table for one definition.
    Statement(GUIDE, "own gates", "**Each table is used only with the gates of its own definition.**"),
    Statement(GUIDE, "own endpoint", "stay together as one unit behind their own endpoint or deployment"),
    Statement(GUIDE, "chosen by nothing", "**Nothing in a request, its grants included, chooses the pair.**"),
    # The delivery record.
    Statement(RECORD, "scope", "every result below is of an example whose store is in memory."),
    Statement(RECORD, "measured revision", "| Last change to code and tests before the story was joined, and gates, coverage and guard removals measured here | `385e240247f8b28cac0d148966e11c1abc69caf8` |"),
    Statement(RECORD, "guard removals", "## Guard removals"),
    Statement(RECORD, "guards: result", "Each copy compiled and the named test failed. All 51 copies are deleted."),
    Statement(RECORD, "guards: held queue", "**A held queue or run refuses at once** has no row."),
    Statement(RECORD, "guards: pairing", "The rule that a table goes only with the gates of its own definition is a duty of the contract."),
    Statement(RECORD, "no support", "Brokkr supports nothing described here."),
    # The two pages that list what there is.
    Statement(STATUS, "introduction", "an example of a run broker (HF-211)"),
    Statement(STATUS, "row", "| Run broker decided on grants (HF-211) | **Example of a proposed server** |"),
    Statement(STATUS, "row: no support", "No such server exists, and Brokkr does not support it."),
    Statement(INDEX, "row", "[Let a Worker Host Do Less Than You](run-broker.md)"),
]

# Sections in which every line was held when the story ended: each paragraph, each point and each row of a table but its head.
HELD = {
    (GUIDE, "## 4. The order, and what a failure leaves"): [
        "The broker decides through the [resource gate](embedding-facts.md#9-enforce-on-your-own-resource). Its own change comes last.",
        "| 1. Map | The broker finds the operation in its table and checks the form of the names |",
        "| 2. Verify | It verifies the signatures of the one chain that was presented for this call |",
        "| 3. Judge without the store | The gate judges the grants, revocations, signed `ALLOW` and `ON` terms and the trust policy |",
        "| 4. Hold and read | The broker takes the queue or the run without waiting, checks its preconditions and reads the platform label |",
        "| 5. Commit | The ledger judges everything again, records the decision and charges a permit |",
        "| 6. Change | **Only after a committed permit** the broker changes its store or discloses the run |",
        "| 7. Release | The hold ends |",
        "| Before the commit | Nothing is permitted or charged. A refusal is recorded. An interruption records nothing | Unchanged |",
        "| **The broker cannot read the label** | `resource_unavailable`, nothing charged | Unchanged |",
        "| The ledger returns an error | **Unknown.** An error does not say that nothing was recorded | Unchanged |",
        "| After the commit, the broker's change fails, is interrupted or is never confirmed | The permit and its charge stand. **There is no refund** | Unchanged, or unknown to the caller. Nothing reconciles the two |",
        "* **A failed read refuses every grant, with or without a condition.** The label is read while the view is opened. The gate alone would permit a grant that needs no fact, so a broker that reported the failure later could act after it.",
        "* **A caller whose realm the broker does not serve is turned away with nothing recorded,** like one that it cannot authenticate. Every other refusal is recorded.",
        "* **The denial of an operation that is not in the table reads no stored revocation,** even when the caller presented grants, because the broker has not looked at them. So it is recorded even where a stored revocation fails its authentication and an operation of the table gets a ledger error. It permits nothing and charges nothing.",
        "* **In the example, a call that is interrupted while it holds a queue or a run leaves it closed for good,** before the commit as after it. No later call on it is permitted.",
        "* `resource_unavailable` also covers the broker's own preconditions: an unknown name, an empty queue, a cancelled run, a run of another host, a stale head or a queue or run that another call holds. The cause is in the broker's own log, and the caller learns only that it was refused.",
        "* A repeated request is a new decision with a new charge.",
        "* **A receipt shows that an operation was permitted.** It does not show that it took effect, which entry was claimed or what was appended.",
    ],
    (CONTRACT, "## What it would have to supply"): [
        "* **Authentication of every caller.** It gives one actor key and one realm, through a mapping that the server controls.",
        "* **One hold for each queue and each run,** shared by every endpoint over that store. From before the server reads what a decision depends on until its own change has ended, nothing else can change it.",
        "* **A fresh, unpredictable blinding value of 32 bytes** for each decision.",
    ],
    (CONTRACT, "## What it would have to hold"): [
        "* **The runs, queues, assignments, heads, cancellations and platform labels,** each read from its own store under the hold. A label is only as good as whoever set it there.",
        "* **Names of one form.** It accepts a realm, queue or run name only as an ASCII letter or digit and then at most 127 letters, digits, `.`, `_` or `-`. With `/` or `*` in a name, a pattern in a grant could cover what its issuer did not mean.",
        "* **Names that it never uses again for something else.** A grant names a resource by its ID alone, so a run, queue or realm that took an old name would inherit every grant for it. Names are compared byte for byte.",
        "* **The trust policy,** bound to the caller's realm, with rules for a realm that name only the resources of that realm.",
        "* **For each definition revision it serves, one table, that definition and their gates as one unit** behind its own endpoint or deployment.",
        "* **One ledger for all writers of a grant,** apart from the transaction of its own store. Limits count only what that ledger holds.",
    ],
    (CONTRACT, "## What it would never do"): [
        "* Let a client or a worker host reach the store by another path, or write the policy, the definition, the table or the ledger.",
        "* Take a caller, a realm, an assignment or a platform label from the request it is deciding.",
        "* Act for an operation that its table does not hold.",
        "* **Use a table with a gate of another definition, or pick the pair from anything in a request, its grants included.**",
        "* **Act after a read of its own state has failed,** whether or not a grant needs that value.",
        "* Change or disclose anything before a permit is committed, or keep a permit for a later call.",
        "* **Act where a precondition of the table's row does not hold under the hold,** whatever the grant allows. In the proposed table: append to a run that is not assigned to the caller's key, or where the head that the caller states is not the stored head, and claim from a queue with no waiting entry.",
        "* Append to or cancel a run that has ended.",
        "* Change a table without a new definition revision that issuers sign into new grants.",
    ],
    (CONTRACT, "## Duties of every embedding server"): [
        "The server also keeps every [duty to the gate](../guides/embedding-facts.md#your-duties-to-the-gate) of the embedding guide. Among them: it bounds every wait, its clock, revocation authenticator and witness never wait for a hold or for the ledger, and it attaches the authenticator of stored revocations to every ledger handle.",
        "It has to bound its request rate, because every refusal adds a row to the ledger.",
    ],
    (CONTRACT, "## What the contract leaves open"): [
        "* A failed or interrupted change after a committed permit stays charged. The server cannot tell a caller from the receipt whether a change took effect.",
        "* A repeated request is a new decision with a new charge. [Identified operations](operations.md) answer a retry with the recorded decision, but the resource gate that this example uses takes no identity.",
        "* Following a run is a stream of reads. `run.view` decides one read. A server that lets a caller follow a run rechecks each line with a [wait gate](../guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects), which this example does not use.",
        "* Listing runs, enqueue, reindex and migrate have no row in the table.",
    ],
    (RECORD, "## What ran here, against the synthetic fixture"): [
        "The tests are in `run_broker_mapping_tests` and `run_broker_tests` of `handfest-pep` and in `run_broker_ledger_tests` of `handfest-cli`.",
        "| SC-001 | Met | `each_operation_takes_effect_only_after_its_permit_is_recorded_and_charged` |",
        "| SC-002 | Met | `what_does_not_map_is_refused_before_the_gate_and_recorded_in_fixed_words`, `an_unknown_operation_or_a_malformed_name_maps_to_nothing` |",
        "| SC-003 | Met | `the_definition_declares_exactly_what_the_table_maps`, `the_table_belongs_to_one_frozen_revision`, `each_operation_maps_to_its_own_row`, `a_grant_of_one_revision_permits_nothing_under_another` |",
        "| SC-004 | Met | `the_shipped_command_revokes_and_audits_what_the_broker_records`, which runs the built `handfest` |",
        "| SC-005 | Met | `a_limit_of_two_calls_gives_two_claims_and_appends_use_none_of_them` |",
        "| SC-006 | Met | `a_narrowed_grant_covers_no_other_realm_and_no_administrative_operation`, `a_child_that_is_wider_than_the_operators_grant_is_refused_as_a_chain`, `a_revoked_child_or_parent_refuses_the_next_call`, `an_envelope_that_does_not_verify_is_refused_and_names_no_grant` |",
        "| SC-007 | Met | `a_pattern_without_a_star_before_its_realm_ends_covers_no_other_realm_name_or_kind`, `a_broad_grant_gives_a_caller_of_one_realm_nothing_in_another`, `a_caller_without_a_realm_that_is_served_is_turned_away_unrecorded` |",
        "| SC-008 | Met | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it`, `what_a_client_states_changes_neither_the_reply_nor_the_receipt`, `a_condition_on_the_platform_is_judged_on_the_stored_label`, `a_label_that_is_30_seconds_old_at_the_commit_is_refused` |",
        "| SC-009 | Met | `a_store_that_fails_before_the_decision_refuses_every_grant_without_a_charge`, `a_change_that_fails_after_the_permit_keeps_its_charge_and_changes_nothing`, `a_call_that_is_interrupted_before_its_decision_leaves_no_record_and_closes_what_it_held`, `a_call_that_is_interrupted_in_its_change_keeps_its_charge_and_closes_what_it_held`, `an_error_of_the_ledger_at_the_decision_leaves_the_store_unchanged`, `an_error_of_the_ledger_at_an_early_denial_is_not_answered_as_a_refusal`, `an_operation_that_does_not_map_is_recorded_whatever_revocations_are_stored`, `two_claims_at_once_take_the_one_entry_once`, `a_run_is_held_from_before_its_observation_until_after_its_change` |",
        "| SC-010 | Met | `scripts/check-hf211-documents.py`, also with `--self-test` |",
        "| SC-011 | Met | `the_example_names_no_socket`, and the sections on gates and coverage below |",
        "| SC-012 | Met for the copies and for failures outside the story. The review comes after this record | The guard removals below. Every disposable copy is deleted |",
        "The broker tells a caller only that it was refused. So the tests compare the code and the reason in the ledger with the causes in the broker's own log. For the cases of SC-006 and for a used-up limit that is the typed cause of the gate. It tells the three ways to widen a child apart, which the recorded reason does not.",
    ],
    (RECORD, "## What a real integration still has to show"): [
        "A run of the example shows what Handfest decides, records and charges when the broker keeps its duties. Nothing here shows any of these:",
        "* that a real server authenticates its callers and gives each one key and one realm,",
        "* that clients and hosts have no other path to a real run store,",
        "* that a real store holds a queue or a run still from the first read until the change has ended, across processes and hosts,",
        "* what a real server's transaction leaves after a crash between the ledger commit and its own change,",
        "* that platform labels, assignments and heads in a real store are true and current,",
        "* that names are never used again,",
        "* that clocks, blinding values and one shared ledger work on a real host, under its real load,",
        "* that these four operations, their names and their preconditions fit what the Brokkr side needs.",
        "Issues 61 of this repository and 1463 of brokkr were not read, because no phase of this story had network access. The four operations follow the account of the proposal in the commission of this story.",
    ],
    (RECORD, "## Outstanding operator decisions"): [
        "None blocks this story. These remain with the operator:",
        "* Whether to put the [contract](run-broker-contract.md) before the Brokkr side, and in which form.",
        "* Whether a later table should add enqueue, reindex, migrate or a list of runs. Each is a new definition revision.",
        "Where more than one answer was defensible, the safer one was taken. The [specification](../../specs/084-hf-211/spec.md#clarifications) and the [research](../../specs/084-hf-211/research.md) hold every alternative. Those that an embedder would notice:",
        "| The table is code, bound to one definition digest | A file that an operator edits, which could change what a signed grant permits |",
        "| A second revision has its own endpoint | One entry that picks the table by the definition that the grants pin |",
        "| A failed read of the label refuses every grant | Permit a grant that needs no label, as the gate alone does |",
        "| Assignment, head and cancellation are preconditions | Facts, which a grant could leave out |",
        "| A claim takes the front entry without reading the grant, so a grant whose platform condition that entry does not meet is refused until another host takes it | Search the queue for an entry that the grant allows, which tells the host what is waiting (HF-204) |",
        "| A held queue or run refuses at once | Wait, for a bounded time |",
        "| Claims and appends take two grants | One grant with a sum over a claim count that the broker reports |",
        "| The charge comes before the change, with no refund | Reserve, act and confirm, which needs operation identities (HF-207) |",
    ],
    (RECORD, "## Gates"): [
        "Run on a copy of the measured revision with its own target directory, on eight cores with a load average between 47 and 118.",
        "| `cargo fmt --all -- --check` | 0 | |",
        "| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 0 | |",
        "| The same with `--all-features` | 0 | |",
        "| `cargo test --workspace --locked --offline --no-fail-fast`, first run | 101 | 2198, and 1 failed |",
        "| The same, second run | 101 | 2198, and 1 failed |",
        "| The same, third run | 0 | 2199 |",
        "| The same with `--all-features` | 0 | 2223 |",
        "| `cargo run --locked --offline -p handfest-pep --example run_broker` | 0 | |",
        "No test was ignored, and no test of this story and none in `hf903_http_tests` failed.",
        "**Two tests outside this story failed, each once,** under a load average that went above 75 in the first run and above 110 in the second:",
        "* First run, `audit_snapshot_stays_consistent_under_concurrent_writes` in `ledger_tests` of `handfest-ledger`: `Storage(\"ledger busy: ... could not be read within the 5 s wait for writers\")`.",
        "* Second run, `tmux_caller_returns_by_cutoff_with_held_owner` in the unit tests of `handfest-approver`: `called Option::unwrap() on a None value` in the shared setup of that file (`tmux_attempt_tests.rs:72`). The test works with a budget of 120 milliseconds.",
        "Each passed in the two other default runs and with all features. This story changes nothing in either crate. An earlier default run, at `e80e215`, had two other failures in `mcp_tests` of `handfest-mcp`, `pending_request_observes_cancellation_and_client_eof_on_silent_upstream` and `tools_call_permit_forwards_verbatim_relays_response_and_persists_receipt`. Both passed in all four runs here. Their output was not kept. Whether the waits of these four tests hold under load is for HF-103 to judge.",
        "The example permits two claims, refuses the third as `profile_calls_exhausted`, permits an append, and refuses a cancel as `profile_action_not_allowed` and an enqueue as `unmapped_operation`.",
        "These ran in the checkout with the documents of the story in place, each with exit 0:",
        "* `python3 -I scripts/check-hf211-documents.py`, also with `--self-test`, and the checks of HF-202, HF-203 and HF-205.",
        "* `git diff --exit-code` from the planning base for all library sources, the Cargo files, the example definitions and the core and ledger fixtures. No existing test file is changed or removed.",
        "The added lines outside `specs` that name Brokkr were read. None says or implies that Brokkr supports the mapping, the contract or any Handfest check.",
        "Every file is below the limits of the house rules. The largest example file is `broker.rs` with 290 lines and the largest test file `run_broker_tests.rs` with 739.",
    ],
    (RECORD, "## Coverage of the added code"): [
        "Measured with `cargo +nightly-2026-10-22 llvm-cov --branch` over the three test targets of the story and a run of the example, once with default and once with all features, in a disposable copy. No other target compiles these files.",
        "| Lines of the example | 400 | 400 | 400 |",
        "| Branch arms of the example | 12 | 12 | 12 |",
        "In the test files 7 lines and 9 branch arms are unreached. Each is the failing side of an assertion that holds, for example the count of rows when it is not one.",
    ],
    (RECORD, "## Sentences made false"): [
        "Found by a search of all guides, references, architecture pages and source comments. No source comment became false.",
        "| [Status page](../status.md), introduction | \"and the choice of one grant among several chains (HF-205) added since.\" | Restated. It names the run broker example (HF-211), which has its own row |",
        "| [Product brief](../product-brief.md) | Three rows | [Left unchanged](#stale-documents-left-unchanged) |",
        "The [plan](../../specs/084-hf-211/plan.md#sentences-and-comments-made-false) also lists the sentences that were checked and stay true.",
        "Two more stay true and are not in that list. The [security model](../security-model.md) and the [command reference](cli.md) say that a denial reads no stored revocation where no mandate chain is available. They describe the ledger and the shipped commands. The example's denial of an unmapped operation gives the ledger no chain either, but its caller may have presented one, which a shipped proxy would check against the stored revocations. The [guide](../guides/run-broker.md#4-the-order-and-what-a-failure-leaves) states the difference.",
    ],
    (RECORD, "## Where the code differs from the plan"): [
        "The approved plan is kept as it was. None of these changes what the broker permits, records or charges.",
        "| The interface names the reply of a view `Viewed(RunView)` | `Viewed(Run)`, a copy of the stored run |",
        "| The broker's log holds the causes of views that did not open | `Broker::refusals` also keeps the typed cause of each refusal by the gate, for the operator only |",
        "| A claim cannot fail once it is permitted (T004) | `claim` returns an error for an empty queue. The broker cannot reach it, because it checks for a waiting entry under the same hold. A test calls it directly |",
    ],
    (RECORD, "## Rechecks with other stories"): [
        "Each row is repeated on the tree that holds both changes, whichever merges first. HF-206, HF-207 and HF-212 were read at `refs/operator/`. HF-204 and HF-208 have no ref. No code of another story is copied. `run_broker` names the example directory.",
        "Three places meet in several rows. This story restates the introduction of `docs/status.md`, adds a row there and adds a row to `docs/guides/README.md`. A merge keeps the additions of both sides: one introduction that names each, and every row.",
        "| HF-103 | `crates/handfest-http/tests/hf903_http_tests.rs`, `run_broker_tests`, `docs/status.md`, `docs/guides/README.md` | It owns the load-sensitive target, which this story does not change. Repeat the two tests of concurrent calls under its changes |",
        "| HF-204 | `run_broker/mapping.rs`, `broker-runs-v1.json`, `store.rs`, the guide, `docs/status.md`, `docs/guides/README.md` | A list operation is a new row and a new definition revision. A claim takes the broker's pick without reading the grant, unless a later story searches the queue |",
        "| HF-205 | `run_broker/broker.rs` (`handle`), pep `resource.rs`, the guide, `docs/status.md` | It is on the base. If its selection later admits profiled grants, a host's claim and append grants could be chosen for it, and the one-chain statement changes |",
        "| HF-206 | `run_broker/fixture.rs`, `run_broker_tests`, the guide, `check-hf211-documents.py`, ledger `write_resource.rs`, `docs/status.md`, `docs/guides/README.md` | A claim grant with a limit over a period must be charged on the gate's write path, or refused there. The statement that a limit is for the lifetime of the grant changes with its required sentence. Settled: `a_limit_over_a_period_holds_for_claims`, and the guide names both kinds |",
        "| HF-207 | `run_broker/broker.rs`, `run_broker_tests`, `run_broker_ledger_tests`, the contract page, `docs/status.md`, `docs/guides/README.md` | A repeated claim has no identity and is charged again. Run the example, its tests and `handfest audit` on a ledger before and after its opt-in upgrade. Settled: `hf207_the_broker_goes_on_after_the_upgrade_of_its_ledger`, and the contract page names the identified operations |",
        "| HF-208 | `run_broker/broker.rs`, `mapping.rs`, the guide, the contract page, `docs/status.md`, `docs/guides/README.md` | Following a run is a stream. `run.view` is one read decided at its time. A follow operation is a new row with its own rechecks. Settled: the contract page names the wait gate for it, and the example has no such row |",
        "| HF-212 | `run_broker/broker.rs` and `store.rs`, core `gate/resource.rs`, ledger `write_resource.rs` and `sqlite.rs` (`record_denial`), pep `lib.rs`, `specs/architecture.md`, `docs/status.md`, `docs/guides/README.md` | A replay of a broker refusal needs to know that the view did not open. The precondition is only in the broker's log. An unmapped denial has no recorded inputs. Check both against what it says is captured. Settled: the gate and pre-gate denials are not captured, and [replay](decision-replay.md) reports them as `no_record` and `pre_gate_denial` |",
        "After each merge run `check-hf211-documents.py` with `--self-test`, the checks of HF-202, HF-203 and HF-205, and the document check of the other story.",
    ],
    (RECORD, "## Stale documents, left unchanged"): [
        "These are refreshed once before the release rehearsal.",
        "| [Product brief](../product-brief.md) | HF-211, \"Brokkr capability broker integration\", \"Proposed\" | The Handfest side exists as an example. The integration does not |",
        "| The same | Gap \"Brokkr as a capability broker\", \"None yet. HF-211 proposes the Handfest side.\" | The same |",
        "| The same | `handfest-mcp`, \"The Brokkr broker adapter is proposed (HF-211).\" | The example is in `handfest-pep`, and no adapter of `handfest-mcp` is planned |",
        "The [P-256 review packet](p256-review-packet.md) lists no file that this story adds or changes, so it gains no stale row.",
    ],
}

# The guards that were removed. What each removal failed changes with every measurement and is not held.
REMOVED = {
    "SC-001": [
        "Perform the effect while the view is opened",
    ],
    "SC-002": [
        "Map an unknown operation to the first row",
        "Drop the check of the name",
        "Record the operation that the client named",
        "Record an unmapped call at time 0",
        "Verify the envelopes before mapping",
    ],
    "SC-003": [
        "Change the summary of a row and not the definition",
        "Drop a precondition from a row and not from the definition",
        "Change a meaning and keep the digest",
        "Declare an action that the table lacks, with both digests renewed",
        "Resolve a pin to any revision of the same ID (core)",
    ],
    "SC-004": [
        "Open the ledger without the authenticator",
    ],
    "SC-005": [
        "One grant for claims and appends with one limit",
    ],
    "SC-006": [
        "Perform the effect without reading the outcome",
        "Case: name alpha instead of beta",
        "Case: the caller of beta has the grant for beta",
        "Case: the grant allows the cancel",
        "Case: the child keeps to the realms of its parent",
        "Case: the child keeps to the actions of its parent",
        "Case: the child keeps to the limit of its parent",
        "Case: the child is not revoked",
        "Case: the parent is not revoked",
        "Case: the signature is the genuine one",
        "Log another cause than that of the gate",
        "Log another cause for an unverified call",
    ],
    "SC-007": [
        "A realm's rules name every realm",
        "Drop the comparison of the realms in the lookup",
        "Choose the gate by the realm that the request names",
        "Ignore the signed ALLOW and ON terms before the view (core)",
        "Map before the realm of the caller is checked",
        "Verify the envelopes before the realm of the caller is checked",
    ],
    "SC-008": [
        "Drop WaitingEntry",
        "Drop NotCancelled",
        "Drop Assigned",
        "Drop HeadStored",
        "Drop Exists: take any queue or run where the name is unknown",
        "Take the label from the claims",
        "Take the head from the claims",
        "Take the assignment from the claims",
        "Give a missing label a value",
        "Accept a label for 60 seconds",
    ],
    "SC-009": [
        "Perform the effect after an error of the ledger",
        "Change the store before the fault is read",
        "Turn a failed read into an unknown field",
        "Release the queue after its front entry was read",
        "Release the run before its change",
        "Answer a refusal although the denial of an unmapped call was not recorded",
        "Answer a refusal although the denial of an unverified call was not recorded",
        "Take a lock that a panic has poisoned",
        "Read the stored revocations before the denial of an unmapped call",
    ],
    "SC-011": [
        "Name a socket type",
    ],
}
REQUIRED += [
    Statement(document, f"{heading}: {line[:60]}", line)
    for (document, heading), lines in HELD.items()
    for line in [heading, *lines]
]
REQUIRED += [
    Statement(RECORD, f"guard: {change}", f"| {criterion} | {change} |")
    for criterion, changes in REMOVED.items()
    for change in changes
]

# The end of the introduction before this story, which named no later addition.
FALSE = [Statement(STATUS, "old ending", "(HF-205) added since.")]


def flat(text: str) -> str:
    return " ".join(text.split())


def problems(root: Path) -> list[str]:
    """Names every missing statement and every false one below root."""
    documents = {statement.document for statement in REQUIRED + FALSE}
    texts = {name: flat((root / name).read_text(encoding="utf-8")) for name in documents}
    found = [
        f"{name}: missing: {subject}"
        for name, subject, text in REQUIRED
        if flat(text) not in texts[name]
    ]
    found += [
        f"{name}: false: {subject}" for name, subject, text in FALSE if flat(text) in texts[name]
    ]
    return found


def self_test() -> list[str]:
    """Breaks one thing at a time in a copy. Returns what went unnoticed."""
    missed = []
    with tempfile.TemporaryDirectory(prefix="hf211-documents-") as made:
        copy = Path(made)
        for name in {statement.document for statement in REQUIRED + FALSE}:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, copy / name)

        def require(name: str, changed: str, expected: str) -> None:
            path = copy / name
            whole = path.read_text(encoding="utf-8")
            path.write_text(changed, encoding="utf-8")
            if expected not in problems(copy):
                missed.append(expected)
            path.write_text(whole, encoding="utf-8")

        # Only the first occurrence goes, so that a statement cannot hide behind a second one.
        for name, subject, text in REQUIRED:
            whole = flat((copy / name).read_text(encoding="utf-8"))
            require(name, whole.replace(flat(text), "", 1), f"{name}: missing: {subject}")
        for name, subject, text in FALSE:
            whole = (copy / name).read_text(encoding="utf-8")
            require(name, f"{whole}\n{text}\n", f"{name}: false: {subject}")
    return missed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true", help="show that each check can fail")
    found = problems(ROOT)
    if parser.parse_args().self_test and not found:
        found = [f"unnoticed: {item}" for item in self_test()]
    for item in found:
        print(item, file=sys.stderr)
    if not found:
        print(f"{len(REQUIRED)} statements and {len(FALSE)} false sentence checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

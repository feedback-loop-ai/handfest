#!/usr/bin/env python3
"""Require the statements that HF-204 promises, and that none it made false comes back.

Each statement of FR-018 must occur in its document or source comment, whatever the line breaks. No
sentence that the list gate made false may stand there, and no library file that HF-204 added or
changed may hold a print or log macro. --self-test removes each statement, restores each false
sentence and adds each macro, one at a time in a temporary copy, and requires a failure for each.
"""

import argparse
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
ARCHITECTURE = "ARCHITECTURE.md"
SPEC_ARCHITECTURE = "specs/architecture.md"
GUIDE = "docs/guides/embedding-facts.md"
INDEX = "docs/guides/README.md"
PROFILES = "docs/guides/domain-profiles.md"
RECEIPTS = "docs/reference/decision-receipts.md"
TRUST = "docs/reference/trust-policy.md"
SECURITY = "docs/security-model.md"
STATUS = "docs/status.md"
RECORD = "docs/reference/list-gate-delivery.md"
REPLAY = "docs/reference/decision-replay.md"
CORE = "crates/handfest-core/src"
LEDGER = "crates/handfest-ledger/src"
PEP = "crates/handfest-pep/src"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


REQUIRED = [
    Statement(REPLAY, "replay of a list denial", "For a denial, replay goes by the refusal code in the receipt: code 1 is `pre_gate_denial`, codes 2 to 30 are `no_record` and codes from 31 are `no_profiled_record`. Code 1 is given, for example, for a cursor that does not match, for a collection that could not be read and for grants that do not resolve."),
    Statement(GUIDE, "introduction", "Lists and searches over many resources have [a gate of their own](#11-list-and-search-your-own-resources)."),
    Statement(GUIDE, "lists go to the list gate", "It filters no rows: **lists and searches go through the list gate**, `ListGate`, in [section 11](#11-list-and-search-your-own-resources)."),
    Statement(GUIDE, "failed source", "every field the grants need is then unknown. A decision on one request is refused. A list leaves out the row that it asked about, and the call can still be permitted."),
    Statement(GUIDE, "replay functions of a list", "A list is replayed with `screen_list`, `refuse_list_source` and `authorize_list`."),
    Statement(GUIDE, "resource of a value", "In a list that is the row of the question"),
    Statement(GUIDE, "two answers of one source", "Two answers from one source fail, even if they are equal and even if your code ignored the error on insertion: a decision on one request is refused, and a list leaves the row out."),
    Statement(GUIDE, "duties with both gates", "The same duties hold with the list gate, which takes over the same others. [Section 11](#11-list-and-search-your-own-resources) adds its own."),
    Statement(GUIDE, "terms before the source of a list", "The list gate judges them first for the action of each field that it reads. Its question for the list action names a row on which they were not judged for that action."),
    Statement(GUIDE, "this request in a list", "In a list, \"this request\" is the question put to you. It names one judged action, which can be the list action on a row. The answer holds for that action and no other, and a value that a signed sum reads must be the same for every judged action."),
    Statement(GUIDE, "published page total", "A permitted list puts the total of its returned rows there, also of a field that the caller may not read."),
    Statement(GUIDE, "condition met", "For a decision on one request, the verdict and the code also tell the holder of a receipt whether the signed condition was met. **A permitted list does not show that any row met a signed condition.**"),
    Statement(GUIDE, "digest and rows", "For a decision on one request, the evidence digest covers every observed value that was reached. For a list, it covers the facts of rows and the result only through a value derived from the call secret."),
    Statement(GUIDE, "replay of a list", "A decision of the list gate also needs its query, its call record, its call secret and the cursor key."),
    Statement(RECEIPTS, "one receipt for a list", "A list call has one receipt, and no judgment of a row has a receipt of its own."),
    Statement(RECEIPTS, "writers", "Only the ledger methods of the [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource) and of the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources) record one of a profile-aware decision."),
    Statement(RECEIPTS, "list producers", "the list functions (`gate::screen_list`, `gate::authorize_list`, `gate::refuse_list_source`)"),
    Statement(RECEIPTS, "list functions", "- **List functions:** The ledger of the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources) judges with these. `screen_list` runs every check that needs no row: those of `screen_resource` for the list action on the collection, the form of the request, the signed `ALLOW` terms for the action of each field that the call reads, conditions on `context.time`, and the cursor. If it returns a clear screen, nothing has been permitted. `authorize_list` runs the same checks, judges every row, takes the page and applies the limits to its totals. `refuse_list_source` is for a collection that could not be read or has more than 1,000 candidates. The refusals of the request's form, of the cursor and of the collection have code 1. A row that is left out appears in no receipt."),
    Statement(RECEIPTS, "policy producers", "`screen_resource` and `screen_list` ask the policy before any observation, and `authorize_resource` and `authorize_list` ask it again."),
    Statement(RECEIPTS, "write path of a list", "- **HF-204 (delivered):** The ledger write path of the list gate, in the same tables. It records one decision for each list call, with one call and the totals of the returned rows as its charges. No new code, scope or frame."),
    Statement(RECEIPTS, "list delta", "For a list call the delta is the total over the returned rows."),
    Statement(RECEIPTS, "code 29", "comes only from an operator's [trust policy](trust-policy.md). The list gate gives it for the collection, after the signed `ALLOW` and `ON` terms and before the collection is opened. Otherwise it comes after a permit of the grants, or,"),
    Statement(RECEIPTS, "codes 14 and 15 of a list", "The list gate gives them before the collection is opened."),
    Statement(RECEIPTS, "codes of the list methods", "Those of the list gate record codes 31 to 34 and never 35 to 47: such a fault of a row's facts leaves the row out."),
    Statement(RECEIPTS, "digest scope", "over the set of inputs that the evaluator recorded through the decision's completion or first failing check. For a decision on one request that is every input actually consulted. For a list call, the rows, their facts and the result enter it only through the derived blinding value."),
    Statement(RECEIPTS, "digest of a list refusal", "A denial of the list gate with one of these three codes covers only the checks before the collection is opened."),
    Statement(RECEIPTS, "scopes of a list", "The list functions add scopes 21 and 22 and never 23."),
    Statement(RECEIPTS, "replay inputs of a list", "**A decision of the list gate** needs the signed chain, the definition, the policy and both tenants as above, and also the description of the collection, the query, the call record, the call secret and the cursor key. The query is the request with its cursor. `ListRecord` is the call record: it holds the candidates with each set of facts under the action it was asked for, the fault of the source if there was one, the causes of the rows that were left out, and the revocations and usage that were read. The time and the previous hash are in the receipt. | Decision | Reproduce with | | --- | --- | | A refusal before the collection was opened | `screen_list` | | A collection that could not be read, or has too many candidates | `refuse_list_source`, with the recorded fault | | A refusal at the decision that the opened collection had not met yet, such as a new revocation or a closed time window | `screen_list` or `authorize_list` | | A permit, or a refusal by a limit | `authorize_list` | | Envelopes that did not verify | `refuse_unverified_resource`, with no grants | The evidence digest of a list receipt is checked this way, by rebuilding the derived value with the list function. The evidence entries alone are not enough."),
    Statement(RECEIPTS, "published amount", "The amount of a summed field is the exception. The permit of one request [publishes it](#charge-rules). A permitted list publishes the total over the returned rows, also of a field that the caller may not read."),
    Statement(RECEIPTS, "offline comparison", "offline and without network access. For a decision on one request this needs no gate re-execution. For a list, the derived blinding value must first be rebuilt from the call record with the list function."),
    Statement(RECEIPTS, "derived blinding", "A list receipt binds a value derived from the call secret and the statement of the call, so all of this holds for the call secret."),
    Statement(RECEIPTS, "source and time of row facts", "For a list, the source and time of a row's facts are covered only through the derived blinding value."),
    Statement(TRUST, "row rules", "In a list, a rule on a row leaves that row out and does not refuse the call."),
    Statement(TRUST, "no rule for a row", "A row of a list is left out."),
    Statement(TRUST, "order of the list gate", "So does the list gate."),
    Statement(TRUST, "list gate", "Lists and searches go through the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources), which always has a policy too."),
    Statement(TRUST, "when the policy is asked", "**When the resource gate asks the policy.** After the signed `ALLOW` and `ON` terms"),
    Statement(TRUST, "when the list gate asks", "* **When the list gate asks the policy.** For the list action on the collection, after the signed `ALLOW` and `ON` terms and before the collection is opened. For each field action on a row, after the candidates are read and before a fact of that row is asked for. A row that a rule does not admit is left out. So a policy needs a rule for the list action on the collection and for each field action on the rows."),
    Statement(TRUST, "list calls under a policy", "So do `ListGate`, and `screen_list` and `authorize_list` under it."),
    Statement(PROFILES, "list gate row", "| `ListGate` (Rust, `handfest-pep`) | Enforces a profiled grant on a list or search of rows that your server owns: it returns only rows whose fields the caller may read, and records and charges one decision for each call. See [List and search your own resources](embedding-facts.md#11-list-and-search-your-own-resources) |"),
    Statement(PROFILES, "list gate enforces", "So does one that embeds the [list gate](embedding-facts.md#11-list-and-search-your-own-resources), for lists and searches."),
    Statement(PROFILES, "old chain and lists", "For lists and searches the list gate does the same."),
    Statement(PROFILES, "second item", "Now a second item from the same source fails with `profile_duplicate_observation`: a decision on one request is refused, and a list leaves the row out."),
    Statement(INDEX, "list task", "| List or search the resources of your server and show only what a profiled grant lets the caller read | [List and search your own resources](embedding-facts.md#11-list-and-search-your-own-resources) |"),
    Statement(SECURITY, "added stories", "lists filtered by row added since by HF-204"),
    Statement(SECURITY, "which gate refuses", "Enforcement goes through the resource gate (next item). It refuses facts that are absent"),
    Statement(SECURITY, "enforcement of lists", "Lists and searches go through the list gate (HF-204, below), where a row whose facts fail is left out and the call is not refused."),
    Statement(SECURITY, "list gate", "* **Lists and searches in an embedding server (HF-204).** The [list gate](guides/embedding-facts.md#11-list-and-search-your-own-resources) judges the call for the list action on the collection before the collection is opened. It then judges each row for the action of every field that it reads, and asks the server's source for the facts of each judged action separately. It filters before it matches, orders and cuts a page. It commits one receipt and its charges before it returns a row. What stays a limit: * The time of a call, and how long it holds the ledger, grow with hidden rows. Where the clock decides, that time can change the page, the cursor, the charge or the refusal. * More than 1,000 candidates refuse the call, which tells the caller that there are more. * A receipt publishes the page's total of every summed field, also of a field that the caller may not read. A limit refusal compares the remaining budget with the total of the visible rows of the page. * A cursor holds the order value and the ID of the last returned row and needs the same protection as the page. A sequence of pages is no snapshot. * Where a signed condition reads the row count, a row is left out unless the source answers exactly one for every judged action. Where only a sum limit reads it, the gate takes its own count and reads no answer. A list can then return, and charge one for, a row that a single read refuses or charges another amount for, and nothing catches a description that names the wrong field. * The source of the facts learns the caller's key, the IDs and so the number of the admitted rows, and the action of every field that is read. * An observation names no action, so nothing checks that an answer was made for the action that was asked about. * A permitted list does not show that any row met a signed condition. The digest of its receipt is checked by rebuilding the derived value from the call record. The gate trusts the server for its candidates, one consistent state, rows that do not depend on each other, and [the other duties in the guide](guides/embedding-facts.md#your-duties-to-the-list-gate). None of this is checked. No shipped enforcement point uses it."),
    Statement(STATUS, "added stories", "lists and searches filtered by row (HF-204)"),
    Statement(STATUS, "crate row", "and `ListGate` [on lists and searches](guides/embedding-facts.md#11-list-and-search-your-own-resources)"),
    Statement(STATUS, "feature row", "| Lists and searches of a server's own rows under profiled grants (HF-204) | **Working today (library only)** | `ListGate` returns only rows whose fields the caller may read, filtered before match, order and page, and records and charges one decision for each call. At most 1,000 candidates and 100 returned rows for each call. The server owes [the duties in the guide](guides/embedding-facts.md#your-duties-to-the-list-gate), and nothing checks them. [Limits](security-model.md#4-explicit-non-goals--remaining-assumptions). No shipped enforcement point uses it |"),
    Statement(ARCHITECTURE, "added stories", "the list gate that HF-204 added"),
    Statement(ARCHITECTURE, "core row", "`screen_list()` / `authorize_list()` for the list gate,"),
    Statement(ARCHITECTURE, "ledger row", "`ListLedger` trait for the list gate,"),
    Statement(ARCHITECTURE, "runtime row", "and `ListGate` for lists and searches"),
    Statement(ARCHITECTURE, "list judgment", "* **List judgment (`src/gate/list.rs`, `src/gate/list/`):** `screen_list()` judges a list or search as one call on its collection, and `authorize_list()` judges it again with every candidate row. A row is visible only if the grants, the definition and the trust policy admit the action of each field that the call reads, and if every condition holds on the facts of each judged action. Match, order, cursor position and page follow in this order, on visible rows alone. The limits are applied to the totals of the returned rows. Nothing about a row that is left out reaches the page, the reason or a public member of the receipt. The cursor is authenticated with HMAC-SHA-256 under the server's key."),
    Statement(ARCHITECTURE, "list write path", "* **Write path of the list gate (`src/list.rs`, `src/write_list.rs`):** `ListLedger` records a list call as the resource gate's path records an operation. A screening transaction appends only a refusal. A commit transaction reads revocations, the counters, the previous entry, the clock and then the usage of each limit over a period, judges from the start with `authorize_list()` and appends one receipt with its charges, all or nothing. The page leaves the transaction only with a committed permit. No match, order or field code of the server runs inside. `AnchoredLedger` implements the same trait (`src/anchored_list.rs`)."),
    Statement(ARCHITECTURE, "two gates", "and beside it three gates for servers that embed Handfest, one for single calls, one for lists and searches and one for waits, streams and queued effects:"),
    Statement(SPEC_ARCHITECTURE, "replay of a list call", "A list call also needs its query, its call record, its call secret and the gate's cursor key."),
    Statement(SPEC_ARCHITECTURE, "one receipt for a list", "A list call has one receipt, and no judgment of a row has a receipt of its own."),
    Statement(GUIDE, "the two checks: The call is checked once, for the", "**The call is checked once, for the list action on the collection,** before the collection is opened. The grants must also allow the action of every field that the call reads: the asked fields and the order field. A field that they do not allow refuses the whole call."),
    Statement(GUIDE, "the two checks: Each row is checked for the action", "**Each row is checked for the action of every field that the call reads.** The definition, every grant and the trust policy must admit each action on that row, and every signed condition must hold on the facts of each judged action."),
    Statement(GUIDE, "the two checks: The judged actions of a row are", "**The judged actions of a row** are the distinct actions of the fields that the call reads and, when a grant has a condition on a row, the list action."),
    Statement(GUIDE, "the two checks: You are asked for the facts once", "**You are asked for the facts once for each judged action of each admitted row,** also after an answer that fails. No action's answer ever serves another."),
    Statement(GUIDE, "the two checks: A row that fails is left out", "A row that fails is left out, as if it did not exist. The call record names the cause, and the caller is told nothing."),
    Statement(GUIDE, "the order of a list: Judge the call without the collection. The", "Judge the call without the collection. The first check that fails is recorded, and the collection is not opened."),
    Statement(GUIDE, "the order of a list: Open the view, read all candidates, and", "Open the view, read all candidates, and judge each row."),
    Statement(GUIDE, "the order of a list: Match the term, only against asked searchable", "Match the term, only against asked searchable fields of visible rows."),
    Statement(GUIDE, "the order of a list: Order by the order value and then", "Order by the order value and then by the row ID, both of visible rows alone."),
    Statement(GUIDE, "the order of a list: Skip to the cursor's position and take", "Skip to the cursor's position and take the page."),
    Statement(GUIDE, "the order of a list: Commit: one ledger transaction judges the call", "Commit: one ledger transaction judges the call and every row again at your clock, applies the limits, and records one receipt with its charges."),
    Statement(GUIDE, "the order of a list: Return the page, only after the permit", "Return the page, only after the permit is known to be committed."),
    Statement(GUIDE, "the order of a list: There is no total and no hit", "**There is no total and no hit count.** A cursor exists only when a further visible row exists. Each page is a new call with a new decision, receipt and charge."),
    Statement(GUIDE, "what is charged: LIMIT ... calls counts list calls, not", "**`LIMIT ... calls` counts list calls, not rows.** A permitted call costs one, also with an empty page. It does not bound how many rows are returned."),
    Statement(GUIDE, "what is charged: sum(field) charges the total over the returned", "**`sum(field)` charges the total over the returned rows.** Rows that are left out are never summed. A page over a limit refuses the whole call and is never cut. Ask for a smaller page."),
    Statement(GUIDE, "what is charged: To limit rows, sum the row-count field", "**To limit rows, sum the row-count field,** for example `LIMIT 100.0 rows sum(message.count)`."),
    Statement(GUIDE, "what is charged: A wildcard gains the list action. If", "**A wildcard gains the list action.** If a definition declares a list action, a grant of `mail.*` allows it."),
    Statement(GUIDE, "what is charged: Where a signed condition reads the row", "**Where a signed condition reads the row count, the source decides.** You are asked for it for every judged action. A row is left out unless every answer is accepted and is exactly one, also under a condition such as `message.count >= 1.0` that another number would meet."),
    Statement(GUIDE, "what is charged: Where only a sum limit reads the", "**Where only a sum limit reads the row count, the gate decides.** A chain whose only use of the field is a sum limit takes the gate's count of one for each returned row, and your answer for that field is not read."),
    Statement(GUIDE, "what is charged: What a list may then return and", "**What a list may then return and charge that a single read would not:** a row for which your source gives no count, which a single read refuses, and a charge of one where a single read charges another amount. Nothing catches a description that names the wrong field."),
    Statement(GUIDE, "bounds: At most 1,000 candidates for each call", "At most 1,000 candidates for each call. More refuse the call with `too_many_candidates`."),
    Statement(GUIDE, "bounds: A page limit from 1 to 100", "A page limit from 1 to 100, 1 to 16 asked fields, a term of at most 256 bytes and a cursor of at most 2,048 bytes."),
    Statement(GUIDE, "bounds: At most 65,536 bytes of field values", "At most 65,536 bytes of field values on one row, and 256 bytes for an order value and for a row ID. A row above that is left out."),
    Statement(GUIDE, "bounds: At most 18 questions for each row", "At most 18 questions for each row and 18,000 for each call. **Handfest sets no bound on the size of facts.**"),
    Statement(GUIDE, "what the questions cost: Each question costs time and memory. It", "**Each question costs time and memory.** It lengthens the call, adds a set of facts to memory and to the call record, and adds a judgment to the transaction that holds the ledger. A grant with conditions or a wide list of fields makes a call slower, and hidden rows delay it too, so its partitions must be smaller."),
    Statement(GUIDE, "what the questions cost: What your source learns: the caller's key", "**What your source learns:** the caller's key, the ID of every admitted row and so their number, the action of every field that is read, the order field's included, and, from a question for the list action, that a list runs under a condition. It learns no term, cursor, page limit or result."),
    Statement(GUIDE, "what the questions cost: Nothing checks which action an answer was", "**Nothing checks which action an answer was made for.** An observation names no action, so the gate cannot notice an answer that was made for another one."),
    Statement(GUIDE, "what a caller can still learn: Rows and hits No hidden row or", "| Rows and hits | No hidden row or field is returned or matched | None |"),
    Statement(GUIDE, "what a caller can still learn: Counts No total exists. A page counts", "| Counts | No total exists. A page counts visible rows | None |"),
    Statement(GUIDE, "what a caller can still learn: Short and empty pages A page is", "| Short and empty pages | A page is short only when no further visible row exists | **Clock time can change a page.** Hidden rows make a call longer. A fact, or a time condition, can lapse or begin during a slow call, so a visible row is left out or let in |"),
    Statement(GUIDE, "what a caller can still learn: Order It uses a permitted value of", "| Order | It uses a permitted value of the row itself and its ID | IDs or order values from a sequence that hidden rows share show gaps |"),
    Statement(GUIDE, "what a caller can still learn: Cursor It names only a returned row", "| Cursor | It names only a returned row, and nobody can make or change one without the key | **It holds that row's order value and ID, so protect it like the page** |"),
    Statement(GUIDE, "what a caller can still learn: Refusals No hidden row's content causes, changes", "| Refusals | No hidden row's content causes, changes or names one | More than 1,000 candidates refuse the call. A proof or time condition that ends during a slow call refuses it |"),
    Statement(GUIDE, "what a caller can still learn: Charges Only returned rows are summed A", "| Charges | Only returned rows are summed | A slow call can change what is charged. A limit refusal compares the remaining budget, which all users of the grants share, with the total of the visible rows of the page |"),
    Statement(GUIDE, "what a caller can still learn: Receipt Its length and public members do", "| Receipt | Its length and public members do not depend on what is hidden | It publishes the page's total of every summed field, also of a field that the caller may not read |"),
    Statement(GUIDE, "what a caller can still learn: Timing Nothing The time of a call", "| Timing | Nothing | The time of a call, and how long it holds the ledger, grow with the number of candidates and questions |"),
    Statement(GUIDE, "what a caller can still learn: Your own code Matching and ordering get", "| Your own code | Matching and ordering get permitted values of one row at a time | No type stops your code from using other data, or from serving rows on another path |"),
    Statement(GUIDE, "what a caller can still learn: A sequence of pages is no snapshot", "**A sequence of pages is no snapshot.** A row that arrives before the cursor's position is not on later pages, and a row whose order value changes can be missed or returned twice."),
    Statement(GUIDE, "what a caller can still learn: Events are not covered. A wait, a", "**Events are not covered.** A wait, a stream or a notification about new rows needs its own decision. A returned page or cursor is no authority for one."),
    Statement(GUIDE, "your duties to the list gate: Hand over only rows of the named", "**Hand over only rows of the named collection,** chosen without regard to the term or the cursor, as the whole collection or a fixed partition of it."),
    Statement(GUIDE, "your duties to the list gate: Split a collection above 1,000 rows into", "**Split a collection above 1,000 rows** into partitions that are collections with IDs of their own. Keep each small enough that a call is short against the age limits of its facts."),
    Statement(GUIDE, "your duties to the list gate: Keep each row's facts small", "**Keep each row's facts small.**"),
    Statement(GUIDE, "your duties to the list gate: Read everything from one consistent state: candidates", "**Read everything from one consistent state:** candidates, their fields and their facts. Use an immutable version, or hold the state still until the call returns. The gate drops the rows and the view only after the decision was recorded, so a lock in either holds that long."),
    Statement(GUIDE, "your duties to the list gate: Let no row depend on another. Its", "**Let no row depend on another.** Its facts, fields and order value must not come from other rows, as a relevance score over the whole collection or a count of replies does."),
    Statement(GUIDE, "your duties to the list gate: Let no answer depend on how many", "**Let no answer depend on how many questions came before.** A source that stops answering after a number lets hidden rows use up the answers of visible ones."),
    Statement(GUIDE, "your duties to the list gate: Answer each question for the action and", "**Answer each question for the action and the caller that it names,** also where it asks about a row for the list action."),
    Statement(GUIDE, "your duties to the list gate: Give one value of a summed field", "**Give one value of a summed field in every answer for a row.** A row with two different values is left out."),
    Statement(GUIDE, "your duties to the list gate: Take a question for no access and", "**Take a question for no access and no use of the row.** Change nothing and record no access for it."),
    Statement(GUIDE, "your duties to the list gate: Report a row that you cannot read", "**Report a row that you cannot read as unknown.** Do not fail the call for it."),
    Statement(GUIDE, "your duties to the list gate: Give rows IDs that show no sequence", "**Give rows IDs that show no sequence.**"),
    Statement(GUIDE, "your duties to the list gate: Name as the row-count field only a", "**Name as the row-count field only a fact that is one for every row.**"),
    Statement(GUIDE, "your duties to the list gate: Keep or log the call record for", "**Keep or log the call record for the operator.** It holds row IDs and facts. It is the only place that says why a row was left out."),
    Statement(GUIDE, "your duties to the list gate: Send the caller the page and its", "**Send the caller the page and its cursor, and nothing of the call record.**"),
    Statement(GUIDE, "your duties to the list gate: Keep the cursor key and the secret", "**Keep the cursor key and the secret of each call secret.** Draw a fresh secret for each call. A new cursor key ends all cursors."),
    Statement(GUIDE, "your duties to the list gate: Give the trust policy a rule for", "**Give the trust policy a rule for the list action on the collection** and one for the action of each field on the rows."),
    Statement(GUIDE, "what a list receipt shows: A permitted list call does not show", "**A permitted list call does not show that any row met a signed condition.** The page can be empty, and the receipt does not say so."),
    Statement(GUIDE, "what a list receipt shows: The digest covers rows and results only", "**The digest covers rows and results only through a value derived from the call secret.** Check it by rebuilding that value from the call record with [the list function](../reference/decision-receipts.md#recorded-inputs-of-a-profiled-decision), and not from the evidence entries alone."),
    Statement(GUIDE, "cannot check", "The gate cannot check any of these. [The duties to the resource gate](#your-duties-to-the-gate) hold too: the verified chain, your own authentication of the caller, the tenant, one ledger, the authenticator and the witness, bounded waits, no wait inside the transaction, every other path, and a definition that you implement."),
    Statement(ARCHITECTURE, "runtime", "**`ListGate<L, C>` (`src/list.rs`, `src/list/record.rs`):** Lists and searches the rows of a server that owns them."),
    Statement(f"{CORE}/gate/profiled.rs", "who states the inputs", "A list call is sealed through these inputs too: there the list judgment states the request, the facts and the blinding value"),
    Statement(f"{CORE}/gate/profiled.rs", "facts of the inputs", "the sets that a server supplied for the rows of a list, defective ones included, enter only through the derived blinding value."),
    Statement(f"{CORE}/gate/profiled.rs", "derived blinding", "The list judgment derives this one from the call secret and the statement of the call."),
    Statement(f"{CORE}/gate/profiled.rs", "every permit", "Every version 2 permit under a profile comes from here, for one request through [`evaluate_and_seal`] and for a list call through [`authorize_list`](super::authorize_list)."),
    Statement(f"{CORE}/gate/profiled.rs", "functions that permit", "the list gate's judgment [`authorize_list`](super::authorize_list) do."),
    Statement(f"{CORE}/gate/resource.rs", "one action", "The judgment of one action on one resource"),
    Statement(f"{CORE}/gate/resource.rs", "causes of a list", "A list call carries the same causes inside its [`ListCause`](super::ListCause)."),
    Statement(f"{CORE}/gate/resource.rs", "no rows", "For a list call this also means that the rows of the collection could not be produced."),
    Statement(f"{CORE}/gate/resource.rs", "derived blinding", "The list judgment derives this one from the call secret and the query."),
    Statement(f"{CORE}/receipt/mod.rs", "code 29", "or for the collection and before it is opened in the list gate."),
    Statement(f"{CORE}/receipt/evidence.rs", "commitment", "For a list call the facts of rows are in that set only through the derived blinding value."),
    Statement(f"{CORE}/receipt/evidence.rs", "aggregate digest", "every observation that the decision on one request reached. For a list call the facts of rows enter it only through the derived blinding value."),
    Statement(f"{CORE}/receipt/evidence.rs", "authenticated digest", "digest over the recorded evidence. For a list call the facts of rows enter it only through the derived blinding value."),
    Statement(f"{CORE}/receipt/evidence.rs", "call secret", "For a list call the host's secret never enters the evidence: the list judgment derives two values from it and adds those."),
    Statement(f"{CORE}/receipt/evidence.rs", "accessor", "There is no default and no public accessor"),
    Statement(f"{CORE}/receipt/evidence.rs", "wrapped value", "or one of the two values that the list judgment derives."),
    Statement(f"{CORE}/profile/mod.rs", "refusal codes", "In a list such a code also says why a row is left out while the call can be permitted."),
    Statement(f"{CORE}/profile/mod.rs", "wire string", "No receipt holds a code that only leaves a listed row out."),
    Statement(f"{CORE}/profile/mod.rs", "typed refusal", "of its call record, also beside the receipt of a permitted call."),
    Statement(f"{CORE}/profile/observation.rs", "stated row count", "No source read it and no host supplied it. It holds the declared unit, the first declared producer, the row, the decision time, the greatest age limit and the pinned digest."),
    Statement(f"{CORE}/profile/observation.rs", "resource of a question", "In a list it is the row of the question."),
    Statement(f"{CORE}/profile/observation.rs", "duplicate", "and a list leaves the row out."),
    Statement(f"{CORE}/profile/observation.rs", "supplied item", "or the row count that the list judgment puts into its own copy of a list's set."),
    Statement(f"{CORE}/profile/observation.rs", "observed item", "or the row count that core states."),
    Statement(f"{CORE}/profile/observation.rs", "supplied set", "it does so in its own copy of a list's set and never in the set that the server supplied."),
    Statement(f"{CORE}/profile/validation.rs", "required fields", "A list needs each for every row and judged action. It states a row count itself only where no signed condition reads that field."),
    Statement(f"{LEDGER}/resource.rs", "seam", "A list or a search has a seam of its own, [`ListLedger`](crate::ListLedger)."),
    Statement(f"{LEDGER}/resource.rs", "usage", "[`ListLedger::record_list_decision`](crate::ListLedger::record_list_decision). Every other method returns none."),
    Statement(f"{LEDGER}/resource.rs", "trait", "it records them here too, with [`Self::record_resource_unverified`]."),
    Statement(f"{PEP}/lib.rs", "two gates", "and beside it the gates of a server that enforces profiled grants itself, one for single calls, one for lists and searches and one for waits:"),
    Statement(f"{PEP}/resource.rs", "one resource", "It filters no rows: a list or a search goes through [`ListGate`](crate::ListGate)."),
    Statement(f"{PEP}/resource.rs", "no view", "could not produce its rows."),
    Statement(f"{PEP}/facts.rs", "question", "asks about a row that its view handed over: the caller never made this request and never gave this ID, and the action can be the list action."),
    Statement(f"{PEP}/facts.rs", "failed source", "leaves the row out that it asked about, and can still permit the list."),
    Statement(f"{PEP}/facts.rs", "terms before the source", "judges `ALLOW`, `ON` and the trust policy before it, for the action of every field that a call reads on the row, and conditions after it."),
    Statement(f"{PEP}/facts.rs", "second item", "A decision that needs the field // refuses, and a list leaves the row out."),
    Statement(f"{PEP}/chain.rs", "verified envelopes", "or a [`ListGate`](crate::ListGate), which judge the structure themselves"),
    Statement(f"{PEP}/chain.rs", "own verifier", "and a [`ListGate`](crate::ListGate) are given one, and their chain comes from"),
]
REQUIRED += [
    Statement(RECORD, "unproved", "## What stays unproved"),
    Statement(RECORD, "rechecks", "## Rechecks with other stories"),
    Statement(RECORD, "stale documents", "## Stale documents, left unchanged"),
]
REQUIRED += [
    Statement(RECORD, f"recheck {story}", f"| {story} |")
    for story in ["HF-103", "HF-206", "HF-207", "HF-208", "HF-211", "HF-212"]
]

# Sentences of the planning base that the list gate makes false.
FALSE = [
    Statement(GUIDE, "failed source", "every field the grants need is then unknown, and the request is refused."),
    Statement(GUIDE, "two answers of one source", "Two answers from one source refuse the request, even if they are equal and even if your code ignored the error on insertion."),
    Statement(GUIDE, "condition met", "The verdict and the code also tell the holder of a receipt whether the signed condition was met."),
    Statement(GUIDE, "digest and rows", "The evidence digest covers every observed value that the decision reached."),
    Statement(RECEIPTS, "writers", "Only the ledger methods of the [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource) record one of a profile-aware decision."),
    Statement(RECEIPTS, "code 29", "comes only from an operator's [trust policy](trust-policy.md): after a permit of the grants, or,"),
    Statement(RECEIPTS, "digest scope", "over the complete set of inputs actually consulted through the decision's completion or first failing check."),
    Statement(RECEIPTS, "published amount", "The amount of a summed field is the exception: a permit [publishes it](#charge-rules)."),
    Statement(RECEIPTS, "offline comparison", "offline without network access or gate re-execution."),
    Statement(TRUST, "when the policy is asked", "**When the policy is asked.** After the signed `ALLOW` and `ON` terms"),
    Statement(PROFILES, "second item", "Now a second item from the same source refuses the request with `profile_duplicate_observation`."),
    Statement(ARCHITECTURE, "two gates", "and beside it a gate for servers that embed Handfest:"),
    Statement(f"{CORE}/gate/profiled.rs", "who states the inputs", "The host states every member: none has a default."),
    Statement(f"{CORE}/gate/profiled.rs", "facts of the inputs", "Everything the host supplied for this request, defective items included."),
    Statement(f"{CORE}/gate/profiled.rs", "derived blinding", "Fresh for each decision, unpredictable, and kept with the recorded inputs."),
    Statement(f"{CORE}/gate/profiled.rs", "every permit", "Every version 2 permit of a profiled request comes from here."),
    Statement(f"{CORE}/gate/profiled.rs", "functions that permit", "only [`authorize_profiled_v2`] or the resource gate's judgment, [`authorize_resource`](super::authorize_resource), does."),
    Statement(f"{CORE}/gate/resource.rs", "one action", "The one judgment of a server"),
    Statement(f"{CORE}/gate/resource.rs", "derived blinding", "Fresh for each call, unpredictable, and kept with the recorded inputs."),
    Statement(f"{CORE}/receipt/mod.rs", "code 29", "to a permit of the unprofiled gate, or before any observation in the resource gate."),
    Statement(f"{CORE}/receipt/evidence.rs", "commitment", "over the complete canonical evaluated evidence set."),
    Statement(f"{CORE}/receipt/evidence.rs", "aggregate digest", "over every observation reached during evaluation."),
    Statement(f"{CORE}/receipt/evidence.rs", "authenticated digest", "digest over all evaluated observations."),
    Statement(f"{CORE}/receipt/evidence.rs", "call secret", "Secret 32-byte value the host adds to the evidence of one profile-aware decision."),
    Statement(f"{CORE}/receipt/evidence.rs", "accessor", "There is no default and no accessor,"),
    Statement(f"{CORE}/profile/mod.rs", "refusal codes", "Closed set of reasons a profile-aware decision refuses a request."),
    Statement(f"{CORE}/profile/mod.rs", "wire string", "Returns the stable wire code, which is also the complete receipt reason."),
    Statement(f"{CORE}/profile/mod.rs", "typed refusal", "Typed refusal detail returned beside a profiled denial receipt."),
    Statement(f"{CORE}/profile/observation.rs", "duplicate", "a decision that needs the field refuses."),
    Statement(f"{LEDGER}/resource.rs", "seam", "The ledger seam of a server that enforces a profiled grant on its own resource"),
    Statement(f"{LEDGER}/resource.rs", "usage", "that of every grant in [`ResourceLedger::record_resource_decision`], whatever it decides, and none in the other methods."),
    Statement(f"{PEP}/lib.rs", "two gates", "beside it the gate of a server"),
    Statement(f"{PEP}/resource.rs", "one resource", "The gate of a server that enforces profiled grants on its own resource"),
    Statement(f"{PEP}/facts.rs", "question", "The request to decide. Its identifiers come from the caller,"),
    Statement(f"{PEP}/facts.rs", "failed source", "Every field the grants need is then unknown, and the request is refused."),
    Statement(f"{PEP}/facts.rs", "second item", "A second item for one source is an error here and refuses the request."),
]

# Library files that HF-204 added or changed. The example prints by design.
QUIET = [
    f"{CORE}/gate.rs",
    f"{CORE}/gate/evaluation.rs",
    f"{CORE}/gate/list.rs",
    f"{CORE}/gate/list/cursor.rs",
    f"{CORE}/gate/list/description.rs",
    f"{CORE}/gate/list/mac.rs",
    f"{CORE}/gate/list/page.rs",
    f"{CORE}/gate/list/row.rs",
    f"{CORE}/gate/list/statement.rs",
    f"{CORE}/gate/profiled.rs",
    f"{CORE}/gate/resource.rs",
    f"{CORE}/profile/mod.rs",
    f"{CORE}/profile/observation.rs",
    f"{CORE}/profile/validation.rs",
    f"{CORE}/receipt/codec.rs",
    f"{CORE}/receipt/evidence.rs",
    f"{CORE}/receipt/mod.rs",
    f"{LEDGER}/anchored_list.rs",
    f"{LEDGER}/anchored_resource.rs",
    f"{LEDGER}/lib.rs",
    f"{LEDGER}/list.rs",
    f"{LEDGER}/resource.rs",
    f"{LEDGER}/write_list.rs",
    f"{LEDGER}/write_resource.rs",
    f"{PEP}/chain.rs",
    f"{PEP}/facts.rs",
    f"{PEP}/lib.rs",
    f"{PEP}/list.rs",
    f"{PEP}/list/record.rs",
    f"{PEP}/resource.rs",
]
MACRO = re.compile(r"\b(?:e?print(?:ln)?|dbg|log|trace|debug|info|warn|error|event)!\s*[(\[{]")
COMMENT = re.compile(r"^\s*//[/!]?")


def flat(text: str) -> str:
    return " ".join(text.split())


def words(name: str, text: str) -> str:
    """The text on one line. A source file loses the marks of its comments."""
    if name.endswith(".rs"):
        text = "\n".join(COMMENT.sub("", line) for line in text.splitlines())
    return flat(text)


def problems(root: Path) -> list[str]:
    """Names every missing statement, every false sentence and every macro below root."""
    found = []
    texts = {
        name: words(name, (root / name).read_text(encoding="utf-8"))
        for name in {statement.document for statement in REQUIRED + FALSE}
    }
    for statement in REQUIRED:
        if flat(statement.text) not in texts[statement.document]:
            found.append(f"{statement.document}: missing: {statement.subject}")
    for statement in FALSE:
        if flat(statement.text) in texts[statement.document]:
            found.append(f"{statement.document}: false: {statement.subject}")
    for name in QUIET:
        lines = (root / name).read_text(encoding="utf-8").splitlines()
        found += [
            f"{name}:{number}: print or log macro"
            for number, line in enumerate(lines, 1)
            if MACRO.search(line)
        ]
    return found


def self_test() -> list[str]:
    """Breaks one thing at a time in a copy. Returns what went unnoticed."""
    missed = []
    with tempfile.TemporaryDirectory(prefix="hf204-documents-") as made:
        copy = Path(made)
        names = {statement.document for statement in REQUIRED + FALSE} | set(QUIET)
        for name in names:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, copy / name)

        def require(name: str, changed: str, expected: str) -> None:
            path = copy / name
            whole = path.read_text(encoding="utf-8")
            path.write_text(changed, encoding="utf-8")
            if expected not in problems(copy):
                missed.append(expected)
            path.write_text(whole, encoding="utf-8")

        for name, subject, text in REQUIRED:
            whole = words(name, (copy / name).read_text(encoding="utf-8"))
            require(name, whole.replace(flat(text), ""), f"{name}: missing: {subject}")
        for name, subject, text in FALSE:
            whole = (copy / name).read_text(encoding="utf-8")
            # A source comment breaks where the line is full.
            middle = text.index(" ", len(text) // 2)
            restored = f"\n{text}\n"
            if name.endswith(".rs"):
                restored = f"\n/// {text[:middle]}\n/// {text[middle + 1:]}\n"
            require(name, whole + restored, f"{name}: false: {subject}")
        for name in QUIET:
            whole = (copy / name).read_text(encoding="utf-8")
            line = len(whole.splitlines()) + 1
            noisy = whole + 'fn noisy() { println!("value"); }\n'
            require(name, noisy, f"{name}:{line}: print or log macro")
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
        counts = f"{len(REQUIRED)} statements, {len(FALSE)} false sentences"
        print(f"{counts} and {len(QUIET)} quiet files checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

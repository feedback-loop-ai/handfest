#!/usr/bin/env python3
"""Require the statements that HF-208 promises, and that none it made false comes back.

Each statement of FR-019 must occur in its document or source comment, whatever the line breaks. No
sentence that the wait gate made false may stand in its place. --self-test removes each statement and
restores each false sentence, one at a time in a temporary copy, and requires a failure for each.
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
NOTES = "specs/architecture.md"
GUIDE = "docs/guides/embedding-facts.md"
INDEX = "docs/guides/README.md"
PROFILES = "docs/guides/domain-profiles.md"
RECEIPTS = "docs/reference/decision-receipts.md"
RECORD = "docs/reference/wait-gate-delivery.md"
SECURITY = "docs/security-model.md"
STATUS = "docs/status.md"
JUDGMENT = "crates/handfest-core/src/gate/resource.rs"
LEDGER = "crates/handfest-ledger/src/resource.rs"
FACTS = "crates/handfest-pep/src/facts.rs"
CRATE = "crates/handfest-pep/src/lib.rs"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


REQUIRED = [
    # The order and the results.
    Statement(GUIDE, "one permit", "**One permit is never enough for what comes later.**"),
    Statement(GUIDE, "registration", "A registration permits nothing and charges nothing, and one that opens records nothing."),
    Statement(GUIDE, "watched resource", "A watched ID that ends in `/` covers every ID that begins with it, and any other covers itself alone."),
    Statement(GUIDE, "own receipt", "one `deliver` for each event. Each has its own receipt and its own charge."),
    Statement(GUIDE, "order: look up", "| 1. Look up | The registration is unknown or has ended | Nothing | Nothing |"),
    Statement(GUIDE, "order: clocks", "| 2. Clocks | Its lifetime has passed, or a clock went back | Nothing | Nothing | Ends. A clock that went back ends all |"),
    Statement(GUIDE, "order: watched", "| 3. Watched resource | The event's resource is outside it | Nothing | Nothing | Stays |"),
    Statement(GUIDE, "order: source", "| 4. Revocation source | It cannot answer, or its answer is too old or states a later time than your wall clock | Nothing | Nothing | Stays |"),
    Statement(GUIDE, "order: gate", "| The denial | Nothing | Ends on a standing refusal, stays on an event refusal |"),
    Statement(GUIDE, "order: last judgment", "| 6. Last judgment | See below | The permit | As the receipt says | Ends on a cancellation, its lifetime, a clock that went back or a standing refusal. Stays otherwise |"),
    Statement(GUIDE, "order: use", "| 7. Use | Nothing any more. It runs once |"),
    Statement(GUIDE, "judged again", "It also asks the gate's whole judgment once more, on exactly what the committing transaction read and at the present time."),
    Statement(GUIDE, "charge stands", "**the charge of the withheld permit stands**"),
    Statement(GUIDE, "handoff", "It ends its registration as soon as the resource gate has been asked, whatever the outcome, and also if your code panics."),
    Statement(GUIDE, "result: not attempted", "| `NotAttempted` | Nothing | Nothing | Did not run |"),
    Statement(GUIDE, "result: refused", "| `Refused` | The denial, with its reason | Nothing | Did not run |"),
    Statement(GUIDE, "result: unknown", "| `LedgerUnknown` | **Unknown** | Unknown | Did not run |"),
    Statement(GUIDE, "result: withheld", "| `Withheld` | The permit | As the receipt says. There is no refund | Did not run |"),
    Statement(GUIDE, "result: used", "| `Used` | The permit | As the receipt says | Ran once, with its own success or error |"),
    Statement(GUIDE, "no proof of delivery", "**No receipt shows that anything was delivered or sent.**"),
    Statement(GUIDE, "standing refusals", "the tenant, the grants or their proofs, a revocation, the trust policy, or an exhausted limit on the number of calls. A limit on calls [over a period](../reference/windowed-limits.md) counts too, although it admits calls again later: the caller then registers again."),
    Statement(GUIDE, "event refusals", "the event's resource, its facts, a condition, a limit on a sum, also over a period, or a resource that could not be opened."),
    Statement(GUIDE, "endings reported", "**Every ending is reported once.** `register`, `deliver`, `handoff` and `check` each return every registration that has ended and was not yet reported, with the cause."),
    # The promises on latency and their limits.
    Statement(GUIDE, "latency: before the commit", "A revocation that is in effect and was recorded before the committing transaction took the ledger's lock refuses the delivery, at any configured age."),
    Statement(GUIDE, "latency: at the use", "No use starts on a reading of the revocations that is older than the maximum revocation age. The default is one second, and no smaller value is accepted."),
    Statement(GUIDE, "latency: passed window", "No use starts when, at the last judgment, a grant has expired, a revocation that the transaction read has taken effect or an observation is no longer current."),
    Statement(GUIDE, "latency: idle wait", "ends at the first check after the revocation is recorded and in effect. If the check can read the ledger and you check at least once in each maximum revocation age, that is within this age and the duration of one check."),
    Statement(GUIDE, "limit: after the commit", "A revocation that is recorded after the committing transaction does not stop that delivery."),
    Statement(GUIDE, "limit: after the answer", "A revocation that your revocation source learns of after it answered does not stop that delivery."),
    Statement(GUIDE, "limit: not reported", "A revocation that nobody recorded or reported is not seen, and a wrong reading time from your source is believed."),
    Statement(GUIDE, "limit: pause", "A pause of the host between the last judgment and the first instruction of the use is not seen."),
    Statement(GUIDE, "limit: one call", "A wait gate serves one call at a time. While one observation or use runs, or your revocation source answers, no other registration is checked."),
    Statement(GUIDE, "limit: whole seconds", "the age of an answer from a cache, and any age across a suspend, can be understated by less than one second."),
    Statement(GUIDE, "limit: large ledger", "On a ledger so large that this takes longer than the maximum revocation age, every delivery is charged and then withheld."),
    Statement(GUIDE, "limit: two wrong clocks", "Two wrong clocks that agree are not detected."),
    # Clocks, contact and the point of no return.
    Statement(GUIDE, "age", "**Age is the greater of two elapsed times,** one on the wall clock and one on the monotonic clock."),
    Statement(GUIDE, "age of stored revocations", "The age of the stored revocations counts from the clock reading inside the committing transaction."),
    Statement(GUIDE, "age of an answer", "counts on the wall clock from the time that the answer states, and on the monotonic clock from the moment the wait gate asked."),
    Statement(GUIDE, "clock goes back", "**A clock that goes back ends every registration.**"),
    Statement(GUIDE, "lost contact", "**Lost contact stops delivery and ends no wait.**"),
    Statement(GUIDE, "failed fact source", "Unlike a single call, a delivery is withheld when the fact source fails also where no grant needs a fact."),
    Statement(GUIDE, "resumption", "The wait gate keeps no event and delivers nothing later: offer the event again, and it is decided and charged from the start."),
    Statement(GUIDE, "remembered answers", "every one that an answer has given stays in force for the life of the wait gate. This includes one from an answer that was refused as too old."),
    Statement(GUIDE, "check without the source", "**A check goes on without the source.**"),
    Statement(GUIDE, "no return", "**Once the use has started, nothing in Handfest can stop it or take it back.**"),
    Statement(GUIDE, "unknown effect", "Only your server can know whether the effect of a handoff happened."),
    Statement(GUIDE, "cancellation", "It does not wait for the ledger or for a delivery in progress, and it writes no record."),
    # The duties of the server.
    Statement(GUIDE, "duties: unchecked", "These come on top, and the wait gate cannot check them."),
    Statement(GUIDE, "duty: check", "**Check at least once in each maximum revocation age,** and at once after a suspend."),
    Statement(GUIDE, "duty: bounds", "**Bound every observation, every use and every answer of your revocation source,** so that checks can run."),
    Statement(GUIDE, "duty: session", "**Cancel a registration when its session ends** or its authentication does."),
    Statement(GUIDE, "duty: wake", "**Wake the callers whose registrations ended.**"),
    Statement(GUIDE, "duty: events", "**Offer only events of the watched resource,** and one event in each delivery."),
    Statement(GUIDE, "duty: no difference", "**Show the caller no difference between a withheld event and none.**"),
    Statement(GUIDE, "duty: withheld event", "**Never disclose a withheld event without a new delivery.**"),
    Statement(GUIDE, "duty: whole set", "**Answer from the revocation source with its whole set,** authenticated by you, and never only with the news."),
    Statement(GUIDE, "duty: reading time", "**State the time of the original reading,** also for an answer from a cache."),
    Statement(GUIDE, "duty: clocks", "**Supply two honest clocks** that return at once and never wait for the view or the ledger."),
    Statement(GUIDE, "duty: effect", "**Keep the whole effect of a handoff inside its use.**"),
    Statement(GUIDE, "duty: rebuild", "**Build a new wait gate after a change** of the trust policy or the definition"),
    # The restated sentences.
    Statement(GUIDE, "single call", "In a [wait gate](#10-recheck-waits-streams-and-queued-effects) a committed permit does not yet mean that the use runs: a last judgment can still withhold it."),
    Statement(GUIDE, "failed source", "so a source that fails does not stop a single call; a wait gate delivery is withheld, and its permit and charge stand."),
    Statement(JUDGMENT, "callers", "A wait gate also calls [`screen_resource`] and [`authorize_resource`] outside a transaction, to end a registration or to withhold a use and never to permit."),
    Statement(JUDGMENT, "state", "What one judgment reads. An enforcing ledger reads it in the transaction that records the result. A wait gate judges once more on the usage and revocations that this transaction read, at a later time, and records nothing."),
    Statement(JUDGMENT, "reason", "The reason of this judgment. A ledger that records its receipt records this text beside it."),
    Statement(LEDGER, "clock", "it reads [`ResourceCall::clock`] after it has authenticated the stored revocations, inside that transaction. A wait gate measures their age from this reading."),
    Statement(FACTS, "withheld use", "A [`WaitGate`](crate::WaitGate) then withholds the use of that permit."),
    Statement(CRATE, "lead", "and beside it the gates of a server that enforces profiled grants itself, one for single calls, one for lists and searches and one for waits:"),
    Statement(CRATE, "wait gate", "[`WaitGate`] for the callers of such a server who wait, for streams and for queued effects"),
    Statement(CRATE, "clock", "[`MonotonicClock`] and [`SystemMonotonicClock`] for ages that no change of the wall clock moves"),
    Statement(ARCHITECTURE, "entry points", "three gates for servers that embed Handfest, one for single calls, one for lists and searches and one for waits, streams and queued effects:"),
    Statement(ARCHITECTURE, "wait gate", "A registration permits nothing. Each delivery and each handoff runs the whole order of the resource gate for one event, with its own receipt and charge, and then judges once more in memory"),
    Statement(ARCHITECTURE, "read of a check", "`StoredRevocationReader` reads and authenticates every stored revocation in one read transaction, which takes no exclusive lock."),
    Statement(ARCHITECTURE, "crate row", "and `WaitGate` with `MonotonicClock` for waits, streams and queued effects |"),
    Statement(NOTES, "invariant 5", "Every `Permit` or `Deny` decision that a ledger records is a hash-chained version 2 receipt (`ReceiptV2`) in `handfest-ledger`. A [check for fresh authority](../docs/reference/operations.md#fresh-authority), which judges a recorded permit again, and a ruling made only in memory, such as a wait gate's further judgment before a use, leave no receipt there and charge nothing."),
    Statement(NOTES, "invariant 6", "A recorded decision reads the stored revocations inside its own transaction. A wait gate judges once more on what that transaction read, and its check also reads them without the exclusive lock; neither adds a permit or a charge."),
    Statement(RECEIPTS, "lead", "decision receipts for every recorded authorization decision."),
    Statement(SECURITY, "stored revocations", "A stored revocation counts only after a ledger transaction has authenticated its signature (HF-903): every recorded decision, early denial, `load_revocations`, replay of an identified call, check for fresh authority and ledger upgrade authenticates every stored row in its own transaction, and one row that fails refuses the whole ledger"),
    Statement(SECURITY, "stored revocations of a wait gate", "A wait gate judges further only on stored revocations that such a transaction authenticated, together with those that the server itself supplies and has authenticated."),
    Statement(SECURITY, "quotas", "Every recorded `Permit` increments `quota_calls`"),
    Statement(SECURITY, "item", "A revocation recorded after that transaction does not stop that use, and nothing takes back what was disclosed or sent."),
    Statement(SECURITY, "trusted server", "in addition its monotonic clock, its revocation source and its choice of the registration for an event. None of this is checked."),
    Statement(STATUS, "lead", "and the recheck of waits, streams and queued effects (HF-208) added since"),
    Statement(STATUS, "stored revocations", "Every recorded decision, with or without a trust policy, every early denial, `load_revocations`, every replay of an identified call and every check for fresh authority authenticates every stored row in its own transaction."),
    Statement(STATUS, "row", "| Recheck of waits, streams and queued effects (HF-208) | **Working today (library only)** |"),
    Statement(INDEX, "link", "[Recheck waits, streams and queued effects](embedding-facts.md#10-recheck-waits-streams-and-queued-effects)"),
    Statement(PROFILES, "row", "| `WaitGate` (Rust, `handfest-pep`) | Holds callers who wait on such a resource"),
    # The delivery record.
    Statement(RECORD, "restated", "## Restated sentences"),
    Statement(RECORD, "unproved", "## What stays unproved"),
    Statement(RECORD, "rechecks", "## Rechecks with other stories"),
    Statement(RECORD, "stale documents", "## Stale documents, left unchanged"),
]
REQUIRED += [
    Statement(RECORD, f"recheck {story}", f"| {story} |")
    for story in ["HF-206", "HF-207", "HF-212", "HF-204", "HF-211", "HF-103"]
]

# Sentences of the planning base that the wait gate makes false, each in the words of the base.
FALSE = [
    Statement(JUDGMENT, "callers", "a replay calls them again with the recorded inputs. The first failing row gives the refusal"),
    Statement(JUDGMENT, "state", "What one moment reads. An enforcing ledger reads it in the transaction that records the result."),
    Statement(JUDGMENT, "reason", "The text recorded beside the receipt. It may quote the request's own identifiers."),
    Statement(FACTS, "permit alone", "so this alone does not stop their permit. #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct FactsUnavailable;"),
    Statement(CRATE, "one gate", "and beside it the gate of a server that enforces profiled grants on its own resource"),
    Statement(GUIDE, "failed source", "so a source that fails does not stop them"),
    Statement(ARCHITECTURE, "one gate", "and beside it a gate for servers that embed Handfest"),
    Statement(STATUS, "lead", "and the choice of one grant among several chains (HF-205) added since"),
    Statement(STATUS, "every decision", "Every decision, with or without a trust policy, every early denial"),
    Statement(SECURITY, "one transaction", "A stored revocation counts only after its signature is authenticated inside the transaction that uses it (HF-903): every decision, early denial"),
    Statement(SECURITY, "every permit", "Every `Permit` increments `quota_calls`"),
    Statement(NOTES, "every ruling", "Every `Permit` or `Deny` ruling produces a hash-chained version 2 receipt"),
    Statement(NOTES, "every decision", "A decision reads the stored revocations inside its own transaction."),
    Statement(RECEIPTS, "every ruling", "decision receipts for every authorization ruling."),
]
COMMENT = re.compile(r"^\s*//[/!]?")


def flat(text: str) -> str:
    return " ".join(text.split())


def words(name: str, text: str) -> str:
    """The text on one line. A source file loses the marks of its comments."""
    if name.endswith(".rs"):
        text = "\n".join(COMMENT.sub("", line) for line in text.splitlines())
    return flat(text)


def problems(root: Path) -> list[str]:
    """Names every missing statement and every false sentence below root."""
    texts = {
        name: words(name, (root / name).read_text(encoding="utf-8"))
        for name in {statement.document for statement in REQUIRED + FALSE}
    }
    missing = [
        f"{statement.document}: missing: {statement.subject}"
        for statement in REQUIRED
        if flat(statement.text) not in texts[statement.document]
    ]
    false = [
        f"{statement.document}: false: {statement.subject}"
        for statement in FALSE
        if flat(statement.text) in texts[statement.document]
    ]
    return missing + false


def self_test() -> list[str]:
    """Breaks one thing at a time in a copy. Returns what went unnoticed."""
    missed = []
    with tempfile.TemporaryDirectory(prefix="hf208-documents-") as made:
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
        print(f"{len(REQUIRED)} statements and {len(FALSE)} false sentences checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

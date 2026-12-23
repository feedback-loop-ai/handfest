#!/usr/bin/env python3
"""Require the statements that HF-211 promises, and that the one it made false stays away.

Each statement must occur in its document, whatever the line breaks. The introduction of the status page
is held only by the words that name HF-211, so that another story can add to it. --self-test removes each
statement and restores the false one, one at a time in a temporary copy, and requires a failure for each.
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
    # What a server would supply and hold.
    Statement(CONTRACT, "authentication", "**Authentication of every caller.** It gives one actor key and one realm, through a mapping that the server controls."),
    Statement(CONTRACT, "one hold", "From before the server reads what a decision depends on until its own change has ended, nothing else can change it."),
    Statement(CONTRACT, "blinding", "**A fresh, unpredictable blinding value of 32 bytes** for each decision."),
    Statement(CONTRACT, "own state", "**The runs, queues, assignments, heads, cancellations and platform labels,** each read from its own store under the hold."),
    Statement(CONTRACT, "names once", "**Names that it never uses again for something else.**"),
    Statement(CONTRACT, "names by bytes", "Names are compared byte for byte."),
    Statement(CONTRACT, "policy of the realm", "**The trust policy,** bound to the caller's realm, with rules for a realm that name only the resources of that realm."),
    Statement(CONTRACT, "one unit", "**For each definition revision it serves, one table, that definition and their gates as one unit** behind its own endpoint or deployment."),
    Statement(CONTRACT, "one ledger", "**One ledger for all writers of a grant,** apart from the transaction of its own store."),
    # What it would never do.
    Statement(CONTRACT, "no other path", "Let a client or a worker host reach the store by another path, or write the policy, the definition, the table or the ledger."),
    Statement(CONTRACT, "nothing from the request", "Take a caller, a realm, an assignment or a platform label from the request it is deciding."),
    Statement(CONTRACT, "closed table", "Act for an operation that its table does not hold."),
    Statement(CONTRACT, "table with its own gates", "**Use a table with a gate of another definition, or pick the pair from anything in a request, its grants included.**"),
    Statement(CONTRACT, "failed read", "**Act after a read of its own state has failed,** whether or not a grant needs that value."),
    Statement(CONTRACT, "permit first", "Change or disclose anything before a permit is committed, or keep a permit for a later call."),
    Statement(CONTRACT, "preconditions", "**Act where a precondition of the table's row does not hold under the hold,** whatever the grant allows. In the proposed table: append to a run that is not assigned to the caller's key, or where the head that the caller states is not the stored head, and claim from a queue with no waiting entry."),
    Statement(CONTRACT, "ended run", "Append to or cancel a run that has ended."),
    Statement(CONTRACT, "table and revision", "Change a table without a new definition revision that issuers sign into new grants."),
    Statement(CONTRACT, "duties of the guide", "The server also keeps every [duty to the gate](../guides/embedding-facts.md#your-duties-to-the-gate) of the embedding guide."),
    Statement(CONTRACT, "waits", "it bounds every wait, its clock, revocation authenticator and witness never wait for a hold or for the ledger"),
    Statement(CONTRACT, "request rate", "It has to bound its request rate, because every refusal adds a row to the ledger."),
    # The guide: what exists, and the narrowing.
    Statement(GUIDE, "no server", "**No such server exists.**"),
    Statement(GUIDE, "no support", "Brokkr does not support it."),
    Statement(GUIDE, "two children", "It signs **two child grants** for the host's key, each with no further delegation:"),
    Statement(GUIDE, "claims alone", "The first is for claims alone, in the queues of one realm, and its limit in calls is the number of claims."),
    Statement(GUIDE, "one chain", "The host presents one of the two chains for each call."),
    Statement(GUIDE, "one shared limit", "**One grant with both actions and one call limit counts appends as claims.**"),
    Statement(GUIDE, "lifetime", "**A limit is for the lifetime of the grant.**"),
    Statement(GUIDE, "limit of a parent", "**A parent's call limit counts the calls of all its children, appends included.** It also obliges every child to carry a call limit that is no higher."),
    Statement(GUIDE, "actions by resources", "**Each action that a grant allows applies to every resource of its kind that the grant selects.**"),
    Statement(GUIDE, "broker's pick", "**So a grant whose condition the front entry does not meet is refused on every claim from that queue,** until another host takes the entry."),
    Statement(GUIDE, "stop a host", "**To stop a host, revoke both of its grants.** If you revoke only the claim grant, the host still appends to the runs that are assigned to it."),
    # The guide: names.
    Statement(GUIDE, "one name", "A pattern without `*` covers one resource."),
    Statement(GUIDE, "whole realm", "A pattern that writes a whole realm name and the `/` after it before any `*` covers no other realm."),
    Statement(GUIDE, "kinds", "A grant for a queue never covers a run, or the reverse, whatever its pattern matches."),
    Statement(GUIDE, "early star", "**A pattern whose `*` comes before the `/` after a realm name covers more than one realm.**"),
    Statement(GUIDE, "two guards", "Each of the two refuses by itself."),
    # The guide: the order and what a failure leaves.
    Statement(GUIDE, "order: judge first", "| 3. Judge without the store |"),
    Statement(GUIDE, "order: hold", "The broker takes the queue or the run without waiting, checks its preconditions and reads the platform label"),
    Statement(GUIDE, "order: commit", "The ledger judges everything again, records the decision and charges a permit"),
    Statement(GUIDE, "order: change", "**Only after a committed permit** the broker changes its store or discloses the run"),
    Statement(GUIDE, "before the commit", "| Before the commit | Nothing is permitted or charged. A refusal is recorded | Unchanged |"),
    Statement(GUIDE, "unserved realm", "**A caller whose realm the broker does not serve is turned away with nothing recorded,** like one that it cannot authenticate."),
    Statement(GUIDE, "ledger error", "| The ledger returns an error | **Unknown.** An error does not say that nothing was recorded | Unchanged |"),
    Statement(GUIDE, "failed change", "The permit and its charge stand. **There is no refund** | Unchanged, or unknown to the caller. Nothing reconciles the two |"),
    Statement(GUIDE, "failed read", "**A failed read refuses every grant, with or without a condition.** The label is read while the view is opened. The gate alone would permit a grant that needs no fact"),
    Statement(GUIDE, "preconditions", "`resource_unavailable` also covers the broker's own preconditions"),
    Statement(GUIDE, "repeated request", "A repeated request is a new decision with a new charge."),
    Statement(GUIDE, "receipt", "**A receipt shows that an operation was permitted.** It does not show that it took effect, which entry was claimed or what was appended."),
    # The guide: one table for one definition.
    Statement(GUIDE, "own gates", "**Each table is used only with the gates of its own definition.**"),
    Statement(GUIDE, "own endpoint", "stay together as one unit behind their own endpoint or deployment"),
    Statement(GUIDE, "chosen by nothing", "**Nothing in a request, its grants included, chooses the pair.**"),
    # The delivery record.
    Statement(RECORD, "ran here", "## What ran here, against the synthetic fixture"),
    Statement(RECORD, "still to show", "## What a real integration still has to show"),
    Statement(RECORD, "decisions", "## Outstanding operator decisions"),
    Statement(RECORD, "no support", "Brokkr supports nothing described here."),
    Statement(RECORD, "false sentences", "## Sentences made false"),
    Statement(RECORD, "rechecks", "## Rechecks with other stories"),
    Statement(RECORD, "stale documents", "## Stale documents, left unchanged"),
    # The two pages that list what there is.
    Statement(STATUS, "introduction", "an example of a run broker (HF-211)"),
    Statement(STATUS, "row", "| Run broker decided on grants (HF-211) | **Example of a proposed server** |"),
    Statement(STATUS, "row: no support", "No such server exists, and Brokkr does not support it."),
    Statement(INDEX, "row", "[Let a Worker Host Do Less Than You](run-broker.md)"),
]
REQUIRED += [
    Statement(RECORD, f"recheck {story}", f"| {story} |")
    for story in ["HF-103", "HF-204", "HF-205", "HF-206", "HF-207", "HF-208", "HF-212"]
]
REQUIRED += [
    Statement(RECORD, f"criterion {number}", f"| SC-{number:03} |") for number in range(1, 13)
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

        for name, subject, text in REQUIRED:
            whole = flat((copy / name).read_text(encoding="utf-8"))
            require(name, whole.replace(flat(text), ""), f"{name}: missing: {subject}")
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

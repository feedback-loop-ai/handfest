#!/usr/bin/env python3
"""Require what HF-209 promises about its mail suite, and that nothing it made false comes back.

Each criterion of the mapping names cases or says that it is not covered. Each case that a page names
is in the table, and each case is on the page. Each required statement occurs in its document, whatever
the line breaks. --self-test breaks one thing at a time in a temporary copy and requires a failure.
"""

import argparse
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
PAGE = "docs/reference/mail-conformance.md"
FORMAT = "docs/reference/mail-conformance-format.md"
GUIDE = "docs/guides/embedding-facts.md"
MAPPING = "docs/reference/mail-conformance-mapping.md"
RECORD = "docs/reference/mail-conformance-delivery.md"
STATUS = "docs/status.md"
INDEX = "docs/guides/README.md"
SECURITY = "docs/security-model.md"
TABLE = "crates/handfest-pep/examples/mail_conformance/suite/cases.json"
FAMILIES = "age|code|deny|fact|id|idle|list|notice|paired|push|read|revoke|search|wait|wire"
CASE = re.compile(rf"`((?:{FAMILIES})\.[a-z0-9.-]+)`")
CRITERION = re.compile(r"^\| (#4[^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|$", re.MULTILINE)
CRITERIA = 11


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


REQUIRED = [
    Statement(PAGE, "a proposal", "**The profile is a proposal.** No mail project has agreed it, and nothing here was run against a mail product."),
    Statement(PAGE, "adapters", "they are not a conforming HTTP or MCP server."),
    Statement(PAGE, "age of a fact", "**A fact is refused from the age of 30 seconds.**"),
    Statement(PAGE, "order of a list", "A list is in the order of these references, not of arrival"),
    Statement(PAGE, "identity", "**The one change is to lower the ASCII letters of the domain.** Everything else is refused and never repaired"),
    Statement(PAGE, "aliases", "An alias, an unknown address and another tenant's address are not resolved."),
    Statement(PAGE, "no second use of an ID", "**Never use a mailbox ID again for another mailbox.**"),
    Statement(PAGE, "form of a code", "**A code is served only if it is 4 to 12 ASCII letters and digits.**"),
    Statement(PAGE, "what a code reveals", "**What a code can reveal.** It is a secret that may open an account."),
    Statement(PAGE, "code in another part", "**A code that is written into a subject or a text is shown under a grant for headers or body.**"),
    Statement(PAGE, "reasons", "**The reason of a refusal is in the operator's ledger, and never in the reply.**"),
    Statement(PAGE, "revocation age", "| Reading of the revocations older than one second at the use | The permit | As the receipt says | Nothing | Stays |"),
    Statement(PAGE, "notice", "At the first tick at which the registration's lifetime has passed, whatever ended it, and with no cause."),
    Statement(PAGE, "version", "any change to one of them needs a new version."),
    Statement(PAGE, "Rust gates", "**The suite checks a server that decides with Handfest's Rust gates.**"),
    Statement(PAGE, "duties", "Nothing checks these, and the suite does not show that a server keeps them."),
    Statement(PAGE, "duty: push", "Write a push inside the gate's use, and queue nothing after it."),
    Statement(PAGE, "limit: time", "**Response time and its variation are not hidden.**"),
    Statement(PAGE, "limit: large folder", "A folder with more than 1,000 candidates refuses the list"),
    Statement(PAGE, "limit: freed place", "A wait that ended frees its place among the caller's registrations before the caller is told."),
    Statement(PAGE, "limit: shared bound", "**The bound on all open registrations is shared by all callers.**"),
    Statement(PAGE, "references alone", "| List that asks for the reference alone | `bad_request`, for every caller and before any grant is looked at."),
    Statement(PAGE, "duty: references alone", "Refuse a list that asks for references alone."),
    Statement(PAGE, "window in the use", "| Window of the grant or proof passed between the commit and the use | The permit | As the receipt says | Nothing | Ends |"),
    Statement(PAGE, "format page", "**[The format page](mail-conformance-format.md) defines every member and word of these files:**"),
    Statement(PAGE, "one cursor key", "one cursor key and the same sequence of blinding values in every case and on every adapter"),
    Statement(FORMAT, "tenant", "**The server under test is one server of the tenant `acme`,**"),
    Statement(PAGE, "limit: shared call limit", "A call limit on a grant is shared by everyone whose chain holds that grant."),
    Statement(FORMAT, "aliases", "**A server must not follow them.**"),
    Statement(FORMAT, "references alone", "or a list asks for `ref` and nothing else"),
    Statement(FORMAT, "order", "An event is offered to the registrations in the order in which they opened"),
    Statement(FORMAT, "opened", "A list opens each row of which it asks a field, also one that then proves to have no code."),
    Statement(FORMAT, "tampers", "The answer to every such request is `bad_request`."),
    Statement(GUIDE, "references alone", "**Refuse a request whose rows would show too much by being there.**"),
    Statement(SECURITY, "shared bound", "The bound on all open registrations is shared, so near it a caller can learn that a wait of someone else ended"),
    Statement(PAGE, "limit: silence", "A revoked or expired caller is not told at once."),
    Statement(PAGE, "limit: withheld", "A permit whose use is withheld spends a call"),
    Statement(PAGE, "limit: memory", "**Notices that wait for their time take memory.**"),
    Statement(PAGE, "limit: buffering", "A transport that buffers adds its own delay after a push was written."),
    Statement(MAPPING, "Swarmail", "**Swarmail supports and passes none of this.** It has not agreed the profile, and no Swarmail build was run or contacted."),
    Statement(MAPPING, "partly", "\"Partly\" says what those cases show about that server, and what is missing."),
    Statement(MAPPING, "date of the issues", "The issues were read on 2026-12-24 from a local copy."),
    Statement(MAPPING, "open questions", "## Checks that only a Swarmail build can answer"),
    Statement(MAPPING, "entry points", "Whether every entry point crosses the gate"),
    Statement(RECORD, "Swarmail", "**No Swarmail build was run or contacted, and nobody there has agreed the profile.**"),
    Statement(RECORD, "base", "`1aa0cb7d273bb5d7e416e6f4efdb95a5c234e435`"),
    Statement(RECORD, "lint", "### Lint fails outside this story"),
    Statement(RECORD, "failed test", "### A test outside this story that failed"),
    Statement(RECORD, "coverage", "## Coverage"),
    Statement(RECORD, "guard trials", "## Guard trials"),
    Statement(RECORD, "copies", "All copies and their target directories were deleted."),
    Statement(RECORD, "assumptions", "## Assumptions"),
    Statement(RECORD, "review", "**A caller with a grant for codes could list references alone and so learned which messages have no code.**"),
    Statement(RECORD, "unproved", "## What stays unproved"),
    Statement(RECORD, "buffering", "**Any delay that the buffering of a real transport adds after a push was written inside its use.**"),
    Statement(RECORD, "decisions", "## Decisions left to an operator"),
    Statement(RECORD, "stale brief", "Stale, not edited. Here the reason is in the operator's record alone"),
    Statement(RECORD, "review packet", "lists no file of this story."),
    Statement(RECORD, "recheck: HF-210", "| HF-210 | Status"),
    Statement(RECORD, "recheck: HF-103", "| HF-103 | The same three documents"),
    Statement(RECORD, "recheck: HF-204", "| HF-204 | The function that fails lint."),
    Statement(RECORD, "recheck: HF-207", "| HF-207 | The same texts"),
    # Shared documents: only the words that name this story.
    Statement(STATUS, "introduction", "a conformance suite for mail reads and waits (HF-209)"),
    Statement(STATUS, "row", "| Mail conformance suite (HF-209) | **Example and test only** |"),
    Statement(STATUS, "no Swarmail build", "[no Swarmail build was run](reference/mail-conformance-mapping.md)"),
    Statement(INDEX, "row", "[Mail conformance suite](../reference/mail-conformance.md)"),
    Statement(SECURITY, "bullet", "**Mail conformance suite (HF-209).**"),
    Statement(SECURITY, "no evidence", "It is no evidence about any real mail server and no shipped enforcement point uses it."),
]

FALSE = [
    Statement(STATUS, "former introduction", "decision records with offline replay (HF-212) and the recheck of waits, streams and queued effects (HF-208) added since"),
]

DOCUMENTS = sorted({statement.document for statement in REQUIRED + FALSE} | {TABLE})


def flat(text: str) -> str:
    return " ".join(text.split())


def criteria_problems(mapping: str, cases: set[str]) -> list[str]:
    """Names each criterion that has neither cases nor the words that it is not covered."""
    rows = CRITERION.findall(mapping)
    found = [] if len(rows) == CRITERIA else [f"{MAPPING}: {len(rows)} criteria, not {CRITERIA}"]
    for name, coverage, named, missing in rows:
        known = set(CASE.findall(named)) & cases
        is_stated = known if coverage.strip() == "Partly" else coverage.strip() == "Not covered"
        if not is_stated or not missing.strip():
            found.append(f"{MAPPING}: neither covered nor stated as not covered: {name.strip()}")
    return found


def problems(root: Path) -> list[str]:
    """Names everything that is missing, false or unknown below root."""
    texts = {name: (root / name).read_text(encoding="utf-8") for name in DOCUMENTS}
    cases = {case["id"] for case in json.loads(texts[TABLE])["cases"]}
    found = criteria_problems(texts[MAPPING], cases)
    for name in (PAGE, MAPPING):
        found += [f"{name}: no such case: {case}" for case in sorted(set(CASE.findall(texts[name])) - cases)]
    found += [f"{PAGE}: case not named: {case}" for case in sorted(cases - set(CASE.findall(texts[PAGE])))]
    for statements, is_wanted, fault in ((REQUIRED, True, "missing"), (FALSE, False, "false")):
        for name, subject, text in statements:
            if (flat(text) in flat(texts[name])) != is_wanted:
                found.append(f"{name}: {fault}: {subject}")
    return found


def breaks() -> list[tuple[str, str, str]]:
    """Each document to break, its broken text and the problem that must be named."""
    texts = {name: (ROOT / name).read_text(encoding="utf-8") for name in DOCUMENTS}
    made = [(name, flat(texts[name]).replace(flat(text), ""), f"{name}: missing: {subject}") for name, subject, text in REQUIRED]
    made += [(name, f"{texts[name]}\n{text}\n", f"{name}: false: {subject}") for name, subject, text in FALSE]
    mapping = texts[MAPPING]
    for row in CRITERION.finditer(mapping):
        name = row[1].strip()
        expected = f"{MAPPING}: neither covered nor stated as not covered: {name}"
        for coverage in ("Partly", "", "Covered"):
            broken = f"| {name} | {coverage} | | {row[4].strip()} |"
            made.append((MAPPING, mapping.replace(row[0], broken), expected))
        dropped = mapping.replace(row[0] + "\n", "")
        made.append((MAPPING, dropped, f"{MAPPING}: {CRITERIA - 1} criteria, not {CRITERIA}"))
    for name in (PAGE, MAPPING):
        made.append((name, texts[name].replace("`read.code`", "`read.nothing`"), f"{name}: no such case: read.nothing"))
    made.append((PAGE, texts[PAGE].replace("`read.code`, ", ""), f"{PAGE}: case not named: read.code"))
    renamed = texts[TABLE].replace('"read.code"', '"read.renamed"')
    made.append((TABLE, renamed, f"{MAPPING}: no such case: read.code"))
    return made


def self_test() -> list[str]:
    """Breaks one thing at a time in a copy. Returns what went unnoticed."""
    missed = []
    with tempfile.TemporaryDirectory(prefix="hf209-documents-") as made:
        copy = Path(made)
        for name in DOCUMENTS:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, copy / name)
        for name, broken, expected in breaks():
            (copy / name).write_text(broken, encoding="utf-8")
            if expected not in problems(copy):
                missed.append(expected)
            shutil.copyfile(ROOT / name, copy / name)
    return missed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true", help="show that each check can fail")
    is_self_test = parser.parse_args().self_test
    found = problems(ROOT)
    if is_self_test and not found:
        found = [f"unnoticed: {item}" for item in self_test()]
    for item in found:
        print(item, file=sys.stderr)
    if not found:
        broken = f", {len(breaks())} breaks noticed" if is_self_test else ""
        print(f"{len(REQUIRED)} statements and {CRITERIA} criteria checked{broken}")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

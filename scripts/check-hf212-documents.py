#!/usr/bin/env python3
"""Require the statements that HF-212 promises in its documents.

Each statement of FR-017 is named with its document and must occur there, whatever the line breaks.
Every handfest command list must name replay, whatever else it names. The architecture summary must
link the lines of the ledger write path. --self-test removes each statement from a temporary copy,
takes replay from each list and moves each end of the link, and requires a failure for each.
"""

import argparse
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
REPLAY = "docs/reference/decision-replay.md"
CLI = "docs/reference/cli.md"
RECEIPTS = "docs/reference/decision-receipts.md"
SECURITY = "docs/security-model.md"
STATUS = "docs/status.md"
OVERVIEW = "ARCHITECTURE.md"
SUMMARY = "specs/architecture.md"
RECORD = "docs/reference/decision-replay-delivery.md"
WRITE = "crates/handfest-ledger/src/write.rs"
KEEPS = "With `--capture`, Handfest keeps the inputs of each evaluated decision, and `handfest replay` repeats it offline. Nothing is kept unless capture is on. See the [replay reference]"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


STATEMENTS = [
    Statement(REPLAY, "programs that capture", "| `handfest check`, `handfest-exec`, `handfest-mcp`, `handfest-http` | Every evaluated decision, permit or denial, with `--capture` |"),
    Statement(REPLAY, "hook does not capture", "| The Claude Code hook | Nothing."),
    Statement(REPLAY, "calls that pass by", "A library call made directly on a ledger, such as `evaluate_and_record`, passes capture by."),
    Statement(REPLAY, "choice among chains", "`check` refuses `--capture` with `--candidate`, and `authorize_candidates` has no capture."),
    Statement(REPLAY, "resource gate", "The gate returns what it read, and Handfest makes no record of it."),
    Statement(REPLAY, "format", '`"schema":"handfest.decision-record/v1"`'),
    Statement(REPLAY, "versioning", "A changed format gets a new version."),
    Statement(REPLAY, "permissions", "It must be a directory, not a link, that only its owner can use (mode `0700`)."),
    Statement(REPLAY, "macOS access lists", "Extended access lists on macOS are not examined."),
    Statement(REPLAY, "retention", "**Growth, retention and deletion are the operator's duties.**"),
    Statement(REPLAY, "withheld permit", "**A permit is withheld.** Nothing runs, is forwarded or is printed as permitted."),
    Statement(REPLAY, "spent charges", "**its charges stay spent**"),
    Statement(REPLAY, "crash", "A crash between the commit and the record leaves an entry without a record."),
    Statement(REPLAY, "accepted trust", "At least one `--accept-trust-policy` or `--accept-unpinned` is required."),
    Statement(REPLAY, "editor of records", "**An editor of the records alone**"),
    Statement(REPLAY, "one directory for one ledger", "**One directory belongs to one ledger.**"),
    Statement(REPLAY, "record without an entry", "Either the entry was removed or lost, or the directory also holds records of another ledger."),
    Statement(REPLAY, "running writer", "a decision that is committed but not yet recorded is `no_record`"),
    Statement(REPLAY, "binding", "**What binds a record to an entry is the receipt hash.** It names the one entry, and it covers the receipt before it."),
    Statement(REPLAY, "what is not bound", "An input that no receipt commits is not bound."),
    Statement(REPLAY, "editor of the ledger", "**An editor of the ledger alone** can compute its hashes again, because they need no key, so the audit can pass."),
    Statement(REPLAY, "unnoticed ledger edits", "**Replay does not notice** a stored revocation that they removed, or latest decisions without a record that they cut off."),
    Statement(REPLAY, "editor of both", "**An editor of both** can remove the latest decisions with their records"),
    Statement(REPLAY, "independent checkpoint", "Only a checkpoint that the editor could not reach shows that history was replaced."),
    Statement(REPLAY, "no trust choice in a receipt", "**No receipt commits a trust choice.**"),
    Statement(REPLAY, "denial by the grants", "A denial by the grants shows nothing about the policy."),
    Statement(REPLAY, "library limit", "It cannot tell two refusing policies or tenants apart."),
    Statement(REPLAY, "guessing", "**Anyone who holds the rest of the record can test guesses for a removed value**"),
    Statement(CLI, "section", "### `handfest replay --ledger <PATH> --records <DIR>"),
    Statement(CLI, "opening exit rule", "**`10`** to **`14`** for its [other results](decision-replay.md#results)"),
    Statement(CLI, "check flag", "* `--capture <DIR>` — keep a [record](decision-replay.md) of the decision"),
    Statement(CLI, "capture of a choice", "With `--candidate` it is a usage error (exit `2`), because a record holds one chain."),
    Statement(CLI, "exit codes", "`10` mismatch, `11` incomplete, `12` insufficient commitments, `13` unsupported version, `14` unreadable"),
    Statement(RECEIPTS, "boundary", "**HF-212 (delivered):**"),
    Statement(RECEIPTS, "profiled record", "`handfest_pep::profiled_record` makes one [decision record](decision-replay.md)"),
    Statement(RECEIPTS, "evidence is elsewhere", "[Decision records](decision-replay.md) do, where capture is on."),
    Statement(SECURITY, "gives", "The auditor states which trust choices they accept, and a record of any other choice reproduces nothing."),
    Statement(SECURITY, "does not give", "An editor of both the ledger and the records can cut off the latest decisions or write another history."),
    Statement(SECURITY, "unnoticed ledger edits", "An editor of the ledger alone can remove a stored revocation, or cut off latest decisions that have no record, and replay does not notice."),
    Statement(SECURITY, "costs", "A permit whose record fails is withheld and stays charged."),
    Statement(STATUS, "row", "| Decision records and offline replay (HF-212) | **Working today** |"),
    Statement(STATUS, "limit", "Replay does not show that both the ledger and the records were replaced."),
    Statement(OVERVIEW, "keeps inputs", KEEPS + "(docs/reference/decision-replay.md)."),
    Statement(OVERVIEW, "ledger row", "`DecisionReadsLedger` (a ruling with what it read) and the audited replay snapshot |"),
    Statement(OVERVIEW, "enforcement row", "decision records, `Capture` and offline replay"),
    Statement(SUMMARY, "keeps inputs", KEEPS + "(../docs/reference/decision-replay.md)."),
    Statement(RECORD, "rechecks", "## Rechecks with unmerged stories"),
    Statement(RECORD, "stale documents", "## Stale documents, left unchanged"),
    Statement(RECORD, "source break", "## Source break"),
    Statement(RECORD, "guard trials", "## Guard trials"),
]
STATEMENTS += [
    Statement(REPLAY, f"exit {status}", f"| `{result}` | {status} |")
    for result, status in [
        ("reproduced", 0),
        ("mismatch", 10),
        ("incomplete", 11),
        ("insufficient_commitments", 12),
        ("unsupported_version", 13),
        ("unreadable", 14),
    ]
]

# The start of each line that lists the handfest commands. Only replay is required in it, so that
# a list which another story extends still passes.
LISTS = [
    (CLI, "| `handfest` | `handfest-cli` |"),
    (STATUS, "| `handfest` (`handfest-cli`) |"),
    (OVERVIEW, "| [`crates/handfest-cli`](crates/handfest-cli) |"),
    ("packaging/README.md", "- `handfest` — mandate CLI"),
    ("plugins/README.md", "> - The `handfest` CLI ("),
]
FLAG_ROW = "| `--capture <DIR>` | *(off)* |"
PROXIES = 3
GONE = [
    (OVERVIEW, "proposes binding them"),
    (SUMMARY, "for offline replay is proposed"),
    (RECEIPTS, "Storing them is HF-212"),
    (RECEIPTS, "(owned by HF-212)"),
]
LINK = re.compile(r"write\.rs#L(\d+)-L(\d+)")


def flat(text: str) -> str:
    return " ".join(text.split())


def link_problems(root: Path) -> list[str]:
    """The linked lines must run from the entry point to the commit of an unwitnessed write."""
    link = LINK.search((root / SUMMARY).read_text(encoding="utf-8"))
    if not link:
        return [f"{SUMMARY}: no link into write.rs"]
    lines = (root / WRITE).read_text(encoding="utf-8").splitlines()
    first, last = (int(end) for end in link.groups())
    found = []
    if "pub fn evaluate_and_record_atomic<" not in lines[first + 1]:
        found.append(f"{SUMMARY}: start of the write.rs link")
    branch = "let Some(PendingWrite { entry, guard }) = pending else {"
    if branch not in lines[last - 2] or lines[last - 1].strip() != "commit(&tx)?;":
        found.append(f"{SUMMARY}: end of the write.rs link")
    return found


def problems(root: Path) -> list[str]:
    """Names everything that is missing or false below root."""
    names = {item.document for item in STATEMENTS} | {name for name, _ in LISTS}
    raw = {name: (root / name).read_text(encoding="utf-8") for name in names}
    found = [
        f"{item.document}: missing: {item.subject}"
        for item in STATEMENTS
        if flat(item.text) not in flat(raw[item.document])
    ]
    for name, start in LISTS:
        lines = [line for line in raw[name].splitlines() if line.startswith(start)]
        if len(lines) != 1 or "`replay`" not in lines[0]:
            found.append(f"{name}: replay is not in the command list")
    if raw[CLI].count(FLAG_ROW) != PROXIES:
        found.append(f"{CLI}: --capture is not in each table of a proxy")
    found += [f"{name}: still says: {text}" for name, text in GONE if text in flat(raw[name])]
    return found + link_problems(root)


def edits() -> list[tuple[str, str, str, str]]:
    """Each document with a text, what replaces it and the problem that must be found."""
    made = [
        (item.document, item.text, "", f"{item.document}: missing: {item.subject}")
        for item in STATEMENTS
    ]
    made += [(name, "`replay`", "", f"{name}: replay is not in the command list") for name, _ in LISTS]
    made.append((CLI, FLAG_ROW, "", f"{CLI}: --capture is not in each table of a proxy"))
    made += [(name, None, text, f"{name}: still says: {text}") for name, text in GONE]
    link = LINK.search((ROOT / SUMMARY).read_text(encoding="utf-8"))
    first, last = (int(end) for end in link.groups())
    for step in (-1, 1):
        start = f"write.rs#L{first + step}-L{last}"
        made.append((SUMMARY, link.group(), start, f"{SUMMARY}: start of the write.rs link"))
        end = f"write.rs#L{first}-L{last + step}"
        made.append((SUMMARY, link.group(), end, f"{SUMMARY}: end of the write.rs link"))
    return made


def broken(name: str, whole: str, old: str | None, new: str) -> str:
    if old is None:
        return whole + new
    if old == "`replay`":
        start = dict(LISTS)[name]
        lines = whole.splitlines(keepends=True)
        return "".join(l.replace(old, new) if l.startswith(start) else l for l in lines)
    if old == FLAG_ROW:
        return whole.replace(old, new, 1)
    # Lists and tables are found by line, so the line breaks stay where the text allows it.
    return whole.replace(old, new) if old in whole else flat(whole).replace(flat(old), new)


def self_test() -> list[str]:
    """Breaks one thing at a time in a copy. Returns what went unnoticed."""
    missed = []
    with tempfile.TemporaryDirectory(prefix="hf212-documents-") as made:
        copy = Path(made)
        names = {item.document for item in STATEMENTS} | {name for name, _ in LISTS} | {WRITE}
        for name in names:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, copy / name)
        for name, old, new, expected in edits():
            path = copy / name
            whole = path.read_text(encoding="utf-8")
            path.write_text(broken(name, whole, old, new), encoding="utf-8")
            if expected not in problems(copy):
                missed.append(expected)
            path.write_text(whole, encoding="utf-8")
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
        print(f"{len(STATEMENTS)} statements, {len(LISTS)} command lists and one link checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Require the statements that HF-206 promises, and the absence of the sentences it made false.

Each statement of FR-014 and each corrected row of the plan's table is named with its file and must
occur there, whatever the line breaks. Comment markers of Rust are removed first. Each replaced
sentence must be gone. --self-test removes each statement from a temporary copy and puts each
replaced sentence back, one at a time, and requires a failure for each.
"""

import argparse
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
HOME = "docs/reference/windowed-limits.md"
CLI = "docs/reference/cli.md"
RECEIPTS = "docs/reference/decision-receipts.md"
SECURITY = "docs/security-model.md"
STATUS = "docs/status.md"
FACTS = "docs/guides/embedding-facts.md"
PRODUCT = "ARCHITECTURE.md"
SPEC = "specs/architecture.md"
GRAMMAR = "specs/grammar.ebnf"
CORE_GATE = "crates/handfest-core/src/gate.rs"
CORE_SELECT = "crates/handfest-core/src/select.rs"
LEDGER = "crates/handfest-ledger/src/lib.rs"
LEDGER_SQLITE = "crates/handfest-ledger/src/sqlite.rs"
LEDGER_SELECT = "crates/handfest-ledger/src/select.rs"
PEP_SELECT = "crates/handfest-pep/src/select.rs"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


STATEMENTS = [
    # FR-014, in the one home of each statement.
    Statement(HOME, "spelling", "Add `in any`, a count and a unit after a limit:"),
    Statement(HOME, "canonical unit", "the largest unit that divides the length, so `in any 60 minutes` becomes `in any 1 hour`."),
    Statement(HOME, "lengths", "A period lasts from 1 second to 366 days, and its limit must be above zero."),
    Statement(HOME, "day", "A day is always 86,400 seconds. It is not a calendar day."),
    Statement(HOME, "sliding window", "**The window slides.** No period starts at the top of an hour, at midnight or at the signing time"),
    Statement(HOME, "closed edge", "**A charge counts until more than the whole period has passed.**"),
    Statement(HOME, "boundary example", "After five permits at 10:00:00 under `5 calls in any 1 hour`, a request at 11:00:00 is refused and one at 11:00:01 is permitted."),
    Statement(HOME, "counted time", "is the latest decision time among that permit and all permits of the same grant recorded before it."),
    Statement(HOME, "guarantee on decision times", "In every stretch of decision times as long as the period, both ends included, the permits stay within the limit."),
    Statement(HOME, "guarantee in true time", "If all errors lie within s seconds of each other, every true stretch of W − s seconds holds at most N."),
    Statement(HOME, "excess", "A true stretch of L seconds holds at most N × (floor(ceil(L + s) / (W + 1)) + 1). What this allows above N is the excess."),
    Statement(HOME, "clock goes back", "| The clock goes back | Nothing is refused for that reason. Newer charges still count, so none of them returns allowance."),
    Statement(HOME, "clock jumps ahead", "Earlier charges stop counting at once, and the full limit is free again after each such jump"),
    Statement(HOME, "far-ahead permit", "It and every later permit of the grant count until true time has passed it by more than the period."),
    Statement(HOME, "remedy", "The remedy is a grant with a different text."),
    Statement(HOME, "equal times", "| Several permits at the same time | All of them count |"),
    Statement(HOME, "different clocks", "The limit holds in decision times. In true time, s is the spread between the clocks"),
    Statement(HOME, "chosen time", "The limit gives no protection in true time. Lifetime limits are not affected"),
    Statement(HOME, "who controls --now", "`handfest check --now` takes the time from its caller, so only the host may set it."),
    Statement(HOME, "no total", "**A limit over a period alone puts no bound on the total over an unlimited time.**"),
    Statement(HOME, "delegation, lifetime parent", "| a lifetime limit N | a lifetime limit n ≤ N. **No limit over a period does** |"),
    Statement(HOME, "delegation, lifetime child", "| N in any P | a lifetime limit n ≤ N |"),
    Statement(HOME, "delegation, two periods", "| N in any P | n in any C with n × k ≤ N, where k = floor(P / (C + 1)) + 1 |"),
    Statement(HOME, "one child limit", "A parent limit that only two child limits together would satisfy is refused."),
    Statement(HOME, "order of refusals", "**The first failing limit is reported.** Hops are judged from the root, and within a grant the limits in the order of its text."),
    Statement(HOME, "lifetime first", "the reason names the lifetime limit, because waiting will not help."),
    Statement(HOME, "carried history", "If a carried counter names a grant with a limit over a period, that limit refuses every request"),
    Statement(HOME, "contradiction", "nothing is decided, recorded or charged, when the history of a grant with a limit over a period contradicts itself:"),
    Statement(HOME, "published amount", "**The amount of every summed field is published in the receipt**"),
    Statement(HOME, "growth of work", "**The work grows with the number of receipts in the ledger**, however old they are."),
    Statement(HOME, "measured growth", "| 100,000 | 51.4 MB | 55 ms | 126 ms |"),
    Statement(HOME, "lock wait", "The largest measurement is about 2.5% of that."),
    Statement(HOME, "audit", "`handfest audit` compares the counters with the receipts and judges no limit"),
    Statement(HOME, "backend", "A ledger backend derives this usage from its recorded charges inside its deciding transaction, or supplies none."),
    # The rows of the plan's table, by number.
    Statement(GRAMMAR, "row 1", 'window = " in any "'),
    Statement(CORE_SELECT, "row 2", "A mandate without an entry counts as unused for a lifetime limit. A limit over a period whose usage is not supplied is refused."),
    Statement(RECEIPTS, "row 3", "For a lifetime limit, both priors act as arithmetic zero."),
    Statement(RECEIPTS, "row 3, window entry", "the entry of scope 18 or 20 holds what still counts in that period, zero included. There the absent tag means that the usage is unknown, and the gate refuses."),
    Statement(RECEIPTS, "row 4", "and for each [limit over a period](windowed-limits.md) what still counted, or that it was unknown;"),
    Statement(SPEC, "row 5", "Each parent limit is implied by one child limit."),
    Statement(SPEC, "row 6", "prior quota counts, and what still counts for each limit over a period enter as pure arguments"),
    Statement(PRODUCT, "row 7", "derives the usage of each [limit over a period](docs/reference/windowed-limits.md) from its own receipts"),
    Statement(CLI, "row 8", "a limit is used up, the usage of a [limit over a period](windowed-limits.md) is unknown, or the policy"),
    Statement(CLI, "row 9", "contradicts its counters or cannot be decoded;"),
    Statement(CLI, "audit", "judges no limit, neither over a lifetime nor [over a period](windowed-limits.md)."),
    Statement(SECURITY, "clock", "**Whoever controls the clock controls the period.**"),
    Statement(SECURITY, "unverified read", "**A decision trusts the stored receipts.** It compares their number and amounts with the counters and does not verify the hash chain."),
    Statement(SECURITY, "growth of work", "**The work of a decision grows with the ledger**"),
    Statement(SECURITY, "row 10", "Whoever controls the time can also make a full [limit over a period](reference/windowed-limits.md#clocks) free again."),
    Statement(SECURITY, "row 11", "a history of a grant with a limit over a period that contradicts its counters or cannot be decoded, or a failed write refuses the whole request"),
    Statement(LEDGER, "row 12", "derives the usage of each limit over a period from its recorded charges or supplies none (the gate then refuses)"),
    Statement(LEDGER, "row 13", "loads the quota counters and the usage of limits over a period, merges `extra_revocations`"),
    Statement(LEDGER_SQLITE, "row 14", "Atomically loads the quota counters and the usage of limits over a period, evaluates `chain`"),
    Statement(LEDGER_SQLITE, "row 15", "`extra_revocations`, loads the quota counters and the usage of limits over a period, evaluates `chain` via"),
    Statement(LEDGER_SELECT, "row 16", "derive the usage of each limit over a period from the recorded charges or supply none (the gate then refuses)"),
    Statement(CORE_GATE, "row 17, type", "Prior consumption of the lifetime limits of a single mandate."),
    Statement(CORE_GATE, "row 17, set_calls", "Records the prior lifetime call count for `mandate_id`."),
    Statement(CORE_GATE, "row 17, set_sum", "Records the prior lifetime sum for `(mandate_id, unit, field)`."),
    Statement(CORE_GATE, "row 17, calls_for", "Returns the prior lifetime calls under `mandate_id`."),
    Statement(CORE_GATE, "row 17, sum_for", "Returns the prior lifetime sum under `(mandate_id, unit, field)`."),
    Statement(PEP_SELECT, "row 18", "Whoever controls the clock can also make a full limit over a period free again."),
    # The other documents link to the home of the statements.
    Statement(STATUS, "status row", "It bounds no total over an unlimited time, and it is as good as the clock of the enforcement point."),
    Statement(FACTS, "usage of a period", "also needs the usage of that period, or the call refuses it."),
    Statement(CLI, "draft units", "A draft may state a [limit over a period](windowed-limits.md) in any unit"),
]

# What stood in the documents and comments of the planning base. Rows 1, 7, 10 and 18 of the table
# are true as far as they go, so their correction is an addition: without it the old text is back.
REPLACED = [
    Statement(CORE_SELECT, "row 2", "counts as unused. `trust`"),
    Statement(RECEIPTS, "row 3", "`0.0`. Both priors act as arithmetic zero."),
    Statement(RECEIPTS, "row 4", "with absent rows and sums kept absent;"),
    Statement(SPEC, "row 5", "- `child.limit <= parent.limit`, with runtime usage incremented"),
    Statement(SPEC, "row 6", "and prior quota counts enter as pure arguments"),
    Statement(CLI, "row 8", "a quota is used up"),
    Statement(CLI, "row 9", "or a counter of any candidate cannot be read;"),
    Statement(SECURITY, "row 11", "an unreadable counter or a failed write refuses"),
    Statement(LEDGER, "row 12", "atomically loads prior quotas"),
    Statement(LEDGER, "row 13", "loads prior quotas, merges"),
    Statement(LEDGER_SQLITE, "row 14", "Atomically loads prior quotas"),
    Statement(LEDGER_SQLITE, "row 15", "`extra_revocations`, loads prior quotas"),
    Statement(LEDGER_SELECT, "row 16", "read the usage of every mandate of every candidate"),
    Statement(CORE_GATE, "row 17, type", "Prior quota consumption recorded for a single mandate."),
    Statement(CORE_GATE, "row 17, set_calls", "Records prior call count"),
    Statement(CORE_GATE, "row 17, set_sum", "Records prior sum consumption"),
    Statement(CORE_GATE, "row 17, calls_for", "Returns prior calls consumed"),
    Statement(CORE_GATE, "row 17, sum_for", "Returns prior sum consumed"),
]


def flat(text: str) -> str:
    return " ".join(text.split())


def read(root: Path, name: str) -> str:
    """The text of a file on one line, without the comment markers of Rust."""
    text = (root / name).read_text(encoding="utf-8")
    if name.endswith(".rs"):
        text = re.sub(r"(?m)^\s*//[/!]?", "", text)
    return flat(text)


def faults(root: Path) -> list[str]:
    """Names every statement that is missing below root and every replaced sentence that is there."""
    names = {statement.document for statement in STATEMENTS + REPLACED}
    texts = {name: read(root, name) for name in names}
    missing = [
        f"{one.document}: missing: {one.subject}"
        for one in STATEMENTS
        if flat(one.text) not in texts[one.document]
    ]
    false = [
        f"{one.document}: false again: {one.subject}"
        for one in REPLACED
        if flat(one.text) in texts[one.document]
    ]
    return missing + false


def self_test() -> list[str]:
    """Breaks one statement at a time in a copy. Returns what went unnoticed."""
    unnoticed = []
    with tempfile.TemporaryDirectory(prefix="hf206-documents-") as made:
        copy = Path(made)
        for name in {statement.document for statement in STATEMENTS + REPLACED}:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, copy / name)

        def judge(name: str, text: str, expected: str) -> None:
            path = copy / name
            whole = path.read_text(encoding="utf-8")
            path.write_text(text, encoding="utf-8")
            if faults(copy) != [expected]:
                unnoticed.append(expected)
            path.write_text(whole, encoding="utf-8")

        for one in STATEMENTS:
            text = read(copy, one.document).replace(flat(one.text), "")
            judge(one.document, text, f"{one.document}: missing: {one.subject}")
        for one in REPLACED:
            text = f"{read(copy, one.document)} {one.text}"
            judge(one.document, text, f"{one.document}: false again: {one.subject}")
    return unnoticed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true", help="show that each check can fail")
    found = faults(ROOT)
    if parser.parse_args().self_test and not found:
        found = [f"unnoticed: {item}" for item in self_test()]
    for item in found:
        print(item, file=sys.stderr)
    if not found:
        print(f"{len(STATEMENTS)} statements and {len(REPLACED)} replaced sentences checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

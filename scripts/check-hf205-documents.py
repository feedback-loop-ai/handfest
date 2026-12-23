#!/usr/bin/env python3
"""Require the statements that HF-205 promises in its documents.

Each statement of FR-016 is named with its document and must occur there, whatever the line breaks.
--self-test removes each statement from a temporary copy and requires a failure for each.
"""

import argparse
from pathlib import Path
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
CLI = "docs/reference/cli.md"
RECEIPTS = "docs/reference/decision-receipts.md"
SECURITY = "docs/security-model.md"
STATUS = "docs/status.md"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


STATEMENTS = [
    Statement(CLI, "one of the two options", "Exactly one of the two options is required. Both or neither is a usage error (exit `2`)."),
    Statement(CLI, "one chain for each option", "**Each `--candidate` is one chain**, root first"),
    Statement(CLI, "chains are not combined", "Chains are never combined: one whole chain permits the request, or none does."),
    Statement(CLI, "order", "The chains are compared by their mandate IDs, from the root, as raw bytes."),
    Statement(CLI, "prefix first", "A chain that is the beginning of another comes first."),
    Statement(CLI, "first eligible chain", "The command charges the first chain in this order that permits the request, whatever the order of the options and the names of the files."),
    Statement(CLI, "why a user can compute it", "The IDs depend only on the signed texts, so you can compute the order before you make a request."),
    Statement(CLI, "request decides eligibility", "Whoever controls an amount or a resource can make an earlier chain ineligible, and a later one is then charged. They cannot pass over a chain that is eligible."),
    Statement(CLI, "skip rule", "A chain is skipped, and charged nothing, when the gate or the trust policy denies the request on that chain alone"),
    Statement(CLI, "reach of a revocation", "A revocation stops only the chains that it applies to, so another chain can still permit the request."),
    Statement(CLI, "refuse rule", "Every other fault refuses the whole request, whichever chain it is on. Nothing is then decided, recorded or charged, and no other chain is tried"),
    Statement(CLI, "limits", "there are more than 16 candidates, or more than 64 mandates in all, counted with repeats."),
    Statement(CLI, "duplicates", "two candidates are the same sequence of mandate IDs, as when one file is given twice"),
    Statement(CLI, "unsound chain", "`--chain` records a denial for such a chain, and `--candidate` does not."),
    Statement(CLI, "output of a permit", "with the IDs of the charged chain"),
    Statement(CLI, "output of a no match", "`candidates` lists every chain in the order above with the name of its [refusal code](decision-receipts.md#closed-refusal-code-table)."),
    Statement(CLI, "what a no match reveals", "The list therefore shows the caller why each offered chain was refused."),
    Statement(CLI, "what a permit reveals", "A permit shows that every offered chain before the charged one was ineligible, but not why."),
    Statement(CLI, "who chooses", "Take the files from a place that the requesting actor cannot write. Offering a chain offers its whole authority"),
    Statement(CLI, "other enforcement points", "`handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request`, `handfest verify` and the approver take one chain."),
    Statement(RECEIPTS, "permit", "The receipt has the bytes that the chosen chain alone would have given at that position, and only the mandates of that chain are charged."),
    Statement(RECEIPTS, "other candidates not shown", "**The ledger does not show whether other candidates were offered**, and it stores no reason for a permit."),
    Statement(RECEIPTS, "no-match record", "the ledger records one denial with the code `PreGate`, an empty chain ID list, no charge and no evidence digest."),
    Statement(RECEIPTS, "no evidence of a no match", "**the receipt of a no match commits no candidate's evidence**"),
    Statement(RECEIPTS, "no-match reason", "The stored reason is `no_eligible_grant`, a space and a JSON list of the candidates in the order of the choice."),
    Statement(RECEIPTS, "reason quotes no value", "It is built from codes, so it quotes no fact and no condition."),
    Statement(RECEIPTS, "one candidate", "The record equals the one of the single-chain call, a denial included."),
    Statement(RECEIPTS, "set not recorded", "**The candidate set is not recorded.**"),
    Statement(RECEIPTS, "limit of an audit", "From the ledger alone an auditor can confirm what was charged, but not that no earlier chain was eligible."),
    Statement(SECURITY, "order", "The first eligible chain in the order of the mandate IDs from the root is charged. A user can compute that order from the signed texts."),
    Statement(SECURITY, "request decides eligibility", "Whoever controls an amount or a resource can make an earlier chain ineligible, so that a later one is charged. They cannot pass over a chain that is eligible."),
    Statement(SECURITY, "who chooses", "**The host chooses the candidates**, from a source that the requesting actor cannot write."),
    Statement(SECURITY, "whole authority", "a parent offered beside its narrower child permits what the child does not."),
    Statement(SECURITY, "host inputs", "**Extra revocations, facts and the decision time are the host's.**"),
    Statement(SECURITY, "reach of a revocation", "**A revocation stops only the chains it applies to.**"),
    Statement(SECURITY, "skip and refuse rules", "**Only a denial of one chain skips it.**"),
    Statement(SECURITY, "refused requests", "refuses the whole request, and no other chain is tried."),
    Statement(SECURITY, "limits", "A set holds at most 16 candidates and 64 mandates."),
    Statement(SECURITY, "what a no match reveals", "A no match gives the caller the mandate IDs and refusal code of every candidate"),
    Statement(SECURITY, "what a permit reveals", "A permit shows that every offered chain before the charged one was ineligible."),
    Statement(SECURITY, "set not recorded", "**The ledger does not record the candidate set.** It does not show whether other candidates were offered, and the receipt of a no match commits no candidate's evidence."),
    Statement(SECURITY, "other enforcement points", "**Every other enforcement point takes one chain.**"),
    Statement(STATUS, "order and limits", "take at most 16 chains and 64 mandates and charge the first eligible chain in the order of the mandate IDs."),
    Statement(STATUS, "one chain for each option", "Each `--candidate` is one chain."),
    Statement(STATUS, "no-match record", "No eligible chain gives one uncharged denial that lists every candidate."),
    Statement(STATUS, "set not recorded", "The candidate set is not recorded."),
    Statement(STATUS, "other enforcement points", "The three proxies, `request`, `verify` and the approver take one chain."),
]


def flat(text: str) -> str:
    return " ".join(text.split())


def missing(root: Path) -> list[str]:
    """Names every statement that its document below root does not hold."""
    texts = {
        name: flat((root / name).read_text(encoding="utf-8"))
        for name in {statement.document for statement in STATEMENTS}
    }
    return [
        f"{statement.document}: missing: {statement.subject}"
        for statement in STATEMENTS
        if flat(statement.text) not in texts[statement.document]
    ]


def self_test() -> list[str]:
    """Removes one statement at a time from a copy. Returns what went unnoticed."""
    unnoticed = []
    with tempfile.TemporaryDirectory(prefix="hf205-documents-") as made:
        copy = Path(made)
        for name in {statement.document for statement in STATEMENTS}:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, copy / name)
        for statement in STATEMENTS:
            path = copy / statement.document
            whole = path.read_text(encoding="utf-8")
            path.write_text(flat(whole).replace(flat(statement.text), ""), encoding="utf-8")
            expected = f"{statement.document}: missing: {statement.subject}"
            if missing(copy) != [expected]:
                unnoticed.append(expected)
            path.write_text(whole, encoding="utf-8")
    return unnoticed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true", help="show that each check can fail")
    found = missing(ROOT)
    if parser.parse_args().self_test and not found:
        found = [f"unnoticed: {item}" for item in self_test()]
    for item in found:
        print(item, file=sys.stderr)
    if not found:
        print(f"{len(STATEMENTS)} statements checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

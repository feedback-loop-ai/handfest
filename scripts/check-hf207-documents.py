#!/usr/bin/env python3
"""Require the statements that HF-207 promises in its documents, and its measurement.

Each statement of FR-017 and FR-019 is named with its document and must occur there, whatever the
line breaks. The delivery record must hold the measurement table with a row for every size of the
plan and both columns of the waiting writer. --self-test removes each of these from a temporary
copy and requires a failure for each.
"""

import argparse
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
OPERATIONS = "docs/reference/operations.md"
DELIVERY = "docs/reference/operation-delivery.md"
CLI = "docs/reference/cli.md"
RECEIPTS = "docs/reference/decision-receipts.md"
SECURITY = "docs/security-model.md"
STATUS = "docs/status.md"
SIZES = [1, 1000, 10000, 50000]
WRITER_COLUMNS = ["Waiting plain write", "Busy wait ran out"]
COLUMNS = ["Entries", "Plain decision", "Identified call", "Replay", "Fresh check", *WRITER_COLUMNS]


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


STATEMENTS = [
    Statement(OPERATIONS, "form of an identity", "An identity is 1 to 128 bytes of ASCII letters, digits, `.`, `_`, `:` and `-`, compared byte for byte."),
    Statement(OPERATIONS, "one identity for one action", "**Use one identity for one intended provider action.**"),
    Statement(OPERATIONS, "scope of an identity", "**The scope of an identity is one ledger file and the actor key that the host authenticated.**"),
    Statement(OPERATIONS, "another actor", "No identity is looked up or bound."),
    Statement(OPERATIONS, "conflict", "**If a bound value differs, the call gives a conflict.** It records and charges nothing, judges no chain and says nothing about the recorded operation."),
    Statement(OPERATIONS, "bound encoding version, not the time", "| Version of the encoding | Decision time |"),
    Statement(OPERATIONS, "bound actor", "| Actor key | |"),
    Statement(OPERATIONS, "bound tenant, not the rules", "| Tenant of the trust policy, or that there is none | Rules of the trust policy, and whether one without a tenant is used at all |"),
    Statement(OPERATIONS, "bound action and resource, not revocations", "| Action, resource kind and resource ID | Stored and extra revocations |"),
    Statement(OPERATIONS, "bound facts, not usage", "| Every fact: name, type and canonical value | Usage and counters |"),
    Statement(OPERATIONS, "bound payload, not signatures", "| The payload digest, or that there is no payload | Signatures and validity windows of the grants |"),
    Statement(OPERATIONS, "bound chains, not file names", "| Every candidate chain as its mandate IDs, in selection order | File names and the order in which the chains were given |"),
    Statement(OPERATIONS, "key is not stored", "**The commitment key is a 32-byte secret of the host.** The ledger never stores it, and no result or error shows it."),
    Statement(OPERATIONS, "duties for the key", "Keep it secret and unchanged for as long as anyone can retry: another key turns every retry into a conflict."),
    Statement(OPERATIONS, "change of the encoding", "A release that changes the version of the encoding has the same effect."),
    Statement(OPERATIONS, "payload digest", "**Compute it from the bytes that you will send**, and compare it with `authority.payload()` again before you send them."),
    Statement(OPERATIONS, "replay", "**A replay writes nothing, charges nothing and chooses no chain.** Later revocations, expiry, usage and policy rules do not change it."),
    Statement(OPERATIONS, "finality of a denial", "**A recorded denial is final for its identity**, as a permit is."),
    Statement(OPERATIONS, "replay is not authority", "**A replayed permit is not authority to act.**"),
    Statement(OPERATIONS, "what the fresh check judges", "It judges only the recorded chain, on the committed request and facts, with the current stored and extra revocations and the trust policy of this call. It records and charges nothing."),
    Statement(OPERATIONS, "own charge", "It leaves the operation's own charge out of the usage."),
    Statement(OPERATIONS, "a period that later operations filled", "**Under a [limit over a period](windowed-limits.md), later operations can refuse it.**"),
    Statement(OPERATIONS, "period and held permits", "**The period limits when permits are given, not when they are used.** A passed check takes up no period. A host that holds permits back can hand over more actions within one period than the limit names, though never more than it has permits. If the pace of the actions matters, hand each one over soon after its permit."),
    Statement(OPERATIONS, "what refuses the fresh check", "a revocation of a mandate or key of the chain (`RevokedMandate`, `RevokedKey`), an expired grant (`InvalidProof`), a full period as above and a trust policy that no longer admits the request (`TrustPolicy`, with its cause);"),
    Statement(OPERATIONS, "which records refuse the fresh check", "an identity without a record, a recorded denial, a conflict, a permit other than the recorded one and a request that names another actor;"),
    Statement(OPERATIONS, "which ledgers refuse the fresh check", "everything that refuses a replay: a stored revocation that does not authenticate, a ledger that fails its checks, a busy ledger and, on a witnessed ledger, everything on which a witnessed write is refused."),
    Statement(OPERATIONS, "no policy", "**A host that passes no policy gets no policy check.**"),
    Statement(OPERATIONS, "live state", "If your conditions rest on live state, check that state yourself."),
    Statement(OPERATIONS, "time of the judgment", "**Both calls take the host's clock and read it once, under the write lock, after the ledger is verified and the identity is looked up, just before they judge.**"),
    Statement(OPERATIONS, "later date of a receipt", "The receipt can therefore carry a later time than the request."),
    Statement(OPERATIONS, "what passes after the judgment", "**What happens after the reading is not covered.** The commit, the publication of a checkpoint on a witnessed ledger, the return of the call and everything that the host does before it sends come after it."),
    Statement(OPERATIONS, "send without delay", "Claim and send without delay, or ask again."),
    Statement(OPERATIONS, "duties for the clock", "**The clock runs while the ledger is locked.** It must return promptly and must not use the ledger."),
    Statement(OPERATIONS, "values read before the call", "**Extra revocations, the policy and the facts are those that the host read before the call.**"),
    Statement(OPERATIONS, "revocation during a wait", "Record a revocation in the ledger so that a call that already waits sees it."),
    Statement(OPERATIONS, "no provider call", "**Handfest calls no provider and does not know whether one was called.** It knows three states of an identity: no record, denied, and permitted and charged."),
    Statement(OPERATIONS, "prepare step", "| 1. Prepare the identity, request, facts, payload, candidates and a reference to the key | Yes, before the first call |"),
    Statement(OPERATIONS, "claim step", "| 5. Claim the handoff, for one claimant | Yes, before the provider call | Unknown whether the provider acted |"),
    Statement(OPERATIONS, "two retries", "**Get authority just before the claim.** Two retries can both get it, so only the claim keeps them from sending twice."),
    Statement(OPERATIONS, "never send again", "**Never send a claimed operation again** without proof from the provider or a person's decision. After a claim without an answer, the outcome is unknown."),
    Statement(OPERATIONS, "witnessed ledger", "**On a witnessed ledger, make both calls through `AnchoredLedger`.**"),
    Statement(OPERATIONS, "no exactly-once delivery", "**it does not claim exactly-once delivery**"),
    Statement(OPERATIONS, "retention", "**An identity is kept for as long as its ledger exists.** It never expires, and no operation removes or reuses it."),
    Statement(OPERATIONS, "restored and new ledgers", "**An older copy of a ledger, and a new ledger, have forgotten the later identities**"),
    Statement(OPERATIONS, "duty after a restore", "After a restore or with a new ledger, compare your outbox with the ledger before any other work, and do not call again for what was claimed or sent."),
    Statement(OPERATIONS, "what an audit shows", "verifies that each identity record belongs to one decision of the same actor, that no actor has one identity twice and that no decision has two."),
    Statement(OPERATIONS, "audit and real actions", "that a host used one identity, or any, for one real action, or how often a provider was called;"),
    Statement(OPERATIONS, "audit and recomputed hashes", "Only a checkpoint retained from after the record shows that."),
    Statement(OPERATIONS, "explicit upgrade", "A ledger takes identified calls only after an explicit upgrade."),
    Statement(OPERATIONS, "ledger in memory", "**A ledger in memory cannot be upgraded**, so it takes no identified call."),
    Statement(OPERATIONS, "no way back", "**There is no way back, and a program from before the upgraded layout refuses the ledger whole.**"),
    Statement(OPERATIONS, "copy before the upgrade", "Copy the ledger with every file beside it."),
    Statement(OPERATIONS, "which calls take an identity", "Only `authorize_operation` and `check_fresh_authority`, the ledger methods behind them (`OperationLedger`) and the read `SqliteLedger::find_operation` take an identity."),
    Statement(OPERATIONS, "which calls take none", "`handfest check`, the MCP, HTTP and command proxies, the hooks, `GateEngine`, `authorize_candidates` and every other call take none."),
    Statement(OPERATIONS, "verification of the whole ledger", "**Every identified call and every check for fresh authority verifies the whole ledger while it holds the write lock**, a replay included."),
    Statement(OPERATIONS, "growth and busy writers", "**The time grows with the history, and other writers wait for it. A writer that waits longer than 5 seconds fails as busy.**"),
    Statement(OPERATIONS, "failed commit", "**A commit that failed or whose outcome is unknown is an error and never a permit.**"),
    Statement(CLI, "upgrade command", "adds one table in one transaction and keeps every record, hash, counter and checkpoint."),
    Statement(CLI, "upgrade has no way back", "**There is no way back.** A restored copy forgets every charge and identity made since."),
    Statement(CLI, "journal mode after a refusal", "Every record, counter and checkpoint is unchanged. A ledger that these checks refuse also keeps its journal mode. If a lock or a storage failure stops the command after them, a ledger in write-ahead-log mode can be left in rollback mode."),
    Statement(CLI, "audit field", "| `identified_operations` | The number of decisions with an [operation identity](operations.md). Present only when it is above zero |"),
    Statement(CLI, "source change", "`AuditSnapshot` has the new public field `identified_operations`, so code that builds that struct with a literal must add it."),
    Statement(RECEIPTS, "no receipt of a fresh check", "it judges a recorded permit again, emits no receipt and records nothing."),
    Statement(SECURITY, "no exactly-once delivery", "**Handfest calls no provider and does not claim exactly-once delivery.**"),
    Statement(SECURITY, "replay is not authority", "**A replayed permit is not authority to act.**"),
    Statement(SECURITY, "growth and busy writers", "The time grows with the history, and a writer that waits longer than 5 seconds fails as busy."),
    Statement(SECURITY, "restored copies", "It also forgets the operation identities recorded since, so a retry is decided and charged again."),
    Statement(STATUS, "library only", "No proxy, hook or command takes an identity."),
    Statement(DELIVERY, "size at which the writer ran out", "**The waiting writer ran out of its 5 second wait at no measured size.**"),
]


def flat(text: str) -> str:
    return " ".join(text.split())


def table_rows(text: str) -> list[list[str]]:
    lines = [line for line in text.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines]


def missing_measurements(text: str) -> list[str]:
    """Names each column and each complete row that the measurement table lacks."""
    rows = table_rows(text)
    header = next((row for row in rows if row[0] == COLUMNS[0]), [])
    lost = [f"measurement: missing column: {name}" for name in COLUMNS if name not in header]
    for size in SIZES:
        row = next((row for row in rows if row[0] == str(size)), [])
        times = [cell for cell in row[1:] if re.fullmatch(r"[0-9]+\.[0-9] ms", cell)]
        if len(row) != len(COLUMNS) or len(times) != 5 or row[-1] not in {"yes", "no"}:
            lost.append(f"measurement: missing size: {size}")
    return lost


def missing(root: Path) -> list[str]:
    """Names everything that the documents below root do not hold."""
    texts = {
        name: (root / name).read_text(encoding="utf-8")
        for name in {statement.document for statement in STATEMENTS}
    }
    lost = [
        f"{statement.document}: missing: {statement.subject}"
        for statement in STATEMENTS
        if flat(statement.text) not in flat(texts[statement.document])
    ]
    return lost + missing_measurements(texts[DELIVERY])


def self_test() -> list[str]:
    """Removes one required thing at a time from a copy. Returns what went unnoticed."""
    changes = []
    for document, subject, text in STATEMENTS:
        whole = flat((ROOT / document).read_text(encoding="utf-8"))
        changes.append(
            (document, whole.replace(flat(text), ""), f"{document}: missing: {subject}")
        )
    record = (ROOT / DELIVERY).read_text(encoding="utf-8")
    for size in SIZES:
        changed = re.sub(rf"(?m)^\| {size} \|.*\n", "", record)
        changes.append((DELIVERY, changed, f"measurement: missing size: {size}"))
    for name in COLUMNS:
        changed = record.replace(f"| {name} ", "", 1)
        changes.append((DELIVERY, changed, f"measurement: missing column: {name}"))

    unnoticed = []
    with tempfile.TemporaryDirectory(prefix="hf207-documents-") as made:
        copy = Path(made)
        for name in {statement.document for statement in STATEMENTS}:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, copy / name)
        for document, changed, expected in changes:
            (copy / document).write_text(changed, encoding="utf-8")
            if expected not in missing(copy):
                unnoticed.append(expected)
            shutil.copyfile(ROOT / document, copy / document)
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
        print(f"{len(STATEMENTS)} statements, {len(SIZES)} sizes and {len(COLUMNS)} columns checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

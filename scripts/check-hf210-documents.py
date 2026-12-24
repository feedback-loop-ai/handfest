#!/usr/bin/env python3
"""Require the statements that HF-210 promises, and that no sentence it corrected comes back.

Each statement of FR-014 must occur in the guide and each correction of the plan's table in its
document, whatever the line breaks. --self-test removes each statement and restores each corrected
sentence, one at a time in a temporary copy, and requires a failure for each.
"""

import argparse
from pathlib import Path
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
GUIDE = "docs/guides/exact-draft-approval.md"
FACTS = "docs/guides/embedding-facts.md"
INDEX = "docs/guides/README.md"
OPERATIONS = "docs/reference/operations.md"
RECORD = "docs/reference/exact-draft-delivery.md"
STATUS = "docs/status.md"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


REQUIRED = [
    # What the proof is, and what it is not.
    Statement(GUIDE, "no product", "**It is an example and no product.**"),
    Statement(GUIDE, "no mail", "**The proof sends no mail and opens no connection.**"),
    Statement(GUIDE, "no stable format", "The draft format is the example's own and no stable format, and Handfest has no mail encoding."),
    Statement(GUIDE, "no support claimed", "Nothing here says that a mail service or another product supports this order."),
    Statement(GUIDE, "not exactly once", "**Neither Handfest nor this order claims exactly-once delivery.**"),
    # The canonical draft.
    Statement(GUIDE, "one form", "One draft has one canonical byte form, and its SHA-256 is what the sender approves."),
    Statement(GUIDE, "lengths and counts", "Every text carries its length and every list its count, so no two drafts share bytes."),
    Statement(GUIDE, "identity", "| Operation identity | Drawn by the host. One draft, one intended send | 1 to 128 bytes |"),
    Statement(GUIDE, "blinding value", "| Blinding value | 32 fresh unpredictable bytes for each draft | |"),
    Statement(GUIDE, "addresses", "The domain is kept in lower case and the local part as given | 5 to 256 bytes each |"),
    Statement(GUIDE, "recipients", "Three lists whose order does not count. No address twice, whatever the letter case | 1 to 64 recipients together |"),
    Statement(GUIDE, "subject", "| Subject | UTF-8 without a control character | 1,024 bytes |"),
    Statement(GUIDE, "body", "| Body | UTF-8, byte for byte | 65,536 bytes |"),
    Statement(GUIDE, "attachments", "In order. Each has a name, a media type and the SHA-256 and length of its content | 16, with names and types up to 128 bytes and contents up to 1,048,576 bytes |"),
    Statement(GUIDE, "own bounds", "**These bounds are choices of this example. No provider or mail standard is the source of a number.**"),
    Statement(GUIDE, "every change", "**Every change of an item is another draft**"),
    Statement(GUIDE, "agent chooses neither", "It chooses neither the identity nor the blinding value: a proposal that names one is refused."),
    # The approval and its limits.
    Statement(GUIDE, "condition", 'WHERE draft.sha256 == "sha256:<the digest of the draft>" LIMIT 1 call'),
    Statement(GUIDE, "only this text", "**Nothing but this text approves the draft.**"),
    Statement(GUIDE, "wide grants", "A grant that permits more, such as `mail.*` or every mailbox, approves no draft"),
    Statement(GUIDE, "window shown", "The review shows every item of the draft, the text to be signed and the validity window that is signed with it."),
    Statement(GUIDE, "digest is silent", "**The signed text alone does not show the message.**"),
    Statement(GUIDE, "what it does not tell", "It does not tell the recipients, the content or the attachments, and neither do `handfest sign` and the approval daemon."),
    Statement(GUIDE, "sender's side", "**Run the review on the sender's side and not on the agent's.** Handfest cannot show that the sender read the draft"),
    Statement(GUIDE, "attachment content", "**An attachment is shown by its name, type, length and digest, and not by its content.**"),
    Statement(GUIDE, "two drafts", "**One message can be approved twice, as two drafts.**"),
    # The order.
    Statement(GUIDE, "order: check", "| 1. Check | The host decodes the draft, verifies the contents and compares the signed text and signature |"),
    Statement(GUIDE, "order: keep", "| 2. Keep | One durable intent:"),
    Statement(GUIDE, "order: decide", "| 3. Decide | [`authorize_operation`](../reference/operations.md) records one decision and one charge, or replays them |"),
    Statement(GUIDE, "order: claim", "| 4. Claim | One attempt creates a file that must not exist and that nothing removes | A claim that exists |"),
    Statement(GUIDE, "order: check again", "| 5. Check again | [`check_fresh_authority`](../reference/operations.md#fresh-authority), with the policy and revocations read again |"),
    Statement(GUIDE, "order: compare", "| 6. Compare | The kept bytes are read once and compared with the identity, the signed text, the payload of the permit and the declared contents | Any difference |"),
    Statement(GUIDE, "order: hand off", "| 7. Hand off | Exactly the compared bytes go to the provider, with an idempotency key |"),
    Statement(GUIDE, "order: record", "| 8. Record | The answer is written |"),
    Statement(GUIDE, "stop after the claim", "A stop at step 5 or 6 closes the intent as not handed off. The claim stays, the permit keeps its charge"),
    Statement(GUIDE, "retry", "**A retry takes nothing but the identity**"),
    Statement(GUIDE, "one path", "**One send has one decision path.** It uses the identified call and its check, and never a"),
    Statement(GUIDE, "last moment", "**A revocation stops the send if it is in effect and recorded in the ledger when the check of step 5 takes the ledger's lock.**"),
    Statement(GUIDE, "after the check", "**After the check nothing in Handfest stops the handoff**, and after the handoff a revocation recalls nothing."),
    Statement(GUIDE, "unreadable source", "**A policy or revocation source that cannot be read stops the send.** It is never taken as empty and never replaced by an earlier reading."),
    # What stays unknown.
    Statement(GUIDE, "unknown", "**A claim without a recorded answer is unknown.**"),
    Statement(GUIDE, "unknown beside an attempt", "settle it only once no attempt for this send runs."),
    Statement(GUIDE, "unknown report", "The host reports it as unknown, neither as sent nor as not sent, and hands nothing off again."),
    Statement(GUIDE, "accepted", "**Accepted is not delivered.**"),
    Statement(GUIDE, "permit", "**A permit is no send**"),
    Statement(GUIDE, "restored outbox", "With a provider that honors the idempotency key there is then one effect, and with any other there are two."),
    # The duties, each row of the specification's table.
    Statement(GUIDE, "duties: unchecked", "Handfest checks none of these."),
    Statement(GUIDE, "duty: encoding", "| The canonical encoding and the review on the sender's side | A message that is built from exactly the bytes received |"),
    Statement(GUIDE, "duty: approval", "| Accepting only the exact approval of this draft | Keeping the bcc recipients from the other recipients |"),
    Statement(GUIDE, "duty: intent", "| One durable intent before the first call, and a secret commitment key that never changes | One effect for one idempotency key, and a refusal of that key with other content |"),
    Statement(GUIDE, "duty: claim", "| One exclusive, durable claim, then the fresh check, then the comparison of bytes | A truthful answer, and a way to ask what became of a key |"),
    Statement(GUIDE, "duty: no second", "| No second handoff of a claimed intent | Refusing every caller but the host |"),
    Statement(GUIDE, "duty: current", "| Current revocations and policy, one outbox and one ledger for a mailbox, and both calls through the witness of a witnessed ledger | What \"accepted\" means. It is not delivery to a recipient |"),
    Statement(GUIDE, "confidential", "**The outbox and the handoff are confidential.**"),
    Statement(GUIDE, "idempotency key", "**The idempotency key is a help and no guarantee.**"),
    Statement(GUIDE, "retention", "A host that cannot show that an intent was never claimed does not send it."),
    # The corrections of the plan's table.
    Statement(STATUS, "lead", "decision records with offline replay (HF-212), an example of exact-draft approval (HF-210) and the recheck of waits, streams and queued effects (HF-208) added since"),
    Statement(STATUS, "row", "| Approval of one exact draft, handed off at most once for each claim (HF-210) | **Example only** |"),
    Statement(STATUS, "row: no mail", "It sends no mail, its draft format is not stable, and it does not claim exactly-once delivery. No proxy, hook or command uses it."),
    Statement(FACTS, "handoff in memory", "It is attempted at most once. Its registration lives in memory, so after a restart the same send is a new decision."),
    Statement(FACTS, "never both", "is an identified operation, as in [Approve One Exact Draft](exact-draft-approval.md). One send never uses both."),
    Statement(OPERATIONS, "check after the claim", "so only the claim keeps them from sending twice. A host that must notice what changes while it claims asks once more after the claim, with a fresh check, and hands nothing off if that refuses or fails. [Approve One Exact Draft](../guides/exact-draft-approval.md) shows this order."),
    Statement(INDEX, "link", "| [Approve One Exact Draft](exact-draft-approval.md) |"),
    # The delivery record.
    Statement(RECORD, "unproved", "## What stays unproved"),
    Statement(RECORD, "restated", "## Corrected sentences"),
    Statement(RECORD, "rechecks", "## Rechecks with other stories"),
    Statement(RECORD, "stale documents", "## Stale documents, left unchanged"),
]
REQUIRED += [
    Statement(RECORD, f"recheck {story}", f"| {story} |")
    for story in ["HF-204", "HF-211", "HF-103", "HF-209"]
]

# Sentences of the planning base that lack what this story adds, each in the words of the base.
CORRECTED = [
    Statement(STATUS, "lead", "decision records with offline replay (HF-212) and the recheck of waits, streams and queued effects (HF-208) added since"),
    Statement(FACTS, "handoff alone", "is one `handoff`. It is attempted at most once. * **An idle caller**"),
    Statement(OPERATIONS, "authority before the claim alone", "so only the claim keeps them from sending twice. * **Never send a claimed operation again**"),
]


def flat(text: str) -> str:
    return " ".join(text.split())


def problems(root: Path) -> list[str]:
    """Names every missing statement and every restored sentence below root."""
    texts = {
        name: flat((root / name).read_text(encoding="utf-8"))
        for name in {statement.document for statement in REQUIRED + CORRECTED}
    }
    missing = [
        f"{statement.document}: missing: {statement.subject}"
        for statement in REQUIRED
        if flat(statement.text) not in texts[statement.document]
    ]
    restored = [
        f"{statement.document}: restored: {statement.subject}"
        for statement in CORRECTED
        if flat(statement.text) in texts[statement.document]
    ]
    return missing + restored


def self_test() -> list[str]:
    """Breaks one thing at a time in a copy. Returns what went unnoticed."""
    missed = []
    with tempfile.TemporaryDirectory(prefix="hf210-documents-") as made:
        copy = Path(made)
        for name in {statement.document for statement in REQUIRED + CORRECTED}:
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
        for name, subject, text in CORRECTED:
            whole = (copy / name).read_text(encoding="utf-8")
            require(name, f"{whole}\n{text}\n", f"{name}: restored: {subject}")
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
        print(f"{len(REQUIRED)} statements and {len(CORRECTED)} corrected sentences checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

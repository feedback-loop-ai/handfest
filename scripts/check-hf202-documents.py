#!/usr/bin/env python3
"""Require the statements that HF-202 promises in its documents, and no printing production code.

Each statement of FR-016 and FR-017 is named with its document and must occur there, whatever the
line breaks. The production files that HF-202 changed must hold no print or log macro. --self-test
removes each statement from a temporary copy and adds a macro to one, and requires a failure for
each.
"""

import argparse
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
GUIDE = "docs/guides/embedding-facts.md"
INDEX = "docs/guides/README.md"
PROFILES = "docs/guides/domain-profiles.md"
RECEIPTS = "docs/reference/decision-receipts.md"
TRUST = "docs/reference/trust-policy.md"
SECURITY = "docs/security-model.md"
STATUS = "docs/status.md"
RECORD = "docs/reference/embedded-facts-delivery.md"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


STATEMENTS = [
    # FR-016: the answer to issue 20.
    Statement(GUIDE, "supported use", "**Deciding is supported.** A server may link `handfest-core` and `handfest-pep` and be the source of the facts that decide a request."),
    Statement(GUIDE, "limit of that use", "**The decision call alone enforces nothing.** `decide_profiled` records no receipt, charges no quota and does not hold the resource still"),
    Statement(GUIDE, "way to enforce", "**Enforcement goes through the resource gate.**"),
    Statement(GUIDE, "shipped commands refuse", "**The shipped commands refuse profiled grants.** `handfest check`, `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request` and `handfest-approver` have no profile definitions and refuse such a chain."),
    Statement(GUIDE, "way from envelopes", "`verify_profiled_mandate_chain` makes the same signature and post-verification checks as the loader of the enforcement points."),
    Statement(GUIDE, "no source asked", "If one fails, it returns that refusal and does not ask your source."),
    Statement(GUIDE, "early refusal is no permit", "If that returns `None`, nothing has been permitted."),
    Statement(GUIDE, "types and arguments", "No type stops your own code from copying a tool argument into an observation and naming a trusted source."),
    Statement(GUIDE, "duty: authenticate", "**Authenticate the source** before you name it."),
    Statement(GUIDE, "duty: own state", "**Read values from your own authoritative state,** never from the caller."),
    Statement(GUIDE, "duty: bind the resource", "**Bind each value to the resource you read it for,** and use one stable form of its ID."),
    Statement(GUIDE, "duty: honest time", "**State an honest time** of observation, and a limit that fits how fast the value changes."),
    Statement(GUIDE, "duty: ask every source", "**Ask every source you rely on,** not only the one whose answer you prefer."),
    Statement(GUIDE, "duty: untrusted identifiers", "**Treat identifiers in the request as untrusted** when you look them up."),
    Statement(GUIDE, "duty: harmless lookup", "**Let a lookup change nothing and reveal nothing to the caller.**"),
    Statement(GUIDE, "duty: revocations and usage", "**Pass current, authenticated revocations and true prior usage.** The call uses the ones you passed in before the lookup."),
    Statement(GUIDE, "duty: trusted roots", "**Accept only chains whose root signers you trust.**"),
    Statement(GUIDE, "duty: permit not enforced", "**Do not treat a permit as enforced.** Two decisions on the same prior usage can both permit."),
    Statement(GUIDE, "duty: actor and action", "If its value depends on the actor or the action, read it for the actor and the action of this request."),
    Statement(GUIDE, "duty: blinding", "**Draw a fresh, unpredictable blinding value of 32 bytes for each decision.** Keep it with the recorded inputs and protect it like them. Handfest cannot check that it was random."),
    Statement(GUIDE, "unproved: truth", "that a source told the truth,"),
    Statement(GUIDE, "unproved: clocks", "that the source's clock or yours was right,"),
    Statement(GUIDE, "unproved: asked", "that the source was asked at all,"),
    Statement(GUIDE, "unproved: source name", "that a source name belongs to whoever supplied the value,"),
    Statement(GUIDE, "unproved: resource", "that the resource stayed unchanged after it was observed."),
    Statement(GUIDE, "published sum", "**A receipt publishes the amount of every summed field.**"),
    Statement(GUIDE, "do not sum", "Do not sum a confidential value."),
    Statement(GUIDE, "unprofiled facts", "**No type separates server facts from tool arguments there.**"),
    Statement(GUIDE, "quoted value", "A version 1 receipt also quotes the rejected value when a predicate fails."),
    Statement(INDEX, "link to the guide", "[Decide in Your Own Server](embedding-facts.md)"),
    # FR-017: the profile guide.
    Statement(PROFILES, "no command enforces", "An embedder can decide on a profiled grant, and no shipped command enforces one."),
    Statement(PROFILES, "version 2 row", "Refuse with code 30, `ProfileContextRequired`, when every grant pins the same definition"),
    Statement(PROFILES, "profiled version 2 row", "| `authorize_profiled_v2` (Rust, offline) |"),
    Statement(PROFILES, "early refusal row", "| `refuse_before_observations` (Rust, offline) | Returns the refusal of the checks that need no observation, or `None`, which is not a permit |"),
    Statement(PROFILES, "embedding row", "| `decide_profiled` (Rust, `handfest-pep`) | Asks your server's own source for the observations and decides. It records, charges and holds nothing."),
    Statement(PROFILES, "definition member", "A fact may also have `max_age_seconds`, a whole number from 1 to 9223372036854775807."),
    Statement(PROFILES, "earlier verifier", "A verifier from before this member refuses such a definition with `profile_invalid_definition`."),
    Statement(PROFILES, "new reasons", "`profile_fact_missing`, `profile_duplicate_observation`, `profile_fact_unverified`, `profile_fact_unknown`, `profile_fact_producer`, `profile_fact_profile`, `profile_fact_resource`, `profile_fact_value`, `profile_fact_type`, `profile_fact_unit`, `profile_fact_future`, `profile_fact_stale`, `profile_fact_conflict`"),
    Statement(PROFILES, "changed observation type", "`ProfileObservation` has five new required members"),
    Statement(PROFILES, "changed second item", "A second item for one field is no longer dropped."),
    # FR-011 to FR-013 and FR-015: the receipt reference.
    Statement(RECEIPTS, "producers of version 2", "the profile-aware evaluator (`gate::authorize_profiled_v2`) with its early refusal (`gate::refuse_before_observations`)"),
    Statement(RECEIPTS, "published sum", "A receipt therefore publishes the amount of every summed field"),
    Statement(RECEIPTS, "rejected codes", "Codes `0` and `48..=255` are rejected with `ReceiptError::InvalidRefusalCode`."),
    Statement(RECEIPTS, "earlier readers", "Its cursor does not move, so it cannot verify that receipt or anything after it."),
    Statement(RECEIPTS, "replayed denial", "If the same inputs are evaluated again, the code and so the receipt hash differ, and the evidence digest is the same."),
    Statement(RECEIPTS, "scope 21", "| 21 | Pinned profile digest | none |"),
    Statement(RECEIPTS, "scope 22", "| 22 | Blinding value | none |"),
    Statement(RECEIPTS, "scope 23", "| 23 | One item supplied for a required field | framed `field`, `index: u64` |"),
    Statement(RECEIPTS, "blinding", "`authorize_profiled_v2` requires a 32-byte blinding value from the host"),
    Statement(RECEIPTS, "revocation order", "the signed revocations **in the order in which they were added**."),
    Statement(RECEIPTS, "anchor policy", "Verify the envelopes with the same anchor verification policy as at decision time."),
    # FR-017: the remaining documents.
    Statement(TRUST, "version 2 evaluators", "`authorize_v2`, `authorize_v2_with_revocations`, `authorize_v2_with_reason`, `authorize_profiled_v2` and `refuse_before_observations`, take no policy at all"),
    Statement(TRUST, "other profiled calls", "`authorize_profiled` and `decide_profiled`, which decide on grants with a [domain profile](../guides/embedding-facts.md), take no policy either. None of these calls establishes an owner binding or an evidence requirement."),
    Statement(SECURITY, "no command enforces", "An embedder can decide on a profiled grant with facts from its own source, and no shipped command enforces one"),
    Statement(SECURITY, "published sum", "a receipt publishes the amount of every summed field"),
    Statement(STATUS, "decision", "An embedder can decide on a profiled grant"),
    Statement(STATUS, "no command enforces", "No shipped command enforces a profiled grant."),
    Statement(RECORD, "rechecks", "## Rechecks with unmerged stories"),
    Statement(RECORD, "stale documents", "## Stale documents, left unchanged"),
]
STATEMENTS += [
    Statement(RECEIPTS, f"code {code}", f"| {code} | `{name}` | `{reason}` |")
    for code, name, reason in [
        (30, "ProfileContextRequired", "profile_context_required"),
        (31, "ProfileUndeclaredAction", "profile_undeclared_action"),
        (32, "ProfileUndeclaredResourceKind", "profile_undeclared_resource_kind"),
        (33, "ProfileIncompatibleActionResource", "profile_incompatible_action_resource"),
        (34, "ProfileResourceOutOfScope", "profile_resource_out_of_scope"),
        (35, "ProfileFactMissing", "profile_fact_missing"),
        (36, "ProfileDuplicateObservation", "profile_duplicate_observation"),
        (37, "ProfileFactUnverified", "profile_fact_unverified"),
        (38, "ProfileFactUnknown", "profile_fact_unknown"),
        (39, "ProfileFactProducer", "profile_fact_producer"),
        (40, "ProfileFactProfile", "profile_fact_profile"),
        (41, "ProfileFactResource", "profile_fact_resource"),
        (42, "ProfileFactValue", "profile_fact_value"),
        (43, "ProfileFactType", "profile_fact_type"),
        (44, "ProfileFactUnit", "profile_fact_unit"),
        (45, "ProfileFactFuture", "profile_fact_future"),
        (46, "ProfileFactStale", "profile_fact_stale"),
        (47, "ProfileFactConflict", "profile_fact_conflict"),
    ]
]

# Library files that HF-202 added or changed. The walkthrough example prints by design.
QUIET = [
    "crates/handfest-core/src/gate.rs",
    "crates/handfest-core/src/gate/evaluation.rs",
    "crates/handfest-core/src/gate/profiled.rs",
    "crates/handfest-core/src/gate_errors.rs",
    "crates/handfest-core/src/profile/decode.rs",
    "crates/handfest-core/src/profile/mod.rs",
    "crates/handfest-core/src/profile/observation.rs",
    "crates/handfest-core/src/profile/validation.rs",
    "crates/handfest-core/src/receipt/evidence.rs",
    "crates/handfest-core/src/receipt/mod.rs",
    "crates/handfest-core/src/receipt/reader.rs",
    "crates/handfest-pep/src/chain.rs",
    "crates/handfest-pep/src/facts.rs",
    "crates/handfest-pep/src/lib.rs",
]
MACRO = re.compile(r"\b(?:e?print(?:ln)?|dbg|log|trace|debug|info|warn|error|event)!\s*[(\[{]")


def flat(text: str) -> str:
    return " ".join(text.split())


def problems(root: Path) -> list[str]:
    """Names every missing statement and every macro below root."""
    found = []
    texts = {
        name: flat((root / name).read_text(encoding="utf-8"))
        for name in {statement.document for statement in STATEMENTS}
    }
    for statement in STATEMENTS:
        if flat(statement.text) not in texts[statement.document]:
            found.append(f"{statement.document}: missing: {statement.subject}")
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
    with tempfile.TemporaryDirectory(prefix="hf202-documents-") as made:
        copy = Path(made)
        for name in {statement.document for statement in STATEMENTS} | set(QUIET):
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, copy / name)
        for statement in STATEMENTS:
            path = copy / statement.document
            whole = path.read_text(encoding="utf-8")
            path.write_text(flat(whole).replace(flat(statement.text), ""), encoding="utf-8")
            expected = f"{statement.document}: missing: {statement.subject}"
            if expected not in problems(copy):
                missed.append(expected)
            path.write_text(whole, encoding="utf-8")
        for name in QUIET:
            path = copy / name
            whole = path.read_text(encoding="utf-8")
            path.write_text(whole + 'fn noisy() { println!("value"); }\n', encoding="utf-8")
            if len(problems(copy)) != 1:
                missed.append(f"{name}: added macro")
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
        print(f"{len(STATEMENTS)} statements and {len(QUIET)} quiet files checked")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())

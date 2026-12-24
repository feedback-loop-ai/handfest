#!/usr/bin/env python3
"""Require the statements that HF-203 promises, and that none it made false comes back.

Each statement of FR-011, FR-016 and FR-017 must occur in its document, whatever the line breaks. No
sentence that the resource gate made false may stand in its document or source comment, and no library
file that HF-203 added or changed may hold a print or log macro. --self-test removes each statement,
restores each false sentence and adds each macro, one at a time in a temporary copy, and requires a
failure for each.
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
GUIDE = "docs/guides/embedding-facts.md"
INDEX = "docs/guides/README.md"
PROFILES = "docs/guides/domain-profiles.md"
RECEIPTS = "docs/reference/decision-receipts.md"
TRUST = "docs/reference/trust-policy.md"
SECURITY = "docs/security-model.md"
STATUS = "docs/status.md"
RECORD = "docs/reference/resource-gate-delivery.md"
CORE = "crates/handfest-core/src"
LEDGER = "crates/handfest-ledger/src"
PEP = "crates/handfest-pep/src"


class Statement(NamedTuple):
    document: str
    subject: str
    text: str


REQUIRED = [
    # The use and its order.
    Statement(GUIDE, "decision call alone", "**The decision call alone enforces nothing.**"),
    Statement(GUIDE, "way to enforce", "**Enforcement goes through the resource gate.** `ResourceGate` decides before your server opens the resource, records and charges the decision, and only then runs your use of it."),
    Statement(GUIDE, "shipped commands refuse", "The [shipped commands still refuse profiled grants](#1-is-this-a-supported-use) and record that with code 30."),
    Statement(GUIDE, "order: judge first", "The caller's tenant, the grants, the clock, the proofs, the actor's key, revocations, the request, the definition's vocabulary, the signed `ALLOW` and `ON` terms of every grant, and the trust policy, in this order. The first that fails is recorded, and **the resource is not opened**"),
    Statement(GUIDE, "order: observe", "The view is asked once for the fields the grants need"),
    Statement(GUIDE, "order: commit", "One ledger transaction authenticates the stored revocations, reads usage and your clock, judges everything again from the start with the observations, records the receipt and applies its charges"),
    Statement(GUIDE, "order: use", "Your second function runs once, **only after a permit is known to be committed**"),
    Statement(GUIDE, "order: release", "The view is dropped, whatever the outcome"),
    Statement(GUIDE, "order: no ledger lock", "The gate holds no ledger lock while your code opens, observes or uses the resource."),
    Statement(GUIDE, "terms before the source", "The resource gate judges them first."),
    # FR-011: the server's duties.
    Statement(GUIDE, "duties: unchecked", "The gate cannot check any of these."),
    Statement(GUIDE, "duties: one chain", "**Give one chain for each call.** The gate judges exactly that chain and never chooses among several."),
    Statement(GUIDE, "duty: still view", "**Hold the resource still.** Open a view that makes a change impossible, by holding a lock, or irrelevant, by reading and using one immutable version."),
    Statement(GUIDE, "duty: conditional write", "A change to the resource needs that lock, or a write that takes effect only on the version you observed. If the condition fails, the use has failed."),
    Statement(GUIDE, "duty: verified chain", "**Give the gate a verified chain only.**"),
    Statement(GUIDE, "duty: authenticator", "**Attach the authenticator of stored revocations** to the ledger handle."),
    Statement(GUIDE, "duty: witness", "**Write a witnessed ledger through its witness.**"),
    Statement(GUIDE, "duty: tenant lookup", "**Look the resource up within the caller's tenant,** under one stable form of its ID."),
    Statement(GUIDE, "duty: observe the view", "**Observe from the view alone.**"),
    Statement(GUIDE, "duty: bounded waits", "**Bound every wait** in opening, observing and using."),
    Statement(GUIDE, "duty: wait inside the transaction", "Your clock, the revocation authenticator and, on a witnessed ledger, the witness run inside it while you hold the view. Each must finish within a bounded time and must never wait, on its own thread or through another, for a view, a lock on a resource or this ledger through any handle."),
    Statement(GUIDE, "duty: exact use", "Perform the action of the permit on the resource of the permit, and return only what that action covers."),
    Statement(GUIDE, "duty: own authentication", "**Take the actor's key and the tenant from your own authentication,** through a mapping that you control, and never from the request."),
    Statement(GUIDE, "duty: blinding", "**Draw a fresh blinding value for each call.**"),
    Statement(GUIDE, "duty: one ledger", "**Keep one ledger for all writers of a grant.**"),
    Statement(GUIDE, "duty: other paths", "**Control every other path to the resource.**"),
    Statement(GUIDE, "duty: implemented definition", "**Register only a definition whose meanings your code implements.**"),
    # Outcomes, ledgers and what stays unproved.
    Statement(GUIDE, "outcome: refusal", "It names every grant you gave, or none for an unverified envelope"),
    Statement(GUIDE, "outcome: failed use", "**There is no refund**"),
    Statement(GUIDE, "outcome: panic in the use", "| Your use panics | The permit |"),
    Statement(GUIDE, "outcome: panic before", "| Opening or observing panics | Nothing | Nothing | Did not run |"),
    Statement(GUIDE, "outcome: no view", "| `ViewUnavailable` | A denial with the reason `resource_unavailable`, or an earlier one that arose in between | Nothing | Did not run |"),
    Statement(GUIDE, "source fails", "**Grants that need no field are decided as if the source had answered.**"),
    Statement(GUIDE, "open within the tenant", "store.lock(tenant, &operation.resource_id).ok_or(ViewUnavailable)"),
    Statement(GUIDE, "outcome: no facts", "| `FactsUnavailable`, and the grants need a field | A denial: each needed field is unknown, or an earlier reason that arose in between | Nothing | Did not run |"),
    Statement(GUIDE, "outcome: no facts needed", "| `FactsUnavailable`, and the grants need no field | The decision, as if the source had answered. **It can be a permit** | As the receipt says | Runs once after a permit |"),
    Statement(GUIDE, "need of a field", "Grants need a field when one of them has a condition on a field other than `context.time`, or a limit on a sum."),
    Statement(GUIDE, "outcome: ledger error", "An error during or after a commit does not say that nothing was recorded"),
    Statement(GUIDE, "ledger: shared", "A revocation that `handfest revoke` records refuses the next call, and `handfest audit` verifies the gate's receipts and charges."),
    Statement(GUIDE, "ledger: witnessed", "A permit of the gate is checkpointed under the same policy as every other permit."),
    Statement(GUIDE, "ledger: version 1", "**Version 1.** Such a ledger does not open. Run `handfest transition-ledger` first."),
    Statement(GUIDE, "unproved: view", "that the view held the resource still,"),
    Statement(GUIDE, "unproved: use", "that your server used only the resource and the action of the permit,"),
    Statement(GUIDE, "unproved: paths", "that no other path reached the resource,"),
    Statement(GUIDE, "unproved: effect", "that a use took effect, or took effect only once,"),
    Statement(GUIDE, "unproved: caller", "that your authentication named the right caller."),
    Statement(GUIDE, "replay of the gate", "A decision of the resource gate needs the further inputs that the same section lists."),
    Statement(INDEX, "link to the gate", "[Enforce on your own resource](embedding-facts.md#9-enforce-on-your-own-resource)"),
    # The trust policy.
    Statement(TRUST, "scope of the promise", "In the shipped programs, and wherever `TrustBinding::authorize` rules, a request that the grants refuse stays refused, for the same reason and with the same receipt."),
    Statement(TRUST, "scope of the order", "This is the order of `TrustBinding::authorize` and of the shipped programs. The resource gate has [its own](#profiled-grants-in-your-own-server)."),
    Statement(TRUST, "meaning of a rule", "On a profiled grant these are the names of the one definition that the gate holds, with the meanings it gives them."),
    Statement(TRUST, "time of the policy", "After the signed `ALLOW` and `ON` terms, and **before the resource is opened, any fact is observed and any condition or limit is judged**."),
    Statement(TRUST, "tenant", "A caller whose authenticated tenant differs is refused with `tenant_mismatch` before the grants are looked at."),
    Statement(TRUST, "only refuses", "A policy still never permits what the grants refuse."),
    # Receipts.
    Statement(RECEIPTS, "writers", "Only the ledger methods of the [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource) and of the [list gate](../guides/embedding-facts.md#10-list-and-search-your-own-resources) record one of a profile-aware decision."),
    Statement(RECEIPTS, "producers", "the resource functions (`gate::screen_resource`, `gate::authorize_resource`, `gate::refuse_unavailable_resource`, `gate::refuse_unverified_resource`)"),
    Statement(RECEIPTS, "named grants", "Every refusal of a verified chain names each grant that was given, in that order. An unverified envelope names none."),
    Statement(RECEIPTS, "codes before the facts", "The resource gate also gives 14 and 15 before any observation."),
    Statement(RECEIPTS, "code 29", "after a permit of the grants, or, in the resource gate, after the signed `ALLOW` and `ON` terms and before any observation."),
    Statement(RECEIPTS, "digest of code 29", "One of the resource gate covers only the checks before the observations, and so do its denials with the codes 14 and 15."),
    Statement(RECEIPTS, "scopes", "The resource functions add them too, with scope 23 only once an observation is judged."),
    Statement(RECEIPTS, "code 30", "`handfest check --chain` and the `evaluate_and_record` calls of the ledger record code 30"),
    Statement(RECEIPTS, "write path", "**HF-203:** The ledger write path of the resource gate, in the same tables."),
    Statement(RECEIPTS, "replay inputs", "also needs the exact bytes of the trust policy, the tenant for which the policy was bound, and the tenant of the caller."),
    Statement(RECEIPTS, "replay function", "| A permit, or a refusal by any check before or after the observations | `authorize_resource` |"),
    Statement(RECEIPTS, "replay without evidence", "A refusal of the gate with code 1 carries no evidence digest, and `build_denial_receipt_v2` builds the same receipt."),
    # The remaining documents.
    Statement(PROFILES, "gate row", "| `ResourceGate` (Rust, `handfest-pep`) | Enforces a profiled grant on a resource that your server owns"),
    Statement(PROFILES, "old chain", "No shipped command enforces a profiled chain (see [section 1](#1-where-profiles-work)). The resource gate does, in a server that embeds it. Keep the old chain in service for `check` and the shipped enforcement points, and revoke it only when they no longer need it."),
    Statement(SECURITY, "gate", "runs the server's use only after a permit is known to be committed. A failed use keeps its charge."),
    Statement(SECURITY, "trusted server", "that the chain it is given was verified, that the view holds the resource still, that the server does exactly what was decided, that its authentication names the right caller, and that no other path reaches the resource. None of this is checked."),
    Statement(SECURITY, "no shipped use", "No shipped enforcement point uses the gate."),
    Statement(STATUS, "decision call", "`decide_profiled` alone enforces nothing."),
    Statement(STATUS, "gate", "| Enforcement of profiled grants on a server's own resource (HF-203) | **Working today (library only)** |"),
    Statement(ARCHITECTURE, "policy order", "Here the trust policy is asked after the signed `ALLOW` and `ON` terms of every grant and before any observation, condition or limit."),
    Statement(ARCHITECTURE, "existing write path", "Each decision of the `evaluate_and_record` calls runs in one exclusive SQLite transaction."),
    Statement(ARCHITECTURE, "gate write path", "A screening transaction judges with `screen_resource()` and appends only a refusal."),
    Statement(ARCHITECTURE, "gate commit", "judges from the start with `authorize_resource()`, appends the receipt with its reason and applies its charges, all or nothing."),
    Statement(ARCHITECTURE, "gate witness", "every appended row runs the check against the checkpoints first, and a permit is checkpointed under the same policy as any other."),
    Statement(ARCHITECTURE, "no shipped use", "**No shipped enforcement point uses it:**"),
    Statement(ARCHITECTURE, "names", "For embedding servers `FactProvider`, `decide_profiled` and `ResourceGate`"),
    # The delivery record.
    Statement(RECORD, "unproved", "## What stays unproved"),
    Statement(RECORD, "rechecks", "## Rechecks with unmerged stories"),
    Statement(RECORD, "stale documents", "## Stale documents, left unchanged"),
]
REQUIRED += [
    Statement(RECORD, f"recheck {story}", f"| {story} |")
    for story in ["HF-907", "HF-904", "HF-205", "HF-212", "HF-911", "HF-103"]
]

# Sentences of the planning base that the resource gate makes false, and one that a review found false.
FALSE = [
    Statement(f"{CORE}/receipt/mod.rs", "code 29 on a permit", "which a trust policy gives to its permit"),
    Statement(f"{CORE}/trust.rs", "trust cause", "refused a request that the grant chain permits"),
    Statement(f"{CORE}/gate/profiled.rs", "only permit", "Only [`authorize_profiled_v2`] permits."),
    Statement(f"{LEDGER}/write.rs", "one transaction", "The one evaluation transaction"),
    Statement(f"{LEDGER}/sqlite_trust.rs", "one transaction", "in its one evaluation transaction"),
    Statement(f"{PEP}/facts.rs", "terms after the source", "the signed grant terms are judged only after it"),
    Statement(f"{PEP}/chain.rs", "no definitions", "Enforcement points have no trusted profile definitions"),
    Statement(f"{PEP}/lib.rs", "single kernel", "a single audited enforcement kernel"),
    Statement(RECEIPTS, "no writer", "No writer records one of a profile-aware decision."),
    Statement(RECEIPTS, "code 29 after a permit", "after the gate itself has permitted the request"),
    Statement(RECEIPTS, "code 30 of every call", "and the evaluation calls of the ledger record code 30"),
    Statement(RECEIPTS, "digest of code 29", "A `TrustPolicy` denial carries the digest of the complete gate evaluation"),
    Statement(RECEIPTS, "producers end", "(`gate::refuse_before_observations`), the trust policy rule"),
    Statement(RECEIPTS, "scopes of one function", "`authorize_profiled_v2` adds scopes 21 to 23. Everything else"),
    Statement(RECEIPTS, "one replay function", "to reproduce a receipt byte for byte with `authorize_profiled_v2`"),
    Statement(PROFILES, "not enforceable", "Profiled chains cannot be enforced yet"),
    Statement(PROFILES, "whole ledger refuses", "`handfest-http`, `handfest-ledger` | Refuse"),
    Statement(TRUST, "same reason everywhere", "A request that the grants refuse stays refused, for the same reason and with the same receipt."),
    Statement(TRUST, "one order", "## Order of refusals 1. The existing checks run first"),
    Statement(STATUS, "enforces nothing", "and enforce nothing"),
    Statement(GUIDE, "every failed source refuses", "| `FactsUnavailable` | A denial"),
    Statement(GUIDE, "not supported", "**Enforcing a profiled grant is not supported yet.**"),
    Statement(GUIDE, "one replay", "They reproduce the receipt byte for byte"),
    Statement(GUIDE, "one replay function", "or wants to replay a decision, call `authorize_profiled_v2`"),
    Statement(GUIDE, "terms after the facts", "The signed `ALLOW` and `ON` terms are judged after the observations"),
    Statement(ARCHITECTURE, "one write path", "Each decision runs in one exclusive SQLite transaction."),
    Statement(ARCHITECTURE, "kernel alone", "kernel shared by all three PEPs:"),
]

# Library files that HF-203 added or changed. The example prints by design.
QUIET = [
    f"{CORE}/gate.rs",
    f"{CORE}/gate/evaluation.rs",
    f"{CORE}/gate/evaluation/scope.rs",
    f"{CORE}/gate/profiled.rs",
    f"{CORE}/gate/resource.rs",
    f"{CORE}/receipt/mod.rs",
    f"{CORE}/trust.rs",
    f"{LEDGER}/anchored.rs",
    f"{LEDGER}/anchored_resource.rs",
    f"{LEDGER}/lib.rs",
    f"{LEDGER}/resource.rs",
    f"{LEDGER}/sqlite_trust.rs",
    f"{LEDGER}/write.rs",
    f"{LEDGER}/write_resource.rs",
    f"{PEP}/chain.rs",
    f"{PEP}/facts.rs",
    f"{PEP}/lib.rs",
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
    with tempfile.TemporaryDirectory(prefix="hf203-documents-") as made:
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
            whole = flat((copy / name).read_text(encoding="utf-8"))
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

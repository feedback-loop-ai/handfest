#!/usr/bin/env python3
"""Replays the twelve HF-108 compatibility steps through `handfest check`.

Usage: hf108-compat-capture.py <handfest binary> [extra check arguments...]

Uses the public v1 grant fixture and one disposable ledger. Prints one JSON line per step with the
verdict, reason, receipt hash and stored calls, after a fresh `handfest audit`. No key, approval or
upstream action is used.

The capture in crates/handfest-cli/tests/trust_compat_tests.rs holds the v1 hashes of the parent's
program and must not be replaced. A program that records v2 receipts, as every one since HF-110
does, is refused before any line is printed.
"""
import hashlib
import json
import pathlib
import sqlite3
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
GRANT = ROOT / "crates/handfest-anchors/tests/fixtures/hf107-v1-grant.json"
DIGEST = "d48b9c4f5dfdc39c842912084166e6d070241d9a4108498d248f5cb97768a7a4"
AGENT = "ed25519:fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565"
ISSUER = "ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc"
START, LAST = "2026-11-24T17:00:00Z", "2026-11-25T00:59:59Z"
DEFAULT = {
    "actor": AGENT,
    "action": "git.pr.merge",
    "kind": "repo",
    "resource": "feedback-loop-ai/test-fixture",
    "facts": {"resource.author": "valentin"},
    "now": START,
}
STEPS = [
    {"now": "2026-11-24T16:59:59Z"},
    {"actor": ISSUER},
    {"action": "git.pr.close"},
    {"kind": "directory"},
    {"resource": "other/test-fixture"},
    {"facts": {}},
    {"facts": {"resource.author": "other"}},
    {},
    {"resource": "other/test-fixture"},
    {"now": LAST},
    {"now": LAST},
    {"now": "2026-11-25T01:00:00Z"},
]


def run(argv):
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8")


def calls_used(ledger):
    conn = sqlite3.connect(f"file:{ledger}?mode=ro", uri=True)
    try:
        return conn.execute("SELECT COALESCE(SUM(calls), 0) FROM quota_calls").fetchone()[0]
    finally:
        conn.close()


def records_v2(ledger):
    conn = sqlite3.connect(f"file:{ledger}?mode=ro", uri=True)
    try:
        table = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'receipts_v2'"
        return conn.execute(table).fetchone() is not None
    finally:
        conn.close()


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    binary, extra = str(pathlib.Path(sys.argv[1]).resolve()), sys.argv[2:]
    digest = hashlib.sha256(GRANT.read_bytes()).hexdigest()
    if digest != DIGEST:
        raise SystemExit(f"grant fixture digest changed: {digest}")
    with tempfile.TemporaryDirectory() as tmp:
        ledger = pathlib.Path(tmp) / "compat.sqlite"
        for number, change in enumerate(STEPS, 1):
            step = {**DEFAULT, **change}
            result = run([
                binary, "check", "--ledger", str(ledger), "--chain", str(GRANT),
                "--actor-key", step["actor"], "--action", step["action"],
                "--resource-kind", step["kind"], "--resource-id", step["resource"],
                "--facts", json.dumps(step["facts"]), "--now", step["now"], *extra,
            ])
            if number == 1 and ledger.exists() and records_v2(ledger):
                raise SystemExit("this program records v2 receipts; the capture holds the parent's "
                                 "v1 hashes and must not be replaced")
            if not result.stdout:
                raise SystemExit(f"step {number}: no decision: {result.stderr.strip()}")
            decision = json.loads(result.stdout)
            audit = run([binary, "audit", "--ledger", str(ledger)])
            if audit.returncode or json.loads(audit.stdout)["verified_receipts"] != number:
                raise SystemExit(f"step {number}: audit failed: {audit.stdout}{audit.stderr}")
            if (result.returncode == 0) != (decision["verdict"] == "permit"):
                raise SystemExit(f"step {number}: exit {result.returncode} for {decision}")
            print(json.dumps({"step": number, **decision, "calls": calls_used(ledger)},
                             ensure_ascii=False))


if __name__ == "__main__":
    main()

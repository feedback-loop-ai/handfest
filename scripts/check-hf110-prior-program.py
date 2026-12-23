#!/usr/bin/env python3
"""Runs programs built from earlier revisions on version 2 ledgers and requires that they are
refused without changing a decision, a revocation, a counter or the schema.

Every worktree, target directory, key and ledger is made in one temporary directory under
target/ and removed at the end. Each revision is built from its own lock and toolchain files."""

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
NOW = "2026-11-24T18:00:00Z"
RACE_TRIALS = 6
RACE_WRITERS = 4

# The program directories whose source holds the trust module: their decision programs require an
# explicit policy or the unpinned option.
CHOOSING = set()

UPSTREAM = """
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("method") == "tools/call":
        with open(sys.argv[1], "a") as calls:
            calls.write("call\\n")
    if "id" in message:
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {"ok": True}}), flush=True)
"""


def require(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")


def run(args, **options):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, **options)


def done(args):
    result = run(args)
    require(result.returncode == 0, f"{args}: {result.stdout}{result.stderr}")
    return result.stdout.strip()


def build(revision, work):
    """Builds one revision, or this checkout for None, and returns its program directory."""
    if revision is None:
        source, target = ROOT, work / "current-target"
    else:
        source, target = work / revision, work / f"{revision}-target"
        source.mkdir()
        archive = subprocess.Popen(["git", "archive", revision], cwd=ROOT, stdout=subprocess.PIPE)
        subprocess.run(["tar", "-x", "-C", source], stdin=archive.stdout, check=True)
        require(archive.wait() == 0, f"git archive {revision}")
    args = ["cargo", "build", "--locked", "--offline", "--bin", "handfest"]
    if (source / "crates/handfest-mcp").is_dir():
        args += ["--bin", "handfest-mcp"]
    environment = {**os.environ, "CARGO_TARGET_DIR": str(target)}
    environment.pop("RUSTUP_TOOLCHAIN", None)
    result = run(args, cwd=source, env=environment)
    require(result.returncode == 0, f"build of {revision or 'this checkout'}:\n{result.stderr}")
    if (source / "crates/handfest-pep/src/trust.rs").is_file():
        CHOOSING.add(target / "debug")
    return target / "debug"


def unpinned(programs):
    return ["--unpinned"] if programs in CHOOSING else []


class Site:
    """One directory with a key, a signed mandate and a ledger."""

    def __init__(self, parent, current):
        self.dir = Path(tempfile.mkdtemp(dir=parent))
        self.ledger = self.dir / "ledger" / "ledger.sqlite"
        self.ledger.parent.mkdir()
        self.current = current / "handfest"
        self.key = self.dir / "key.json"
        self.chain = self.dir / "root.signed.json"
        self.key_id = done([self.current, "keygen", "--out", self.key])
        words = self.dir / "root.hf"
        words.write_text(
            f'HANDFEST v1\nFROM human "alice" (key: {self.key_id})\n'
            f'TO agent "bot" (key: {self.key_id})\nDELEGATION max 0 hops\n'
            'ALLOW git.pr.merge\nON repo "org/*"\nLIMIT 1000 calls\n'
        )
        done([self.current, "sign", "--mandate", words, "--key", self.key, "--out", self.chain]
             + ["--valid-from", "2026-11-24T00:00:00Z", "--valid-until", "2026-11-26T00:00:00Z"])

    def check(self, program, *extra):
        extra = (*unpinned(program.parent), *extra)
        return self.check_as_given(program, *extra)

    def check_as_given(self, program, *extra):
        return [program, "check", "--ledger", self.ledger, "--chain", self.chain,
                "--actor-key", self.key_id, "--action", "git.pr.merge", "--resource-kind", "repo",
                "--resource-id", "org/app", "--now", NOW, *extra]

    def audit(self, program):
        return [program, "audit", "--ledger", self.ledger]

    def revoke(self, program):
        return [program, "revoke", "--ledger", self.ledger, "--key", self.key, "--target-mandate",
                "sha256:" + "5" * 64, "--by-name", "alice", "--effective", NOW]

    def transition(self):
        return run([self.current, "transition-ledger", "--ledger", self.ledger])

    def digests(self):
        """The name and digest of every file in the ledger's directory."""
        files = sorted(self.ledger.parent.iterdir())
        return {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in files}

    def contents(self):
        """Every row and schema object, read from a copy so that nothing here touches the file."""
        with tempfile.TemporaryDirectory(dir=self.dir) as copy:
            shutil.copytree(self.ledger.parent, copy, dirs_exist_ok=True)
            opened = sqlite3.connect(Path(copy) / self.ledger.name)
            schema = opened.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall()
            tables = [row[1] for row in schema if row[0] == "table"]
            rows = {t: opened.execute(f'SELECT * FROM "{t}" ORDER BY 1, 2').fetchall()
                    if len(opened.execute(f'PRAGMA table_info("{t}")').fetchall()) > 1
                    else opened.execute(f'SELECT * FROM "{t}"').fetchall() for t in tables}
            opened.close()
            return schema, rows

    def journal_header(self):
        return self.ledger.read_bytes()[18:20].hex()

    def prepare(self, kind, old):
        """A ledger that this checkout created, or one of `old` that was transitioned."""
        if kind == "transitioned":
            done(self.check(old / "handfest"))
            refusal = self.refuse_by_policy(old / "handfest") if old in CHOOSING else None
            done(self.revoke(old / "handfest"))
            result = self.transition()
            require(result.returncode == 0, f"transition: {result.stderr}")
            if refusal:
                require(self.last_v1_receipt("receipts_v1") == refusal,
                        "the transition changed the policy refusal")
                done(self.audit(self.current))
                print(f"  policy refusal kept as v1 row {refusal[0]}")
        else:
            done(self.check(self.current))
            done(self.revoke(self.current))

    def refuse_by_policy(self, program):
        """Records one refusal by a trust policy on a v1 ledger and returns its row."""
        policy = self.dir / "trust.json"
        policy.write_text(json.dumps({
            "schema": "handfest.trust-policy/v1", "tenancy": "single",
            "rules": [{"resource_kind": "repo", "resource_pattern": "org/*",
                       "actions": ["git.pr.merge"], "owners": ["ed25519:" + "7" * 64],
                       "require": []}]}))
        result = run(self.check_as_given(program, "--trust-policy", policy))
        reason = json.loads(result.stdout or "{}").get("reason", "")
        require(result.returncode == 1 and reason.startswith("trust-policy sha256:"),
                f"policy refusal: {result.stdout}{result.stderr}")
        row = self.last_v1_receipt("receipts")
        require(reason in row, f"the refusal is not the last v1 row: {row}")
        return row

    def last_v1_receipt(self, table):
        opened = sqlite3.connect(f"file:{self.ledger}?mode=ro", uri=True)
        try:
            return opened.execute(f"SELECT * FROM {table} ORDER BY seq DESC LIMIT 1").fetchone()
        finally:
            opened.close()

    def verify_next(self, expected_permits):
        """A current writer records the next decision and the audit gives the exact totals."""
        done(self.check(self.current))
        report = json.loads(done(self.audit(self.current)))
        stored = [call["stored"] for call in report["coverage"]["calls"]]
        require(stored == [expected_permits], f"call totals {stored}, not {expected_permits}")


def refused(args, label):
    result = run(args)
    require(result.returncode != 0, f"{label} was accepted: {result.stdout}")
    require('"permit"' not in result.stdout, f"{label} permitted: {result.stdout}")
    reason = (result.stderr.strip() or result.stdout.strip()).splitlines()[-1]
    print(f"  {label}: exit {result.returncode}: {reason[:150]}")


class OldProxy:
    """An MCP proxy of an earlier revision with a stub upstream."""

    def __init__(self, site, programs):
        policy = site.dir / "policy.json"
        policy.write_text(json.dumps({"tools": {"merge_pr": {
            "action": "git.pr.merge", "resource_kind": "repo", "resource_id_arg": "repo"}}}))
        self.args = [programs / "handfest-mcp", *unpinned(programs), "--chain", site.chain, "--ledger", site.ledger,
                     "--actor-key", site.key_id, "--policy-map", policy, "--now", NOW,
                     "--", sys.executable, "-Ic", UPSTREAM, site.dir / "calls"]
        self.calls = site.dir / "calls"
        self.errors = site.dir / "proxy-errors"
        self.process = None
        self.last_id = 0

    def start(self):
        self.process = subprocess.Popen([str(a) for a in self.args], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=self.errors.open("w"), text=True)
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "check", "version": "1"}})
        self.send({"method": "notifications/initialized"})

    def send(self, message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def request(self, method, params):
        self.last_id += 1
        self.send({"id": self.last_id, "method": method, "params": params})
        return json.loads(self.process.stdout.readline() or "{}")

    def merge(self):
        return self.request("tools/call", {"name": "merge_pr", "arguments": {"repo": "org/app"}})

    def forwarded(self):
        return len(self.calls.read_text().splitlines())

    def stop(self):
        self.process.stdin.close()
        return self.process.wait(timeout=30)


def check_rollback_program(name, old, current, work):
    """A rollback-journal program is refused and changes no byte."""
    for kind in ("transitioned", "new"):
        print(f"{name}, {kind} ledger")
        site = Site(work, current)
        site.prepare(kind, old)
        before = site.digests()
        for label, args in (
            ("check --require-existing-ledger",
             site.check(old / "handfest", "--require-existing-ledger")),
            ("check", site.check(old / "handfest")),
            ("revoke", site.revoke(old / "handfest")),
            ("audit", site.audit(old / "handfest")),
            ("handfest-mcp startup", OldProxy(site, old).args),
        ):
            refused(args, label)
            require(site.digests() == before, f"{label} changed a file")
        site.verify_next(2)

    print(f"{name}, handfest-mcp started before the transition")
    site = Site(work, current)
    proxy = OldProxy(site, old)
    proxy.start()
    require("result" in proxy.merge(), "the old proxy permits on its v1 ledger")
    result = site.transition()
    require(result.returncode == 0, f"transition beside an idle proxy: {result.stderr}")
    before = site.digests()
    reply = proxy.merge()
    require("result" not in reply, f"the running proxy was accepted: {reply}")
    status = proxy.stop()
    require(proxy.forwarded() == 1, "the running proxy forwarded a call after the transition")
    require(site.digests() == before, "the running proxy changed a file")
    # An empty reply is the end of a proxy that gave up on its ledger.
    reason = json.dumps(reply["error"]) if reply else proxy.errors.read_text().strip()
    require(bool(reply) or status != 0, "the proxy ended without an error")
    print(f"  running handfest-mcp: exit {status}: {reason[:400]}")
    site.verify_next(2)


def check_wal_program(name, old, rollback, current, work):
    """The write-ahead-log program may change header fields only, and later programs still stop."""
    source = next(iter(rollback.values()))
    for kind in ("transitioned", "new"):
        for next_name, next_old in rollback.items():
            print(f"{name}, {kind} ledger, then {next_name}")
            site = Site(work, current)
            site.prepare(kind, source)
            before = site.contents()
            print(f"  journal header before: {site.journal_header()}")
            for label, args in (("check", site.check(old / "handfest")),
                                ("audit", site.audit(old / "handfest"))):
                refused(args, label)
                require(site.contents() == before, f"{label} changed a row or the schema")
                print(f"  journal header after {label}: {site.journal_header()}")
            for label, args in (
                ("check --require-existing-ledger",
                 site.check(next_old / "handfest", "--require-existing-ledger")),
                ("check", site.check(next_old / "handfest")),
                ("audit", site.audit(next_old / "handfest")),
            ):
                refused(args, f"{next_name} {label}")
                require(site.contents() == before, f"{next_name} {label} changed a row")
                print(f"  journal header after {next_name} {label}: {site.journal_header()}")
            site.verify_next(2)


def race(name, old, current, work):
    """Old writers race the transition: each accepted one is in the ledger exactly once."""
    transitions = accepted = 0
    for trial in range(RACE_TRIALS):
        site = Site(work, current)
        done(site.check(old / "handfest"))
        writers = []
        for at in range(RACE_WRITERS):
            writers.append(subprocess.Popen([str(a) for a in site.check(old / "handfest")],
                                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                            text=True))
            if at == trial % RACE_WRITERS:
                racing = subprocess.Popen([str(site.current), "transition-ledger", "--ledger",
                                           str(site.ledger)], stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True)
            time.sleep(0.001 * trial)
        permits = 1 + sum('"permit"' in w.communicate()[0] for w in writers)
        _, failure = racing.communicate()
        if racing.returncode == 0:
            transitions += 1
        else:
            code = json.loads(failure)["code"]
            require(code == "storage_error", f"racing transition: {failure}")
            print(f"  trial {trial}: the transition stopped with {code}")
            result = site.transition()
            require(result.returncode == 0, f"later transition: {result.stderr}")
        report = json.loads(done(site.audit(site.current)))
        require(report["verified_receipts"] == permits,
                f"{report['verified_receipts']} receipts for {permits} permits")
        before = site.digests()
        require(run(site.check(old / "handfest")).returncode != 0, "a late old writer")
        require(site.digests() == before, "a late old writer changed a file")
        accepted += permits - 1
        site.verify_next(permits + 1)
    print(f"{name}, race: {RACE_TRIALS} trials, {transitions} racing transitions done, "
          f"{accepted} of {RACE_TRIALS * RACE_WRITERS} racing old writers accepted, all counted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior", action="append", required=True, metavar="REVISION",
                        help="a revision whose programs keep a rollback journal")
    parser.add_argument("--wal-prior", required=True, metavar="REVISION",
                        help="a revision whose program opens a write-ahead log")
    options = parser.parse_args()
    (ROOT / "target").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="hf110-prior.", dir=ROOT / "target"))
    try:
        revisions = [None, *options.prior, options.wal_prior]
        with concurrent.futures.ThreadPoolExecutor() as pool:
            current, *built = pool.map(lambda revision: build(revision, work), revisions)
        rollback = dict(zip((r[:9] for r in options.prior), built))
        for name, old in rollback.items():
            check_rollback_program(name, old, current, work)
            race(name, old, current, work)
        check_wal_program(options.wal_prior[:9], built[-1], rollback, current, work)
    finally:
        shutil.rmtree(work)
    print("every earlier program was refused and changed no decision, revocation or counter")


if __name__ == "__main__":
    main()

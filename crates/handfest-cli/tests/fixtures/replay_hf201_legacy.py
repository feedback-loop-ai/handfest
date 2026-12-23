#!/usr/bin/env python3
"""Replays unprofiled grants on two independently built `handfest` binaries (HF-201, SC-005).

Both build records are checked before any binary runs and again before every series. The replay
then drives `fmt`, `sign`, `verify`, `check`, `revoke` and `audit` on identical inputs, reads the
ledgers through separate read-only connections and requires equal behaviour on both revisions.
Uses the standard library only. Keys are fixed, public and disposable.
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

# The only revisions a candidate may be compared with.
BASES = {
    "fb754e0f003d5d3eb3245dfddefac0175f2a6125": "compatibility baseline HF-905",
    "dbc2824a124df42f990b80e2edd42c78339e1576": "delivery base main",
}
RECORD_FIELDS = {"role", "device", "inode", "mode", "checkout", "head", "path", "sha256"}
KEYS = {
    "issuer": ("11", "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"),
    "dispatch": ("22", "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"),
    "agent": ("33", "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"),
}
DAY = "2026-11-26T"
CHAIN_WINDOW = ("10:00:00", "20:00:00")
PERMIT_AT = "10:59:59"
ONSET = "11:00:00"
# family -> (windows of proofs A and B, decision times after the permit)
FAMILIES = {
    "distinct-cutoffs": ((("11:00:00", "12:00:00"), ("13:00:00", "14:00:00")),
                         (ONSET, "12:30:00", "13:00:00", "14:30:00")),
    "equal-starts": ((("11:00:00", "18:00:00"), ("11:00:00", "19:00:00")),
                     (ONSET, "12:30:00", "19:30:00")),
    "unequal-starts": ((("10:00:00", "18:00:00"), ("10:30:00", "19:00:00")),
                       (ONSET, "12:30:00", "19:30:00")),
}
CALL_ROWS = "SELECT mandate_id, calls FROM quota_calls ORDER BY mandate_id"
SUM_ROWS = ("SELECT mandate_id, unit, field, total FROM quota_sums "
            "ORDER BY mandate_id, unit, field")
RECEIPT_ROWS = ("SELECT seq, prev_receipt_hash, receipt_hash, chain_ids_json, actor_key, action, "
                "resource_kind, resource_id, timestamp, verdict, deny_reason FROM receipts "
                "ORDER BY seq")


class Refused(SystemExit):
    """The inputs or the evidence do not support the comparison."""

    def __init__(self, reason):
        super().__init__(f"replay refused: {reason}")


def require(value, reason):
    if not value:
        raise Refused(reason)


def at(clock):
    return f"{DAY}{clock}Z"


def key_id(name):
    return f"ed25519:{KEYS[name][1]}"


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def git(root, *args):
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    require(done.returncode == 0, f"git {args[0]} failed in a recorded checkout")
    return done.stdout.strip()


def full_revision(value):
    return len(value) == 40 and all(char in "0123456789abcdef" for char in value)


class Build:
    """One binary with the record written when it was built."""

    def __init__(self, role, binary, revision, record):
        self.role = role
        self.binary = Path(binary)
        self.revision = revision
        self.record_path = Path(record).resolve()
        self.record = {}

    def check(self):
        role, record = self.role, json.loads(self.record_path.read_text(encoding="utf-8"))
        require(set(record) == RECORD_FIELDS, f"{role} build record fields")
        require(record["role"] == role, f"{role} build record role")
        require(full_revision(self.revision), f"{role} revision is not a full commit ID")
        require(record["head"] == self.revision, f"{role} revision differs from its pin")
        checkout = Path(record["checkout"])
        require(checkout.is_absolute() and checkout.resolve() == checkout, f"{role} checkout path")
        require(git(checkout, "rev-parse", "--show-toplevel") == str(checkout),
                f"{role} checkout root")
        require(git(checkout, "rev-parse", "HEAD") == self.revision, f"{role} checkout revision")
        require(not git(checkout, "status", "--porcelain"), f"{role} checkout is not clean")
        path = Path(record["path"])
        require(str(self.binary) == str(path), f"{role} binary path differs from its record")
        require(path == self.record_path.parent / role / "debug" / "handfest",
                f"{role} binary is outside its own target directory")
        info = path.lstat()
        require(path.resolve() == path and stat.S_ISREG(info.st_mode), f"{role} binary file type")
        require(os.access(path, os.X_OK), f"{role} binary is not executable")
        require((info.st_dev, info.st_ino, info.st_mode)
                == (record["device"], record["inode"], record["mode"]),
                f"{role} binary identity differs from its record")
        found = hashlib.sha256(path.read_bytes()).hexdigest()
        require(found == record["sha256"], f"{role} binary digest differs from its record")
        self.record = record


def check_builds(base, candidate):
    """Checks both records before anything runs, and again before evidence is accepted."""
    require(base.revision in BASES, "base revision is not one of the two named bases")
    require(candidate.revision not in BASES, "candidate revision is a base")
    base.check()
    candidate.check()
    require(not base.binary.samefile(candidate.binary), "both roles share one binary")
    require(base.record["sha256"] != candidate.record["sha256"], "both binaries are identical")
    require(base.record["checkout"] != candidate.record["checkout"], "both roles share a checkout")


class Replay:
    def __init__(self, base, candidate, work):
        self.base, self.candidate = base, candidate
        self.builds = (("base", base), ("candidate", candidate))
        self.work = work
        self.rows = []

    def run(self, build, args, cwd):
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC", "HOME": str(cwd)}
        done = subprocess.run([str(build.binary), *args], cwd=cwd, env=env, capture_output=True)
        return done.returncode, done.stdout, done.stderr

    def baseline(self, args, cwd):
        code, out, err = self.run(self.base, args, cwd)
        require(code == 0 and not err, f"baseline fixture command {args[0]} failed")
        return out


def grants():
    """Canonical words of the fixture pair, with both quota types at both hops."""
    def text(parent, giver, taker, hops, on, limits):
        return (f"HANDFEST v1\n{parent}FROM {giver[0]} (key: {key_id(giver[1])})\n"
                f"TO {taker[0]} (key: {key_id(taker[1])})\nDELEGATION max {hops}\n"
                f"ALLOW mail.send\nON {on}\nWHERE message.size >= 0\n  AND message.size <= 64\n"
                f"LIMIT {limits[0]} calls\n  AND {limits[1]} USD sum(message.cost)\n")
    mira, desk = ('human "Mira"', "issuer"), ('org "Dispatch desk"', "dispatch")
    agent = ('agent "Mail agent"', "agent")
    one = 'mailbox "mailbox/dispatch"'
    root = text("", mira, desk, "1 hop", one + ', mailbox "mailbox/support"', (9, "90.0"))
    child = text(f"PARENT {digest(root)}\n", desk, agent, "0 hops", one, (8, "80.0"))
    return root, child


def write_fixtures(replay):
    """Signs every input once, on the baseline."""
    home = replay.work / "fixtures"
    home.mkdir(mode=0o700)
    for name, (seed, public) in KEYS.items():
        key = {"key_id": f"ed25519:{public}", "secret_key_hex": seed * 32}
        (home / f"{name}.key").write_text(json.dumps(key), encoding="utf-8")
    window = [at(clock) for clock in CHAIN_WINDOW]
    for name, words, signer in zip(("root", "child"), grants(), ("issuer", "dispatch")):
        (home / f"{name}.hf").write_text(words, encoding="utf-8")
        out = replay.baseline(["sign", "--mandate", f"{name}.hf", "--key", f"{signer}.key",
                               "--valid-from", window[0], "--valid-until", window[1],
                               "--out", f"{name}.json"], home)
        require(out.decode().strip() == digest(words), f"{name} mandate ID")
        signed = json.loads((home / f"{name}.json").read_text(encoding="utf-8"))
        require(signed["canonical_words"] == words, f"{name} canonical words")
    targets = {"mandate": ["--target-mandate", digest(grants()[0])],
               "key": ["--target-key", key_id("issuer")]}
    ids = {}
    for kind, target in targets.items():
        for family, (windows, _) in FAMILIES.items():
            stems = [f"{kind}-{family}-{proof}" for proof in "AB"]
            found = {write_revocation(replay, home, target, *pair) for pair in zip(stems, windows)}
            require(len(found) == 1, "both proofs carry one statement")
            ids[kind, family] = found.pop()
            require(len({(home / f"{stem}.json").read_bytes() for stem in stems}) == 2,
                    "the two proofs differ")
    return home, ids


def write_revocation(replay, home, target, stem, window):
    """Writes one signed proof as a file and as the only record of a ledger."""
    summary = replay.baseline(
        ["revoke", *target, "--effective", at(ONSET), "--key", "issuer.key",
         "--valid-from", at(window[0]), "--valid-until", at(window[1]),
         "--ledger", f"{stem}.db", "--out", f"{stem}.json"], home)
    return json.loads(summary)["revocation_id"]


def read_rows(path, *queries):
    """Rows of each query through a read-only connection, or none before the ledger exists."""
    if not path.exists():
        return [[] for _ in queries]
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return [connection.execute(query).fetchall() for query in queries]
    finally:
        connection.close()


def audit_receipts(rows):
    """Recomputes every receipt hash and predecessor from the documented layout."""
    def sized(text):
        return len(text.encode()).to_bytes(8, "big") + text.encode()
    previous = None
    for index, row in enumerate(rows, 1):
        seq, prev, stored, ids, actor, action, kind, name, when, verdict, reason = row
        require(seq == index and prev == previous, "receipt order or predecessor")
        chain = json.loads(ids)
        scheme, value = actor.split(":", 1)
        data = b"HANDFEST-RECEIPT-v1\0"
        data += b"\0" if prev is None else b"\1" + bytes.fromhex(prev.removeprefix("sha256:"))
        data += len(chain).to_bytes(8, "big")
        data += b"".join(bytes.fromhex(one.removeprefix("sha256:")) for one in chain)
        data += sized(scheme) + sized(value) + sized(action) + sized(f'{kind} "{name}"')
        data += when.to_bytes(8, "big", signed=True)
        data += b"\0" if verdict == "permit" else b"\1" + sized(reason)
        require("sha256:" + hashlib.sha256(data).hexdigest() == stored, "receipt hash")
        previous = stored


def arrangements(kind, family):
    """Files in argument order and the ledger that already stores the other proof."""
    a, b = f"{kind}-{family}-A", f"{kind}-{family}-B"
    return {
        "early-file": ((a,), None),
        "early-stored": ((), a),
        "files-A-B": ((a, b), None),
        "files-B-A": ((b, a), None),
        "file-A-stored-B": ((a,), b),
        "file-B-stored-A": ((b,), a),
    }


def fresh(replay, home, stored):
    """New directory with the shared fixtures and, if requested, a copy of one stored proof."""
    cwd = Path(tempfile.mkdtemp(dir=replay.work))
    for path in home.iterdir():
        if path.suffix in (".json", ".hf", ".key"):
            shutil.copyfile(path, cwd / path.name)
    if stored:
        shutil.copyfile(home / f"{stored}.db", cwd / "ledger.db")
    return cwd


def revocation_args(files):
    return [part for name in files for part in ("--revocation", f"{name}.json")]


def check_args(build, files, clock):
    # Both bases predate HF-108. A later candidate requires a trust choice, and only the unpinned
    # one leaves the decision to the grants alone, as at the bases.
    trust = ["--unpinned"] if build.role == "candidate" else []
    return ["check", *trust, "--ledger", "ledger.db", "--chain", "root.json", "child.json",
            "--actor-key", key_id("agent"), "--action", "mail.send", "--resource-kind", "mailbox",
            "--resource-id", "mailbox/dispatch", "--now", at(clock), "--facts",
            '{"message.size":32,"message.cost":{"decimal":"7.5"}}', *revocation_args(files)]


def compare_verify(replay, home, case, ids, profile):
    """`verify` at every time, with and without a catalog, leaves the ledger as it was."""
    kind, family, name, (files, stored) = case
    for clock in (PERMIT_AT, *FAMILIES[family][1]):
        args = ["verify", "root.json", "child.json", "--now", at(clock), *revocation_args(files)]
        args += ["--ledger", "ledger.db"] if stored else []
        seen = []
        for role, build in replay.builds:
            cwd = fresh(replay, home, stored)
            ledger = cwd / "ledger.db"
            before = ledger.read_bytes() if stored else None
            for extra in ([], profile) if role == "candidate" else ([],):
                seen.append(replay.run(build, args + extra, cwd))
            require(before == (ledger.read_bytes() if stored else None), "verify wrote its ledger")
            shutil.rmtree(cwd)
        require(all(one == seen[0] for one in seen), f"verify differs: {case} {clock}")
        code, out, err = seen[0]
        if clock == PERMIT_AT:
            require(code == 0 and not err, "verify before the cutoff")
        else:
            require(code == 1 and not out and b"hop 0" in err, "verify after the cutoff")
            require(ids[kind, family].encode() in err, "verify names the statement")
        replay.rows.append({"command": "verify", "kind": kind, "family": family, "sources": name,
                            "at": clock, "status": code, "stdout": out.decode(),
                            "stderr": err.decode()})


def decide(replay, build, cwd, files, clock):
    """One real `check`, with every quota row read directly before and after it."""
    ledger = cwd / "ledger.db"
    *before, receipts = read_rows(ledger, CALL_ROWS, SUM_ROWS, RECEIPT_ROWS)
    code, out, err = replay.run(build, check_args(build, files, clock), cwd)
    *after, now = read_rows(ledger, CALL_ROWS, SUM_ROWS, RECEIPT_ROWS)
    require(not err and now[:-1] == receipts and len(now) == len(receipts) + 1,
            "check appends exactly one receipt")
    audit_receipts(now)
    verdict, last = json.loads(out), now[-1]
    require(verdict["receipt_hash"] == last[2], "check reports its persisted receipt")
    require(verdict["verdict"] == last[9] and (code == 0) == (last[9] == "permit"),
            "check status")
    return {"status": code, "stdout": out.decode(), "before": before, "after": after,
            "receipts": now}


def check_series(replay, build, cwd, case, statement, primed):
    kind, family, _, (files, _) = case
    chain = [digest(words) for words in grants()]
    target = chain[0] if kind == "mandate" else key_id("issuer")
    charged = [sorted((one, 1) for one in chain),
               sorted((one, "USD", "message.cost", "7.5") for one in chain)]
    steps = []
    if primed:
        permit = decide(replay, build, cwd, (), PERMIT_AT)
        require(permit["status"] == 0 and permit["before"] == [[], []], "permit on empty quotas")
        require(permit["after"] == charged, "permit charges each hop once")
        steps.append(permit)
    for clock in FAMILIES[family][1]:
        step = decide(replay, build, cwd, files, clock)
        reason = step["receipts"][-1][10]
        require(step["status"] == 1 and "hop 0" in reason, "denial at hop 0")
        require(statement in reason and target in reason, "denial names statement and target")
        require(step["before"] == step["after"] == (charged if primed else [[], []]),
                "denial leaves every quota row unchanged")
        steps.append(step)
    audit = replay.run(build, ["audit", "--ledger", "ledger.db"], cwd)
    require(audit[0] == 0 and json.loads(audit[1])["verified_receipts"] == len(steps),
            "audit verifies the complete chain")
    return steps


def compare_check(replay, home, case, ids, primed):
    kind, family, name, (_, stored) = case
    results = []
    for _, build in replay.builds:
        cwd = fresh(replay, home, stored)
        results.append(check_series(replay, build, cwd, case, ids[kind, family], primed))
        shutil.rmtree(cwd)
    require(results[0] == results[1], f"check differs: {case} primed={primed}")
    replay.rows.append({"command": "check", "kind": kind, "family": family, "sources": name,
                        "primed": primed, "steps": results[0]})
    return results[0]


def compare_revocations(replay, home, ids, profile):
    for kind in ("mandate", "key"):
        for family in FAMILIES:
            check_builds(replay.base, replay.candidate)
            alone = {}
            for name, sources in arrangements(kind, family).items():
                case = (kind, family, name, sources)
                compare_verify(replay, home, case, ids, profile)
                for primed in (False, True):
                    outcome = compare_check(replay, home, case, ids, primed)
                    require(outcome == alone.setdefault(primed, outcome),
                            f"{case} differs from the early proof alone")


def legacy_commands():
    """Safe outputs and refusals of the unprofiled commands."""
    window = ["--valid-from", at(CHAIN_WINDOW[0]), "--valid-until", at(CHAIN_WINDOW[1])]

    def sign(name, key, *extra, times=window):
        return ["sign", "--mandate", f"{name}.hf", "--key", f"{key}.key", *times, *extra]
    return [
        ["fmt", "root.hf"], ["fmt", "child.hf"], ["fmt", "absent"], ["fmt", "header.hf"],
        sign("root", "issuer"), sign("child", "dispatch"), sign("root", "absent"),
        sign("header", "issuer"), sign("root", "issuer", "--anchor-id", ""),
        sign("root", "issuer", "--anchor-id", "a\tb"),
        sign("root", "issuer", times=["--valid-from", "2", "--valid-until", "1"]),
        ["verify", "root.json"], ["verify", "root.json", "child.json"], ["verify", "child.json"],
        ["verify", "root.json", "forged.json"], ["verify", "absent"],
        ["verify", "root.json", "--now", "tomorrow"], ["verify", "root.json", "--ledger", "none"],
        ["verify", "root.json", "wide.json"], ["verify", "root.hf"],
        ["verify", "root.json", "--revocation", "absent"],
        ["verify", "root.json", "--revocation", "root.json"],
        ["revoke", "--mandate", "absent", "--effective", at(ONSET), "--key", "issuer.key"],
        ["revoke", "--mandate", "root.hf", "--effective", at(ONSET), "--key", "issuer.key"],
        ["revoke", "--target-key", key_id("issuer"), "--effective", "x", "--key", "issuer.key"],
        ["keygen", "--out", "none/issuer.key"],
    ]


def compare_commands(replay, home, profile):
    cwd = fresh(replay, home, None)
    child = json.loads((cwd / "child.json").read_text(encoding="utf-8"))
    body, last = child["signature_hex"][:-1], child["signature_hex"][-1]
    child["signature_hex"] = body + ("1" if last == "0" else "0")
    (cwd / "forged.json").write_text(json.dumps(child), encoding="utf-8")
    (cwd / "header.hf").write_text("HANDFEST v2\n", encoding="utf-8")
    wide = grants()[1].replace("LIMIT 8 calls", "LIMIT 10 calls")
    (cwd / "wide.hf").write_text(wide, encoding="utf-8")
    replay.baseline(["sign", "--mandate", "wide.hf", "--key", "dispatch.key", "--valid-from",
                     at(CHAIN_WINDOW[0]), "--valid-until", at(CHAIN_WINDOW[1]), "--out",
                     "wide.json"], cwd)
    absent = ["--profile", profile[1].split("=", 1)[0] + "=absent.json"]
    for args in legacy_commands():
        expected = replay.run(replay.base, args, cwd)
        for extra in ([], profile, absent) if args[0] in ("sign", "verify") else ([],):
            found = replay.run(replay.candidate, args + extra, cwd)
            require(found == expected, f"{args} differs")
        replay.rows.append({"command": args, "status": expected[0],
                            "stdout": expected[1].decode(), "stderr": expected[2].decode()})
    pin = profile[1].split("=", 1)[0].replace("@", " ")
    words = grants()[0].replace("HANDFEST v1\n", f"HANDFEST v1\nPROFILE {pin}\n", 1)
    (cwd / "profiled.hf").write_text(words, encoding="utf-8")
    old = replay.run(replay.base, ["fmt", "profiled.hf"], cwd)
    require(old == (1, b"", b"error: parse error: line 2: expected 'FROM'\n"),
            "the older reader refuses the new clause")
    new = replay.run(replay.candidate, ["fmt", "profiled.hf"], cwd)
    require(new == (0, words.encode(), b""), "the candidate reads the new clause")
    replay.rows.append({"command": ["fmt", "profiled.hf"], "base": old[2].decode(),
                        "candidate": new[0]})
    shutil.rmtree(cwd)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("base-bin", "base-revision", "base-record", "candidate-bin",
                 "candidate-revision", "candidate-record", "evidence-dir"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    evidence = Path(args.evidence_dir)
    require(evidence.is_dir() and not any(evidence.iterdir()), "evidence directory is not empty")
    base = Build("base", args.base_bin, args.base_revision, args.base_record)
    candidate = Build("candidate", args.candidate_bin, args.candidate_revision,
                      args.candidate_record)
    check_builds(base, candidate)
    with tempfile.TemporaryDirectory(prefix="hf201-replay-") as work:
        replay = Replay(base, candidate, Path(work))
        home, ids = write_fixtures(replay)
        definition = (Path(candidate.record["checkout"])
                      / "docs/examples/domain-profiles/mail-v1.json")
        pin = hashlib.sha256(definition.read_bytes()).hexdigest()
        profile = ["--profile", f"mail.delivery.v1@sha256:{pin}={definition}"]
        compare_commands(replay, home, profile)
        compare_revocations(replay, home, ids, profile)
        check_builds(base, candidate)
        result = {"compared_with": BASES[base.revision], "base": base.record,
                  "candidate": candidate.record, "comparisons": replay.rows}
        (evidence / "replay.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({"compared_with": BASES[base.revision], "base": base.revision,
                      "candidate": candidate.revision, "comparisons": len(replay.rows),
                      "status": "equal"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

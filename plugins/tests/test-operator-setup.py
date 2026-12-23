#!/usr/bin/env python3
"""HF-904 trials of first use, setup options, refresh, two hosts and the published block order."""

from __future__ import annotations

import base64
import calendar
import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("operator_proof", Path(__file__).resolve().with_name("proof-operator.py"))
proof = importlib.util.module_from_spec(_SPEC)
sys.modules["operator_proof"] = proof
_SPEC.loader.exec_module(proof)
guidance = proof.guidance
REPO_ROOT, QUICKSTART_DOC, ok, capture_bin_id = guidance.REPO_ROOT, guidance.QUICKSTART_DOC, guidance.ok, guidance.capture_bin_id
write_profile, snapshot_tree, Terminal, proxy_vector = guidance.write_profile, guidance.snapshot_tree, guidance.Terminal, guidance.proxy_vector
AGENT, OTHER, PRINCIPAL, IDS, LAST_SECOND, quoted = proof.AGENT, proof.OTHER, proof.PRINCIPAL, proof.IDS, proof.LAST_SECOND, proof.quoted
revocation_text, envelope, block, COMPANIONS, Model = proof.revocation_text, proof.envelope, proof.block, proof.COMPANIONS, proof.Model
START, REVOKERS, rule, GO_ON, guide_block, Bench = proof.START, proof.REVOKERS, proof.rule, proof.GO_ON, proof.guide_block, proof.Bench
ONE_HOP, typed_path = proof.ONE_HOP, proof.typed_path


def check_gate_ledgers(bench: Bench, published: str, one: dict[str, object]) -> None:
    """A missing, empty, foreign or unwritable ledger stops the gate and stays as it was."""
    kept = bench.home.base / "kept.sqlite"
    bench.ledger.rename(kept)
    for content, code in ((None, "reader.ledger.missing"), (b"", "reader.audit.failed"), ("schema", "reader.audit.failed")):
        if content == "schema":
            bench.ledger.unlink()
            with guidance.sqlite3.connect(bench.ledger) as database:
                database.execute("CREATE TABLE unrelated (x)")
        elif content is not None:
            bench.ledger.write_bytes(content)
        before = snapshot_tree(bench.root)
        bench.stops(code, published, (IDS[0],), rules=(one,))
        assert not bench.acted("verify", "check") and snapshot_tree(bench.root) == before
    kept.replace(bench.ledger)
    if os.geteuid() != 0:
        for path, mode in ((bench.ledger, 0o444), (bench.ledger.parent, 0o500)):
            usual = stat.S_IMODE(path.stat().st_mode)
            path.chmod(mode)
            try:
                bench.passes("handfest_load_audited")
                for route in REVOKERS:
                    found = bench.do(*bench.case(route, record=True)[:2])
                    assert (found.status, found.refusal) == (1, "reader.access.denied") and not bench.acted("render", "revoke"), (path.name, route)
            finally:
                path.chmod(usual)


def test_gate_sequence(base: Path, real: str) -> None:
    """The published Section 4.3 block audits, verifies and only then checks with one guarded vector."""
    bench = Bench(base, real)
    (bench.mandates / "demo-root.signed.json").write_text("{}\n")
    published = "reviewed_root_id=$1\nhandfest_load_public || exit 1\n" + guide_block("--require-existing-ledger \\")
    one = rule("verify", None, ONE_HOP)
    chain = f"{bench.mandates}/demo-root.signed.json"
    expected = ["check", "--require-existing-ledger", "--ledger", str(bench.ledger), "--chain", chain, "--actor-key", AGENT, "--action", "git.pr.merge",
                "--resource-kind", "repo", "--resource-id", "feedback-loop-ai/handfest", "--facts", '{"resource.environment":"staging"}', "--now",
                "2026-11-28T09:00:00Z", "--unpinned"]
    bench.passes(published, (IDS[0],), rules=(one,))
    assert [entry["key"] for entry in bench.home.log() if entry["key"] in ("audit", "verify", "check")] == ["audit", "verify", "check"]
    assert bench.acted("check") == [expected] and bench.acted("audit") == [["audit", "--ledger", str(bench.ledger)]]
    bench.passes(published.replace("  --require-existing-ledger \\\n", ""), (IDS[0],), rules=(one,))
    assert bench.acted("check") != [expected], "a removed creation guard must change the vector"
    good = {"status": "ok", "verified_receipts": 0}
    bad = [dict(status=1, stdout=json.dumps(good).encode()), dict(stderr="note", stdout=json.dumps(good).encode()), dict(stdout=b'{"status":"ok"'),
           dict(stdout=b'{"status":"ok","status":"ok","verified_receipts":0}'), dict(stdout=b'{"status":"ok"}'), dict(stdout=b"[]")]
    bad += [dict(stdout=json.dumps({**good, **change}).encode()) for change in (
        {"status": "failed"}, {"verified_receipts": True}, {"verified_receipts": -1}, {"verified_receipts": 1.0}, {"verified_receipts": "0"})]
    for fault in bad:
        bench.stops("reader.audit.failed", published, (IDS[0],), rules=(one, rule("audit", None, **fault)))
        assert not bench.acted("verify", "check"), fault
    for fault in (dict(status=1, stdout=ONE_HOP), dict(stdout=ONE_HOP.replace(b"verified", b"x")), dict(stdout=ONE_HOP.replace(b'"hops": 1', b'"hops": true'))):
        found = bench.do(published, (IDS[0],), rules=(rule("verify", None, **fault),))
        assert found.status == 1 and found.refusal.startswith("operator.chain.") and len(bench.acted("audit")) == 1 and not bench.acted("check")
    check_gate_ledgers(bench, published, one)
    bench.passes(published, (IDS[0],), rules=(one,))
    ok("SC-006 published gate: audit, verify and guarded check in order, with every audit fault and lost write access withheld")


def test_witnessed_first_use(base: Path, real: str) -> None:
    """The published witnessed example creates one distinct ledger after its own consent, or nothing."""
    bench = Bench(base, real)
    (bench.mandates / "demo-root.signed.json").write_text("{}\n")
    published = "reviewed_root_id=$1\nhandfest_load_public || exit 1\n" + guide_block("handfest_first_evaluation witness").split(" &&\n\nwitnessed_ledger=")[0]
    one, target = rule("verify", None, ONE_HOP), bench.root / "state" / "witnessed-ledger.sqlite"
    before = snapshot_tree(bench.root)
    found = bench.passes(published, (IDS[0],), rules=(one,))
    call, = bench.acted("check")
    assert call[:3] == ["check", "--ledger", str(target)] and call[-3:] == ["--unpinned", "--witness", "ots"] and "--require-existing-ledger" not in call
    assert call[call.index("--now") + 1] == "2026-11-28T09:05:00Z" and call.count("--ledger") == 1 and b"never existed here" in found.shown
    found = bench.do(published, (IDS[0],), rules=(one,), answers=[b"NO\n"])
    assert found.refusal == "adoption.consent.missing" and not bench.acted("check"), "lost, unknown or foreign history ends here"
    for suffix in ("", *COMPANIONS):
        entry = Path(f"{target}{suffix}")
        entry.write_bytes(b"earlier")
        bench.stops("reader.witness.occupied", published, (IDS[0],), rules=(one,))
        entry.unlink()
        bench.stops("reader.witness.occupied", published, (IDS[0],), rules=(one,), on_prompt=lambda _, late=entry: late.write_bytes(b"late"))
        assert entry.read_bytes() == b"late" and not bench.acted("check")
        entry.unlink()
    bench.stops("reader.confirmation.missing", published, (IDS[0],), rules=(one,),
                on_prompt=lambda _: (bench.root / "profile-reader.v1.confirmed").rename(bench.home.base / "record"))
    (bench.home.base / "record").rename(bench.root / "profile-reader.v1.confirmed")
    assert not bench.acted("check") and snapshot_tree(bench.root) == before
    bench.passes(published, (IDS[0],), rules=(one,))
    ok("SC-006 witnessed first use: one distinct ledger, five absent names, separate history consent and late occupants")


class FirstUse(Bench):
    """A modeled home in a new directory where one leaf was never created."""

    def __init__(self, base: Path, real: str, never: str) -> None:
        super().__init__(base, real)
        model = Model(self.home.base, real, never, root=self.home.base / "modeled")
        self.root = model.root
        model.program, model.identity = self.home.adapter, capture_bin_id(str(self.home.adapter))
        model.provision()
        self.program = model.script() + block(self.home.skills["agy"].read_text(encoding="utf-8"), "HANDFEST_OPERATOR_PY")


def test_first_writes(base: Path, real: str) -> None:
    """The first policy and first ledger need a never-used home and a fresh history answer."""
    bench = FirstUse(base, real, "policy")
    target, source = bench.root / "policy-map.json", bench.root / "templates" / "policy-map.example.json"
    published = guide_block("handfest_inspect_policy && handfest_publish_first_policy")
    example, before = source.read_bytes(), snapshot_tree(bench.root)

    def refused(code: str, left: bytes | None = None, **options) -> None:
        bench.stops(code, published, **options)
        assert (target.read_bytes() if target.exists() else None) == left
        target.unlink(missing_ok=True)
        source.write_bytes(example)
        assert snapshot_tree(bench.root) == before

    refused("adoption.consent.missing", answers=[b"NO\n"])
    refused("adoption.source.invalid", on_prompt=lambda _: source.write_bytes(example.replace(b"tools", b"TOOLS")))
    twin = bench.home.base / "equal bytes"
    twin.write_bytes(example)
    twin.chmod(stat.S_IMODE(source.stat().st_mode))
    refused("adoption.source.invalid", on_prompt=lambda _: twin.replace(source))
    refused("reader.policy.occupied", b"late", on_prompt=lambda _: target.write_bytes(b"late"))
    write = "                count = os.write(fd, rest)\n                require(count > 0)\n                rest = rest[count:]\n            owned"
    bench.passes(published, changes=((write, write.replace("rest)\n", "rest[:9])\n", 1)),))
    assert target.read_bytes() == example, "short writes must be completed"
    target.unlink()
    for new, left in ((write.replace("os.write(fd, rest)", "0"), b""), (write.replace("rest = rest[count:]", "raise OSError"), example),
                      (write.replace("            owned", "            os.write(fd, b'x')\n            owned"), example + b"x")):
        refused("adoption.policy.incomplete", left, changes=((write, new),))
    ending = "            os.close(fd)\n        require(snapshot(home.fd, POLICY)"
    for new in (ending.replace("close(fd)\n", "close(fd)\n            raise OSError\n"), ending.replace("require(", "require(False and ")):
        refused("adoption.policy.incomplete", example, changes=((ending, new),))
    default = bench.home.user / ".handfest"
    refused("adoption.source.invalid", changes=(('target == home.join(POLICY)', f'home.join(POLICY) == {str(default / "policy-map.json")!r}'),))
    bench.passes(published)
    assert target.read_bytes() == example and stat.S_IMODE(target.stat().st_mode) == 0o600 and source.read_bytes() == example
    bench.stops("reader.policy.occupied", published)
    bench = FirstUse(base, real, "ledger")
    before, chain = snapshot_tree(bench.root), [str(bench.root / "mandates" / name) for name in ("root.signed.json", "leaf: 2.signed.json")]
    rest = ["--chain", *chain, "--actor-key", AGENT, "--policy-map", str(bench.root / "policy-map.json"), "--tool-name", "merge_pull_request",
            "--tool-input", '{"repo":"handfest"}', "--now", START, "--revocation", "r1.json", "--revocation", "r2.json", "--witness", "none"]
    command = "handfest_inspect_ledger && handfest_first_evaluation ledger \"$@\""
    ledger = bench.root / "state" / "handfest-ledger.sqlite"
    for verdict in (0, 2):
        found = bench.do(command, (AGENT, *rest), rules=(rule("check", None, b"{}\n", "", verdict),))
        assert found.status == verdict and bench.acted("check") == [["check", "--ledger", str(ledger), *rest]], "one evaluation, whatever it returns"
    for code, args, options in (("reader.actor.invalid", (OTHER, *rest), {}), ("adoption.consent.missing", (AGENT, *rest), {"answers": [b"NO\n"]}),
                                ("reader.ledger.occupied", (AGENT, *rest), {"on_prompt": lambda _: Path(f"{ledger}-wal").write_bytes(b"late")})):
        bench.stops(code, command, args, **options)
        assert not bench.acted("check")
        Path(f"{ledger}-wal").unlink(missing_ok=True)
    assert snapshot_tree(bench.root) == before
    ok("SC-007 first policy and first evaluation: history answer, exact source, short writes, late occupants and no retry")


def security_key_record(application: str) -> bytes:
    pack = lambda data: len(data).to_bytes(4, "big") + data
    blob = pack(b"sk-ssh-ed25519@openssh.com") + pack(b"\x11" * 32) + pack(application.encode("ascii"))
    return b"sk-ssh-ed25519@openssh.com " + base64.b64encode(blob) + b"\n"


def test_two_hosts(base: Path, real: str) -> None:
    """Mode 3b moves one public line and compares hint, bytes and identity before either endpoint."""
    laptop, remote = Bench(base, real), Bench(base, real)
    one, twin = security_key_record("ssh:one"), security_key_record("ssh:two")
    source = laptop.home.base / "handle.pub"
    source.write_bytes(one[:-1] + b" laptop comment\n")
    key = subprocess.run([real, "keyid", "--ssh-key", str(source)], capture_output=True, check=True).stdout.decode().strip()
    write_profile(str(laptop.root), {**laptop.home.profile, "signer_kind": "ssh-sk", "signer_hint": str(source)[:-4], "principal_key_id": key})
    export = guide_block("handfest_export_public \"$laptop_public\"")
    line, digest, shown = laptop.passes(export).out.decode().splitlines()
    assert (line.encode() + b"\n", digest, shown) == (one, hashlib.sha256(one).hexdigest(), key)
    for bad in (one + one, one[:-1], b"\n", one.replace(b"sk-ssh", b"ssh"), b"sk-ssh-ed25519@openssh.com !!!\n"):
        source.write_bytes(bad)
        assert laptop.do(export).refusal == "adoption.public.invalid" and laptop.do(export).out == b""
    source.write_bytes(one)
    profile, installed = remote.root / "profile.json", remote.root / "public" / "laptop-principal.pub"
    profile.unlink()
    receive = "laptop_digest=$1 laptop_principal_key_id=$2 laptop_public_line=$3\n" + guide_block("handfest_import_public \"$laptop_digest\"")
    for operands in ((digest, key, twin.decode()[:-1]), ("0" * 64, key, line), (digest, OTHER, line), (digest, key, line + " comment"),
                     (hashlib.sha256(twin).hexdigest(), key, line)):
        remote.stops("adoption.public.invalid", receive, operands)
        assert not remote.acted("init") and not installed.exists()
    remote.passes(receive, (digest, key, line))
    assert installed.read_bytes() == one and stat.S_IMODE(installed.stat().st_mode) == 0o600
    assert remote.acted("init") == [["init", "--dir", str(remote.root), "--principal-name", "Valentin", "--ssh-key", str(installed)]]
    inode = installed.stat().st_ino
    remote.passes(receive, (digest, key, line))
    assert installed.stat().st_ino == inode, "identical bytes are reused"
    installed.parent.chmod(0o755)
    remote.stops("adoption.public.invalid", receive, (digest, key, line))
    installed.parent.chmod(0o700)
    installed.write_bytes(twin)
    remote.stops("adoption.public.invalid", receive, (digest, key, line))
    assert installed.read_bytes() == twin and not remote.acted("init"), "a different record is never replaced"
    installed.write_bytes(one)
    compare = "laptop_digest=$1 laptop_principal_key_id=$2 approved_public_copy=$3\n" + guide_block('cmp -s -- "$signer_hint" "$approved_public_copy"')
    approved, commented = remote.home.base / "approved", one[:-1] + b" older guide\n"
    approved.write_bytes(one)
    fresh = {**remote.home.profile, "signer_kind": "ssh-sk", "signer_hint": str(installed), "principal_key_id": key}
    endpoint = os.fsencode(remote.root / "state" / "approver.sock") + b"\n"

    def compared(expected: bytes, change: dict[str, str] | None = None) -> None:
        write_profile(str(remote.root), {**fresh, **(change or {})})
        before = snapshot_tree(remote.root)
        found = remote.do(compare, (digest, key, approved))
        assert found.out == expected and (found.status == 0) == bool(expected) and snapshot_tree(remote.root) == before
        assert not remote.acted("init", "request", "sign")

    compared(endpoint)
    compared(b"", {"principal_key_id": OTHER})
    compared(b"", {"signer_kind": "fido2"})
    compared(b"", {"signer_hint": str(approved.with_name("missing"))})
    for changed in (twin, commented):
        installed.write_bytes(changed)
        compared(b"")
    approved.write_bytes(commented)
    compared(endpoint)
    assert installed.read_bytes() == commented, "an approved older comment stays untouched"
    text = QUICKSTART_DOC.read_text(encoding="utf-8")
    assert text.index("handfest_export_public \"$laptop_public\"") < text.index("**Laptop: start the approver**") < text.index(
        "RemoteForward <remote_handfest_socket> <laptop_handfest_socket>")
    ok("SC-008 Mode 3b: canonical export, exact import, reuse, same-identity decoy, legacy comment and both endpoints withheld")


def test_refresh(base: Path, real: str) -> None:
    """A guided refresh or legacy upgrade needs the active policy, runs the confirmed installer once and keeps that policy."""
    bench = Bench(base, real)
    trusted, decoy = (guidance.copy_sources(bench.home.base).parents[1] for _ in range(2))
    for tree, words in ((trusted, "trusted tree"), (decoy, "decoy tree")):
        with (tree / "plugins" / "agy" / "SKILL.md").open("a") as source:
            source.write(f"\n{words}\n")
    (decoy / "way").symlink_to(trusted / "docs")
    checkout, policy = f"{decoy}/way/..", bench.root / "policy-map.json"
    policy.write_bytes(b'{"tools":{"kept":{"action":"a.b","resource_kind":"k"}}}\n')
    kept, block_ = policy.read_bytes(), guide_block("&&\nhandfest_refresh")
    legacy = guide_block("unset handfest_root_id") + block_
    assigned, bound = "\n".join(bench.program.split("\n")[:2]) + "\n", bench.program
    environment = {"HANDFEST_HOME": "/decoy", "CDPATH": str(base)}
    for route in ("bound", "legacy"):
        bench.program = bound if route == "bound" else bound.replace(assigned, "")
        words, typed = (block_, typed_path(checkout)) if route == "bound" else (legacy, typed_path(bench.root))
        first = [b"CONFIRM\n"] if route == "bound" else [b"CONFIRM\n" + typed_path(checkout), b"CONFIRM\n"]
        options = {"typed": typed, "extra": environment}
        last = len(first) + 1

        def stopped(code: str, change: Callable[[], object], at: int = last, answer: bytes = b"CONFIRM\n", changes: tuple = ()) -> None:
            bench.home.skills["codex"].write_text("any installer run replaces this\n")
            before = snapshot_tree(bench.home.user)
            found = bench.stops(code, words, answers=[*first, answer], on_prompt=lambda number: change() if number == at else None, changes=changes, **options)
            assert found.out == b"" and (changes or snapshot_tree(bench.home.user) == before), (route, code)

        found = bench.passes(words, answers=[*first, b"CONFIRM\n"], **options)
        assert found.prompts == last and assigned.encode() in found.out + b"\n" and policy.read_bytes() == kept
        assert "\ntrusted tree\n" in bench.home.skills["codex"].read_text() and not (bench.home.user / ".handfest").exists()
        stopped("adoption.consent.missing", lambda: None, answer=b"NO\n")
        aside = bench.home.base / "aside"
        for at in (1, last):
            stopped("adoption.refresh.policy", lambda: policy.rename(aside), at)
            assert not policy.exists(), "a lost policy is never replaced"
            aside.rename(policy)
        stopped("adoption.refresh.changed", lambda: policy.write_bytes(kept.replace(b"kept", b"lost")))
        policy.write_bytes(kept)
        stopped("adoption.refresh.source", lambda: (trusted / "plugins" / "install.sh").chmod(0o644), 1)
        (trusted / "plugins" / "install.sh").chmod(0o755)
        # Without its policy check the same loss lets the installer publish its example.
        stopped("adoption.refresh.changed", lambda: policy.rename(aside), 1, changes=(("        require(policy)\n", ""),))
        assert policy.read_bytes() == (REPO_ROOT / "plugins" / "policy-map.example.json").read_bytes()
        aside.replace(policy)
    bench.program = bound
    found = bench.do(block_, answers=[b"CONFIRM\n"] * 2, changes=(('"${bound[0]}" --handfest-home "$handfest_home")"', '"${bound[0]}")"'),),
                     typed=typed_path(checkout))
    assert found.status == 0 and assigned.encode() not in found.out and (bench.home.user / ".handfest").is_dir(), "the omitted flag selects another home"
    ok("SC-002 guided refresh and legacy upgrade: one confirmed installer, selected binding, and no run after a lost or changed policy")


def test_setup_options(base: Path, real: str) -> None:
    """Every published setup option gives one exact init vector, and an unsafe file or name gives none."""
    bench = Bench(base, real)
    (bench.root / "profile.json").unlink()
    keys, prepare = bench.home.base / "keys 'x'", "handfest_prepare_init || exit 1\n"
    keys.mkdir(mode=0o700)
    for name in ("card.pub", "cred.json", "only-handle"):
        (keys / name).write_text("inert\n")
    receive = guide_block("handfest_receive_path principal &&")
    other = receive.replace("anchor_file ssh", "anchor_file principal")
    known = (rule("keyid", None, b"ssh-sk-ed25519:00\n"),)

    def option(snippet: str, before: str = "", **options) -> Terminal:
        return bench.do(prepare + before + guide_block(snippet), rules=known, **options)

    pair = '"$handfest_bin" keyid --%s "$principal_file"'
    fingerprint = "0123456789abcdef0123456789ABCDEF01234567!"
    trials = [("--key", keys / "new key", 'handfest_new_key "$new_key_path"', 'new_key_path=$1\n', {"args": (keys / "new key",)}),
              ("--ssh-key", keys / "card", pair % "ssh-key", receive, {"typed": typed_path(f"{keys}/card")}),
              ("--ssh-key", keys / "card.pub", pair % "ssh-key", receive, {"typed": typed_path(f"{keys}/./card.pub")}),
              ("--fido2-cred", keys / "cred.json", pair % "fido2-cred", other, {"typed": typed_path(keys / "cred.json")}),
              ("--gpg-key", fingerprint, '"$handfest_bin" keyid --gpg-key', "gpg_fpr=$1\n", {"args": (fingerprint,)}),
              ("--piv-pubkey", keys / "card.pub", pair % "piv-pubkey", other, {"typed": typed_path(keys / "card.pub")}),
              ("--webauthn-p256", bench.root / "biometric.json", "biometric.json new", "biometric_json='{\"bridge\":\"x\"}'\n", {})]
    for flag, operand, snippet, before, options in trials:
        found = option(snippet, before, **options)
        assert found.status == 0 and bench.acted("init") == [["init", "--dir", str(bench.root), "--principal-name", "Valentin", flag, str(operand)]], (flag,
            found.refusal)
    reserved = bench.root / "profile-reader.v1.confirmed"
    for snippet, before, options in ((trials[0][2], trials[0][3], trials[0][4]), (trials[6][2], trials[6][3], {}),
                                     (trials[1][2], receive, {"typed": typed_path(keys / "only-handle")}),
                                     (trials[4][2], "gpg_fpr=$1\n", {"args": ("01234",)}),
                                     *((pair % kind, text, {"typed": typed_path(reserved)}) for kind, text in (("ssh-key", receive), ("piv-pubkey", other)))):
        assert option(snippet, before, **options).status != 0 and not bench.acted("init"), "an existing output or unsafe file gives no init"
    enroll = "handfest_anchor_file new \"$new_handle.pub\""
    assert option(enroll, "new_handle=$1\n", args=(keys / "fresh",)).status == 0 and bench.acted("ssh-keygen") == [["-t", "ed25519-sk", "-f",
                                                                                                                    str(keys / "fresh")]]
    for taken in ("card", "only-handle"):
        assert option(enroll, "new_handle=$1\n", args=(keys / taken,)).status != 0 and not bench.acted("ssh-keygen"), "an existing name never enrolls"
    write_profile(str(bench.root), bench.home.profile)
    assert option(trials[4][2], "gpg_fpr=$1\n", args=(fingerprint,)).refusal == "setup.profile.present" and not bench.acted("init")
    ok("SC-002 six published setup options: one exact init vector each, companion reuse, and no init or enrollment over existing names")


def test_demo_steps(base: Path, real: str) -> None:
    """The practice steps of Section 4 and the live vectors of Section 5 and both READMEs use only the selected installation."""
    bench = Bench(base, real)
    start, end = "2026-11-28T08:00:00Z", "2026-11-28T16:00:00Z"
    seconds = [calendar.timegm(time.strptime(moment, "%Y-%m-%dT%H:%M:%SZ")) for moment in (start, end)]
    head, draft, signed = "handfest_load_public || exit 1\n", bench.mandates / "demo-draft.hf", bench.mandates / "demo-root.signed.json"
    bench.passes(head + guide_block("handfest_draft demo-draft.hf"))
    text = draft.read_text(encoding="utf-8")
    assert f"FROM human {quoted(bench.home.name)} (key: {PRINCIPAL})\n" in text and f"(key: {AGENT})\n" in text
    limits = [f"--valid-from={start}", f"--valid-until={end}", "--out"]
    for route, before, expected in (("request", 'handfest_socket=$1\n', ["request", "--socket", str(bench.socket), "--mandate", str(draft)]),
                                    ("sign", "", ["sign", "--mandate", str(draft), f"--key={bench.home.signer}"])):
        signed.unlink(missing_ok=True)
        bench.passes(head + before + guide_block(f"handfest_{route} demo-draft.hf"), (bench.socket,), output=envelope(text, *seconds))
        assert [call[:-1] for call in bench.acted(route)] == [[*expected, *limits]] and signed.is_file()
    moment, one = "2026-11-28T12:00:00Z", rule("verify", None, ONE_HOP)
    for snippet, target, words, reason, name in (("handfest_revoke demo-root", IDS[0], ["--mandate", str(signed)], "Session completed",
                                                  "demo-root.revoked.json"),
                                                 ("--reason='Agent key retired'", AGENT, ["--target-key", AGENT], "Agent key retired", "agent.revoked.json")):
        body = envelope(revocation_text(bench.home.name, target, reason, at=moment), calendar.timegm(time.strptime(moment, "%Y-%m-%dT%H:%M:%SZ")), LAST_SECOND)
        bench.passes(head + f"reviewed_root_id=$1 revoke_at={moment}\n" + guide_block(snippet), (IDS[0],), rules=(one,), output=body)
        assert [call[:-1] for call in bench.acted("revoke")] == [["revoke", *words, "--effective", moment, "--by-kind", "human", f"--by-name={bench.home.name}",
                                                                  f"--reason={reason}", f"--key={bench.home.signer}", "--ledger", str(bench.ledger), "--out"]]
        assert (bench.mandates / name).is_file()
    bench.passes(guide_block('"$handfest_bin" audit \\\n  --ledger "$ledger_path"'))
    assert bench.acted("audit")[-1] == ["audit", "--ledger", str(bench.ledger), "--actor-key", AGENT]
    (bench.mandates / "live-fs.signed.json").write_text("{}\n")
    live_head = head + "reviewed_live_id=$1 reviewed_root_id=$1 handfest_mcp_bin=$2 handfest_staging=$3\n"
    live_head += "writable_roots=(\"$4\") private_files=(\"$5\") client_path=$PATH\n"
    live, shown = live_head + guide_block("handfest_verified_chain 1 --chain live-fs"), 'printf "%s\\n" "${expected_proxy[@]}"'
    operands = (IDS[0], bench.stand_ins / "handfest-mcp", "/srv/shared", bench.project, bench.home.signer)
    found = bench.passes(live + shown, operands, rules=(one,))
    assert found.out.decode().splitlines() == proxy_vector(bench.root, "live-fs.signed.json", "staging-fs-policy-map.json",
                                                           ("@modelcontextprotocol/server-filesystem", "/srv/shared"))
    (bench.mandates / "root.signed.json").write_text("{}\n")
    for client in ("codex", "dsh"):
        found = bench.passes(live_head + proof.readme_block(client) + shown, operands, rules=(one,))
        assert found.out.decode().splitlines() == proxy_vector(bench.root), client
    bench.stops("adoption.placement.exposed", live, (*operands[:3], bench.home.base, bench.home.signer), rules=(one,))
    bench.ledger.rename(bench.home.base / "kept ledger")
    bench.stops("reader.ledger.missing", live, operands, rules=(one,))
    assert not bench.ledger.exists() and not bench.acted("audit", "verify")
    ok("SC-005 published practice draft, request, signature, both revocations and audit, and the guide, Codex and dsh live vectors of the selected home")


def test_practice_order(base: Path, real: str) -> None:
    """The blocks of Section 4 work in their printed order, although a recorded revocation ends the chain."""
    bench = Bench(base, real)
    text = QUICKSTART_DOC.read_text(encoding="utf-8")
    (bench.mandates / "demo-root.signed.json").write_text("{}\n")
    found = re.findall(r"^```bash\n(.*?)^```$", text[text.index("### 4.3 ") : text.index("## 5. ")], re.M | re.S)
    gate, audit, witness, revoke, retire = [body.split(" &&\n\nwitnessed_ledger=")[0] + "\n" + GO_ON for body in found if "handfest_inspect_policy" not in body]
    head, one = "reviewed_root_id=$1\nhandfest_load_public || exit 1\n", (rule("verify", None, ONE_HOP),)
    moment = calendar.timegm(time.strptime("2026-11-28T12:00:00Z", "%Y-%m-%dT%H:%M:%SZ"))
    signed = envelope(revocation_text(bench.home.name, IDS[0], "Session completed", at="2026-11-28T12:00:00Z"), moment, LAST_SECOND)
    bench.passes(head + gate + audit + witness + revoke, (IDS[0],), rules=one, output=signed)
    assert [entry["key"] for entry in bench.home.log() if entry["key"] in ("check", "revoke")] == ["check", "check", "revoke"] and "--target-key" in retire
    (bench.mandates / "demo-root.revoked.json").unlink()
    found = bench.do(head + gate + audit + revoke + witness, (IDS[0],), rules=one, output=signed)
    assert found.refusal == "operator.chain.refused" and len(bench.acted("check")) == 1, "after the recorded revocation the witnessed example must refuse"
    ok("SC-006 gate, audit, witnessed example and recorded revocation in printed order, and the reversed order refuses")


def test_interactive_blocks(base: Path, real: str) -> None:
    """After a refusal every published block keeps an interactive shell with its definitions and acts on nothing."""
    bench = Bench(base, real)
    (bench.root / "profile-reader.v1.confirmed").unlink()
    bench.home.control()
    (bench.home.base / "answers").write_text("{}")
    found = [body for path in (QUICKSTART_DOC, guidance.PLUGINS_README, guidance.CODEX_README, guidance.DSH_README, guidance.AGY_SKILL_SRC,
                               guidance.CLAUDE_SKILL_SRC)
             for body in re.findall(r"^ *```bash\n(.*?)^ *```$", path.read_text(encoding="utf-8"), re.M | re.S) if "_PY' || :" not in body]
    blocks = [body for body in found if "handfest_" in body and "/path/to/handfest-config" not in body]
    assert len(blocks) > 40 and not [body for body in found if re.search(r"\bexit\b", body)]

    def typed(bodies: list[str]) -> int:
        report = 'printf "ALIVE %s %s\\n" "$handfest_root_id" "$(type -t handfest_start_client)"\n'
        script, environment = bench.program + bench.adoption + "".join(body + report for body in bodies), {"PATH": f"{bench.stand_ins}:/usr/bin:/bin",
                                                                                                           "LC_ALL": "C.UTF-8", "HOME": str(bench.home.user)}
        done = subprocess.run(["bash", "--noprofile", "--norc", "-i"], input=script.encode(), cwd=bench.home.base, env=environment, capture_output=True,
                              timeout=300, start_new_session=True)
        assert not re.search(rb"event not found|syntax error|unbound", done.stderr), done.stderr.decode()[-3000:]
        return done.stdout.decode().splitlines().count(f"ALIVE {bench.root.stat().st_dev}:{bench.root.stat().st_ino} function")

    before = snapshot_tree(bench.root)
    assert typed(blocks) == len(blocks) and snapshot_tree(bench.root) == before
    assert not bench.acted("systemctl", "claude", "handfest-approver", "ssh-keygen", "init", "check", "sign", "request", "revoke"), bench.home.log()
    assert typed([blocks[0], "handfest_load_public || exit 1\n", blocks[0]]) == 1, "an exit guard ends the shell"
    ok(f"SC-005 {len(blocks)} published blocks in one interactive Bash: a refusal skips its block, starts nothing and keeps the shell")


SOURCES = {"plugins/profile-reader.bash": lambda: proof.extract_common_reader_from_installer(),
           "#checked-operator-procedure": lambda: proof.block(QUICKSTART_DOC.read_text(encoding="utf-8"), "HANDFEST_OPERATOR_PY"),
           "#adoption-checks": lambda: proof.block(QUICKSTART_DOC.read_text(encoding="utf-8"), "HANDFEST_ADOPT_PY")}


def step(text: str, number: int) -> str:
    """Return one numbered step of a README's setup list."""
    found = re.search(rf"^{number}\. .*?(?=^{number + 1}\. |^#)", text, re.M | re.S)
    assert found, number
    return found[0]


def undefined(loading: str, blocks: list[str]) -> set[str]:
    """Load what a text names in a clean shell and return every function and program text that its blocks need and the shell does not have."""
    script = "".join(source() + "\n" for name, source in SOURCES.items() if name in loading)
    done = subprocess.run(["bash", "--noprofile", "--norc", "-c", script + "\ndeclare -f\ncompgen -v\n"], capture_output=True, text=True, timeout=60,
                          env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
    assert done.returncode == 0, done.stderr
    bodies = dict(re.findall(r"^(\w+) \(\) \n(.*?)^\}$", done.stdout, re.M | re.S))
    needed, seen = {name for text in blocks for name in re.findall(r"^ *(handfest_[a-z_]+)(?= |$)(?!=)", text, re.M)}, set()
    held = {*bodies, *re.findall(r"^_HF_[A-Z_]+$", done.stdout, re.M)}
    assert needed
    while needed - seen:
        name = (needed - seen).pop()
        seen.add(name)
        text = bodies.get(name, "")
        needed |= {word for word in re.findall(r"\b_(?:hf_[a-z_]+|HF_[A-Z_]+)\b", text) if not re.search(rf"\b{word}=|[$][{{]?{word}\b|-a {word}\b", text)
                   or word.isupper()}
    return needed - held


def test_loading(base: Path, real: str) -> None:
    """What each README tells the operator to load defines every function that its later steps call."""
    shell = r"^ *```bash\n(.*?)^ *```$"
    plugin = guidance.PLUGINS_README.read_text(encoding="utf-8")
    texts = {"plugin README step 6": (step(plugin, 6), [step(plugin, 5), "handfest_receive_path home\nhandfest_refresh\n"])}
    for name, path in (("Codex README", guidance.CODEX_README), ("dsh README", guidance.DSH_README)):
        text = path.read_text(encoding="utf-8")
        bodies = [body for part in (step(text, 4), step(text, 5), text[text.index("## Out-of-Band Kill Switch"):])
                  for body in re.findall(shell, part, re.M | re.S)]
        assert len(bodies) == 4 and "handfest_revoke" in bodies[2], (name, len(bodies))
        texts[name] = step(text, 3), bodies
    for name, (loading, blocks) in texts.items():
        assert undefined(loading, blocks) == set(), (name, undefined(loading, blocks))
        for source in SOURCES:
            assert source in loading and undefined(loading.replace(source, ""), blocks), (name, source)
    ok("SC-016 loading: plugin README step 6 and the Codex and dsh steps 4, 5 and kill switch have every function, and none without each named source")


def test_key_id_reads(base: Path, real: str) -> None:
    """A key ID that cannot be read stops each published setup block before init."""
    bench = Bench(base, real)
    (bench.root / "profile.json").unlink()
    guide = QUICKSTART_DOC.read_text(encoding="utf-8")
    readme = re.findall(r"^ *```bash\n(.*?)^ *```$", step(guidance.PLUGINS_README.read_text(encoding="utf-8"), 3), re.M | re.S)
    blocks = {letter: re.search(rf"^### Option {letter}: .*?^```bash\n((?:(?!^```$).)*? init --dir .*?)^```$", guide, re.M | re.S)[1] for letter in "ABCDEF"}
    blocks |= {f"README {number}": body for number, body in enumerate(readme, 1)}
    assert len(blocks) == 8 and all(body.count(" init --dir ") == 1 for body in blocks.values())
    chosen, fingerprint, descriptor = bench.home.keys / "chosen", "0123456789ABCDEF", bench.root / "biometric.json"
    (bench.home.keys / "chosen.pub").write_text("inert\n")
    prepare = "principal_file=$1 new_key_path=$2 gpg_fpr=$3 biometric_json='{\"bridge\":\"x\"}'\nhandfest_prepare_init || exit 1\n"
    for name, body in blocks.items():
        fresh = bench.home.keys / "fresh"
        operand = {"A": fresh, "D": fingerprint, "F": descriptor}.get(name, chosen)
        flag, = re.findall(r"keyid (--[a-z0-9-]+) ", body)
        vector = ["init", "--dir", str(bench.root), "--principal-name", "Valentin", flag, str(operand)]
        loose, count = re.subn(r" &&(\n *\"\$handfest_bin\" init )", r"\1", body)
        assert count == 1, name
        for text, status, expected in ((body, 1, []), (loose, 1, [vector]), (body, 0, [vector])):
            for path in (fresh, descriptor):
                path.unlink(missing_ok=True)
            found = bench.do(prepare + text, (chosen, fresh, fingerprint), rules=(rule("keyid", None, b"ssh-sk-ed25519:00\n", "", status),))
            assert bench.acted("init") == expected and len(bench.acted("keyid")) == 1, (name, status, found.refusal, bench.home.log())
            assert (found.status == 0) == (status == 0 or text is loose), (name, status)
    ok(f"SC-016 key ID reads: {len(blocks)} published blocks call no init after a failed read, one exact init after a good one, and need the && between them")


def main() -> int:
    return proof.run_trials("OPERATOR-SETUP", (
        test_gate_sequence, test_witnessed_first_use, test_first_writes, test_refresh, test_setup_options, test_demo_steps, test_two_hosts,
        test_practice_order, test_interactive_blocks, test_loading, test_key_id_reads))


if __name__ == "__main__":
    raise SystemExit(main())

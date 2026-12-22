#!/usr/bin/env python3
"""HF-904 operator handoff trials on the actual installed and published procedures.

Every trial uses a disposable home, synthetic public values and a recording adapter
as the confirmed executable. The adapter passes read-only commands to the built CLI
and never signs, requests, revokes, contacts a service or starts a client.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("guidance", Path(__file__).resolve().with_name("test-installed-guidance.py"))
guidance = importlib.util.module_from_spec(_SPEC)
sys.modules["guidance"] = guidance
_SPEC.loader.exec_module(guidance)
ok, Terminal, REPO_ROOT, QUICKSTART_DOC = guidance.ok, guidance.Terminal, guidance.REPO_ROOT, guidance.QUICKSTART_DOC
capture_bin_id, create_initialized_ledger = guidance.capture_bin_id, guidance.create_initialized_ledger
extract_common_reader_from_installer, four_copies = guidance.extract_common_reader_from_installer, guidance.four_copies
invoke, make_profile, write_profile = guidance.invoke, guidance.make_profile, guidance.write_profile
run_installer, run_provision_block = guidance.run_installer, guidance.run_provision_block
run_profile_py_direct, snapshot_tree, proxy_vector = guidance.run_profile_py_direct, guidance.snapshot_tree, guidance.proxy_vector

PRINCIPAL = "ed25519:" + "11" * 32
AGENT = "ed25519:" + "22" * 32
OTHER = "ed25519:" + "33" * 32
IDS = ["sha256:" + digit * 64 for digit in "abc"]
HARD_NAME = "-Va\"l\\ \u200cé $(x) `y` \\u0041"
AT = "2028-02-29T23:59:59Z"
AT_SECOND = 1835481599
LAST_SECOND = 253402300799

ADAPTER = r'''#!/usr/bin/python3 -I
"""Inert recording adapter. Writers only receive synthetic fixture output."""
import json, os, subprocess, sys
REAL, BASE = @REAL@, @BASE@
args = sys.argv[1:]
key = args[0] if args else ""
if key == "preview-revocation":
    key = "timestamp" if args[1].startswith("--timestamp-only") else "render"
with open(BASE + "/log", "a+", encoding="utf-8") as log:
    log.seek(0)
    nth = 1 + sum(json.loads(line).get("key") == key for line in log)
    log.write(json.dumps({"key": key, "argv": args, "nth": nth}) + "\n")
with open(BASE + "/control", encoding="utf-8") as stream:
    control = json.load(stream)
for rule in control["rules"]:
    if rule["key"] == key and rule.get("nth", nth) == nth and rule.get("arg", "") in " ".join(args):
        sys.stdout.buffer.write(bytes.fromhex(rule.get("stdout", "")))
        sys.stderr.write(rule.get("stderr", ""))
        sys.exit(rule.get("status", 0))
if key in ("sign", "request", "revoke"):
    path = args[args.index("--out") + 1]
    if control.get("swap"):
        os.unlink(path)
    with open(path, "r+b" if not control.get("swap") else "xb") as out:
        out.write(bytes.fromhex(control["output"]))
    sys.exit(control["status"])
if key == "keygen":
    with open(os.open(args[args.index("--out") + 1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        out.write("inert key stand-in\n")
if key in ("fmt", "render", "timestamp", "verify", "audit", "keyid"):
    os.execv(REAL, [REAL, *args])
'''


def quoted(name: str) -> str:
    """Independent canonical quoting oracle."""
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def draft_text(name: str, principal: str = PRINCIPAL, agent: str = AGENT) -> str:
    return (f'HANDFEST v1\nFROM human {quoted(name)} (key: {principal})\nTO agent "agent-custom" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo "handfest"\nLIMIT 5 calls\n')


def revocation_text(name: str, target: str, reason: str | None = None, kind: str = "human", at: str = AT) -> str:
    noun = "mandate" if target.startswith("sha256:") else "key"
    tail = "" if reason is None else f"REASON {quoted(reason)}\n"
    return f"HANDFEST REVOKE v1\nBY {kind} {quoted(name)} (key: {PRINCIPAL})\nTARGET {noun} {target}\nEFFECTIVE {at}\n{tail}"


def envelope(words: str, start: int, end: int, **changes: object) -> dict[str, object]:
    fields = {"canonical_words": words, "anchor_id": "fixture", "assurance": "local_key", "actor_kind": "human",
              "signer_key": PRINCIPAL, "valid_from": start, "valid_until": end, "signature_hex": "ab" * 64}
    return {**fields, **changes}


def block(text: str, name: str) -> str:
    found = re.findall(rf"^```bash\n((?:(?!^```$).*\n)*?.*<<'{name}'.*\n(?:.*\n)*?)^```$", text, re.M)
    assert len(found) == 1, f"expected one {name} block, got {len(found)}"
    return found[0]


class Home:
    """One real installation, provisioned for the adapter, with ordinary inputs."""

    def __init__(self, base: Path, real: str, name: str = HARD_NAME, prefix: str = "sel ünt") -> None:
        self.base, self.name = base, name
        self.user, self.root = base / "user", base / prefix
        self.user.mkdir()
        done = run_installer(str(self.user), ["--handfest-home", str(self.root)])
        assert done.returncode == 0, done.stderr
        self.skills = guidance.skill_paths(str(self.user))
        self.handoff = done.stdout.decode("utf-8")
        self.adapter = base / "handfest adapter"
        self.adapter.write_text(ADAPTER.replace("@REAL@", repr(real)).replace("@BASE@", repr(str(base))), encoding="utf-8")
        self.adapter.chmod(0o755)
        self.control()
        self.signer = base / "key with space.json"
        self.signer.write_text("inert\n")
        create_initialized_ledger(self.root / "state" / "handfest-ledger.sqlite")
        self.profile = make_profile(str(self.root), principal_name=name, principal_key_id=PRINCIPAL, signer_kind="local-ed25519", signer_hint=str(self.signer), agent_key_id=AGENT)
        write_profile(str(self.root), self.profile)
        identity = capture_bin_id(str(self.adapter))
        done = run_provision_block(self.skills["agy"].read_text(), str(self.adapter), identity, str(base))
        assert done.returncode == 0, done.stderr
        self.mandates = self.root / "mandates"

    def control(self, output: object = b"", status: int = 0, rules: list[dict[str, object]] | None = None, swap: bool = False) -> None:
        raw = output if isinstance(output, bytes) else json.dumps(output, ensure_ascii=False).encode("utf-8")
        (self.base / "control").write_text(json.dumps({"output": raw.hex(), "status": status, "rules": rules or [], "swap": swap}))
        (self.base / "log").write_text("")

    def log(self) -> list[dict[str, object]]:
        return [json.loads(line) for line in (self.base / "log").read_text().splitlines()]

    def calls(self, key: str) -> list[list[str]]:
        return [entry["argv"] for entry in self.log() if entry["key"] == key]

    def script(self, source: str = "agy") -> str:
        text = self.handoff if source == "handoff" else self.skills[source].read_text(encoding="utf-8")
        return guidance.reader_script(text) + block(text, "HANDFEST_OPERATOR_PY")

    def pending(self) -> list[str]:
        return [entry.name for entry in self.mandates.iterdir() if entry.name.endswith(".pending")]


SHOW = '\nstatus=$?\nprintf "%s\\n" "${handfest_published-UNSET}"\nexit "$status"\n'


RECORDER = r'''#!/usr/bin/python3 -I
"""Record every call. Only read-only commands reach the built CLI."""
import json, os, sys
with open(@LOG@, "a", encoding="utf-8") as log:
    log.write(json.dumps(sys.argv) + "\n")
if os.path.exists(@LOG@ + ".move"):
    link, target = json.load(open(@LOG@ + ".move"))
    os.unlink(link)
    os.symlink(target, link)
if sys.argv[1:2] in (["fmt"], ["audit"], ["keyid"], ["verify"]):
    os.execv(@REAL@, [@REAL@, *sys.argv[1:]])
'''
PUBLIC_NAMES = ("handfest_bin handfest_bin_id profile_path handfest_init_dir handfest_first_path principal_name_q principal_key_id "
                "agent_name_q agent_key_id signer_kind signer_hint mandates_dir ledger_path policy_map_path").split()
COMPANIONS = ("-journal", "-wal", "-shm", ".checkpoints.jsonl")
NEVER_CREATED = {"ledger": "state/handfest-ledger.sqlite", "policy": "policy-map.json", "none": None}
REVIEWED_ACTOR = "ed25519:" + "22" * 32


class Model:
    """A never-installed home in a new directory, with one leaf that was never created."""

    def __init__(self, base: Path, real: str, never: str = "none", root: Path | None = None, spelling: Path | None = None) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="model-", dir=base))
        self.root = root or self.base / "chosen 'home'"
        self.spelling = spelling or self.root
        for name in ("mandates", "state", "hooks", "templates"):
            (self.root / name).mkdir(parents=True)
        for path in (self.root, self.root / "state"):
            path.chmod(0o700)
        example = (REPO_ROOT / "plugins" / "policy-map.example.json").read_bytes()
        (self.root / "templates" / "policy-map.example.json").write_bytes(example)
        if never != "policy":
            (self.root / "policy-map.json").write_bytes(example)
        if never != "ledger":
            create_initialized_ledger(self.root / "state" / "handfest-ledger.sqlite")
        self.log = self.base / "calls"
        self.program = self.base / "approved handfest"
        self.program.write_text(RECORDER.replace("@LOG@", repr(str(self.log))).replace("@REAL@", repr(real)), encoding="utf-8")
        self.program.chmod(0o755)
        self.profile = make_profile(str(self.spelling))
        write_profile(str(self.root), self.profile)
        st = self.root.stat()
        self.root_id = f"{st.st_dev}:{st.st_ino}"
        self.identity = capture_bin_id(str(self.program))
        self.provision()

    def provision(self) -> None:
        record = self.root / "profile-reader.v1.confirmed"
        record.write_text(f"v1:{os.fsencode(self.spelling).hex()}:{self.root_id}:{self.identity}\n", encoding="ascii")
        record.chmod(0o600)

    def script(self) -> str:
        return (f"handfest_home={shlex.quote(str(self.spelling))}\nhandfest_root_id='{self.root_id}'\n" + extract_common_reader_from_installer())

    def bash(self, command: str, *args: str, strict: bool = False, before: str = "", cwd: Path | None = None, extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
        body = ("set -euo pipefail\n" if strict else "") + self.script() + before + command
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", **(extra or {})}
        return subprocess.run(["bash", "-c", body, "_", *args], cwd=cwd or self.base, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)

    def probe(self, call: str, strict: bool = False, before: str = "") -> tuple[str, str, dict[str, str]]:
        """Seed every public variable, run one call and return its refusal, status and the visible variables."""
        self.log.unlink(missing_ok=True)
        seed = "".join(f"{name}=STALE\n" for name in PUBLIC_NAMES)
        report = "".join(f'[[ -z "${{{name}+x}}" ]] || printf "%s\\0%s\\0" {name} "${name}"\n' for name in PUBLIC_NAMES)
        done = self.bash(f"{seed}if {call}; then rc=0; else rc=$?; fi\n{report}exit $rc", strict=strict, before=before)
        words = done.stdout.decode("utf-8").split("\0")[:-1]
        return done.stderr.decode("utf-8").strip(), str(done.returncode), dict(zip(words[::2], words[1::2]))

    def calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []


FULL_CALLS = ("handfest_load_public", "handfest_load_audited", "handfest_load_writable")
FIRST_CALLS = {f"handfest_first_ledger {REVIEWED_ACTOR}": "state/handfest-ledger.sqlite", "handfest_first_policy": "policy-map.json", "handfest_first_witness": "state/witnessed-ledger.sqlite"}


def expected_refusal(never: str, call: str) -> str:
    """Return the independent expectation for one call on a home with one missing leaf."""
    wants = call.split()[0].rsplit("_", 1)[1]
    if never == "ledger":
        return "" if wants == "ledger" else "reader.ledger.missing"
    if wants == "ledger":
        return "reader.ledger.occupied"
    if never == "policy":
        return "" if wants == "policy" else "reader.policy.missing"
    return "reader.policy.occupied" if wants == "policy" else ""


def operation_trial(base: Path, real: str, never: str, strict: bool) -> None:
    model = Model(base, real, never)
    before = snapshot_tree(model.root)
    for call in (*FULL_CALLS, "handfest_inspect_ledger", "handfest_inspect_policy", *FIRST_CALLS):
        error, status, seen = model.probe(call, strict)
        where = (never, call, strict, error)
        assert all(entry[1] in ("fmt", "audit") for entry in model.calls()), where
        refusal = expected_refusal(never, call)
        assert (error, status) == (refusal, "1" if refusal else "0"), where
        if refusal or "inspect" in call:
            assert seen == {}, where
        elif call in FULL_CALLS:
            assert seen["ledger_path"] == str(model.root / "state/handfest-ledger.sqlite") and len(seen) == 12, where
            assert [entry[1] for entry in model.calls()].count("audit") == (call != "handfest_load_public"), where
        else:
            assert seen == {"handfest_bin": str(model.program), "handfest_bin_id": model.identity, "handfest_first_path": str(model.root / FIRST_CALLS[call])}, where
    assert snapshot_tree(model.root) == before
    if never == "none":
        return
    if never == "ledger":
        create_initialized_ledger(model.root / NEVER_CREATED[never])
    else:
        (model.root / NEVER_CREATED[never]).write_text('{"tools":{}}\n')
    assert model.probe("handfest_load_audited", strict)[:2] == ("", "0"), "restoring the one leaf restores ordinary use"


def test_operation_matrix(base: Path, real: str) -> None:
    """Run every operation with each leaf missing. Only the matching one may name its destination."""
    with ThreadPoolExecutor(max_workers=6) as pool:
        for future in [pool.submit(operation_trial, base, real, never, strict) for never in NEVER_CREATED for strict in (False, True)]:
            future.result()
    ok("SC-007 eight operations against each missing leaf in both shell modes with cleared values and no writes")


def test_operation_arguments(base: Path, real: str) -> None:
    """Refuse wrong selectors before any file or parser, and count parser calls for the reviewed actor."""
    model = Model(base, real, "ledger")
    profile = str(model.root / "profile.json")
    good, other = REVIEWED_ACTOR, "ed25519:" + "44" * 32

    def run(*operation: str) -> tuple[int, bytes, str, int]:
        model.log.unlink(missing_ok=True)
        done = run_profile_py_direct(profile, str(model.program), model.root_id, model.identity, str(model.base), operation=operation)
        return done.returncode, done.stdout, done.stderr.decode().strip(), len(model.calls())

    for operation in ((), ("",), ("audit",), ("profile",), ("ordinary", good), ("bootstrap", ""), ("first-ledger",), ("first-ledger", good, good),
                      ("inspect-ledger", good), ("first-policy", good), ("ordinary", "bootstrap"), ("Ordinary",)):
        assert run(*operation) == (1, b"", "reader.operation.invalid", 0), operation
    destination = os.fsencode(f"FIRST-LEDGER-V1\n{model.root}/state/handfest-ledger.sqlite\n")
    assert run("first-ledger", good) == (0, destination, "", 3)
    assert run("first-ledger", other) == (1, b"", "reader.actor.invalid", 3)
    for bad, count in (("", 0), ("a,b:c", 0), ("ed25519:<hex>", 0), ("no-colon", 3)):
        assert run("first-ledger", bad) == (1, b"", "reader.actor.invalid", count), bad
    assert run("inspect-ledger") == (0, b"MISSING-LEDGER-V1\n", "", 2)
    for field, value, code, count in (("principal_key_id", "no-colon", "key", 1), ("agent_key_id", "no-colon", "key", 2), ("agent_key_id", other, "actor", 3)):
        write_profile(str(model.root), {**model.profile, field: value})
        assert run("first-ledger", good) == (1, b"", f"reader.{code}.invalid", count), field
    write_profile(str(model.root), model.profile)
    assert run("first-ledger", good) == (0, destination, "", 3)
    for call in ("handfest_first_ledger", "handfest_first_ledger ''", f"handfest_first_ledger {good} x", "handfest_load_public ordinary"):
        error, status, seen = model.probe(call)
        assert status == "1" and seen == {} and not model.calls(), (call, error)
    ok("SC-007 selector arity, unknown modes and one, two or three parser calls for the reviewed actor")


def test_first_use_companions(base: Path, real: str) -> None:
    """One leftover companion of either database withholds every first use and setup."""
    ledger, full = Model(base, real, "ledger"), Model(base, real)
    for model, name, call, code in ((ledger, "handfest-ledger.sqlite", f"handfest_first_ledger {REVIEWED_ACTOR}", "reader.ledger.occupied"),
                                    (ledger, "handfest-ledger.sqlite", "handfest_inspect_ledger", "reader.ledger.occupied"),
                                    (full, "witnessed-ledger.sqlite", "handfest_first_witness", "reader.witness.occupied")):
        for suffix in ("", *COMPANIONS) if name.startswith("witnessed") else COMPANIONS:
            for dangling in (False, True):
                entry = model.root / "state" / (name + suffix)
                entry.symlink_to("/nonexistent") if dangling else entry.write_bytes(b"left over")
                before = snapshot_tree(model.root)
                assert model.probe(call) == (code, "1", {}), (name, suffix, dangling)
                assert snapshot_tree(model.root) == before
                entry.unlink()
        assert model.probe(call)[1] == "0"
    (ledger.root / "profile.json").unlink()
    for suffix in COMPANIONS:
        entry = ledger.root / "state" / ("handfest-ledger.sqlite" + suffix)
        entry.write_bytes(b"left over")
        assert ledger.probe("handfest_prepare_init") == ("setup.ledger.remnant", "1", {}), suffix
        entry.unlink()
    error, status, seen = ledger.probe("handfest_prepare_init")
    assert (error, status, seen["handfest_init_dir"]) == ("", "0", str(ledger.root))
    ok("SC-007 every transaction companion and checkpoint withholds first use and init, then restores")


def test_restricted_framing(base: Path, real: str) -> None:
    """The Bash side accepts one exact result for each operation and nothing else."""
    model, foreign = Model(base, real, "ledger"), Model(base, real)
    good = f"FIRST-LEDGER-V1\n{model.root}/state/handfest-ledger.sqlite\n"
    shim = ('python3() { case " $* " in *" --lookup "*) printf "%s\\n" /confirmed six ;; ' '*) printf "%s" "$wire"; return "$producer" ;; esac; }\n')
    full = "".join(f"value{i}\n" for i in range(9))
    for wire, producer, passes in ((good, 0, True), (good, 1, False), (good, 3, False), (good[:-1], 0, False), (good + "x\n", 0, False), (good + "x", 0, False),
            (good + "END-PROFILE-V1\n", 0, False), (good.replace("LEDGER", "POLICY"), 0, False), ("MISSING-LEDGER-V1\n", 0, False),
            (full, 0, False), ("", 0, False), (good.replace("handfest-ledger", "witnessed-ledger"), 0, False), (good.replace(str(model.root), str(foreign.root)), 0, False)):
        before = shim + f"wire={shlex.quote(wire)}\nproducer={producer}\n"
        error, status, seen = model.probe(f"handfest_first_ledger {REVIEWED_ACTOR}", before=before)
        assert (status == "0") == passes and bool(seen) == passes, (wire, producer, error)
    for call in ("handfest_load_public", "handfest_inspect_ledger", "handfest_first_policy"):
        found = model.probe(call, before=shim + f"wire={shlex.quote(good)}\nproducer=0\n")
        assert found == ("reader.result.invalid", "1", {}), call
    ok("SC-007 crossed tags, foreign roots, framing faults and failed producers never release a destination")


def test_physical_bytes(base: Path, real: str) -> None:
    """An alias with printable bytes never hides an unusable physical home."""
    for number, byte in enumerate((b"\xff", b"\r", b"\n", b"\t", b"\x0c")):
        holder = base / f"bytes-{number}"
        parent, alias = holder / os.fsdecode(b"bad" + byte), holder / "printable"
        parent.mkdir(parents=True)
        alias.symlink_to(parent)
        for never, calls in (("none", ("handfest_load_public", "handfest_prepare_init", "handfest_first_witness")),
                             ("ledger", (f"handfest_first_ledger {REVIEWED_ACTOR}", "handfest_inspect_ledger")), ("policy", ("handfest_first_policy",))):
            model = Model(base, real, never, root=parent / f"home {never}", spelling=alias / f"home {never}")
            for call in calls:
                assert model.probe(call) == ("reader.path.invalid", "1", {}) and not model.calls(), (byte, call)
    # The installer accepts a form feed, but setup of that home refuses before any init operand.
    user, plain, odd = base / "alias user", base / "plain", base / "form\x0cfeed"
    for path in (user, plain, odd):
        path.mkdir()
    for target, expected in ((odd, b""), (plain, os.fsencode(plain))):
        alias = base / f"alias to {len(target.name)}"
        alias.symlink_to(target)
        done = run_installer(str(user), ["--handfest-home", str(alias)])
        assert done.returncode == 0
        for number, text in enumerate(four_copies(user, done.stdout)):
            if number == 0 and expected:
                assert run_provision_block(text, real, capture_bin_id(real), str(base)).returncode == 0
            found = invoke(text, 'handfest_prepare_init && printf %s "$handfest_init_dir"', base)
            assert found.stdout == expected and found.returncode == (0 if expected else 1), (target, found)
            assert expected or found.stderr == b"reader.path.invalid\n"
    ok("SC-007 raw FF, CR, LF, tab and form feed behind an alias stop every operation and all four copies before init")


def test_root_aliases(base: Path, real: str) -> None:
    """Profile aliases are inputs only, and a moved trusted traversal stops the reader."""
    selected, other = Model(base, real), Model(base, real)
    for model, text in ((selected, b"selected"), (other, b"other")):
        (model.root / "mandates" / "sentinel").write_bytes(text)
    for field, suffix in (("mandates_dir", "mandates"), ("ledger_path", "state/handfest-ledger.sqlite"), ("policy_map_path", "policy-map.json")):
        alias = selected.base / f"alias {field}"
        alias.symlink_to(selected.root)
        for spelling in (f"{alias}/./{suffix}", f"{selected.base}//chosen 'home'///{suffix}", f"{selected.root}/../chosen 'home'/{suffix}"):
            write_profile(str(selected.root), {**selected.profile, field: spelling})
            assert selected.probe("handfest_load_public")[2][field] == f"{selected.root}/{suffix}", spelling
        write_profile(str(selected.root), {**selected.profile, field: f"{alias}/{suffix}"})
        done = selected.bash('handfest_load_public || exit 1\nrm -- "$1" && ln -s -- "$2" "$1"\ncat -- "$mandates_dir/sentinel"\n'
                             '[[ "$ledger_path" -ef "$3/state/handfest-ledger.sqlite" && "$policy_map_path" -ef "$3/policy-map.json" ]]',
                             str(alias), str(other.root), str(selected.root))
        assert (done.returncode, done.stdout) == (0, b"selected"), (field, done)
        assert selected.probe("handfest_load_public")[0] == "reader.path.mismatch", "the retargeted alias now names another home"
        for bad in (f"{selected.root}/{suffix}/", f"{selected.root}/{suffix}/.", f"{selected.root}/mandates/../{suffix}", f"{other.root}/{suffix}"):
            write_profile(str(selected.root), {**selected.profile, field: bad})
            assert selected.probe("handfest_load_public") == ("reader.path.mismatch", "1", {}), (field, bad)
        write_profile(str(selected.root), selected.profile)
    way, target = selected.base / "way", selected.base / "bound"
    way.symlink_to(target)
    bound = Model(base, real, root=target, spelling=way)
    assert bound.probe("handfest_load_public")[1] == "0"
    Path(f"{bound.log}.move").write_text(json.dumps([str(way), str(other.root)]))
    for calls in (1, 0):  # moved during the first parser call, then already moved
        assert bound.probe("handfest_load_public") == ("reader.root.identity", "1", {}) and (len(bound.calls()) > 0) == bool(calls)
    ok("SC-007 retargeted profile aliases keep the selected bytes and a moved trusted traversal stops lookup")


def test_diagnostics(base: Path, real: str) -> None:
    """Each failure has its own fixed line without a path or a private value."""
    model = Model(base, real)
    record, profile = model.root / "profile-reader.v1.confirmed", model.root / "profile.json"
    raw, text = record.read_bytes(), profile.read_text(encoding="utf-8")

    def expect(code: str) -> None:
        for strict in (False, True):
            assert model.probe("handfest_load_public", strict) == (code, "1", {}), code

    record.unlink()
    expect("reader.confirmation.missing")
    for bad in (raw[:-1], raw + b"\n", raw.replace(b"v1:", b"v2:"), b"PRIVATE-MARKER\n", raw.replace(model.root_id.encode(), b"1:2")):
        record.write_bytes(bad)
        record.chmod(0o600)
        expect("reader.confirmation.invalid")
    fields = raw[:-1].split(b":")
    for place, field in enumerate(fields):
        record.write_bytes(b":".join([*fields[:place], field + b"61", *fields[place + 1:]]) + b"\n")
        expect("reader.confirmation.invalid" if place < 4 else "reader.executable.identity")
    record.write_bytes(raw)
    record.chmod(0o640)
    expect("reader.confirmation.invalid")
    record.chmod(0o600)
    profile.write_text(text.replace("handfest.profile/v1", "PRIVATE-MARKER"))
    expect("reader.profile.schema")
    profile.unlink()
    expect("reader.profile.missing")
    profile.symlink_to("/nonexistent")
    expect("reader.profile.file")
    profile.unlink()
    write_profile(str(model.root), model.profile)
    for name in ("mandates", "state"):
        (model.root / name).rename(model.root / "kept")
        (model.root / name).symlink_to(model.root / "kept")
        expect("reader.directory.invalid")
        (model.root / name).unlink()
        (model.root / "kept").rename(model.root / name)
    assert model.probe("handfest_load_public")[1] == "0"
    model.program.write_bytes(model.program.read_bytes() + b"#")
    expect("reader.executable.identity")
    ok("SC-007 distinct fixed diagnostics without private values and a clean restored lookup")


def test_anchored_operands(base: Path, real: str) -> None:
    """The installed file check resolves the parent physically and keeps the final name."""
    model = Model(base, real)
    caller, oldpwd, cdpath = base / "caller", base / "oldpwd_decoy", base / "cdpath_decoy"
    for place in (caller / "-", oldpwd, cdpath / "-"):
        place.mkdir(parents=True)
        (place / "principal.pub").write_text("inert\n", encoding="utf-8")
    env = {"OLDPWD": str(oldpwd), "CDPATH": str(cdpath)}

    def anchor(kind: str, path: str, cwd: Path = caller) -> subprocess.CompletedProcess[bytes]:
        return model.bash('handfest_anchor_file "$1" "$2" && printf %s "$handfest_file"', kind, path, cwd=cwd, extra=env)

    physical = os.path.realpath(caller)
    tabbed = caller / "tab\tdir"
    tabbed.mkdir()
    (tabbed / "k\t.pub").write_text("inert\n", encoding="utf-8")
    (caller / "linked").symlink_to(caller / "-")
    (caller / "-key.json").write_text("inert\n", encoding="utf-8")
    for given, expected in (("-/principal.pub", "/-/principal.pub"), ("./-/principal.pub", "/-/principal.pub"),
                            ("linked/principal.pub", "/-/principal.pub"), ("tab\tdir/k\t.pub", "/tab\tdir/k\t.pub"),
                            ("-key.json", "/-key.json"), ("/" + str(caller) + "/-key.json", "/-key.json")):
        found = anchor("principal", given)
        assert found.returncode == 0 and found.stdout.decode() == physical + expected, (given, found)
    # A public companion alone identifies an SSH key. A handle without one does not.
    only_public, only_handle = caller / "one.pub", caller / "two"
    only_public.write_text("inert\n", encoding="utf-8")
    only_handle.write_text("inert\n", encoding="utf-8")
    for given, status in (("one", 0), ("one.pub", 0), ("two", 1), ("missing", 1)):
        found = anchor("ssh", given)
        assert found.returncode == status and found.stdout.decode() == (physical + "/" + given if status == 0 else "")
    (caller / "agent link").symlink_to(only_handle)
    os.link(only_handle, caller / "agent twin")
    for kind, given in (("agent", "agent link"), ("agent", "two"), ("new", "two"), ("new", "nowhere/x"), ("principal", ".."), ("other", "two")):
        found = anchor(kind, given)
        assert (found.returncode, found.stdout, found.stderr) == (1, b"", b"setup.file.invalid\n"), (kind, given, found)
    assert anchor("new", "fresh").stdout.decode() == physical + "/fresh" and not (caller / "fresh").exists()
    ok("SC-003 physical parent operands with dash, tab, alias, companion and agent controls")


def test_reader_operations(handfest_bin: str) -> None:
    parts = (test_operation_matrix, test_operation_arguments, test_first_use_companions, test_restricted_framing, test_anchored_operands, test_physical_bytes, test_root_aliases, test_diagnostics)
    with tempfile.TemporaryDirectory() as td, ThreadPoolExecutor(max_workers=4) as pool:
        for number, part in enumerate(parts):
            (Path(td) / str(number)).mkdir()
        for future in [pool.submit(part, Path(td) / str(number), handfest_bin) for number, part in enumerate(parts)]:
            future.result()


CAPTURED: list[dict[str, object]] = []
START, END = "2026-11-24T17:00:00Z", "2026-11-25T01:00:00Z"
START_SECOND, END_SECOND = 1795539600, 1795568400
REVOKERS = {"key": (OTHER, ["--target-key", OTHER]), "digest": (IDS[0], ["--target-mandate", IDS[0]]),
            "file": (IDS[2], ["--chain", "root.signed.json", "--chain-id", IDS[0], "--chain", "mid.signed.json", "--chain-id", IDS[1],
                              "--chain", "leaf.signed.json", "--chain-id", IDS[2]])}


class Desk:
    """One provisioned home with a draft, a three-file chain and a socket for writer trials."""

    def __init__(self, base: Path, real: str, name: str = HARD_NAME) -> None:
        self.home = Home(Path(tempfile.mkdtemp(prefix="d", dir=base)), real, name)
        self.mandates, self.words = self.home.mandates, draft_text(name)
        (self.mandates / "draft.hf").write_text(self.words, encoding="utf-8")
        for leaf_file in ("root", "mid", "leaf"):
            (self.mandates / f"{leaf_file}.signed.json").write_text(f'{{"inert":"{leaf_file}"}}\n')
        self.socket = self.home.base / "s"
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(self.socket))
        self.verified = {"key": "verify", "stdout": json.dumps({"status": "verified", "hops": 3, "chain_ids": IDS}).encode().hex()}
        self.program = self.home.script()

    def altered(self, *changes: tuple[str, str]) -> str:
        """Return the installed text with exact single changes, for controls only."""
        text = self.program
        for old, new in changes:
            assert text.count(old) == 1, f"expected one {old!r}"
            text = text.replace(old, new)
        return text

    def case(self, route: str, reason: str | None = "-x", record: bool = False, start: str = "=" + START, end: str = "=" + END, effective: str = AT) -> tuple[str, list[str], dict[str, object]]:
        """Return one shell command, its arguments and the synthetic envelope a correct writer would produce."""
        if route in ("sign", "request"):
            command = [f"handfest_{route}", "draft.hf", "out.json", "--by-kind", "human", "--valid-from" + start, "--valid-until" + end]
            command += ["--socket", str(self.socket)] if route == "request" else []
            return "\"$@\"", command, envelope(self.words, START_SECOND, END_SECOND)
        target, selector = REVOKERS[route]
        command = ["handfest_revoke", "out.json", *selector, "--by-kind", "human", "--by-name-token", json.dumps(self.home.name, ensure_ascii=False), "--by-key", PRINCIPAL, "--effective", effective]
        command += [f"--reason={reason}"] if reason is not None else []
        command += ["--record"] if record else []
        command += ["--valid-from" + start] * (start != "=" + START) + ["--valid-until" + end] * (end != "=" + END)
        return "\"$@\"", command, envelope(revocation_text(self.home.name, target, reason, at=effective), AT_SECOND, LAST_SECOND)

    def run(self, case: tuple[str, list[str], dict[str, object]], output: object = None, status: int = 0, rules: tuple = (), changes: tuple = (), first: bool = False, **options) -> Terminal:
        ordered = [*rules, self.verified] if first else [self.verified, *rules]
        self.home.control(case[2] if output is None else output, status, ordered)
        return Terminal(self.home, case[0] + SHOW, case[1], script=self.altered(*changes), **options)

    def refuses(self, code: str, case, prior: bytes | None = None, writers: int = 0, **options) -> Terminal:
        """Require one refusal, no publication, the prior file or its absence, and clean private files."""
        target = self.mandates / "out.json"
        target.unlink(missing_ok=True)
        if prior is not None:
            target.write_bytes(prior)
            case = (case[0], [*case[1], "--replace"] if "--" not in case[1] else case[1], case[2])
        before = snapshot_tree(self.home.root), target.stat().st_ino if prior is not None else None
        found = self.run(case, **options)
        assert found.status == 1 and found.out == b"UNSET\n", (code, found.status, found.out, found.err)
        expected = [code] + ["operator.ledger.unreconciled"] * (writers and "--record" in case[1])
        assert found.refusal.split("\n") == expected, (expected, found.refusal)
        assert sum(len(self.home.calls(key)) for key in ("sign", "request", "revoke")) == writers, self.home.log()
        assert (snapshot_tree(self.home.root), target.stat().st_ino if prior is not None else None) == before, "a refusal changed a file"
        return found

    def succeeds(self, case, **options) -> Terminal:
        target = self.mandates / "out.json"
        if "--replace" not in case[1]:
            target.unlink(missing_ok=True)
        found = self.run(case, **options)
        assert found.status == 0 and found.out == os.fsencode(f"{target}\n"), (found.status, found.err)
        assert json.loads(target.read_bytes()) == case[2] and stat.S_IMODE(target.stat().st_mode) == 0o600 and target.stat().st_nlink == 1
        assert self.home.pending() == []
        return found


def expected_vector(desk: Desk, route: str, reason: str | None, record: bool, start: str | None, end: str | None) -> list[str]:
    """Independent expectation of the one writer call, without the private output name."""
    root, limits = desk.home.root, [f"--valid-from={start}"] * (start is not None) + [f"--valid-until={end}"] * (end is not None)
    signer = [f"--key={desk.home.signer}"]
    if route == "sign":
        return ["sign", "--mandate", f"{root}/mandates/draft.hf", *signer, *limits, "--out"]
    if route == "request":
        return ["request", "--socket", str(desk.socket), "--mandate", f"{root}/mandates/draft.hf", *limits, "--out"]
    target = ["--mandate", f"{root}/mandates/leaf.signed.json"] if route == "file" else REVOKERS[route][1]
    why, ledger = [f"--reason={reason}"] * (reason is not None), ["--ledger", f"{root}/state/handfest-ledger.sqlite"] * record
    return ["revoke", *target, "--effective", AT, "--by-kind", "human", f"--by-name={desk.home.name}", *why, *signer, *limits, *ledger, "--out"]


def check_writer_route(desk: Desk, route: str, reason: str | None, record: bool) -> None:
    """One route previews twice around its consent and hands over exactly one vector."""
    case = desk.case(route, reason, record)
    found = desk.succeeds(case)
    order = [entry["key"] for entry in desk.home.log() if entry["key"] in ("render", "timestamp", "consent", "sign", "request", "revoke")]
    half = ["timestamp", "timestamp"] + ["render"] * (route in REVOKERS)
    writer = "revoke" if route in REVOKERS else route
    assert order == [*half, "consent", *half, writer], (route, order)
    previews = desk.home.calls("render")
    assert len(previews) == 2 * (route in REVOKERS) and previews[:1] == previews[1:], route
    if previews:
        assert f"--by-name={desk.home.name}" in previews[0] and "--effective" in previews[0] and AT in previews[0]
    call, = desk.home.calls(writer)
    limits = (None, None) if route in REVOKERS else (START, END)
    assert call[:-1] == expected_vector(desk, route, reason, record, *limits), call
    assert Path(call[-1]).parent == desk.mandates and call[-1].endswith(".pending")
    shown = found.shown.decode("utf-8").replace("\r\n", "\n")
    assert all(f"| {row}\n" in shown for row in case[2]["canonical_words"].splitlines()) and found.prompts == 1
    CAPTURED.append(vector_record(call, *limits, *((None, None) if route in REVOKERS else (START_SECOND, END_SECOND))))


def test_writer_routes(base: Path, real: str) -> None:
    """Every route previews twice around one consent, then hands one exact vector to one writer."""
    desk = Desk(base, real)
    ledger = desk.home.root / "state" / "handfest-ledger.sqlite"
    before = ledger.read_bytes()
    routes = [("sign", None, False), ("request", None, False)]
    routes += [(route, reason, record) for route in REVOKERS for reason in (None, 'Ü "q" \\ -x') for record in (False, True)]
    for choice in routes:
        check_writer_route(desk, *choice)
    assert ledger.read_bytes() == before, "no trial writes the ledger"
    ok("SC-005 sign, request and three revocation selectors in both ledger modes hand over one exact reviewed vector")


def vector_record(call: list[str], start: str | None, end: str | None, first: int | None, last: int | None) -> dict[str, object]:
    return {"argv": ["handfest", *call], "command": call[0], "valid_from": start, "valid_until": end, "from_seconds": first,
            "until_seconds": last, "ledger": call[call.index("--ledger") + 1] if "--ledger" in call else None, "error": None}


def spread(base: Path, real: str, trials: list) -> None:
    """Run independent trials on four desks at once."""
    def work(share: list) -> None:
        desk = Desk(base, real)
        for trial in share:
            trial(desk)
    with ThreadPoolExecutor(max_workers=4) as pool:
        for future in [pool.submit(work, trials[number::4]) for number in range(4)]:
            future.result()


def rule(key: str, nth: int | None = None, stdout: bytes = b"", stderr: str = "", status: int = 0) -> dict[str, object]:
    found: dict[str, object] = {"key": key, "stdout": stdout.hex(), "stderr": stderr, "status": status}
    return found if nth is None else {**found, "nth": nth}


def octets(words: str) -> bytes:
    return json.dumps(list(words.encode("utf-8")), separators=(",", ":")).encode() + b"\n"


KINDS = (("sign", False), ("file", True))


def malformed_outputs(good: dict[str, object]) -> list[bytes]:
    """One structural fault at a time in an otherwise complete same-kind envelope."""
    raw = json.dumps(good, ensure_ascii=False).encode("utf-8")
    faults = [b"", b"{", b"not json", raw[:-9], raw + raw, raw[:-1] + b',"extra":1}', b"[" + raw + b"]", raw.replace(b"fixture", b"\xff"),
              raw[:-1] + b',"anchor_id":"x"}', raw[:-1] + b',"anchor\\u005fid":"x"}', raw.replace(b'"fixture"', b'"\\ud800"')]
    for name, value in good.items():
        faults.append(json.dumps({key: item for key, item in good.items() if key != name}).encode())
        wrong = [None, 7, ""] if isinstance(value, str) else [None, "7", True, 1.5, 2**63, -(2**63) - 1]
        faults += [json.dumps({**good, name: item}).encode() for item in wrong]
    return faults + [json.dumps({**good, "signature_hex": value}).encode() for value in ("AB", "abc", "xy")]


def test_writer_outputs(base: Path, real: str) -> None:
    """A successful writer status never publishes an incomplete, foreign or changed envelope."""
    trials = []

    def refuse(route: str, record: bool, code: str, change, both: bool = False) -> None:
        for prior in (None, b'{"approved":"earlier"}\n') if both else (None,):
            trials.append(lambda desk: desk.refuses(code, desk.case(route, record=record), prior, 1, output=change(desk.case(route)[2])))

    for route, record in KINDS:
        other = "file" if route == "sign" else "sign"
        for number in range(len(malformed_outputs(envelope("x", 1, 2)))):
            refuse(route, record, "operator.envelope.malformed", lambda good, n=number: malformed_outputs(good)[n], number < 2)
        trials.append(lambda desk, r=route, o=other, k=record: desk.refuses(
            "operator.envelope.kind", desk.case(r, record=k), None, 1, output={**desk.case(r)[2], "canonical_words": desk.case(o)[2]["canonical_words"]}))
        for name, change in (("signer_key", lambda value: OTHER), ("actor_kind", lambda value: "org"), ("valid_from", lambda value: value + 1),
                             ("valid_until", lambda value: value - 1), ("canonical_words", lambda value: value.removesuffix("\n"))):
            refuse(route, record, "operator.envelope." + name, lambda good, n=name, c=change: {**good, n: c(good[n])}, True)
    refuse("sign", False, "operator.envelope.canonical_words", lambda good: {**good, "canonical_words": good["canonical_words"].replace("LIMIT 5", "LIMIT 6")})
    for prefix in ("BY ", "TARGET ", "EFFECTIVE ", "REASON "):
        refuse("file", True, "operator.envelope.canonical_words", lambda good, p=prefix: {
            **good, "canonical_words": "".join(row + "\n" for row in good["canonical_words"].splitlines() if not row.startswith(p))})
    refuse("file", False, "operator.envelope.canonical_words", lambda good: {**good, "canonical_words": good["canonical_words"].replace(IDS[2], IDS[0])})
    for route, record in KINDS:
        trials.append(lambda desk, r=route, k=record: desk.refuses("operator.writer.failed", desk.case(r, record=k), None, 1, status=3))
        trials.append(lambda desk, r=route, k=record: desk.refuses("operator.writer.failed", desk.case(r, record=k), None, 1, output=b'{"part', status=1))
    spread(base, real, trials)
    ok(f"SC-005 {len(trials)} wrong writer results refused with one writer call, no publication and separate ledger reports")


def test_output_controls(base: Path, real: str) -> None:
    """Removing one comparison must change exactly the observation that depends on it."""
    desk = Desk(base, real)
    head = '    for name, expected in (("canonical_words", plan.text.decode("utf-8")), ("signer_key", plan.key),\n'
    case = desk.case("sign")
    changed = {**case[2], "canonical_words": case[2]["canonical_words"].replace("LIMIT 5", "LIMIT 6")}
    for code, old, new, output in (("canonical_words", head, '    for name, expected in (("signer_key", plan.key),\n', changed),
            ("signer_key", head, '    for name, expected in (("canonical_words", plan.text.decode("utf-8")),\n', {**case[2], "signer_key": OTHER}),
            ("actor_kind", '("actor_kind", plan.actor), ("valid_from", window[0])', '("valid_from", window[0])', {**case[2], "actor_kind": "org"}),
            ("valid_until", '("valid_from", window[0]), ("valid_until", window[1])', '("valid_from", window[0])', {**case[2], "valid_until": END_SECOND - 1})):
        (desk.mandates / "out.json").unlink(missing_ok=True)
        assert desk.run(case, output=output, changes=((old, new),)).status == 0, f"control must publish without {old[:40]!r}"
        desk.refuses("operator.envelope." + code, case, None, 1, output=output)
    for route, other in (("sign", "file"), ("file", "sign")):
        case, wrong = desk.case(route), desk.case(other)[2]["canonical_words"]
        output = {**case[2], "canonical_words": wrong}
        desk.refuses("operator.envelope.kind", case, None, 1, output=output)
        kindless = (('    check_kind(found["canonical_words"], plan.kind)\n', ""),)
        desk.refuses("operator.envelope.canonical_words", case, None, 1, output=output, changes=kindless)
        desk.succeeds(case)
    ok("SC-005 removed byte, signer, actor, endpoint and kind comparisons each lose exactly their own refusal")


def test_previews(base: Path, real: str) -> None:
    """Both preview processes must succeed with the same exact text around one fresh consent."""
    trials = []
    for route in REVOKERS:
        for record in (False, True):
            for code, change in (("operator.preview.refused", {"status": 1}), ("operator.preview.refused", {"stderr": "note\n"}), ("operator.preview.changed", {"words": "other reason"})):
                def second(desk, r=route, k=record, c=code, x=change):
                    case = desk.case(r, record=k)
                    words = desk.case(r, x.get("words", "-x"))[2]["canonical_words"]
                    late = rule("render", 2, octets(words), x.get("stderr", ""), x.get("status", 0))
                    desk.refuses(c, case, rules=(late,))
                    keys = [entry["key"] for entry in desk.home.log()]
                    assert keys.count("render") == 2 and keys.index("render") < keys.index("consent") < len(keys) - keys[::-1].index("render") - 1
                    calls = desk.home.calls("render")
                    assert calls[0] == calls[1]
                trials.append(second)
    good = revocation_text(HARD_NAME, OTHER, "-x")
    for first in (dict(status=1, stdout=octets(good)), dict(stderr="x", stdout=octets(good)), dict(stdout=b""), dict(stdout=b"{}\n"), dict(stdout=b"[true,10]\n"),
                  dict(stdout=b"[1.5,10]\n"), dict(stdout=b"[-1,10]\n"), dict(stdout=b"[256,10]\n"), dict(stdout=b"[255,10]\n"), dict(stdout=octets(good) * 2),
                  dict(stdout=octets(good)[:-1]), dict(stdout=octets(good[:-1])), dict(status=2, stderr="error: unrecognized subcommand\n")):
        trials.append(lambda desk, f=first: desk.refuses("operator.preview.refused", desk.case("key"), rules=(rule("render", 1, **f),)))
    trials.append(lambda desk: desk.refuses("operator.envelope.kind", desk.case("key"), rules=(rule("render", 1, octets(draft_text(HARD_NAME))),)))
    for number in (1, 2, 3, 4):
        for fault in (dict(status=1, stdout=b"5\n"), dict(stderr="x", stdout=b"5\n"), dict(stdout=b"05\n"), dict(stdout=b"5"), dict(stdout=b"-0\n")):
            trials.append(lambda desk, n=number, f=fault: desk.refuses("operator.validity.refused", desk.case("sign"), rules=(rule("timestamp", n, **f),)))
        if number > 2:
            shift = str(START_SECOND + 1 if number == 3 else END_SECOND - 1).encode() + b"\n"
            for route in ("sign", "request"):
                trials.append(lambda desk, n=number, s=shift, r=route: desk.refuses("operator.validity.changed", desk.case(r), rules=(rule("timestamp", n, s),)))
    for start, end in (("=" + END, "=" + START), ("=" + START, "=" + START), ("=now+1h", "=" + END), ("=2026-02-29T00:00:00Z", "=" + END), ("=", "=" + END)):
        trials.append(lambda desk, s=start, e=end: desk.refuses("operator.validity.refused", desk.case("sign", start=s, end=e)))
    for answer in (b"NO\n", b"confirm\n", b"CONFIRM \n", b"\n", b"\x04"):
        def withheld(desk, a=answer):
            desk.refuses("operator.consent.missing", desk.case("digest", record=True), answers=[a])
            assert len(desk.home.calls("render")) == 1
        trials.append(withheld)
    spread(base, real, trials)
    ok(f"SC-005 {len(trials)} failed, noisy, malformed or changed previews and withheld answers stop before any writer")


def test_replacements(base: Path, real: str) -> None:
    """Only the exact approved version is replaced, and nothing may change between consent and publication."""
    prior = b'{"approved":"earlier"}\n'
    desk = Desk(base, real)
    target = desk.mandates / "out.json"
    for route, record in (*KINDS, ("key", False)):
        case = desk.case(route, record=record)
        desk.refuses("operator.destination.refused", (case[0], [*case[1], "--replace"], case[2]))
        target.write_bytes(prior)
        found = desk.run(case)
        assert (found.status, found.refusal, target.read_bytes(), found.prompts) == (1, "operator.destination.refused", prior, 0)
        replace = (case[0], [*case[1], "--replace"], case[2])

        def edit(_: int) -> None:
            identity = target.stat()
            with target.open("r+b") as out:
                out.write(prior.replace(b"earlier", b"edited!"))
            assert (target.stat().st_ino, target.stat().st_size) == (identity.st_ino, identity.st_size)

        found = desk.run(replace, on_prompt=edit)
        assert (found.status, found.refusal, target.read_bytes()) == (1, "operator.destination.changed", prior.replace(b"earlier", b"edited!"))
        assert desk.home.pending() == [] and not desk.home.calls("sign") + desk.home.calls("revoke"), "the edit is seen before the writer"
        shown = hashlib.sha256(target.read_bytes()).hexdigest().encode()
        found = desk.succeeds(replace)
        assert shown in found.shown and found.prompts == 1
        blind = (("    return ident(last), last.st_mode, last.st_uid, last.st_nlink, raw\n", "    return ident(last), last.st_mode, last.st_uid, last.st_nlink, name\n"),
                 ("os.geteuid(), 1, data))\nHANDFEST_PUBLISH_PY", "os.geteuid(), 1, name))\nHANDFEST_PUBLISH_PY"),
                 ("hashlib.sha256(prior[4]).hexdigest() if prior else \"nothing", "\"unknown\" if prior else \"nothing"))
        target.write_bytes(prior)
        assert desk.run(replace, on_prompt=edit, changes=blind).status == 0, "without the byte comparison the edit would be lost"
    peer = desk.home.base / "peer"
    peer.write_bytes(prior)
    for kind, make in (("directory", target.mkdir), ("link", lambda: target.symlink_to(peer)), ("dangling", lambda: target.symlink_to("/nowhere")), ("twin", lambda: os.link(peer, target))):
        target.unlink(missing_ok=True)
        make()
        for extra in ([], ["--replace"]):
            case = desk.case("sign")
            found = desk.run((case[0], [*case[1], *extra], case[2]))
            assert (found.status, found.refusal, peer.read_bytes()) == (1, "operator.destination.refused", prior), (kind, extra)
        kind == "directory" and target.rmdir()
    ok("SC-005 confirmed replacement, same-inode edits after consent, unusual targets and the lost-edit control")


def test_races(base: Path, real: str) -> None:
    """Late occupants, a substituted sibling and uncertain publication are preserved and never retried."""
    desk = Desk(base, real)
    target = desk.mandates / "out.json"
    late = '        pending.uncertain = True\n        if prior is None:\n            try:\n'
    occupy = ((late, late + '                os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent))\n'),)
    broken = (("        require(snapshot(parent, name) == (ident(pending.st)", "        require(False and snapshot(parent, name) == (ident(pending.st)"),)
    for route, record in KINDS:
        case = desk.case(route, record=record)
        ledger = ["operator.ledger.unreconciled"] * record
        writer = "revoke" if record else "sign"
        for code, options, left in (("operator.destination.occupied", {"changes": occupy}, b""), ("operator.publication.uncertain", {"changes": broken}, None),
                                    ("operator.destination.changed", {"on_prompt": lambda _: target.write_bytes(b"late")}, b"late")):
            target.unlink(missing_ok=True)
            found = desk.run(case, **options)
            assert found.status == 1 and found.out == b"UNSET\n"
            writers = len(desk.home.calls(writer))
            assert found.refusal.split("\n") == [code, *(ledger if writers else [])] and writers == (code != "operator.destination.changed")
            assert target.read_bytes() == (json.dumps(case[2], ensure_ascii=False).encode() if left is None else left)
            assert desk.home.pending() == []
        target.unlink(missing_ok=True)
        desk.home.control(case[2], 0, [desk.verified], swap=True)
        found = Terminal(desk.home, case[0] + SHOW, case[1], script=desk.program)
        assert found.refusal.split("\n") == ["operator.sibling.failed", *ledger] and not target.exists()
        kept, = desk.home.pending()
        (desk.mandates / kept).unlink()
        desk.succeeds(case)
    ok("SC-005 late occupants, substituted siblings and uncertain readback keep every file and report the ledger separately")


def test_changed_inputs(base: Path, real: str) -> None:
    """Every approved input is bound again after consent and before the writer."""
    desk = Desk(base, real)
    ledger, record = desk.home.root / "state" / "handfest-ledger.sqlite", desk.home.root / "profile-reader.v1.confirmed"
    kept = desk.home.base / "kept"

    def swap(path: Path, data: bytes):
        return lambda _: (shutil.copy2(path, kept), path.write_bytes(data))

    def remove(path: Path):
        return lambda _: path.rename(kept)

    for route, code, path, change in (
            ("sign", "operator.input.invalid", desk.mandates / "draft.hf", swap(desk.mandates / "draft.hf", desk.words.replace("LIMIT 5", "LIMIT 6").encode())),
            ("file", "operator.input.invalid", desk.mandates / "mid.signed.json", swap(desk.mandates / "mid.signed.json", b'{"inert":"MID"}\n')),
            ("key", "reader.ledger.missing", ledger, remove(ledger)), ("sign", "reader.ledger.missing", ledger, remove(ledger)),
            ("digest", "reader.confirmation.missing", record, remove(record)), ("request", "reader.executable.identity", desk.home.adapter, None)):
        (desk.mandates / "out.json").unlink(missing_ok=True)
        change = change or swap(desk.home.adapter, desk.home.adapter.read_bytes() + b"# changed\n")
        found = desk.run(desk.case(route), on_prompt=change)
        assert found.status == 1 and found.refusal == code, (route, found.err)
        assert not any(desk.home.calls(key) for key in ("sign", "request", "revoke")) and not (desk.mandates / "out.json").exists()
        os.replace(kept, path)
        if path == desk.home.adapter:
            record.unlink()
            assert run_provision_block(desk.home.skills["agy"].read_text(), str(path), capture_bin_id(str(path)), str(base)).returncode == 0
        desk.succeeds(desk.case(route))
    for route in ("sign", "request", "key", "digest", "file"):
        for keep_record in (False, True) if route in REVOKERS else (False,):
            ledger.rename(kept)
            desk.refuses("reader.ledger.missing", desk.case(route, record=keep_record))
            assert not ledger.exists()
            kept.rename(ledger)
    ok("SC-005 a changed draft, chain, ledger, record or executable after consent and a missing ledger stop every route")


def test_chain_results(base: Path, real: str) -> None:
    """The verified hop count and every ordered ID must equal the reviewed list in both ledger modes."""
    good = {"status": "verified", "hops": 3, "chain_ids": IDS, "other": 1}
    swapped, foreign = [IDS[1], IDS[0], IDS[2]], ["sha256:" + "d" * 64, *IDS[1:]]
    results = [{**good, "chain_ids": foreign}, {**good, "chain_ids": swapped}, {**good, "hops": 2}, {**good, "hops": True}, {**good, "hops": "3"},
               {**good, "status": "ok"}, {**good, "chain_ids": IDS[:2]}, {**good, "chain_ids": [*IDS, IDS[0]]}, {"status": "verified"}, []]
    trials = []
    for record in (False, True):
        for result in results:
            trials.append(lambda desk, r=json.dumps(result).encode(), k=record: desk.refuses("operator.chain.mismatch", desk.case("file", record=k), rules=(rule("verify", 1, r),), first=True))
        for fault, code in ((dict(status=1), "refused"), (dict(stderr="x"), "refused"), (dict(stdout=b'{"status":"verified","status":"verified"}'), "mismatch")):
            trials.append(lambda desk, f=fault, c=code, k=record: desk.refuses(
                "operator.chain." + c, desk.case("file", record=k), rules=(rule("verify", 1, **{"stdout": json.dumps(good).encode(), **f}),), first=True))
        trials.append(lambda desk, k=record: desk.succeeds(desk.case("file", record=k)))
    spread(base, real, trials)
    desk = Desk(base, real)
    case = desk.case("file")
    desk.succeeds(case)
    vector, = desk.home.calls("verify")
    root = desk.home.root
    assert vector == ["verify", *(f"{root}/mandates/{name}.signed.json" for name in ("root", "mid", "leaf")), "--ledger", f"{root}/state/handfest-ledger.sqlite"]
    ok(f"SC-005 {len(trials)} three-hop results: changed, swapped, short, long and untyped chains stop before the writer")


def test_validity_vectors(base: Path, real: str) -> None:
    """Negative seconds, the full year range and every omission reach the writer as single arguments."""
    early = "1969-12-31T23:59:57Z"
    cases = [("sign", "-4", "-1", -4, -1), ("request", "-4", "-1", -4, -1), ("sign", "0000-02-29T00:00:00Z", "9999-12-31T23:59:59Z", -62162121600, LAST_SECOND)]
    cases += [(route, start, end, first, last) for route in REVOKERS for start, end, first, last in (
        ("-4", "-1", -4, -1), (None, "-1", -3, -1), ("-4", None, -4, LAST_SECOND), (None, None, -3, LAST_SECOND))]

    def trial(desk: Desk, route: str, start: str | None, end: str | None, first: int, last: int, record: bool) -> None:
        text, words, good = desk.case(route, record=record, effective=early if route in REVOKERS else AT, start="=" + (start or START), end="=" + (end or END))
        desk.succeeds((text, words, {**good, "valid_from": first, "valid_until": last}))
        call, = desk.home.calls("revoke" if route in REVOKERS else route)
        assert [word for word in call if word.startswith("--valid-")] == [f"--valid-from={start}"] * bool(start) + [f"--valid-until={end}"] * bool(end)
        CAPTURED.append(vector_record(call, start, end, first if start else None, last if end else None))
        for name, value in (("--valid-from", start), ("--valid-until", end)):
            if value and value.startswith("-"):
                split = [word for whole in call for word in ([name, value] if whole == f"{name}={value}" else [whole])]
                CAPTURED.append({**vector_record(split, start, end, None, None), "error": "UnknownArgument"})

    trials = [lambda desk, c=case, k=record: trial(desk, *c, k) for case in cases for record in ((False, True) if case[0] in REVOKERS else (False,))]
    spread(base, real, trials)
    ok(f"SC-005 {len(trials)} validity choices keep negative seconds, year 0000 and omissions exactly")


def test_clap_vectors(base: Path) -> None:
    """Every captured writer vector parses through the real command line type, without dispatch."""
    path = base / "vectors.json"
    path.write_text(json.dumps(CAPTURED, ensure_ascii=False), encoding="utf-8")
    path.chmod(0o600)
    assert len({entry["command"] for entry in CAPTURED}) == 3 and any(entry["error"] for entry in CAPTURED)
    name = "revoke_preview::tests::writer_vectors_parse_to_exact_typed_operands"
    command = ["cargo", "test", "--offline", "--locked", "-p", "handfest-cli", "--bin", "handfest", name, "--", "--exact"]
    environment = {**os.environ, "HANDFEST_CAPTURED_ARG_VECTORS": str(path)}
    done = subprocess.run(command, cwd=REPO_ROOT, env=environment, capture_output=True, text=True)
    assert done.returncode == 0 and "test result: ok. 1 passed; 0 failed" in done.stdout, done.stdout + done.stderr
    environment["HANDFEST_CAPTURED_ARG_VECTORS"] = str(base / "missing.json")
    assert subprocess.run(command, cwd=REPO_ROOT, env=environment, capture_output=True).returncode != 0, "a missing vector file must fail"
    ok(f"SC-005 {len(CAPTURED)} captured vectors through the real argument parser in one exact test")


def check_ssh_answers(desk: Desk) -> None:
    """A public file alone gives no command for its bare name, and any SSH signer needs the answer that it works here."""
    sk, stem = "ssh-sk-ed25519:" + "11" * 32, desk.home.base / "ssh one"
    write_profile(str(desk.home.root), {**desk.home.profile, "principal_key_id": sk, "signer_kind": "ssh-sk", "signer_hint": str(stem)})
    Path(f"{stem}.pub").write_text("inert\n")
    for usable, route, given in ((False, "key", ""), (False, "digest", ".pub"), (True, "key", ""), (True, "file", ".pub")):
        words, _ = desk.case(route), usable and stem.write_text("inert\n")
        case = (words[0], [sk if word == PRINCIPAL else word for word in words[1]] + ["--", "--ssh-key", f"{stem}.pub"] * bool(given), words[2])
        found = desk.refuses("operator.consent.missing" if usable or given else "setup.reader-name.reserved", case, answers=[b"NO\n"])
        assert (b"This SSH identity can sign in this terminal now" in found.shown) == bool(usable or given) == (f'--ssh-key={stem}{given}"'.encode() in found.shown)


def test_procedure_arguments(base: Path, real: str) -> None:
    """Names, targets, times and signer options refuse before consent, and good alternatives pass."""
    desk = Desk(base, real)
    record = desk.home.root / "profile-reader.v1.confirmed"
    (desk.home.base / "route").symlink_to(record)
    token = json.dumps(desk.home.name, ensure_ascii=False)
    key = desk.case("key")

    def change(old: str, new: list[str]) -> tuple:
        words = list(key[1])
        place = words.index(old)
        return key[0], words[:place] + new + words[place + (2 if len(new) != 1 or new[0].startswith("--by-name=") else 1):], key[2]

    refusals = [("operator.effective.invalid", change("--effective", ["--effective", bad])) for bad in ("now", "now+1h", "2028-02-29", "2028-02-29T23:59:59+00:00")]
    refusals += [("operator.name.invalid", change("--by-name-token", ["--by-name-token", bad]))
                 for bad in (desk.home.name, token[:-1], token + "x", '"agent-custom"', json.dumps(desk.home.name), token + token, "7")]
    refusals += [("operator.name.invalid", (key[0], ["handfest_revoke", bad, *key[1][2:]], key[2])) for bad in ("../x.json", ".x.json", "x.hf", ".json", "a/b.json", "x\u2028.json")]
    refusals += [("operator.target.invalid", (key[0], [*key[1], "--target-mandate", IDS[0]], key[2])),
                 ("operator.target.invalid", (key[0], [word for word in key[1] if word not in ("--target-key", OTHER)], key[2])),
                 ("operator.target.invalid", (key[0], [*key[1], "--by-name=" + desk.home.name], key[2]))]
    for code, extra in (("setup.reader-name.reserved", ["--key", str(record)]), ("setup.reader-name.reserved", ["--key", str(desk.home.base / "route")]),
                        ("setup.reader-name.reserved", ["--key", "relative.json"]), ("operator.signer.invalid", ["--ssh-key", "/k"]),
                        ("operator.signer.invalid", ["--key", "/k", "--key", "/k"]), ("operator.signer.invalid", ["--key"]),
                        ("operator.signer.invalid", ["--key", str(desk.home.signer), "--ledger", "/x"])):
        refusals.append((code, (key[0], [*key[1], "--", *extra], key[2])))
    for code, case in refusals:
        found = desk.refuses(code, case)
        assert found.prompts == 0, (code, case)
    raw = desk.succeeds(change("--by-name-token", ["--by-name=" + desk.home.name]))
    assert raw.prompts == 1 and desk.home.calls("render")[0].count("--by-name=" + desk.home.name) == 1
    other = desk.home.base / "other key.json"
    other.write_text("inert\n")
    desk.succeeds((key[0], [*key[1], "--", "--key", str(other), "--anchor-id", "bench"], key[2]))
    call, = desk.home.calls("revoke")
    assert f"--key={other}" in call and "--anchor-id=bench" in call and f"--key={desk.home.signer}" not in call
    request = desk.case("request")
    for code, words in (("operator.socket.invalid", ["--socket", str(other)]), ("operator.socket.invalid", ["--socket", str(desk.home.base / "none")])):
        place = request[1].index("--socket")
        desk.refuses(code, (request[0], request[1][:place] + words + request[1][place + 2:], request[2]))
    mandate = desk.case("sign")
    for code, old, new in (("operator.actor.mismatch", "human", "org"), ("operator.input.invalid", "draft.hf", "none.hf"), ("operator.name.invalid", "draft.hf", "draft.json")):
        desk.refuses(code, (mandate[0], [new if word == old else word for word in mandate[1]], mandate[2]))
    # The stored hint belongs to the principal only. Another key needs its own signer and must match the draft.
    desk.refuses("operator.signer.invalid", (mandate[0], [*mandate[1], "--by-key", AGENT], mandate[2]))
    desk.refuses("operator.actor.mismatch", (mandate[0], [*mandate[1], "--by-key", AGENT, "--", "--key", str(other)], mandate[2]))
    assert b"SSH identity" not in raw.shown
    check_ssh_answers(desk)
    ok(f"SC-003 {len(refusals)} wrong names, targets, times and signer operands stop before consent, with reserved locations")


def test_drafts(base: Path, real: str) -> None:
    """Drafts use the same exclusive publication and must format before anything continues."""
    desk = Desk(base, real)
    target, words = desk.mandates / "new.hf", desk.words.encode("utf-8")

    def draft(data: bytes = words, extra: str = "", changes: tuple = (), **options) -> Terminal:
        desk.home.control(b"")
        return Terminal(desk.home, f"handfest_draft new.hf new.json {extra}" + SHOW, stdin=data, script=desk.altered(*changes), **options)

    def refused(code: str, data: bytes | None, found: Terminal, formats: int = 0) -> None:
        assert (found.status, found.refusal, found.out) == (1, code, b"UNSET\n"), (code, found.err)
        assert desk.home.pending() == [] and len([call for call in desk.home.calls("fmt") if "/mandates/" in call[1]]) == formats
        assert (target.read_bytes() if target.exists() else None) == data

    for bad in (b"", words[:-1], words.replace(b"HANDFEST", b"HAND\xff"), words.replace(b"\nALLOW", b"\r\nALLOW"), words.replace(b"handfest\"", "hand\u202efest\"".encode())):
        refused("operator.draft.invalid", None, draft(bad))
    found = draft()
    assert found.status == 0 and found.prompts == 0 and target.read_bytes() == words and stat.S_IMODE(target.stat().st_mode) == 0o600
    refused("operator.destination.refused", words, draft())
    changed = words.replace(b"LIMIT 5", b"LIMIT 6")
    refused("operator.consent.missing", words, draft(changed, "--replace", answers=[b"NO\n"]))
    refused("operator.destination.changed", changed, draft(changed, "--replace", on_prompt=lambda _: target.write_bytes(changed)))
    assert draft(words, "--replace").status == 0 and target.read_bytes() == words
    target.unlink()
    refused("operator.destination.refused", None, draft(words, "--replace"))
    garbage = words.replace(b"LIMIT 5 calls", b"LIMIT many calls")
    refused("operator.format.refused", garbage, draft(garbage), 1)
    target.unlink()
    late = '        pending.uncertain = True\n        if prior is None:\n            try:\n'
    occupy = ((late, late + '                os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent))\n'),)
    refused("operator.destination.occupied", b"", draft(changes=occupy))
    target.unlink()
    for old, new in (("                count = os.write(self.fd, rest)\n", "                count = os.write(self.fd, rest) if len(rest) == len(data) and not os.write(self.fd, b'') else 0\n                count = 0\n"),
                     ("            require(self.read() == data)\n", "            require(self.read() == data + b'x')\n")):
        refused("operator.sibling.failed", None, draft(changes=((old, new),)))
    short = (("                count = os.write(self.fd, rest)\n", "                count = os.write(self.fd, rest[:7])\n"),)
    assert draft(changes=short).status == 0 and target.read_bytes() == words, "a positive short write must be completed"
    target.unlink()
    (desk.mandates / "new.json").symlink_to("/nonexistent")
    refused("operator.destination.refused", None, draft())
    (desk.mandates / "new.json").unlink()
    if os.geteuid() != 0:
        desk.mandates.chmod(0o500)
        found = draft()
        desk.mandates.chmod(0o700)
        assert found.status == 1 and not target.exists() and not found.out.startswith(b"/")
    ok("SC-005 draft publication, replacement, late occupant, write faults, format failure and planned signed name")


STUB = r'''#!/usr/bin/python3 -I
"""Inert stand-in for a client, service or signer program. It records and returns a fixture answer."""
import json, os, sys
BASE = @BASE@
name = os.path.basename(sys.argv[0])
seen = {key: value for key, value in os.environ.items() if key.startswith("HANDFEST_")}
with open(BASE + "/log", "a", encoding="utf-8") as log:
    log.write(json.dumps({"key": name, "argv": sys.argv[1:], "env": seen}) + "\n")
answers = json.load(open(BASE + "/answers", encoding="utf-8"))
for words, status, text in answers.get(name, []):
    if words in " ".join(sys.argv[1:]):
        sys.stdout.write(text)
        sys.exit(status)
'''


def guide_block(snippet: str) -> str:
    """Return the one published shell block that holds a snippet."""
    found = [text for text in re.findall(r"^ *```bash\n(.*?)^ *```$", QUICKSTART_DOC.read_text(encoding="utf-8"), re.M | re.S) if snippet in text]
    assert len(found) == 1, f"expected one published block with {snippet!r}, got {len(found)}"
    return found[0]


class Bench(Desk):
    """A desk that also loads the published adoption checks and uses recorded stand-ins."""

    def __init__(self, base: Path, real: str, name: str = "Valentin \"V\" ü") -> None:
        super().__init__(base, real, name)
        self.adoption = block(QUICKSTART_DOC.read_text(encoding="utf-8"), "HANDFEST_ADOPT_PY")
        self.stand_ins = self.home.base / "bin"
        self.stand_ins.mkdir()
        for name_ in ("systemctl", "busctl", "claude", "codex", "handfest-approver", "ots", "handfest-mcp", "ssh-keygen"):
            path = self.stand_ins / name_
            path.write_text(STUB.replace("@BASE@", repr(str(self.home.base))), encoding="utf-8")
            path.chmod(0o755)
        self.answers = {}
        self.root = self.home.root
        self.ledger = self.root / "state" / "handfest-ledger.sqlite"
        self.project = self.home.base / "project"
        self.project.mkdir()

    def do(self, command: str, args: tuple = (), rules: tuple = (), changes: tuple = (), output: object = b"", extra: dict[str, str] | None = None, **options) -> Terminal:
        """Run published text in the operator terminal. Later rules never hide an explicit one."""
        self.home.control(output, 0, [*rules, *([] if any(rule_["key"] == "verify" for rule_ in rules) else [self.verified])])
        (self.home.base / "answers").write_text(json.dumps(self.answers), encoding="utf-8")
        text = self.program + self.adoption
        for old, new in changes:
            assert text.count(old) == 1, f"expected one {old!r}"
            text = text.replace(old, new)
        environment = {"PATH": f"{self.stand_ins}:/usr/bin:/bin", **(extra or {})}
        return Terminal(self.home, command, [str(arg) for arg in args], script=text, extra=environment, **options)

    def stops(self, code: str, command: str, args: tuple = (), **options) -> Terminal:
        found = self.do(command, args, **options)
        assert found.status != 0 and found.refusal == code, (code, found.status, found.refusal)
        return found

    def passes(self, command: str, args: tuple = (), **options) -> Terminal:
        found = self.do(command, args, **options)
        assert found.status == 0, (command[:80], found.refusal)
        return found

    def acted(self, *names: str) -> list[list[str]]:
        return [entry["argv"] for entry in self.home.log() if entry["key"] in names]


ONE_HOP = json.dumps({"status": "verified", "hops": 1, "chain_ids": [IDS[0]]}).encode()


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
                "--resource-kind", "repo", "--resource-id", "feedback-loop-ai/handfest", "--facts", '{"resource.environment":"staging"}', "--now", "2026-11-28T09:00:00Z"]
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
    published = "reviewed_root_id=$1\nhandfest_load_public || exit 1\n" + guide_block("handfest_first_evaluation witness").split("witnessed_ledger=")[0]
    one, target = rule("verify", None, ONE_HOP), bench.root / "state" / "witnessed-ledger.sqlite"
    before = snapshot_tree(bench.root)
    found = bench.passes(published, (IDS[0],), rules=(one,))
    call, = bench.acted("check")
    assert call[:3] == ["check", "--ledger", str(target)] and call[-2:] == ["--witness", "ots"] and "--require-existing-ledger" not in call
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
    bench.stops("reader.confirmation.missing", published, (IDS[0],), rules=(one,), on_prompt=lambda _: (bench.root / "profile-reader.v1.confirmed").rename(bench.home.base / "record"))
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


def client_files(bench: Bench) -> dict[str, tuple[str, str]]:
    """Return each installed client template with its actor slot filled, plus one unrelated server."""
    found = {}
    for name in ("agy-mcp.json", "claude-mcp.json", "dsh-mcp.json"):
        entry = json.loads((bench.root / "templates" / name).read_text().replace("ed25519:<agent-public-key-hex>", AGENT))
        other = {"other": {"command": "keep", "args": ["x"], "env": {"A": "b"}}}
        found[name] = (json.dumps({"kept": [1], "mcpServers": {**other, **entry["mcpServers"]}}), json.dumps({"kept": [1], "mcpServers": other}))
    return found


def test_client_configurations(base: Path, real: str) -> None:
    """Published saving steps accept only the complete reviewed command and unchanged neighbors."""
    bench = Bench(base, real)
    decoy = Bench(base, real)
    vector = proxy_vector(bench.root)
    edited, before = bench.home.base / "edited", bench.home.base / "before"
    published = ('edited=$1 before=$2 config_base=$3 config_relative=$4\nshift 4\nexpected_proxy=("$@")\n' + guide_block('handfest_publish_file "$config_base" "$config_relative" replace'))
    for name, (after_text, before_text) in client_files(bench).items():
        saved = bench.project / name
        saved.write_text(before_text)
        edited.write_text(after_text)
        before.write_text(before_text)
        operands = (edited, before, bench.project, name)
        bench.passes(published, (*operands, *vector))
        assert saved.read_text() == after_text and stat.S_IMODE(saved.stat().st_mode) == 0o600
        entry = json.loads(after_text)["mcpServers"]["github-handfest"]
        assert [entry["command"], *entry["args"]] == vector and "env" not in entry
        saved.write_text(before_text)
        wrong = [vector[:place] + [other] + vector[place + 1:] for place, other in (*enumerate(proxy_vector(decoy.root)), (1, "--x"), (12, "other"))
                 if other != vector[place]] + [vector[:-1], [*vector, "x"], ["env", *vector], vector[1:], [vector[0], *vector[3:5], *vector[1:3], *vector[5:]]]
        for changed in wrong:
            bench.stops("adoption.client.command", published, (*operands, *changed))
        for code, change in (("unrelated", lambda servers: servers["other"].update(command="lost")), ("unrelated", lambda servers: servers.pop("other")),
                             ("credential", lambda servers: servers["github-handfest"].update(env={"GITHUB_PERSONAL_ACCESS_TOKEN": "SYNTHETIC"})),
                             ("command", lambda servers: servers["github-handfest"].update(cwd="/elsewhere"))):
            document = json.loads(after_text)
            change(document["mcpServers"])
            edited.write_text(json.dumps(document))
            bench.stops("adoption.client." + code, published, (*operands, *vector))
            if code == "credential":
                bench.passes(published.replace("client project", "client private"), (*operands, *vector))
                saved.write_text(before_text)
        for text in (after_text[:-1], after_text.replace('"kept": [1]', '"kept": [1], "kept": [1]')):
            edited.write_text(text)
            bench.stops("adoption.client.unreadable", published, (*operands, *vector))
        edited.write_text(after_text.replace("[1]", "[2]"))
        bench.stops("adoption.client.unreadable", published, (*operands, *vector))
        assert saved.read_text() == before_text, "a refusal must not touch the saved file"
    ok("SC-008 three JSON clients: complete vectors, every changed argument, neighbors, credentials and unreadable files")


def test_destinations(base: Path, real: str) -> None:
    """Adoption writes stay outside protected names and refuse unusual or changed destinations."""
    bench = Bench(base, real)
    good, command = b'{"a":1}\n', 'handfest_publish_file "$1" "$2" "$3" && printf %s "$handfest_file"'
    peer = bench.home.base / "peer.json"
    peer.write_bytes(good)
    (bench.project / "linked").symlink_to(bench.home.base)
    (bench.project / "link.json").symlink_to(peer)
    os.link(peer, bench.project / "twin.json")
    (bench.project / "folder.json").mkdir()
    (bench.project / "old.json").write_bytes(b'{"a":0}\n')
    for relative, mode in (("linked/x.json", "new"), ("../x.json", "new"), ("a//x.json", "new"), ("none/x.json", "new"), ("", "new"), ("x.json", "other")):
        bench.stops("adoption.destination.refused", command, (bench.project, relative, mode), stdin=good)
    for relative, mode in (("link.json", "replace"), ("twin.json", "replace"), ("folder.json", "replace"), ("old.json", "new"), ("x.json", "replace")):
        bench.stops("operator.destination.refused", command, (bench.project, relative, mode), stdin=good)
    for relative in ("profile-reader.v1.confirmed", "Profile-Reader.v1.confirmed", "policy-map.json", "profile.json", "state/x.json", "templates/agy-mcp.json"):
        bench.stops("adoption.destination.refused", command, (bench.root, relative, "new"), stdin=good)
    for data in (b"", b"{", b'{"a":1,"a":2}', b'{"a":"\xff"}'):
        bench.stops("adoption.content.invalid", command, (bench.project, "x.json", "new"), stdin=data)
    bench.stops("adoption.consent.missing", command, (bench.project, "x.json", "new"), stdin=good, answers=[b"no\n"])
    late = bench.project / "x.json"
    bench.stops("operator.destination.changed", command, (bench.project, "x.json", "new"), stdin=good, on_prompt=lambda _: late.write_bytes(b"late"))
    assert late.read_bytes() == b"late" and peer.read_bytes() == good
    bench.stops("operator.destination.changed", command, (bench.project, "old.json", "replace"), stdin=good, on_prompt=lambda _: (bench.project / "old.json").write_bytes(b'{"a":9}\n'))
    late.unlink()
    for relative, mode in (("x.json", "new"), ("old.json", "replace")):
        assert bench.passes(command, (bench.project, relative, mode), stdin=good).out == os.fsencode(bench.project / relative)
        assert (bench.project / relative).read_bytes() == good and not list(bench.project.glob(".*pending"))
    bench.passes(command, (bench.root, "biometric.json", "new"), stdin=good)
    key = 'handfest_new_key "$1"'
    keys = bench.home.base / "keys"
    keys.mkdir(mode=0o700)
    bench.passes(key, (keys / "human key.json",))
    made = (keys / "human key.json").read_bytes(), (keys / "human key.json").stat()
    assert stat.S_IMODE(made[1].st_mode) == 0o600 and made[1].st_nlink == 1 and [path.name for path in keys.iterdir()] == ["human key.json"]
    bench.stops("adoption.destination.refused", key, (keys / "human key.json",))
    assert not bench.acted("keygen") and (keys / "human key.json").stat() == made[1], "reuse writes nothing"
    bench.stops("adoption.key.failed", key, (keys / "late",), on_prompt=lambda _: (keys / "late").write_bytes(b"late"))
    assert (keys / "late").read_bytes() == b"late" and len(list(keys.iterdir())) == 2
    bench.stops("adoption.key.failed", key, (keys / "bad",), rules=(rule("keygen", None, b"", "", 1),))
    bench.stops("setup.reader-name.reserved", key, (bench.root / "profile-reader.v1.confirmed",))
    keys.chmod(0o755)
    bench.stops("adoption.destination.refused", key, (keys / "other",))
    ok("SC-008 exclusive and confirmed file publication, protected names, key creation and late occupants")


DISPLAY = [chr(code) for code in guidance.FORBIDDEN_DISPLAY_CHARS]


def test_isolation(base: Path, real: str) -> None:
    """Shared directories, private files and enforcement files stay physically apart."""
    bench = Bench(base, real)
    default, shared = bench.home.user / ".handfest", bench.home.base / "shared"
    shared.mkdir()
    agent = bench.home.base / "agent.key.json"
    agent.write_text("inert\n")
    command = 'handfest_check_staging "$@" && printf "%s\\n%s" "$handfest_staging" "$handfest_resource_q"'

    def staging(path: object, name: str = "*", private: tuple = (), code: str = "") -> None:
        operands = (path, name, bench.home.signer, agent, *private)
        if code:
            assert bench.stops("adoption.staging." + code, command, operands).out == b""
        else:
            physical = os.path.realpath(path)
            assert bench.passes(command, operands).out.decode() == physical + "\n" + quoted(f"{physical}/{name}")

    staging(shared)
    staging(shared, "notes.txt")
    (bench.home.base / "shared-sibling").mkdir()
    staging(bench.home.base / "shared-sibling")
    alias = bench.home.base / "alias"
    alias.symlink_to(shared)
    staging(alias)
    for home in (bench.root, default):
        for path in (home, home / "mandates", home.parent):
            path.mkdir(exist_ok=True)
            staging(path, code="shared")
        alias.unlink()
        alias.symlink_to(home / "mandates")
        staging(alias, code="shared")
    for path in ("relative", str(shared) + "*", f"{shared}/bad\u202e"):
        staging(path, code="display")
    staging(shared / "missing", code="shared")
    for name in ("", ".", "..", "a/b", "a*", "a\u200f"):
        staging(shared, name, code="display")
    for character in DISPLAY:
        real_parent = bench.home.base / f"odd{character}"
        real_parent.mkdir()
        alias.unlink()
        alias.symlink_to(real_parent)
        staging(alias, code="shared")
    staging(shared, private=(shared.parent / "missing key",), code="private")
    (shared / "key").write_text("inert\n")
    staging(shared, private=(shared / "key",), code="private")
    (bench.home.base / "key alias").symlink_to(shared / "key")
    staging(shared, private=(bench.home.base / "key alias",), code="private")
    (shared / "key").unlink()
    os.link(agent, bench.home.base / "agent twin")
    staging(shared, code="private")
    (bench.home.base / "agent twin").unlink()
    (shared / "link").symlink_to("/nonexistent")
    staging(shared, code="shared")
    (shared / "link").unlink()
    staging(shared)
    placed = 'handfest_check_placement "$@"'
    other, inside = bench.home.base / "writable", bench.root / "mandates"
    other.mkdir()
    alias.unlink()
    alias.symlink_to(bench.root)
    program = bench.stand_ins / "handfest-mcp"
    bench.passes(placed, (other, shared, "--", program))
    for roots in ((bench.home.base,), (other, inside), (other, alias), (other, bench.root / "state"), (bench.stand_ins,), (other, bench.home.base / "none"), ()):
        bench.stops("adoption.placement.exposed", placed, (*roots, "--", program))
    ok("SC-008 staging and enforcement placement: both homes, both directions, aliases, siblings, 14 display characters and private files")


def test_sources_and_sockets(base: Path, real: str) -> None:
    """Each installed source is checked by itself, and a populated default never stands in."""
    bench = Bench(base, real)
    assert run_installer(str(bench.home.user), ["--handfest-home", str(bench.home.user / ".handfest")]).returncode == 0
    names = {"agy": "templates/agy-mcp.json", "claude": "templates/claude-mcp.json", "codex": "templates/codex-config.toml", "dsh": "templates/dsh-mcp.json",
             "settings": "templates/claude-settings.json", "service": "templates/handfest-approver.service", "policy": "templates/policy-map.example.json",
             "hook": "hooks/pre-tool-use.sh"}
    bench.passes('handfest_check_sources "$@"', tuple(names))
    for name, relative in names.items():
        path, kept = bench.root / relative, bench.home.base / "kept source"
        path.rename(kept)
        for state in ("missing", "linked", *(["mode"] if name == "hook" else [])):
            if state == "linked":
                path.symlink_to(bench.home.user / ".handfest" / relative)
            elif state == "mode":
                path.write_bytes(kept.read_bytes())
                path.chmod(0o644)
            bench.stops("adoption.source.invalid", 'handfest_check_sources "$@"', tuple(names))
            bench.passes('handfest_check_sources "$@"', tuple(other for other in names if other != name))
            path.unlink(missing_ok=True)
        kept.rename(path)
    bench.stops("adoption.internal", "handfest_check_sources")
    show = 'handfest_check_socket && printf %s "$handfest_socket"'
    assert bench.passes(show).out == os.fsencode(bench.root / "state" / "approver.sock")
    (bench.root / "state").chmod(0o750)
    bench.stops("adoption.socket.invalid", show)
    (bench.root / "state").chmod(0o700)
    pick = 'handfest_load_public || exit 1\nhandfest_choose_signer "$@" && printf "%s\\n" "${handfest_signer_args[@]}"'
    cwd = bench.home.base
    for name in ("one.pub", "own.json", "-dash.json"):
        (cwd / name).write_text("inert\n")
    for kind, flag, hint in (("local-ed25519", "--key", cwd / "own.json"), ("ssh-sk", "--ssh-key", cwd / "one"), ("fido2", "--fido2-cred", cwd / "own.json"),
                             ("openpgp", "--gpg-key", "0123456789ABCDEF!"), ("piv", "--piv-pubkey", cwd / "own.json"), ("webauthn-p256", "--webauthn-p256", cwd / "own.json")):
        write_profile(str(bench.root), {**bench.home.profile, "signer_kind": kind, "signer_hint": str(hint)})
        assert bench.passes(pick).out.decode() == f"{flag}\n{hint}\n", kind
        override = "ABCDEF0123456789" if kind == "openpgp" else ("one.pub" if kind == "ssh-sk" else "-dash.json")
        expected = override if kind == "openpgp" else f"{os.path.realpath(cwd)}/{override}"
        assert bench.passes(pick, (flag, override)).out.decode() == f"{flag}\n{expected}\n"
        for wrong in (("--key" if flag != "--key" else "--ssh-key", override), (flag,), (flag, override, "x")):
            bench.stops("adoption.signer.invalid", pick, wrong)
        if kind != "openpgp":
            write_profile(str(bench.root), {**bench.home.profile, "signer_kind": kind, "signer_hint": str(bench.root / "profile-reader.v1.confirmed")})
            assert bench.do(pick).refusal in ("setup.reader-name.reserved", "setup.file.invalid"), kind
        else:
            bench.stops("adoption.signer.invalid", pick, (flag, "12345"))
        run = guide_block("handfest_check_socket || exit 1\nhandfest_choose_signer || exit 1") + guide_block("approver_command=(")
        write_profile(str(bench.root), {**bench.home.profile, "signer_kind": kind, "signer_hint": str(hint)})
        prepare = 'handfest_approver_bin=$1\n'
        program = bench.stand_ins / "handfest-approver"
        bench.passes(prepare + run, (program,))
        assert bench.acted("handfest-approver") == [["--socket", str(bench.root / "state/approver.sock"), flag, str(hint), "--prompt", "auto"]]
        bench.stops("adoption.consent.missing", prepare + run, (program,), answers=[b"NO\n"])
        assert not bench.acted("handfest-approver"), "without the availability answer no approver starts"
    ok("SC-008 eight installed sources, the private socket and six signer kinds in the published foreground command")


def test_live_mandates(base: Path, real: str) -> None:
    """The published filesystem, GitHub and Claude drafts carry exact values into separate requests."""
    bench = Bench(base, real, "-Va\"l\\ ü $(x) `y`")
    shared, agent = bench.home.base / "shared ü", bench.home.base / "agent.key.json"
    shared.mkdir()
    agent.write_text("inert\n")
    head = 'private_files=("$2" "$3")\nSTAGING_DIR=$1\nhandfest_socket=$4\nhandfest_load_public || exit 1\n'
    clock = "\nVALID_FROM=" + START + " VALID_UNTIL=" + END + "\n"
    filesystem = re.sub(r"^mkdir .*\n", "", guide_block("live-fs-draft.hf live-fs.signed.json <<"), flags=re.M)
    assert filesystem.count("VALID_FROM=\"$(date") == 1 and filesystem.count("|| exit 1") >= 6
    routes = {"live-fs": filesystem.replace("handfest_draft live-fs", clock + "handfest_draft live-fs"),
              "github": clock + guide_block("github-draft.hf github-merge.signed.json <<"), "claude": clock + guide_block("claude-write-draft.hf claude-write.signed.json <<")}
    names = {"live-fs": ("fs.file.read", "path", f"{shared}/*"), "github": ("git.pr.merge", "repo", "handfest-staging"), "claude": ("fs.file.write", "path", f"{shared}/notes.txt")}
    operands = (shared, bench.home.signer, agent, bench.socket)
    finals = {"live-fs": "live-fs.signed.json", "github": "github-merge.signed.json", "claude": "claude-write.signed.json"}
    for name, published in routes.items():
        action, kind, resource = names[name]
        draft = bench.mandates / f"{'claude-write' if name == 'claude' else name}-draft.hf"
        bench.do(head + published, operands, output=b"{}")
        text = draft.read_text(encoding="utf-8")
        assert f"FROM human {quoted(bench.home.name)} (key: {PRINCIPAL})\n" in text and f'TO agent "agent-custom" (key: {AGENT})\n' in text
        assert f"ALLOW {action}\nON {kind} {quoted(resource)}\n" in text and START in text
        plain = subprocess.run([real, "fmt", "/dev/stdin"], input=text.encode(), capture_output=True)
        assert plain.returncode == 0 and plain.stdout == text.encode(), "the published draft is already canonical"
        assert not (bench.mandates / finals[name]).exists() and len(bench.acted("request")) == 1
        for clean in (draft, bench.root / "staging-fs-policy-map.json", bench.root / "claude-write-policy-map.json"):
            clean.unlink(missing_ok=True)
        found = bench.passes(head + published, operands, output=envelope(text, START_SECOND, END_SECOND))
        call, = bench.acted("request")
        assert call[:5] == ["request", "--socket", str(bench.socket), "--mandate", str(draft)] and (bench.mandates / finals[name]).is_file(), found.refusal
        draft.unlink()
        broken = published.replace("LIMIT 5 calls", "LIMIT five calls")
        for clean in (bench.root / "staging-fs-policy-map.json", bench.root / "claude-write-policy-map.json"):
            clean.unlink(missing_ok=True)
        bench.stops("operator.format.refused", head + broken, operands)
        assert not bench.acted("request"), "a draft that does not format is never requested"
        if name != "github":
            (shared / "link").symlink_to(agent)
            bench.stops("adoption.staging.shared", head + published, operands)
            assert not bench.acted("fmt", "request") or not [call for call in bench.acted("fmt") if "/mandates/" in call[1]]
            (shared / "link").unlink()
        (bench.root / "staging-fs-policy-map.json").unlink(missing_ok=True)
    ok("SC-005 the three published live drafts: literal names, canonical text, separate requests and staging refusal")


def check_hook_operands(bench: Bench, settings: Path, policy: Path, chain: Path) -> None:
    """Colon and trimmed paths cannot reach the environment, whose chain keeps its order."""
    chains = [bench.mandates / "clean.json", bench.mandates / "leaf:2.json"]
    for path in chains:
        path.write_text("{}\n")
    direct = 'handfest_prepare_hook "$@" && printf "%s\\n" "${handfest_hook_env[@]}"'
    assert f"HANDFEST_CHAIN={chains[0]}:{chain}" in bench.passes(direct, (settings, policy, chains[0], chain)).out.decode()
    for order in ((chains[1],), (chains[0], chains[1]), (chain, chain.parent.parent / "policy-map.json"), ()):
        assert not bench.do(direct, (settings, policy, *order)).out
    trimmed = Path(f"{bench.home.adapter} ")
    shutil.copy2(bench.home.adapter, trimmed)
    (bench.root / "profile-reader.v1.confirmed").unlink()
    text = bench.home.skills["agy"].read_text(encoding="utf-8")
    assert run_provision_block(text, str(trimmed), capture_bin_id(str(trimmed)), str(bench.home.base.parent)).returncode == 0
    bench.stops("adoption.hook.executable", direct, (settings, policy, chain))


def test_hook_environment(base: Path, real: str) -> None:
    """The published hook sequence starts the client only with the complete checked environment."""
    bench = Bench(base, real)
    root, policy = bench.root, bench.root / "claude-write-policy-map.json"
    policy.write_text('{"tools":{"Write":{"action":"fs.file.write","resource_kind":"path","resource_id_arg":"file_path"}}}\n')
    chain = bench.mandates / "claude-write.signed.json"
    chain.write_text("{}\n")
    settings = bench.project / "settings.json"
    document = json.loads((root / "templates" / "claude-settings.json").read_text())
    document["hooks"]["PreToolUse"][0]["matcher"] = "Write"
    settings.write_text(json.dumps(document))
    sequence = guide_block("handfest_prepare_hook ")
    published = 'claude_settings=$1 reviewed_write_id=$2 writable_roots=("$3")\nhandfest_load_public || exit 1\n' + sequence
    operands, one = (settings, IDS[0], bench.project), rule("verify", None, ONE_HOP)
    stale = {"HANDFEST_NOW": "2020-01-01T00:00:00Z", "HANDFEST_ALLOW_CREATE_LEDGER": "1", "HANDFEST_BIN": "/decoy/handfest", "HANDFEST_LEDGER": "/decoy"}
    expected = {"HANDFEST_BIN": str(bench.home.adapter), "HANDFEST_ALLOW_CREATE_LEDGER": "0", "HANDFEST_POLICY_MAP": str(policy),
                "HANDFEST_LEDGER": str(bench.ledger), "HANDFEST_CHAIN": str(chain), "HANDFEST_ACTOR_KEY": AGENT}

    def started() -> list[dict[str, str]]:
        return [entry["env"] for entry in bench.home.log() if entry["key"] == "claude"]

    bench.passes(published + '\nprintf %s "$HANDFEST_NOW"', operands, rules=(one,), extra=stale)
    assert started() == [expected]
    # Feed that exact environment to the installed hook with an inert decision.
    payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": str(bench.project / "notes.txt")}}).encode()
    permit = json.dumps({"verdict": "permit", "receipt_hash": "sha256:" + "0" * 64}).encode()
    for environment, fixed in ((expected, False), ({**expected, "HANDFEST_NOW": stale["HANDFEST_NOW"]}, True)):
        bench.home.control(rules=[rule("check", None, permit)])
        low = int(time.time())
        done = subprocess.run([str(root / "hooks" / "pre-tool-use.sh")], input=payload, env={"PATH": "/usr/bin:/bin", **environment}, capture_output=True, timeout=30)
        assert done.returncode == 0, done.stderr
        call, = bench.acted("check")
        moment, = [word.removeprefix("--now=") for word in call if word.startswith("--now=")]
        seconds = calendar.timegm(time.strptime(moment, "%Y-%m-%dT%H:%M:%SZ"))
        joined = "\n".join(call).replace("=", "\n").split("\n")
        assert joined.count("--require-existing-ledger") == 1 and {AGENT, str(chain), str(bench.ledger), str(policy)} <= set(joined), call
        assert (low - 1 <= seconds <= time.time() + 1) != fixed and (moment == stale["HANDFEST_NOW"]) == fixed
    # Omitting the clock removal, or bringing the clock back, stops at the receiving environment.
    removal = "  unset HANDFEST_NOW || { _hf_refuse adoption.hook.clock; exit 1; }\n"
    for change in ("", removal + "  HANDFEST_NOW=again\n", "  readonly HANDFEST_NOW\n" + removal):
        bench.do(published, operands, rules=(one,), extra=stale, changes=((removal, change),))
        assert not started(), "a surviving clock must stop the start"
    failures = [("adoption.hook.settings", lambda: settings.write_text(json.dumps({**document, "env": {"HANDFEST_NOW": "x"}}))),
                ("adoption.hook.settings", lambda: settings.write_text(json.dumps(document, ensure_ascii=False).replace(str(root), "/decoy"))),
                ("adoption.hook.policy", lambda: policy.write_text("{")), ("operator.input.invalid", chain.unlink),
                ("reader.ledger.missing", lambda: bench.ledger.rename(bench.home.base / "kept")),
                ("adoption.source.invalid", lambda: (root / "hooks" / "pre-tool-use.sh").chmod(0o644))]
    kept = {path: (path.read_bytes(), path.stat().st_mode) for path in (settings, policy, chain, bench.ledger, root / "hooks" / "pre-tool-use.sh")}
    for code, damage in failures:
        damage()
        bench.stops(code, published, operands, rules=(one,), extra=stale)
        assert not started() and not bench.acted("claude"), code
        for path, (data, mode) in kept.items():
            path.write_bytes(data)
            path.chmod(mode)
    for fault, code in ((rule("audit", None, status=1), "reader.audit.failed"), (rule("audit", 2, status=1), "reader.audit.failed"), (rule("verify", None, status=1), "operator.chain.refused")):
        bench.stops(code, published, operands, rules=(fault, one) if fault["key"] == "audit" else (fault,))
        assert not started()
    bench.stops("adoption.placement.exposed", published, (settings, IDS[0], bench.home.base), rules=(one,))
    # The mandate sequence before adoption: a failed request leaves an old usable file and no start.
    whole = "handfest_socket=$4 STAGING_DIR=$5 private_files=(\"$6\")\nhandfest_load_public || exit 1\n" + "VALID_FROM=%s VALID_UNTIL=%s\n" % (START, END)
    shared = bench.home.base / "shared"
    shared.mkdir()
    policy.unlink()
    whole += guide_block("claude-write-draft.hf claude-write.signed.json <<") + published
    found = bench.do(whole, (*operands, bench.socket, shared, bench.home.signer), rules=(one,))
    assert found.status == 1 and not started() and not bench.acted("request") and chain.read_bytes() == b"{}\n", "an old signed file is never reused silently"
    policy.write_bytes(kept[policy][0])
    check_hook_operands(bench, settings, policy, chain)
    ok("SC-005 published hook environment, current clock, stale clock controls, every upstream failure and colon or trimmed paths")


def test_service_adoption(base: Path, real: str) -> None:
    """Only a published, reloaded and exactly matching unit reaches one activation."""
    bench = Bench(base, real)
    folder = bench.home.user / ".config" / "systemd" / "user"
    folder.mkdir(parents=True)
    unit, approver = folder / "handfest-approver.service", bench.stand_ins / "handfest-approver"
    edited = bench.home.base / "edited unit"
    vector = [str(approver), "--socket", str(bench.root / "state/approver.sock"), "--key", str(bench.home.signer), "--prompt", "auto"]
    edited.write_text("[Service]\nExecStart=" + " ".join(f'"{word}"' for word in vector) + "\n")
    procedure = "handfest_approver_bin=$1 unit_edited=$2\n" + guide_block("handfest_check_socket || exit 1\nhandfest_choose_signer || exit 1")
    procedure += guide_block('unit_source="') + guide_block("unit_expected=(") + guide_block("handfest_publish_file \"$HOME\" .config/systemd/user")
    procedure += guide_block("systemctl --user daemon-reload") + guide_block("handfest_check_unit \"$handfest_file\" \"${unit_expected[@]}\" || exit 1\nhandfest_consent")

    def loaded(active: str, start: object = None, **change: object) -> None:
        facts = {"LoadState": "loaded", "FragmentPath": str(unit), "NeedDaemonReload": False, "Names": [unit.name], "DropInPaths": [], "ActiveState": active, **change}
        command = [[vector[0], vector, False, 0, 0, 0, 0, 0, 0, 0]] if start is None else start
        lines = lambda values: "".join(json.dumps({"type": "x", "data": value}) + "\n" for value in values)
        extra = [facts.pop(name, []) for name in ("ExecCondition", "ExecStartPre", "ExecStartPost")]
        bench.answers = {"busctl": [("LoadUnit", 0, lines([["/org/unit"]])), ("Unit LoadState", 0, lines(facts.values())), ("Service ExecStart", 0, lines([command, *extra]))]}

    def activations() -> list[str]:
        return [words[1] for words in bench.acted("systemctl") if words[1] in ("enable", "restart", "start")]

    for active, action in (("inactive", ["--user", "enable", "--now", unit.name]), ("active", ["--user", "restart", unit.name])):
        loaded(active)
        bench.passes(procedure, (approver, edited))
        assert bench.acted("systemctl")[0] == ["--user", "daemon-reload"] and bench.acted("systemctl")[-1] == action and len(activations()) == 1
        assert unit.read_bytes() == edited.read_bytes()
        unit.unlink()
    changed = [vector[:place] + ["/decoy"] + vector[place + 1:] for place in range(len(vector))] + [vector[:-1], [*vector, "--ready"]]
    wrong = [dict(start=[[words[0], words, False]]) for words in changed]
    wrong += [dict(start=[]), dict(start=[[vector[0], vector, False]] * 2), dict(start=[[vector[0], vector, True]]), dict(DropInPaths=["/run/override.conf"]),
              dict(FragmentPath="/decoy"), dict(NeedDaemonReload=True), dict(Names=[unit.name, "alias.service"]), dict(LoadState="not-found"), dict(ExecStartPre=[["/x", ["/x"], False]])]
    for change in wrong:
        for active in ("inactive", "active"):
            loaded(active, **change)
            bench.stops("adoption.unit.mismatch", procedure, (approver, edited))
            assert not activations(), change
            unit.unlink()
    for active in ("activating", "failed", "deactivating"):
        loaded(active)
        bench.stops("adoption.unit.state", procedure, (approver, edited))
        assert not activations()
        unit.unlink()
    loaded("inactive")
    good = bench.answers
    for answers in ({"busctl": [("", 1, "")]}, {"busctl": [("", 0, "not json\n")]}, {}):
        bench.answers = answers
        bench.stops("adoption.unit.unreadable", procedure, (approver, edited))
        assert not activations()
        unit.unlink()
    bench.answers = {**good, "systemctl": [("daemon-reload", 1, "")]}
    assert bench.do(procedure, (approver, edited)).status == 1 and not activations() and not bench.acted("busctl")
    unit.unlink()
    bench.answers = good
    for answers in ([b"NO\n"], [b"CONFIRM\n", b"NO\n"]):
        bench.stops("adoption.consent.missing", procedure, (approver, edited), answers=answers)
        assert not activations()
        unit.unlink(missing_ok=True)
    unit.symlink_to(bench.home.base / "peer")
    bench.stops("operator.destination.refused", procedure, (approver, edited))
    assert not bench.acted("systemctl")
    ok("SC-008 published service procedure: one start or restart, and none for any drop-in, stale, foreign or unreadable unit")


def test_installed_copies(base: Path, real: str) -> None:
    """Each installed copy and the printed handoff work alone, and a changed copy is refused before use."""
    desk = Desk(base, real)
    away = desk.home.base / "elsewhere"
    away.mkdir()
    expected = guidance.guide_procedure()
    case = desk.case("key", record=True)
    for source in ("agy", "claude", "codex", "handoff"):
        text = desk.home.handoff if source == "handoff" else desk.home.skills[source].read_text(encoding="utf-8")
        assert guidance.guide_procedure(text) == expected and (source == "handoff" or "](#checked-operator-procedure)" in text)
        (desk.mandates / "out.json").unlink(missing_ok=True)
        desk.home.control(case[2], 0, [desk.verified])
        found = Terminal(desk.home, "cd -- elsewhere || exit 1\n" + case[0] + SHOW, case[1], script=desk.home.script(source))
        assert found.status == 0 and [len(desk.home.calls(key)) for key in ("render", "revoke")] == [2, 1], found.refusal
        for damaged in (text.replace(expected, ""), text.replace(expected, expected + "\n" + expected), text.replace("require(plan.render() == plan.text)", "pass", 1)):
            try:
                same = guidance.guide_procedure(damaged) == expected
            except AssertionError:
                same = False
            assert not same, "a changed copy must fail before it runs"
    ok("SC-005 three skills and the handoff each run the complete procedure alone, and changed copies are refused")


CODEX = r'''#!/usr/bin/python3 -I
"""Decode the one Codex configuration in CODEX_HOME. No session and no server."""
import json, os, sys, tomllib
with open(@BASE@ + "/log", "a", encoding="utf-8") as log:
    log.write(json.dumps({"key": "codex", "argv": sys.argv[1:], "cwd": sorted(os.listdir("."))}) + "\n")
try:
    with open(os.environ["CODEX_HOME"] + "/config.toml", "rb") as stream:
        servers = tomllib.load(stream).get("mcp_servers", {})
except ValueError:
    sys.exit("error: invalid configuration")
print(json.dumps([{"name": name, "enabled": entry.get("enabled", True), "transport": {"type": "stdio", "command": entry.get("command"), "args": entry.get("args", []),
      "env": entry.get("env"), "env_vars": entry.get("env_vars", []), "cwd": entry.get("cwd")}} for name, entry in servers.items()]))
'''


def test_codex_configurations(base: Path, real: str) -> None:
    """Both Codex destinations use the published isolated decoding before and after publication."""
    bench = Bench(base, real)
    (bench.stand_ins / "codex").write_text(CODEX.replace("@BASE@", repr(str(bench.home.base))), encoding="utf-8")
    vector = proxy_vector(bench.root)
    published = ('current=$1 edited=$2 config_base=$3 private_dir=$4 codex_bin=$5\nshift 5\nexpected_proxy=("$@")\n' + guide_block("codex_list() {"))
    other = '[mcp_servers.other]\ncommand = "keep"\nargs = ["x"]\n'
    entry = (bench.root / "templates" / "codex-config.toml").read_text().replace("ed25519:<agent-public-key-hex>", AGENT)
    edited, private = bench.home.base / "edited.toml", bench.home.base / "private"
    private.mkdir(mode=0o700)
    for place, untouched in ((bench.home.user, bench.project), (bench.project, bench.home.user)):
        for folder in (place, untouched):
            (folder / ".codex").mkdir(exist_ok=True)
            (folder / ".codex" / "config.toml").write_text(other)
        current = place / ".codex" / "config.toml"
        operands = (current, edited, place, private, bench.stand_ins / "codex")
        edited.write_text(other + "\n" + entry + 'env_vars = ["GITHUB_PERSONAL_ACCESS_TOKEN"]\n')
        bench.passes(published, (*operands, *vector))
        assert current.read_bytes() == edited.read_bytes() and (untouched / ".codex" / "config.toml").read_text() == other
        assert [(call["argv"], call["cwd"]) for call in bench.home.log() if call["key"] == "codex"] == [(["mcp", "list", "--json"], [])] * 3
        current.write_text(other)
        for code, text in (("command", entry.replace("state/handfest-ledger", "state/other")), ("command", entry.replace('"npx", "-y"', '"npx"')),
                           ("command", entry.replace('command = "handfest-mcp"', 'command = "env"')), ("command", entry + "enabled = false\n"),
                           ("command", entry + 'cwd = "/x"\n'), ("credential", entry + 'env = { GITHUB_PERSONAL_ACCESS_TOKEN = "SYNTHETIC" }\n')):
            edited.write_text(other + text)
            bench.stops("adoption.client." + code, published, (*operands, *vector))
        edited.write_text(other.replace("keep", "lost") + entry)
        bench.stops("adoption.client.unrelated", published, (*operands, *vector))
        for text in (other + entry + entry, "not toml ["):
            edited.write_text(text)
            assert bench.do(published, (*operands, *vector)).status == 1
        assert current.read_text() == other
    ok("SC-008 published Codex steps for the user and the project file, with isolated decoding and every mismatch refused")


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
    for operands in ((digest, key, twin.decode()[:-1]), ("0" * 64, key, line), (digest, OTHER, line), (digest, key, line + " comment"), (hashlib.sha256(twin).hexdigest(), key, line)):
        remote.stops("adoption.public.invalid", receive, operands)
        assert not remote.acted("init") and not installed.exists()
    remote.passes(receive, (digest, key, line))
    assert installed.read_bytes() == one and stat.S_IMODE(installed.stat().st_mode) == 0o600
    assert remote.acted("init") == [["init", "--dir", str(remote.root), "--principal-name", "Valentin", "--ssh-key", str(installed)]]
    inode = installed.stat().st_ino
    remote.passes(receive, (digest, key, line))
    assert installed.stat().st_ino == inode, "identical bytes are reused"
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
    assert text.index("handfest_export_public \"$laptop_public\"") < text.index("**Laptop: start the approver**") < text.index("RemoteForward <remote_handfest_socket> <laptop_handfest_socket>")
    ok("SC-008 Mode 3b: canonical export, exact import, reuse, same-identity decoy, legacy comment and both endpoints withheld")


def typed_path(path: object) -> bytes:
    """Independent printable record of one path, as an operator enters it."""
    data = os.fsencode(str(path))
    return b"%d\n%s.\n" % (len(data), b"".join(data[at:at + 64].hex().encode() + b"\n" for at in range(0, len(data), 64)))


def test_transfer_roles(base: Path, real: str) -> None:
    """Every role shows one decoded path and needs an answer typed after its prompt."""
    skill = Home(base, real).skills["codex"].read_text(encoding="utf-8")
    odd = base / "odd \x15 'dir'\t"
    odd.mkdir()
    (odd / "-file\t.pub").write_text("inert\n")
    plain = base / "plain 'dir' ü"
    plain.mkdir()
    for role, path in (("home", plain), ("checkout", plain), ("binary", Path(real)), *((role, odd / "-file\t.pub") for role in ("principal", "agent", "draft", "destination"))):
        record = invoke(skill, 'handfest_encode_path "$1"', base, str(path)).stdout
        assert record == typed_path(path)
        after = 'handfest_capture_identity "$handfest_path" && printf %s "$handfest_captured_id"' if role == "binary" else 'printf %s "$handfest_path"'
        command = f"unset handfest_home handfest_root_id\nhandfest_receive_path {role} && {after}"
        for typed_ahead in (b"CONFIRM\n", b"CON"):
            status, data, _ = guidance.terminal_invocation(skill, command, record + typed_ahead, b"\x04")
            assert status and not data, (role, typed_ahead)
        status, data, shown = guidance.terminal_invocation(skill, command, record)
        assert status == 0 and data.decode() == (capture_bin_id(real) if role == "binary" else str(path)) and json.dumps(str(path)).encode() in shown, role
    ok("SC-002 seven transfer roles with typed-ahead answers discarded and one fresh confirmation each")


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
    kept, block_ = policy.read_bytes(), guide_block("handfest_refresh || exit 1")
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
    found = bench.do(block_, answers=[b"CONFIRM\n"] * 2, changes=(('"${bound[0]}" --handfest-home "$handfest_home")"', '"${bound[0]}")"'),), typed=typed_path(checkout))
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
    receive = guide_block("handfest_receive_path principal || exit 1")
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
        assert found.status == 0 and bench.acted("init") == [["init", "--dir", str(bench.root), "--principal-name", "Valentin", flag, str(operand)]], (flag, found.refusal)
    reserved = bench.root / "profile-reader.v1.confirmed"
    for snippet, before, options in ((trials[0][2], trials[0][3], trials[0][4]), (trials[6][2], trials[6][3], {}), (trials[1][2], receive, {"typed": typed_path(keys / "only-handle")}),
                                     (trials[4][2], "gpg_fpr=$1\n", {"args": ("01234",)}), *((pair % kind, text, {"typed": typed_path(reserved)}) for kind, text in (("ssh-key", receive), ("piv-pubkey", other)))):
        assert option(snippet, before, **options).status != 0 and not bench.acted("init"), "an existing output or unsafe file gives no init"
    enroll = "handfest_anchor_file new \"$new_handle.pub\""
    assert option(enroll, "new_handle=$1\n", args=(keys / "fresh",)).status == 0 and bench.acted("ssh-keygen") == [["-t", "ed25519-sk", "-f", str(keys / "fresh")]]
    for taken in ("card", "only-handle"):
        assert option(enroll, "new_handle=$1\n", args=(keys / taken,)).status != 0 and not bench.acted("ssh-keygen"), "an existing name never enrolls"
    write_profile(str(bench.root), bench.home.profile)
    assert option(trials[4][2], "gpg_fpr=$1\n", args=(fingerprint,)).refusal == "setup.profile.present" and not bench.acted("init")
    ok("SC-002 six published setup options: one exact init vector each, companion reuse, and no init or enrollment over existing names")


def test_demo_steps(base: Path, real: str) -> None:
    """The practice steps of Section 4 and the live vector of Section 5 use only the selected installation."""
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
    for snippet, target, words, reason, name in (("handfest_revoke demo-root", IDS[0], ["--mandate", str(signed)], "Session completed", "demo-root.revoked.json"),
                                                 ("--reason='Agent key retired'", AGENT, ["--target-key", AGENT], "Agent key retired", "agent.revoked.json")):
        body = envelope(revocation_text(bench.home.name, target, reason, at=moment), calendar.timegm(time.strptime(moment, "%Y-%m-%dT%H:%M:%SZ")), LAST_SECOND)
        bench.passes(head + f"reviewed_root_id=$1 revoke_at={moment}\n" + guide_block(snippet), (IDS[0],), rules=(one,), output=body)
        assert [call[:-1] for call in bench.acted("revoke")] == [["revoke", *words, "--effective", moment, "--by-kind", "human", f"--by-name={bench.home.name}",
                                                                  f"--reason={reason}", f"--key={bench.home.signer}", "--ledger", str(bench.ledger), "--out"]]
        assert (bench.mandates / name).is_file()
    bench.passes(guide_block('"$handfest_bin" audit \\\n  --ledger "$ledger_path"'))
    assert bench.acted("audit")[-1] == ["audit", "--ledger", str(bench.ledger), "--actor-key", AGENT]
    (bench.mandates / "live-fs.signed.json").write_text("{}\n")
    live = head + "reviewed_live_id=$1 handfest_mcp_bin=$2 handfest_staging=$3\nwritable_roots=(\"$4\")\n" + guide_block("handfest_verified_chain 1 --chain live-fs")
    operands = (IDS[0], bench.stand_ins / "handfest-mcp", "/srv/shared", bench.project)
    found = bench.passes(live + 'printf "%s\\n" "${expected_proxy[@]}"', operands, rules=(one,))
    assert found.out.decode().splitlines() == proxy_vector(bench.root, "live-fs.signed.json", "staging-fs-policy-map.json", ("@modelcontextprotocol/server-filesystem", "/srv/shared"))
    bench.stops("adoption.placement.exposed", live, (*operands[:3], bench.home.base), rules=(one,))
    bench.ledger.rename(bench.home.base / "kept ledger")
    bench.stops("reader.ledger.missing", live, operands, rules=(one,))
    assert not bench.ledger.exists() and not bench.acted("audit", "verify")
    ok("SC-005 published practice draft, request, signature, both revocations and audit, and the live vector of the selected home")


def main() -> int:
    handfest_bin = guidance.locate_handfest_bin()
    test_reader_operations(handfest_bin)
    first = (test_writer_routes, test_validity_vectors, test_writer_outputs, test_output_controls, test_previews, test_replacements, test_races, test_changed_inputs,
             test_chain_results, test_procedure_arguments, test_drafts, test_gate_sequence, test_witnessed_first_use, test_first_writes, test_client_configurations,
             test_refresh, test_transfer_roles, test_setup_options, test_demo_steps, test_destinations, test_isolation, test_sources_and_sockets, test_live_mandates,
             test_hook_environment, test_service_adoption, test_codex_configurations, test_two_hosts, test_installed_copies)
    with tempfile.TemporaryDirectory(prefix="h") as td, ThreadPoolExecutor(max_workers=4) as pool:
        folders = [Path(tempfile.mkdtemp(dir=td)) for _ in first]
        for future in [pool.submit(trial, folder, handfest_bin) for trial, folder in zip(first, folders)]:
            future.result()
        test_clap_vectors(Path(td))
    print(f"\nALL {guidance.PASS_COUNT} OPERATOR-HANDOFF TESTS PASSED. {len(guidance.NOT_RUN)} NOT RUN.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

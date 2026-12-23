"""Operator fixtures shared by the HF-904 operator modules: recording adapter, homes, models and benches.

Every fixture uses a disposable home, synthetic public values and a recording adapter
as the confirmed executable. The adapter passes read-only commands to the built CLI
and never signs, requests, revokes, contacts a service or starts a client.
"""

from __future__ import annotations

import contextlib
import importlib.util
import itertools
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
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("guidance", Path(__file__).resolve().with_name("proof-support.py"))
guidance = importlib.util.module_from_spec(_SPEC)
sys.modules["guidance"] = guidance
_SPEC.loader.exec_module(guidance)
REPO_ROOT, QUICKSTART_DOC, capture_bin_id = guidance.REPO_ROOT, guidance.QUICKSTART_DOC, guidance.capture_bin_id
create_initialized_ledger, extract_common_reader_from_installer = guidance.create_initialized_ledger, guidance.extract_common_reader_from_installer
make_profile, write_profile, run_installer = guidance.make_profile, guidance.write_profile, guidance.run_installer
snapshot_tree, run_provision_block, Terminal = guidance.snapshot_tree, guidance.run_provision_block, guidance.Terminal

PRINCIPAL, AGENT, OTHER = ("ed25519:" + pair * 32 for pair in ("11", "22", "33"))
IDS = ["sha256:" + digit * 64 for digit in "abc"]
HARD_NAME = "-Va\"l\\ \u200cé $(x) `y` \\u0041"
AT, AT_SECOND, LAST_SECOND = "2028-02-29T23:59:59Z", 1835481599, 253402300799
ADAPTER = r'''#!/usr/bin/python3 -I
"""Inert recording adapter. Writers only receive synthetic fixture output."""
import json, os, signal, sys
REAL, BASE = @REAL@, @BASE@
args = sys.argv[1:]
key = args[0] if args else ""
if key == "preview-revocation":
    key = "timestamp" if args[1].startswith("--timestamp-only") else "render"
with open(BASE + "/log", "a+", encoding="utf-8") as log:
    log.seek(0)
    past = [json.loads(line) for line in log]
    nth = 1 + sum(entry.get("key") == key for entry in past)
    log.write(json.dumps({"key": key, "argv": args, "nth": nth}) + "\n")
with open(BASE + "/control", encoding="utf-8") as stream:
    control = json.load(stream)
for source, target in control.get("moves", {}).get(key, []):
    os.rename(source, target)
if key == "verify" and any(entry["key"] == "revoke" and "--ledger" in entry["argv"] for entry in past):
    sys.exit("a recorded revocation applies")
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
    if control.get("interrupt"):
        os.kill(os.getppid(), signal.SIGINT)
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
    return (f'HANDFEST v1\nFROM human {quoted(name)} (key: {principal})\nTO agent "agent-custom" (key: {agent})\nDELEGATION max 0 hops\n'
            'ALLOW git.pr.merge\nON repo "handfest"\nLIMIT 5 calls\n')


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

    def __init__(self, base: Path, real: str, name: str = HARD_NAME, selection: str = "sel ünt") -> None:
        self.base, self.name, self.acts = base, name, {}
        self.user, self.root = base / "user", Path(os.path.realpath(base / selection))
        self.user.mkdir()
        done = run_installer(str(self.user), ["--handfest-home", f"{base}/{selection}"])
        assert done.returncode == 0, done.stderr
        self.skills = guidance.skill_paths(str(self.user))
        self.handoff = done.stdout.decode("utf-8")
        self.adapter = base / "handfest adapter"
        self.adapter.write_text(ADAPTER.replace("@REAL@", repr(real)).replace("@BASE@", repr(str(base))), encoding="utf-8")
        self.adapter.chmod(0o755)
        self.control()
        self.keys = base / "private keys"
        self.keys.mkdir(mode=0o700)
        self.signer = self.keys / "key with space.json"
        self.signer.write_text("inert\n")
        create_initialized_ledger(self.root / "state" / "handfest-ledger.sqlite")
        self.profile = make_profile(str(self.root), principal_name=name, principal_key_id=PRINCIPAL, signer_kind="local-ed25519", signer_hint=str(self.signer),
                                    agent_key_id=AGENT)
        write_profile(str(self.root), self.profile)
        identity = capture_bin_id(str(self.adapter))
        done = run_provision_block(self.skills["agy"].read_text(), str(self.adapter), identity, str(base))
        assert done.returncode == 0, done.stderr
        self.mandates = self.root / "mandates"

    def control(self, output: object = b"", status: int = 0, rules: list[dict[str, object]] | None = None, swap: bool = False) -> None:
        raw = output if isinstance(output, bytes) else json.dumps(output, ensure_ascii=False).encode("utf-8")
        (self.base / "control").write_text(json.dumps({"output": raw.hex(), "status": status, "rules": rules or [], "swap": swap, **self.acts}))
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
    command, source, target = json.load(open(@LOG@ + ".move"))
    if sys.argv[1] == command:
        os.unlink(@LOG@ + ".move")
        os.rename(source, target)
if sys.argv[1:2] in (["fmt"], ["audit"], ["keyid"], ["verify"]):
    os.execv(@REAL@, [@REAL@, *sys.argv[1:]])
'''
PUBLIC_NAMES = ("handfest_bin handfest_bin_id profile_path handfest_init_dir handfest_first_path principal_name_q principal_key_id "
                "agent_name_q agent_key_id signer_kind signer_hint mandates_dir ledger_path policy_map_path").split()
COMPANIONS = ("-journal", "-wal", "-shm", ".checkpoints.jsonl")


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

    def bash(self, command: str, *args: str, strict: bool = False, before: str = "", cwd: Path | None = None,
             extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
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

    def exchange(self, command: str, source: Path, target: Path) -> None:
        """Move one prepared entry into place while the next such call runs."""
        Path(f"{self.log}.move").write_text(json.dumps([command, str(source), str(target)]))

    def calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []


START, END = "2026-11-24T17:00:00Z", "2026-11-25T01:00:00Z"
START_SECOND, END_SECOND = 1795539600, 1795568400
REVOKERS = {"key": (OTHER, ["--target-key", OTHER]), "digest": (IDS[0], ["--target-mandate", IDS[0]]),
            "file": (IDS[2], ["--chain", "root.signed.json", "--chain-id", IDS[0], "--chain", "mid.signed.json", "--chain-id", IDS[1],
                              "--chain", "leaf.signed.json", "--chain-id", IDS[2]])}


class Desk:
    """One provisioned home with a draft, a three-file chain and a socket for writer trials."""

    def __init__(self, base: Path, real: str, name: str = HARD_NAME, selection: str = "sel ünt") -> None:
        place = Path(tempfile.mkdtemp(prefix="d", dir=base))
        (place / "real" / "deep").mkdir(parents=True)
        (place / "way").symlink_to(place / "real" / "deep")
        self.home = Home(place, real, name, selection)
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

    def case(self, route: str, reason: str | None = "-x", record: bool = False, start: str = "=" + START, end: str = "=" + END,
             effective: str = AT) -> tuple[str, list[str], dict[str, object]]:
        """Return one shell command, its arguments and the synthetic envelope a correct writer would produce."""
        if route in ("sign", "request"):
            command = [f"handfest_{route}", "draft.hf", "out.json", "--by-kind", "human", "--valid-from" + start, "--valid-until" + end]
            command += ["--socket", str(self.socket)] if route == "request" else []
            return "\"$@\"", command, envelope(self.words, START_SECOND, END_SECOND)
        target, selector = REVOKERS[route]
        command = ["handfest_revoke", "out.json", *selector, "--by-kind", "human", "--by-name-token", json.dumps(self.home.name, ensure_ascii=False),
                   "--by-key", PRINCIPAL, "--effective", effective]
        command += [f"--reason={reason}"] if reason is not None else []
        command += ["--record"] if record else []
        command += ["--valid-from" + start] * (start != "=" + START) + ["--valid-until" + end] * (end != "=" + END)
        return "\"$@\"", command, envelope(revocation_text(self.home.name, target, reason, at=effective), AT_SECOND, LAST_SECOND)

    def run(self, case: tuple[str, list[str], dict[str, object]], output: object = None, status: int = 0, rules: tuple = (), changes: tuple = (),
            first: bool = False, **options) -> Terminal:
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


def rule(key: str, nth: int | None = None, stdout: bytes = b"", stderr: str = "", status: int = 0) -> dict[str, object]:
    found: dict[str, object] = {"key": key, "stdout": stdout.hex(), "stderr": stderr, "status": status}
    return found if nth is None else {**found, "nth": nth}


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
GO_ON = "[[ $? == 0 ]] || exit 1\n"  # the harness goes on only after a block that succeeded


def guide_block(snippet: str) -> str:
    """Return the one published shell block that holds a snippet."""
    found = [text for text in re.findall(r"^ *```bash\n(.*?)^ *```$", QUICKSTART_DOC.read_text(encoding="utf-8"), re.M | re.S) if snippet in text]
    assert len(found) == 1, f"expected one published block with {snippet!r}, got {len(found)}"
    return found[0] + GO_ON


class Bench(Desk):
    """A desk that also loads the published adoption checks and uses recorded stand-ins."""

    def __init__(self, base: Path, real: str, name: str = "Valentin \"V\" ü", selection: str = "sel ünt") -> None:
        super().__init__(base, real, name, selection)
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

    def do(self, command: str, args: tuple = (), rules: tuple = (), changes: tuple = (), output: object = b"", extra: dict[str, str] | None = None,
           **options) -> Terminal:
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


def typed_path(path: object) -> bytes:
    """Independent printable record of one path, as an operator enters it."""
    data = os.fsencode(str(path))
    return b"%d\n%s.\n" % (len(data), b"".join(data[at:at + 64].hex().encode() + b"\n" for at in range(0, len(data), 64)))


class Checks:
    """The staging and placement steps of the published text, run on disposable copies with exact removals.

    A copy takes supplied identities, a supplied mount table and another platform. Nothing in the published
    text names any of them.
    """

    ENTRY = "try:\n    with contextlib.ExitStack() as stack:\n        result"
    IDENTITY = ("    return st.st_dev, st.st_ino\n", "    return SUPPLIED.get((st.st_dev, st.st_ino), (st.st_dev, st.st_ino))\n")
    SHELL = ('"/bin/bash"', "SHELL")

    def __init__(self) -> None:
        texts = [(extract_common_reader_from_installer(), "HANDFEST_LIB_PY")]
        texts += [(QUICKSTART_DOC.read_text(encoding="utf-8"), name) for name in ("HANDFEST_PUBLISH_PY", "HANDFEST_ADOPT_PY")]
        self.text = "".join(re.search(rf"<<'{name}'[^\n]*\n(.*?)^{name}$", text, re.M | re.S)[1] for text, name in texts)
        assert self.text.count(self.ENTRY) == 1
        self.text, self.copies = self.text[:self.text.index(self.ENTRY)], {}

    def copy(self, changes: tuple[tuple[str, str], ...]) -> object:
        if changes not in self.copies:
            text = self.text
            for old, new in changes:
                assert text.count(old) == 1, f"expected one {old!r}"
                text = text.replace(old, new)
            self.copies[changes] = compile(text, "published", "exec")
        return self.copies[changes]

    def run(self, step: str, operands: list[str], changes: tuple[tuple[str, str], ...] = (), **supplied: object) -> str:
        """Return the refusal of one step, or nothing when it accepts."""
        space = {"__name__": "published"}
        exec(self.copy((self.IDENTITY, self.SHELL, *changes)), space)
        space.update({"SUPPLIED": {}, "SHELL": "/bin/bash", **supplied})
        try:
            with contextlib.ExitStack() as stack:
                space["STEPS"][step](stack, operands)
        except Exception as error:
            return space["report"](error, "adoption.internal")
        return ""


def mount_line(system: str, point: object) -> bytes:
    """One line of the kernel's mount table, with its octal escapes."""
    shown = re.sub(rb"[\x00-\x20\\\x7f]", lambda found: b"\\%03o" % found[0][0], os.fsencode(str(point)))
    return b"99 1 %s / %s rw - ext4 none rw\n" % (system.encode(), shown)


MANAGED = ("state", "mandates", "hooks", "templates", "public")
EXPOSED = "adoption.placement.exposed"


def named(*points: object) -> str:
    """The refusal of placement that names these mount points."""
    return "\n".join([EXPOSED, *(f"Mount point {json.dumps(str(point))} must be unmounted or placed outside the writable root." for point in points)])


class World:
    """Homes, programs, links and private files, each in a directory of its own, with supplied identities and mounts."""

    MEMBERS = {"cli": ("cliup/cli", "handfest", "srvc/clinks"), "python3": ("pyup/py", "python3", "srvp/plinks"),
               "mcp": ("mcpup/mcp", "handfest-mcp", "srvm/mlinks"), "bash": ("shup/sh", "bash", None), "script": ("outup/out", "pre-tool-use.sh", None)}

    HOME = "safe/hf"

    def __init__(self, base: Path, checks: Checks, place: Path | None = None) -> None:
        self.base, self.checks = Path(os.path.realpath(place or tempfile.mkdtemp(prefix="w", dir=base))), checks
        self.supplied, self.lines, self.linux, self.default = {}, [("8:1", "/")], True, "user/.handfest"
        for name in ("user/.config/systemd/user", "keysup/keys", "namesup/names", "realup/real", "srvh/links", "outer/shared/plain", "work/usb",
                     "view/dir/child",
                     "spare/x", *(f"{home}/{name}" for home in (self.HOME, self.default) for name in (*MANAGED, "mandates/sub"))):
            self.at(name).mkdir(parents=True, exist_ok=True)
        for name in ("keysup/keys/agent.key", "keysup/keys/recovery.key", "realup/real/other.key", "outer/shared/plain/note",
                     "user/.config/systemd/user/h.service",
                     *(f"{home}/state/ledger" for home in (self.HOME, self.default)), f"{self.default}/hooks/pre-tool-use.sh"):
            self.at(name).write_text(name)
        script = self.at(self.HOME) / "hooks" / "pre-tool-use.sh"
        script.exists() or script.write_text("inert\n")
        for folder, name, links in self.MEMBERS.values():
            self.at(folder).mkdir(parents=True)
            (self.at(folder) / name).write_text("inert\n")
            (self.at(folder) / name).chmod(0o755)
            if links:
                self.at(links).mkdir(parents=True)
                (self.at(links) / name).symlink_to(self.at(folder) / name)
        self.at("namesup/names/other.key").symlink_to(self.at("realup/real/other.key"))
        self.home, self.physical, self.user = self.at("srvh/links/hf"), self.at(self.HOME), self.at("user")
        self.home.symlink_to(self.physical)
        self.cli, self.program = self.at("srvc/clinks/handfest"), self.at("srvm/mlinks/handfest-mcp")
        self.search = {"hook": str(self.at("srvp/plinks")), "mcp": str(self.at("srvm/mlinks"))}
        self.private, self.shell = [self.at("keysup/keys/agent.key"), self.at("namesup/names/other.key")], str(self.at("shup/sh/bash"))
        self.furnish()
        self.bind()

    def at(self, name: str) -> Path:
        return self.base / name

    def furnish(self) -> None:
        """An ordinary world keeps its inert programs."""

    def bind(self) -> None:
        """Write the operator's record for the home and the program as they are spelled now."""
        st, record = self.physical.stat(), self.physical / "profile-reader.v1.confirmed"
        self.bound = [f"{self.home}/profile.json", str(self.cli), f"{st.st_dev}:{st.st_ino}", capture_bin_id(str(self.cli))]
        record.write_text(f"v1:{os.fsencode(self.home).hex()}:{self.bound[2]}:{self.bound[3]}\n")
        record.chmod(0o600)

    def identity(self, path: Path) -> tuple[int, int]:
        st = os.lstat(path)
        return self.supplied.get((st.st_dev, st.st_ino), (st.st_dev, st.st_ino))

    def give(self, path: Path, identity: tuple[int, int]) -> None:
        st = os.lstat(path)
        self.supplied[st.st_dev, st.st_ino] = identity

    def number(self, path: Path, device: int = 7777) -> None:
        """Give an entry another device number and an identity that matches nothing."""
        self.give(path, (device, os.lstat(path).st_ino))

    def mount(self, point: Path, system: str = "8:1") -> None:
        self.lines.append((system, point))

    def write_table(self, raw: bytes | None = None) -> Path:
        """Write the supplied mount table, or the given bytes, and return its path. The word missing stands for no table."""
        table = self.base / "table"
        if raw == b"missing":
            return self.base / "no table"
        table.write_bytes(b"".join(mount_line(*line) for line in self.lines) if raw is None else raw)
        return table

    def run(self, step: str, operands: list[object], changes: tuple[tuple[str, str], ...], raw: bytes | None) -> str:
        table = self.write_table(raw)
        return self.checks.run(step, [*self.bound, *map(str, operands)], changes, SUPPLIED=self.supplied, MOUNT_TABLE=str(table),
                               LINUX=self.linux, SHELL=self.shell)

    def staging(self, shared: Path | None = None, *changes: tuple[str, str], name: str = "*", raw: bytes | None = None) -> str:
        return self.run("staging", [shared or self.at("outer/shared"), name, self.user, *self.private], changes, raw)

    def placement(self, root: Path | list[Path] | None = None, *changes: tuple[str, str], kind: str = "mcp", raw: bytes | None = None) -> str:
        roots = root if isinstance(root, list) else [root or self.at("work")]
        stated = [self.program] if kind == "mcp" else []
        return self.run("placement", [self.user, *roots, "--", kind, self.search[kind], *stated, "--", *self.private], changes, raw)


# Each guard of the closed table and the exact text whose removal takes it away.
GUARDS = {
    "H": (("        require_disjoint(found, home.physical)\n", ""), ('            require_disjoint(found, user + "/.handfest")\n', "            pass\n")),
    "K": (("        kept.apart(found)\n", ""),),
    "T": (("            require(not any(below(found, point) for _, point in mounts()))\n", "            mounts()\n"),),
    "L": (("            require(not stat.S_ISLNK(st.st_mode))\n", ""),),
    "V": (("            require(ident(st)[0] == device)\n", ""),),
    "W": (("                require(ident(st) not in kept.above and ident(st) not in kept.inside)\n", "                pass\n"),),
    "B": (("            require_disjoint(root, home.physical)\n", ""),),
    "G": (("            require(all(ident(os.stat(root)) not in lineage(program) for program in programs))\n", ""),),
    "R": (("            require(ident(os.stat(root)) not in holders)\n", ""),),
    "A": (("            kept.apart(root)\n", ""),),
    "M": (("            if inside:\n                kept.apart(point)\n", ""),),
    "D": (("            require(system not in systems and ident(os.lstat(point))[0] not in numbers)\n", "            os.lstat(point)\n"),),
    "N": (("            single_file(os.stat(location))\n", "            pass\n"),),
}


def without(*guards: str) -> tuple[tuple[str, str], ...]:
    """The changes that remove these guards from a disposable copy."""
    return tuple(change for guard in guards for change in GUARDS[guard])


ROWS = ("Home", "Managed directory", "Other protected directory", "Listed private file", "Link holder", "Program file", "Program holder")
FORMS = {"S1": "tpavw", "S2": "tpvw", "S3": "tpa", "P1": "tpavw", "P2": "tpvw", "P3": "tpa"}
FILE_ROWS, HOLDER_ROWS = ("Listed private file", "Program file"), ("Link holder", "Program holder")
# How the mounted parts of a holder and a mounted root directly below one are built: own filesystem or the holder's.
PART_MOUNTS, ROOT_MOUNTS = ("own-at", "own-above", "bind-at", "bind-above"), ("own-root", "bind-root")


class Case(NamedTuple):
    """One placement of one thing: where it turns up, in which form, and how it is supplied."""

    platform: str
    row: str
    column: str
    form: str
    member: str
    ground: str
    link: bool | None = None

    @property
    def kind(self) -> str:
        return "hook" if self.member in ("bash", "python3", "script") else "mcp"

    @property
    def mounted(self) -> bool:
        return self.ground not in ("id", "above", "physical")


def members(row: str, form: str) -> list[str]:
    """Every member of one row. An absent directory has only the form of the directories above its name."""
    if row == "Home":
        return ["selected", "default", *["default-absent"] * (form == "a")]
    if row == "Managed directory":
        return [f"{home}-{name}" for home in ("selected", "default") for name in MANAGED]
    if row == "Other protected directory":
        return ["unit", "listed", "listed-name", *["unit-absent"] * (form == "a")]
    if row == "Listed private file":
        return ["listed", "listed-linked"]
    return ["home", "cli", "python3", "mcp"] if row == "Link holder" else list(World.MEMBERS)


def grounds(platform: str, row: str, column: str, form: str) -> list[str]:
    """How one form of one row is supplied at a place: by identity, by a directory above, physically or by a table line."""
    table = platform == "linux"
    if row in FILE_ROWS and (form in "pw" or column in ("S2", "P2") or column in ("S1", "P1") and form == "t"):
        return []
    if column == "S3":
        return ["id", *["mount"] * table]
    if column == "P3":
        return ["mount", "filesystem", *["own"] * (form == "p")] if table else []
    return placed_grounds(row, column, form) + (mounted_grounds(row, column, form) if table and column[0] == "P" else [])


def placed_grounds(row: str, column: str, form: str) -> list[str]:
    """The ways without a mount. A part of most things, and a holder that shows its link, must be physical."""
    if form == "p" and row not in ("Managed directory", "Program holder") or row == "Link holder" and column[0] == "S" and form in "ta":
        return ["physical"]
    if row in FILE_ROWS and form == "v":
        return ["above"]
    return ["id", *["above"] * (form == "v" and column in ("S1", "P1"))]


def mounted_grounds(row: str, column: str, form: str) -> list[str]:
    """The ways of a writable root that only the mount device rule judges."""
    if form in "vw":
        return ["filesystem"]
    if row not in HOLDER_ROWS:
        return []
    return list(PART_MOUNTS if form == "p" else ROOT_MOUNTS if (form, column) == ("t", "P2") else ())


def cases() -> list[Case]:
    """Every case of both platforms, also those that a cell calls not checked."""
    found = []
    for platform in ("linux", "without a mount table"):
        for row in ROWS:
            for column, forms in FORMS.items():
                for form in forms:
                    for ground in grounds(platform, row, column, form):
                        linked = row == "Link holder" and (column == "S1" and form == "v" or column == "S3" and form == "a")
                        shown = (True, False) if linked else (row == "Link holder" or None,)
                        found += [Case(platform, row, column, form, member, ground, link) for member in members(row, form) for link in shown]
    return found


class Placed(World):
    """A world with one case in place: the shared directory or the writable root, and the mount point to name."""

    def __init__(self, base: Path, checks: Checks, case: Case) -> None:
        super().__init__(base, checks)
        if case.member == "script":
            script = self.physical / "hooks" / "pre-tool-use.sh"
            script.unlink()
            script.symlink_to(self.at("outup/out/pre-tool-use.sh"))
        self.case, self.linux, self.point = case, case.platform == "linux", None
        self.thing, self.over = self.find()
        self.part = self.thing / "part"
        if case.form in "pw":
            self.part.mkdir()
        self.place = self.put()

    def find(self) -> tuple[Path, Path]:
        """Return the thing and the directory above it. For an absent directory the second is the existing one above its name."""
        row, member = self.case.row, self.case.member
        if member == "default-absent":
            shutil.rmtree(self.at(self.default))
            return self.user, self.user
        if member == "unit-absent":
            shutil.rmtree(self.at("user/.config/systemd/user"))
            return self.at("user/.config/systemd"), self.at("user/.config/systemd")
        if row in ("Home", "Managed directory"):
            home, _, managed = member.partition("-")
            path = (self.physical if home == "selected" else self.at(self.default)) / managed
        elif row in ("Other protected directory", "Listed private file"):
            path = self.at({"unit": "user/.config/systemd/user", "listed": "keysup/keys", "listed-name": "namesup/names",
                            "listed-linked": "realup/real"}[member])
            if row == "Listed private file":
                path /= "agent.key" if member == "listed" else "other.key"
        elif row == "Link holder":
            path = self.at("srvh/links" if member == "home" else self.MEMBERS[member][2])
        else:
            folder, name, _ = self.MEMBERS[member]
            path = self.at(folder) / (name if row == "Program file" else "")
        return path, path.parent

    def source(self) -> Path:
        """What the place shows: the thing, its part, or the directory above it."""
        if self.case.form == "a" or self.case.ground == "above":
            return self.over
        return self.part if self.case.form in "pw" else self.thing

    def link(self, folder: Path) -> None:
        if self.case.row == "Link holder" and self.case.link and self.case.form not in "pw":
            (folder / "shown link").symlink_to(self.at("outer"))

    def put(self) -> Path:
        """Put the case in place and return the shared directory or the writable root."""
        case = self.case
        if case.ground in PART_MOUNTS or case.ground in ROOT_MOUNTS:
            return self.mounted_part()
        if case.column in ("S3", "P3"):
            return self.entry()
        below = case.column in ("S2", "P2")
        if case.ground == "physical":
            place = self.source()
            if below:
                place = place / "child"
                place.mkdir()
            return place
        shown = self.at("view/dir" if below else "spare/x")
        self.link(shown)
        if case.ground == "filesystem":
            self.number(shown)
            self.mount(shown)
            self.point = shown
        else:
            self.give(shown, self.identity(self.source()))
        return shown / "child" if below else shown

    def entry(self) -> Path:
        """Make an entry inside the shared directory or below the root that is or shows the thing."""
        shared, source = self.case.column == "S3", self.source()
        path = self.at("outer/shared/e" if shared else "work/usb")
        if shared and source.is_dir():
            path.mkdir()
            self.link(path)
        elif shared:
            path.write_text("inert\n")
        if self.case.ground == "own":
            for point in (self.part, path):
                self.number(point)
                self.mount(point, "99:1")
        elif self.case.ground == "filesystem":
            self.number(path)
            self.mount(path)
        else:
            self.give(path, self.identity(source))
            if self.case.ground == "mount":
                self.mount(path)
        self.point = path
        return self.at("outer/shared" if shared else "work")

    def mounted_part(self) -> Path:
        """Make a part of a holder a mount point, at the root or above it, or a mounted root directly below the holder."""
        filesystem, _, where = self.case.ground.partition("-")
        folder = self.thing if where == "root" else self.part
        child = folder / "child"
        child.mkdir()
        root = self.part if where == "at" and self.case.column == "P1" else child
        self.point = root if where in ("at", "root") else self.part
        if filesystem == "own":
            for path in {self.point, root}:
                self.number(path)
        self.mount(self.point, "99:1" if filesystem == "own" else "8:1")
        return root

    def observe(self, *guards: str) -> str:
        """Run the one check of this case without these guards."""
        if self.case.column[0] == "S":
            return self.staging(self.place, *without(*guards))
        return self.placement(self.place, *without(*guards), kind=self.case.kind)

WHOLE_HOST = "whole host"
STOPPED = ("claude", "codex", "consent", "handfest-mcp", "systemctl")  # nothing of this runs or is asked after a refusal
LISTS = r'''edited=$1 claude_settings=$1 config_base=$2 reviewed_write_id=$3 reviewed_live_id=$3 reviewed_root_id=$3 handfest_staging=/inert
shift 3
writable_roots=() private_files=() expected_proxy=(stale) handfest_hook_env=(stale)
while [[ $1 != -- ]]; do writable_roots+=("$1"); shift; done
client_path=$2 handfest_mcp_bin=$3
shift 3
private_files=("$@")
handfest_load_public || exit 1
'''
VISIBLE = r'''
status=$?
printf '%s' "${expected_proxy+proxy }${handfest_hook_env+hook }${claude_settings+settings }"
exit "$status"
'''


def readme_block(client: str) -> str:
    """Return the adoption block of one consumer README."""
    text = (REPO_ROOT / "plugins" / client / "README.md").read_text(encoding="utf-8")
    found, = [part for part in re.findall(r"^ *```bash\n(.*?)^ *```$", text, re.M | re.S) if "unset expected_proxy" in part]
    return found


class Stage(World):
    """A world around a real installation, whose published adoption blocks run in the operator's terminal."""

    HOME = "real/deep/hf"
    STAGED = '\nstatus=$?\nprintf "%s" "${handfest_staging-}${handfest_resource_q-}"\nexit "$status"\n'
    PYTHON = "#!/bin/sh\nexec /usr/bin/python3 \"$@\"\n"

    def __init__(self, base: Path, checks: Checks, real: str) -> None:
        self.bench = Bench(base, real, "Valentin", self.HOME)
        self.installed = self.bench.program
        super().__init__(self.bench.home.base, checks, self.bench.home.base)
        self.blocks = {"start": guide_block("handfest_start_client claude"), "publish": guide_block('.claude/settings.json replace <"$edited"'),
                       "guide": guide_block("handfest_verified_chain 1 --chain live-fs.signed.json"),
                       **{client: readme_block(client) for client in ("codex", "dsh")}}
        self.turns, self.table = itertools.cycle(("guide", "codex", "dsh")), None
        root, project = self.bench.root, self.bench.project
        for name in ("claude-write-policy-map.json", "trust-policy.json"):
            (root / name).write_text("{}\n")
        for name in ("live-fs", "claude-write"):
            (root / "mandates" / f"{name}.signed.json").write_text("{}\n")
        self.edited, self.settings = self.at("edited.json"), project / ".claude" / "settings.json"
        document = json.loads((root / "templates" / "claude-settings.json").read_text().replace(str(self.at(self.HOME)), str(self.home)))
        document["hooks"]["PreToolUse"][0]["matcher"] = "Write"
        self.document = document
        self.settings.parent.mkdir()

    def furnish(self) -> None:
        """Put the working adapter, interpreter and stand-in in the places of the inert programs."""
        for name, source in (("cliup/cli/handfest", self.bench.home.adapter), ("mcpup/mcp/handfest-mcp", self.bench.stand_ins / "handfest-mcp")):
            shutil.copy2(source, self.at(name))
        self.at("pyup/py/python3").write_text(self.PYTHON)
        self.search["hook"] += f":{self.bench.stand_ins}:/usr/bin:/bin"
        self.shell = "/bin/bash"

    def bind(self) -> None:
        super().bind()
        self.program_text, count = re.subn(r"^handfest_home=.*$", lambda _: f"handfest_home={shlex.quote(str(self.home))}", self.installed, flags=re.M)
        assert count == 1 and self.program_text.count(f"handfest_root_id='{self.bound[2]}'") == 1

    def reset(self) -> None:
        """Forget every supplied identity, number and mount."""
        self.supplied.clear()
        del self.lines[1:]
        self.table = None

    def supply(self, raw: bytes | None) -> tuple[tuple[str, str], ...]:
        """The changes that give a copy of the published text this world. A real mount needs none."""
        if self.table == WHOLE_HOST:
            return ()
        identity = (Checks.IDENTITY[0], Checks.IDENTITY[1].replace("SUPPLIED", repr(self.supplied)))
        platform = () if self.linux else (('sys.platform == "linux"', "False"),)
        return (identity, ('"/proc/self/mountinfo"', repr(str(self.write_table(raw)))), *platform)

    def direct(self, kind: str, roots: list[object], *more: object) -> Terminal:
        """Call the published placement check itself, where no published block reaches it."""
        self.bench.program = self.program_text
        stated = [self.program] if kind == "mcp" else []
        operands = [*roots, *(more or ("--", kind, self.search[kind], *stated, "--", *self.private))]
        return self.bench.do('handfest_check_placement "$@"', operands, changes=self.supply(None))

    def effects(self) -> object:
        return snapshot_tree(self.bench.project), snapshot_tree(self.bench.root)

    def published(self, consumer: str, roots: list[Path], changes: tuple[tuple[str, str], ...] = (), new: bool = False, raw: bytes | None = None) -> Terminal:
        """Run one published adoption block with the supplied identities and mounts."""
        self.edited.write_text(json.dumps(self.document))
        self.settings.unlink(missing_ok=True)
        if not new:
            self.settings.write_text(json.dumps(self.document if consumer == "start" else {"kept": True}))
        block_text, kind = self.blocks[consumer], "hook" if consumer in ("start", "publish") else "mcp"
        block_text = block_text.replace("settings.json replace", "settings.json new") if new else block_text
        if consumer == "publish":
            block_text = "unset claude_settings\n" + block_text
        operands = [self.settings if consumer == "start" else self.edited, self.bench.project, IDS[0], *roots, "--", self.search["mcp"], self.program,
                    *self.private]
        before, self.bench.program = self.effects(), self.program_text
        one = rule("verify", None, ONE_HOP)
        found = self.bench.do(LISTS + block_text.removesuffix(GO_ON) + VISIBLE, operands, rules=(one,), changes=(*self.supply(raw), *changes),
                              extra={"PATH": self.search[kind] if kind == "hook" else f"{self.bench.stand_ins}:/usr/bin:/bin"})
        self.untouched = self.effects() == before
        return found

    def refuses(self, consumer: str, roots: list[Path], refusal: str, **options) -> None:
        """Require one refusal of a published block, with nothing started, asked, exported or changed."""
        found = self.published(consumer, roots, **options)
        assert found.status != 0 and found.refusal == refusal, (consumer, found.status, found.refusal, refusal)
        visible = {"start": b"proxy settings ", "publish": b"proxy "}.get(consumer, b"hook settings ")
        assert found.out == visible and self.untouched and not self.bench.acted(*STOPPED), (consumer, found.out, self.bench.home.log())

    def accepts(self, consumer: str, roots: list[Path], **options) -> None:
        found = self.published(consumer, roots, **options)
        assert found.status == 0, (consumer, found.refusal)
        assert (len(self.bench.acted("claude")) == 1) == (consumer == "start"), consumer
        if consumer == "publish":
            assert self.settings.read_bytes() == self.edited.read_bytes() and found.out == b"proxy hook settings "

    def placement(self, root: Path | list[Path] | None = None, *changes: tuple[str, str], kind: str = "mcp", raw: bytes | None = None) -> str:
        """Run the step, and for an unchanged one also a published block of that kind, which must agree."""
        found = super().placement(root, *changes, kind=kind, raw=raw)
        if not changes:
            roots = root if isinstance(root, list) else [root or self.at("work")]
            consumer = "start" if kind == "hook" else next(self.turns)
            self.refuses(consumer, roots, found, raw=raw) if found else self.accepts(consumer, roots, raw=raw)
        return found

    def staging(self, shared: Path | None = None, *changes: tuple[str, str], name: str = "*", raw: bytes | None = None) -> str:
        """Run the step, and unchanged also the published function, whose outputs stay unset after a refusal."""
        found = super().staging(shared, *changes, name=name, raw=raw) if self.table != WHOLE_HOST else None
        if not changes:
            self.bench.program = self.program_text
            before = self.effects()
            done = self.bench.do('handfest_staging=stale handfest_resource_q=stale\nhandfest_check_staging "$@"' + self.STAGED,
                                 (shared or self.at("outer/shared"), name, *self.private),
                                 changes=self.supply(raw))
            found = done.refusal if found is None else found
            assert done.refusal == found and (done.status != 0) == bool(found) and self.effects() == before, (done.status, done.refusal, found)
            assert (done.out == b"") == bool(found) and not self.bench.acted(*STOPPED), done.out
        return found


def run_trials(title: str, trials: tuple[Callable[[Path, str], None], ...], last: Callable[[Path], None] | None = None) -> int:
    """Run one module's trials with four workers, each in a folder of its own, and print its counts."""
    handfest_bin = guidance.locate_handfest_bin()
    with tempfile.TemporaryDirectory(prefix="h") as td, ThreadPoolExecutor(max_workers=4) as pool:
        folders = [Path(tempfile.mkdtemp(dir=td)) for _ in trials]
        for future in [pool.submit(trial, folder, handfest_bin) for trial, folder in zip(trials, folders)]:
            future.result()
        if last is not None:
            last(Path(td))
    print(f"\nALL {guidance.PASS_COUNT} {title} TESTS PASSED. {len(guidance.NOT_RUN)} NOT RUN.")
    return 0

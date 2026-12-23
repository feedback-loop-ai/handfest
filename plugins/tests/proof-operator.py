"""Operator fixtures shared by the HF-904 operator modules: recording adapter, homes, models and benches.

Every fixture uses a disposable home, synthetic public values and a recording adapter
as the confirmed executable. The adapter passes read-only commands to the built CLI
and never signs, requests, revokes, contacts a service or starts a client.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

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

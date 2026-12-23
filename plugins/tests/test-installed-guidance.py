#!/usr/bin/env python3
"""HF-904 installed-guidance, installer, reader, and operator-handoff regression suite.

Runs the real plugins/install.sh and reviewed extracted reader blocks in isolated
disposable homes using Python 3.11+ standard library only. Never reads real user
configuration, production ledgers, or private keys, and never executes generated
operator action commands.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import pty
import re
import select
import shlex
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER, READER_SOURCE, AGY_SKILL_SRC, CLAUDE_SKILL_SRC, PLUGINS_README, CODEX_README, DSH_README = (REPO_ROOT / "plugins" / name for name in (
    "install.sh", "profile-reader.bash", "agy/SKILL.md", "claude-code/SKILL.md", "README.md", "codex/README.md", "dsh/README.md"))
QUICKSTART_DOC = REPO_ROOT / "docs" / "guides" / "quickstart.md"

FORBIDDEN_DISPLAY_CHARS = [0x061C, 0x200E, 0x200F, *range(0x2028, 0x202F), *range(0x2066, 0x206A)]
assert len(FORBIDDEN_DISPLAY_CHARS) == 14

LEDGER_SCHEMA_SQL = [
    "CREATE TABLE IF NOT EXISTS receipts (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_receipt_hash TEXT, receipt_hash TEXT NOT NULL UNIQUE, "
    "chain_ids_json TEXT NOT NULL, actor_key TEXT NOT NULL, action TEXT NOT NULL, resource_kind TEXT NOT NULL, resource_id TEXT NOT NULL, "
    "timestamp INTEGER NOT NULL, verdict TEXT NOT NULL, deny_reason TEXT)",
    "CREATE INDEX IF NOT EXISTS idx_receipts_actor_key ON receipts(actor_key)",
    "CREATE TABLE IF NOT EXISTS quota_calls (mandate_id TEXT PRIMARY KEY, calls INTEGER NOT NULL CHECK (calls >= 0))",
    "CREATE TABLE IF NOT EXISTS quota_sums (mandate_id TEXT NOT NULL, unit TEXT NOT NULL, field TEXT NOT NULL, total TEXT NOT NULL, PRIMARY "
    "KEY (mandate_id, unit, field))",
    "CREATE TABLE IF NOT EXISTS revocations (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_entry_hash TEXT, entry_hash TEXT NOT NULL UNIQUE, "
    "revocation_id TEXT NOT NULL UNIQUE, canonical_words TEXT NOT NULL, anchor_id TEXT NOT NULL, assurance TEXT NOT NULL, actor_kind TEXT "
    "NOT NULL, signer_key TEXT NOT NULL, valid_from INTEGER NOT NULL, valid_until INTEGER NOT NULL, signature_hex TEXT NOT NULL)",
]

PASS_COUNT = 0
NOT_RUN: list[str] = []
_PASS_LOCK = threading.Lock()


def ok(msg: str) -> None:
    global PASS_COUNT
    with _PASS_LOCK:
        PASS_COUNT += 1
        print(f"PASS [{PASS_COUNT:02d}]: {msg}", flush=True)


def not_run(what: str, reason: str) -> None:
    """Report a trial that did not run. It never counts as passed."""
    with _PASS_LOCK:
        NOT_RUN.append(what)
        print(f"NOT RUN: {what}: {reason}", flush=True)


def locate_handfest_bin() -> str:
    env_bin = os.environ.get("HANDFEST_BIN")
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return os.path.abspath(env_bin)
    for rel in ("target/debug/handfest", "target/release/handfest"):
        cand = REPO_ROOT / rel
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    command = ["cargo", "build", "--locked", "--offline", "-p", "handfest-cli", "--bin", "handfest", "--message-format=json"]
    for line in subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.splitlines():
        obj = json.loads(line)
        if obj.get("reason") == "compiler-artifact" and Path(obj.get("executable") or "").name == "handfest":
            return obj["executable"]
    raise RuntimeError("Could not locate handfest binary via Cargo JSON output")


def capture_bin_id(chosen_path: str) -> str:
    resolved = os.path.realpath(chosen_path, strict=True)
    st = os.stat(resolved)
    h = hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
    return f"{chosen_path.encode('utf-8').hex()}:{resolved.encode('utf-8').hex()}:{st.st_dev}:{st.st_ino}:{st.st_size}:{h}"


def create_initialized_ledger(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    try:
        for stmt in LEDGER_SCHEMA_SQL:
            conn.execute(stmt)
        conn.commit()
    finally:
        conn.close()


def decode_bash_safe_quoted(expr: str) -> str:
    """Decode restricted single-quoted + adjacent $'\\xHH' Bash grammar as pure data."""
    words = re.findall(r"'[^']*'|\\'|\$'(?:\\x[0-9a-f]{2})+'", expr)
    assert words and "".join(words) == expr, f"unexpected token in restricted bash literal: {expr!r}"
    return b"".join(bytes.fromhex(word[2:-1].replace("\\x", "")) if word[0] == "$" else word.strip("'\\").encode() or b"'" * (word == "\\'") for word in words).decode("utf-8")


def decode_systemd_quoted(raw: str) -> str:
    """Decode a systemd ExecStart double-quoted string with \\\\, \\\", %%, $$, \\xHH."""
    words = re.findall(r'\\[\\"]|\\x[0-9a-f]{2}|%%|\$\$|[^\\"%$]', raw)
    assert "".join(words) == raw, f"unexpected systemd escape in {raw!r}"
    return b"".join(bytes.fromhex(word[2:]) if word.startswith("\\x") else word[-1].encode() for word in words).decode("utf-8")


def assert_no_raw_terminal_controls(text: str, label: str) -> None:
    found = re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", text)
    assert not found, f"raw control U+{ord(found[0]):04X} found in {label}"


def extract_common_reader_from_installer() -> str:
    """Return the single reader source that the installer copies as inert data."""
    literal = READER_SOURCE.read_text(encoding="utf-8")
    assert literal.endswith("\n") and INSTALLER.read_text(encoding="utf-8").count("HANDFEST_LIB_PY") == 0
    return literal


PROCEDURE_SLOT = "<!-- HANDFEST_OPERATOR_PROCEDURE -->"
PROCEDURE_BEGIN = "<!-- HANDFEST_OPERATOR_PROCEDURE_BEGIN -->"
PROCEDURE_END = "<!-- HANDFEST_OPERATOR_PROCEDURE_END -->"


def guide_procedure(text: str | None = None) -> str:
    """Extract the delimited procedure independently of the installer, delimiters included."""
    lines = (text if text is not None else QUICKSTART_DOC.read_text(encoding="utf-8")).split("\n")
    assert lines.count(PROCEDURE_BEGIN) == lines.count(PROCEDURE_END) == 1
    return "\n".join(lines[lines.index(PROCEDURE_BEGIN) : lines.index(PROCEDURE_END) + 1])


def extract_rendered_assignments(text: str) -> tuple[str, str]:
    hm = re.findall(r"^handfest_home=(.+)$", text, re.M)
    im = re.findall(r"^handfest_root_id='([0-9]+:[0-9]+)'$", text, re.M)
    assert len(hm) == 1 and len(im) == 1, f"expected 1 assignment pair, got home={len(hm)} id={len(im)}"
    return decode_bash_safe_quoted(hm[0]), im[0]


def cli_absolutize_lexical(path_str: str, cwd: str) -> str:
    """Mirror crates/handfest-cli/src/init.rs::absolutize_lexical_path."""
    return "/" + os.path.normpath(os.path.join(cwd, path_str)).lstrip("/")


def make_profile(root: str, principal_name: str = "Valentin", principal_key_id: str = "ssh-sk-ed25519:" + "11" * 32, signer_kind: str = "ssh-sk",
                 signer_hint: str | None = None, agent_name: str = "agent-custom", agent_key_id: str = "ed25519:" + "22" * 32) -> dict[str, str]:
    paths = {"mandates_dir": "mandates", "ledger_path": "state/handfest-ledger.sqlite", "policy_map_path": "policy-map.json"}
    return {"schema": "handfest.profile/v1", "principal_name": principal_name, "principal_key_id": principal_key_id, "signer_kind": signer_kind,
            "signer_hint": signer_hint if signer_hint is not None else os.path.join(root, "id_ed25519_sk.pub"), "agent_name": agent_name,
            "agent_key_id": agent_key_id, **{field: os.path.join(root, relative) for field, relative in paths.items()}}


def write_profile(root: str, prof: dict[str, str]) -> Path:
    p = Path(root) / "profile.json"
    p.write_text(json.dumps(prof, indent=2) + "\n", encoding="utf-8")
    os.chmod(p, 0o644)
    return p


def run_installer(fake_home: str, args: list[str] | None = None, env_override: dict[str, str | None] | None = None, cwd: str | None = None,
                  installer_path: Path = INSTALLER) -> subprocess.CompletedProcess[bytes]:
    env = {k: v for k, v in os.environ.items() if k not in ("HANDFEST_HOME", "CDPATH")}
    env = {k: v for k, v in {**env, "HOME": fake_home, **(env_override or {})}.items() if v is not None}
    return subprocess.run(["bash", str(installer_path), *(args or [])], cwd=cwd or str(REPO_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def skill_paths(fake_home: str) -> dict[str, Path]:
    return {tool: Path(fake_home, folder, "skills/handfest/SKILL.md") for tool, folder in (("agy", ".gemini/config"), ("claude", ".claude"), ("codex", ".codex"))}


def proxy_operands(entry: dict[str, object]) -> dict[str, object]:
    args = entry["args"]
    flags = {"chain": "--chain", "ledger": "--ledger", "actor": "--actor-key", "policy": "--policy-map"}
    return {"command": entry["command"], "args": args, **{name: args[args.index(flag) + 1] for name, flag in flags.items()}}


def decode_templates(hf_home: str) -> dict[str, object]:
    texts = {path.name: path.read_text(encoding="utf-8") for path in (Path(hf_home) / "templates").iterdir()}
    res: dict[str, object] = {name: proxy_operands(json.loads(texts[name])["mcpServers"]["github-handfest"]) for name in ("agy-mcp.json", "claude-mcp.json", "dsh-mcp.json")}
    res["codex-config.toml"] = proxy_operands(tomllib.loads(texts["codex-config.toml"])["mcp_servers"]["github_handfest"])
    group = json.loads(texts["claude-settings.json"])["hooks"]["PreToolUse"][0]
    res["claude-settings.json"] = {"matcher": group["matcher"], "hook_argv": shlex.split(group["hooks"][0]["command"])}
    svc = texts["handfest-approver.service"]
    m = re.search(r'^ExecStart=%h/\.local/bin/handfest-approver --socket "((?:[^"\\]|\\.)+)" --key "((?:[^"\\]|\\.)+)" --prompt auto$', svc, re.M)
    assert m, f"ExecStart not matched in systemd template:\n{svc}"
    res["handfest-approver.service"] = {"raw": svc, "socket": decode_systemd_quoted(m.group(1)), "signer": decode_systemd_quoted(m.group(2))}
    return res


def check_skill_semantics(skill_text: str, expected_home: str, expected_root_id: str | None = None) -> list[str]:
    """Compare a skill's front matter, prose, and prelude binding against expected_home."""
    fm = re.match(r"^---\n(.*?)\n---\n", skill_text, re.S)
    if not fm:
        return ["missing YAML front matter"]
    desc_m, body = re.search(r"^description:\s*(.+)$", fm.group(1), re.M), skill_text[fm.end() :]
    got_home, got_id = extract_rendered_assignments(body) if "handfest_home=" in body else (None, expected_root_id)
    checks = {
        "missing front matter description": not desc_m,
        "front matter description hardcodes ~/.handfest/profile.json": bool(desc_m) and "~/.handfest/profile.json" in desc_m.group(1),
        "missing handfest_home assignment in skill body": got_home is None,
        f"handfest_home mismatch: {got_home!r} != {expected_home!r}": got_home not in (None, expected_home),
        f"handfest_root_id mismatch: {got_id!r} != {expected_root_id!r}": expected_root_id not in (None, got_id),
        **{f"skill body hardcodes ~/.handfest/{name}/": bool(re.search(rf"(?<!or )(?<!consult )~/.handfest/{name}/", body)) for name in ("mandates", "state")},
    }
    return [error for error, found in checks.items() if found]


def snapshot_tree(root: Path) -> dict[str, tuple[int, bytes | str]]:
    snap: dict[str, tuple[int, bytes | str]] = {}
    for folder, _, files in os.walk(root, followlinks=False):
        snap[os.path.relpath(folder, root)] = (stat.S_IMODE(os.lstat(folder).st_mode), "DIR")
        for path in (Path(folder) / name for name in files):
            st = os.lstat(path)
            kept = f"LNK:{os.readlink(path)}" if stat.S_ISLNK(st.st_mode) else path.read_bytes() if stat.S_ISREG(st.st_mode) else f"SPECIAL:{st.st_mode}"
            snap[os.path.relpath(path, root)] = (stat.S_IMODE(st.st_mode), kept)
    return snap


def reader_script(skill: str) -> str:
    """Parse both literal bindings before trusting only the installer-owned functions."""
    extract_rendered_assignments(skill)
    common = extract_common_reader_from_installer()
    pair = [re.search("^" + key + "=.+$", skill, re.M).group() for key in ("handfest_home", "handfest_root_id")]
    body = "\n".join([*pair, common])
    assert skill.count(common) == 1 and skill.count(body) == 1, "changed installation binding or reader"
    return body


def invoke(skill, cmd, cwd, *args, extra_env=None, strict=True):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C.UTF-8"}
    env.update(extra_env or {})
    body = ("set -euo pipefail\n" if strict else "") + reader_script(skill) + cmd
    return subprocess.run(["bash", "-c", body, "_", *args], env=env, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, start_new_session=True)


LOADERS = {"profile": "handfest_load_public", "audit": "handfest_load_audited", "revocation": "handfest_load_writable"}


def run_extracted_skill_lookup(skill_text, cwd, extra_env=None, mode="profile"):
    return invoke(skill_text, r'''
"$1" || exit $?
printf "OUT:%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\nBIN:%s\n" \
 "$principal_name_q" "$principal_key_id" "$agent_name_q" "$agent_key_id" \
 "$signer_kind" "$signer_hint" "$mandates_dir" "$ledger_path" "$policy_map_path" "$handfest_bin"
''', cwd, LOADERS[mode], extra_env=extra_env)


def run_provision_block(skill_text, handfest_bin, handfest_bin_id, cwd):
    return invoke(skill_text, 'handfest_provision "$1" "$2"', cwd, handfest_bin, handfest_bin_id)


def run_bootstrap_check_block(skill_text, handfest_bin, handfest_bin_id, cwd):
    return invoke(skill_text, r'''
handfest_prepare_init || exit $?
[[ "$handfest_bin" == "$1" && "$handfest_bin_id" == "$2" ]]
printf "%s" "$handfest_init_dir"
''', cwd, handfest_bin, handfest_bin_id)


LAUNCHER = ("import fcntl, os, sys, termios\n"
            "fcntl.ioctl(int(sys.argv[2]), termios.TIOCSCTTY, 0)\n"
            "os.set_inheritable(int(sys.argv[2]), True)\n"
            "os.execvp('bash', ['bash', '--noprofile', '--norc', '-c', open(sys.argv[1]).read(), '_', *sys.argv[3:]])")


@dataclass
class Terminal:
    """Run Bash on its own terminal and answer each fresh confirmation prompt."""

    home: SimpleNamespace
    command: str
    args: list[str] = ()
    stdin: bytes = b""
    typed: bytes = b""
    answers: list[bytes] | None = None
    on_prompt: Callable[[int], object] | None = None
    script: str | None = None
    extra: dict[str, str] | None = None

    def __post_init__(self) -> None:
        home = self.home
        self.shown, self.prompts = bytearray(), 0
        program = home.base / "program.bash"
        program.write_text("set -uo pipefail\n" + (self.script or home.script("agy")) + self.command, encoding="utf-8")
        master, slave = pty.openpty()
        os.write(master, self.typed)
        process = subprocess.Popen(
            [sys.executable, "-I", "-c", LAUNCHER, str(program), str(slave), *self.args], start_new_session=True, pass_fds=(slave,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=home.base,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": str(home.user), **(self.extra or {})})
        os.close(slave)
        try:
            process.stdin.write(self.stdin)
            process.stdin.close()
            process.stdin = None
            self._drive(process, master)
            self.out, self.err = process.communicate(timeout=30)
        finally:
            os.close(master)
            if process.poll() is None:
                process.kill()
                process.wait()
        self.status = process.returncode
        assert b"Traceback" not in self.err, self.err.decode()

    def _drive(self, process: subprocess.Popen[bytes], master: int) -> None:
        deadline = time.monotonic() + 60
        while process.poll() is None and time.monotonic() < deadline:
            if not select.select([master], [], [], 0.05)[0]:
                continue
            try:
                self.shown += os.read(master, 65536)
            except OSError:
                return
            if self.shown.count(b"Type CONFIRM now:") > self.prompts:
                self.prompts += 1
                if self.on_prompt:
                    self.on_prompt(self.prompts)
                with (self.home.base / "log").open("a") as log:
                    log.write(json.dumps({"key": "consent"}) + "\n")
                answer = (self.answers or [b"CONFIRM\n"] * self.prompts)[self.prompts - 1]
                os.write(master, answer)

    @property
    def refusal(self) -> str:
        return self.err.decode("utf-8").strip()


def terminal_invocation(skill, command, record=b"", answer=b"CONFIRM\n"):
    """Drive the installed Bash through its own controlling terminal with redirected stdin."""
    with tempfile.TemporaryDirectory() as td:
        place = SimpleNamespace(base=Path(td), user=Path(td))
        done = Terminal(place, command, typed=record, answers=[answer], script=reader_script(skill))
        return done.status, done.out, bytes(done.shown)


def test_path_transfer(base, skill):
    selected = str(base / ("long" * 24 + " space \x15 ' \\ \x7f ü $(false)"))
    Path(selected).mkdir()
    result = invoke(skill, 'handfest_encode_path "$1"', base, selected)
    assert result.returncode == 0 and result.stderr == b""
    record = result.stdout
    lines = record.splitlines()
    assert lines[0] == str(len(selected.encode())).encode() and lines[-1] == b"."
    assert all(0 < len(s) <= 128 for s in lines[1:-1])
    assert bytes.fromhex(b"".join(lines[1:-1]).decode()) == selected.encode()
    # A selected home with a control byte can never be used later, so its role refuses early.
    status, data, _ = terminal_invocation(skill, 'handfest_receive_path home', record)
    assert status and not data
    cmd = 'handfest_receive_path destination && printf %s "$handfest_path"'
    status, data, tty = terminal_invocation(skill, cmd, record)
    assert status == 0 and data == selected.encode(), tty
    assert b"\\u0015" in tty and b"\\u007f" in tty and b"\x15" not in tty
    for bad in (record + b"CONFIRM\n", record, b"1\nff\n.\n", b"2\n61\n.\n", b"1\n+1\n.\n", b"1\n2f2f\n.\n", b"001\n2f\n.\n", b"65537\n"):
        status, data, _ = terminal_invocation(skill, cmd, bad, b"NO\n")
        assert status and not data, bad
    ok("SC-002 installed printable transfer, control bytes, prequeued approval and malformed input")


def test_t006_selection_escaping_and_provisioning(handfest_bin: str) -> None:
    """T006 (SC-001): Selection matrix, C0/DEL/C1 escaping, UTF-8 byte-paths, provisioning, and two-session identity."""
    common_ref = extract_common_reader_from_installer()
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        inv_cwd = base / "invoke dir"
        later_cwd = base / "later dir"
        inv_cwd.mkdir()
        later_cwd.mkdir()

        cases = [
            ("default-unset", None, {}, None),
            ("default-empty", None, {"HANDFEST_HOME": ""}, None),
            ("abs-env", None, {"HANDFEST_HOME": str(base / "abs env home")}, str(base / "abs env home")),
            ("rel-env-spaces", None, {"HANDFEST_HOME": "rel env home"}, str(inv_cwd / "rel env home")),
            ("rel-flag-overrides-env", ["--handfest-home", "flag wins 'q' \"dq\" \\u000c &|$`% данни 朱"], {"HANDFEST_HOME": str(base / "ignored env home")},
             str(inv_cwd / "flag wins 'q' \"dq\" \\u000c &|$`% данни 朱")),
        ]
        for label, args, env_ov, exp in cases:
            fhome = base / f"home-{label}"
            fhome.mkdir()
            expected = exp or str(fhome / ".handfest")
            proc = run_installer(str(fhome), args=args, env_override=env_ov, cwd=str(inv_cwd))
            assert proc.returncode == 0, f"{label} failed: {proc.stderr.decode()}"
            out = proc.stdout.decode("utf-8")
            assert "operator reader provisioning is pending" in out
            assert_no_raw_terminal_controls(out, f"installer stdout ({label})")
            assert not (Path(expected) / "profile-reader.v1.confirmed").exists()
            st_root = os.stat(expected)
            root_id = f"{st_root.st_dev}:{st_root.st_ino}"
            h_out, id_out = extract_rendered_assignments(out)
            assert h_out == expected and id_out == root_id
            assert common_ref in out

            t = decode_templates(expected)
            for name in ("agy-mcp.json", "claude-mcp.json", "dsh-mcp.json", "codex-config.toml"):
                assert t[name]["command"] == "handfest-mcp"
                assert t[name]["chain"] == f"{expected}/mandates/root.signed.json"
                assert t[name]["ledger"] == f"{expected}/state/handfest-ledger.sqlite"
                assert t[name]["policy"] == f"{expected}/policy-map.json"
            assert t["claude-settings.json"]["hook_argv"] == [f"{expected}/hooks/pre-tool-use.sh"]
            assert t["handfest-approver.service"]["socket"] == f"{expected}/state/approver.sock"
            assert t["handfest-approver.service"]["signer"] == f"{expected}/human.key.json"

            for sk_name, sk_path in skill_paths(str(fhome)).items():
                sk_text = sk_path.read_text(encoding="utf-8")
                assert check_skill_semantics(sk_text, expected, root_id) == [], f"{label}/{sk_name} mismatch"
                assert common_ref in sk_text
                reverted = sk_text.replace("the selected Handfest installation's profile.json", "~/.handfest/profile.json", 1)
                errs = check_skill_semantics(reverted, expected, root_id)
                assert any("front matter description" in e for e in errs), f"description reversion not caught for {sk_name}"
        ok("SC-001 selection matrix, special chars, template decoding, and description-only reversion controls")

        test_installation_controls(base, inv_cwd)
        test_escaping_controls(base)

        test_confirmation_record_binding(base, handfest_bin, later_cwd)


def test_t007_legacy_bootstrap_worktree_and_pty(handfest_bin: str, legacy_tree: Path | None) -> None:
    """T007 (SC-002): Legacy prepare-pin control, physical symlink/parent bootstrap, 12 worktree cases, agent/ledger/access, PTY."""
    bin_id = capture_bin_id(handfest_bin)
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        fhome = base / "home"
        fhome.mkdir()
        later_cwd = base / "later"
        later_cwd.mkdir()

        def_home = fhome / ".handfest"
        assert run_installer(str(fhome)).returncode == 0
        def_prof = make_profile(str(def_home), principal_name="DecoyUser", agent_name="decoy", agent_key_id="ed25519:" + "aa" * 32)
        write_profile(str(def_home), def_prof)

        custom_leg = base / "custom legacy home"
        if legacy_tree is not None:
            leg_inst = legacy_tree / "plugins" / "install.sh"
            assert leg_inst.is_file(), f"legacy installer missing at {leg_inst}"
            p_leg = run_installer(str(fhome), args=["--handfest-home", str(custom_leg)], installer_path=leg_inst)
            assert p_leg.returncode == 0, p_leg.stderr.decode()
            leg_t = decode_templates(str(custom_leg))
            assert leg_t["agy-mcp.json"]["chain"] == f"{custom_leg}/mandates/root.signed.json"
            assert leg_t["codex-config.toml"]["ledger"] == f"{custom_leg}/state/handfest-ledger.sqlite"
            for sk_name, sk_path in skill_paths(str(fhome)).items():
                errs = check_skill_semantics(sk_path.read_text(encoding="utf-8"), str(custom_leg))
                assert errs, f"legacy {sk_name} unexpectedly passed custom-home check!"
                assert any("front matter description" in e for e in errs), f"legacy {sk_name} missing desc mismatch: {errs}"
                assert any("mandates/" in e or "handfest_home" in e for e in errs)
            (custom_leg / "policy-map.json").write_text('{"tools":{"custom_policy":true}}\n', encoding="utf-8")
            cprof = make_profile(str(custom_leg), principal_name="CustomLeg", agent_name="leg-agent", agent_key_id="ed25519:" + "bb" * 32)
            write_profile(str(custom_leg), cprof)
            p_upg = run_installer(str(fhome), args=["--handfest-home", str(custom_leg)], cwd=str(later_cwd))
            assert p_upg.returncode == 0
            assert (custom_leg / "policy-map.json").read_text(encoding="utf-8") == '{"tools":{"custom_policy":true}}\n'
            assert json.loads((custom_leg / "profile.json").read_text(encoding="utf-8")) == cprof
            assert json.loads((def_home / "profile.json").read_text(encoding="utf-8")) == def_prof
            st_l = os.stat(custom_leg)
            create_initialized_ledger(custom_leg / "state" / "handfest-ledger.sqlite")
            for provisioned in (False, True):
                for sk_path in skill_paths(str(fhome)).values():
                    upgraded = sk_path.read_text(encoding="utf-8")
                    assert check_skill_semantics(upgraded, str(custom_leg), f"{st_l.st_dev}:{st_l.st_ino}") == []
                    looked = run_extracted_skill_lookup(upgraded, str(later_cwd))
                    assert (looked.returncode == 0) == provisioned and (cprof["agent_key_id"].encode() in looked.stdout) == provisioned, looked.stderr
                if not provisioned:
                    assert run_provision_block(upgraded, handfest_bin, bin_id, str(later_cwd)).returncode == 0
            ok("SC-002 legacy prepare-pin 3-skill failure control (5403C11) and corrected upgrade pass")
        else:
            not_run("SC-002 legacy control 5403C11 and its real upgrade", "no historical tree was given on the command line")

        real_parent = base / "real_tree"
        real_child = real_parent / "deep"
        real_target = real_parent / "selected_home"
        real_child.mkdir(parents=True)
        real_target.mkdir()
        lex_parent = base / "lex_tree"
        lex_parent.mkdir()
        (lex_parent / "link").symlink_to(real_child)
        symlink_parent_home = str(lex_parent / "link" / ".." / "selected_home")
        assert os.path.realpath(symlink_parent_home) == str(real_target)
        assert cli_absolutize_lexical(symlink_parent_home, str(later_cwd)) == str(lex_parent / "selected_home")
        assert cli_absolutize_lexical(symlink_parent_home, str(later_cwd)) != str(real_target)

        assert run_installer(str(fhome), args=["--handfest-home", symlink_parent_home]).returncode == 0
        assert not (real_target / "profile.json").exists()
        assert (def_home / "profile.json").exists()
        for sk_name, sk_path in skill_paths(str(fhome)).items():
            sk_txt = sk_path.read_text(encoding="utf-8")
            assert run_provision_block(sk_txt, handfest_bin, bin_id, str(later_cwd)).returncode == (0 if sk_name == "agy" else 1)
            r_miss = run_extracted_skill_lookup(sk_txt, str(later_cwd))
            assert (r_miss.returncode, r_miss.stdout, r_miss.stderr) == (1, b"", b"reader.profile.missing\n"), sk_name
            r_boot = run_bootstrap_check_block(sk_txt, handfest_bin, bin_id, str(later_cwd))
            assert r_boot.returncode == 0, f"{sk_name} bootstrap check failed: {r_boot.stderr.decode()}"
            init_operand = r_boot.stdout.decode("utf-8")
            assert cli_absolutize_lexical(init_operand, str(later_cwd)) == str(real_target)
        ok("SC-002 symlink+parent physical bootstrap preserves installer directory (raw lexical control diverges)")

        test_bootstrap_reuse(base, bin_id, fhome, handfest_bin, later_cwd, real_target)


def test_t008_compatibility_modes_and_refusals() -> None:
    """T008 (SC-004): Rendered equality, modes & special bits, repeat install, managed child & skill parent refusals, CLI refusals."""
    common_ref = extract_common_reader_from_installer()
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        fhome = base / "home"
        fhome.mkdir()
        custom = base / 'compat-${USER}-100%-home'

        # Pre-create with 02755 and 07755 special bits to verify explicit clearing to 0700
        for init_mode in (0o2755, 0o7755, 0o700):
            mhome = base / f"mode-{oct(init_mode)}"
            mstate = mhome / "state"
            mstate.mkdir(parents=True)
            os.chmod(mhome, init_mode)
            os.chmod(mstate, init_mode)
            assert run_installer(str(fhome), args=["--handfest-home", str(mhome)]).returncode == 0
            assert stat.S_IMODE(os.stat(mhome).st_mode) == 0o700, f"failed to clear special bits from {oct(init_mode)}"
            assert stat.S_IMODE(os.stat(mstate).st_mode) == 0o700, f"failed to clear state special bits from {oct(init_mode)}"

        p1 = run_installer(str(fhome), args=["--handfest-home", str(custom)])
        assert p1.returncode == 0, p1.stderr.decode()
        out1 = p1.stdout.decode("utf-8")
        assert "systemctl --user enable --now handfest-approver.service" in out1
        assert "systemctl --user restart handfest-approver.service" in out1
        assert "--piv-pubkey" in out1

        # Rendered skill equality against sources (only the 4 slots differ)
        h_line = re.search(r"^handfest_home=.+$", out1, re.M).group(0)
        i_line = re.search(r"^handfest_root_id='[0-9]+:[0-9]+'$", out1, re.M).group(0)
        for sk_name, src_path in (("agy", AGY_SKILL_SRC), ("claude", CLAUDE_SKILL_SRC), ("codex", AGY_SKILL_SRC)):
            expected_rendered = (
                src_path.read_text(encoding="utf-8").replace("handfest_home='/path/to/handfest-config'", h_line, 1)
                .replace("handfest_root_id='INSTALL_ROOT_ID'", i_line, 1)
                .replace("# HANDFEST_COMMON_PROFILE_READER\n", common_ref, 1)
                .replace(PROCEDURE_SLOT, guide_procedure(), 1)
            )
            dst_path = skill_paths(str(fhome))[sk_name]
            assert dst_path.read_text(encoding="utf-8") == expected_rendered, f"{sk_name} rendered diff"
            assert stat.S_IMODE(os.lstat(dst_path).st_mode) == 0o644

        # Retained systemd assertions & escaping of $ and %
        svc_raw = (custom / "templates" / "handfest-approver.service").read_text(encoding="utf-8")
        assert "After=default.target" not in svc_raw
        assert all(fl in svc_raw for fl in ("--ssh-key", "--gpg-key", "--fido2-cred", "--piv-pubkey"))
        assert "Restart=on-failure" in svc_raw and "RestartSec=2" in svc_raw and "WantedBy=default.target" in svc_raw
        assert "compat-$${USER}-100%%-home" in svc_raw
        assert stat.S_IMODE(os.lstat(custom / "hooks" / "pre-tool-use.sh").st_mode) == 0o755
        modes = {path.name: stat.S_IMODE(os.lstat(path).st_mode) for path in (custom / "templates").iterdir()}
        assert modes == dict.fromkeys(("agy-mcp.json", "claude-mcp.json", "claude-settings.json", "codex-config.toml", "dsh-mcp.json",
                                       "policy-map.example.json", "handfest-approver.service"), 0o644)

        # Repeat install after editing policy-map.json and writing profile.json
        edited_policy = '{"tools":{"custom_edited":true}}\n'
        (custom / "policy-map.json").write_text(edited_policy, encoding="utf-8")
        prof_bytes = write_profile(str(custom), make_profile(str(custom))).read_bytes()
        snap_skills_1 = {k: p.read_bytes() for k, p in skill_paths(str(fhome)).items()}
        snap_tmpls_1 = {p.name: p.read_bytes() for p in (custom / "templates").iterdir()}
        assert run_installer(str(fhome), args=["--handfest-home", str(custom)]).returncode == 0
        assert (custom / "policy-map.json").read_text(encoding="utf-8") == edited_policy
        assert (custom / "profile.json").read_bytes() == prof_bytes
        assert {k: p.read_bytes() for k, p in skill_paths(str(fhome)).items()} == snap_skills_1
        assert {p.name: p.read_bytes() for p in (custom / "templates").iterdir()} == snap_tmpls_1
        ok("SC-004 rendered equality, 02755/07755 mode clearing, systemd escaping, and repeat-install preservation")

        test_preflight_refusals(base)


def reader_program(name: str = "READER") -> str:
    """Return the shared checks plus one published program as the reader runs them."""
    source = extract_common_reader_from_installer() if name == "READER" else QUICKSTART_DOC.read_text(encoding="utf-8")
    library = re.findall(r"<<'HANDFEST_LIB_PY' \|\| :\n(.*?)^HANDFEST_LIB_PY$", extract_common_reader_from_installer(), re.M | re.S)
    program = re.findall(rf"<<'HANDFEST_{name}_PY' \|\| :\n(.*?)^HANDFEST_{name}_PY$", source, re.M | re.S)
    assert len(library) == len(program) == 1
    return library[0] + program[0]


def run_profile_py_direct(profile_path: str, handfest_bin: str, root_id: str, bin_id: str, cwd: str, extra_env: dict[str, str] | None = None,
                          operation: tuple[str, ...] = ("ordinary",)) -> subprocess.CompletedProcess[bytes]:
    cmd = [sys.executable, "-I", "-", profile_path, handfest_bin, root_id, bin_id, *operation]
    return subprocess.run(cmd, input=reader_program().encode("utf-8"), cwd=cwd, env={**os.environ, **(extra_env or {})}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)


def test_transport(skill, later, selected):
    original = reader_script(skill)
    shim = r'''
python3() {
  case " $* " in
    *" --lookup "*) printf '%s\n' /confirmed six ;;
    *" /confirmed "*" six ordinary "*) printf '%s' "$wire"; return "$producer" ;;
    *) return 1 ;;
  esac
}
agent_key_id=DECOY
ledger_path=/untrusted
wire="$1"; producer="$2"
if handfest_load_public; then
  printf '%s\n' "$principal_name_q" "$principal_key_id" "$agent_name_q" "$agent_key_id" \
         "$signer_kind" "$signer_hint" "$mandates_dir" "$ledger_path" "$policy_map_path"
else
  [[ -z "${principal_name_q+x}${principal_key_id+x}${agent_name_q+x}${agent_key_id+x}" &&
     -z "${signer_kind+x}${signer_hint+x}${mandates_dir+x}${ledger_path+x}${policy_map_path+x}" &&
     -z "${handfest_bin+x}${profile_path+x}" ]] || exit 99
  exit 1
fi
'''
    fields = ['"A"', 'k:1', '"B"', "k:2", "ssh-sk", "/k", "/m", str(selected), "/p"]
    good = "\n".join(fields) + "\n"
    for data, producer in ((good, 0), (good, 1), (good[:-1], 0), (good + "extra\n", 0), (good + "\n", 0),
                           (good + "END-PROFILE-V1\n", 0), (good[:-3], 0), (good.replace("k:1", ""), 0)):
        result = subprocess.run(["bash", "-c", original + shim, "_", data, str(producer)], cwd=later, input=b"DECOY_STDIN\n", capture_output=True)
        passed = data == good and producer == 0
        assert result.returncode == (0 if passed else 1), result.stderr
        assert result.stdout == (good.encode() if passed else b"")
    for value in ("-", "--help", "-draft 'f'", "./-ok", "/abs/-x", "naïve $x $(false)"):
        result = invoke(skill, 'handfest_file_arg "$1" && printf %s "$handfest_arg"', later, value)
        assert result.stdout.decode() == ("./" if value.startswith("-") else "") + value
    ok("SC-003 actual transfer framing, stale-value refusal and leading-dash operands")


def test_operating_rejections(skill, pf, valid, later, selected, shim):
    history = later / "invocations"
    outside = later / "untrusted"
    outside.mkdir()
    (outside / "m").symlink_to(selected / "mandates")
    (outside / "s").symlink_to(selected / "state")
    (outside / "r").symlink_to(selected)
    for name, value in (("mandates_dir", str(outside / "m")),
                        ("mandates_dir", str(selected / "mandates") + "/"),
                        ("mandates_dir", str(selected / "mandates") + "/."),
                        ("ledger_path", str(outside / "s" / "handfest-ledger.sqlite")),
                        ("signer_hint", "relative"), ("agent_name", "\ud800"),
                        ("signer_hint", "/\udc00"), ("agent_key_id", "x:\udfff")):
        history.unlink(missing_ok=True)
        pf.write_text(json.dumps({**valid, name: value}), encoding="utf-8")
        result = run_extracted_skill_lookup(skill, str(later))
        assert result.returncode == 1 and not result.stdout and not history.exists(), name
        assert b"Traceback" not in result.stderr and b"/" not in result.stderr, result.stderr
    # An alias of the selected root itself is accepted, but only the physical path leaves the reader.
    pf.write_text(json.dumps({**valid, "policy_map_path": str(outside / "r" / "policy-map.json")}), encoding="utf-8")
    aliased = run_extracted_skill_lookup(skill, str(later))
    assert aliased.returncode == 0 and aliased.stdout.splitlines()[8] == os.fsencode(os.path.realpath(selected) + "/policy-map.json")
    history.unlink()
    pf.write_text(json.dumps(valid), encoding="utf-8")
    assert run_extracted_skill_lookup(skill, str(later)).returncode == 0
    assert history.read_text().splitlines() == ["fmt", "fmt"]
    for mode in ("revocation", "audit"):
        assert run_extracted_skill_lookup(skill, str(later), mode=mode).returncode == 1
    assert shim.is_file()
    ok("SC-003 external aliases, exact suffixes, lone surrogates and zero early parser calls")


def test_t009_profile_validation_transfer_hints_and_revocation(handfest_bin: str) -> None:
    """T009 (SC-003): Profile validation, duplicate/LF/NUL/CR/WYSIWYS/placeholder/parser/import-isolation, direct transfer, hints, revocation."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        fast_bin = base / "handfest-exec-shim"
        log = shlex.quote(str(base / "later" / "invocations"))
        fast_bin.write_text(f'#!/bin/sh\necho "$1" >> {log}\nexec {shlex.quote(handfest_bin)} "$@"\n')
        os.chmod(fast_bin, 0o755)
        handfest_bin = str(fast_bin)
        bin_id = capture_bin_id(handfest_bin)
        fhome = base / "home"
        fhome.mkdir()
        sel = base / "selected 'home'"
        assert run_installer(str(fhome), args=["--handfest-home", str(sel)]).returncode == 0
        st = os.stat(sel)
        root_id = f"{st.st_dev}:{st.st_ino}"
        ppath = str(sel / "profile.json")
        later = base / "later"
        later.mkdir()

        (sel / "state" / "handfest-ledger.sqlite").write_bytes(b"")
        valid_elsewhere = base / "valid_elsewhere.json"
        valid_prof = make_profile(str(sel))
        valid_elsewhere.write_text(json.dumps(valid_prof), encoding="utf-8")
        pf = sel / "profile.json"
        makers = {"symlink": lambda: pf.symlink_to(valid_elsewhere), "dangling": lambda: pf.symlink_to("/nonexistent-profile-target"),
                  "hardlink": lambda: os.link(valid_elsewhere, pf), "dir": pf.mkdir, "fifo": lambda: os.mkfifo(pf)}
        for kind, make in makers.items():
            make()
            r = run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later))
            assert r.returncode == 1 and r.stdout == b"", f"file kind {kind} not refused: rc={r.returncode}"
            pf.rmdir() if kind == "dir" else pf.unlink()

        test_invalid_profile_encodings(bin_id, handfest_bin, later, pf, ppath, root_id, valid_prof)

        for skind in ("local-ed25519", "ssh-sk", "fido2", "piv", "webauthn-p256"):
            pf.write_text(json.dumps({**valid_prof, "signer_kind": skind, "signer_hint": "rel/key.pub"}), encoding="utf-8")
            assert run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(sel)).returncode == 1
            assert run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later)).returncode == 1
            pf.write_text(json.dumps({**valid_prof, "signer_kind": skind, "signer_hint": "/tmp/tab\tdir/k\t.pub", "agent_key_id": "_id-1:v:a"}), encoding="utf-8")
            r_ok = run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later))
            assert r_ok.returncode == 0, f"{skind} failed: {r_ok.stderr.decode()}"
            assert r_ok.stdout.decode("utf-8").splitlines()[5] == "/tmp/tab\tdir/k\t.pub"

        for good_fpr in ("0123456789abcdef", "0123456789ABCDEF!", "a1B2c3D4" * 5, ("a1B2c3D4" * 5) + "!"):
            pf.write_text(json.dumps({**valid_prof, "signer_kind": "openpgp", "signer_hint": good_fpr}), encoding="utf-8")
            r_fp = run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later))
            assert r_fp.returncode == 0 and r_fp.stdout.decode("utf-8").splitlines()[5] == good_fpr
        for bad_fpr in ("/abs/path", "0" * 15, "0" * 17, "0" * 39, "0" * 41, "g" * 16, ("0" * 16) + "!!", " " + "0" * 16):
            pf.write_text(json.dumps({**valid_prof, "signer_kind": "openpgp", "signer_hint": bad_fpr}), encoding="utf-8")
            assert run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later)).returncode == 1
        ok("SC-003 all 6 signer kinds, relative hint refusals, tab-preserving external hint, and OpenPGP fingerprint matrix")

        pf.write_text(json.dumps(valid_prof), encoding="utf-8")
        poison_dir = base / "poison"
        poison_dir.mkdir()
        (poison_dir / "json.py").write_text('raise RuntimeError("POISON_JSON_IMPORTED")\n', encoding="utf-8")
        assert run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(poison_dir)).returncode == 0
        assert run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later), extra_env={"PYTHONPATH": str(poison_dir)}).returncode == 0
        r_no_iso = subprocess.run([sys.executable, "-", ppath, handfest_bin, root_id, bin_id, "ordinary"], input=reader_program().encode(), cwd=poison_dir, capture_output=True, timeout=20)
        assert r_no_iso.returncode != 0 and b"POISON_JSON_IMPORTED" in r_no_iso.stderr
        ok("SC-003 python3 -I import isolation verified against poisoned cwd and PYTHONPATH")

        skill = skill_paths(str(fhome))["agy"].read_text()
        assert run_provision_block(skill, handfest_bin, bin_id, str(later)).returncode == 0
        test_transport(skill, later, sel / "state" / "handfest-ledger.sqlite")
        test_operating_rejections(skill, pf, valid_prof, later, sel, fast_bin)

        other_home = base / "other-home"
        other_home.mkdir()
        (other_home / "policy.json").write_text("{}\n", encoding="utf-8")
        (sel / "policy-map.json").unlink()
        os.link(other_home / "policy.json", sel / "policy-map.json")
        assert run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later)).returncode == 1
        (sel / "policy-map.json").unlink()
        (sel / "policy-map.json").write_text('{"tools":{}}\n', encoding="utf-8")
        assert run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later)).returncode == 0

        test_revocation_access(handfest_bin, later, sel, skill)


def test_t009_t010_deep_controls(handfest_bin: str) -> None:
    """Deep contract controls: parser-probe recorder & /./ resolution, bare-dash/tab/double-slash parent, writer/publisher, 2A exclusive link, merges, loaded unit, placement."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        fhome = base / "home"
        fhome.mkdir()
        sel = base / "deep-sel"
        assert run_installer(str(fhome), args=["--handfest-home", str(sel)]).returncode == 0
        st = os.stat(sel)
        root_id = f"{st.st_dev}:{st.st_ino}"
        later = base / "later"
        later.mkdir()
        prof = make_profile(str(sel), principal_key_id="ssh-sk-ed25519:" + "11" * 32, agent_key_id="ed25519:" + "22" * 32)
        write_profile(str(sel), prof)
        create_initialized_ledger(sel / "state" / "handfest-ledger.sqlite")

        # 1. Recording test double for fixed parser probe [resolved_bin, "fmt", "/dev/stdin"] + /./ sensitivity check
        rec_dir = base / "rec-bin"
        rec_dir.mkdir()
        rec_log = base / "probe-calls.jsonl"
        rec_prog = rec_dir / "handfest"
        rec_prog.write_text(
            f'#!/usr/bin/env python3\nimport json, os, sys\ndata = sys.stdin.buffer.read()\nwith open({str(rec_log)!r}, "a", encoding="utf-8") as fh:\n'
            f'    fh.write(json.dumps({{"argv": sys.argv, "stdin": data.decode("utf-8")}}) + "\\n")\n'
            f'if os.environ.get("FORCE_PROBE_FAIL") == "1": sys.exit(2)\nsys.stdout.buffer.write(data)\n', encoding="utf-8")
        os.chmod(rec_prog, 0o755)
        chosen_dot = f"{rec_dir}/./handfest"
        bid_dot = capture_bin_id(chosen_dot)
        r_rec = run_profile_py_direct(str(sel / "profile.json"), chosen_dot, root_id, bid_dot, str(later))
        assert r_rec.returncode == 0, r_rec.stderr.decode()
        calls = [json.loads(l) for l in rec_log.read_text(encoding="utf-8").splitlines()]
        assert len(calls) == 2, f"expected exactly 2 parser probe calls, got {len(calls)}"
        resolved_prog = os.path.realpath(str(rec_prog), strict=True)
        for c, exp_key in zip(calls, (prof["principal_key_id"], prof["agent_key_id"])):
            # Strictly resolved path (NOT chosen_dot with /./!)
            assert c["argv"] == [resolved_prog, "fmt", "/dev/stdin"], f"unexpected probe argv: {c['argv']}"
            assert c["argv"][0] != chosen_dot
            assert f'FROM human "A" (key: {exp_key})\n' in c["stdin"]
        # Forced refusal proves reader consumes parser result
        r_fail = run_profile_py_direct(str(sel / "profile.json"), chosen_dot, root_id, bid_dot, str(later), extra_env={"FORCE_PROBE_FAIL": "1"})
        assert r_fail.returncode == 1 and r_fail.stdout == b""

        ok("SC-003 fixed parser probe with the strictly resolved executable and a refused parser result")


def test_installation_controls(base, inv_cwd) -> None:
    c0_all = "".join(chr(b) for b in list(range(1, 9)) + [11, 12] + list(range(14, 32)) + [0x7F])
    ctrl_home = str(base / f"ctrl-{c0_all}-\\u000c-\u009b4-\u0080-\u009f-данни 朱")
    fhome_c = base / "home-ctrl"
    fhome_c.mkdir()
    p_ctrl = run_installer(str(fhome_c), args=["--handfest-home", ctrl_home], cwd=str(inv_cwd))
    assert p_ctrl.returncode == 0, f"ctrl install failed: {p_ctrl.stderr!r}"
    out_c = p_ctrl.stdout.decode("utf-8")
    assert_no_raw_terminal_controls(out_c, "ctrl installer stdout")
    h_dec, _ = extract_rendered_assignments(out_c)
    assert h_dec == ctrl_home
    for line in out_c.splitlines():
        if line.strip().startswith("HANDFEST_HOME: "):
            assert decode_bash_safe_quoted(line.split("HANDFEST_HOME: ", 1)[1]) == ctrl_home
    tc = decode_templates(ctrl_home)
    for name in ("agy-mcp.json", "claude-mcp.json", "dsh-mcp.json", "codex-config.toml"):
        assert tc[name]["chain"] == f"{ctrl_home}/mandates/root.signed.json"
    assert tc["claude-settings.json"]["hook_argv"] == [f"{ctrl_home}/hooks/pre-tool-use.sh"]
    assert tc["handfest-approver.service"]["socket"] == f"{ctrl_home}/state/approver.sock"
    try:
        assert_no_raw_terminal_controls("HANDFEST_HOME: /tmp/\u009b4", "raw-c1-control")
        raise AssertionError("raw C1 should have failed")
    except AssertionError as e:
        assert "U+009B" in str(e)
    ok("SC-001 C0/DEL/C1 format-specific escaping and display-safe round-trip")

    fhome_u = base / "home-utf8"
    fhome_u.mkdir()
    good_home = base / "utf8-good-home"
    assert run_installer(str(fhome_u), args=["--handfest-home", str(good_home)]).returncode == 0
    (good_home / "policy-map.json").write_text('{"tools":{"kept":true}}\n', encoding="utf-8")
    snap_before = snapshot_tree(fhome_u)
    snap_good = snapshot_tree(good_home)
    refusal = (1, b"", b"error: HANDFEST_HOME must be valid UTF-8\n")

    def raw_run(selection: bytes, cwd: bytes, **extra: bytes) -> tuple[int, bytes, bytes]:
        env = {b"HOME": os.fsencode(fhome_u), b"PATH": os.fsencode(os.environ["PATH"]), **{key.encode(): value for key, value in extra.items()}}
        done = subprocess.run([b"bash", os.fsencode(INSTALLER), b"--handfest-home", selection], cwd=cwd, env=env, capture_output=True)
        return done.returncode, done.stdout, done.stderr

    for seq in (b"\xff", b"\x80", b"\xc2", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"):
        bad_arg = os.fsencode(base) + b"/bad-" + seq
        assert raw_run(bad_arg, os.fsencode(inv_cwd)) == refusal and not os.path.lexists(bad_arg)
    assert raw_run(os.fsencode(good_home), os.fsencode(inv_cwd), HANDFEST_HOME=b"/tmp/bad-\xff")[0] == 0
    bad_cwd = os.fsencode(base) + b"/badcwd-\xff"
    os.mkdir(bad_cwd)
    assert raw_run(b"relchild", bad_cwd) == refusal
    assert snapshot_tree(fhome_u) == snap_before and snapshot_tree(good_home) == snap_good
    ok("SC-001 invalid UTF-8 byte-path refusals (flag, env, cwd) with untouched prior installation")


def test_confirmation_record_binding(base, handfest_bin, later_cwd) -> None:
    fhome_p = base / "home-prov"
    fhome_p.mkdir()
    real_a = base / "inst A 'real'"
    real_b = base / "inst B 'other'"
    real_a.mkdir()
    real_b.mkdir()
    alias_a = base / "alias-to-inst"
    alias_a.symlink_to(real_a)
    def_home = fhome_p / ".handfest"
    assert run_installer(str(fhome_p)).returncode == 0
    write_profile(str(def_home), make_profile(str(def_home), principal_name="Decoy", agent_name="decoy-agent", agent_key_id="ed25519:" + "aa" * 32))
    create_initialized_ledger(def_home / "state" / "handfest-ledger.sqlite")

    assert run_installer(str(fhome_p), args=["--handfest-home", str(alias_a)]).returncode == 0
    custom_prof = make_profile(str(alias_a), principal_name='Valentin "Q" \\ $1 данни 朱', agent_name="agent-A", agent_key_id="ed25519:" + "33" * 32)
    write_profile(str(alias_a), custom_prof)
    create_initialized_ledger(real_a / "state" / "handfest-ledger.sqlite")

    def copy(name: str) -> str:
        return skill_paths(str(fhome_p))[name].read_text(encoding="utf-8")

    for sk_name, sk_path in skill_paths(str(fhome_p)).items():
        res_pre = run_extracted_skill_lookup(sk_path.read_text(encoding="utf-8"), str(later_cwd))
        assert (res_pre.returncode, res_pre.stdout, res_pre.stderr) == (1, b"", b"reader.confirmation.missing\n"), sk_name

    bin_dir = base / "custom release bin"
    bin_dir.mkdir()
    custom_bin = bin_dir / "handfest"
    shutil.copy2(handfest_bin, custom_bin)
    os.chmod(custom_bin, 0o755)
    decoy_path_dir = base / "decoy-path"
    decoy_path_dir.mkdir()
    (decoy_path_dir / "handfest").write_text("#!/bin/sh\necho DECOY >&2\nexit 99\n", encoding="utf-8")
    os.chmod(decoy_path_dir / "handfest", 0o755)

    chosen_with_dot = f"{bin_dir}/./handfest"
    bin_id_dot = capture_bin_id(chosen_with_dot)
    bad_prov = run_provision_block(copy("agy"), str(custom_bin), bin_id_dot, str(later_cwd))
    assert (bad_prov.returncode, bad_prov.stderr) == (1, b"reader.executable.identity\n") and not (real_a / "profile-reader.v1.confirmed").exists()
    good_prov = run_provision_block(copy("agy"), chosen_with_dot, bin_id_dot, str(later_cwd))
    assert good_prov.returncode == 0, good_prov.stderr.decode()
    rec_file = real_a / "profile-reader.v1.confirmed"
    assert stat.S_IMODE(os.lstat(rec_file).st_mode) == 0o600 and os.lstat(rec_file).st_nlink == 1
    assert run_provision_block(copy("agy"), chosen_with_dot, bin_id_dot, str(later_cwd)).stderr == b"provision.record.occupied\n"

    for sk_name, sk_path in skill_paths(str(fhome_p)).items():
        res = run_extracted_skill_lookup(sk_path.read_text(encoding="utf-8"), str(later_cwd), extra_env={"PATH": f"{decoy_path_dir}:{os.environ['PATH']}"})
        assert res.returncode == 0, f"{sk_name} unattended lookup failed: {res.stderr.decode()}"
        lines = res.stdout.decode("utf-8").splitlines()
        assert lines[0] == f'OUT:{json.dumps(custom_prof["principal_name"], ensure_ascii=False)}'
        assert lines[3] == custom_prof["agent_key_id"]
        assert lines[6] == str(real_a / "mandates"), "operands use the verified physical root, never the alias"
        assert lines[7] == str(real_a / "state" / "handfest-ledger.sqlite")
        assert lines[9] == f"BIN:{chosen_with_dot}"

    os.chmod(rec_file, 0o644)
    assert run_extracted_skill_lookup(copy("agy"), str(later_cwd)).stderr == b"reader.confirmation.invalid\n"
    os.chmod(rec_file, 0o600)
    tmp_bin = bin_dir / "handfest.new"
    shutil.copy2(custom_bin, tmp_bin)
    os.replace(tmp_bin, custom_bin)
    assert run_extracted_skill_lookup(copy("claude"), str(later_cwd)).stderr == b"reader.executable.identity\n"
    rec_file.unlink()
    assert run_provision_block(copy("agy"), str(custom_bin), capture_bin_id(str(custom_bin)), str(later_cwd)).returncode == 0
    for sub in ("mandates", "state", "hooks", "templates"):
        (real_b / sub).mkdir(exist_ok=True)
    write_profile(str(real_b), make_profile(str(real_b), principal_name="InstB", agent_key_id="ed25519:" + "44" * 32))
    create_initialized_ledger(real_b / "state" / "handfest-ledger.sqlite")
    alias_a.unlink()
    alias_a.symlink_to(real_b)
    for sk_name, sk_path in skill_paths(str(fhome_p)).items():
        r_repoint = run_extracted_skill_lookup(sk_path.read_text(encoding="utf-8"), str(later_cwd))
        assert (r_repoint.returncode, r_repoint.stdout, r_repoint.stderr) == (1, b"", b"reader.root.identity\n"), sk_name
    alias_a.unlink()
    alias_a.symlink_to(real_a)
    assert run_extracted_skill_lookup(copy("codex"), str(later_cwd)).returncode == 0
    ok("SC-001 provisioning, /./ spelling, unattended 3-skill lookup, executable replacement, and two-session alias refusal")


def test_bootstrap_reuse(base, bin_id, fhome, handfest_bin, later_cwd, real_target) -> None:
    sk_txt = skill_paths(str(fhome))["agy"].read_text(encoding="utf-8")

    def check():
        return run_bootstrap_check_block(sk_txt, handfest_bin, bin_id, str(later_cwd))

    def refused(code: str) -> None:
        done = check()
        assert (done.returncode, done.stdout, done.stderr) == (1, b"", f"{code}\n".encode()), code

    for sub in ("mandates", "state", "hooks", "templates"):
        git_marker = real_target / sub / ".git"
        for make in (git_marker.mkdir, lambda: git_marker.write_text("gitdir: /nonexistent\n"), lambda: git_marker.symlink_to("/nonexistent-git-target")):
            make()
            refused("setup.worktree.refused")
            git_marker.rmdir() if git_marker.is_dir() else git_marker.unlink()
    assert check().returncode == 0
    (real_target / ".git").mkdir()
    refused("setup.worktree.refused")
    (real_target / ".git").rmdir()
    ok("SC-002 all 12 nested managed-child .git worktree combinations + root .git refused and restored")

    peer_agent, sel_agent = base / "peer-agent.key.json", real_target / "agent.key.json"
    peer_agent.write_text("{}\n", encoding="utf-8")
    reuse = 'handfest_prepare_init --reuse-agent && printf %s "$handfest_init_dir"'
    for make in (lambda: os.link(peer_agent, sel_agent), lambda: sel_agent.symlink_to(peer_agent), lambda: sel_agent.write_text("{}\n")):
        sel_agent.unlink(missing_ok=True)
        make()
        refused("setup.agent.refused")
        assert bool(terminal_invocation(sk_txt, reuse)[0]) == (sel_agent.is_symlink() or sel_agent.stat().st_nlink > 1), "a linked agent file is never reused, even when confirmed"
    status, value, _ = terminal_invocation(sk_txt, reuse, answer=b"NO\n")
    assert status and not value
    status, value, prompt = terminal_invocation(sk_txt, reuse)
    assert not status and value == os.fsencode(real_target) and b"Reuse existing agent" in prompt
    sel_agent.unlink()

    peer_ledger = base / "peer.sqlite"
    create_initialized_ledger(peer_ledger)
    sel_ledger = real_target / "state" / "handfest-ledger.sqlite"
    for make in (lambda: os.link(peer_ledger, sel_ledger), lambda: sel_ledger.symlink_to(peer_ledger), lambda: sel_ledger.symlink_to("/nonexistent"),
                 sel_ledger.mkdir, lambda: sel_ledger.write_bytes(b"")):
        make()
        refused("reader.audit.failed")
        sel_ledger.rmdir() if sel_ledger.is_dir() else sel_ledger.unlink()
    create_initialized_ledger(sel_ledger)
    assert check().returncode == 0

    for path, mode, usual, code in ((sel_ledger, 0o444, 0o600, "reader.access.denied"), (real_target / "state", 0o500, 0o700, "reader.access.denied"),
                                    (real_target, 0o500, 0o700, "setup.directory.refused")) if os.geteuid() else ():
        os.chmod(path, mode)
        assert subprocess.run([handfest_bin, "audit", "--ledger", str(sel_ledger)], capture_output=True).returncode == 0
        refused(code)
        os.chmod(path, usual)
        assert check().returncode == 0
    ok("SC-002 default agent preflight, ledger-before-bootstrap, and unprivileged effective setup access")

    test_path_transfer(base, sk_txt)
    test_guard_controls(base, handfest_bin)


def test_preflight_refusals(base) -> None:
    # CLI input refusals (exact exit codes, diagnostics, zero writes)
    fhome_r = base / "home-refuse"
    fhome_r.mkdir()
    snap_r = snapshot_tree(fhome_r)
    assert run_installer(str(fhome_r), args=["--handfest-home"]).returncode == 2
    p_empty = run_installer(str(fhome_r), args=["--handfest-home", ""])
    assert p_empty.returncode == 2 and b"--handfest-home requires a non-empty directory path" in p_empty.stderr
    assert run_installer(str(fhome_r), args=["--unknown-flag"]).returncode == 2
    p_nohome = run_installer("", env_override={"HOME": None})
    assert p_nohome.returncode == 1 and b"HOME must be set" in p_nohome.stderr
    for bad_ch in ("\t", "\r", "\n"):
        p_ctrl = run_installer(str(fhome_r), args=["--handfest-home", str(base / f"bad{bad_ch}home")])
        assert p_ctrl.returncode == 1 and b"HANDFEST_HOME must not contain control characters" in p_ctrl.stderr
    # Trailing newline contributed by invocation directory
    nl_cwd = base / "cwd-trailing-nl\n"
    nl_cwd.mkdir()
    p_nl = run_installer(str(fhome_r), args=["--handfest-home", "rel"], cwd=str(nl_cwd))
    assert p_nl.returncode == 1 and b"HANDFEST_HOME must not contain control characters" in p_nl.stderr
    assert snapshot_tree(fhome_r) == snap_r
    ok("SC-004 CLI refusal matrix (missing/empty/unknown flag, unset HOME, tab/CR/LF + trailing-LF cwd)")

    # Managed child & leaf refusals before writes/chmod
    peer = base / "peer-home"
    peer.mkdir()
    peer_file = peer / "marker.json"
    peer_file.write_text('{"peer":true}\n', encoding="utf-8")
    snap_peer = snapshot_tree(peer)
    for sub, bad_h in ((sub, place) for sub in ("mandates", "state", "hooks", "templates") for place in (base / f"bad-child-{sub}", fhome_r / ".handfest")):
        bad_h.mkdir(exist_ok=True)
        for make, line in ((lambda: (bad_h / sub).symlink_to(peer), f"managed child '{sub}' must not be a symbolic link"),
                           (lambda: (bad_h / sub).symlink_to("/nonexistent-dangling"), "unsafe managed directory"), (lambda: (bad_h / sub).write_text("regular-file"), "unsafe managed directory")):
            make()
            before, done = snapshot_tree(bad_h), run_installer(str(fhome_r), args=["--handfest-home", str(bad_h)] if bad_h.parent == base else [])
            assert (done.returncode, done.stdout, done.stderr) == (1, b"", f"error: {line}\n".encode()) and snapshot_tree(bad_h) == before, (sub, line)
            (bad_h / sub).unlink()
    # Hard-linked policy-map.json refused
    hl_h = base / "bad-hardlink-policy"
    hl_h.mkdir()
    os.link(peer_file, hl_h / "policy-map.json")
    done = run_installer(str(fhome_r), args=["--handfest-home", str(hl_h)])
    assert (done.returncode, done.stderr) == (1, b"error: destination must have link count 1\n") and os.listdir(hl_h) == ["policy-map.json"]
    assert snapshot_tree(peer) == snap_peer

    # Aliased skill parent trials (Claude+Codex, Agy+Codex, ancestor above absent dir)
    for case_name, setup_fn in (
        ("claude-codex", lambda h: ((h / ".claude" / "skills").mkdir(parents=True), (h / ".codex").mkdir(), (h / ".codex" / "skills").symlink_to(h / ".claude" / "skills"))),
        ("agy-codex", lambda h: ((h / ".gemini" / "config" / "skills").mkdir(parents=True), (h / ".codex").mkdir(), (h / ".codex" / "skills").symlink_to(h / ".gemini" / "config" / "skills"))),
        ("ancestor-above-absent", lambda h: ((h / ".claude").mkdir(), (h / ".codex").symlink_to(h / ".claude"))),
    ):
        ah = base / f"alias-skills-{case_name}"
        ah.mkdir()
        setup_fn(ah)
        target_h = base / f"alias-skills-target-{case_name}"
        snap_ah = snapshot_tree(ah)
        done = run_installer(str(ah), args=["--handfest-home", str(target_h)])
        assert (done.returncode, done.stderr) == (1, b"error: skill destinations must be physically distinct\n") and not target_h.exists(), case_name
        assert snapshot_tree(ah) == snap_ah
    ok("SC-004 managed-child/leaf refusals and distinct physical skill destination preflight")


def test_invalid_profile_encodings(bin_id, handfest_bin, later, pf, ppath, root_id, valid_prof) -> None:
    text = json.dumps(valid_prof)
    bad_raws = [("non-object", '["not", "an", "object"]'), ("missing-field", json.dumps({k: v for k, v in valid_prof.items() if k != "signer_hint"}))]
    bad_raws += [(f"dup-{line}", f"{text[:-1]}, {line}}}") for line in ('"agent_key_id": "ed25519:99"', '"agent\\u005fkey_id": "ed25519:99"', '"schema": "handfest.profile/v1"')]
    bad_raws += [(f"{name}-{value!r}", json.dumps({**valid_prof, name: value})) for name, value in (
        ("schema", "handfest.profile/v2"), ("unexpected", "x"), ("agent_name", 42), ("signer_kind", "unknown-kind"),
        ("agent_name", "ok-prefix\nevil-suffix"), ("agent_name", "ok-prefix\x00evil-suffix"), ("agent_name", "ok-prefix\revil-suffix"),
        ("agent_name", ""), ("principal_name", " \u2003 "), ("principal_name", "a\tb"), ("agent_name", "a\u0085b"),
        ("agent_key_id", valid_prof["principal_key_id"]), ("agent_key_id", "ed25519:<agent-public-key-hex>"), ("agent_key_id", "ed25519:<agent-pub-hex>"),
        ("principal_key_id", "ed25519:<principal-pub-hex>"), ("agent_key_id", "ssh-sk-ed25519:<hex>"), ("agent_key_id", "fixture-agent"),
        ("agent_key_id", "1bad:abcd"), ("agent_key_id", "ed25519:aa),extra"), ("agent_key_id", "ed25519:aa bb"),
        ("mandates_dir", "mandates"), ("ledger_path", "state/handfest-ledger.sqlite"), ("policy_map_path", "policy-map.json"))]
    for cp in FORBIDDEN_DISPLAY_CHARS:
        bad_raws.append((f"wysiwys-p-{cp:04x}", json.dumps({**valid_prof, "principal_name": f"A{chr(cp)}B"})))
        bad_raws.append((f"wysiwys-a-{cp:04x}", json.dumps({**valid_prof, "agent_name": f"A{chr(cp)}B"})))

    for label, payload in bad_raws:
        pf.write_text(payload, encoding="utf-8")
        r = run_profile_py_direct(ppath, handfest_bin, root_id, bin_id, str(later))
        assert r.returncode == 1 and r.stdout == b"", f"invalid profile {label} not rejected! rc={r.returncode} out={r.stdout!r}"
        assert b"evil-suffix" not in r.stderr, f"diagnostic echoed invalid value in {label}"
    ok("SC-003 duplicate/schema/LF/NUL/CR/28-WYSIWYS/placeholder/KeyId/relative-path/file-kind refusals")


def test_revocation_access(handfest_bin, later, sel, skill) -> None:
    ledger = sel / "state" / "handfest-ledger.sqlite"
    create_initialized_ledger(ledger)
    def can_handoff_revoke(lpath):
        result = run_extracted_skill_lookup(skill, str(later), mode="revocation")
        if result.returncode == 0:
            assert result.stdout.splitlines()[7] == os.fsencode(lpath)
            return True
        assert result.returncode == 1 and not result.stdout
        return False
    assert can_handoff_revoke(ledger)
    if os.geteuid() != 0:
        os.chmod(ledger, 0o444)
        assert subprocess.run([handfest_bin, "audit", "--ledger", str(ledger)], capture_output=True).returncode == 0
        assert run_extracted_skill_lookup(skill, str(later), mode="audit").returncode == 0
        assert not can_handoff_revoke(ledger)
        os.chmod(ledger, 0o600)
        os.chmod(ledger.parent, 0o500)
        try:
            assert subprocess.run([handfest_bin, "audit", "--ledger", str(ledger)], capture_output=True).returncode == 0
            assert not can_handoff_revoke(ledger)
        finally:
            os.chmod(ledger.parent, 0o700)
        assert can_handoff_revoke(ledger)

    for doc_p in (AGY_SKILL_SRC, CLAUDE_SKILL_SRC, PLUGINS_README, CODEX_README, DSH_README, QUICKSTART_DOC):
        txt = doc_p.read_text(encoding="utf-8")
        assert "itself" in txt and "issuer" in txt and "upstream" in txt and ("renounc" in txt or "renunc" in txt) and "unrelated" in txt.lower(), (
            f"FR-006 revocation authority wording incomplete in {doc_p.name}"
        )
    ok("SC-003 operating-path checks, effective RW revocation access, and FR-006 authority contract across all docs")


def test_distribution_and_parent_guards() -> None:
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        home = base / "test home"
        home.mkdir()
        script = copy_sources(base)  # complete, so only the guard under test can refuse
        sources = script.parent
        indirect = base / "alias"
        indirect.symlink_to(sources, target_is_directory=True)
        for root in (sources, sources / "new", indirect, indirect / "agy", indirect / "new"):
            snapshot = snapshot_tree(base)
            result = run_installer(str(home), ["--handfest-home", str(root)], installer_path=script)
            assert (result.returncode, result.stdout, result.stderr) == (1, b"", b"error: unsafe installation directory\n"), root
            assert snapshot_tree(base) == snapshot
        for bad in (b"bad\nhome", b"bad\rhome", b"bad\thome", b"bad\xffhome"):
            bad_home = base / os.fsdecode(bad)
            snapshot = snapshot_tree(base)
            result = run_installer(str(bad_home), ["--handfest-home", str(base / "new")], installer_path=script)
            assert (result.returncode, result.stdout, result.stderr) == (1, b"", b"error: HOME must be valid UTF-8\n" if b"\xff" in bad else b"error: invalid HOME\n"), bad
            assert snapshot_tree(base) == snapshot
        selected = base / "selected"
        selected.mkdir()
        (selected / "hooks").symlink_to(indirect)
        snapshot = snapshot_tree(base)
        result = run_installer(str(home), ["--handfest-home", str(selected)], installer_path=script)
        assert result.returncode == 1 and result.stderr == b"error: unsafe managed directory\n" and snapshot_tree(base) == snapshot
        alternate = base / "outside"
        parents = home / ".claude" / "skills"
        parents.mkdir(parents=True)
        (parents / "handfest").symlink_to(indirect / "claude-code")
        snapshot = snapshot_tree(base)
        result = run_installer(str(home), ["--handfest-home", str(alternate)], installer_path=script)
        assert (result.returncode, result.stderr) == (1, b"error: unsafe skill destination\n") and snapshot_tree(base) == snapshot
        (parents / "handfest").unlink()
        assert run_installer(str(home), ["--handfest-home", str(alternate)], installer_path=script).returncode == 0
        ok("SC-004 source directories, existing and future aliases, managed children and invalid HOME")


def check_short_records(record: Path, confirmed: list[str]) -> None:
    """A short record write leaves no file behind, and an earlier entry is never replaced."""
    short = reader_program().replace("\ntry:\n    main(", "\nos.write, whole = (lambda fd, data: whole(fd, data[:9])), os.write\ntry:\n    main(")
    operands = ["--provision", str(record.with_name("profile.json")), *confirmed]
    for present in (False, True):
        if present:
            record.write_bytes(b"mine\n")
        result = subprocess.run(["python3", "-I", "-", *operands], input=short.encode(), capture_output=True, cwd=record.parent, timeout=20)
        expected_line = b"provision.record.occupied\n" if present else b"provision.record.failed\n"
        assert (result.returncode, result.stdout, result.stderr) == (1, b"", expected_line)
        assert record.exists() == present and (not present or record.read_bytes() == b"mine\n")
    record.unlink()


def check_printed_setup(state: Path, handoff: Callable[[], bytes]) -> None:
    """The installer prints setup for a home without a profile, but never beside a remnant ledger file."""
    for suffix in ("-journal", "-wal", "-shm", ".checkpoints.jsonl", ".unrelated"):
        (state / f"handfest-ledger.sqlite{suffix}").symlink_to("/nonexistent")
        text = handoff()
        assert (b"\nSetup is withheld:" in text, b"\nThe selected home has no profile." in text) == (suffix != ".unrelated", suffix == ".unrelated"), suffix
        (state / f"handfest-ledger.sqlite{suffix}").unlink()


def test_published_handoff(handfest_bin: str) -> None:
    for guide in (QUICKSTART_DOC, PLUGINS_README, CODEX_README, DSH_README, AGY_SKILL_SRC, CLAUDE_SKILL_SRC):
        assert "profile-reader.v1.confirmed" in guide.read_text(encoding="utf-8")
    for guide in (QUICKSTART_DOC, PLUGINS_README, AGY_SKILL_SRC, CLAUDE_SKILL_SRC):
        assert re.search(r"continuously controlled this directory|controlled (?:this|the) directory continuously", guide.read_text(encoding="utf-8")), guide
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        home = base / "test home"
        home.mkdir()
        selected = base / "chosen 'directory'"
        version = subprocess.run(["bash", "-c", "shopt -s inherit_errexit"], capture_output=True)
        options = ["-O", "inherit_errexit"] if version.returncode == 0 else []
        launch = ["bash", *options, str(INSTALLER), "--handfest-home", str(selected) + "///"]
        env = {"HOME": str(home), "PATH": os.environ["PATH"], "LC_ALL": "C.UTF-8"}
        out = subprocess.run(launch, cwd=base, env=env, capture_output=True, check=True, timeout=20)
        rendered = [out.stdout.decode(), *(p.read_text() for p in skill_paths(str(home)).values())]
        expected = extract_common_reader_from_installer()
        binding = (str(selected), f"{selected.stat().st_dev}:{selected.stat().st_ino}")
        for text in rendered:
            assert extract_rendered_assignments(text) == binding
            assert text.count(expected) == 1 and reader_script(text).endswith(expected)
            assert text.count(guide_procedure()) == 1 and text.count(PROCEDURE_SLOT + "\n") == 0
            for bad in ("", expected + "\n" + expected, expected.replace("O_NOFOLLOW", "O_NOfOLLOW", 1)):
                try:
                    reader_script(text.replace(expected, bad, 1))
                except AssertionError:
                    pass
                else:
                    raise AssertionError("altered reader accepted")
        identity = capture_bin_id(handfest_bin)
        record = selected / "profile-reader.v1.confirmed"
        result = invoke(rendered[0], 'umask 0277; handfest_provision "$1" "$2"', base, handfest_bin, identity)
        assert result.returncode == 0 and stat.S_IMODE(record.stat().st_mode) == 0o600, "an odd umask changes nothing"
        record.unlink()
        check_short_records(record, [handfest_bin, binding[1], identity])
        assert run_provision_block(rendered[0], handfest_bin, identity, str(base)).returncode == 0
        assert stat.S_IMODE(record.stat().st_mode) == 0o600
        assert run_extracted_skill_lookup(rendered[0], str(base)).stderr == b"reader.profile.missing\n"
        check_printed_setup(selected / "state", lambda: subprocess.run(launch, cwd=base, env=env, capture_output=True, check=True, timeout=20).stdout)
        create_initialized_ledger(selected / "state" / "handfest-ledger.sqlite")
        write_profile(str(selected), make_profile(str(selected)))
        results = [run_extracted_skill_lookup(text, str(base)) for text in rendered]
        assert all(r.returncode == 0 and r.stdout == results[0].stdout for r in results)
        test_reader_os_checks(rendered[0], selected, base)
        ok("SC-001 literal reader integrity in all four copies, strict shell, cleanup and four live lookups")


def test_reader_os_checks(rendered, selected, base):
    # Instrument the actual isolated program. Inject one filesystem outcome per process.
    code = reader_program()
    _, root_id = extract_rendered_assignments(rendered)
    instrument = """
original_open, original_access = os.open, os.access
observed = []
def opened(path, mode, *args, **kwargs):
    if path == protected:
        observed.append('open')
        assert mode & os.O_NOFOLLOW and mode & os.O_NONBLOCK and mode & os.O_CLOEXEC
        if refusal == 'open':
            raise PermissionError('synthetic-private-value')
    return original_open(path, mode, *args, **kwargs)
def permitted(path, mode, **kwargs):
    if path == protected and mode == os.X_OK:
        observed.append('access')
        if original_access in os.supports_effective_ids:
            assert kwargs.get('effective_ids') is True
        if refusal == 'access':
            return False
    return original_access(path, mode, **kwargs)
if original_access in os.supports_effective_ids:
    os.supports_effective_ids.add(permitted)
os.open, os.access = opened, permitted
"""
    # Lookup returns the approved program, never a caller-selected override.
    path = (selected / "profile-reader.v1.confirmed").read_text().split(":")[5]
    physical = bytes.fromhex(path).decode()
    for failure in ("none", "open", "access"):
        probe = f"protected, refusal = {physical!r}, {failure!r}\n" + instrument
        assert code.count("\ntry:\n    main(") == 1
        body = code.replace("\ntry:\n    main(", "\n" + probe + "\ntry:\n    main(")
        body += "\nfinally:\n    print(','.join(observed), file=sys.stderr)\n"
        job = subprocess.run(["python3", "-I", "-", "--lookup", str(selected / "profile.json"), root_id], input=body.encode(), env={"PATH": os.environ["PATH"]},
                             capture_output=True, cwd=base, timeout=10)
        assert b"Traceback" not in job.stderr and b"synthetic-private-value" not in job.stderr
        if failure == "none":
            assert job.returncode == 0 and job.stderr == b"access,open,access\n", job.stderr
        else:
            assert job.returncode == 1 and not job.stdout
            sequence = b"access,open" if failure == "open" else b"access"
            assert job.stderr.splitlines() == [sequence, b"reader.executable.identity"], job.stderr
    ok("SC-003 effective access and protected opens through the installed Python reader")


TOOLS = ("basename bash cat chmod cmp cp dirname find mkdir mktemp mv od rm sed stat tr").split()


def toolbox(base: Path, *names: str) -> str:
    """Return a PATH directory that holds only the named host tools."""
    box = Path(tempfile.mkdtemp(prefix="tools-", dir=base))
    for name in names:
        found = shutil.which(name, path="/usr/bin:/bin")
        assert found, f"host tool missing: {name}"
        (box / name).symlink_to(found)
    return str(box)


def copy_sources(base: Path) -> Path:
    """Copy the checkout files the installer reads into one disposable tree."""
    root = Path(tempfile.mkdtemp(prefix="checkout-", dir=base))
    shutil.copytree(INSTALLER.parent, root / "plugins", ignore=shutil.ignore_patterns("tests", "__pycache__"))
    (root / "docs" / "guides").mkdir(parents=True)
    shutil.copy2(QUICKSTART_DOC, root / "docs" / "guides" / "quickstart.md")
    return root / "plugins" / INSTALLER.name


def altered_installer(base: Path, old: str, new: str) -> Path:
    """Change exactly one place in a disposable installer copy."""
    script = copy_sources(base)
    text = script.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"expected one {old!r}"
    script.write_text(text.replace(old, new), encoding="utf-8")
    return script


def four_copies(user: Path, handoff: bytes) -> list[str]:
    return [handoff.decode("utf-8"), *(path.read_text(encoding="utf-8") for path in skill_paths(str(user)).values())]


def test_checksum_tools(base: Path) -> None:
    """Install with each checksum utility and without Python, then refuse every broken checksum input."""
    body = guide_procedure()
    for tool in ("sha256sum", "shasum"):
        if not shutil.which(tool, path="/usr/bin:/bin"):
            not_run(f"SC-004 installer checksum trials with {tool}", "the host does not have it")
            continue
        script, user, home = copy_sources(base), base / f"user {tool}", base / f"home {tool}"
        user.mkdir()
        guide = script.parents[1] / "docs" / "guides" / "quickstart.md"
        exact = guide.read_bytes()
        env = {"PATH": toolbox(base, *TOOLS, tool)}
        assert not shutil.which("python3", path=env["PATH"])
        for _ in ("fresh", "repeat"):
            done = run_installer(str(user), ["--handfest-home", str(home)], env, installer_path=script)
            assert done.returncode == 0, done.stderr
            assert all(text.count(body) == 1 and guide_procedure(text) == body for text in four_copies(user, done.stdout))
        consent, = re.findall(rb"^            confirm\(self\.tty, .*, vector\)\n", exact, re.M)
        nul = exact.index(b"def visible(text)")
        changes = {"installer.procedure.checksum": exact.replace(consent, b""), "installer.source.bytes": exact[:nul] + b"\0" + exact[nul:]}
        for selected in (home, base / f"absent {tool}"):
            for code, changed in changes.items():
                before = snapshot_tree(user), snapshot_tree(home)
                guide.write_bytes(changed)
                refused = run_installer(str(user), ["--handfest-home", str(selected)], env, installer_path=script)
                assert (refused.returncode, refused.stdout) == (1, b"") and refused.stderr.startswith(code.encode()), refused
                assert (snapshot_tree(user), snapshot_tree(home)) == before and selected.exists() == (selected == home)
            guide.write_bytes(exact)
            assert run_installer(str(user), ["--handfest-home", str(selected)], env, installer_path=script).returncode == 0
        ok(f"SC-004 {tool} without Python: four exact procedure copies, deleted consent line and one NUL byte refused")


def test_source_refusals(base: Path) -> None:
    """Break each protected input once. Nothing may change and no missing home may appear."""
    user, home = base / "user src", base / "home src"
    user.mkdir()
    assert run_installer(str(user), ["--handfest-home", str(home)]).returncode == 0
    reader, guide, agy = "plugins/profile-reader.bash", "docs/guides/quickstart.md", "plugins/agy/SKILL.md"

    def relink(path: Path) -> None:
        path.rename(path.with_suffix(".kept"))
        path.symlink_to(path.with_suffix(".kept"))

    def edit(old: bytes, new: bytes):
        def change(path: Path) -> None:
            data = path.read_bytes()
            assert old in data
            path.write_bytes(data.replace(old, new, 1))
        return change

    begin, end = PROCEDURE_BEGIN.encode() + b"\n", PROCEDURE_END.encode() + b"\n"
    cases = [("installer.source.invalid", guide, Path.unlink), ("installer.source.invalid", reader, Path.unlink),
             ("installer.source.invalid", guide, relink), ("installer.source.invalid", reader, lambda p: os.link(p, p.with_suffix(".twin"))),
             *(("installer.source.invalid", folder, relink) for folder in ("docs", "docs/guides")), ("installer.source.framing", guide, edit(begin, b"")),
             ("installer.source.framing", guide, edit(end, begin)), ("installer.source.framing", guide, edit(end, end + begin + end)),
             ("installer.source.framing", agy, edit(PROCEDURE_SLOT.encode() + b"\n", b"")),
             ("installer.source.framing", agy, edit(b"# HANDFEST_COMMON_PROFILE_READER\n", b"# HANDFEST_COMMON_PROFILE_READER\n" * 2)),
             ("installer.source.framing", reader, edit(b"# Handfest", b"# \xff"))]
    if os.geteuid() != 0:
        cases.append(("installer.source.invalid", guide, lambda p: p.chmod(0)))
    pin = re.search(r"^PROCEDURE_SHA256='([0-9a-f]{64})'$", INSTALLER.read_text(encoding="utf-8"), re.M).group(1)
    assert pin == hashlib.sha256((guide_procedure().split("\n", 1)[1].rsplit("\n", 1)[0] + "\n").encode()).hexdigest()
    for bad in ("", pin[:-1], pin[:-1] + "g", pin.upper(), "0" * 64):
        cases.append(("installer.procedure.checksum", "plugins/install.sh", edit(pin.encode(), bad.encode())))
    for code, name, change in cases:
        script = copy_sources(base)
        change(script.parents[1] / name)
        for selected in (home, base / "never created"):
            before = snapshot_tree(user), snapshot_tree(home)
            done = run_installer(str(user), ["--handfest-home", str(selected)], installer_path=script)
            assert (done.returncode, done.stdout) == (1, b"") and done.stderr.startswith(code.encode() + b":"), (code, name, done)
            assert (snapshot_tree(user), snapshot_tree(home)) == before and not (base / "never created").exists()
    ok(f"SC-004 {len(cases)} broken sources, slots, delimiters and pins refuse before any write")


def test_missing_tools(base: Path) -> None:
    """Remove each documented tool once, also for a home that does not exist."""
    user, home = base / "user tools", base / "home tools"
    user.mkdir()
    assert run_installer(str(user), ["--handfest-home", str(home)]).returncode == 0
    late = altered_installer(base, "refuse_installation installer.tool.missing\n", "missing_tool=1\n")
    text = late.read_text(encoding="utf-8")
    anchor = 'mkdir -p -- "$HANDFEST_HOME"\n'
    assert text.count(anchor) == 1
    late.write_text(text.replace(anchor, anchor + '[[ -z "${missing_tool-}" ]] || refuse_installation installer.tool.missing\n')
                    .replace("check_reader_name\npreflight_skill", "[[ -n \"${missing_tool-}\" ]] || check_reader_name\npreflight_skill")
                    .replace("$(stat_nlink \"$src\")", "1"), encoding="utf-8")
    bash = {"PATH": toolbox(base, *TOOLS, "sha256sum")}
    for removed in ("find", "stat", "tr", "cmp", "cp", "mktemp", "sha256sum"):
        env = {"PATH": toolbox(base, *(tool for tool in (*TOOLS, "sha256sum") if tool != removed))}
        for selected in (home, base / "absent without tool"):
            before = snapshot_tree(user), snapshot_tree(home)
            done = run_installer(str(user), ["--handfest-home", str(selected)], env)
            assert done.returncode != 0 and done.stdout == b"", (removed, done)
            assert (snapshot_tree(user), snapshot_tree(home)) == before and not (base / "absent without tool").exists(), removed
            if removed in ("find", "stat"):
                assert done.returncode == 1 and done.stderr == b"installer.tool.missing: find or stat is not available. Nothing was changed.\n"
            if removed == "sha256sum":
                assert done.stderr.startswith(b"installer.procedure.checksum:")
        if removed == "find":
            control = run_installer(str(user), ["--handfest-home", str(base / "control")], env, installer_path=late)
            assert control.returncode == 1 and (base / "control").exists(), "the late check must create the home"
    fake = Path(bash["PATH"]) / "sha256sum"
    fake.unlink()
    for body in ("exit 1", "echo nonsense", "printf '%064d *-\\n%064d *-\\n' 0 0", "printf '%064d  -\\n' 0"):
        fake.write_text(f"#!/bin/sh\ncat >/dev/null\n{body}\n")
        fake.chmod(0o755)
        done = run_installer(str(user), ["--handfest-home", str(base / "never")], bash)
        assert done.returncode == 1 and done.stdout == b"" and done.stderr.startswith(b"installer.procedure.checksum:")
        assert not (base / "never").exists()
    ok("SC-004 each missing tool and broken checksum result refuses, and a late tool check fails the absent-home control")


def test_installer_inputs() -> None:
    with tempfile.TemporaryDirectory() as td:
        for part in (test_checksum_tools, test_source_refusals, test_missing_tools):
            part(Path(td))
        for removed in ("cat", "chmod", "mv", "sed"):  # these stop partway without a handoff, and a complete repeat succeeds
            kept = [tool for tool in (*TOOLS, "sha256sum") if tool != removed]
            for tools, status in ((kept, 127), ((*kept, removed), 0)):
                done = run_installer(td, ["--handfest-home", f"{td}/partial {removed}"], {"PATH": toolbox(Path(td), *tools)})
                assert done.returncode == status and bool(done.stdout) == (status == 0), (removed, done)


def stand_in(base: Path, tool: str, body: str) -> dict[str, str]:
    """Return a PATH whose one tool runs this Bash body, with the host tool in $real."""
    box = Path(toolbox(base, *(name for name in (*TOOLS, "sha256sum") if name != tool)))
    (box / tool).write_text(f'#!/bin/bash\nreal={shutil.which(tool, path="/usr/bin:/bin")}\n{body}\nexec "$real" "$@"\n')
    (box / tool).chmod(0o755)
    return {"PATH": str(box)}


def test_installer_races() -> None:
    """Each late change stops at its own guard, and the documented recovery of an unfinished evidence file works."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        user, home, script, aside = base / "user", base / "home", copy_sources(base), base / "aside"
        for start in ("made/before", "not/yet"):  # a relative HOME starts at the invocation directory
            (base / "made/before").mkdir(parents=True, exist_ok=True)
            assert run_installer(start, cwd=td).returncode == 0
            assert (base / start / ".handfest").is_dir() and all(path.is_file() for path in skill_paths(str(base / start)).values())
        user.mkdir()

        def install(env: dict[str, str] | None = None, stop: str = "") -> None:
            done = run_installer(str(user), ["--handfest-home", str(home)], env, installer_path=script)
            line = done.stderr.decode().split("\n")[0]
            assert (done.returncode, bool(done.stdout)) == ((1, False) if stop else (0, True)) and (line == stop or line.startswith(f"{stop}: ")), (stop, done)

        def after(tool: str, words: str, act: str) -> dict[str, str]:
            return stand_in(base, tool, f'if [[ " $* " == *{shlex.quote(words)}* && ! -e "$0.done" ]]; then : >"$0.done"; "$real" "$@" && {act}; exit; fi')

        install()
        evidence, = home.glob("profile-reader.v1.published.*")
        swap = f'"$(type -P mv)" -- {shlex.quote(str(home))} {shlex.quote(str(aside))} && mkdir -m 700 -- {shlex.quote(str(home))}'
        for tool, words, when in (("mkdir", f" -p -- {home} ", ""), ("mkdir", "/templates ", ""), ("mv", "/templates/handfest-approver.service ", " before skill publication"), ("cmp", "/.codex/", " before the handoff")):
            install(after(tool, words, swap), f"error: HANDFEST_HOME identity changed{when}")
            assert (aside / evidence.name).exists() and not (home / evidence.name).exists()
            shutil.rmtree(home)
            aside.rename(home)
        skill, moved = skill_paths(str(user))["claude"], base / "moved"
        install(after("mv", f"{skill} ", f"echo x >>{shlex.quote(str(skill))}"), "error: installed skill does not match its rendering")
        install(after("mv", f"{skill} ", f'"$real" -- {skill} {moved} && /bin/ln -s -- {moved} {skill}'), "error: destination must not be a symbolic link")
        skill.unlink()
        before = snapshot_tree(base)
        for exposed in (home, home / "state", script.parent, script.parents[1] / "docs", *(path.parent for path in skill_paths(str(user)).values())):
            install({"TMPDIR": str(exposed)}, "installer.source.bytes")
        assert snapshot_tree(base) == before
        install(stand_in(base, "stat", '[[ "$*" != *%u* ]] || { echo "644:1:0:$((EUID + 1))"; exit; }'), "installer.reader-name.evidence")
        evidence.unlink()
        install(stand_in(base, "chmod", '[[ "$*" != *.published.* ]] || exit 1'), "error: the installer evidence file could not be created")
        install(stop="installer.reader-name.evidence")
        evidence.unlink()
        install()
    ok("SC-004 exchanged homes, altered skills, exposed private directories, foreign evidence and the recovery of an unfinished evidence file")


RESERVED = "profile-reader.v1.confirmed"
MARKER = b"harmless marker line, not a key\n"
OCCUPIED = "installer.reader-name.occupied"
INDETERMINATE = "installer.reader-name.indeterminate"
IN_ACCESS, IN_OPEN, IN_Q_OVERFLOW = 0x1, 0x20, 0x4000


class Recorder:
    """Report successful opens and reads of chosen objects through Linux inotify.

    It cannot see a failed open, a blocked FIFO open or which process acted.
    """

    def __init__(self, home: Path, objects: list[Path], names: tuple[str, ...]) -> None:
        self.libc, self.names, self.objects, self.home = ctypes.CDLL(None, use_errno=True), names, objects, home
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        assert self.fd >= 0, f"inotify did not start: errno {ctypes.get_errno()}"
        self.home_watch = self._watch(home)
        for path in objects:
            self._watch(path)

    def _watch(self, path: Path) -> int:
        watch = self.libc.inotify_add_watch(self.fd, os.fsencode(path), IN_OPEN | IN_ACCESS)
        assert watch >= 0, f"inotify cannot watch {path.name}: errno {ctypes.get_errno()}"
        return watch

    def drain(self) -> list[str]:
        """Return every relevant event since the last call as open or access."""
        found, data = [], b""
        while True:
            try:
                data += os.read(self.fd, 65536)
            except BlockingIOError:
                break
        while data:
            watch, mask, _, size = struct.unpack_from("iIII", data)
            name = data[16 : 16 + size].rstrip(b"\0").decode("utf-8", "surrogateescape")
            data = data[16 + size :]
            assert not mask & IN_Q_OVERFLOW, "inotify queue overflow"
            if watch != self.home_watch or name in self.names:
                found += ["open"] * bool(mask & IN_OPEN) + ["access"] * bool(mask & IN_ACCESS)
        return found

    def calibrate(self) -> None:
        """Prove each watch live with one deliberate open, and metadata alone silent."""
        self.drain()
        for path in self.objects:
            os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
            assert "open" in self.drain(), f"the watch on {path.name} is not live"
        os.listdir(self.home)
        for name in self.names:
            if os.path.lexists(self.home / name):
                os.lstat(self.home / name)
        assert self.drain() == [], "a metadata probe produced an event"


RECORDING = sys.platform == "linux"
EVENTS_SEEN: list[int] = []


def recorded(home: Path, objects: list[Path], action, names: tuple[str, ...] = (RESERVED,)):
    """Run one action inside a calibrated window and return its result and events."""
    if not RECORDING:
        return action(), None
    recorder = Recorder(home, objects, names)
    try:
        recorder.calibrate()
        result = action()
        events = recorder.drain()
        recorder.calibrate()
        with _PASS_LOCK:
            EVENTS_SEEN.append(len(events))
        return result, events
    finally:
        os.close(recorder.fd)


def constructed_legacy(user: Path, home: Path) -> None:
    """Lay out what the historical installer leaves: no evidence and no published reader."""
    for path in (user, home, *(home / name for name in ("mandates", "state", "hooks", "templates"))):
        path.mkdir(parents=True, exist_ok=True)
    home.chmod(0o700)
    (home / "state").chmod(0o700)
    for path in skill_paths(str(user)).values():
        path.parent.mkdir(parents=True)
        path.write_text("---\nname: handfest\ndescription: legacy\n---\nRead ~/.handfest/profile.json\n")
    for name in ("agy-mcp.json", "claude-mcp.json", "claude-settings.json", "codex-config.toml", "dsh-mcp.json", "handfest-approver.service", "policy-map.example.json"):
        (home / "templates" / name).write_text("{}\n")
    (home / "hooks" / "pre-tool-use.sh").write_text("#!/bin/sh\nexit 2\n")
    (home / "hooks" / "pre-tool-use.sh").chmod(0o755)
    (home / "policy-map.json").write_text('{"tools":{"kept":true}}\n')
    for path in (home / "policy-map.json", *(home / "templates").iterdir(), *skill_paths(str(user)).values()):
        path.chmod(0o644)


class Legacy:
    """One legacy-shaped home with a synthetic public profile, ready for an upgrade."""

    def __init__(self, base: Path, maker, entry: str | None = "marker") -> None:
        self.base = Path(tempfile.mkdtemp(prefix="legacy-", dir=base))
        self.user, self.home = self.base / "user", self.base / "legacy home"
        maker(self.user, self.home)
        write_profile(str(self.home), make_profile(str(self.home)))
        self.record, self.objects = self.home / RESERVED, []
        if entry:
            self.occupy(entry)

    def occupy(self, kind: str) -> None:
        marker = self.record if kind == "marker" else self.base / "own marker"
        if kind == "directory":
            self.record.mkdir()
            marker = self.record / "own marker"
        if kind not in ("dangling", "fifo"):
            marker.write_bytes(MARKER)
            marker.chmod(0o600)
            self.objects = [marker] + [self.record] * (kind == "directory")
        if kind == "link":
            self.record.symlink_to(marker)
        elif kind == "dangling":
            self.record.symlink_to(self.base / "nowhere")
        elif kind == "hardlink":
            os.link(marker, self.record)
        elif kind == "fifo":
            os.mkfifo(self.record, 0o600)
            self.objects = [self.record]

    def install(self, selection: str | None = None, script: Path = INSTALLER, env: dict[str, str] | None = None, cwd: Path | None = None):
        args = [] if env and selection is None else ["--handfest-home", selection or str(self.home)]
        return run_installer(str(self.user), args, env, str(cwd) if cwd else None, script)

    def evidence(self) -> list[Path]:
        return sorted(self.home.glob("profile-reader.v1.published*"))

    def refused(self, code: str, mode: int | None = None, watched: tuple[Path, ...] = (), **options) -> None:
        """Require one fixed refusal, no output, no event and an unchanged fixture."""
        before = snapshot_tree(self.base)

        def attempt():
            if mode is not None:
                usual = stat.S_IMODE(self.home.stat().st_mode)
                self.home.chmod(mode)
            try:
                return self.install(**options)
            finally:
                if mode is not None:
                    after = stat.S_IMODE(self.home.stat().st_mode)
                    self.home.chmod(usual)
                    assert after == mode, "a refusal changed the mode"

        names = (RESERVED, *(path.name for path in watched))
        result, events = recorded(self.home, [*self.objects, *watched], attempt, names)
        assert (result.returncode, result.stdout) == (1, b"") and result.stderr.count(b"\n") == 1, result
        assert result.stderr.startswith(code.encode() + b": "), result.stderr
        assert events in ([], None), events
        assert snapshot_tree(self.base) == before

    def lookup(self, objects: list[Path], names: tuple[str, ...] = (RESERVED,)):
        skill = skill_paths(str(self.user))["agy"].read_text(encoding="utf-8")
        return recorded(self.home, objects, lambda: invoke(skill, "handfest_load_public", self.base, strict=False), names)

    def provision(self, real: str) -> bytes:
        skill = skill_paths(str(self.user))["agy"].read_text(encoding="utf-8")
        assert run_provision_block(skill, real, capture_bin_id(real), str(self.base)).returncode == 0
        return self.record.read_bytes()


def test_occupied_name(base: Path, maker, real: str) -> None:
    """Trials 2 to 5: every occupied or undecidable home refuses, and the control shows the read."""
    for kind in ("marker", "link", "dangling", "directory", "fifo", "hardlink"):
        fixture = Legacy(base, maker, kind)
        assert fixture.evidence() == []
        fixture.refused(OCCUPIED)
        assert fixture.evidence() == []
    if os.geteuid() == 0:
        not_run("SC-010 permission rows of trial 3", "the effective user is root, so modes restrict nothing")
    else:
        for mode, entry, code in ((0o600, None, INDETERMINATE), (0o600, "marker", INDETERMINATE), (0o000, None, INDETERMINATE),
                                  (0o000, "marker", INDETERMINATE), (0o300, None, INDETERMINATE), (0o300, "marker", OCCUPIED)):
            fixture = Legacy(base, maker, entry)
            fixture.refused(code, mode)
            fixture.record.unlink(missing_ok=True)
            assert fixture.install().returncode == 0 and len(fixture.evidence()) == 1
        unlisted_neighbors(base, maker, real)
    # Failing control: without the refusal the installed unattended lookup opens and reads the marker.
    unguarded = altered_installer(base, "present:*) refuse_installation installer.reader-name.occupied ;;", "present:*) ;;")
    fixture = Legacy(base, maker)
    assert fixture.install(script=unguarded).returncode == 0
    result, events = fixture.lookup(fixture.objects)
    assert (result.returncode, result.stderr) == (1, b"reader.confirmation.invalid\n")
    assert events is None or ("open" in events and "access" in events), events
    print(f"SC-010 failing control without the refusal: events {events}", flush=True)
    fixture.record.unlink()
    assert fixture.install().returncode == 0 and len(fixture.evidence()) == 1
    # The unprovisioned lookup stops before the profile. A provisioned record is never opened by an installation.
    result, events = fixture.lookup([fixture.home / "profile.json"], ("profile.json",))
    assert result.stderr == b"reader.confirmation.missing\n" and events in ([], None)
    raw, proof = fixture.provision(real), fixture.evidence()[0].stat()
    for home in (fixture.home, fixture.base / "second home", fixture.home):
        result, events = recorded(fixture.home, [fixture.record], lambda: fixture.install(str(home)))
        assert result.returncode == 0 and events in ([], None), (result.stderr, events)
        assert fixture.record.read_bytes() == raw and fixture.evidence()[0].stat() == proof
    silent = altered_installer(base, "publish_evidence || {", ": || {")
    fixture = Legacy(base, maker, None)
    assert fixture.install(script=silent).returncode == 0
    fixture.provision(real)
    assert fixture.install().stderr.startswith(OCCUPIED.encode()), "unwritten evidence must break the repeat installation"


def unlisted_neighbors(base: Path, maker, real: str) -> None:
    """An unlisted home installs again only with both its record and its evidence."""
    refuse_all = altered_installer(base, '  if [[ -L "$READER_NAME" || -e "$READER_NAME" ]]; then echo present; return 0; fi\n', "")
    override = altered_installer(base, "    *) refuse_installation installer.reader-name.indeterminate ;;", "    *) ;;")
    for script, passes in ((INSTALLER, True), (refuse_all, False)):
        fixture = Legacy(base, maker, None)
        assert fixture.install().returncode == 0
        raw, proof = fixture.provision(real), fixture.evidence()[0].stat()
        fixture.objects = [fixture.record]

        def again():
            fixture.home.chmod(0o300)
            result = fixture.install(script=script)
            return result, stat.S_IMODE(fixture.home.stat().st_mode), fixture.home.chmod(0o700)

        (result, mode, _), events = recorded(fixture.home, fixture.objects, again)
        assert (result.returncode == 0 and mode == 0o700) == passes and events in ([], None), result.stderr
        assert fixture.record.read_bytes() == raw and fixture.evidence()[0].stat().st_ino == proof.st_ino
        fixture.record.unlink()
        fixture.objects = []
        fixture.refused(INDETERMINATE, 0o300)
    fixture.home.chmod(0o300)
    try:
        assert fixture.install(script=override).returncode == 0, "evidence over an undetermined result must break the refusal"
    finally:
        fixture.home.chmod(0o700)


def test_evidence_rules(base: Path, maker) -> None:
    """Trials 6 and 7: only exact evidence of this directory counts, and only a complete run writes it."""
    other = Legacy(base, maker, None)
    assert other.install().returncode == 0
    foreign = other.evidence()[0]

    def named(fixture: Legacy) -> Path:
        st = fixture.home.stat()
        return fixture.home / f"profile-reader.v1.published.{st.st_dev}.{st.st_ino}"

    def bad(path: Path, kind: str) -> None:
        aside = path.parent.parent / "aside"
        aside.write_bytes(b"")
        aside.chmod(0o644)
        if kind == "linked":
            path.symlink_to(aside)
        elif kind == "twin":
            os.link(aside, path)
        else:
            path.write_bytes(b"x" if kind == "nonempty" else b"")
            path.chmod(0o600 if kind == "mode" else 0o644)

    fixture = Legacy(base, maker)
    shutil.copy2(foreign, fixture.home / foreign.name)
    fixture.refused(OCCUPIED, watched=(fixture.home / foreign.name,))
    for kind in ("nonempty", "linked", "twin", "mode"):
        for entry, code in (("marker", OCCUPIED), (None, "installer.reader-name.evidence")):
            fixture = Legacy(base, maker, entry)
            bad(named(fixture), kind)
            fixture.refused(code, watched=(named(fixture),))
    fail = 'install_localized_skill "$PRIVATE_DIR/claude" "$SKILL_DST_CLAUDE"\n'
    failing = altered_installer(base, fail, "false\n")
    early = altered_installer(base, fail, "publish_evidence\nfalse\n")
    for script, written in ((failing, 0), (early, 1)):
        fixture = Legacy(base, maker, None)
        result = fixture.install(script=script)
        assert result.returncode and not result.stdout and len(fixture.evidence()) == written, "evidence must follow all three skills"
    nameless = altered_installer(base, 'evidence_state "profile-reader.v1.published.${CHECKED_ROOT_ID/:/.}"',
                                 'evidence_state "$(cd -P -- "$HANDFEST_HOME" && echo profile-reader.v1.published.*)"')
    fixture = Legacy(base, maker)
    shutil.copy2(foreign, fixture.home / foreign.name)
    assert fixture.install(script=nameless).returncode == 0, "evidence without its directory identity must break the foreign trial"
    trusting = altered_installer(base, "  echo other\n}", "  echo valid\n}")
    fixture = Legacy(base, maker)
    bad(named(fixture), "nonempty")
    assert OCCUPIED.encode() not in fixture.install(script=trusting).stderr, "unchecked metadata must break the evidence trial"


def test_routed_homes(base: Path, maker) -> None:
    """Trial 9: a missing home that mkdir -p would route elsewhere stays undecided and uncreated."""
    fixture = Legacy(base, maker)
    parent, legacy = fixture.base, fixture.home.name
    (parent / "dangling").symlink_to(parent / "nowhere")
    routes = [f"{legacy}/missing/..", f"missing/../{legacy}", "dangling/home"]
    for route in routes:
        for form in (str(parent / route), route):
            fixture.refused(INDETERMINATE, selection=form, cwd=parent)
            fixture.refused(INDETERMINATE, env={"HANDFEST_HOME": form}, cwd=parent)
            assert not (fixture.home / "missing").exists() and not (parent / "missing").exists()
    unruled = altered_installer(base, "      [[ \"$part\" != .. ]] || return 1\n", "      :\n")
    source_rule = ' && "${last##*/}" != ..'
    text = unruled.read_text(encoding="utf-8")
    assert text.count(source_rule) == 1, "the same rule guards the source separation walk"
    unruled.write_text(text.replace(source_rule, ""), encoding="utf-8")
    assert fixture.install(selection=str(parent / routes[0]), script=unruled).returncode == 0
    result, events = fixture.lookup(fixture.objects)
    assert result.stderr == b"reader.confirmation.invalid\n" and (events is None or "access" in events), "the rule must stop this read"
    (parent / "real" / "deep").mkdir(parents=True)
    (parent / "ancestor").symlink_to(parent / "real" / "deep")
    for selection, made in (("a/b/c/", "a/b/c"), ("ancestor/../fresh", "real/fresh")):
        assert fixture.install(selection=str(parent / selection)).returncode == 0 and (parent / made / "policy-map.json").is_file()


def test_setup_locations(base: Path, maker, real: str) -> None:
    """Trial 8: every route to the reserved record refuses as an agent and as a signer file."""
    fixture = Legacy(base, maker, None)
    assert fixture.install().returncode == 0
    fixture.provision(real)
    home, record, side = fixture.home, fixture.record, fixture.base / "side"
    side.mkdir()
    (side / "to record").symlink_to(record)
    (side / "chain").symlink_to(side / "to record")
    (side / "into home").symlink_to(home / "mandates")
    os.link(record, side / "twin")
    (side / "own.key").write_bytes(MARKER)
    (side / RESERVED).write_bytes(MARKER)
    (home / "sibling.key").write_bytes(MARKER)
    skill = skill_paths(str(fixture.user))["agy"].read_text(encoding="utf-8")
    routes = [record, side / "to record", side / "chain", f"{side}/into home/../{RESERVED}", f"{home}/./{RESERVED}", side / "twin",
              home / RESERVED.upper(), f"{home}/{RESERVED}/key"]
    use = 'handfest_check_location "$1" "$2" && printf "init operand %s" "$2"'

    def offer(route: object, state: str = "existing", script: str = use, change: tuple[str, str] = ("", "")):
        body = reader_script(skill).replace(*change, 1) + script
        return recorded(home, [record], lambda: subprocess.run(["bash", "-c", body, "_", state, str(route)], stdin=subprocess.DEVNULL, capture_output=True, timeout=30))

    os.unlink(side / "twin")
    for route in routes:
        os.path.lexists(side / "twin") or os.link(record, side / "twin")
        for state in ("existing", "new"):
            result, events = offer(route, state)
            assert (result.returncode, result.stdout, result.stderr) == (1, b"", b"setup.reader-name.reserved\n"), (route, state, result)
            assert events in ([], None), (route, events)
        for kind in ("agent", "principal", "ssh", "new"):
            result, events = offer(route, kind, 'handfest_anchor_file "$1" "$2" && printf "init operand %s" "$handfest_file"')
            assert result.returncode == 1 and not result.stdout and events in ([], None), (route, kind, result)
    (side / "twin").unlink()
    for allowed in (side / "own.key", side / RESERVED, home / "sibling.key"):
        assert offer(allowed)[0].stdout == os.fsencode(f"init operand {allowed}")
    assert offer(side / "fresh.key", "new")[0].returncode == 0 and offer(side / "fresh.key")[0].returncode == 1
    assert offer(side / "no" / "fresh.key", "new")[0].returncode == 1
    unchecked = ("                walk_location(home, path, mode == \"new\")\n", "                pass\n")
    assert offer(record, change=unchecked)[0].stdout.startswith(b"init operand"), "removing the check must break the operand assertion"


def test_reservation(handfest_bin: str, legacy_tree: Path | None) -> None:
    """SC-010 on a constructed home in every run, and on the historical installer's home when it is given."""
    makers = {"constructed": constructed_legacy}
    if legacy_tree is None:
        not_run("SC-010 trials 2 to 9 on a home of the historical installer", "no historical tree was given on the command line")
    else:
        def historical(user: Path, home: Path) -> None:
            user.mkdir(parents=True, exist_ok=True)
            assert run_installer(str(user), ["--handfest-home", str(home)], installer_path=legacy_tree / "plugins" / "install.sh").returncode == 0
        makers["historical"] = historical
    with tempfile.TemporaryDirectory() as td, ThreadPoolExecutor(max_workers=4) as pool:
        base, jobs, shapes = Path(td), [], []
        for name, maker in makers.items():
            fixture = Legacy(base, maker, None)
            shapes.append({(root, path): (mode, value == "DIR") for root in ("user", "legacy home") for path, (mode, value) in snapshot_tree(fixture.base / root).items()})
            jobs += [pool.submit(test_occupied_name, base, maker, handfest_bin), pool.submit(test_evidence_rules, base, maker),
                     pool.submit(test_routed_homes, base, maker), pool.submit(test_setup_locations, base, maker, handfest_bin)]
        assert all(shape == shapes[0] for shape in shapes), "the constructed home drifted from the historical one"
        for job in jobs:
            job.result()
    if RECORDING:
        ok(f"SC-010 reserved record trials 2 to 9 on {' and '.join(makers)} homes, {len(EVENTS_SEEN)} recorded windows")
    else:
        not_run("SC-010 open and read observations, with the failing control of trial 4", "this platform has no inotify")


REVIEWED_AGENT = "ed25519:" + "22" * 32


def proxy_vector(root: Path, chain: str = "root.signed.json", policy: str = "policy-map.json", tail: tuple[str, ...] = ("@modelcontextprotocol/server-github",)) -> list[str]:
    return ["handfest-mcp", "--chain", f"{root}/mandates/{chain}", "--ledger", f"{root}/state/handfest-ledger.sqlite", "--actor-key", REVIEWED_AGENT,
            "--policy-map", f"{root}/{policy}", "--", "npx", "-y", *tail]


def check_qoder_slots(guide: str) -> None:
    """The five published Qoder slots fill one exact proxy vector, and each decoy changes it."""
    qoder, = [json.loads(text) for text in re.findall(r"```json\n(.*?)^```$", guide, re.M | re.S) if "staging-fs-handfest" in text]
    entry, slots = qoder["mcpServers"]["staging-fs-handfest"], dict(re.findall(r'^- `"(<SELECTED_[A-Z_]+>)"` -> `"([^"]+)"`', guide, re.M))
    values = {"$mandates_dir": "/h/mandates", "$ledger_path": "/h/state/handfest-ledger.sqlite", "$agent_key_id": REVIEWED_AGENT, "$handfest_home": "/h", "$handfest_staging": "/srv/shared"}
    filled = [entry["command"], *(re.sub(r"\$\w+", lambda name: values[name[0]], slots.get(word, word)) for word in entry["args"])]
    assert "env" not in entry and filled == proxy_vector(Path("/h"), "live-fs.signed.json", "staging-fs-policy-map.json", ("@modelcontextprotocol/server-filesystem", "/srv/shared"))
    for place in range(len(slots)):
        name = list(slots)[place]
        assert [entry["command"], *(re.sub(r"\$\w+", lambda word: values[word[0]], {**slots, name: "/decoy"}.get(word, word)) for word in entry["args"])] != filled


def check_topologies_and_sources(guide: str, texts: dict[Path, str]) -> None:
    """Each topology names its procedure, and each consumer its own template."""
    for section, needs in (("### 6.1", "shared-procedure"), ("### 6.2", "background-service"), ("#### Mode 3a", "background-service"),
                           ("#### Mode 3b", "handfest_import_public"), ("### 6.4", "shared-procedure")):
        part = guide.split(section + " ", 1)[1].split("\n###", 1)[0].split("\n---", 1)[0]
        assert needs in part, section
    for consumer, name in (("agy", "agy-mcp.json"), ("claude", "claude-mcp.json"), ("settings hook", "claude-settings.json"), ("codex", "codex-config.toml"), ("dsh", "dsh-mcp.json")):
        assert f"handfest_check_sources {consumer}" in guide and f'"$handfest_home/templates/{name}"' in guide, consumer
    for path, tool in ((CODEX_README, "codex"), (DSH_README, "dsh")):
        assert texts[path].count("expected_proxy=(") == 1 and f"handfest_check_sources {tool} &&\n" in texts[path] and "Replace the **entire**" in texts[path]


def test_published_texts() -> None:
    """The guides name one procedure, all six consumers and no superseded instruction."""
    guide = QUICKSTART_DOC.read_text(encoding="utf-8")
    texts = {path: path.read_text(encoding="utf-8") for path in (QUICKSTART_DOC, PLUGINS_README, CODEX_README, DSH_README, AGY_SKILL_SRC, CLAUDE_SKILL_SRC)}
    for path, text in texts.items():
        assert "--effective now" not in text and "handfest_load_public audit" not in text and "$pending_output" not in text and "/home/you/" not in text, path
        assert "profile-reader.v1.confirmed" in text and ("handfest_revoke" in text or path == PLUGINS_README), path
    later = guide[guide.index("## 3. Start"):]
    assert not re.search(r"^\s*\./plugins/install\.sh\s*$", later, re.M), "no bare reinstall after setup"
    drafts = re.findall(r"^handfest_draft \S+\.hf \S+\.json <<HANDFEST_DRAFT(?: &&)?\n(HANDFEST v1\n.*?)^HANDFEST_DRAFT$", guide, re.M | re.S)
    assert len(drafts) == 5
    for body in drafts:
        assert all(body.count(name) == 1 for name in ("$principal_name_q", "$principal_key_id", "$agent_name_q", "$agent_key_id")) and "`" not in body and "$(" not in body
    check_qoder_slots(guide)
    check_topologies_and_sources(guide, texts)
    ok("SC-003 published guides: one procedure, five drafts, five Qoder slots, every topology and each consumer source")


def run_operator_proofs(handfest_bin: str) -> None:
    """Run the operator module in its own isolated Python. A missing or failing module fails this proof."""
    module = Path(__file__).resolve().with_name("test-operator-handoffs.py")
    done = subprocess.run([sys.executable, "-I", str(module)], env={**os.environ, "HANDFEST_BIN": handfest_bin})
    if done.returncode:
        raise RuntimeError(f"operator handoff proofs failed with status {done.returncode}")


def test_escaping_controls(base: Path) -> None:
    """A removed, doubled or partial escape loses exactly the decoded path that depends on it."""
    chosen = str(base / "esc \x0c1 \u009b4 \\u000c ü")
    control, c1 = 'fmt+="\\\\\\\\u00${hh}"', "b2 >= 0x80 && b2 <= 0x9F"

    def decoded(script: Path) -> tuple[bool, bool]:
        user = Path(tempfile.mkdtemp(prefix="esc-", dir=base))
        done = run_installer(str(user), ["--handfest-home", chosen], installer_path=script)
        assert done.returncode == 0, done.stderr
        found = []
        for read in (lambda: {decode_templates(chosen)[name]["chain"] for name in ("agy-mcp.json", "codex-config.toml")} == {f"{chosen}/mandates/root.signed.json"},
                     lambda: assert_no_raw_terminal_controls(done.stdout.decode(), "handoff") is None and extract_rendered_assignments(done.stdout.decode())[0] == chosen):
            try:
                found.append(read())
            except (AssertionError, ValueError):
                found.append(False)
        return found[0], found[1]

    assert decoded(INSTALLER) == (True, True)
    for old, new, expected in ((control, 'fmt+="\\\\x${hh}"', (False, True)), (control, control.replace("u00", "\\\\\\\\u00"), (False, True)), (c1, "0", (True, False)),
                               ('fmt+="\\x27\\x24\\x27\\\\\\\\xc2\\\\\\\\x${hh2}', 'fmt+="\\xc2\\x27\\x24\\x27\\\\\\\\x${hh2}', (True, False))):
        assert decoded(altered_installer(base, old, new)) == expected, (old, new)
    assert decoded(INSTALLER) == (True, True)
    ok("SC-001 removed, doubled and partial escapes each lose the path that depends on them")


def test_guard_controls(base: Path, real: str) -> None:
    """All four copies hold in both shells, and each removed access guard loses only its own refusal."""
    user, home, repo = base / "guard user", base / "guard home", base / "repo"
    for path in (user, repo / ".git"):
        path.mkdir(parents=True)
    texts = {place: four_copies(user, run_installer(str(user), ["--handfest-home", str(place)]).stdout) for place in (repo / "inside", home)}
    assert decode_templates(str(repo / "inside"))["agy-mcp.json"]["chain"] == f"{repo}/inside/mandates/root.signed.json", "an in-tree home is still localized"
    ledger, state = home / "state" / "handfest-ledger.sqlite", home / "state"
    for place in texts:
        assert run_provision_block(texts[place][0], real, capture_bin_id(real), str(base)).returncode == 0

    def setup(text: str, strict: bool = True) -> tuple[bytes, bytes]:
        done = invoke(text, 'handfest_prepare_init && printf %s "$handfest_init_dir"', base, strict=strict)
        return done.stdout, done.stderr

    for number, strict in ((number, strict) for number in range(4) for strict in (False, True)):
        assert setup(texts[repo / "inside"][number], strict) == (b"", b"setup.worktree.refused\n")
        assert setup(texts[home][number], strict) == (os.fsencode(home), b"")
        (state / ".git").symlink_to("/nonexistent")
        assert setup(texts[home][number], strict) == (b"", b"setup.worktree.refused\n")
        (state / ".git").unlink()

    def without(*removed: tuple[str, str], call: str = "handfest_load_writable") -> str:
        text = reader_script(texts[home][0])
        for old, new in removed:
            assert text.count(old) == 1, old
            text = text.replace(old, new)
        done = subprocess.run(["bash", "-c", text + call], cwd=base, stdin=subprocess.DEVNULL, capture_output=True)
        assert (done.returncode == 0) == (not done.stderr), done
        return done.stderr.decode().strip()

    create_initialized_ledger(base / "peer ledger")
    os.link(base / "peer ledger", ledger)
    assert without(call="handfest_prepare_init") == "reader.audit.failed" and without((" and st.st_nlink == 1", ""), call="handfest_prepare_init") == ""
    ledger.unlink()
    create_initialized_ledger(ledger)
    write_profile(str(home), make_profile(str(home)))
    folder_guard = ('            access(home.join("state"), os.W_OK | os.X_OK)\n            access(path', "            access(path")
    file_guard = (("access(path, os.R_OK | os.W_OK)", "access(path, os.R_OK)"), ("LEDGER, os.O_RDWR | SAFE", "LEDGER, os.O_RDONLY | SAFE"))
    if os.geteuid() == 0:
        not_run("SC-003 removed access guards", "the effective user is root, so modes restrict nothing")
    for path, mode, own, other in ((ledger, 0o444, file_guard, (folder_guard,)), (state, 0o500, (folder_guard,), file_guard)) if os.geteuid() else ():
        usual = stat.S_IMODE(path.stat().st_mode)
        path.chmod(mode)
        assert (without(), without(*other), without(*own)) == ("reader.access.denied", "reader.access.denied", ""), path.name
        path.chmod(usual)
    assert without() == ""
    ok("SC-002 four copies in both shells refuse Git trees, and removed link or access guards lose their own refusal")


def main() -> int:
    legacy_tree = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
    handfest_bin = locate_handfest_bin()
    print(f"Using handfest binary: {handfest_bin}")
    tasks = [
        test_published_texts, test_distribution_and_parent_guards, lambda: test_published_handoff(handfest_bin),
        lambda: test_t006_selection_escaping_and_provisioning(handfest_bin),
        lambda: test_t007_legacy_bootstrap_worktree_and_pty(handfest_bin, legacy_tree),
        test_t008_compatibility_modes_and_refusals,
        lambda: test_t009_profile_validation_transfer_hints_and_revocation(handfest_bin),
        lambda: test_t009_t010_deep_controls(handfest_bin),
        test_installer_inputs, test_installer_races, lambda: test_reservation(handfest_bin, legacy_tree),
    ]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for future in [pool.submit(task) for task in tasks]:
            future.result()
    run_operator_proofs(handfest_bin)
    print(f"\nALL {PASS_COUNT} INSTALLED-GUIDANCE TESTS PASSED. {len(NOT_RUN)} NOT RUN.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

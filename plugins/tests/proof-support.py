"""Installer and reader fixtures shared by the HF-904 proof modules, with the passed and not-run counters."""

from __future__ import annotations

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
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True  # the checkout stays clean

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
    return b"".join(bytes.fromhex(word[2:-1].replace("\\x", "")) if word[0] == "$" else word.strip("'\\").encode() or b"'" * (word == "\\'")
                    for word in words).decode("utf-8")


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
    return {tool: Path(fake_home, folder, "skills/handfest/SKILL.md") for tool,
            folder in (("agy", ".gemini/config"), ("claude", ".claude"), ("codex", ".codex"))}


def proxy_operands(entry: dict[str, object]) -> dict[str, object]:
    """Read the operands of one template. Only a template of an older installation has no trust policy, so its field is then missing."""
    args = entry["args"]
    flags = {"chain": "--chain", "ledger": "--ledger", "actor": "--actor-key", "policy": "--policy-map", "trust": "--trust-policy"}
    return {"command": entry["command"], "args": args, **{name: args[args.index(flag) + 1] for name, flag in flags.items() if name != "trust" or flag in args}}


def decode_templates(hf_home: str) -> dict[str, object]:
    texts = {path.name: path.read_text(encoding="utf-8") for path in (Path(hf_home) / "templates").iterdir()}
    res: dict[str, object] = {name: proxy_operands(json.loads(texts[name])["mcpServers"]["github-handfest"])
                              for name in ("agy-mcp.json", "claude-mcp.json", "dsh-mcp.json")}
    res["codex-config.toml"] = proxy_operands(tomllib.loads(texts["codex-config.toml"])["mcp_servers"]["github_handfest"])
    group = json.loads(texts["claude-settings.json"])["hooks"]["PreToolUse"][0]
    res["claude-settings.json"] = {"matcher": group["matcher"], "hook_argv": shlex.split(group["hooks"][0]["command"])}
    svc = texts["handfest-approver.service"]
    m = re.search(r'^ExecStart=%h/\.local/bin/handfest-approver --socket "((?:[^"\\]|\\.)+)" --key "((?:[^"\\]|\\.)+)" --prompt auto$', svc, re.M)
    assert m, f"ExecStart not matched in systemd template:\n{svc}"
    res["handfest-approver.service"] = {"raw": svc, "socket": decode_systemd_quoted(m.group(1)), "signer": decode_systemd_quoted(m.group(2))}
    return res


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
            [sys.executable, "-I", "-c", LAUNCHER, str(program), str(slave), *self.args], start_new_session=True, pass_fds=(slave,),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=home.base,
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
    return subprocess.run(cmd, input=reader_program().encode("utf-8"), cwd=cwd, env={**os.environ, **(extra_env or {})}, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=20)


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


REVIEWED_AGENT = "ed25519:" + "22" * 32


def proxy_vector(root: Path, chain: str = "root.signed.json", policy: str = "policy-map.json",
                 tail: tuple[str, ...] = ("@modelcontextprotocol/server-github",)) -> list[str]:
    return ["handfest-mcp", "--chain", f"{root}/mandates/{chain}", "--ledger", f"{root}/state/handfest-ledger.sqlite", "--actor-key", REVIEWED_AGENT,
            "--policy-map", f"{root}/{policy}", "--trust-policy", f"{root}/trust-policy.json", "--", "npx", "-y", *tail]


def run_tasks(title: str, tasks: list[Callable[[], None]]) -> int:
    """Run one module's trials with four workers and print its counts."""
    with ThreadPoolExecutor(max_workers=4) as pool:
        for future in [pool.submit(task) for task in tasks]:
            future.result()
    print(f"\nALL {PASS_COUNT} {title} TESTS PASSED. {len(NOT_RUN)} NOT RUN.")
    return 0

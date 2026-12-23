#!/usr/bin/env python3
"""HF-904 installer trials: modes, preflight, checksum, sources, missing tools, inputs and races."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("guidance", Path(__file__).resolve().with_name("proof-support.py"))
guidance = importlib.util.module_from_spec(_SPEC)
sys.modules["guidance"] = guidance
_SPEC.loader.exec_module(guidance)
AGY_SKILL_SRC, CLAUDE_SKILL_SRC, INSTALLER, ok = guidance.AGY_SKILL_SRC, guidance.CLAUDE_SKILL_SRC, guidance.INSTALLER, guidance.ok
not_run, decode_bash_safe_quoted = guidance.not_run, guidance.decode_bash_safe_quoted
assert_no_raw_terminal_controls = guidance.assert_no_raw_terminal_controls
extract_common_reader_from_installer, PROCEDURE_SLOT = guidance.extract_common_reader_from_installer, guidance.PROCEDURE_SLOT
PROCEDURE_BEGIN, PROCEDURE_END, guide_procedure = guidance.PROCEDURE_BEGIN, guidance.PROCEDURE_END, guidance.guide_procedure
extract_rendered_assignments, make_profile, write_profile = guidance.extract_rendered_assignments, guidance.make_profile, guidance.write_profile
run_installer, skill_paths, decode_templates = guidance.run_installer, guidance.skill_paths, guidance.decode_templates
snapshot_tree, copy_sources, altered_installer = guidance.snapshot_tree, guidance.copy_sources, guidance.altered_installer
four_copies = guidance.four_copies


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
                                       "policy-map.example.json", "trust-policy.example.json", "handfest-approver.service"), 0o644)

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
                           (lambda: (bad_h / sub).symlink_to("/nonexistent-dangling"), "unsafe managed directory"),
                           (lambda: (bad_h / sub).write_text("regular-file"), "unsafe managed directory")):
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
    # Every file that the installer may write or must keep is checked before the first write
    for leaf in ("policy-map.json", "profile.json", "hooks/pre-tool-use.sh", *(f"templates/{name}" for name in (
            "policy-map.example.json", "trust-policy.example.json", "agy-mcp.json", "claude-mcp.json", "claude-settings.json", "codex-config.toml",
            "dsh-mcp.json", "handfest-approver.service"))):
        linked = base / "bad-leaf" / leaf
        linked.parent.mkdir(parents=True, exist_ok=True)
        linked.symlink_to(peer_file)
        before, done = snapshot_tree(base), run_installer(str(fhome_r), args=["--handfest-home", str(base / "bad-leaf")])
        assert (done.returncode, done.stdout, done.stderr) == (1, b"", b"error: destination must not be a symbolic link\n"), (leaf, done)
        assert snapshot_tree(base) == before, leaf
        linked.unlink()
    assert snapshot_tree(peer) == snap_peer

    # Aliased skill parent trials (Claude+Codex, Agy+Codex, ancestor above absent dir)
    for case_name, setup_fn in (
        ("claude-codex", lambda h: ((h / ".claude" / "skills").mkdir(parents=True), (h / ".codex").mkdir(),
                                    (h / ".codex" / "skills").symlink_to(h / ".claude" / "skills"))),
        ("agy-codex", lambda h: ((h / ".gemini" / "config" / "skills").mkdir(parents=True), (h / ".codex").mkdir(),
                                 (h / ".codex" / "skills").symlink_to(h / ".gemini" / "config" / "skills"))),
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


TOOLS = ("basename bash cat chmod cmp cp dirname find mkdir mktemp mv od rm sed stat tr").split()


def toolbox(base: Path, *names: str) -> str:
    """Return a PATH directory that holds only the named host tools."""
    box = Path(tempfile.mkdtemp(prefix="tools-", dir=base))
    for name in names:
        found = shutil.which(name, path="/usr/bin:/bin")
        assert found, f"host tool missing: {name}"
        (box / name).symlink_to(found)
    return str(box)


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
        for tool, words, when in (("mkdir", f" -p -- {home} ", ""), ("mkdir", "/templates ", ""),
                                  ("mv", "/templates/handfest-approver.service ", " before skill publication"), ("cmp", "/.codex/", " before the handoff")):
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


def installation_trial() -> None:
    """Install from another working directory into a new place."""
    with tempfile.TemporaryDirectory() as td:
        inv_cwd = Path(td) / "invoke dir"
        inv_cwd.mkdir()
        test_installation_controls(Path(td), inv_cwd)


def main() -> int:
    return guidance.run_tasks("INSTALLER-REFUSAL", [
        test_t008_compatibility_modes_and_refusals, installation_trial, test_installer_inputs, test_installer_races,
    ])


if __name__ == "__main__":
    raise SystemExit(main())

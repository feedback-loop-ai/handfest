#!/usr/bin/env python3
"""HF-904 selection, provisioning, path transfer, published text and guard trials.

Runs the real installer into disposable homes. The optional argument is a tree with
the historical installer. Without it the legacy control reports itself as not run.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("guidance", Path(__file__).resolve().with_name("proof-support.py"))
guidance = importlib.util.module_from_spec(_SPEC)
sys.modules["guidance"] = guidance
_SPEC.loader.exec_module(guidance)
AGY_SKILL_SRC, CLAUDE_SKILL_SRC, CODEX_README = guidance.AGY_SKILL_SRC, guidance.CLAUDE_SKILL_SRC, guidance.CODEX_README
DSH_README, INSTALLER, PLUGINS_README, QUICKSTART_DOC = guidance.DSH_README, guidance.INSTALLER, guidance.PLUGINS_README, guidance.QUICKSTART_DOC
ok, not_run, locate_handfest_bin, capture_bin_id = guidance.ok, guidance.not_run, guidance.locate_handfest_bin, guidance.capture_bin_id
create_initialized_ledger, assert_no_raw_terminal_controls = guidance.create_initialized_ledger, guidance.assert_no_raw_terminal_controls
extract_common_reader_from_installer, PROCEDURE_SLOT = guidance.extract_common_reader_from_installer, guidance.PROCEDURE_SLOT
guide_procedure, extract_rendered_assignments, make_profile = guidance.guide_procedure, guidance.extract_rendered_assignments, guidance.make_profile
write_profile, run_installer, skill_paths = guidance.write_profile, guidance.run_installer, guidance.skill_paths
decode_templates, snapshot_tree, reader_script, invoke = guidance.decode_templates, guidance.snapshot_tree, guidance.reader_script, guidance.invoke
run_extracted_skill_lookup, run_provision_block = guidance.run_extracted_skill_lookup, guidance.run_provision_block
run_bootstrap_check_block, terminal_invocation = guidance.run_bootstrap_check_block, guidance.terminal_invocation
reader_program, copy_sources, altered_installer = guidance.reader_program, guidance.copy_sources, guidance.altered_installer
four_copies, REVIEWED_AGENT, proxy_vector = guidance.four_copies, guidance.REVIEWED_AGENT, guidance.proxy_vector


def cli_absolutize_lexical(path_str: str, cwd: str) -> str:
    """Mirror crates/handfest-cli/src/init.rs::absolutize_lexical_path."""
    return "/" + os.path.normpath(os.path.join(cwd, path_str)).lstrip("/")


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
            ("rel-flag-overrides-env", ["--handfest-home", "flag wins 'q' \"dq\" \\u000c &|$`% данни 朱"],
             {"HANDFEST_HOME": str(base / "ignored env home")}, str(inv_cwd / "flag wins 'q' \"dq\" \\u000c &|$`% данни 朱")),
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
                assert t[name]["trust"] == f"{expected}/trust-policy.json" and not Path(expected, "trust-policy.json").exists()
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

        test_escaping_controls(base)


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

        test_path_transfer(base, skill_paths(str(fhome))["agy"].read_text(encoding="utf-8"))
        test_guard_controls(base, handfest_bin)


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
            assert (result.returncode, result.stdout, result.stderr) == (1, b"",
                b"error: HOME must be valid UTF-8\n" if b"\xff" in bad else b"error: invalid HOME\n"), bad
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
        ok("SC-001 literal reader integrity in all four copies, strict shell, cleanup and four live lookups")


def check_qoder_slots(guide: str) -> None:
    """The six published Qoder slots fill one exact proxy vector, and each decoy changes it."""
    qoder, = [json.loads(text) for text in re.findall(r"```json\n(.*?)^```$", guide, re.M | re.S) if "staging-fs-handfest" in text]
    entry, slots = qoder["mcpServers"]["staging-fs-handfest"], dict(re.findall(r'^- `"(<SELECTED_[A-Z_]+>)"` -> `"([^"]+)"`', guide, re.M))
    values = {"$mandates_dir": "/h/mandates", "$ledger_path": "/h/state/handfest-ledger.sqlite", "$agent_key_id": REVIEWED_AGENT, "$handfest_home": "/h",
              "$handfest_staging": "/srv/shared"}
    filled = [entry["command"], *(re.sub(r"\$\w+", lambda name: values[name[0]], slots.get(word, word)) for word in entry["args"])]
    assert "env" not in entry and filled == proxy_vector(Path("/h"), "live-fs.signed.json", "staging-fs-policy-map.json",
                                                         ("@modelcontextprotocol/server-filesystem", "/srv/shared"))
    for place in range(len(slots)):
        name = list(slots)[place]
        assert [entry["command"], *(re.sub(r"\$\w+", lambda word: values[word[0]], {**slots, name: "/decoy"}.get(word, word))
                                    for word in entry["args"])] != filled


def check_topologies_and_sources(guide: str, texts: dict[Path, str]) -> None:
    """Each topology names its procedure, and each consumer its own template."""
    for section, needs in (("### 6.1", "shared-procedure"), ("### 6.2", "background-service"), ("#### Mode 3a", "background-service"),
                           ("#### Mode 3b", "handfest_import_public"), ("### 6.4", "shared-procedure")):
        part = guide.split(section + " ", 1)[1].split("\n###", 1)[0].split("\n---", 1)[0]
        assert needs in part, section
    for consumer, name in (("agy", "agy-mcp.json"), ("claude", "claude-mcp.json"), ("settings hook", "claude-settings.json"), ("codex", "codex-config.toml"),
                           ("dsh", "dsh-mcp.json")):
        assert f"handfest_check_sources {consumer}" in guide and f'"$handfest_home/templates/{name}"' in guide, consumer
    for path, tool in ((CODEX_README, "codex"), (DSH_README, "dsh")):
        assert texts[path].count("expected_proxy=(") == 1 and f"handfest_check_sources {tool} &&\n" in texts[path] and "Replace the **entire**" in texts[path]


def test_command_sequences() -> None:
    """A failed step ends each build or verification block with its own status, and no later command starts."""
    with tempfile.TemporaryDirectory() as td:
        base, log = Path(td), Path(td) / "log"
        bash = shutil.which("bash")
        for name in ("bin/cargo", "bin/mkdir", "bin/install", "bin/python3", "plugins/tests/test-hooks.sh", "scripts/test-packaging.sh",
                     "scripts/bootstrap-bench.sh"):
            stand_in = base / name
            stand_in.parent.mkdir(parents=True, exist_ok=True)
            stand_in.write_text(f'#!{bash}\necho "$0 $*" >>"$LOG"\nstarted=0\nwhile read -r _; do started=$((started + 1)); done <"$LOG"\n(( started != FAILING )) || exit 7\n', encoding="utf-8")
            stand_in.chmod(0o755)
        for path, start, steps in ((QUICKSTART_DOC, "cargo install ", 5), (QUICKSTART_DOC, "cargo build ", 3),
                                   (PLUGINS_README, "./plugins/tests/test-hooks.sh", 10),
                                   (guidance.REPO_ROOT / "packaging" / "README.md", "./scripts/test-packaging.sh", 2)):
            block, = [text for text in re.findall(r"^ *```bash\n(.*?)^ *```$", path.read_text(encoding="utf-8"), re.M | re.S)
                      if re.match(rf"(?:#.*\n)*\s*{re.escape(start)}", text)]
            for failing in range(steps + 1):
                log.write_bytes(b"")
                done = subprocess.run([bash, "-c", block], cwd=base, env={"PATH": str(base / "bin"), "HOME": td, "LOG": str(log), "FAILING": str(failing)},
                                      capture_output=True, timeout=20)
                started = len(log.read_text(encoding="utf-8").splitlines())
                assert (done.returncode, started, done.stderr) == ((7, failing, b"") if failing else (0, steps, b"")), (path.name, start, failing)
    ok("Published blocks: a failed step ends each build and verification block, and no later command starts")


def check_presence_advice(guide: str) -> None:
    """The guide offers user_presence for exactly the schemes that the trust policy reference says can meet it."""
    table = (guidance.REPO_ROOT / "docs" / "reference" / "trust-policy.md").read_text(encoding="utf-8")
    schemes, row = re.search(r"^\| Requirement \|(.*)\|$", table, re.M)[1], re.search(r"^\| `user_presence` \|(.*\*\*.*)\|$", table, re.M)[1]
    able = {name for cell, answer in zip(schemes.split("|"), row.split("|"), strict=True) if "yes" in answer for name in re.findall(r"`([^`]+)`", cell)}
    offered, = re.findall(r"If your key ID starts with (.*?), you can also require `\{ \"evidence\": \"user_presence\"", guide)
    assert able and set(re.findall(r"`([^`]+)`", offered)) == able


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
        assert all(body.count(name) == 1 for name in ("$principal_name_q", "$principal_key_id", "$agent_name_q",
                                                      "$agent_key_id")) and "`" not in body and "$(" not in body
    check_qoder_slots(guide)
    check_topologies_and_sources(guide, texts)
    check_presence_advice(guide)
    ok("SC-003 published guides: one procedure, five drafts, five Qoder slots, every topology and each consumer source")


def test_escaping_controls(base: Path) -> None:
    """A removed, doubled or partial escape loses exactly the decoded path that depends on it."""
    chosen = str(base / "esc \x0c1 \u009b4 \\u000c ü")
    control, c1 = 'fmt+="\\\\\\\\u00${hh}"', "b2 >= 0x80 && b2 <= 0x9F"

    def decoded(script: Path) -> tuple[bool, bool]:
        user = Path(tempfile.mkdtemp(prefix="esc-", dir=base))
        done = run_installer(str(user), ["--handfest-home", chosen], installer_path=script)
        assert done.returncode == 0, done.stderr
        found = []
        for read in (lambda: {decode_templates(chosen)[name]["chain"]
                              for name in ("agy-mcp.json", "codex-config.toml")} == {f"{chosen}/mandates/root.signed.json"},
                     lambda: assert_no_raw_terminal_controls(done.stdout.decode(), "handoff") is None
                     and extract_rendered_assignments(done.stdout.decode())[0] == chosen):
            try:
                found.append(read())
            except (AssertionError, ValueError):
                found.append(False)
        return found[0], found[1]

    assert decoded(INSTALLER) == (True, True)
    for old, new, expected in ((control, 'fmt+="\\\\x${hh}"', (False, True)), (control, control.replace("u00", "\\\\\\\\u00"), (False, True)),
                               (c1, "0", (True, False)),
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
    return guidance.run_tasks("INSTALLED-GUIDANCE", [
        test_published_texts, test_command_sequences, test_distribution_and_parent_guards, lambda: test_published_handoff(handfest_bin),
        lambda: test_t006_selection_escaping_and_provisioning(handfest_bin),
        lambda: test_t007_legacy_bootstrap_worktree_and_pty(handfest_bin, legacy_tree),
    ])


if __name__ == "__main__":
    raise SystemExit(main())

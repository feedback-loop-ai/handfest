#!/usr/bin/env python3
"""HF-904 trials of the installed reader: validation, transport, confirmation record and bootstrap reuse."""

from __future__ import annotations

import importlib.util
import json
import os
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
AGY_SKILL_SRC, CLAUDE_SKILL_SRC, CODEX_README = guidance.AGY_SKILL_SRC, guidance.CLAUDE_SKILL_SRC, guidance.CODEX_README
DSH_README, PLUGINS_README, QUICKSTART_DOC = guidance.DSH_README, guidance.PLUGINS_README, guidance.QUICKSTART_DOC
FORBIDDEN_DISPLAY_CHARS, ok, capture_bin_id = guidance.FORBIDDEN_DISPLAY_CHARS, guidance.ok, guidance.capture_bin_id
create_initialized_ledger, extract_rendered_assignments = guidance.create_initialized_ledger, guidance.extract_rendered_assignments
make_profile, write_profile, run_installer, skill_paths = guidance.make_profile, guidance.write_profile, guidance.run_installer, guidance.skill_paths
reader_script, invoke, run_extracted_skill_lookup = guidance.reader_script, guidance.invoke, guidance.run_extracted_skill_lookup
run_provision_block, run_bootstrap_check_block = guidance.run_provision_block, guidance.run_bootstrap_check_block
terminal_invocation, reader_program, run_profile_py_direct = guidance.terminal_invocation, guidance.reader_program, guidance.run_profile_py_direct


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
            pf.write_text(json.dumps({**valid_prof, "signer_kind": skind, "signer_hint": "/tmp/tab\tdir/k\t.pub", "agent_key_id": "_id-1:v:a"}),
                          encoding="utf-8")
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
        r_no_iso = subprocess.run([sys.executable, "-", ppath, handfest_bin, root_id, bin_id, "ordinary"], input=reader_program().encode(), cwd=poison_dir,
                                  capture_output=True, timeout=20)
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
    """Deep contract controls: parser-probe recorder & /./ resolution, bare-dash/tab/double-slash parent, \
writer/publisher, 2A exclusive link, merges, loaded unit, placement."""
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
        assert bool(terminal_invocation(sk_txt, reuse)[0]) == (sel_agent.is_symlink()
                                                               or sel_agent.stat().st_nlink > 1), "a linked agent file is never reused, even when confirmed"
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


def test_invalid_profile_encodings(bin_id, handfest_bin, later, pf, ppath, root_id, valid_prof) -> None:
    text = json.dumps(valid_prof)
    bad_raws = [("non-object", '["not", "an", "object"]'), ("missing-field", json.dumps({k: v for k, v in valid_prof.items() if k != "signer_hint"}))]
    bad_raws += [(f"dup-{line}", f"{text[:-1]}, {line}}}") for line in ('"agent_key_id": "ed25519:99"', '"agent\\u005fkey_id": "ed25519:99"',
                                                                        '"schema": "handfest.profile/v1"')]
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


def confirmation_trial(handfest_bin: str) -> None:
    """Bind the confirmation record in a new directory."""
    with tempfile.TemporaryDirectory() as td:
        later_cwd = Path(td) / "later dir"
        later_cwd.mkdir()
        test_confirmation_record_binding(Path(td), handfest_bin, later_cwd)


def bootstrap_trial(handfest_bin: str) -> None:
    """Install through a parent component behind a link, provision once and run the bootstrap checks."""
    bin_id = capture_bin_id(handfest_bin)
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        fhome, later_cwd, real_target = base / "home", base / "later", base / "real_tree" / "selected_home"
        for folder in (fhome, later_cwd, real_target, base / "real_tree" / "deep", base / "lex_tree"):
            folder.mkdir(parents=True)
        (base / "lex_tree" / "link").symlink_to(base / "real_tree" / "deep")
        assert run_installer(str(fhome), args=["--handfest-home", str(base / "lex_tree" / "link" / ".." / "selected_home")]).returncode == 0
        assert run_provision_block(skill_paths(str(fhome))["agy"].read_text(encoding="utf-8"), handfest_bin, bin_id, str(later_cwd)).returncode == 0
        test_bootstrap_reuse(base, bin_id, fhome, handfest_bin, later_cwd, real_target)


def system_trial(handfest_bin: str) -> None:
    """Provision one ordinary installation and inspect the reader's file access."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        home, selected = base / "test home", base / "chosen 'directory'"
        home.mkdir()
        assert run_installer(str(home), args=["--handfest-home", str(selected)]).returncode == 0
        skill = skill_paths(str(home))["agy"].read_text(encoding="utf-8")
        assert run_provision_block(skill, handfest_bin, capture_bin_id(handfest_bin), str(base)).returncode == 0
        create_initialized_ledger(selected / "state" / "handfest-ledger.sqlite")
        write_profile(str(selected), make_profile(str(selected)))
        test_reader_os_checks(skill, selected, base)


def main() -> int:
    handfest_bin = guidance.locate_handfest_bin()
    return guidance.run_tasks("INSTALLED-READER", [
        lambda: test_t009_profile_validation_transfer_hints_and_revocation(handfest_bin),
        lambda: test_t009_t010_deep_controls(handfest_bin),
        lambda: confirmation_trial(handfest_bin),
        lambda: bootstrap_trial(handfest_bin),
        lambda: system_trial(handfest_bin),
    ])


if __name__ == "__main__":
    raise SystemExit(main())

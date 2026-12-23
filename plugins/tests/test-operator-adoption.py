#!/usr/bin/env python3
"""HF-904 trials of saved clients, sources, hook environment, service and other home spellings."""

from __future__ import annotations

import calendar
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import tomllib
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("operator_proof", Path(__file__).resolve().with_name("proof-operator.py"))
proof = importlib.util.module_from_spec(_SPEC)
sys.modules["operator_proof"] = proof
_SPEC.loader.exec_module(proof)
ok, capture_bin_id, write_profile = proof.guidance.ok, proof.guidance.capture_bin_id, proof.guidance.write_profile
run_installer, run_provision_block, proxy_vector = proof.guidance.run_installer, proof.guidance.run_provision_block, proof.guidance.proxy_vector
AGENT, PRINCIPAL, IDS, quoted, envelope, END, START = proof.AGENT, proof.PRINCIPAL, proof.IDS, proof.quoted, proof.envelope, proof.END, proof.START
END_SECOND, START_SECOND, rule, guide_block, Bench = proof.END_SECOND, proof.START_SECOND, proof.rule, proof.guide_block, proof.Bench
ONE_HOP = proof.ONE_HOP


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
    published = ('edited=$1 before=$2 config_base=$3 config_relative=$4\nshift 4\nexpected_proxy=("$@")\n'
                 + guide_block('handfest_publish_file "$config_base" "$config_relative" replace'))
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
    bench.stops("operator.destination.changed", command, (bench.project, "old.json", "replace"), stdin=good,
                on_prompt=lambda _: (bench.project / "old.json").write_bytes(b'{"a":9}\n'))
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
                             ("openpgp", "--gpg-key", "0123456789ABCDEF!"), ("piv", "--piv-pubkey", cwd / "own.json"),
                             ("webauthn-p256", "--webauthn-p256", cwd / "own.json")):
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
        run = guide_block("handfest_check_socket &&\nhandfest_choose_signer") + guide_block("approver_command=(")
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
    shared, agent = bench.home.base / "shared ü", bench.home.keys / "agent.key.json"
    shared.mkdir()
    agent.write_text("inert\n")
    head = 'private_files=("$2" "$3")\nSTAGING_DIR=$1\nhandfest_socket=$4\nhandfest_load_public || exit 1\n'
    clock = "\nVALID_FROM=" + START + " VALID_UNTIL=" + END + " &&\n"
    filesystem = re.sub(r"^mkdir .*\n", "", guide_block("live-fs-draft.hf live-fs.signed.json <<"), flags=re.M)
    assert filesystem.count("VALID_FROM=\"$(date") == 1 and filesystem.count("&&\n") >= 6
    routes = {"live-fs": filesystem.replace("handfest_draft live-fs", clock + "handfest_draft live-fs"),
              "github": clock + guide_block("github-draft.hf github-merge.signed.json <<"),
              "claude": clock + guide_block("claude-write-draft.hf claude-write.signed.json <<")}
    names = {"live-fs": ("fs.file.read", "path", f"{shared}/*"), "github": ("git.pr.merge", "repo", "handfest-staging"),
             "claude": ("fs.file.write", "path", f"{shared}/notes.txt")}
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
        bench.stops("operator.format.refused\noperator.publication.uncertain", head + broken, operands)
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
    for path in (chains[0], policy):
        shutil.copy2(path, bench.home.base / path.name)
    for order in ((chains[1],), (chains[0], chains[1]), (bench.home.base / chains[0].name,), (chain, bench.home.base / chains[0].name)):
        bench.stops("adoption.hook.chain", direct, (settings, policy, *order))
    for wrong in (bench.home.base / policy.name, bench.root / "profile.json", f"{bench.root}/mandates/../{policy.name}"):
        bench.stops("adoption.hook.policy", direct, (settings, wrong, chain))
    assert bench.do(direct, (settings, policy)).status == 1
    trimmed = Path(f"{bench.home.adapter} ")
    shutil.copy2(bench.home.adapter, trimmed)
    (bench.root / "profile-reader.v1.confirmed").unlink()
    text = bench.home.skills["agy"].read_text(encoding="utf-8")
    assert run_provision_block(text, str(trimmed), capture_bin_id(str(trimmed)), str(bench.home.base.parent)).returncode == 0
    bench.stops("adoption.hook.executable", direct, (settings, policy, chain))


def test_hook_environment(base: Path, real: str) -> None:
    """The published hook sequence starts the client only with the complete checked environment."""
    bench = Bench(base, real)
    root, policy, trust = bench.root, bench.root / "claude-write-policy-map.json", bench.root / "trust-policy.json"
    trust.write_text("{}\n")
    policy.write_text('{"tools":{"Write":{"action":"fs.file.write","resource_kind":"path","resource_id_arg":"file_path"}}}\n')
    chain = bench.mandates / "claude-write.signed.json"
    chain.write_text("{}\n")
    settings = bench.project / "settings.json"
    document = json.loads((root / "templates" / "claude-settings.json").read_text())
    document["hooks"]["PreToolUse"][0]["matcher"] = "Write"
    settings.write_text(json.dumps(document))
    sequence = guide_block("handfest_start_client claude")
    published = 'claude_settings=$1 reviewed_write_id=$2 writable_roots=("$3") private_files=("$4")\nhandfest_load_public || exit 1\n' + sequence
    operands, one = (settings, IDS[0], bench.project, bench.home.signer), rule("verify", None, ONE_HOP)
    stale = {"HANDFEST_NOW": "2020-01-01T00:00:00Z", "HANDFEST_ALLOW_CREATE_LEDGER": "1", "HANDFEST_BIN": "/decoy/handfest", "HANDFEST_LEDGER": "/decoy",
             "HANDFEST_TRUST_POLICY": "/decoy", "HANDFEST_UNPINNED": "1", "HANDFEST_TENANT": "acme"}
    expected = {"HANDFEST_BIN": str(bench.home.adapter), "HANDFEST_ALLOW_CREATE_LEDGER": "0", "HANDFEST_POLICY_MAP": str(policy),
                "HANDFEST_TRUST_POLICY": str(trust), "HANDFEST_UNPINNED": "0", "HANDFEST_LEDGER": str(bench.ledger),
                "HANDFEST_CHAIN": str(chain), "HANDFEST_ACTOR_KEY": AGENT}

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
        done = subprocess.run([str(root / "hooks" / "pre-tool-use.sh")], input=payload, env={"PATH": "/usr/bin:/bin", **environment}, capture_output=True,
                              timeout=30)
        assert done.returncode == 0, done.stderr
        call, = bench.acted("check")
        moment, = [word.removeprefix("--now=") for word in call if word.startswith("--now=")]
        seconds = calendar.timegm(time.strptime(moment, "%Y-%m-%dT%H:%M:%SZ"))
        joined = "\n".join(call).replace("=", "\n").split("\n")
        assert f"--trust-policy={trust}" in call and "--unpinned" not in call and not any(word.startswith("--tenant") for word in call), call
        assert joined.count("--require-existing-ledger") == 1 and {AGENT, str(chain), str(bench.ledger), str(policy)} <= set(joined), call
        assert (low - 1 <= seconds <= time.time() + 1) != fixed and (moment == stale["HANDFEST_NOW"]) == fixed
    # Omitting the clock removal, or bringing the clock back, stops at the receiving environment.
    removal = "  unset HANDFEST_NOW || { _hf_refuse adoption.hook.clock; exit 1; }\n"
    for change in ("", removal + "  HANDFEST_NOW=again\n", "  readonly HANDFEST_NOW\n" + removal):
        bench.do(published, operands, rules=(one,), extra=stale, changes=((removal, change),))
        assert not started(), "a surviving clock must stop the start"
    # The same for a tenant, which would turn the single-tenant policy into a refusal of every call.
    removal = "  unset HANDFEST_TENANT && ["
    for change in ("  HANDFEST_TENANT=again && [", "  readonly HANDFEST_TENANT\n" + removal):
        found = bench.do(published, operands, rules=(one,), extra=stale, changes=((removal, change),))
        assert "adoption.hook.tenant" in found.refusal.split("\n") and not started(), found.refusal
    failures = [("adoption.hook.settings", lambda: settings.write_text(json.dumps({**document, "env": {"HANDFEST_NOW": "x"}}))),
                ("adoption.hook.settings", lambda: settings.write_text(json.dumps(document, ensure_ascii=False).replace(str(root), "/decoy"))),
                ("adoption.hook.policy", lambda: policy.write_text("{")), ("adoption.hook.policy", lambda: trust.write_text("{")),
                ("adoption.hook.policy", trust.unlink), ("operator.input.invalid", chain.unlink),
                ("reader.ledger.missing", lambda: bench.ledger.rename(bench.home.base / "kept")),
                ("adoption.source.invalid", lambda: (root / "hooks" / "pre-tool-use.sh").chmod(0o644))]
    kept = {path: (path.read_bytes(), path.stat().st_mode) for path in (settings, policy, trust, chain, bench.ledger, root / "hooks" / "pre-tool-use.sh")}
    for code, damage in failures:
        damage()
        bench.stops(code, published, operands, rules=(one,), extra=stale)
        assert not started() and not bench.acted("claude"), code
        for path, (data, mode) in kept.items():
            path.write_bytes(data)
            path.chmod(mode)
    for fault, code in ((rule("audit", None, status=1), "reader.audit.failed"), (rule("audit", 2, status=1), "reader.audit.failed"),
                        (rule("verify", None, status=1), "operator.chain.refused")):
        bench.stops(code, published, operands, rules=(fault, one) if fault["key"] == "audit" else (fault,))
        assert not started()
    bench.stops("adoption.placement.exposed", published, (settings, IDS[0], bench.home.base, bench.home.signer), rules=(one,))
    # The mandate sequence before adoption: a failed request leaves an old usable file and no start.
    whole = "handfest_socket=$5 STAGING_DIR=$6 private_files=(\"$4\")\nhandfest_load_public || exit 1\n" + "VALID_FROM=%s VALID_UNTIL=%s\n" % (START, END)
    shared = bench.home.base / "shared"
    shared.mkdir()
    policy.unlink()
    whole += guide_block("claude-write-draft.hf claude-write.signed.json <<") + published
    found = bench.do(whole, (*operands, bench.socket, shared), rules=(one,))
    assert found.status == 1 and not started() and not bench.acted("request") and chain.read_bytes() == b"{}\n", "an old signed file is never reused silently"
    policy.write_bytes(kept[policy][0])
    check_hook_operands(bench, settings, policy, chain)
    ok("SC-005 published hook environment, current clock, stale clock controls, every upstream failure and colon or trimmed paths")


def test_trust_policy(base: Path, real: str) -> None:
    """The published trust policy names the reviewed principal for the physical shared folder, and the real gate reads it."""
    bench = Bench(base, real)
    shared, trust = bench.home.base / 'shared "x" & y', bench.root / "trust-policy.json"
    shared.mkdir()
    published = 'STAGING_DIR=$1 private_files=("$2")\n' + guide_block("trust-policy.json new <<")
    operands = (shared, bench.home.signer)
    bench.stops("adoption.consent.missing", published, operands, answers=[b"no\n"])
    assert not trust.exists()
    bench.passes(published, operands)
    owned = {"owners": [PRINCIPAL], "require": []}
    assert json.loads(trust.read_bytes()) == {"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [
        {"resource_kind": "path", "resource_pattern": f"{shared}/*", "actions": ["fs.file.read", "fs.file.write"], **owned},
        {"resource_kind": "repo", "resource_pattern": "handfest-staging", "actions": ["git.pr.merge"], **owned}]}
    kept = trust.read_bytes()
    bench.stops("operator.destination.refused", published, operands)
    assert trust.read_bytes() == kept and trust.stat().st_mode & 0o777 == 0o600
    bench.passes(published.replace("trust-policy.json new", "trust-policy.json replace"), operands)

    def gate(*choice: str) -> str:
        """The first refusal of the real gate, which reads the trust policy before the missing chain."""
        words = ["check", "--require-existing-ledger", "--ledger", str(base / "none"), "--chain", str(base / "none"), "--actor-key", AGENT, "--action",
                 "fs.file.read", "--resource-kind", "path", "--resource-id", f"{shared}/a", "--now", START]
        return subprocess.run([real, *words, *choice], capture_output=True, timeout=30, text=True).stderr

    assert gate("--trust-policy", str(trust)).startswith(f"error: failed to read '{base / 'none'}'"), "the gate accepts the published policy"
    trust.write_bytes(kept.replace(b"handfest.trust-policy/v1", b"handfest.trust-policy/v0"))
    assert '"code":"trust_policy_version"' in gate("--trust-policy", str(trust)) and '"code":"trust_choice_missing"' in gate()
    ok("SC-008 published trust policy: exact rules, consent, no silent replacement, and accepted by the real gate")


OTHER_COMMANDS = ("ExecCondition", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost")


def test_service_adoption(base: Path, real: str) -> None:
    """Only a published, reloaded and exactly matching unit reaches one activation."""
    bench = Bench(base, real)
    folder = bench.home.user / ".config" / "systemd" / "user"
    folder.mkdir(parents=True)
    unit, approver = folder / "handfest-approver.service", bench.stand_ins / "handfest-approver"
    edited = bench.home.base / "edited unit"
    vector = [str(approver), "--socket", str(bench.root / "state/approver.sock"), "--key", str(bench.home.signer), "--prompt", "auto"]
    edited.write_text("[Service]\nExecStart=" + " ".join(f'"{word}"' for word in vector) + "\n")
    procedure = "handfest_approver_bin=$1 unit_edited=$2\n" + guide_block("handfest_check_socket &&\nhandfest_choose_signer")
    procedure += guide_block('unit_source="') + guide_block("unit_expected=(") + guide_block("handfest_publish_file \"$HOME\" .config/systemd/user")
    procedure += guide_block("systemctl --user daemon-reload") + guide_block(
        "handfest_check_unit \"$handfest_file\" \"${unit_expected[@]}\" &&\nhandfest_consent")

    def loaded(active: str, start: object = None, **change: object) -> None:
        facts = {"LoadState": "loaded", "FragmentPath": str(unit), "NeedDaemonReload": False, "Names": [unit.name], "DropInPaths": [], "ActiveState": active,
                 **change}
        command = [[vector[0], vector, False, 0, 0, 0, 0, 0, 0, 0]] if start is None else start
        lines = lambda values: "".join(json.dumps({"type": "x", "data": value}) + "\n" for value in values)
        extra = [facts.pop(name, []) for name in OTHER_COMMANDS]
        bench.answers = {"busctl": [("LoadUnit", 0, lines([["/org/unit"]])), ("Unit LoadState", 0, lines(facts.values())),
                                    ("Service ExecStart", 0, lines([command, *extra]))]}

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
              *({name: [["/x", ["/x"], False]]} for name in OTHER_COMMANDS), dict(FragmentPath="/decoy"), dict(NeedDaemonReload=True),
              dict(Names=[unit.name, "alias.service"]), dict(LoadState="not-found")]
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


CODEX = (r'''#!/usr/bin/python3 -I
"""Decode the one Codex configuration in CODEX_HOME. No session and no server."""
import json, os, sys, tomllib
with open(@BASE@ + "/log", "a", encoding="utf-8") as log:
    log.write(json.dumps({"key": "codex", "argv": sys.argv[1:], "cwd": sorted(os.listdir("."))}) + "\n")
try:
    with open(os.environ["CODEX_HOME"] + "/config.toml", "rb") as stream:
        servers = tomllib.load(stream).get("mcp_servers", {})
except ValueError:
    sys.exit("error: invalid configuration")
print(json.dumps([{"name": name, "enabled": entry.get("enabled", True), "transport": '''
         r'''{"type": "stdio", "command": entry.get("command"), "args": entry.get("args", []),
      "env": entry.get("env"), "env_vars": entry.get("env_vars", []), "cwd": entry.get("cwd")}} for name, entry in servers.items()]))
''')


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


def test_other_spellings(base: Path, real: str) -> None:
    """A selection through links, dots and parents adopts its own templates and hook, and no other route does."""
    for selection in ("way/../chosen", "./real/.//deep/../chosen"):
        bench = Bench(base, real, selection=selection)
        spelled, vector = f"{bench.home.base}/{selection}", proxy_vector(bench.root)
        edited, before = bench.home.base / "edited", bench.home.base / "before"
        servers = tomllib.loads((bench.root / "templates" / "codex-config.toml").read_text().replace("ed25519:<agent-public-key-hex>", AGENT))["mcp_servers"]
        listed = json.dumps([{"name": name, "enabled": True, "transport": {"type": "stdio", **entry}} for name, entry in servers.items()])
        for kind, after, earlier, server in [("project", *pair, "github-handfest")
                                             for pair in client_files(bench).values()] + [("codex", listed, "[]", "github_handfest")]:
            assert after.count(f"{spelled}/") == 4 and spelled != str(bench.root)
            before.write_text(earlier)
            for text, code in ((after, ""), (after.replace(spelled, str(bench.root)), ""),
                               (after.replace(spelled, f"{bench.home.base}/other"), "adoption.client.command"),
                               (after.replace(f"{spelled}/state", f"{spelled}/mandates/../state"), "adoption.client.command")):
                edited.write_text(text)
                assert bench.do('handfest_check_client "$@"', (kind, edited, before, server, *vector)).refusal == code, (selection, kind, text)
        policy, settings, chain = bench.root / "claude-write-policy-map.json", bench.project / "settings.json", bench.mandates / "claude-write.signed.json"
        for path in (policy, chain, bench.root / "trust-policy.json"):
            path.write_text("{}\n")
        settings.write_text((bench.root / "templates" / "claude-settings.json").read_text().replace("Bash|Write|Edit", "Write"))
        published = ('claude_settings=$1 reviewed_write_id=$2 writable_roots=("$3") private_files=("$4")\nhandfest_load_public || exit 1\n'
                     + guide_block("handfest_start_client claude"))
        operands, one = (settings, IDS[0], bench.project, bench.home.signer), (rule("verify", None, ONE_HOP),)
        document = json.loads(settings.read_text())
        entry, = document["hooks"]["PreToolUse"]
        command, = entry["hooks"]
        groups = [[{**entry, "matcher": other}] for other in ("Read", "Bash|Write|Edit", "", "write", ".*")] + [[{"hooks": [command]}], [], [entry, entry],
                                                                                                                [entry, {**entry, "matcher": "Bash"}]]
        groups += [[{**entry, "hooks": [{**command, **change}]}]
                   for change in ({"type": "prompt"}, {"async": True}, {"timeout": 1}, {"command": command["command"] + " || true"})]
        groups.append([entry, {"matcher": "Bash", "hooks": [{**command, "command": "bash " + command["command"]}]}])
        for wrong in [{**document, "hooks": {"PreToolUse": group}} for group in groups] + [{**document, "disableAllHooks": True}]:
            settings.write_text(json.dumps(wrong))
            bench.stops("adoption.hook.settings", published, operands, rules=one)
            assert not bench.acted("claude"), wrong
        own = {"matcher": "Bash", "hooks": [{"type": "command", "command": "own-check"}]}
        settings.write_text(json.dumps({**document, "disableAllHooks": False, "hooks": {"PreToolUse": [own, entry]}}))
        bench.passes(published, operands, rules=one)
        started, = [entry["env"] for entry in bench.home.log() if entry["key"] == "claude"]
        assert (started["HANDFEST_POLICY_MAP"], started["HANDFEST_CHAIN"], started["HANDFEST_LEDGER"]) == (str(policy), str(chain), str(bench.ledger))
    ok("SC-008 linked, dotted and parent selections: four client templates and one exact Write hook adopt, other roots, routes and 15 hook settings refuse")


# The removals of the placement matrix, each as the exact text that takes one part of the traversed entry rule away.
LAST_ONLY = tuple((f"steps += route({name})\n", f"steps += list(route({name}))[-1:]\n") for name in ("spelled", "spelling"))
NO_SEARCH = (("        steps += route(spelled)\n", ""), ("            return spelled, steps\n", "            return spelled, [*route(spelled)]\n"))
ANY_FOLDER = (('        require(folder.startswith("/"))\n', ""),)
NO_SHELL = (('"/hooks/pre-tool-use.sh", SHELL]', '"/hooks/pre-tool-use.sh"]'),)
CONSUMERS = {"hook": ("start",), "mcp": ("guide", "codex", "dsh")}  # agy and Claude Code share the block of the guide


def matrix_rows(stage: object) -> list[tuple[str, dict[str, object], tuple[str, ...], tuple]]:
    """Every row of the placement matrix: what the operator spells, the kinds that walk it and the removal that accepts it."""
    at, search, exposed = stage.at, stage.search, proof.without("R")
    for name, goal in (("work/home", stage.physical), ("work/handfest", at("cliup/cli/handfest")), ("work/handfest-mcp", at("mcpup/mcp/handfest-mcp")),
                       ("work/deep/mid", stage.physical.parent), ("srvh/links/chain", at("work/second")), ("work/second", stage.physical),
                       ("work/relative", Path("..") / stage.HOME), ("work/python3", at("pyup/py/python3")), ("work/folder/py", at("pyup/py")),
                       ("work/folder/mcp", at("mcpup/mcp"))):
        at(name).parent.mkdir(parents=True, exist_ok=True)
        at(name).symlink_to(goal)
    at("work/ahead").mkdir()
    both = ("hook", "mcp")

    def ahead(folder: object) -> dict[str, object]:
        return {"search": {kind: f"{folder}:{search[kind]}" for kind in both}}

    return [("home through a link", {"home": at("work/home")}, both, exposed), ("HANDFEST_BIN as a link", {"cli": at("work/handfest")}, both, exposed),
            ("handfest-mcp as a link", {"program": at("work/handfest-mcp"), "search": {**search, "mcp": str(at("work"))}}, ("mcp",), exposed),
            ("a middle link in a subdirectory", {"home": at("work/deep/mid/hf")}, both, exposed),
            ("a middle link", {"home": at("work/deep/mid/hf")}, both, LAST_ONLY), ("a chain", {"home": at("srvh/links/chain")}, both, exposed),
            ("a chain by its intermediate link", {"home": at("srvh/links/chain")}, both, LAST_ONLY),
            ("a relative link", {"home": at("work/relative")}, both, exposed),
            ("a linked search directory", {"search": {kind: f"{at('work/folder')}/{name}:{search[kind]}" for kind, name in (("hook", "py"), ("mcp", "mcp"))}},
             both,
             exposed), ("a writable directory ahead", ahead(at("work/ahead")), both, NO_SEARCH),
            ("a missing directory ahead", ahead(at("work/gone")), both, NO_SEARCH),
            ("an empty entry", ahead(""), both, ANY_FOLDER), ("a relative entry", ahead("bin"), both, ANY_FOLDER),
            ("python3 behind a link", ahead(at("work")), ("hook",), exposed),
            ("python3 behind a directory", ahead(at("work/ahead") / ".." / ".." / "pyup" / "py"), ("hook",), exposed),
            ("/bin/bash", {"root": Path(os.path.realpath("/bin/bash")).parent}, ("hook",), NO_SHELL)]


def test_placement_matrix(base: Path, real: str) -> None:
    """Every entry on a route to an enforcement file that lies in a writable root refuses each published adoption."""
    stage = proof.Stage(base, proof.Checks(), real)
    usual = {"home": stage.home, "cli": stage.cli, "program": stage.program, "search": dict(stage.search)}
    rows, work = matrix_rows(stage), stage.at("work")
    stage.search["hook"] = usual["search"]["hook"]
    for words, spelled, kinds, removal in rows:
        root = spelled.pop("root", work)
        for name, value in {**usual, **spelled}.items():
            setattr(stage, name, value)
        stage.bind()
        for kind in kinds:
            roots = [root]
            for consumer in CONSUMERS[kind] if removal != LAST_ONLY else ():
                stage.refuses(consumer, roots, proof.EXPOSED)
            assert proof.World.placement(stage, roots, kind=kind) == proof.EXPOSED and proof.World.placement(stage, roots, *removal, kind=kind) == "", (words,
                                                                                                                                                        kind)
        if words == "home through a link":
            stage.refuses("publish", [root], proof.EXPOSED)
            assert json.loads(stage.settings.read_text()) == {"kept": True}, "no saved hook command follows the link"
    for name, value in usual.items():
        setattr(stage, name, value)
    stage.bind()
    for whole in (None, proof.WHOLE_HOST):  # the supplied table, then the host's own
        stage.table = whole
        for consumer in ("start", "publish", "guide", "codex", "dsh"):
            stage.accepts(consumer, [work])
    stage.table = None
    check_script_link(stage)
    check_call_forms(stage)
    ok(f"SC-011 placement matrix: {len(rows)} rows for the hook, agy, Claude Code, Codex and dsh, five removals, the linked hook script and four call forms")


def check_script_link(stage: object) -> None:
    """The published block refuses a linked hook script before placement, so the check is called directly for it."""
    script, target, work = stage.physical / "hooks" / "pre-tool-use.sh", stage.at("outup/out/pre-tool-use.sh"), stage.at("work")
    kept = script.read_bytes()
    script.unlink()
    script.symlink_to(work / "hook.sh")
    (work / "hook.sh").symlink_to(target)
    stage.refuses("start", [work], "adoption.source.invalid")
    assert stage.direct("hook", [work]).refusal == proof.EXPOSED and proof.World.placement(stage, None, *proof.without("R"), kind="hook") == ""
    script.unlink()
    script.symlink_to(target)
    assert stage.direct("hook", [work]).status == 0 and proof.World.placement(stage, None, kind="hook") == ""
    script.unlink()
    script.write_bytes(kept)
    script.chmod(0o755)


def check_call_forms(stage: object) -> None:
    """The earlier call form, an unknown kind, a missing command and a program other than the one found refuse."""
    work, search, listed = [stage.at("work")], stage.search["mcp"], stage.private
    other = stage.at("spare/handfest-mcp")
    shutil.copy2(stage.program, other)
    for operands in (("--", stage.program), ("--", "shell", search, stage.program, "--", *listed),
                     ("--", "mcp", stage.at("spare/x"), stage.program, "--", *listed),
                     ("--", "mcp", search, other, "--", *listed), ("--", "hook", search, stage.program, "--", *listed)):
        found = stage.direct("mcp", work, *operands)
        assert found.status != 0 and found.refusal == proof.EXPOSED, operands
    assert stage.direct("mcp", work, "--", "mcp", search, stage.program, "--", *listed).status == 0


def test_search_path_settings(base: Path, real: str) -> None:
    """No saved hook setting and no private client entry may give the client another search path."""
    stage = proof.Stage(base, proof.Checks(), real)
    work, document = [stage.at("work")], stage.document
    stage.document = {**document, "env": {"PATH": "/elsewhere"}}
    taken = (' or name == "PATH" for name', " for name")
    for consumer, new in (("publish", False), ("publish", True), ("start", False)):
        stage.refuses(consumer, work, "adoption.hook.settings", new=new)
        assert stage.settings.exists() != new
        stage.accepts(consumer, work, new=new, changes=(taken,))
    call = 'handfest_prepare_hook "$edited" "$handfest_home/claude-write-policy-map.json" "${handfest_published[@]}" &&\n'
    kept = stage.blocks["publish"]
    assert kept.count(call) == 1
    stage.blocks["publish"] = kept.replace(call, "")
    assert stage.published("publish", work).status == 0 and "PATH" in stage.settings.read_text(), "without the settings check the live file changes"
    stage.blocks["publish"], stage.document = kept, document
    stage.accepts("publish", work)
    check_private_entries(stage.bench)
    ok("SC-011 search path settings: hook publication and start, private agy, Claude Code and dsh entries, project and Codex entries")


SAVING = 'edited=$1 before=$2 config_base=$3 config_relative=$4\nshift 4\nexpected_proxy=("$@")\n'
STILL_SET = '\nstatus=$?\nprintf "%s" "${#expected_proxy[@]}"\nexit "$status"\n'


def check_private_entries(bench: Bench) -> None:
    """A private entry with a search path, and any other entry with an environment, is refused before publication."""
    vector, edited, before = proxy_vector(bench.root), bench.home.base / "edited", bench.home.base / "before"
    block, taken = guide_block('handfest_publish_file "$config_base" "$config_relative" replace').removesuffix(proof.GO_ON), (
        ' or "PATH" not in (entry.get("env") or {}))', " or True)")
    spelled, chosen = f"{bench.home.base}/{proof.Stage.HOME}", str(bench.root)
    for name, (after_text, before_text) in client_files(bench).items():
        document = json.loads(after_text.replace(spelled, chosen))
        document["mcpServers"]["github-handfest"]["env"] = {"PATH": "/elsewhere"}
        for new in (False, True):
            saved = bench.project / name
            saved.unlink(missing_ok=True)
            earlier = json.dumps({"mcpServers": {}}) if new else before_text
            if new:
                document = {"mcpServers": {"github-handfest": document["mcpServers"]["github-handfest"]}}
            else:
                saved.write_text(before_text)
            edited.write_text(json.dumps(document))
            before.write_text(earlier)
            text = block.replace("client project", "client private").replace("replace <", "new <" if new else "replace <")
            operands = (edited, before, bench.project, name, *vector)
            for published, code in ((text, "command"), (block, "credential")):
                found = bench.stops("adoption.client." + code, SAVING + published + STILL_SET, operands)
                assert found.out == str(len(vector)).encode() and not bench.acted("consent") and saved.exists() != new
                assert new or saved.read_text() == before_text
            assert bench.passes(SAVING + text + STILL_SET, operands, changes=(taken,)).status == 0 and saved.read_bytes() == edited.read_bytes()
    listed = [{"name": "github_handfest", "enabled": True, "transport": {"type": "stdio", "command": vector[0], "args": vector[1:],
                                                                         "env": {"PATH": "/elsewhere"}}}]
    edited.write_text(json.dumps(listed))
    before.write_text("[]")
    bench.stops("adoption.client.credential", 'handfest_check_client "$@"', ("codex", edited, before, "github_handfest", *vector))


def test_client_account(base: Path, real: str) -> None:
    """The comparison covers exactly what the guide says of it for a project, a private and a Codex client."""
    bench = Bench(base, real)
    vector, edited, before = proxy_vector(bench.root), bench.home.base / "edited", bench.home.base / "before"
    server = {"command": vector[0], "args": vector[1:]}
    account = " ".join(proof.QUICKSTART_DOC.read_text(encoding="utf-8").split())

    def compared(kind: str, after: object, earlier: object, name: str, code: str = "", changes: tuple = ()) -> None:
        edited.write_text(json.dumps(after))
        before.write_text(json.dumps(earlier))
        done = bench.do('handfest_check_client "$@"', (kind, edited, before if earlier else "", name, *vector), changes=changes)
        assert (done.refusal, done.status == 0) == (code and "adoption.client." + code, not code), (kind, after, done.refusal)

    for kind in ("project", "private"):
        good, other = {"mcpServers": {"github-handfest": server}}, {"other": {"command": "keep"}}
        earlier = {"theme": "dark", "mcpServers": other}
        kept = {"theme": "dark", "mcpServers": {**other, "github-handfest": server}}
        compared(kind, good, None, "github-handfest")
        compared(kind, kept, earlier, "github-handfest")
        compared(kind, {**good, "theme": "dark"}, None, "github-handfest", "unreadable")
        compared(kind, {**kept, "theme": "light"}, earlier, "github-handfest", "unreadable")
        for change, code in (({"command": "env"}, "command"), ({"args": vector[1:-1]}, "command"), ({"args": [*vector[1:], "x"]}, "command")):
            compared(kind, {**kept, "mcpServers": {**other, "github-handfest": {**server, **change}}}, earlier, "github-handfest", code)
        compared(kind, {**kept, "mcpServers": {"other": {"command": "lost"}, "github-handfest": server}}, earlier, "github-handfest", "unrelated")
        loose = (('kind == "codex" or beside', 'kind == "codex" or not before or beside'),)
        compared(kind, {**good, "theme": "dark"}, None, "github-handfest", changes=loose)
    assert "A new file has no earlier state, so it may hold only `mcpServers`." in account

    def listed(**change: object) -> list[dict[str, object]]:
        return [{"name": "github_handfest", "enabled": True, "transport": {"type": "stdio", **server}, **change}]

    other = {"name": "other", "enabled": True, "transport": {"type": "stdio", "command": "keep"}}
    compared("codex", [other, *listed()], [other], "github_handfest")
    for change in ({"startup_timeout_sec": 90}, {"enabled_tools": ["x"]}):
        compared("codex", [{**other, **change}, *listed(**change)], [other], "github_handfest")
    for words in ("Other fields of any server entry, such as timeouts, tool filters", "every setting outside the server tables are not compared"):
        assert words in account
    for change, code in (({"command": "env"}, "command"), ({"args": vector[1:-1]}, "command")):
        compared("codex", [other, *listed(transport={"type": "stdio", **server, **change})], [other], "github_handfest", code)
    compared("codex", [{**other, "transport": {"type": "stdio", "command": "lost"}}, *listed()], [other], "github_handfest", "unrelated")
    ok("SC-015 saved clients: other settings of a new and an old file, unrelated servers, commands, arguments and the Codex fields the guide leaves out")


def main() -> int:
    return proof.run_trials("OPERATOR-ADOPTION", (
        test_client_configurations, test_destinations, test_sources_and_sockets, test_live_mandates, test_trust_policy, test_hook_environment,
        test_service_adoption, test_codex_configurations, test_other_spellings,
        test_placement_matrix, test_search_path_settings, test_client_account))


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""HF-904 trials of the reader operations in the operator shell."""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("operator_proof", Path(__file__).resolve().with_name("proof-operator.py"))
proof = importlib.util.module_from_spec(_SPEC)
sys.modules["operator_proof"] = proof
_SPEC.loader.exec_module(proof)
guidance = proof.guidance
ok, capture_bin_id, create_initialized_ledger = guidance.ok, guidance.capture_bin_id, guidance.create_initialized_ledger
write_profile, run_installer, snapshot_tree, invoke = guidance.write_profile, guidance.run_installer, guidance.snapshot_tree, guidance.invoke
run_provision_block, run_profile_py_direct, four_copies = guidance.run_provision_block, guidance.run_profile_py_direct, guidance.four_copies
Home, COMPANIONS, Model, typed_path = proof.Home, proof.COMPANIONS, proof.Model, proof.typed_path

NEVER_CREATED = {"ledger": "state/handfest-ledger.sqlite", "policy": "policy-map.json", "none": None}
REVIEWED_ACTOR = "ed25519:" + "22" * 32
FULL_CALLS = ("handfest_load_public", "handfest_load_audited", "handfest_load_writable")
FIRST_CALLS = {f"handfest_first_ledger {REVIEWED_ACTOR}": "state/handfest-ledger.sqlite", "handfest_first_policy": "policy-map.json",
               "handfest_first_witness": "state/witnessed-ledger.sqlite"}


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
            assert seen == {"handfest_bin": str(model.program), "handfest_bin_id": model.identity,
                            "handfest_first_path": str(model.root / FIRST_CALLS[call])}, where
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
            (full, 0, False), ("", 0, False), (good.replace("handfest-ledger", "witnessed-ledger"), 0, False),
                                   (good.replace(str(model.root), str(foreign.root)), 0, False)):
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
    (selected.base / "next way").symlink_to(other.root)
    bound.exchange("fmt", selected.base / "next way", way)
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


def test_late_changes(base: Path, real: str) -> None:
    """A ledger or profile exchanged during the audit, and each odd route to the record, meet the one guard that sees them."""
    model = Model(base, real)
    ledger, profile, record, side = (model.root / "state/handfest-ledger.sqlite", model.root / "profile.json",
                                      model.root / "profile-reader.v1.confirmed", model.base / "side")
    shutil.copy2(ledger, model.base / "twin")
    model.exchange("audit", model.base / "twin", ledger)
    assert model.probe("handfest_load_audited") == ("reader.audit.failed", "1", {}) and model.probe("handfest_load_audited")[1] == "0"
    profile.rename(model.base / "late profile")
    model.exchange("audit", model.base / "late profile", profile)
    assert model.probe("handfest_prepare_init") == ("setup.directory.refused", "1", {}) and profile.exists()
    (side / "folder").mkdir(parents=True)
    for path in (side / "0", side / "folder" / "key"):
        path.write_text("inert\n")
    for number in range(1, 42):
        (side / str(number)).symlink_to(side / str(number - 1))

    def located(path: Path) -> tuple[str, str]:
        return model.probe(f"handfest_check_location existing {shlex.quote(str(path))}")[:2]

    refused = ("setup.reader-name.reserved", "1")
    assert (located(side / "40"), located(side / "41")) == (("", "0"), refused), "forty links are the limit"
    record.unlink()
    record.symlink_to(side / "folder")
    os.link(record, side / "twin", follow_symlinks=False)
    assert (located(side / "folder" / "key"), located(side / "twin" / "key")) == (("", "0"), refused), "a second name of the entry is refused on the way"
    record.unlink()
    record.symlink_to(side / "0")
    assert (located(side / "folder" / "key"), located(side / "0")) == (("", "0"), refused), "the file behind the entry is refused at the end"
    ok("SC-006 ledger and profile exchanged during the audit, the forty-link limit and both record identities each refuse alone")


def test_transfer_roles(base: Path, real: str) -> None:
    """Every role shows one decoded path and needs an answer typed after its prompt."""
    skill = Home(base, real).skills["codex"].read_text(encoding="utf-8")
    odd = base / "odd \x15 'dir'\t"
    odd.mkdir()
    (odd / "-file\t.pub").write_text("inert\n")
    plain = base / "plain 'dir' ü"
    plain.mkdir()
    for role, path in (("home", plain), ("checkout", plain), ("binary", Path(real)),
                       *((role, odd / "-file\t.pub") for role in ("principal", "agent", "draft", "destination"))):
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


def main() -> int:
    return proof.run_trials("OPERATOR-READER", (
        test_operation_matrix, test_operation_arguments, test_first_use_companions, test_restricted_framing, test_anchored_operands,
        test_physical_bytes, test_root_aliases, test_diagnostics, test_late_changes, test_transfer_roles))


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""HF-904 trials of the reserved reader record name (SC-010).

The optional argument is a tree with the historical installer. Without it that variant
reports itself as not run.
"""

from __future__ import annotations

import ctypes
import importlib.util
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("guidance", Path(__file__).resolve().with_name("proof-support.py"))
guidance = importlib.util.module_from_spec(_SPEC)
sys.modules["guidance"] = guidance
_SPEC.loader.exec_module(guidance)
INSTALLER, _PASS_LOCK, ok, not_run, capture_bin_id = guidance.INSTALLER, guidance._PASS_LOCK, guidance.ok, guidance.not_run, guidance.capture_bin_id
make_profile, write_profile, run_installer, skill_paths = guidance.make_profile, guidance.write_profile, guidance.run_installer, guidance.skill_paths
snapshot_tree, reader_script, invoke = guidance.snapshot_tree, guidance.reader_script, guidance.invoke
run_provision_block, altered_installer = guidance.run_provision_block, guidance.altered_installer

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
    for name in ("agy-mcp.json", "claude-mcp.json", "claude-settings.json", "codex-config.toml", "dsh-mcp.json", "handfest-approver.service",
                 "policy-map.example.json"):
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
        return recorded(home, [record], lambda: subprocess.run(["bash", "-c", body, "_", state, str(route)], stdin=subprocess.DEVNULL, capture_output=True,
                                                               timeout=30))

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
            shapes.append({(root, path): (mode, value == "DIR") for root in ("user", "legacy home") for path,
                           (mode, value) in snapshot_tree(fixture.base / root).items()})
            jobs += [pool.submit(test_occupied_name, base, maker, handfest_bin), pool.submit(test_evidence_rules, base, maker),
                     pool.submit(test_routed_homes, base, maker), pool.submit(test_setup_locations, base, maker, handfest_bin)]
        assert all(shape == shapes[0] for shape in shapes), "the constructed home drifted from the historical one"
        for job in jobs:
            job.result()
    if RECORDING:
        ok(f"SC-010 reserved record trials 2 to 9 on {' and '.join(makers)} homes, {len(EVENTS_SEEN)} recorded windows")
    else:
        not_run("SC-010 open and read observations, with the failing control of trial 4", "this platform has no inotify")


def main() -> int:
    legacy_tree = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
    handfest_bin = guidance.locate_handfest_bin()
    return guidance.run_tasks("RESERVED-RECORD", [lambda: test_reservation(handfest_bin, legacy_tree)])


if __name__ == "__main__":
    raise SystemExit(main())

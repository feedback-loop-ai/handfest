#!/usr/bin/env python3
"""HF-904 trials of what the staging and placement checks keep from the agent."""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("operator_proof", Path(__file__).resolve().with_name("proof-operator.py"))
proof = importlib.util.module_from_spec(_SPEC)
sys.modules["operator_proof"] = proof
_SPEC.loader.exec_module(proof)
guidance = proof.guidance
ok = guidance.ok
quoted, Bench, without = proof.quoted, proof.Bench, proof.without
CASES = "HF904_CASE_KEYS"  # a file for the case keys and their refusing guards

DISPLAY = [chr(code) for code in guidance.FORBIDDEN_DISPLAY_CHARS]
CONTRACT = Path(__file__).resolve().parents[2] / "specs/127-hf-904/contracts/README.md"
PAIRS = ("HK", "KW", "BA", "BR", "AR", "GR", "LT", "TW", "MD", "NW")  # B and A with R is one record of two
STAGING, PLACEMENT = "HKTLW", "BGRAMD"
SHARED, PRIVATE, ENTRY = "adoption.staging.shared", "adoption.staging.private", "adoption.staging.entry"
NO_MOUNT = "as an entry that is no mount point"
# The words that narrow a form, each with the cases it speaks of.
WORDS = {
    "": lambda case: True,
    "of the CLI": lambda case: case.member == "cli",
    "of the CLI's": lambda case: case.member == "cli",
    "of the unit directory": lambda case: case.member.startswith("unit"),
    "of a listed file's directory": lambda case: case.member.startswith("listed"),
    "that shows the link": lambda case: bool(case.link),
    "that does not show the link": lambda case: case.link is False,
    "through no mount that D judges": lambda case: not case.mounted,
}


def contract_tables() -> dict[tuple[str, str, str], str]:
    """Read every cell of the contract's two closed tables."""
    text = CONTRACT.read_text(encoding="utf-8")
    text = text[text.index("### Closed table\n"):]
    marks = {"linux": "**Linux**", "without a mount table": "**Without a mount table**"}
    found = {}
    for platform, mark in marks.items():
        lines = [line for line in text[text.index(mark):].split("\n\n", 2)[1].splitlines() if line.startswith("| ")]
        columns = [cell.strip()[:2] for cell in lines[0].strip("|").split("|")][1:]
        for line in lines[2:]:
            row, *cells = [cell.strip() for cell in line.strip("|").split("|")]
            assert len(cells) == len(columns), line
            found |= {(platform, row, column): cell for column, cell in zip(columns, cells)}
    assert len(found) == 2 * len(proof.ROWS) * len(proof.FORMS), "the contract holds two complete tables"
    return found


def spoken(words: str) -> list:
    """Read the words behind the forms of one item as tests."""
    tests = []
    while words:
        key = next(key for key in sorted(WORDS, key=len, reverse=True) if key and f"{words} ".startswith(key + " "))
        tests.append(WORDS[key])
        words = words[len(key):].strip()
    return tests


def clauses(cell: str) -> list[tuple[str, str, list]]:
    """Read one cell as (guards, forms, tests). No guard stands for not checked."""
    if cell == "not checked":
        return [("", "tpavw", [])]
    found = []
    for part in cell.split("; "):
        head = re.fullmatch(r"(?:refused )?by ([A-Z](?:, [A-Z])*): (.*)|not checked: (.*)", part)
        assert head, part
        guards, body = (head[1] or "").replace(", ", ""), head[2] or head[3]
        whole = [lambda case: not case.mounted] if body.endswith("," + " " + NO_MOUNT) or body.count(NO_MOUNT) and ", and" not in body else []
        for item in body.removesuffix(", " + NO_MOUNT).split(", and "):
            tests = whole + ([lambda case: not case.mounted] if item.endswith(NO_MOUNT) else [])
            item = item.removesuffix(NO_MOUNT).strip()
            if item in ("other programs", "other programs'"):
                found.append((guards, "tpavw", [*tests, lambda case: case.member != "cli"]))
                continue
            forms = re.fullmatch(r"`([tpavw ]+)`(?: (.*))?", item)
            assert forms, (cell, item)
            found.append((guards, forms[1].replace(" ", ""), tests + spoken(forms[2] or "")))
    return found


def heard(guard: str, case: object) -> bool:
    """Whether a guard can notice a case as it is supplied: B speaks of the selected home only, H of homes that exist, T and D of mounts, M of views."""
    if guard in "TMD":
        return case.ground == "mount" if guard == "M" else case.mounted
    absent = guard == "H" and case.member == "default-absent" or guard == "B" and case.member.startswith("default")
    return case.ground in ("id", "above", "physical", "mount") and not absent


def verdict(cell: str, case: object) -> tuple[str, bool]:
    """Return the guards that the contract names for a case, and whether it calls the case not checked."""
    spoken_of = [names for names, forms, tests in clauses(cell) if case.form in forms and all(test(case) for test in tests)]
    return "".join(dict.fromkeys(guard for names in spoken_of for guard in names if heard(guard, case))), "" in spoken_of


def expected(case: object, guards: str, point: object) -> str:
    """The refusal of these guards: staging names the first of them, placement each mount point."""
    if case.column[0] == "P":
        return "" if not guards else proof.named(point) if set(guards) & set("MD") else proof.EXPOSED
    order = {"H": SHARED, "K": PRIVATE, "T": SHARED, "L": SHARED, "W": ENTRY}
    return next((order[guard] for guard in "HKTLW" if guard in guards), "")


def paired(guards: str, named: str) -> bool:
    """Every guard is named by the cell or recorded as a pair with one that is."""
    return all(guard in named or any(guard in pair and set(pair) & set(named) for pair in PAIRS) for guard in guards)


def table_differences(tables: dict, observed: list[tuple[object, str]]) -> list[str]:
    """Compare the cells with the cases in both directions and return every difference."""
    found, seen = [], set()
    for case, guards in observed:
        named, open_ = verdict(tables[case.platform, case.row, case.column], case)
        if not named and (guards or not open_):
            found.append(f"no cell speaks of {case}")
        if set(named) - set(guards) or not paired(guards, named) or named and open_:
            found.append(f"{case}: refused by {guards or 'nothing'}, the cell names {named or 'nothing'}")
        seen |= {(*case[:4], guard, case.member) for guard in guards}
    missing = [f"no case for {', '.join(form)}" for form in dict.fromkeys(claimed(tables)) if form not in seen]
    return found + missing


def claimed(tables: dict) -> list[tuple[str, ...]]:
    """Expand every refused by of the two tables to platform, row, column, form, guard and member."""
    found = []
    for (platform, row, column), cell in tables.items():
        for names, forms, tests in clauses(cell):
            for form in (form for form in forms if form in proof.FORMS[column] and not (row in proof.FILE_ROWS and form == "p")):
                probes = [proof.Case(platform, row, column, form, member, "mount", True) for member in proof.members(row, form)]
                spoken_of = [probe for probe in probes if all(test(probe) for test in tests)]
                found += [(*probe[:4], guard, probe.member) for probe in spoken_of for guard in names if heard(guard, probe)]
    return found


def test_closed_table(base: Path, real: str) -> None:
    """Every form that a cell of the contract names is refused by exactly the guards named, and nothing else is claimed."""
    checks, tables, observed, counted = proof.Checks(), contract_tables(), [], {}
    for case in proof.cases():
        placed = proof.Placed(base, checks, case)
        guards, found = refusing(placed, verdict(tables[case[0], case.row, case.column], case)[0]), placed.observe()
        assert found == expected(case, guards, placed.point), (case, guards, found)
        for guard in guards:
            left = placed.observe(guard)
            assert left == expected(case, guards.replace(guard, ""), placed.point), (case, guard, left)
            if left != found:  # it changes what this case observes
                counted.setdefault(guard, case)
        if case.ground in proof.PART_MOUNTS + proof.ROOT_MOUNTS:
            assert guards == "D", case
            check_unlisted(placed)
        observed.append((case, guards))
        shutil.rmtree(placed.base)
    differences = table_differences(tables, observed)
    assert not differences, "\n".join(differences[:40])
    assert set(counted) == set("HKWTLRAD"), f"cases that count: {sorted(counted)}"
    check_reports(tables, observed)
    if CASES in os.environ:
        Path(os.environ[CASES]).write_text("".join(f"{' | '.join(map(str, case))} | {guards or 'not checked'}\n" for case, guards in observed))
    ok(f"SC-021 closed table: {len(observed)} cases on {len(tables)} cells, each guard counted, no difference")


def refusing(placed: object, named: str) -> str:
    """Return every guard that refuses a case by itself. Once these are removed the case is accepted."""
    if placed.observe(*named):
        named = STAGING if placed.case.column[0] == "S" else PLACEMENT
        assert not placed.observe(*named), f"{placed.case} is accepted once its guards are removed"
    return "".join(guard for guard in named if placed.observe(*named.replace(guard, "")))


def check_unlisted(placed: object) -> None:
    """Without its line a mounted part is an ordinary part, and a line at the holder itself is one that compared paths pass."""
    lines, supplied = placed.lines[:], dict(placed.supplied)
    placed.lines.pop()
    placed.supplied.clear()
    assert not placed.observe(), f"{placed.case} without the line"
    placed.lines[:] = [*lines[:-1], ("8:1", placed.thing)]
    assert not placed.observe(), f"{placed.case} with a line at the holder itself"
    placed.lines[:] = lines
    placed.supplied.update(supplied)


def check_reports(tables: dict, observed: list) -> None:
    """A removed case, a removed cell and a guard that no cell names are each reported."""
    case, guards = next((case, guards) for case, guards in observed if case[:4] == ("linux", "Link holder", "S1", "a") and case.member == "mcp")
    left = [each for each in observed if each[0] != case]
    assert table_differences(tables, left) == ["no case for linux, Link holder, S1, a, L, mcp"]
    cell = {**tables, ("linux", "Link holder", "S1"): "not checked: `t p a v w`"}
    assert any(str(case) in line for line in table_differences(cell, observed))
    assert table_differences(tables, [*left, (case, guards + "K")]) == [f"{case}: refused by LK, the cell names L"]


def test_recorded_pairs(base: Path, real: str) -> None:
    """Two guards that refuse one placement are each proven by three runs."""
    checks = proof.Checks()

    def placed(*case: object) -> object:
        return proof.Placed(base, checks, proof.Case("linux", *case))

    inside = placed("Home", "S1", "p", "selected", "physical")
    above = proof.World(base, checks)
    twin = proof.World(base, checks)
    os.link(twin.private[0], twin.at("outer/shared/twin"))
    root, over = placed("Home", "P1", "p", "selected", "physical"), placed("Home", "P1", "a", "selected", "id")
    holder = placed("Program holder", "P1", "t", "cli", "id")
    link, home = placed("Link holder", "S3", "t", "home", "mount", True), placed("Home", "S3", "t", "selected", "mount")
    below = placed("Home", "P3", "t", "selected", "mount")
    exposed = proof.EXPOSED
    records = (("H", "K", inside.observe, PRIVATE, SHARED), ("K", "W", lambda *guards: above.staging(above.at("cliup"), *without(*guards)), ENTRY, PRIVATE),
               ("B", "A", root.observe, exposed, exposed), ("BA", "R", over.observe, exposed, exposed), ("G", "R", holder.observe, exposed, exposed),
               ("L", "T", link.observe, SHARED, SHARED), ("T", "W", home.observe, ENTRY, SHARED),
               ("M", "D", below.observe, proof.named(below.point), proof.named(below.point)),
               ("N", "W", lambda *guards: twin.staging(None, *without(*guards)), ENTRY, PRIVATE))
    for first, second, observe, one, two in records:
        assert (observe(*first), observe(*second), observe(*first, *second)) == (one, two, ""), (first, second)
        assert observe(), (first, second)
    ok("SC-021 nine recorded pairs: without either side the placement is still refused, without both it is accepted")


def changed(old: str, new: str = "") -> tuple[tuple[str, str], ...]:
    """One removal that is not a whole guard of the closed table."""
    return ((old, new),)


# The parts of the mount device rule and of the kept things, each as the text whose removal takes it away.
NUMBERS = changed(" and ident(os.lstat(point))[0] not in numbers")
FILESYSTEMS = changed("require(system not in systems and ", "require(")
AT_ROOT, ABOVE_ROOT = changed("inside or point in roots or second", "inside or second"), changed("point in roots or second", "point in roots")
PASSED = changed("point not in passed and ")
COMPARED = "{*kept.areas, *kept.absent, *kept.holders, *kept.files}"
HOLDERS = "{*kept.holders, *(os.path.dirname(program) for program in programs)}"
AREA_ENTRIES = changed(" | {number for number, _ in kept.entries}")
LISTED_FILES = changed(COMPARED, "{*kept.areas, *kept.absent}") + changed(HOLDERS, "{*(os.path.dirname(program) for program in programs)}")
STEPS = changed("for folder, holder, _, path, st, _ in steps:", "for folder, holder, _, path, st, _ in ():")
AREA_LINES = changed("(*kept.areas, *holders)", "(*holders,)")
FILE_HOLDERS, LINK_HOLDERS = changed("{*kept.holders, *(os", "{*(os"), changed("                holders.add(folder)\n", "                pass\n")
PROGRAM_HOLDERS, NO_ROOT = changed(HOLDERS, "{*kept.holders}"), changed('    holders.discard("/")\n')
ROOT_LINK = changed("def route(spelling):\n", '''def route(spelling):
    yield "/", os.lstat("/"), "bin", "/bin", os.stat_result((0o120777, 1, 1, 1, 0, 0, 0, 0, 0, 0)), []
    yield from walked(spelling)

def walked(spelling):
''')
AREAS = changed("{ident(st) for area in self.areas for st in tree(area)}", "set()")
NAMES = changed('names += [base, *(base + "/" + name for name in MANAGED)]', "names += [base]")
UNIT, DEFAULT_HOME = changed('[user + "/.config/systemd/user"]', "[]"), changed('(home.physical, user + "/.handfest")', "(home.physical,)")
LISTED_HOLDERS, NAME_HOLDER = changed("(*private, *self.files)]", "()]"), changed("(*private, *self.files)]", "self.files]")
CONFIRMED, ABOVE = changed("[physical(chosen)[0]])", "[])"), changed("        require(chain[0] not in self.above)\n")
INSIDE, EMPTY_LIST = changed("        require(not self.inside.intersection(chain))\n"), changed("        require(private)\n")
UNRESOLVED = changed("        require(private)\n", "        require(private)\n        private = [path for path in private if os.path.exists(path)]\n")
ABSENT = changed("[physical(existing(name))[0] for name in names if leaf(None, name) is None]", "[]")
DISPLAY_RULE = changed(' and "*" not in path and visible(path) and visible(name))', ' and "*" not in path)')
OWN, KINDS = "99:1", ("mcp", "hook")
SPELLED_ROOT = changed("roots = [physical(root)[0] for root in rest[:cut]]", "roots = rest[:cut]")
ANY_ENTRY = changed("os.path.isfile(spelled) and os.access(spelled, os.X_OK)", "os.path.lexists(spelled)")
TARGET_HOLDERS = changed("(*private, *self.files)]", "private]")
SPELLED_AREA = changed("[physical(name)[0] for name in names if leaf(None, name) is not None]", "[name for name in names if leaf(None, name) is not None]")
# Two layers keep a delete character off the terminal: JSON's own escape and the replacement behind it.
DELETE, ASCII = changed('.replace("\\x7f", "\\\\u007f")'), changed("shown = json.dumps(point)", "shown = json.dumps(point, ensure_ascii=False)")
# A line that breaks one rule of the table format, with the rule.
LINES = ((b"99 1 8:2 / /elsewhere rw - ext4 none\n", changed("len(fields) >= 10 and ")),
         (b"99 1 8:2 / /elsewhere rw x ext4 none rw\n", changed(' and b"-" in fields[6:]')),
         (b"99 1 8:x / /elsewhere rw - ext4 none rw\n", changed(' and re.fullmatch(rb"[0-9]+:[0-9]+", fields[2])')),
         (b"99 1 8:2 / elsewhere rw - ext4 none rw\n", changed('        require(point.startswith(b"/"))\n')),
         (b"99 1 8:2 / /elsewhere rw - ext4 none rw", changed("not rest and ")))
TABLES = (b"missing", b"", b"99 1 8:1 / / rw\n", b"99 1 8:1 / /elsewhere rw - ext4 none rw\n")


def own_mount(stage: object, *paths: Path, system: str = OWN) -> None:
    """Give a path a filesystem and a device number of its own, and an identity that matches nothing."""
    for path in paths:
        stage.number(path)
        stage.mount(path, system)


def device_row(stage: object, point: Path, removal: tuple, prepare: object, roots: object = None, kinds: tuple = KINDS) -> None:
    """One trial of the mount device rule: refused and named by the published blocks, accepted without the rule, and again once restored."""
    prepare()
    for kind in kinds:
        assert stage.placement(roots, kind=kind) == proof.named(point), point
        assert stage.placement(roots, *removal, kind=kind) == "", (point, removal)
    stage.reset()
    for kind in kinds:
        assert proof.World.placement(stage, roots, kind=kind) == ""


def test_mount_devices(base: Path, real: str) -> None:
    """A mount of the disk that holds something compared refuses at, below and above a root, by number and by filesystem."""
    stage = proof.Stage(base, proof.Checks(), real)
    at, usb, rule = stage.at, stage.at("work/usb"), without("D")
    file = at("work/tool")
    file.write_text("inert\n")

    def shows(point: Path, thing: Path) -> object:
        return lambda: (stage.give(point, stage.identity(thing)), stage.mount(point))

    for thing, point in ((at("cliup/cli"), usb), (at("srvh/links"), usb), (at("cliup/cli/handfest"), file)):
        device_row(stage, point, rule, shows(point, thing))
    device_row(stage, usb, rule, shows(usb, at("mcpup/mcp")), kinds=("mcp",))
    device_row(stage, usb, rule, shows(usb, at("pyup/py")), kinds=("hook",))
    for member in (stage.physical, at(stage.default), at("user/.config/systemd/user"), at("srvc/clinks/handfest"), at("srvh/links"), at("cliup/cli/handfest"),
                   at("cliup/cli")):
        device_row(stage, usb, rule, lambda: own_mount(stage, member, usb), kinds=("hook",))
        own_mount(stage, member, usb)
        assert proof.World.placement(stage) == proof.named(usb) and not proof.World.placement(stage, None, *rule), member
        stage.reset()
    ghost, inner = at(stage.default) / "state" / "ghost", at(stage.default) / "mandates" / "sub"
    for prepare, source in ((lambda: (stage.number(inner), stage.number(usb), stage.mount(usb, OWN)), AREA_ENTRIES),
                            (lambda: own_mount(stage, at("keysup/keys"), usb), LISTED_FILES), (lambda: own_mount(stage, at("srvc/clinks"), usb), STEPS),
                            (lambda: (stage.mount(ghost, OWN), own_mount(stage, usb)), AREA_LINES), (lambda: stage.mount(usb, OWN), NUMBERS),
                            (lambda: (stage.number(usb), stage.mount(usb)), FILESYSTEMS)):
        device_row(stage, usb, source, prepare, kinds=("mcp",))
    device_row(stage, at("work"), AT_ROOT, lambda: stage.mount(at("work")))
    device_row(stage, at("work"), ABOVE_ROOT, lambda: stage.mount(at("work")), usb)
    ok("SC-020 mount device rule: the reported case, seven members, six sources, number, filesystem, root and second view, each accepted without its part")


def test_mounts_below_holders(base: Path, real: str) -> None:
    """A filesystem mounted below the directory of a listed file, a link or a program refuses, and an unrelated one does not."""
    stage = proof.Stage(base, proof.Checks(), real)
    at, usb, disk = stage.at, stage.at("work/usb"), "97:1"
    for holder, removal in (("keysup/keys", FILE_HOLDERS), ("srvh/links", LINK_HOLDERS), ("cliup/cli", PROGRAM_HOLDERS)):
        beside = at(holder) / "backup"
        beside.mkdir()
        for root in (at("work"), usb):
            device_row(stage, usb, removal, lambda: (stage.mount(beside, disk), own_mount(stage, usb, system=disk)), root, ("mcp",) if root == usb else KINDS)
    beside = at("elsewhere/disk")
    beside.mkdir(parents=True)
    stage.mount(beside, disk)
    own_mount(stage, usb, system=disk)
    assert proof.World.placement(stage, None, *ROOT_LINK) == "" and proof.World.placement(stage, None, *ROOT_LINK, *NO_ROOT) == proof.named(usb)
    stage.reset()
    check_linked_script(stage)
    check_unrelated_mounts(stage)
    check_named_points(stage)
    ok("SC-020 filesystems below three kinds of holder, the linked hook script, the filesystem root, unrelated mounts, unreadable tables and named points")


def check_linked_script(stage: object) -> None:
    """A hook script linked out of the home is refused by the published block earlier, so the check itself is called for its holder."""
    script, target, usb = stage.physical / "hooks" / "pre-tool-use.sh", stage.at("outup/out/pre-tool-use.sh"), stage.at("work/usb")
    kept = script.read_bytes()
    script.unlink()
    script.symlink_to(target)
    beside = stage.at("outup/out/beside")
    beside.mkdir()
    for consumer in ("start", "publish"):
        stage.refuses(consumer, [stage.at("work")], "adoption.source.invalid")
    assert stage.direct("hook", [stage.at("work")]).refusal == ""
    for root in (stage.at("work"), usb):
        stage.mount(beside, "97:1")
        own_mount(stage, usb, system="97:1")
        assert stage.direct("hook", [root]).refusal == proof.named(usb) and proof.World.placement(stage, root, *PROGRAM_HOLDERS, kind="hook") == ""
        stage.reset()
        assert proof.World.placement(stage, root, kind="hook") == ""
    script.unlink()
    script.write_bytes(kept)
    script.chmod(0o755)


def check_unrelated_mounts(stage: object) -> None:
    """A disk that holds nothing compared is accepted at, below and above a root, and so is a mount that compared paths pass."""
    work, usb = stage.at("work"), stage.at("work/usb")
    for point, root in ((usb, work), (work, work), (work, usb)):
        own_mount(stage, point)
        if root == usb:
            stage.number(usb)
        assert stage.placement(root) == "", (point, root)
        stage.reset()
    stage.mount(stage.base)
    assert stage.placement() == "" and proof.World.placement(stage, None, *PASSED) == proof.named("/", stage.base)
    stage.reset()


def check_named_points(stage: object) -> None:
    """A table that cannot be read names nothing. Every refused point is named once, in byte order and without control bytes."""
    work, usb = stage.at("work"), stage.at("work/usb")
    for raw in TABLES:
        assert stage.placement(raw=raw) == proof.EXPOSED, raw
    stage.mount(work / "none", OWN)
    assert stage.placement() == proof.named(work / "none")
    stage.reset()
    odd, early = work / "a\x1bb", work / "Z"
    odd.mkdir()
    early.mkdir()
    stage.mount(odd)
    refused = stage.placement()
    assert refused == proof.named(odd) and "\\u001b" in refused and "\x1b" not in refused
    for point in (usb, early):
        stage.mount(point)
    assert stage.placement() == proof.named(early, odd, usb)
    stage.reset()
    stage.give(usb, stage.identity(stage.physical))
    stage.mount(usb, OWN)
    assert stage.placement([work, stage.at("srvc")]) == proof.named(usb)
    stage.reset()
    stage.give(usb, stage.identity(stage.at("cliup/cli")))
    stage.mount(usb)
    stage.linux = False
    assert stage.placement(raw=b"missing") == "" and stage.placement(kind="hook") == "", "example E1: without a mount table the reported case is accepted"
    stage.linux = True
    stage.reset()


def bound_rows(stage: object, bind: object) -> None:
    """The rows of a real mount, with a function that mounts one directory on another and returns one that undoes it."""
    work, usb = stage.at("work"), stage.at("work/usb")
    for source, point, root in ((stage.at("cliup/cli"), usb, work), (stage.at("spare/x"), stage.at("view/dir"), stage.at("view/dir"))):
        undo = bind(source, point)
        for consumer in ("start", "guide", "codex", "dsh"):
            stage.refuses(consumer, [root], proof.named(point))
        undo()
    for source, point, code in ((stage.at("keysup/keys"), stage.at("outer/shared/plain"), SHARED),
                                (stage.physical / "state", stage.at("outer/shared"), PRIVATE),
                                (stage.physical / "mandates", stage.at("outer/shared"), PRIVATE)):
        undo = bind(source, point)
        assert stage.staging() == code
        undo()


def test_real_mounts(base: Path, real: str) -> None:
    """Real bind mounts meet the unmodified blocks where the host permits them. The same rows run with supplied ones everywhere."""
    stage = proof.Stage(base, proof.Checks(), real)

    def supplied(source: Path, point: Path) -> object:
        stage.give(point, stage.identity(source))
        stage.mount(point)
        return stage.reset

    bound_rows(stage, supplied)
    ok("SC-020 rows of a bind mount with supplied identities and lines")
    space = ["unshare", "--map-root-user", "--mount"]
    probe = subprocess.run([*space, "true"], capture_output=True, text=True)
    if probe.returncode:
        guidance.not_run("SC-012 SC-020 the same rows with a real mount and the unmodified blocks", probe.stderr.strip())
    else:
        place = base / "mounted"
        place.mkdir()
        done = subprocess.run([*space, sys.executable, "-I", __file__, "--mounted", str(place), real], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        ok("SC-012 SC-020 the same rows with a real mount and the unmodified blocks")
    host_view(base)


def host_view(base: Path) -> None:
    """A directory that the host itself shows at two paths, where it does. This is no evidence for the reported case."""
    world, view = proof.World(base, proof.Checks()), Path("/bin")
    if view.is_symlink() or not os.path.samestat(os.stat(view), os.stat("/usr/bin")):
        guidance.not_run("SC-012 a second mount of the host", "/bin and /usr/bin are no two mounts of one directory here")
        return
    world.private.append(Path("/usr/bin/env"))
    assert world.staging(view) == PRIVATE
    ok("SC-012 a second mount of the host: with a file of /usr/bin listed, /bin is refused as its view")


def mounted(place: str, real: str) -> int:
    """Run the rows of a real mount in a namespace of its own."""
    stage = proof.Stage(Path(place), proof.Checks(), real)
    stage.table = proof.WHOLE_HOST

    def bind(source: Path, point: Path) -> object:
        subprocess.run(["mount", "--bind", source, point], check=True)
        return lambda: subprocess.run(["umount", point], check=True)

    bound_rows(stage, bind)
    return 0


def staged(stage: object, shared: object, code: str, removal: tuple = (), **options) -> None:
    """One staging trial: this refusal from the published check, and acceptance without the removed part."""
    assert stage.staging(shared, **options) == code, (shared, code)
    assert not removal or proof.World.staging(stage, shared, *removal, **options) == "", (shared, removal)


def placed(stage: object, root: object, removal: tuple = (), kind: str = "mcp", refusal: str = "", **options) -> None:
    """One placement trial of the published blocks, and acceptance without the removed part."""
    assert stage.placement(root, kind=kind, **options) == (refusal or proof.EXPOSED), root
    assert not removal or proof.World.placement(stage, root, *removal, kind=kind, **options) == "", (root, removal)


def test_protected_members(base: Path, real: str) -> None:
    """Every protected directory of both homes refuses as the shared directory, above it, inside it and as a writable root."""
    stage = proof.Stage(base, proof.Checks(), real)
    at, shared, outer, plain, work = stage.at, stage.at("outer/shared"), stage.at("outer"), stage.at("outer/shared/plain"), stage.at("work")
    assert stage.staging() == stage.placement() == stage.placement(kind="hook") == ""
    homes = {"selected": stage.physical, "default": at(stage.default)}
    names = ("", *proof.MANAGED, "mandates/sub")
    members = {(home, name): (path / name, AREAS + NAMES if name in proof.MANAGED else AREAS if name else ()) for home, path in homes.items() for name in names}
    members |= {("unit", ""): (at("user/.config/systemd/user"), UNIT), ("listed", ""): (at("keysup/keys"), ()),
                ("name", ""): (at("namesup/names"), NAME_HOLDER)}
    for (home, name), (member, removal) in members.items():
        first = SHARED if home in homes and not name else PRIVATE
        for place, code in ((shared, first), (outer, first), (plain, ENTRY)):
            stage.give(place, stage.identity(member))
            staged(stage, None, code, removal)
            stage.reset()
        stage.give(work, stage.identity(member))
        placed(stage, None, removal, "mcp" if home == "selected" else "hook")
        if home == "default":
            assert proof.World.placement(stage, None, *DEFAULT_HOME) == "", (home, name)
        stage.reset()
        assert proof.World.staging(stage) == proof.World.placement(stage) == ""
    for place, thing, code in ((at("outer/shared/plain/note"), at("keysup/keys/agent.key"), ENTRY), (plain, at("keysup"), ENTRY),
                               (shared, at("keysup"), PRIVATE)):
        stage.give(place, stage.identity(thing))
        staged(stage, None, code, without("W") if code == ENTRY else ABOVE)
        stage.reset()
    stage.give(work, stage.identity(at("keysup")))
    placed(stage, None, ABOVE)
    stage.reset()
    stage.give(outer, stage.identity(at("keysup/keys")))
    staged(stage, None, PRIVATE, LISTED_HOLDERS)
    staged(stage, None, PRIVATE, INSIDE)
    stage.reset()
    ok(f"SC-012 protected directories: {len(members)} members in four positions, a listed file and the directories above it, nine removals")


def test_protected_forms(base: Path, real: str) -> None:
    """Hard links, linked and absent directories, unreadable metadata, private lists and mount points of protected things."""
    stage = proof.Stage(base, proof.Checks(), real)
    at, usb, default = stage.at, stage.at("work/usb"), stage.at(stage.default)
    twin = at("outer/shared/twin")
    for ledger in (stage.physical / "state" / "ledger", default / "state" / "ledger"):
        os.link(ledger, twin)
        staged(stage, None, ENTRY, AREAS)
        twin.unlink()
    hooks, target = default / "hooks", at("spare/hooks")
    hooks.rename(target)
    hooks.symlink_to(target)
    staged(stage, target, PRIVATE, NAMES)
    placed(stage, target, NAMES)
    hooks.unlink()
    target.rename(hooks)
    staged(stage, at("cliup/cli"), PRIVATE, CONFIRMED)
    for area in (stage.physical / "mandates" / "sub", default / "mandates" / "sub"):
        area.chmod(0)
        if not os.access(area, os.R_OK):  # a privileged account reads it all the same
            staged(stage, None, PRIVATE)
            assert proof.World.placement(stage) == proof.EXPOSED
        area.chmod(0o700)
    listed, search = stage.private, stage.search["mcp"]
    for private in ([], [at("keysup/keys/none")]):
        stage.private = private
        placed(stage, None, EMPTY_LIST if not private else UNRESOLVED)
    stage.private = listed
    assert stage.direct("mcp", [at("work")], "--", "mcp", search, stage.program, *listed).refusal == proof.EXPOSED, "a call without the second --"
    file = at("work/tool")
    file.write_text("inert\n")
    for point, thing in ((usb, stage.physical), (usb, default / "state"), (usb, at("user/.config/systemd/user")), (usb, at("keysup/keys")),
                         (usb, at("namesup/names")),
                         (usb, at("keysup")), (file, at("keysup/keys/agent.key"))):
        stage.give(point, stage.identity(thing))
        stage.mount(point, OWN)
        placed(stage, None, without("D", "M"), refusal=proof.named(point))
        assert proof.World.placement(stage, None, *without("D")) == proof.named(point), (point, thing)
        stage.reset()
    own_mount(stage, usb)
    assert stage.placement() == ""
    stage.reset()
    check_absent(stage)
    ok("SC-012 hard links to both ledgers, a linked hooks directory, the confirmed program, unreadable areas, lists, seven mount points and absent directories")


def check_absent(stage: object) -> None:
    """A directory above the place of an absent protected directory refuses, and one beside it does not."""
    at, usb = stage.at, stage.at("work/usb")
    unit, config, user = at("user/.config/systemd/user"), at("user/.config"), at("user")
    shutil.rmtree(unit)
    other = config / "other"
    other.mkdir()

    def rows(tried: Path) -> None:
        for kind in KINDS:
            placed(stage, tried, ABSENT, kind)
        staged(stage, tried, PRIVATE, ABSENT)

    rows(config)
    assert stage.placement(other) == stage.staging(other) == ""
    stage.give(usb, stage.identity(config))
    stage.mount(usb, OWN)
    assert proof.World.placement(stage, None, *without("D")) == stage.placement() == proof.named(usb)
    assert proof.World.placement(stage, None, *without("D", "M")) == ""
    stage.reset()
    shutil.rmtree(at(stage.default))
    shutil.rmtree(config)
    rows(user)
    shutil.rmtree(stage.physical / "public")
    assert stage.placement() == stage.staging() == "", "default home, unit directory and public absent"


def test_staging_mounts(base: Path, real: str) -> None:
    """Mount points inside the shared directory, tables that cannot be read, another device and another platform."""
    stage = proof.Stage(base, proof.Checks(), real)
    shared, plain, spaced = stage.at("outer/shared"), stage.at("outer/shared/plain"), stage.at("outer/shared/a b\\c")
    spaced.mkdir()
    for point in (plain, spaced):
        stage.mount(point, OWN)
        staged(stage, None, SHARED, without("T"))
        stage.reset()
        staged(stage, None, "")
    beside = stage.at("outer/shared-other")
    beside.mkdir()
    for point in (shared, beside):
        stage.mount(point, OWN)
        staged(stage, None, "")
        stage.reset()
    for raw in TABLES:
        staged(stage, None, SHARED, raw=raw)
    stage.linux = False
    staged(stage, None, "", raw=b"missing")
    for place, code in ((shared, PRIVATE), (plain, ENTRY)):
        stage.give(place, stage.identity(stage.physical / "state"))
        staged(stage, None, code, raw=b"missing")
        stage.supplied.clear()
    stage.linux = True
    stage.number(plain)
    staged(stage, None, SHARED, without("V"))
    stage.reset()
    staged(stage, None, "")
    ok("SC-012 staging: listed points, an escaped name, the shared directory itself, a sibling, four unreadable tables, no table and another device")


def test_review_guards(base: Path, real: str) -> None:
    """A linked root, a file that is no command, a linked file's directory, a linked unit directory and every rule for a table line are each needed."""
    stage = proof.Stage(base, proof.Checks(), real)
    at, usb, alias = stage.at, stage.at("work/usb"), stage.at("alias")
    alias.symlink_to(at("work"))
    stage.mount(usb)
    for kind in KINDS:
        placed(stage, alias, SPELLED_ROOT, kind, proof.named(usb))
    stage.reset()
    assert stage.placement(alias) == ""
    decoys, search = at("decoys"), stage.search["hook"]
    decoys.mkdir()
    (decoys / "python3").write_text("inert\n")
    (decoys / "python3").chmod(0o644)
    stage.search["hook"] = f"{decoys}:{search}"
    placed(stage, at("pyup/py"), ANY_ENTRY, "hook")
    assert stage.placement(kind="hook") == ""
    stage.search["hook"] = search
    part = at("realup/real/sub")
    part.mkdir()
    placed(stage, part, TARGET_HOLDERS)
    staged(stage, part, PRIVATE, TARGET_HOLDERS)
    unit, dots = at("user/.config/systemd/user"), at("dots")
    (dots / "units").mkdir(parents=True)
    unit.rename(dots / "units" / "user")
    unit.symlink_to(dots / "units" / "user")
    placed(stage, dots, SPELLED_AREA)
    assert stage.staging(dots) == PRIVATE and proof.World.staging(stage, dots, *SPELLED_AREA) == ENTRY, "staging still meets the entries"
    assert stage.placement() == stage.staging() == ""
    root = proof.mount_line("8:1", "/")
    for line, removal in LINES:
        placed(stage, None, removal, raw=root + line)
        staged(stage, None, SHARED, removal, raw=root + line)
    odd = at("work") / "a\x7fb"
    odd.mkdir()
    stage.mount(odd)
    shown, bare = proof.named(odd), proof.named(odd).replace("\\u007f", "\x7f")
    assert "\x7f" not in shown != bare and stage.placement() == shown
    assert [proof.World.placement(stage, None, *layers) for layers in (DELETE, ASCII, DELETE + ASCII)] == [shown, shown, bare], "either layer is enough"
    ok(f"SC-020 SC-021 linked root, file ahead of the interpreter, linked file and unit directory, {len(LINES)} table lines and a delete character, "
       "each changed without its part")


# Which numbered sentence of the guide speaks of a guard in a column. Its own words stand for the entries inside the shared directory.
SENTENCES = {"S1": {"H": "1 2", "K": "1 2 3", "L": "inside"}, "S2": {"H": "1 2", "K": "1 2"}, "S3": {"W": "inside", "T": "inside", "L": "inside"},
             "P2": {"B": "4", "A": "4", "D": "7"},
             "P1": {"B": "4", "A": "4", "G": "5", "R": "5", "D": "7"}, "P3": {"M": "6", "D": "7"}}
SECTION = ("### What Staging and Placement Refuse\n", "### Saving a Client Configuration\n")


def plain_words(text: str) -> str:
    return " ".join(text.replace("*", "").split())


def statements() -> list[str]:
    """The contract's two statements in pieces, as the guide words them, without the guard codes."""
    text = CONTRACT.read_text(encoding="utf-8")
    text = text[text.index("**First statement: what the checks refuse.**"):text.index("The examples are not all there are")]
    text = re.sub(r" \((?:(?:[A-Z]|`sentence\.[a-z-]+`)(?:, )?)+\)", "", text)
    text = text.replace("that the mount device rule judges where", "that sentence 7 covers, where").replace("below another holder.",
                                                                                                            "below another directory named there.")
    lines = text.split("\n")
    numbered = [plain_words(line) for line in lines if re.match(r"[1-7]\. ", line)]
    examples = [plain_words(" ".join(re.fullmatch(r"\| (E\d+) \| (.*) \|", line).groups())).replace(" ", ". ", 1) for line in lines if line.startswith("| E")]
    second, = re.findall(r'says, next to the first: "([^"]*)"', text)
    sentences = [part for line in lines if re.match(r"(A view of|Inside the shared|Placement also refuses)", line)
                 for part in re.split(r"(?<=\.) (?=[A-Z])", plain_words(line))]
    assert (len(numbered), len(examples)) == (7, 13)
    return [*numbered, *examples, *re.split(r"(?<=\.) (?=[A-Z])", second), *sentences]


def unsaid(text: str) -> list[str]:
    """Return every piece of the two statements that a guide does not say beside the checks."""
    said = plain_words(text[text.index(SECTION[0]):text.index(SECTION[1])])
    return [piece for piece in statements() if piece not in said]


def test_guide_statements(base: Path, real: str) -> None:
    """The guide makes both statements in full, every sentence has its cells, and what it calls not checked is accepted."""
    guide = guidance.QUICKSTART_DOC.read_text(encoding="utf-8")
    assert unsaid(guide) == []
    start, words = guide.index(SECTION[0]), statements()
    for number, piece in enumerate(words):
        lines = guide[start:].split("\n")
        at = next(place for place, line in enumerate(lines) if piece in plain_words(line))
        left = guide[:start] + "\n".join(lines[:at] + [plain_words(lines[at]).replace(piece, "")] + lines[at + 1:])
        assert piece in unsaid(left), (number, piece)
    spoken = {(column, guard): SENTENCES[column][guard] for (_, _, column), cell in contract_tables().items() for guards, _,
              _ in clauses(cell) for guard in guards}
    assert set(" ".join(spoken.values()).split()) == {*"1234567", "inside"}, "each numbered sentence has a refusing cell and each refusing cell a sentence"
    stage = proof.Stage(base, proof.Checks(), real)
    check_display(stage)
    check_lists(stage)
    check_hard_links(stage)
    ok(f"SC-022 guide statements: {len(words)} pieces beside the checks, sentences and cells both ways, display, lists, an unrelated mount and hard links")
    check_examples(base)
    ok("SC-022 examples of what is not checked: E1, E2, E3, E6, E8, E10, E11 and E13 accepted, each with a refused control")


def check_display(stage: object) -> None:
    """The path of the shared directory and a given name must be displayable. The names of the entries are not tested."""
    odd, shared = stage.at("outer/bad\u202e"), stage.at("outer/shared")
    odd.mkdir()
    assert stage.staging(odd) == stage.staging(name="a\u200f") == "adoption.staging.display"
    assert proof.World.staging(stage, odd, *DISPLAY_RULE) == SHARED and proof.World.staging(stage, None, *DISPLAY_RULE, name="a\u200f") == ""
    (shared / "a\u200f").write_text("inert\n")
    staged(stage, None, "")
    (shared / "a\u200f").unlink()


def check_lists(stage: object) -> None:
    """An empty list and an unresolved file refuse in both checks, and the wrapper's count stands before the empty list refusal."""
    listed, command = stage.private, 'handfest_check_staging "$@"' + stage.STAGED
    stage.bench.program = stage.program_text
    count = ("  [[ $# -ge 3 ]] || return 1\n  _hf_adopt_bound 2 staging", "  _hf_adopt_bound 2 staging")
    runs = [stage.bench.do(command, (stage.at("outer/shared"), "*"), changes=(*stage.supply(None), *changes))
            for changes in ((), (count,), EMPTY_LIST, (count, *EMPTY_LIST))]
    assert [(done.refusal, done.status != 0, done.out == b"") for done in runs] == [("", True, True), (PRIVATE, True, True), ("", True, True),
                                                                                    ("", False, False)]
    stage.private = [stage.at("keysup/keys/none")]
    staged(stage, None, PRIVATE, UNRESOLVED)
    placed(stage, None, UNRESOLVED)
    stage.private = []
    placed(stage, None, EMPTY_LIST)
    stage.private = listed
    stage.mount(stage.at("work/usb"))
    placed(stage, None, without("D"), refusal=proof.named(stage.at("work/usb")))
    stage.reset()


def check_hard_links(stage: object) -> None:
    """A second hard link to a file of a home, the unit directory, the confirmed program or a listed file refuses."""
    at, twin = stage.at, stage.at("outer/shared/twin")
    for file in (stage.bench.ledger, at(stage.default) / "state" / "ledger", at("user/.config/systemd/user/h.service"), at("cliup/cli/handfest")):
        os.link(file, twin)
        stage.bind()
        staged(stage, None, ENTRY, without("W"))
        twin.unlink()
    os.link(at("keysup/keys/agent.key"), twin)
    staged(stage, None, PRIVATE, without("N", "W"))
    twin.unlink()
    os.link(at("keysup/keys/agent.key"), at("work/twin"))
    placed(stage, None, without("N"))
    at("work/twin").unlink()
    staged(stage, None, "")


def check_examples(base: Path) -> None:
    """Accepted cases of the guide's examples, each beside the same fixture with the thing where a cell covers it."""
    checks = proof.Checks()
    for linux in (True, False):
        world = proof.World(base, checks)
        world.linux, at = linux, world.at
        os.link(at("keysup/keys/recovery.key"), at("outer/shared/r"))
        os.link(at("keysup/keys/recovery.key"), at("work/r"))
        assert world.staging() == world.placement() == "", "E8"
        os.link(world.private[0], at("work/k"))
        assert world.placement() == proof.EXPOSED
        at("work/k").unlink()
        at("work/k").symlink_to(at("keysup/keys/agent.key"))
        at("namesup/names/key").symlink_to(at("work/k"))
        world.private.append(at("namesup/names/key"))
        assert world.placement() == "", "E10"
        at("work/home").symlink_to(world.physical)
        world.home = at("work/home")
        world.bind()
        assert world.placement() == proof.EXPOSED
        check_views(proof.World(base, checks), linux)


def check_views(world: object, linux: bool) -> None:
    """Examples E1, E2, E3, E6, E11 and E13 with supplied identities and lines."""
    world.linux, at, shared, plain, usb = linux, world.at, world.at("outer/shared"), world.at("outer/shared/plain"), world.at("work/usb")
    parts = [at(name) for name in ("keysup/keys/part", "pyup/py/part", "srvh/links/part")]
    for part in parts:
        part.mkdir()
    for part in parts[1:]:
        assert world.placement(part, kind="hook") == "" and world.placement(part.parent, kind="hook") == proof.EXPOSED, "a part of a holder that is no mount"
    world.give(shared, world.identity(parts[0]))
    assert world.staging() == "", "E3"
    world.give(shared, world.identity(parts[0].parent))
    assert world.staging() == PRIVATE
    world.supplied.clear()
    for thing in ("pyup/py", "pyup/py/python3"):
        place = plain if thing == "pyup/py" else plain / "note"
        world.give(place, world.identity(at(thing)))
        assert world.staging() == "" and world.staging(at("pyup/py")) == "", "E2"
        world.supplied.clear()
    world.give(plain, world.identity(at("cliup/cli")))
    assert world.staging() == ENTRY
    world.supplied.clear()
    for place in (shared, *[plain] * (not linux)):
        world.give(place, world.identity(at("srvh")))
        if linux:
            world.mount(place)
        assert world.staging() == "", "E13"
        (place / "link").symlink_to(at("outer"))
        assert world.staging() == SHARED and world.staging(None, *without("L")) == ""
        (place / "link").unlink()
        world.supplied.clear()
        del world.lines[1:]
    if linux:
        world.mount(at("keysup/keys/part"), "8:1")
        assert world.placement() == "", "E6"
        world.mount(at("work/usb"), "8:1")
        assert world.placement() == proof.named(usb)
        del world.lines[1:]
        world.mount(Path("/elsewhere"), "96:1")
        own_mount(world, usb, system="96:1")
        assert world.placement(None, *ROOT_LINK) == "", "E11"
        world.mount(at("keysup/keys/part"), "96:1")
        assert world.placement(None, *ROOT_LINK) == proof.named(usb)
        return
    world.give(usb, world.identity(at("cliup/cli")))
    world.give(at("work"), (7777, 1))
    assert world.placement() == "", "E1"
    world.give(at("work"), world.identity(at("cliup/cli")))
    assert world.placement() == proof.EXPOSED
    world.supplied.clear()
    for place, run in ((plain, world.staging), (at("work"), world.placement)):
        world.give(place, world.identity(at("keysup/keys/part")))
        assert run() == "", "E3 without a mount table"
        world.give(place, world.identity(at("keysup/keys")))
        assert run() == (ENTRY if place == plain else proof.EXPOSED)
        world.supplied.clear()


def test_isolation(base: Path, real: str) -> None:
    """Shared directories, private files and enforcement files stay physically apart."""
    bench = Bench(base, real)
    default, shared = bench.home.user / ".handfest", bench.home.base / "shared"
    shared.mkdir()
    agent = bench.home.keys / "agent.key.json"
    agent.write_text("inert\n")
    command = 'handfest_check_staging "$@" && printf "%s\\n%s" "$handfest_staging" "$handfest_resource_q"'

    def staging(path: object, name: str = "*", private: tuple = (), code: str = "") -> None:
        operands = (path, name, bench.home.signer, agent, *private)
        if code:
            assert bench.stops("adoption.staging." + code, command, operands).out == b""
        else:
            physical = os.path.realpath(path)
            assert bench.passes(command, operands).out.decode() == physical + "\n" + quoted(f"{physical}/{name}")

    staging(shared)
    staging(shared, "notes.txt")
    (bench.home.base / "shared-sibling").mkdir()
    staging(bench.home.base / "shared-sibling")
    alias = bench.home.base / "alias"
    alias.symlink_to(shared)
    staging(alias)
    for home in (bench.root, default):
        for path in (home, home / "mandates", home.parent):
            path.mkdir(exist_ok=True)
            staging(path, code="shared")
        alias.unlink()
        alias.symlink_to(home / "mandates")
        staging(alias, code="shared")
    for path in ("relative", str(shared) + "*", f"{shared}/bad\u202e"):
        staging(path, code="display")
    staging(shared / "missing", code="shared")
    for name in ("", ".", "..", "a/b", "a*", "a\u200f"):
        staging(shared, name, code="display")
    for character in DISPLAY:
        real_parent = bench.home.base / f"odd{character}"
        real_parent.mkdir()
        alias.unlink()
        alias.symlink_to(real_parent)
        staging(alias, code="shared")
    staging(shared, private=(shared.parent / "missing key",), code="private")
    (shared / "key").write_text("inert\n")
    staging(shared, private=(shared / "key",), code="private")
    (bench.home.base / "key alias").symlink_to(shared / "key")
    staging(shared, private=(bench.home.base / "key alias",), code="private")
    (shared / "key").unlink()
    os.link(agent, bench.home.base / "agent twin")
    staging(shared, code="private")
    (bench.home.base / "agent twin").unlink()
    (shared / "link").symlink_to("/nonexistent")
    staging(shared, code="shared")
    (shared / "link").unlink()
    staging(shared)
    placed = 'handfest_check_placement "$@"'
    other, inside = bench.home.base / "writable", bench.root / "mandates"
    other.mkdir()
    alias.unlink()
    alias.symlink_to(bench.root)
    program = bench.stand_ins / "handfest-mcp"
    trusted = ("--", "mcp", f"{bench.stand_ins}:/usr/bin:/bin", program, "--", bench.home.signer)
    bench.passes(placed, (other, shared, *trusted))
    for roots in ((bench.home.base,), (other, inside), (other, alias), (other, bench.root / "state"), (bench.stand_ins,), (other, bench.home.base / "none"),
                  ()):
        bench.stops("adoption.placement.exposed", placed, (*roots, *trusted))
    ok("SC-008 staging and enforcement placement: both homes, both directions, aliases, siblings, 14 display characters and private files")


TRIALS = (test_isolation, test_closed_table, test_recorded_pairs, test_mount_devices, test_mounts_below_holders, test_real_mounts,
          test_protected_members, test_protected_forms, test_review_guards, test_staging_mounts, test_guide_statements)


def main() -> int:
    if sys.argv[1:2] == ["--mounted"]:
        return mounted(*sys.argv[2:])
    return proof.run_trials("OPERATOR-PLACEMENT", TRIALS)


if __name__ == "__main__":
    raise SystemExit(main())

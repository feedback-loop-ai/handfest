#!/usr/bin/env python3
"""Show that the release matrix reports what it must, with synthetic items, stand-in tools and real defects."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("release-matrix", ROOT / "scripts/release-matrix.py")
matrix = importlib.util.module_from_spec(SPEC)
sys.modules["release-matrix"] = matrix
SPEC.loader.exec_module(matrix)
checks, packages = matrix.load("release-checks"), matrix.load("release-packages")
Item, Result = matrix.Item, matrix.Result
GIT = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
       "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_EMAIL": "t@example.invalid"}

# Stands in for nfpm and the RPM tools. Its .rpm is a JSON file. STUB_CHANGE names one defect.
STUB = r'''#!/usr/bin/env python3
import base64, gzip, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, time
name, args, change = pathlib.Path(sys.argv[0]).name, sys.argv[1:], os.environ.get("STUB_CHANGE", "")
def digest(data): return hashlib.sha256(data).hexdigest()
def nfpm():
    if args == ["--version"]:
        return print("nfpm " + os.environ["STUB_VERSION"])
    form, target = args[args.index("--packager") + 1], args[args.index("--target") + 1]
    text, epoch = pathlib.Path("rendered.yaml").read_text(), os.environ.get("SOURCE_DATE_EPOCH")
    version = re.search(r'^version: "(.+)"', text, re.M)[1].replace("-", "~", 1) if change != "version" else "9.9.9"
    if form == "rpm": version = version.replace("-", "_")
    files = [(s, d, int(m, 8)) for s, d, m in re.findall(r'src: "(.+)"\n\s+dst: "(.+)"\n\s+file_info:\n\s+mode: (\d+)', text)]
    if change == "missing": files.pop()
    if change == "extra": files.append(("LICENSE-MIT", "/usr/share/doc/handfest/other", 0o644))
    if change == "mode": files[0] = (*files[0][:2], 0o700)
    held = {d: (pathlib.Path(s).read_bytes() + (b"x" if change == "altered" and i == 0 else b""), m) for i, (s, d, m) in enumerate(files)}
    arch = {"deb": "amd64", "rpm": "x86_64"}[form] if change != "architecture" else "arm64"
    needed = "2.39" if change != "dependency" else "2.17"
    stamp = "same" if epoch and change != "unstable" else str(time.time_ns())
    if form == "rpm":
        body = {n: [base64.b64encode(b).decode(), m] for n, (b, m) in held.items()}
        owner = "root" if change != "owner" else "user"
        pathlib.Path(target).write_text(json.dumps({"files": body, "arch": arch, "glibc": needed, "version": version, "stamp": stamp, "owner": owner}))
        return
    with tempfile.TemporaryDirectory() as root:
        os.chmod(root, 0o755)
        for n, (b, m) in held.items():
            path = pathlib.Path(root + n); path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b); path.chmod(m)
        control = pathlib.Path(root, "DEBIAN"); control.mkdir(); control.chmod(0o755)
        (control / "control").write_text(f"Package: handfest\nVersion: {version}-1\nArchitecture: {arch}\nDepends: libc6 (>= {needed})\n"
                                         f"Maintainer: t <t@example.invalid>\nDescription: s {stamp}\n")
        owner = ["--root-owner-group"] if change != "owner" else []
        subprocess.run(["dpkg-deb", *owner, "--build", root, target], check=True, stdout=subprocess.DEVNULL)
def load(path): return json.loads(pathlib.Path(path).read_text())
def rpm():
    held = load(args[-1])
    if "--requires" in args: return print(f"glibc >= {held['glibc']}")
    query = args[args.index("--qf") + 1]
    if "FILENAMES" in query:
        for n, (_, m) in held["files"].items(): print(f"{n} {0o100000 | m:o} {held['owner']} {held['owner']}")
    else: print({"%{ARCH}": held["arch"], "%{VERSION}": held["version"]}[query], end="")
def rpm2cpio():
    with tempfile.TemporaryDirectory() as root:
        for n, (b, m) in load(args[0])["files"].items():
            path = pathlib.Path(root + n); path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(base64.b64decode(b))
        names = "\n".join(str(p.relative_to(root)) for p in pathlib.Path(root).rglob("*") if p.is_file())
        sys.stdout.buffer.write(subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=root, input=names.encode(), capture_output=True, check=True).stdout)
def createrepo_c():
    package = next(pathlib.Path(".").glob("*.rpm")); data = package.read_bytes()
    size = len(data) + (1 if change == "index" else 0)
    plain = (f'<metadata xmlns="http://linux.duke.edu/metadata/common"><package type="rpm"><arch>{load(package)["arch"]}</arch>'
             f'<version ver="{load(package)["version"]}"/><checksum type="sha256">{digest(data)}</checksum><size package="{size}"/><location href="{package}"/></package></metadata>').encode()
    packed = gzip.compress(plain, mtime=0); pathlib.Path("repodata").mkdir(); pathlib.Path("repodata/primary.xml.gz").write_bytes(packed)
    wrong = "0" * 64 if change == "repomd" else digest(packed)
    pathlib.Path("repodata/repomd.xml").write_text(f'<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><checksum>{wrong}</checksum>'
        f'<open-checksum>{digest(plain)}</open-checksum><location href="repodata/primary.xml.gz"/></data></repomd>')
{"nfpm": nfpm, "rpm": rpm, "rpm2cpio": rpm2cpio, "createrepo_c": createrepo_c}[name]()
'''


def git(root, *arguments):
    subprocess.run(["git", "-C", str(root), *arguments], env=os.environ | GIT, check=True, capture_output=True)


class Temporary(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def context(self, clone, **env):
        """Return a context as the driver makes it, with stand-in programs as both release builds."""
        out = self.work / "out"
        out.mkdir()
        context = matrix.Context(clone, "0" * 40, self.work, out, [self.work])
        context.env |= env
        programs = self.work / "programs"
        programs.mkdir()
        for name in checks.PROGRAMS:
            (programs / name).write_text(f"synthetic {name}")
            (programs / name).chmod(0o755)
        context.release_builds = [programs, programs]
        return context


class Driver(Temporary):
    def setUp(self):
        super().setUp()
        self.repo = self.work / "repo"
        self.repo.mkdir()
        (self.repo / "file").write_text("kept\n")
        git(self.repo, "init", "-q")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "synthetic")

    def run_matrix(self, *items):
        self.out = self.work / "results"
        code = matrix.run_matrix(items, self.repo, self.out, [self.work], True)
        return code, {record["id"]: record for record in json.loads((self.out / "results.json").read_text())["results"]}

    def test_outcomes_and_exit_status(self):
        count = self.work / "count"

        def stops(_):
            raise RuntimeError("stopped")

        items = [
            Item("good", ["bash", "-c", f"echo x >> {count}; echo changed > file; touch $HOME/release-matrix-trace"]),
            Item("bad", ["bash", "-c", f"echo x >> {count}; echo the reason; exit 3"]),
            Item("tool", ["true"], tools=("no-such-tool",)), Item("part", ["echo", "NOT RUN: no data"]),
            Item("stops", stops), Item("silent", lambda _: Result("failed")), Item("suite", ["true"], suite=True)]
        code, found = self.run_matrix(*items)
        self.assertEqual(code, 1)
        self.assertEqual({name: record["outcome"] for name, record in found.items()}, {
            "good": "passed", "bad": "failed", "tool": "not run", "part": "not run", "stops": "failed",
            "silent": "failed", "suite": "passed"})
        self.assertEqual(found["bad"]["reason"], "exit 3: the reason")
        self.assertEqual(found["tool"]["reason"], "missing tool: no-such-tool")
        self.assertIn("TMPDIR on ", found["suite"]["notes"][0])
        self.assertEqual({len(record["revision"]) for record in found.values()}, {40})
        self.assertEqual(count.read_text(), "x\nx\n")
        self.assertEqual((self.repo / "file").read_text(), "kept\n")
        self.assertFalse((Path.home() / "release-matrix-trace").exists())
        self.assertEqual(self.run_matrix(items[0], items[2])[0], 0)

    def test_a_background_run_gives_the_checks_a_working_interrupt(self):
        before = signal.signal(signal.SIGINT, signal.SIG_IGN)
        self.addCleanup(signal.signal, signal.SIGINT, before)
        check = "import signal, sys; sys.exit(signal.getsignal(signal.SIGINT) is signal.SIG_IGN)"
        self.assertEqual(self.run_matrix(Item("interrupt", [sys.executable, "-c", check], aside=True))[0], 0)

    def test_changed_and_untracked_files_are_refused(self):
        for name in ("file", "new"):
            with self.subTest(name=name):
                (self.repo / name).write_text("other\n")
                with self.assertRaises(matrix.Refused):
                    matrix.run_matrix([Item("good", ["true"])], self.repo, self.work / "none", [self.work])
                git(self.repo, "checkout", "--", "file")
        self.assertFalse((self.work / "none").exists())


class Logic(Temporary):
    def test_channels(self):
        lines = [f"PASS: channel {name}: checked" for name in checks.CHANNELS]
        self.assertEqual(checks.combine(checks.channel_results("\n".join(lines))).outcome, "passed")
        self.assertEqual(checks.combine(checks.channel_results("\n".join(lines[1:]))).outcome, "failed")
        skipped = "\n".join([*lines[:2], "SKIPPED channel apt: needs gpg", *lines[3:]])
        self.assertEqual(checks.combine(checks.channel_results(skipped)), Result("not run", "apt: needs gpg"))

    def test_homes(self):
        homes = []
        for name in ("one", "two"):
            programs, home = self.work / name / "bin", self.work / name / "home"
            programs.mkdir(parents=True)
            home.mkdir()
            for program in checks.PROGRAMS:
                (programs / program).write_text(program)
            (home / "profile.json").write_text(json.dumps(
                {key: f"{home}/{key}" for key in ("mandates_dir", "ledger_path", "policy_map_path")}))
            (home / f"reader.published.1.{len(homes)}").write_text("")
            homes.append((programs, home))
        self.assertEqual(checks.compare_homes(*homes), [])
        (homes[1][1] / "SKILL.md").write_text(f"use {homes[0][1]}")
        self.assertIn("SKILL.md names the default home", checks.compare_homes(*homes))
        (homes[1][1] / "SKILL.md").unlink()
        (homes[1][1] / "profile.json").chmod(0o640)
        (homes[1][0] / "handfest-exec").write_text("other")
        found = checks.compare_homes(*homes)
        self.assertIn("program handfest-exec", found)
        self.assertTrue([text for text in found if text.startswith("profile.json: ")], found)

    def test_unequal_builds_fail(self):
        context = self.context(ROOT)
        self.assertEqual(checks.repro_programs(context).outcome, "passed")
        other = Path(shutil.copytree(context.release_builds[0], self.work / "other"))
        (other / "handfest").write_text("other")
        context.release_builds = [context.release_builds[0], other]
        self.assertEqual(checks.repro_programs(context).reason, "programs differ: handfest")
        self.assertEqual(checks.repro_archives(context).reason, "archives of equal programs differ")

    def test_hooks_leave_out_only_the_rows_with_real_mounts(self):
        folder = self.work / "clone/plugins/tests"
        folder.mkdir(parents=True)
        context = self.context(self.work / "clone")
        for line, outcome in (("PASS: a", "passed"), (f"{checks.MOUNTS}a second mount: refused", "passed"),
                              ("NOT RUN: a part: no reason", "not run"), (f"NOT RUN: a part: {checks.NEEDS_TREE}", "not run"),
                              ("exit 1", "failed")):
            with self.subTest(line=line):
                (folder / "test-hooks.sh").write_text(line if line == "exit 1" else f"echo '{line}'")
                self.assertEqual(checks.hooks(context).outcome, outcome)
                shutil.rmtree(self.work / "legacy-hooks")
        (folder / "test-operator-placement.py").write_text(f"print('{checks.MOUNTS}a second mount: refused')")
        self.assertEqual(checks.hooks_mounts(context).outcome, "not run")

    def test_packaged_tests_may_miss_only_the_named_file(self):
        """A stub cargo reports the files that its list names until they are there."""
        clone, tools = self.work / "clone", self.work / "tools"
        tools.mkdir()
        (tools / "cargo").write_text('#!/bin/sh\n[ "$1" = build ] && exit 0\nbad=0\nfor f in $NEEDED; do [ -e "tests/$f" ] || '
                                     '{ echo "error: couldn\'t read \\`tests/$f\\`: No such file"; bad=101; }; done\n'
                                     'echo "test a::b ... ok"\nexit $bad\n')
        (tools / "cargo").chmod(0o755)
        for name in (checks.DOCUMENT, "crates/other/file"):
            (clone / name).parent.mkdir(parents=True)
            (clone / name).write_text(name)
        context = self.context(clone, PATH=f"{tools}:{os.environ['PATH']}")
        document = f"../../../{checks.DOCUMENT}"
        for number, (needed, allowed, outcome) in enumerate((
            (document, [checks.DOCUMENT], "passed"), ("", [], "passed"), ("", [checks.DOCUMENT], "failed"),
            (f"{document} ../../other/file", [checks.DOCUMENT], "failed"), (document, [], "failed"))):
            with self.subTest(needed=needed, allowed=allowed):
                place = self.work / f"place{number}"
                crate = place / "crates/c-0.1.0"
                (crate / "tests").mkdir(parents=True)
                context.env["NEEDED"] = needed
                result = checks.packaged_tests(context, "p", place, crate, [], allowed, [])
                self.assertEqual(result.outcome, outcome, result)
        self.assertEqual(checks.missing_files("couldn't read `tests/../../other/file`: No", "c-0.1.0"), ["crates/other/file"])

    def test_observation_rows(self):
        row = {"tests": ["a"], "items": ["i"], "read": []}
        both, passed = [{"a"}, {"a"}], {"i": "passed"}
        self.assertEqual(checks.judge_row(row, both, passed)[0], "held")
        for changed, names, outcomes in (
            (row, [{"a"}, set()], passed), (row, both, {"i": "failed"}), (row, both, {"i": "not run"}), (row, both, {}),
            (row | {"partial": "the other half"}, both, passed), ({"tests": [], "items": [], "read": []}, both, passed)):
            self.assertEqual(checks.judge_row(changed, names, outcomes)[0], "open")
        self.assertEqual(checks.PASSED.findall("test a::b ... ok\ntest c ... FAILED\ntest d ... ignored\n"), ["b"])
        rows = json.loads((ROOT / "scripts/release-observations.json").read_text())
        self.assertEqual([len({(r["ruling"], r["id"]) for r in rows[g]}) for g in ("core", "release")], [23, 16])
        sources = "\n".join(path.read_text(encoding="utf-8") for path in (ROOT / "crates").rglob("*.rs"))
        named = {name for group in checks.GROUPS for row in rows[group] for name in row["tests"]}
        self.assertEqual([name for name in sorted(named) if f"fn {name}(" not in sources], [])

    def test_observations_item(self):
        rows = {group: [{"ruling": "1", "id": group, "severity": "low", "tests": ["a"], "items": [], "read": []}]
                for group in checks.GROUPS}
        del rows["linked"][0]["ruling"], rows["linked"][0]["severity"]
        rows["linked"][0]["tests"] = ["b"]
        (self.work / "scripts").mkdir()
        (self.work / "scripts/release-observations.json").write_text(json.dumps(rows))
        for passed, outcome in (({"a", "b"}, "passed"), ({"a"}, "failed")):
            context = SimpleNamespace(clone=self.work, out=self.work, results=[], named_tests=[(passed, 0), (passed, 0)])
            result = checks.observations(context)
            self.assertEqual(result.outcome, outcome, result)
        self.assertIn("linked linked (none stated): b: not passed in both configurations", result.reason)

    def test_one_failed_run_of_a_doubled_suite_decides(self):
        rows = {group: [{"id": group, "tests": [], "items": ["suite"], "read": []}] for group in checks.GROUPS}
        (self.work / "scripts").mkdir()
        (self.work / "scripts/release-observations.json").write_text(json.dumps(rows))
        for outcomes, outcome in ((("passed", "passed"), "passed"), (("failed", "passed"), "failed"),
                                  (("passed", "failed"), "failed"), (("not run", "passed"), "failed")):
            with self.subTest(outcomes=outcomes):
                results = [{"id": "suite", "outcome": each} for each in outcomes]
                context = SimpleNamespace(clone=self.work, out=self.work, results=results, wait=lambda _: None,
                                          named_tests=[(set(), 0), (set(), 0)])
                self.assertEqual(checks.observations(context).outcome, outcome)


class Packages(Temporary):
    """The outcome rules of the unsigned package check. Nothing here says how the real tools behave."""

    TOOLS = ("nfpm", "rpm", "rpm2cpio", "createrepo_c")
    HOST = ("python3", "bash", "git", "gzip", "envsubst", "cpio", "dpkg-deb", "dpkg-scanpackages")

    def setUp(self):
        super().setUp()
        for tool in self.HOST:
            if not shutil.which(tool):
                print(f"NOT RUN: the package cases need {tool}")
                self.skipTest(f"{tool} is missing")

    def check(self, change="", version="", without=(), clone=ROOT):
        """Run the check once with stand-in tools on a path that holds nothing else."""
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        tools = self.work / "tools"
        tools.mkdir()
        for folder in ("/usr/bin", "/bin"):
            for path in Path(folder).iterdir():
                if path.name not in (*self.TOOLS, *without) and not os.path.lexists(tools / path.name):
                    (tools / path.name).symlink_to(path)
        for name in set(self.TOOLS) - set(without):
            (tools / name).write_text(STUB)
            (tools / name).chmod(0o755)
        wanted = (ROOT / "packaging/nfpm-version.txt").read_text().strip()
        context = self.context(clone, PATH=str(tools), STUB_CHANGE=change, STUB_VERSION=version or wanted)
        result = packages.repro_packages(context)
        left = [path for name in ("Packages", "Packages.gz", "repomd.xml") for path in self.work.rglob(name)]
        self.assertEqual(left, [])
        return result

    def test_complete_check_notes_the_difference_without_a_source_date(self):
        result = self.check()
        self.assertEqual(result.outcome, "passed", result.reason)
        text = " ".join(result.notes)
        for form in ("deb", "rpm"):
            self.assertIn(f"{form} without a source date: two builds differ", text)
            self.assertIn(f"{form} index", text)

    def test_a_pre_release_and_a_later_version_pass(self):
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
        for version in ("9.8.7", "9.8.7-rc.1", "9.8.7-rc-1"):
            with self.subTest(version=version):
                clone = Path(self.enterContext(tempfile.TemporaryDirectory())) / "clone"
                git(ROOT, "clone", "-q", "--shared", str(ROOT), str(clone))
                text = (ROOT / "Cargo.toml").read_text()
                own = f'[workspace.package]\nversion = "{manifest}"'
                self.assertEqual(text.count(own), 1)
                (clone / "Cargo.toml").write_text(text.replace(own, f'[workspace.package]\nversion = "{version}"'))
                result = self.check(clone=clone)
                self.assertEqual(result.outcome, "passed", result.reason)

    def test_missing_tools_and_other_versions_are_not_run(self):
        result = self.check(version="9.9.9")
        self.assertEqual((result.outcome, "nfpm 9.9.9 found, " in result.reason), ("not run", True))
        for tool in ("nfpm", "envsubst", "dpkg-scanpackages", "rpm", "rpm2cpio", "cpio", "createrepo_c"):
            with self.subTest(tool=tool):
                result = self.check(without=(tool,))
                self.assertEqual(result.outcome, "not run")
                self.assertIn(tool, result.reason)
        self.assertIn("deb contents, deb index", self.check(without=("rpm",)).reason)

    def test_defects_fail(self):
        for change, message in (
            ("unstable", "two builds with SOURCE_DATE_EPOCH differ"), ("missing", "files differ"), ("extra", "files differ"),
            ("altered", "other bytes"), ("mode", "mode 0700"), ("owner", "owner "), ("architecture", "architecture 'arm64'"),
            ("dependency", "C library dependency"), ("version", "deb version '9.9.9'"), ("version", "rpm version '9.9.9'"),
            ("version", "APT index entry differs"), ("version", "RPM index entry differs"), ("index", "RPM index entry differs"), ("repomd", "repomd.xml checksum")):
            with self.subTest(change=change):
                result = self.check(change)
                self.assertEqual(result.outcome, "failed", result)
                self.assertIn(message, result.reason)
        result = self.check("altered", without=("rpm",))
        self.assertEqual(result.outcome, "failed", "a missing tool must not hide a failed part")

    def test_a_wrong_apt_entry_fails(self):
        place = self.work / "index"
        place.mkdir()
        package = place / "handfest.deb"
        package.write_text("not a package")
        with self.assertRaises(packages.Broken):
            packages.deb_index(self.context(ROOT), package, place, "0.1.0")


class Help(Temporary):
    SCRIPT = ROOT / "scripts/compare-cli-help.py"

    def side(self, name, commands="  one  first\n", extra=""):
        folder = self.work / name
        folder.mkdir()
        for program in checks.PROGRAMS:
            body = f"Commands:\n{commands}\n" if program == "handfest" else "Usage\n"
            (folder / program).write_text(f'#!/bin/sh\ncase "$1" in --help) printf "{body}";; *) echo "sub $1{extra}";; esac\n')
            (folder / program).chmod(0o755)
        return folder

    def compare(self, base, head):
        done = subprocess.run([sys.executable, str(self.SCRIPT), "--base", str(base), "--head", str(head)],
                              capture_output=True, text=True, check=False)
        return done.returncode, done.stdout + done.stderr

    def test_exit_status(self):
        base = self.side("base")
        self.assertEqual(self.compare(base, self.side("same")), (0, "7 commands compared, 0 different\n"))
        code, text = self.compare(base, self.side("byte", extra="!"))
        self.assertEqual((code, "DIFFERENT: handfest one" in text), (1, True))
        code, text = self.compare(base, self.side("more", "  one  first\n  two  second\n"))
        self.assertEqual((code, "handfest two (listed on one side only)" in text), (1, True))
        gone = self.side("gone")
        (gone / "handfest-http").unlink()
        self.assertEqual(self.compare(base, gone)[0], 2)
        self.assertEqual(self.compare(self.side("none", ""), self.side("none2", ""))[0], 2)


class RealTable(Temporary):
    """The tracked items report a defect that is committed in a disposable clone."""

    def matrix(self, clone, *flags):
        done = subprocess.run([sys.executable, str(clone / "scripts/release-matrix.py"), "--out", str(self.work / "out"), *flags],
                              capture_output=True, text=True, check=False, env=os.environ | GIT)
        return done.returncode, done.stdout + done.stderr

    def clone(self, name):
        clone = self.work / name
        subprocess.run(["git", "clone", "-q", str(ROOT), str(clone)], env=os.environ | GIT, check=True)
        return clone

    def status(self, root):
        return subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True, text=True, check=True).stdout

    def test_committed_defects_are_reported(self):
        before = self.status(ROOT)
        for item, name, line in (("fmt", "crates/handfest-core/src/lib.rs", "\npub(crate)   fn  misformatted( ) {}\n"),
                                 ("documents", "README.md", "\nsudo apt-get install -y handfest\n")):
            with self.subTest(item=item):
                clone = self.clone(item)
                code, text = self.matrix(clone, "--only", item)
                self.assertEqual((code, f"PASSED   {item} " in text), (0, True), text)
                with (clone / name).open("a") as stream:
                    stream.write(line)
                code, text = self.matrix(clone, "--only", item)
                self.assertEqual((code, "uncommitted" in text), (2, True), text)
                git(clone, "commit", "-qam", "defect")
                code, text = self.matrix(clone, "--only", item)
                self.assertEqual((code, f"FAILED   {item} " in text), (1, True), text)
                self.assertEqual(self.status(clone), "")
        self.assertEqual(self.status(ROOT), before)

    def test_unknown_item_and_directory_are_refused(self):
        clone = self.clone("refusals")
        self.assertEqual(self.matrix(clone, "--only", "no-such-item")[0], 2)
        self.assertEqual(self.matrix(clone, "--tmpdir", str(self.work / "missing"))[0], 2)
        (clone / "untracked").write_text("")
        self.assertEqual(self.matrix(clone, "--only", "fmt")[0], 2)


if __name__ == "__main__":
    unittest.main()

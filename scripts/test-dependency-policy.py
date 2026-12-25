#!/usr/bin/env python3
"""Show that the dependency policy, its CI job and the tool installer refuse what they must.

Offline. Every changed input is a disposable copy. A case that needs a missing tool or advisory
database prints NOT RUN with its reason.
"""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
import mini_yaml  # noqa: E402

CHECKOUT = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"
CHECKS = ("licenses", "bans", "sources", "advisories")
SKIP = 'crate = "syn@2.0.119"'
CARGO_HOME = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
DATABASES = sorted((CARGO_HOME / "advisory-dbs").glob("advisory-db-*"))


def run(command, **options):
    """Run one command offline and return its exit status and combined output."""
    done = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
        env=os.environ | {"CARGO_NET_OFFLINE": "true"}, timeout=600, **options,
    )
    return done.returncode, done.stdout


def deny(tree, *checks):
    """Run the CI job's check on one tree, offline."""
    return run(["cargo-deny", "--offline", "--locked", "--all-features", "check", *checks], cwd=tree)


def need_tool():
    if not shutil.which("cargo-deny"):
        print("NOT RUN: cargo-deny is not installed")
        raise unittest.SkipTest("cargo-deny is not installed")


def need_database():
    if not DATABASES:
        print("NOT RUN: no local advisory database")
        raise unittest.SkipTest("no local advisory database")


class Copies(unittest.TestCase):
    """Cases that work on a disposable copy of the manifests and sources."""

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tree = self.work / "tree"
        for name in ("Cargo.toml", "Cargo.lock", "deny.toml", "rust-toolchain.toml"):
            self.tree.mkdir(exist_ok=True)
            shutil.copy2(ROOT / name, self.tree / name)
        shutil.copytree(ROOT / "crates", self.tree / "crates")

    def edit(self, name, old, new):
        text = (self.tree / name).read_text()
        self.assertIn(old, text)
        (self.tree / name).write_text(text.replace(old, new, 1))


class Policy(Copies):
    def setUp(self):
        need_tool()
        super().setUp()

    def test_present_policy_passes(self):
        need_database()
        code, output = deny(self.tree, *CHECKS)
        self.assertEqual(code, 0, output)
        self.assertIn("advisories ok, bans ok, licenses ok, sources ok", output)

    def test_duplicate_fails_without_the_exception(self):
        line = next(x for x in (ROOT / "deny.toml").read_text().splitlines() if SKIP in x)
        self.edit("deny.toml", line + "\n", "")
        code, output = deny(self.tree, "bans")
        self.assertNotEqual(code, 0)
        self.assertRegex(output, r"found 2 duplicate entries for crate 'syn'")

    def test_exception_is_for_one_version(self):
        self.edit("deny.toml", SKIP, 'crate = "syn@2.0.118"')
        code, output = deny(self.tree, "bans")
        self.assertNotEqual(code, 0)
        self.assertRegex(output, r"found 2 duplicate entries for crate 'syn'")

    def test_second_duplicate_fails(self):
        other = self.work / "other-itoa"
        (other / "src").mkdir(parents=True)
        (other / "src/lib.rs").write_text("")
        (other / "Cargo.toml").write_text(
            '[package]\nname = "itoa"\nversion = "0.0.1"\nedition = "2021"\nlicense = "MIT"\n[workspace]\n')
        self.edit("crates/handfest-cli/Cargo.toml", "[dependencies]\n",
                  f'[dependencies]\nother-itoa = {{ package = "itoa", path = "{other}", version = "0.0.1" }}\n')
        code, output = run(["cargo", "metadata", "--offline", "--format-version", "1"], cwd=self.tree)
        self.assertEqual(code, 0, output[-2000:])
        code, output = deny(self.tree, "bans")
        self.assertNotEqual(code, 0)
        self.assertRegex(output, r"found 2 duplicate entries for crate 'itoa'")
        self.assertNotRegex(output, r"duplicate entries for crate 'syn'")

    def test_other_advisories_fail(self):
        need_database()
        for kind, informational in (("vulnerability", ""), ("unmaintained", 'informational = "unmaintained"\n'),
                                    ("unsound", 'informational = "unsound"\n')):
            with self.subTest(kind=kind):
                home = self.work / f"home-{kind}"
                copy = home / "advisory-dbs" / DATABASES[0].name
                shutil.copytree(DATABASES[0], copy)
                for name in ("registry", "bin"):
                    (home / name).symlink_to(CARGO_HOME / name)
                (copy / "crates/itoa").mkdir(exist_ok=True)
                (copy / "crates/itoa/RUSTSEC-2026-9999.md").write_text(
                    '```toml\n[advisory]\nid = "RUSTSEC-2026-9999"\npackage = "itoa"\ndate = "2026-12-01"\n'
                    f'{informational}[versions]\npatched = []\n```\n\n# Synthetic\n\nA synthetic advisory.\n')
                code, output = run(["env", f"CARGO_HOME={home}", "cargo-deny", "--offline", "--locked",
                                    "--all-features", "check", "advisories"], cwd=self.tree)
                self.assertNotEqual(code, 0, output)
                self.assertIn("RUSTSEC-2026-9999", output)
                self.assertNotIn("error[vulnerability]: Scalar", output)

    def test_ignored_advisory_is_needed(self):
        need_database()
        self.edit("deny.toml", 'id = "RUSTSEC-2026-0620"', 'id = "RUSTSEC-2024-0344"')
        code, output = deny(self.tree, "advisories")
        self.assertNotEqual(code, 0)
        self.assertIn("RUSTSEC-2026-0620", output)


def exceptions(text):
    """Every exception of a policy, in whatever form Cargo Deny accepts it. The reasons are left out."""
    policy = tomllib.loads(text)
    bans, advisories = policy["bans"], policy["advisories"]
    lists = [bans.get("skip", []), bans.get("skip-tree", []), advisories.get("ignore", []), policy["licenses"].get("exceptions", [])]
    return [[{key: value for key, value in entry.items() if key != "reason"} if isinstance(entry, dict) else entry
             for entry in entries] for entries in lists]


class PolicyText(unittest.TestCase):
    ONLY = [[{"crate": "syn@2.0.119"}], [], [{"id": "RUSTSEC-2026-0620"}], []]

    def test_one_exception_and_one_ignored_advisory(self):
        self.assertEqual(exceptions((ROOT / "deny.toml").read_text()), self.ONLY)

    def test_every_form_of_a_further_exception_is_seen(self):
        text = (ROOT / "deny.toml").read_text()
        for place, entry in (("skip = [", '{ crate = "getrandom", reason = "x" }'), ("skip = [", '{ name = "clap" }'),
                             ("skip = [", '"getrandom"'), ("skip = [", '"getrandom@0.2.17"'), ("ignore = [", '"RUSTSEC-2024-0344"'),
                             ("ignore = [", '{ crate = "itoa@1.0.0" }'), ("[bans]", None)):
            with self.subTest(entry=entry):
                self.assertEqual(text.count(f"{place}\n"), 1)
                more = f"{place}\n  {entry},\n" if entry else f'{place}\nskip-tree = ["clap"]\n'
                self.assertNotEqual(exceptions(text.replace(f"{place}\n", more)), self.ONLY)


class Installer(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stubs = self.work / "bin"
        self.stubs.mkdir()
        for name in ("tar", "cargo"):
            (self.stubs / name).write_text(f'#!/bin/sh\necho "$@" >> "{self.work}/{name}.ran"\nexit 1\n')
            (self.stubs / name).chmod(0o755)

    def install(self, url, cwd=ROOT):
        return run(["env", f"PATH={self.stubs}:{os.environ['PATH']}", "bash",
                    str(ROOT / "scripts/install-cargo-deny.sh"), str(self.work / "root"), url], cwd=cwd)

    def test_wrong_and_missing_files_stop_before_extraction(self):
        wrong = self.work / "wrong.crate"
        wrong.write_bytes(b"not the pinned crate")
        for url, message in ((wrong.as_uri(), "does not have the pinned SHA-256"),
                             ((self.work / "missing.crate").as_uri(), "curl:")):
            with self.subTest(url=url):
                code, output = self.install(url)
                self.assertNotEqual(code, 0)
                self.assertIn(message, output)
                self.assertFalse((self.work / "tar.ran").exists())
                self.assertFalse((self.work / "cargo.ran").exists())

    def test_runs_only_from_the_checkout_root(self):
        code, output = self.install((self.work / "missing.crate").as_uri(), cwd=self.work)
        self.assertEqual(code, 2)
        self.assertIn("run from the checkout root", output)

    def test_pinned_file_reaches_extraction(self):
        version = (ROOT / "scripts/cargo-deny-pin.txt").read_text().split()[0]
        found = sorted((CARGO_HOME / "registry/cache").glob(f"*/cargo-deny-{version}.crate"))
        if not found:
            print("NOT RUN: the pinned cargo-deny crate file is not in the local Cargo cache")
            self.skipTest("no cached crate file")
        self.install(found[0].as_uri())
        self.assertTrue((self.work / "tar.ran").exists())


class Workflow(unittest.TestCase):
    def test_every_action_is_named_by_its_commit(self):
        for name in ("ci.yml", "release.yml"):
            jobs = mini_yaml.load((ROOT / ".github/workflows" / name).read_text())["jobs"]
            used = [step["uses"] for job in jobs.values() for step in job["steps"] if "uses" in step]
            self.assertTrue(used)
            for action in used:
                self.assertRegex(action, r"\A[\w.-]+/[\w./-]+@[0-9a-f]{40}\Z", name)

    def test_ci_job_takes_only_pinned_tools(self):
        flow = mini_yaml.load((ROOT / ".github/workflows/ci.yml").read_text())
        job = flow["jobs"]["dependencies"]
        self.assertEqual(flow["on"], {"push": {"branches": ["main"]}, "pull_request": None})
        self.assertEqual(sorted(job), ["name", "permissions", "runs-on", "steps"])
        self.assertEqual((job["runs-on"], job["permissions"]), ("ubuntu-24.04", {"contents": "read"}))
        self.assertEqual([step.get("uses") or step["run"] for step in job["steps"]], [
            CHECKOUT, "rustup show active-toolchain",
            'bash scripts/install-cargo-deny.sh "$RUNNER_TEMP/cargo-deny"',
            "$RUNNER_TEMP/cargo-deny/bin/cargo-deny --locked --all-features check " + " ".join(CHECKS)])
        self.assertIn(CHECKOUT, (ROOT / ".github/workflows/release.yml").read_text())
        self.assertRegex((ROOT / "rust-toolchain.toml").read_text(), r'channel = "\d+\.\d+\.\d+"')
        self.assertRegex((ROOT / "scripts/cargo-deny-pin.txt").read_text(), r"\A\d+\.\d+\.\d+ [0-9a-f]{64}\n\Z")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Break each rule of check-release-documents.py on a disposable copy and require its failure."""

import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("documents", ROOT / "scripts/check-release-documents.py")
documents = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(documents)
PACKAGING, INDEX = "packaging/README.md", "packaging/pages/index.html"


class Copies(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("docs", "packaging", "scripts", ".github/workflows"):
            shutil.copytree(ROOT / name, self.root / name, ignore=shutil.ignore_patterns("*.pdf", "__pycache__"))
        for name in ("README.md", "Cargo.toml"):
            shutil.copy(ROOT / name, self.root / name)

    def check(self, *flags):
        done = subprocess.run([sys.executable, str(self.root / "scripts/check-release-documents.py"), *flags],
                              capture_output=True, text=True, check=False)
        return done.returncode, done.stderr

    def refused(self, text, *flags):
        code, output = self.check(*flags)
        self.assertEqual(code, 1, output)
        self.assertIn(text, output)

    def each(self, name, cases, *flags):
        """Apply each change to one document alone and require its message."""
        original = (self.root / name).read_text()
        for old, new, message in cases:
            with self.subTest(message=message, new=new[:60]):
                self.assertIn(old, original)
                (self.root / name).write_text(original.replace(old, new, 1))
                self.refused(message, *flags)
        (self.root / name).write_text(original)


class Offers(Copies):
    def test_the_tree_passes(self):
        self.assertEqual(self.check(), (0, ""))

    def test_kept_recipes_are_refused_in_a_release_document(self):
        recipes = (self.root / "packaging/apt-dnf-install.md").read_text()
        start = "### Linux — Arch Linux (AUR)"
        self.each(PACKAGING, [
            (start, heading + recipes.split(heading)[1].split("\n### ")[0] + "\n" + start,
             f"{PACKAGING}: offers a package manager command")
            for heading in ("### Linux — Debian", "### Linux — Fedora")])
        shutil.copy(self.root / "packaging/pages/index-apt-dnf.html", self.root / INDEX)
        self.refused(f"{INDEX}: names a Handfest APT or DNF source")

    def test_each_form_is_refused(self):
        guide = "docs/guides/quickstart.md"
        self.each(guide, [("\n", f"\n\n{line}\n", f"{guide}: {what}") for line, what in (
            ("sudo apt install handfest", "offers"), ("sudo apt-get install -y handfest", "offers"),
            ("dnf install handfest", "offers"), ("yum install handfest", "offers"), ("zypper in handfest", "offers"),
            ("apt install ./handfest_0.1.0_amd64.deb", "offers"), ("apt-get install \\\n  handfest", "offers"),
            ("deb [signed-by=/k.asc] https://example.invalid stable main", "names"),
            ("https://feedback-loop-ai.github.io/handfest/rpm/", "names"),
            ("https://feedback-loop-ai.github.io/handfest/apt", "names"))])

    def test_unsigned_words_are_required(self):
        for name in (PACKAGING, INDEX, "docs/status.md", documents.NOTES):
            text = (self.root / name).read_text()
            (self.root / name).write_text(text.replace(documents.UNSIGNED, "a repository"))
            self.refused(f"{name}: mentions .deb or .rpm files without")


class Checklist(Copies):
    def test_job_and_item_rules(self):
        row = "| `fmt` | Format |\n"
        self.each(documents.CHECKLIST, [
            ("### `pages`", "### pages job", "job pages has no 'Published:'"),
            (row, "", "item fmt is listed 0 times"),
            (row, row * 2, "item fmt is listed 2 times"),
            (row, f"{row}| `other` | x |\n", "unknown item other"),
            ("| GitHub Pages |", "| `deny` |", "deny is a machine item in another group"),
            ("| Merge the Homebrew pull request |", "| GitHub Pages |", "GitHub Pages is in two groups")])

    def test_a_new_workflow_job_needs_a_section(self):
        with (self.root / ".github/workflows/release.yml").open("a") as stream:
            stream.write("\n  other:\n    runs-on: ubuntu-latest\n")
        self.refused("job other has no 'Published:'")


class LaterVersion(Copies):
    def test_the_notes_of_this_version_bind_no_other(self):
        """Only the version of the workspace counts, and not those of its inner dependencies."""
        (self.root / documents.NOTES).unlink()
        manifest = self.root / "Cargo.toml"
        own = f'[workspace.package]\nversion = "{documents.workspace_version(ROOT)}"'
        self.assertEqual(manifest.read_text().count(own), 1)
        for version in ("9.9.9", f"{documents.VERSION}-rc.1"):
            with self.subTest(version=version):
                text = (ROOT / "Cargo.toml").read_text().replace(own, f'[workspace.package]\nversion = "{version}"')
                manifest.write_text(text + f'\n[workspace.dependencies.inner]\nversion = "{documents.VERSION}"\n')
                self.assertEqual(self.check(), (0, ""))
        manifest.write_text((ROOT / "Cargo.toml").read_text().replace(own, f'[workspace.package]\nversion = "{documents.VERSION}"'))
        self.refused(f"{documents.NOTES}: missing")


WRITTEN_FOR = documents.workspace_version(ROOT) == documents.VERSION


@unittest.skipUnless(WRITTEN_FOR, f"the rules for the notes hold for version {documents.VERSION} alone")
class Notes(Copies):
    def test_each_limit_and_source_is_required(self):
        name = documents.NOTES
        lines = (self.root / name).read_text().splitlines(keepends=True)
        limits = [(next(line for line in lines if line.startswith(f"- **{title}")), "", f"missing limit: {title}")
                  for title in documents.LIMITS]
        self.each(name, [*limits,
                         ("reads its clock before", "reads its clock after", "the source does not say"),
                         ("docs/security-model.md#4", "docs/other.md#4", "no such source"),
                         (" Source: [", " See [", "limit without a source")])
        (self.root / name).unlink()
        self.refused(f"{name}: missing")

    def test_a_changed_source_is_noticed(self):
        self.each("docs/security-model.md", [("A single ledger call reads its clock before", "A call reads its clock before",
                                              "Clock before the lock: the source does not say")])


class Record(Copies):
    """The record rules, on a synthetic record, so that no test depends on the real one."""

    def setUp(self):
        super().setUp()
        row = "| {0} | `{1}` | low | {2} | `a_test` | `0123456789` | passed in both configurations |\n"
        head = "| Ruling | Observation | Severity | State | Check | Revision | Observed |\n| --- | --- | --- | --- | --- | --- | --- |\n"
        items = documents.matrix_items(self.root)
        text = "# Record\n\n## Core observations\n\n" + head + "".join(row.format(1, f"c{n}", "held") for n in range(23))
        text += "\n## Release observations\n\n" + head + "".join(row.format(2, f"r{n}", "held") for n in range(16))
        text += "\n## Matrix results\n\n| Item | Outcome | Revision | Command | Reason |\n| --- | --- | --- | --- | --- |\n"
        text += "".join(f"| `{item}` | passed | `0123456789` | run | |\n" for item in items)
        text = text.replace("| `repro-packages` | passed | `0123456789` | run | |", "| `repro-packages` | not run | `0123456789` | run | missing tool |")
        (self.root / documents.RECORD).write_text(text + "\n## Verdict\n\n**Verdict: blocked.** A reason.\n")

    def test_record_rules(self):
        self.assertEqual(self.check("--record"), (0, ""))
        fmt = "| `fmt` | passed | `0123456789` | run | |\n"
        self.each(documents.RECORD, [
            ("| 1 | `c3` | low | held | `a_test` | `0123456789` | passed in both configurations |\n", "", "Core observations: 22 rows"),
            ("| 2 | `r3` | low | held | `a_test` | `0123456789` | passed in both configurations |\n", "", "Release observations: 15 rows"),
            ("`c4` | low | held | `a_test`", "`c4` | low | held | ", "c4 is closed without check"),
            ("`c4` | low | held | `a_test` | `0123456789`", "`c4` | low | held | `a_test` | later", "c4 is closed without check"),
            ("`r4` | low | held | `a_test` | `0123456789` | passed in both configurations", "`r4` | low | held | `a_test` | `0123456789` | ",
             "r4 is closed without check"),
            ("**Verdict: blocked.**", "", "expected one verdict, found 0"),
            ("**Verdict: blocked.**", "**Verdict: blocked.** **Verdict: ready.**", "expected one verdict, found 2"),
            (fmt, "", "item fmt has 0 result rows"), (fmt, fmt * 2, "item fmt has 2 result rows"),
            ("| run | missing tool |", "| run | |", "repro-packages is not run without a reason"),
            (fmt, "| `fmt` | maybe | `0123456789` | run | |\n", "item fmt has no valid outcome")], "--record")


if __name__ == "__main__":
    unittest.main()

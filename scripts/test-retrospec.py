#!/usr/bin/env python3
"""Exercise the spec checker with in-memory mutations of a real Handfest spec."""

import json
from pathlib import Path
import re
import runpy
import unittest


checker = runpy.run_path(str(Path(__file__).with_name("check-retrospec.py")))


class RetrospecChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = checker["SPECS"] / "001-mandate-language"
        cls.docs = {p: (cls.folder / p).read_text(encoding="utf-8") for p in checker["ARTIFACTS"]}
        cls.pin, cls.paths, cls.evidence = checker["repository"](
            cls.folder.name, json.loads(cls.docs["repos.yaml"])
        )

    def test_incomplete_or_disconnected_work(self):
        for path, old, new in (
            ("tasks/handfest.md", "[X]", "[ ]"),
            ("spec.md", "FR-001", "FR-999"),
            ("checklists/requirements.md", "SC-001", "SC-999"),
            ("spec.md", "**when**", "**and**"),
        ):
            with self.subTest(path=path, old=old):
                changed = {**self.docs, path: self.docs[path].replace(old, new, 1)}
                with self.assertRaises(ValueError):
                    checker["traceability"](changed, self.pin, self.evidence)

    def test_line_references_must_match_the_pinned_code(self):
        for path, method, files in (
            ("checklists/requirements.md", "traceability", self.evidence),
            ("contracts/README.md", "check_symbols", self.paths),
            ("data-model.md", "check_symbols", self.paths),
        ):
            with self.subTest(path=path):
                changed = {**self.docs, path: re.sub(r"#L\d+", "#L0", self.docs[path], count=1)}
                with self.assertRaisesRegex(ValueError, "lost"):
                    checker[method](changed, self.pin, files)

    def test_path_must_exist_at_snapshot(self):
        manifest = json.loads(self.docs["repos.yaml"])
        manifest["repos"][0]["sources"].append("crates/no-such-source.rs")
        with self.assertRaisesRegex(ValueError, "absent"):
            checker["repository"](self.folder.name, manifest)

    def test_link_must_resolve(self):
        with self.assertRaisesRegex(ValueError, "broken link"):
            checker["check_links"](self.folder, {"spec.md": "[bad](missing.md)"}, self.paths)

    def test_inventory_must_cover_the_tree(self):
        tree = checker["tree"](self.pin)
        record = {self.folder.name: (self.pin, tree)}
        report = checker["coverage"](self.pin, record)
        self.assertIn("README.md", report)
        partial = {self.folder.name: (self.pin, tree - {"README.md"})}
        with self.assertRaisesRegex(ValueError, "unmapped paths"):
            checker["coverage"](self.pin, partial, report)


if __name__ == "__main__":
    unittest.main()

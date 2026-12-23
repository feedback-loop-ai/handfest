"""Offline checks for the backlog and GitHub update boundaries."""

import json
import unittest
from unittest.mock import patch

from backlog import manage


class BacklogTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.docs = manage.read_plan()
        self.nodes = []
        for key, entry in (self.plan["epics"] | self.plan["stories"]).items():
            parent = self.plan["epics"].get(entry.get("epic"))
            m = (parent or entry)["milestone"]
            self.nodes.append({"content": {
                **manage.issue_text(key, self.plan, self.docs),
                "number": entry["github"],
                "repository": {"nameWithOwner": manage.REPO},
                "parent": {"number": parent["github"]} if parent else None,
                "milestone": {"number": self.plan["milestones"][m]["github"], "title": m},
            }})

    def sync(self, apply):
        project = {"items": {"nodes": self.nodes}}
        response = {"data": {"organization": {"projectV2": project}}}
        with patch.object(manage.subprocess, "check_output", return_value=json.dumps(response)):
            manage.github(self.plan, self.docs, apply)

    def test_index_matches(self):
        self.assertEqual((manage.ROOT / "index.md").read_text(),
                         manage.index(self.plan, self.docs))

    @patch.object(manage.subprocess, "run")
    def test_no_writes_before_all_parents_checked(self, run):
        self.nodes[0]["content"]["body"] = "changed"
        self.nodes[-1]["content"]["parent"] = None
        with self.assertRaisesRegex(ValueError, "hierarchy"):
            self.sync(True)
        run.assert_not_called()

    @patch.object(manage.subprocess, "run")
    def test_unrelated_issue_is_never_overwritten(self, run):
        self.nodes[0]["content"]["title"] = "An unrelated issue"
        with self.assertRaisesRegex(ValueError, "identity"):
            self.sync(True)
        run.assert_not_called()

    @patch.object(manage.subprocess, "run")
    def test_only_mapped_text_changes(self, run):
        original = self.nodes[-1]["content"]
        body = original["body"]
        original["body"] = "changed"
        with self.assertRaises(SystemExit):
            self.sync(False)
        run.assert_not_called()
        self.sync(True)
        run.assert_called_once()
        self.assertIn(f"repos/{manage.REPO}/issues/{original['number']}", run.call_args.args[0])
        self.assertEqual(json.loads(run.call_args.kwargs["input"]),
                         {"title": original["title"], "body": body})

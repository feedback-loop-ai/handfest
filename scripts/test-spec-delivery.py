#!/usr/bin/env python3
"""Exercise the delivery gates without model calls or access to the live journal."""

import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BROKKR = ROOT / ".brokkr"
SPEC = BROKKR / "recipes/spec"
GATE = runpy.run_path(str(SPEC / "scripts/spec-gate.py"))
CHANGE = "062-spec-delivery"
DIR = Path("specs") / CHANGE
TASKS = DIR / "tasks/handfest.md"
FRONT = ["prepare", "specify", "clarify", "design", "tasks", "analyze"]
NEON = "story-astrachief-neon-advcarbon-v2h-keep"
QWEN = "story-claude-dsh-qwen4chief"
STORIES = (NEON, NEON.replace("neon", "hydrogen"), "story-codex-heavy", QWEN)
LANDINGS = ("landing-story-astrachief-advcarbon-v2h-keep", QWEN.replace("story-", "landing-"))


def load(root, name="bundle.json"):
    return json.loads((root / name).read_text(encoding="utf-8"))


def commit(message):
    GATE["git"]("add", ".")
    GATE["git"]("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                "commit", "-qm", message)
    return GATE["git"]("rev-parse", "HEAD")


class GateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        GATE["git"]("init", "--quiet", "-b", "main")
        Path("README.md").write_text("baseline\n")
        base = commit("base")
        shutil.copytree(ROOT / DIR, DIR)
        self.replace(TASKS, "- [X] ", "- [ ] ")
        self.pin = commit("planned artifacts")
        results = {"prepare": {"result": "pinned", "inputs": {"change": base}}}
        for phase in FRONT[1:-1]:
            results[phase] = {"result": "clear" if phase == "clarify" else "drafted",
                              "inputs": {"change": CHANGE}}
        self.context = {
            "results": results,
            "prior_results": {
                "check": {"result": "consistent"},
                "judge": {"result": "consistent", "notes": "The artifact links agree."},
            },
        }

    def replace(self, path, before, after):
        old = path.read_text()
        self.assertIn(before, old)
        path.write_text(old.replace(before, after))

    def implement(self, complete=True):
        decision = GATE["judge"](self.context)
        self.assertEqual(decision["inputs"]["change"], self.pin)
        self.context["results"]["analyze"] = {k: decision[k] for k in ("result", "inputs")}
        if complete:
            self.replace(TASKS, "- [ ] ", "- [X] ")
        Path("specs/README.md").write_text("scoped delta\n")
        commit("implement")

    def test_planning_to_delivery_without_forwarding_notes(self):
        for phase in FRONT[1:]:
            GATE["validate"](phase, CHANGE)
        self.implement()
        GATE["verify"](self.context)

    def test_clarification_marker_blocks_design(self):
        self.replace(DIR / "spec.md", "## Clarifications", "## Clarifications\n[NEEDS CLARIFICATION]")
        GATE["validate"]("specify", CHANGE)
        with self.assertRaisesRegex(ValueError, "unfinished"):
            GATE["validate"]("clarify", CHANGE)

    def test_explicit_question_survives_a_clean_marker_scan(self):
        clear = {"result": "clear", "inputs": {"change": CHANGE}}
        prior = {"author": clear.copy(), "validate": clear.copy()}
        self.context["prior_results"] = prior
        self.assertEqual(GATE["clarification"](self.context), clear)
        for seat in prior:
            prior[seat]["result"] = "ambiguous"
            self.assertEqual(GATE["clarification"](self.context)["result"], "ambiguous")
            prior[seat]["result"] = "clear"

    def test_no_missing_or_aliased_files(self):
        model = DIR / "data-model.md"
        model.unlink()
        with self.assertRaisesRegex(ValueError, "indirect"):
            GATE["validate"]("design", CHANGE)
        model.symlink_to("plan.md")
        with self.assertRaisesRegex(ValueError, "indirect"):
            GATE["validate"]("design", CHANGE)
        with self.assertRaisesRegex(ValueError, "Invalid"):
            GATE["validate"]("design", "../other")

    def test_missing_proof_and_bad_prerequisite(self):
        self.replace(TASKS, "SC-002", "FR-004")
        with self.assertRaisesRegex(ValueError, "cover every"):
            GATE["validate"]("tasks", CHANGE)
        self.replace(TASKS, "after T001", "after T999")
        with self.assertRaisesRegex(ValueError, "dependency"):
            GATE["validate"]("tasks", CHANGE)

    def test_scope_and_identity_cannot_change_during_planning(self):
        self.context["results"]["design"]["inputs"]["change"] = "999-other"
        with self.assertRaisesRegex(ValueError, "changed the selected ID"):
            GATE["judge"](self.context)
        self.context["results"]["design"]["inputs"]["change"] = CHANGE
        Path("product").write_text("too early")
        commit("unexpected product edit")
        with self.assertRaisesRegex(ValueError, "outside the spec"):
            GATE["judge"](self.context)

    def test_failed_check_and_semantic_drift_both_block_approval(self):
        prior = self.context["prior_results"]
        prior["check"]["result"] = "drift"
        with self.assertRaisesRegex(ValueError, "failed"):
            GATE["judge"](self.context)
        prior["check"]["result"] = "consistent"
        for owner in ("specify", "design", "tasks"):
            prior["judge"] = {"result": "drift", "inputs": {"drift_in": owner}, "notes": "gap"}
            self.assertEqual(GATE["judge"](self.context), prior["judge"])

    def test_implementation_must_complete_tasks(self):
        self.implement(complete=False)
        with self.assertRaisesRegex(ValueError, "wrong status"):
            GATE["verify"](self.context)

    def test_approved_tasks_are_immutable_except_completion(self):
        self.implement()
        self.replace(TASKS, "T001 [US1]", "T001 [US1] Change the scope")
        commit("edit approved task")
        with self.assertRaisesRegex(ValueError, "completion marks"):
            GATE["verify"](self.context)

    def test_out_of_scope_and_rewritten_plan(self):
        self.implement()
        for path in (DIR / "plan.md", Path("unplanned")):
            with self.subTest(path=path):
                with path.open("a") as out:
                    out.write("extra\n")
                commit("scope drift")
                with self.assertRaisesRegex(ValueError, "Outside approved scope"):
                    GATE["verify"](self.context)
                GATE["git"]("revert", "--no-commit", "HEAD")
                commit("restore planned scope")


class RecipeTests(unittest.TestCase):
    def test_planning_parity_and_entry_points(self):
        starter, spec = load(BROKKR), load(SPEC)
        first = load(BROKKR, "policy.json")
        second = load(SPEC, "policy.json")
        self.assertEqual(first["phases"][:7], ["intake", *FRONT])
        self.assertEqual(second["phases"], [*FRONT, "review", "ship", "done", "stop"])
        for name in FRONT:
            actual = json.dumps(starter["seats"][name]).replace("./recipes/spec/", "./")
            self.assertEqual(json.loads(actual), spec["seats"][name])
        self.assertEqual([x for x in first["rules"] if x["from"] in FRONT and
                          x["id"] != "ANALYZE-CONSISTENT"],
                         [x for x in second["rules"] if x["from"] in FRONT and
                          x["id"] != "ANALYZE-CONSISTENT"])
        for name in STORIES:
            leaf = load(BROKKR / "recipes" / name)
            self.assertEqual(leaf["extends"], "spec" if name == NEON else NEON)
            allowed = {"implement", "review"} if name == QWEN else {"implement", "verify"}
            self.assertTrue(set(leaf["seats"]) <= allowed)
            if name == QWEN:
                self.assertEqual(leaf["seats"]["review"]["inputs"], spec["seats"]["review"]["inputs"])

    def test_planning_model_and_effort(self):
        adapters = BROKKR / "adapters"
        self.assertEqual(load(adapters, "codex.json")["models"]["astra"], "gpt-6.3-astra")
        for phase in ("specify", "clarify"):
            agent = load(BROKKR / "agents", phase + ".json")
            self.assertEqual(agent["models"], ["astra"])
            self.assertEqual(agent["efforts"], {"astra": "high"})

    def test_residuals_must_be_below_medium_to_ship(self):
        for source in (BROKKR, SPEC, BROKKR / "recipes" / NEON):
            for rule in load(source, "policy.json")["rules"]:
                if rule["result"] == "residual" and rule.get("next") == "ship":
                    self.assertEqual(rule["when"]["max_residual_severity_at_most"], "low")
                    self.assertEqual(rule["severity"], "flagged")


    def test_first_implementation_needs_consistency(self):
        for source in (BROKKR, BROKKR / "recipes" / NEON):
            policy = load(source, "policy.json")
            entries = [r for r in policy["rules"] if r.get("next") == "implement"
                       and r["from"] not in ("implement", "verify", "review")]
            self.assertEqual([(r["from"], r["result"]) for r in entries],
                             [("analyze", "consistent")])
            self.assertFalse(any(r["from"] == "implement" and r.get("next") == "review"
                                 for r in policy["rules"]))

    @unittest.skipUnless(shutil.which("brokkr"), "Brokkr CLI unavailable")
    def test_resolved_recipes_compile(self):
        for name in ("", "spec", *STORIES, *LANDINGS, "arxiv-paper-verify"):
            directory = BROKKR / "recipes" / name if name else BROKKR
            with self.subTest(recipe=name):
                result = subprocess.run(["brokkr", "library", "compile", "--bundle", str(directory)],
                                        cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                compiled = json.loads(result.stdout)
                if name != "arxiv-paper-verify":
                    for phase in ("specify", "clarify"):
                        seat = compiled["manifest"]["agents"][phase + ":author"]
                        self.assertEqual(seat["model"], "astra")
                if name in LANDINGS:
                    self.assertEqual(compiled["phases"][:7], ["classify", *FRONT])
                if name in STORIES:
                    self.assertEqual(compiled["phases"],
                                     [*FRONT, "implement", "verify", "review", "ship", "done", "stop"])


if __name__ == "__main__":
    unittest.main()

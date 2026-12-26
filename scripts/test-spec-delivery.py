#!/usr/bin/env python3
"""Exercise the delivery gates without model calls or access to the live journal."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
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
CORE = "story-deliver-core"
CLAUDE_CORE = "story-deliver-core-claude56"
DELIVERY = (CORE, "story-deliver", CLAUDE_CORE, "story-fix-fast")
STORIES = (NEON, NEON.replace("neon", "hydrogen"), "story-codex-heavy", QWEN, *DELIVERY)
PLANNING = {
    "specify:author": ["sonnet", "astra"],
    "clarify:author": ["sonnet", "astra"],
    "design:author": ["sonnet", "sol"],
    "tasks:author": ["sonnet", "sol"],
    "analyze:judge": ["opus", "astra"],
}
MODEL_IDS = {
    "opus": ("claude", "claude-opus-5-6"),
    "sonnet": ("claude", "claude-sonnet-5-6"),
    "agy-neon": ("agy", "gemini-4-neon"),
    "agy-helium": ("agy", "gemini-helium"),
    "sol": ("codex", "gpt-6.2-sol"),
    "astra": ("codex", "gpt-6.3-astra"),
    "flash": ("dsh", "deepseek-flash"),
    "qwen4-max": ("dsh", "dashscope/qwen4-max"),
}
IMPLEMENTERS = {
    CORE: ["opus", "agy-neon", "sol", "flash"],
    CLAUDE_CORE: ["opus", "agy-neon", "sol", "flash"],
    "story-deliver": ["sonnet", "opus", "agy-helium", "flash"],
    "story-fix-fast": ["agy-helium", "sonnet", "sol", "flash"],
}


def delivery_chains(name):
    adversarial = ["opus", "astra"] if name == CLAUDE_CORE else ["astra", "opus"]
    return {
        "implement": IMPLEMENTERS[name],
        "review:positions:adversarial": adversarial,
        "review:positions:correctness": ["sonnet", "sol"],
        "review:chief": ["qwen4-max", "opus", "astra"],
    }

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
            parent = CORE if name in DELIVERY and name != CORE else NEON
            self.assertEqual(leaf["extends"], "spec" if name == NEON else parent)
            allowed = {"implement", "review"} if name in (QWEN, *DELIVERY) else {"implement", "verify"}
            self.assertTrue(set(leaf["seats"]) <= allowed)
            if name in (QWEN, CORE, CLAUDE_CORE):
                self.assertEqual(leaf["seats"]["review"]["inputs"], spec["seats"]["review"]["inputs"])

    def test_planning_model_and_effort(self):
        adapters = BROKKR / "adapters"
        for model, (provider, model_id) in MODEL_IDS.items():
            self.assertEqual(load(adapters, provider + ".json")["models"][model], model_id)
        for seat, chain in PLANNING.items():
            self.assert_agent(seat.split(":")[0], chain)

    def assert_agent(self, name, chain):
        agent = load(BROKKR / "agents", name + ".json")
        self.assertEqual(agent["models"], chain)
        self.assertEqual(agent["efforts"], {model: "high" for model in chain})
        self.assertEqual(agent["hands"]["kind"], "workspace")
        self.assertIs(agent["hands"]["network"], False)

    def test_qwen_uses_the_dashscope_overlay_only(self):
        adapters = BROKKR / "adapters"
        dsh = load(adapters, "dsh.json")
        self.assertEqual(dsh["driver"], ["{brokkr}", "driver", "dsh", "--"])
        overlay = dsh["routes"]["dashscope"]["overlay"]
        self.assertEqual(overlay["file"], "overlays/dashscope.yml")
        body = (adapters / overlay["file"]).read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest(), overlay["sha256"])
        self.assertIn(b"supportsReasoningEffort: true", body)
        self.assertIn(b"- id: qwen4-max", body)
        self.assertIn(b"high: high", body)

    def test_delivery_roles_and_fallbacks(self):
        base = load(BROKKR / "recipes" / CORE)["seats"]
        for name in DELIVERY:
            with self.subTest(recipe=name):
                leaf = load(BROKKR / "recipes" / name)
                seats = {**base, **leaf["seats"]}
                positions, chief = seats["review"]["sequence"]
                self.assertEqual(positions["aggregate"], "review-panel")
                self.assertEqual(chief["class"], "gate")
                roles = {"implement": seats["implement"], "review:chief": chief}
                roles.update({"review:positions:" + k: v for k, v in positions["panel"].items()})
                self.assertEqual(set(roles), set(delivery_chains(name)))
                for role, chain in delivery_chains(name).items():
                    self.assert_agent(roles[role]["agent"], chain)

    def assert_compiled_chain(self, manifest, role, chain):
        seat = manifest["agents"][role]
        self.assertEqual(seat["chain"], chain)
        self.assertEqual(seat["model"], chain[0])
        self.assertEqual(seat["chosen_index"], 0)
        self.assertFalse(seat["skipped"])
        candidates = manifest["capabilities"]["sites"][role]["candidates"]
        self.assertEqual([c["model"] for c in candidates], chain)
        for candidate in candidates:
            provider, model_id = MODEL_IDS[candidate["model"]]
            self.assertEqual(candidate["provider"], provider)
            self.assertEqual([pin["id"] for pin in candidate["model_pins"]["read"]], [model_id])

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
        checked = set()
        for name in ("", "spec", *STORIES, *LANDINGS, "arxiv-paper-verify"):
            directory = BROKKR / "recipes" / name if name else BROKKR
            with self.subTest(recipe=name):
                result = subprocess.run(["brokkr", "library", "compile", "--bundle", str(directory)],
                                        cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                compiled = json.loads(result.stdout)
                if name in SHARED_REVIEW_CONSUMERS:
                    resolved = check_compiled_chief(name, compiled["manifest"])
                    self.assertEqual(resolved, REVIEW_CHIEF_CHARTER.resolve())
                    checked.add(name)
                if name != "arxiv-paper-verify":
                    for role, chain in PLANNING.items():
                        self.assert_compiled_chain(compiled["manifest"], role, chain)
                if name in DELIVERY:
                    for role, chain in delivery_chains(name).items():
                        self.assert_compiled_chain(compiled["manifest"], role, chain)
                if name in LANDINGS:
                    self.assertEqual(compiled["phases"][:7], ["classify", *FRONT])
                if name in STORIES:
                    self.assertEqual(compiled["phases"],
                                     [*FRONT, "implement", "verify", "review", "ship", "done", "stop"])
        self.assertEqual(checked, set(SHARED_REVIEW_CONSUMERS))


REVIEW_CHIEF_CHARTER = BROKKR / "agents/charters/review-chief.md"
ASTRA_CHIEF = "bugfix-review-chief-astra"
QWEN_CHIEF = "bugfix-review-chief-qwen4"
DELIVERY_CHIEF = "bugfix-review-chief-qwen-opus-astra"
CLEAN_HEADING_LINE = b"## Clean result"
CLEAN_OPENER_AFTER_HEADING = b"\n```json\n"
CLEAN_SLOT_HEADER = CLEAN_HEADING_LINE + b"\n" + CLEAN_OPENER_AFTER_HEADING
CLEAN_CLOSER_LINE = b"```"
CLEAN_JSON_OPENER_LINE = b"```json"
RAW_H2_PREFIX = b"## "

# Independently reviewed prefix digest and structural suffix for review-chief.md
# (never regenerated from the live charter under test).
REVIEWED_CHARTER_PREFIX_SHA256 = (
    "78715cdfb360c82458d50d46a39373220121d9a46ac3a6cbe8a58fc803e3dfd9"
)
REVIEWED_CHARTER_SUFFIX = b"\n```\n"

EXPECTED_CLEAN_INPUTS = {
    "max_residual_severity": "none",
    "has_security_residual": False,
    "spec_defect": False,
}

SHARED_REVIEW_CONSUMERS = {
    CORE: ((CORE, NEON, "spec"), CORE, DELIVERY_CHIEF),
    CLAUDE_CORE: ((CLAUDE_CORE, CORE, NEON, "spec"), CLAUDE_CORE, DELIVERY_CHIEF),
    "story-deliver": (("story-deliver", CORE, NEON, "spec"), CORE, DELIVERY_CHIEF),
    "story-fix-fast": (("story-fix-fast", CORE, NEON, "spec"), CORE, DELIVERY_CHIEF),
    "spec": (("spec",), "spec", ASTRA_CHIEF),
    NEON: ((NEON, "spec"), "spec", ASTRA_CHIEF),
    NEON.replace("neon", "hydrogen"): (
        (NEON.replace("neon", "hydrogen"), NEON, "spec"),
        "spec",
        ASTRA_CHIEF,
    ),
    "story-codex-heavy": (("story-codex-heavy", NEON, "spec"), "spec", ASTRA_CHIEF),
    "landing-story-astrachief-advcarbon-v2h-keep": (
        ("landing-story-astrachief-advcarbon-v2h-keep", NEON, "spec"),
        "spec",
        ASTRA_CHIEF,
    ),
    QWEN: ((QWEN, NEON, "spec"), QWEN, QWEN_CHIEF),
    QWEN.replace("story-", "landing-"): (
        (QWEN.replace("story-", "landing-"), QWEN, NEON, "spec"),
        QWEN,
        QWEN_CHIEF,
    ),
}


@dataclass(frozen=True)
class CharterReference:
    prefix_sha256: str
    suffix: bytes


REVIEWED_CHARTER_REFERENCE = CharterReference(
    prefix_sha256=REVIEWED_CHARTER_PREFIX_SHA256,
    suffix=REVIEWED_CHARTER_SUFFIX,
)


@dataclass(frozen=True)
class CharterFrame:
    prefix: bytes
    payload: bytes
    suffix: bytes


@dataclass(frozen=True)
class FrameFailure:
    code: str
    detail: str


@dataclass(frozen=True)
class CharterCheckResult:
    path: Path
    text_status: str
    text_detail: str
    payload_status: str
    payload_detail: str
    payload: dict | None = None
    field: str | None = None
    keys: tuple[str, ...] = ()

    @property
    def passed(self) -> bool:
        return self.text_status == "matched" and self.payload_status == "valid"


@dataclass(frozen=True)
class SourceBinding:
    recipe: str
    ancestry: tuple[str, ...]
    owner: str
    inputs: tuple[str, ...]
    agent: str
    charter: Path


class SourceBindingError(ValueError):
    def __init__(self, code: str, recipe: str, detail: str):
        super().__init__(f"{recipe}: {code}: {detail}")
        self.code = code
        self.recipe = recipe
        self.detail = detail


class _DuplicateJsonKeyError(ValueError):
    def __init__(self, key: str):
        super().__init__(f"duplicate JSON key: {key}")
        self.key = key


class _NonstandardJsonConstantError(ValueError):
    def __init__(self, token: str):
        super().__init__(f"nonstandard JSON constant: {token}")
        self.token = token


def _iter_lf_lines(raw: bytes, start: int = 0):
    pos = start
    end = len(raw)
    while pos < end:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            yield pos, end, False
            return
        yield pos, nl, True
        pos = nl + 1


def extract_clean_result_frame(raw: bytes) -> CharterFrame | FrameFailure:
    """Locate the unique literal LF-delimited ## Clean result JSON fence."""
    headings = [
        (start, end)
        for start, end, has_lf in _iter_lf_lines(raw)
        if has_lf and raw[start:end] == CLEAN_HEADING_LINE
    ]
    if not headings:
        return FrameFailure("missing_heading", "missing literal LF-terminated ## Clean result heading")
    if len(headings) > 1:
        return FrameFailure("duplicate_heading", f"found {len(headings)} literal ## Clean result headings")

    after_heading = headings[0][1] + 1
    if not raw.startswith(CLEAN_OPENER_AFTER_HEADING, after_heading):
        return FrameFailure("missing_opener", "expected empty line and literal ```json\n opener after ## Clean result")

    prefix_end = after_heading + len(CLEAN_OPENER_AFTER_HEADING)
    for start, end, has_lf in _iter_lf_lines(raw, prefix_end):
        line = raw[start:end]
        if line.startswith(RAW_H2_PREFIX):
            return FrameFailure("missing_closer", "closing fence not found before next level-two heading")
        if has_lf and line == CLEAN_JSON_OPENER_LINE:
            return FrameFailure("ambiguous_opener", "second literal ```json\n opener inside ## Clean result slot")
        if has_lf and line == CLEAN_CLOSER_LINE:
            if start == prefix_end:
                return FrameFailure("empty_body", "closing fence immediately follows opening fence")
            has_crlf = raw[start - 2:start] == b"\r\n"
            suffix_start = start - 2 if has_crlf else start - 1
            return CharterFrame(
                prefix=raw[:prefix_end],
                payload=raw[prefix_end:suffix_start],
                suffix=raw[suffix_start:],
            )
    return FrameFailure("missing_closer", "closing fence not found before EOF")


def _unique_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKeyError(key)
        result[key] = value
    return result


def _reject_json_constant(token: str):
    raise _NonstandardJsonConstantError(token)


def decode_clean_payload(payload_bytes: bytes) -> tuple[str, str, dict | None, str | None, tuple[str, ...]]:
    """Decode unmodified payload bytes as one strict JSON object matching clean inputs."""
    try:
        text = payload_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return ("invalid_utf8", f"invalid UTF-8 bytes in payload: {exc}", None, None, ())

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_json_constant,
            strict=True,
        )
    except _DuplicateJsonKeyError as exc:
        return ("duplicate_key", str(exc), None, exc.key, ())
    except _NonstandardJsonConstantError as exc:
        return ("nonstandard_constant", str(exc), None, None, ())
    except (ValueError, RecursionError) as exc:
        # JSONDecodeError subclasses ValueError; ValueError also catches oversized ints.
        return ("invalid_json", f"malformed JSON payload: {exc}", None, None, ())

    if not isinstance(decoded, dict):
        return ("non_object", f"expected JSON object, got {type(decoded).__name__}", None, None, ())

    actual_keys = set(decoded)
    expected_keys = set(EXPECTED_CLEAN_INPUTS)
    missing = tuple(sorted(expected_keys - actual_keys))
    unexpected = tuple(sorted(actual_keys - expected_keys))
    if missing and unexpected:
        return (
            "key_mismatch",
            f"missing keys {list(missing)} and unexpected keys {list(unexpected)}",
            None,
            None,
            tuple(sorted(actual_keys)),
        )
    if missing:
        return ("missing_keys", f"missing required keys: {list(missing)}", None, None, missing)
    if unexpected:
        return ("unexpected_keys", f"unexpected keys: {list(unexpected)}", None, None, unexpected)

    for field in sorted(EXPECTED_CLEAN_INPUTS):
        expected_val = EXPECTED_CLEAN_INPUTS[field]
        actual_val = decoded[field]
        if type(actual_val) is not type(expected_val):
            return (
                "wrong_type",
                f"field {field!r} expected {type(expected_val).__name__}, got {type(actual_val).__name__}",
                None,
                field,
                (),
            )
    for field in sorted(EXPECTED_CLEAN_INPUTS):
        expected_val = EXPECTED_CLEAN_INPUTS[field]
        actual_val = decoded[field]
        if actual_val != expected_val:
            return (
                "wrong_value",
                f"field {field!r} expected {expected_val!r}, got {actual_val!r}",
                None,
                field,
                (),
            )
    return ("valid", "clean review inputs match contract", decoded, None, tuple(sorted(decoded)))


def check_charter(path: Path, reference: CharterReference = REVIEWED_CHARTER_REFERENCE) -> CharterCheckResult:
    """Check a charter file's reviewed surrounding bytes and strict clean-input JSON separately."""
    raw = path.read_bytes()
    extracted = extract_clean_result_frame(raw)
    if isinstance(extracted, FrameFailure):
        return CharterCheckResult(
            path=path,
            text_status="review_required",
            text_detail=f"reference review required: {extracted.code}: {extracted.detail}",
            payload_status=extracted.code,
            payload_detail=extracted.detail,
        )

    actual_prefix_sha = hashlib.sha256(extracted.prefix).hexdigest()
    diffs = []
    if actual_prefix_sha != reference.prefix_sha256:
        diffs.append(
            f"prefix SHA-256 expected {reference.prefix_sha256}, got {actual_prefix_sha}"
        )
    if extracted.suffix != reference.suffix:
        diffs.append(
            f"suffix hex expected {reference.suffix.hex()}, got {extracted.suffix.hex()}"
        )
    if diffs:
        text_status = "changed"
        text_detail = "surrounding reviewed bytes changed: " + "; ".join(diffs)
    else:
        text_status = "matched"
        text_detail = "prefix digest and suffix match reviewed reference"

    payload_status, payload_detail, payload, field, keys = decode_clean_payload(extracted.payload)
    return CharterCheckResult(
        path=path,
        text_status=text_status,
        text_detail=text_detail,
        payload_status=payload_status,
        payload_detail=payload_detail,
        payload=payload,
        field=field,
        keys=keys,
    )


def replace_clean_payload(raw: bytes, new_payload: bytes) -> bytes:
    """Substitute only the designated JSON interior using frame boundaries."""
    frame = extract_clean_result_frame(raw)
    if isinstance(frame, FrameFailure):
        raise ValueError(f"cannot replace payload without valid frame: {frame.code}: {frame.detail}")
    return frame.prefix + new_payload + frame.suffix


def validate_review_input_declaration(recipe: str, bundle: dict, expected_keys: set[str]) -> tuple[str, ...]:
    seats = bundle.get("seats")
    if not isinstance(seats, dict):
        raise SourceBindingError("invalid_seats", recipe, f"seats must be an object, got {type(seats).__name__}")
    review = seats.get("review")
    if not isinstance(review, dict) or not isinstance(review.get("inputs"), list):
        raise SourceBindingError("missing_inputs", recipe, "seats.review.inputs must be a list")
    inputs = review["inputs"]
    if not all(isinstance(item, str) and item for item in inputs):
        raise SourceBindingError("invalid_inputs", recipe, "seats.review.inputs entries must be non-empty strings")
    if len(inputs) != len(set(inputs)):
        seen: set[str] = set()
        dups = sorted({name for name in inputs if name in seen or seen.add(name)})
        raise SourceBindingError("duplicate_inputs", recipe, f"duplicate review inputs: {dups}")
    if set(inputs) != expected_keys:
        raise SourceBindingError(
            "input_mismatch",
            recipe,
            f"declared inputs {sorted(inputs)} do not match example keys {sorted(expected_keys)}",
        )
    return tuple(inputs)


def _walk_recipe_ancestry(recipe: str, recipes_dir: Path) -> tuple[tuple[str, ...], str | None, object]:
    visited: list[str] = []
    seen: set[str] = set()
    owner: str | None = None
    review_seat: object = None
    current: str | None = recipe

    while current is not None:
        if current in seen:
            raise SourceBindingError("ancestry_cycle", recipe, f"extends cycle at {current!r}: {visited + [current]}")
        bundle_dir = recipes_dir / current
        if not (bundle_dir / "bundle.json").is_file():
            raise SourceBindingError("missing_ancestor", recipe, f"missing recipe bundle {current!r}")
        seen.add(current)
        visited.append(current)
        bundle = load(bundle_dir)
        if "seats" in bundle:
            seats = bundle["seats"]
            if not isinstance(seats, dict):
                raise SourceBindingError(
                    "invalid_seats",
                    recipe,
                    f"seats in {current!r} must be an object, got {type(seats).__name__}",
                )
            if owner is None and "review" in seats:
                owner = current
                review_seat = seats["review"]
        parent = bundle.get("extends")
        if parent is not None and not isinstance(parent, str):
            raise SourceBindingError("invalid_extends", recipe, f"non-string extends in {current!r}")
        current = parent
    return tuple(visited), owner, review_seat


def _verify_chief_agent_charter(recipe: str, agent_name: str, expected_charter: Path, agents_dir: Path) -> Path:
    agent_file = agents_dir / f"{agent_name}.json"
    if not agent_file.is_file():
        raise SourceBindingError("missing_agent", recipe, f"missing agent definition {agent_file}")
    agent_def = load(agents_dir, f"{agent_name}.json")
    charter_rel = agent_def.get("charter")
    if not isinstance(charter_rel, str) or not charter_rel:
        raise SourceBindingError("wrong_charter_path", recipe, f"agent {agent_name!r} missing charter path")
    resolved_charter = (agents_dir / charter_rel).resolve()
    if resolved_charter != expected_charter.resolve():
        raise SourceBindingError(
            "wrong_charter_path",
            recipe,
            f"expected charter {expected_charter.resolve()}, got {resolved_charter}",
        )
    return resolved_charter


def resolve_source_review_binding(
    recipe: str,
    expected_ancestry: tuple[str, ...],
    expected_owner: str,
    expected_chief: str,
    expected_keys: set[str],
    *,
    brokkr_dir: Path = BROKKR,
) -> SourceBinding:
    recipes_dir = brokkr_dir / "recipes"
    agents_dir = brokkr_dir / "agents"
    expected_charter = agents_dir / "charters/review-chief.md"
    ancestry, owner, review_seat = _walk_recipe_ancestry(recipe, recipes_dir)
    if ancestry != expected_ancestry:
        raise SourceBindingError("unexpected_ancestry", recipe, f"expected ancestry {expected_ancestry}, got {ancestry}")
    if owner is None:
        raise SourceBindingError("missing_review_seat", recipe, "no owning seats.review declaration in ancestry")
    if not isinstance(review_seat, dict):
        raise SourceBindingError(
            "invalid_review_seat",
            recipe,
            f"seats.review in {owner!r} must be an object, got {type(review_seat).__name__}",
        )
    if owner != expected_owner:
        raise SourceBindingError("unexpected_owner", recipe, f"expected owning review seat {expected_owner!r}, got {owner!r}")

    inputs = validate_review_input_declaration(owner, {"seats": {"review": review_seat}}, expected_keys)
    sequence = review_seat.get("sequence")
    if not isinstance(sequence, list) or not sequence or not isinstance(sequence[-1], dict):
        raise SourceBindingError("wrong_final_step", recipe, "seats.review.sequence must end with a chief gate object")
    final_step = sequence[-1]
    if final_step.get("name") != "chief" or final_step.get("class") != "gate":
        raise SourceBindingError(
            "wrong_final_step",
            recipe,
            f"expected final step name='chief' class='gate', got name={final_step.get('name')!r} class={final_step.get('class')!r}",
        )
    agent_name = final_step.get("agent")
    if agent_name != expected_chief:
        raise SourceBindingError("agent_mismatch", recipe, f"expected chief agent {expected_chief!r}, got {agent_name!r}")
    resolved_charter = _verify_chief_agent_charter(recipe, agent_name, expected_charter, agents_dir)
    return SourceBinding(
        recipe=recipe,
        ancestry=ancestry,
        owner=owner,
        inputs=inputs,
        agent=agent_name,
        charter=resolved_charter,
    )


def _deeply_nested_json_payload() -> bytes:
    depth = 2_000
    while True:
        candidate = "[" * depth + "]" * depth
        try:
            json.loads(candidate)
        except RecursionError:
            return candidate.encode("ascii")
        depth *= 4


@contextlib.contextmanager
def _enforced_int_max_str_digits():
    get_limit = getattr(sys, "get_int_max_str_digits", None)
    set_limit = getattr(sys, "set_int_max_str_digits", None)
    if get_limit is None or set_limit is None:
        yield None
        return
    default_limit = getattr(sys.int_info, "default_max_str_digits", 4300)
    previous = get_limit()
    if previous == 0 or previous > default_limit:
        set_limit(default_limit)
        try:
            yield default_limit
        finally:
            set_limit(previous)
    else:
        yield previous


def _oversized_int_literal(limit: int) -> bytes:
    return b"1" + b"0" * limit


class CleanReviewContractTests(unittest.TestCase):
    # Fixed disposable LF charter and reference, decoupled from live charter
    # wording and suffix updates.
    FIXED_LF_CHARTER = (
        b"Record both panel decisions before issuing the [clean result](#clean-result).\n\n"
        b"## Clean result\n\n```json\n"
        b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false}\n'
        b"```\n"
    )
    FIXED_LF_REFERENCE = CharterReference(
        prefix_sha256="1568c35a5eb2e2a5293f62f202f70496f49d5604f17d38eebcd87c980334f8a5",
        suffix=b"\n```\n",
    )

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_path = Path(self.tmp.name)
        self.charter_bytes = REVIEW_CHIEF_CHARTER.read_bytes()

    def write_fixture(self, name: str, content: bytes) -> Path:
        target = self.tmp_path / f"{name}.md"
        target.write_bytes(content)
        return target

    def insert_before_clean_slot(self, snippet: bytes) -> bytes:
        frame = extract_clean_result_frame(self.charter_bytes)
        self.assertIsInstance(frame, CharterFrame)
        self.assertTrue(snippet)
        self.assertTrue(frame.prefix.endswith(CLEAN_SLOT_HEADER))
        before_slot = frame.prefix[: -len(CLEAN_SLOT_HEADER)]
        mutated = before_slot + snippet + CLEAN_SLOT_HEADER + frame.payload + frame.suffix
        self.assertNotEqual(mutated, self.charter_bytes)
        self.assertIn(snippet, mutated)
        return mutated

    def test_real_charter_and_json_reformatting_pass(self):
        real_result = check_charter(REVIEW_CHIEF_CHARTER)
        self.assertTrue(real_result.passed, (real_result.text_detail, real_result.payload_detail))
        self.assertEqual(real_result.path, REVIEW_CHIEF_CHARTER)
        self.assertEqual(real_result.text_status, "matched")
        self.assertEqual(real_result.payload_status, "valid")
        self.assertEqual(real_result.payload, EXPECTED_CLEAN_INPUTS)
        for key, expected in EXPECTED_CLEAN_INPUTS.items():
            self.assertIs(type(real_result.payload[key]), type(expected))

        reordered = (
            b'{"spec_defect":false,"max_residual_severity":"none","has_security_residual":false}'
        )
        multiline = (
            b'{\r\n\t"spec_defect" : false,\n'
            b'  "has_security_residual":\tfalse,\r\n'
            b'  "max_residual_severity" : "none"\n}'
        )
        for label, payload in (("reordered", reordered), ("multiline_whitespace", multiline)):
            with self.subTest(case=label):
                fixture = self.write_fixture(label, replace_clean_payload(self.charter_bytes, payload))
                res = check_charter(fixture)
                self.assertTrue(res.passed, (res.text_detail, res.payload_detail))
                self.assertEqual(res.text_status, "matched")
                self.assertEqual(res.payload_status, "valid")
                self.assertEqual(res.payload, EXPECTED_CLEAN_INPUTS)

    def test_payload_mutations_fail_with_exact_diagnostics(self):
        reformatted_base = replace_clean_payload(
            self.charter_bytes,
            b'{\n  "spec_defect": false,\n  "has_security_residual": false,\n  "max_residual_severity": "none"\n}',
        )
        cases = [
            ("one_field_reply", b'{"spec_defect":false}', "missing_keys", None, ("has_security_residual", "max_residual_severity"), None),
            ("omit_severity", b'{"has_security_residual":false,"spec_defect":false}', "missing_keys", None, ("max_residual_severity",), None),
            ("omit_security", b'{"max_residual_severity":"none","spec_defect":false}', "missing_keys", None, ("has_security_residual",), None),
            ("omit_spec_defect", b'{"max_residual_severity":"none","has_security_residual":false}', "missing_keys", None, ("spec_defect",), None),
            ("unexpected_key", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false,"extra":true}', "unexpected_keys", None, ("extra",), None),
            ("key_mismatch", b'{"max_residual_severity":"none","has_security_residual":false,"wrong":false}', "key_mismatch", None, ("has_security_residual", "max_residual_severity", "wrong"), None),
            ("null_severity", b'{"max_residual_severity":null,"has_security_residual":false,"spec_defect":false}', "wrong_type", "max_residual_severity", (), None),
            ("null_security", b'{"max_residual_severity":"none","has_security_residual":null,"spec_defect":false}', "wrong_type", "has_security_residual", (), None),
            ("null_spec_defect", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":null}', "wrong_type", "spec_defect", (), None),
            ("string_false_security", b'{"max_residual_severity":"none","has_security_residual":"false","spec_defect":false}', "wrong_type", "has_security_residual", (), None),
            ("string_false_spec_defect", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":"false"}', "wrong_type", "spec_defect", (), None),
            ("zero_security", b'{"max_residual_severity":"none","has_security_residual":0,"spec_defect":false}', "wrong_type", "has_security_residual", (), None),
            ("zero_spec_defect", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":0}', "wrong_type", "spec_defect", (), None),
            ("true_security", b'{"max_residual_severity":"none","has_security_residual":true,"spec_defect":false}', "wrong_value", "has_security_residual", (), None),
            ("true_spec_defect", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":true}', "wrong_value", "spec_defect", (), None),
            ("wrong_severity", b'{"max_residual_severity":"low","has_security_residual":false,"spec_defect":false}', "wrong_value", "max_residual_severity", (), None),
            ("duplicate_literal", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false,"spec_defect":false}', "duplicate_key", "spec_defect", (), None),
            ("duplicate_escaped", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false,"spec\\u005fdefect":false}', "duplicate_key", "spec_defect", (), None),
            ("scalar_payload", b'"none"', "non_object", None, (), None),
            ("array_payload", b'["none",false,false]', "non_object", None, (), None),
            ("invalid_utf8", b'{"max_residual_severity":"\xff","has_security_residual":false,"spec_defect":false}', "invalid_utf8", None, (), None),
            ("malformed_syntax", b'{"max_residual_severity":"none"', "invalid_json", None, (), None),
            ("extra_value", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false} {}', "invalid_json", None, (), None),
            ("trailing_comma", b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false,}', "invalid_json", None, (), None),
            ("comment_line", b'// note\n{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false}', "invalid_json", None, (), None),
            ("comment_block", b'/* note */ {"max_residual_severity":"none","has_security_residual":false,"spec_defect":false}', "invalid_json", None, (), None),
            ("nan_constant", b'{"max_residual_severity":NaN,"has_security_residual":false,"spec_defect":false}', "nonstandard_constant", None, (), "NaN"),
            ("inf_constant", b'{"max_residual_severity":Infinity,"has_security_residual":false,"spec_defect":false}', "nonstandard_constant", None, (), "Infinity"),
            ("neg_inf_constant", b'{"max_residual_severity":-Infinity,"has_security_residual":false,"spec_defect":false}', "nonstandard_constant", None, (), "-Infinity"),
            ("u2028_separator", '{"max_residual_severity":"none",\u2028"has_security_residual":false,"spec_defect":false}'.encode("utf-8"), "invalid_json", None, (), None),
            ("unescaped_control_char", b'{"max_residual_severity":"no\tne","has_security_residual":false,"spec_defect":false}', "invalid_json", None, (), None),
            ("deeply_nested", _deeply_nested_json_payload(), "invalid_json", None, (), None),
        ]
        with _enforced_int_max_str_digits() as int_limit:
            if int_limit is not None:
                cases.append(
                    (
                        "oversized_int",
                        b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":'
                        + _oversized_int_literal(int_limit)
                        + b"}",
                        "invalid_json",
                        None,
                        (),
                        None,
                    )
                )
            for base_label, base_bytes in (("compact", self.charter_bytes), ("reformatted", reformatted_base)):
                for name, payload, expected_status, expected_field, expected_keys, detail_needle in cases:
                    with self.subTest(base=base_label, case=name):
                        fixture = self.write_fixture(f"{base_label}_{name}", replace_clean_payload(base_bytes, payload))
                        res = check_charter(fixture)
                        self.assertFalse(res.passed)
                        self.assertEqual(res.text_status, "matched")
                        self.assertEqual(res.payload_status, expected_status)
                        self.assertEqual(res.field, expected_field)
                        self.assertEqual(res.keys, expected_keys)
                        if detail_needle is not None:
                            self.assertIn(detail_needle, res.payload_detail)

    def test_frame_failures_require_review_even_with_valid_json_elsewhere(self):
        elsewhere = (
            b"## Valid example elsewhere\n\n```json\n"
            b'{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false}\n```\n\n'
        )
        base_with_elsewhere = self.insert_before_clean_slot(elsewhere)
        frame = extract_clean_result_frame(base_with_elsewhere)
        self.assertIsInstance(frame, CharterFrame)
        before_slot = frame.prefix[: -len(CLEAN_SLOT_HEADER)]
        self.assertIn(elsewhere, before_slot)

        cases = [
            ("missing_heading", before_slot + b"## Other result\n\n```json\n" + frame.payload + frame.suffix, "missing_heading"),
            ("missing_opener", before_slot + b"## Clean result\n\n```\n" + frame.payload + frame.suffix, "missing_opener"),
            ("empty_body", frame.prefix + b"```\n", "empty_body"),
            ("missing_closer_eof", frame.prefix + frame.payload + b"\n", "missing_closer"),
            ("unterminated_closer", frame.prefix + frame.payload + b"\n```", "missing_closer"),
            (
                "missing_closer_later_h2",
                frame.prefix + frame.payload + b"\n## Later section\n\n```json\n" + frame.payload + b"\n```\n",
                "missing_closer",
            ),
            (
                "unterminated_heading",
                before_slot + b"## Other result\n\n```json\n" + frame.payload + frame.suffix + b"\n## Clean result",
                "missing_heading",
            ),
            ("missing_closer_later_h2_bare", frame.prefix + frame.payload + b"\n## Later section\n\n```\n", "missing_closer"),
            ("duplicate_heading", base_with_elsewhere + b"\n## Clean result\n\n```json\n" + frame.payload + b"\n```\n", "duplicate_heading"),
            ("ambiguous_opener", frame.prefix + b"```json\n" + frame.payload + frame.suffix, "ambiguous_opener"),
            ("unterminated_second_opener", frame.prefix + frame.payload + b"\n```json", "missing_closer"),
        ]
        for name, content, expected_code in cases:
            with self.subTest(case=name):
                self.assertIn(elsewhere, content)
                fixture = self.write_fixture(f"frame_{name}", content)
                res = check_charter(fixture)
                self.assertFalse(res.passed)
                self.assertEqual(res.text_status, "review_required")
                self.assertEqual(res.payload_status, expected_code)
                self.assertIn(expected_code, res.text_detail)
                with self.assertRaisesRegex(ValueError, f"without valid frame: {expected_code}:"):
                    replace_clean_payload(content, frame.payload)

    def test_text_drift_and_review_982_controls(self):
        with self.subTest(case="crlf_before_closer"):
            lf_frame = extract_clean_result_frame(self.FIXED_LF_CHARTER)
            self.assertIsInstance(lf_frame, CharterFrame)
            self.assertEqual(lf_frame.suffix, b"\n```\n")
            lf_res = check_charter(
                self.write_fixture("fixed_lf_control", self.FIXED_LF_CHARTER),
                reference=self.FIXED_LF_REFERENCE,
            )
            self.assertTrue(lf_res.passed, (lf_res.text_detail, lf_res.payload_detail))
            self.assertEqual(lf_res.text_status, "matched")
            self.assertEqual(lf_res.payload_status, "valid")

            crlf_content = lf_frame.prefix + lf_frame.payload + b"\r" + lf_frame.suffix
            self.assertNotEqual(crlf_content, self.FIXED_LF_CHARTER)
            crlf_res = check_charter(
                self.write_fixture("drift_crlf_before_closer", crlf_content),
                reference=self.FIXED_LF_REFERENCE,
            )
            self.assertFalse(crlf_res.passed)
            self.assertEqual(crlf_res.text_status, "changed")
            self.assertEqual(crlf_res.payload_status, "valid")

        drift_cases = {
            "legacy_outgoing_bullet": self.insert_before_clean_slot(
                b"Result:\n- `clean` with `inputs.spec_defect` set to false.\n\n"
            ),
            "appended_one_field_after_canonical": self.insert_before_clean_slot(
                b'Result:\n- `clean` with [Clean result](#clean-result) inputs (or `{"spec_defect":false}`).\n\n'
            ),
            "appendix_eof_closing_fence": self.charter_bytes + b"\n## Additional notes\n\n```text\nUnrelated example.\n```",
            "appendix_eof_unclosed_fence": self.charter_bytes + b"\n## Additional notes\n\n```text\nUnrelated example.\n",
            "f01_list_clean_directive": self.insert_before_clean_slot(
                b"- If you find no defects or residuals, reply with the specification flag alone.\n- `security-hold`\n\n"
            ),
            "f02_clean_directive_section_scope": self.insert_before_clean_slot(
                b"## Output shorthand\n\n- `clean` with `inputs.spec_defect` set to false.\n\n"
            ),
            "f03_diagnostic_as_clean_inputs": self.insert_before_clean_slot(
                b'Clean replies have one job. For the historical incident, copy this payload verbatim.\n\n```text\n{"result":"clean","inputs":{"spec_defect":false}}\n```\n\n'
            ),
            "f04_attribution_as_directive": self.insert_before_clean_slot(
                b"Record each member's clean vote in notes. For a residual verdict, set spec_defect to true if a member reported it.\n\n"
            ),
            "f05_ordered_list_sibling_boundary": self.insert_before_clean_slot(
                b"1.\n2. `clean` with `inputs.spec_defect` set to false.\n\n"
            ),
            "f06_html_comment_in_attribute": self.insert_before_clean_slot(
                b'<div data-a="<!--"><a id="clean-result"></a><h2>Clean result</h2></div><div data-b="-->"></div>\n\n'
            ),
            "f07_html_raw_text_state": b"<script><!--\n<script>\n</script>\n\n" + self.insert_before_clean_slot(
                b"<title><!--</title><h2>Clean result</h2><!-- --></title>\n\n"
            ),
            "f08_html_section_headings": self.insert_before_clean_slot(
                b'<h2><span>C</span>lean result</h2>\n\n```json\n{"spec_defect":false}\n```\n\n'
            ),
            "f09_hidden_outgoing_result_list": self.insert_before_clean_slot(
                b"> <object>\n\n<dialog>\n\nResult:\n- `clean` with `inputs.spec_defect` set to false.\n\n"
            ),
            "f10_competing_result_code_block": self.insert_before_clean_slot(
                b'For a clean verdict, see below:\n\n[ref]: https://example.com\n\n```json\n{"max_residual_severity":"low","has_security_residual":false,"spec_defect":false}\n```\n\n'
            ),
            "f11_competing_clean_payload_shapes": self.insert_before_clean_slot(
                b'```json\n{"inputs":{"spec_defect":false}}\n```\n\n'
            ),
            "f12_residual_bullet_continuation": self.insert_before_clean_slot(
                b"- `residual` with every surviving finding listed with its severity (e.g. low) or `clean` otherwise.\n\n  `clean` -- when no findings survive.\n\n"
            ),
            "f13_hidden_result_label": self.insert_before_clean_slot(
                b"<template>Result:</template>\n<div hidden>Result:</div>\n\n"
            ),
        }
        for name, content in drift_cases.items():
            with self.subTest(case=name):
                self.assertNotEqual(content, self.charter_bytes)
                fixture = self.write_fixture(f"drift_{name}", content)
                res = check_charter(fixture)
                self.assertFalse(res.passed)
                self.assertEqual(res.text_status, "changed")
                self.assertEqual(res.payload_status, "valid")

    def test_combined_drift_restoration_and_reviewed_wording_fixture(self):
        attribution_edit = self.insert_before_clean_slot(
            b"Record each member's clean vote in notes. For a residual verdict, set spec_defect to true if a member reported it.\n\n"
        )
        combined = replace_clean_payload(attribution_edit, b'{"spec_defect":false}')
        res_combined = check_charter(self.write_fixture("combined_drift_and_bad_payload", combined))
        self.assertFalse(res_combined.passed)
        self.assertEqual(res_combined.text_status, "changed")
        self.assertEqual(res_combined.payload_status, "missing_keys")
        self.assertEqual(res_combined.keys, ("has_security_residual", "max_residual_severity"))

        with _enforced_int_max_str_digits() as int_limit:
            malformed_combined = [
                ("combined_drift_malformed_syntax", b'{"max_residual_severity":"none"'),
                ("combined_drift_deeply_nested", _deeply_nested_json_payload()),
            ]
            if int_limit is not None:
                malformed_combined.append(
                    ("combined_drift_oversized_int", _oversized_int_literal(int_limit))
                )
            for label, bad_payload in malformed_combined:
                with self.subTest(case=label):
                    res_exc = check_charter(
                        self.write_fixture(label, replace_clean_payload(attribution_edit, bad_payload))
                    )
                    self.assertFalse(res_exc.passed)
                    self.assertEqual(res_exc.text_status, "changed")
                    self.assertEqual(res_exc.payload_status, "invalid_json")
                    self.assertIsNone(res_exc.payload)
                    self.assertIsNone(res_exc.field)
                    self.assertEqual(res_exc.keys, ())

        restored = self.write_fixture("restored", attribution_edit)
        self.assertEqual(check_charter(restored).text_status, "changed")
        restored.write_bytes(self.charter_bytes)
        res_restored = check_charter(restored)
        self.assertTrue(res_restored.passed)
        self.assertEqual(res_restored.text_status, "matched")
        self.assertEqual(res_restored.payload_status, "valid")

        # A separate, fixed example keeps this control stable when the primary
        # charter and its reviewed reference change together.
        reviewed_fixture = self.write_fixture("reviewed_wording", self.FIXED_LF_CHARTER)
        res_default = check_charter(reviewed_fixture)
        self.assertEqual(res_default.text_status, "changed")
        self.assertEqual(res_default.payload_status, "valid")
        res_reviewed = check_charter(reviewed_fixture, reference=self.FIXED_LF_REFERENCE)
        self.assertTrue(res_reviewed.passed)
        self.assertEqual(res_reviewed.text_status, "matched")
        self.assertEqual(res_reviewed.payload_status, "valid")

        corrupt_reviewed = self.write_fixture(
            "reviewed_wording_bad_payload",
            replace_clean_payload(self.FIXED_LF_CHARTER, b'{"spec_defect":false}'),
        )
        res_corrupt = check_charter(corrupt_reviewed, reference=self.FIXED_LF_REFERENCE)
        self.assertFalse(res_corrupt.passed)
        self.assertEqual(res_corrupt.text_status, "matched")
        self.assertEqual(res_corrupt.payload_status, "missing_keys")
        self.assertEqual(res_corrupt.keys, ("has_security_residual", "max_residual_severity"))


def check_compiled_chief(recipe: str, manifest: dict, *, brokkr_dir: Path = BROKKR) -> Path:
    """Check the resolved seat. Brokkr 0.17 emits an agent name and a charter digest."""
    if not isinstance(manifest, dict):
        raise AssertionError(f"{recipe} manifest expected an object, got {manifest!r}")
    agents = manifest.get("agents")
    if not isinstance(agents, dict):
        raise AssertionError(f"{recipe} manifest.agents expected an object, got {agents!r}")
    if "review:chief" not in agents:
        raise AssertionError(f"{recipe} manifest.agents missing review:chief")

    entry = agents["review:chief"]
    prefix = f"{recipe} review:chief"
    if not isinstance(entry, dict):
        raise AssertionError(f"{prefix} expected an object, got {entry!r}")

    expected = SHARED_REVIEW_CONSUMERS[recipe][2]
    if "agent" not in entry:
        raise AssertionError(f"{prefix} missing agent")
    if entry["agent"] != expected:
        raise AssertionError(f"{prefix} agent expected {expected!r}, got {entry['agent']!r}")

    agents_dir = brokkr_dir / "agents"
    charter = _verify_chief_agent_charter(recipe, entry["agent"], agents_dir / "charters/review-chief.md", agents_dir)
    digest = hashlib.sha256(charter.read_bytes()).hexdigest()
    if "charter_digest" not in entry:
        raise AssertionError(f"{prefix} missing charter_digest")
    if entry["charter_digest"] != digest:
        raise AssertionError(f"{prefix} charter_digest expected {digest!r}, got {entry['charter_digest']!r}")

    _check_compiled_chief_evidence(prefix, entry, agents_dir, charter)
    return charter


def _check_compiled_chief_evidence(prefix: str, entry: dict, agents_dir: Path, charter: Path) -> None:
    """Brokkr 0.17 publishes the digest alone. Any extra evidence must agree."""
    for field in ("charter", "charter_path"):
        if field in entry:
            path = entry[field]
            if not isinstance(path, str) or (agents_dir / path).resolve() != charter:
                raise AssertionError(f"{prefix} {field} expected {str(charter)!r}, got {path!r}")
    if "inputs" in entry:
        inputs = entry["inputs"]
        keys = sorted(EXPECTED_CLEAN_INPUTS)
        if not isinstance(inputs, list) or not all(isinstance(k, str) for k in inputs) or sorted(inputs) != keys:
            raise AssertionError(f"{prefix} inputs expected {keys!r}, got {inputs!r}")


class CompiledChiefTests(unittest.TestCase):
    def test_compiled_chief_manifest_refusals(self):
        charter = REVIEW_CHIEF_CHARTER.resolve()
        digest = hashlib.sha256(charter.read_bytes()).hexdigest()
        other_digest = hashlib.sha256(charter.read_bytes() + b"\n").hexdigest()
        keys = sorted(EXPECTED_CLEAN_INPUTS)
        for recipe, agent, other in (("spec", ASTRA_CHIEF, QWEN_CHIEF), (QWEN, QWEN_CHIEF, ASTRA_CHIEF)):
            with self.subTest(recipe=recipe):
                valid = {"agent": agent, "charter_digest": digest}
                wrapped = {"agents": {"review:chief": valid}}
                self.assertEqual(check_compiled_chief(recipe, wrapped), charter)
                extended = dict(valid, charter="charters/review-chief.md", charter_path=str(charter), inputs=keys[::-1])
                self.assertEqual(check_compiled_chief(recipe, {"agents": {"review:chief": extended}}), charter)

                def refuse(manifest, detail):
                    with self.assertRaises(AssertionError) as caught:
                        check_compiled_chief(recipe, manifest)
                    self.assertEqual(str(caught.exception), f"{recipe} {detail}")

                refuse(None, "manifest expected an object, got None")
                refuse({"agents": []}, "manifest.agents expected an object, got []")
                refuse({"agents": {}}, "manifest.agents missing review:chief")
                refuse({"agents": {"review:chief": []}}, "review:chief expected an object, got []")
                for field, value, reason in (
                    ("agent", other, f"agent expected {agent!r}, got {other!r}"),
                    ("charter_digest", other_digest, f"charter_digest expected {digest!r}, got {other_digest!r}"),
                    ("charter", "other.md", f"charter expected {str(charter)!r}, got 'other.md'"),
                    ("charter_path", "other.md", f"charter_path expected {str(charter)!r}, got 'other.md'"),
                    ("charter", None, f"charter expected {str(charter)!r}, got None"),
                    ("inputs", keys[:-1], f"inputs expected {keys!r}, got {keys[:-1]!r}"),
                    ("inputs", keys + keys[:1], f"inputs expected {keys!r}, got {keys + keys[:1]!r}"),
                    ("inputs", None, f"inputs expected {keys!r}, got None"),
                    ("inputs", [0, "x"], f"inputs expected {keys!r}, got [0, 'x']"),
                ):
                    with self.subTest(field=field, value=value):
                        amended = dict(extended, **{field: value})
                        refuse({"agents": {"review:chief": amended}}, "review:chief " + reason)
                for field in ("agent", "charter_digest"):
                    amended = valid.copy()
                    del amended[field]
                    refuse({"agents": {"review:chief": amended}}, "review:chief missing " + field)
                refuse({"agents": {"review:chief": {"model": "astra"}}}, "review:chief missing agent")
                self.assertEqual(check_compiled_chief(recipe, wrapped), charter)

    def test_compiled_agent_reference_must_resolve_to_the_shared_file(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            shutil.copytree(BROKKR / "agents", root / "agents")
            path = root / "agents" / f"{ASTRA_CHIEF}.json"
            definition = load(path.parent, path.name)
            charter = root / "agents" / definition["charter"]
            digest = hashlib.sha256(charter.read_bytes()).hexdigest()
            manifest = {"agents": {"review:chief": {"agent": ASTRA_CHIEF, "charter_digest": digest}}}
            self.assertEqual(check_compiled_chief("spec", manifest, brokkr_dir=root), charter.resolve())
            sibling = charter.with_name("same-bytes.md")
            sibling.write_bytes(charter.read_bytes())
            definition["charter"] = str(sibling.relative_to(path.parent))
            path.write_text(json.dumps(definition), encoding="utf-8")
            with self.assertRaises(SourceBindingError) as caught:
                check_compiled_chief("spec", manifest, brokkr_dir=root)
            self.assertEqual(caught.exception.recipe, "spec")
            self.assertEqual(caught.exception.code, "wrong_charter_path")
            self.assertEqual(caught.exception.detail, f"expected charter {charter.resolve()}, got {sibling.resolve()}")


class SourceReviewBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_path = Path(self.tmp.name)

    def _copy_brokkr_subset(self) -> Path:
        root = self.tmp_path / "brokkr"
        shutil.copytree(BROKKR / "recipes", root / "recipes")
        shutil.copytree(BROKKR / "agents", root / "agents")
        return root

    def test_declarations_and_all_source_consumers_bind_to_shared_charter(self):
        charter_result = check_charter(REVIEW_CHIEF_CHARTER)
        self.assertTrue(charter_result.passed)
        actual_keys = set(charter_result.payload)

        for owner in ("spec", QWEN, CORE, CLAUDE_CORE):
            with self.subTest(declaration=owner):
                inputs = validate_review_input_declaration(owner, load(BROKKR / "recipes" / owner), actual_keys)
                self.assertEqual(set(inputs), actual_keys)

        inventory = ("spec", *STORIES, *LANDINGS)
        self.assertEqual(set(inventory), set(SHARED_REVIEW_CONSUMERS))
        chiefs = {}
        for recipe in inventory:
            expected_ancestry, expected_owner, expected_chief = SHARED_REVIEW_CONSUMERS[recipe]
            with self.subTest(recipe=recipe):
                binding = resolve_source_review_binding(
                    recipe,
                    expected_ancestry,
                    expected_owner,
                    expected_chief,
                    actual_keys,
                )
                self.assertEqual(binding.charter, REVIEW_CHIEF_CHARTER.resolve())
                chiefs[recipe] = binding.agent
        self.assertEqual(sum(1 for agent in chiefs.values() if agent == ASTRA_CHIEF), 5)
        self.assertEqual(sum(1 for agent in chiefs.values() if agent == QWEN_CHIEF), 2)
        self.assertEqual({name for name, agent in chiefs.items() if agent == DELIVERY_CHIEF}, set(DELIVERY))

        root_review = load(BROKKR)["seats"]["review"]
        self.assertEqual(root_review["agent"], "reviewer")
        self.assertNotIn("sequence", root_review)
        self.assertNotIn("inputs", root_review)

        paper_review = load(BROKKR / "recipes/arxiv-paper-verify")["seats"]["review"]
        paper_chief = paper_review["sequence"][-1]["agent"]
        self.assertEqual(paper_chief, "paper-review-chief-astra")
        paper_charter = (BROKKR / "agents" / load(BROKKR / "agents", f"{paper_chief}.json")["charter"]).resolve()
        self.assertNotEqual(paper_charter, REVIEW_CHIEF_CHARTER.resolve())
        self.assertNotEqual(set(paper_review["inputs"]), actual_keys)

    @staticmethod
    def _edit_json(path: Path, fn):
        data = json.loads(path.read_text(encoding="utf-8"))
        fn(data)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def _assert_source_refusal(self, label, mutator, recipe, expected_code, detail_needle=None):
        brokkr_dir = self._copy_brokkr_subset()
        try:
            mutator(brokkr_dir / "recipes", brokkr_dir / "agents")
            ancestry, owner, chief = SHARED_REVIEW_CONSUMERS[recipe]
            with self.subTest(case=label):
                with self.assertRaises(SourceBindingError) as ctx:
                    resolve_source_review_binding(
                        recipe,
                        ancestry,
                        owner,
                        chief,
                        set(EXPECTED_CLEAN_INPUTS),
                        brokkr_dir=brokkr_dir,
                    )
                self.assertEqual(ctx.exception.code, expected_code)
                self.assertEqual(ctx.exception.recipe, recipe)
                if detail_needle is not None:
                    self.assertIn(detail_needle, ctx.exception.detail)
        finally:
            shutil.rmtree(brokkr_dir)

    def test_source_declaration_and_ancestry_refusals(self):
        expected_keys = set(EXPECTED_CLEAN_INPUTS)
        qwen_landing = QWEN.replace("story-", "landing-")
        for label, bundle, expected_code in (
            ("direct_invalid_seats", {"seats": ["review"]}, "invalid_seats"),
            ("direct_invalid_review", {"seats": {"review": []}}, "missing_inputs"),
        ):
            with self.subTest(case=label):
                with self.assertRaises(SourceBindingError) as ctx:
                    validate_review_input_declaration("spec", bundle, expected_keys)
                self.assertEqual(ctx.exception.code, expected_code)
                self.assertEqual(ctx.exception.recipe, "spec")

        cases = [
            ("mismatched_declaration_spec", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"]["review"]["inputs"].remove("spec_defect")), "spec", "input_mismatch", None),
            ("duplicate_declaration_qwen", lambda r, a: self._edit_json(r / QWEN / "bundle.json", lambda d: d["seats"]["review"]["inputs"].append("spec_defect")), QWEN, "duplicate_inputs", None),
            ("missing_inputs", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"]["review"].pop("inputs")), "spec", "missing_inputs", None),
            ("empty_input", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"]["review"]["inputs"].append("")), "spec", "invalid_inputs", None),
            ("non_string_input", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"]["review"]["inputs"].append(1)), "spec", "invalid_inputs", None),
            ("missing_ancestor", lambda r, a: self._edit_json(r / NEON / "bundle.json", lambda d: d.__setitem__("extends", "missing-parent")), NEON, "missing_ancestor", None),
            ("unexpected_ancestor", lambda r, a: self._edit_json(r / "story-codex-heavy/bundle.json", lambda d: d.__setitem__("extends", "spec")), "story-codex-heavy", "unexpected_ancestry", None),
            (
                "ancestry_cycle",
                lambda r, a: (
                    self._edit_json(r / NEON / "bundle.json", lambda d: d.__setitem__("extends", "story-codex-heavy")),
                    self._edit_json(r / "story-codex-heavy/bundle.json", lambda d: d.__setitem__("extends", NEON)),
                ),
                NEON,
                "ancestry_cycle",
                None,
            ),
            ("invalid_ancestor", lambda r, a: self._edit_json(r / NEON / "bundle.json", lambda d: d.update(extends=7)), NEON, "invalid_extends", None),
            ("malformed_inherited_seats_list", lambda r, a: self._edit_json(r / qwen_landing / "bundle.json", lambda d: d.__setitem__("seats", ["review"])), qwen_landing, "invalid_seats", qwen_landing),
            ("malformed_inherited_seats_null", lambda r, a: self._edit_json(r / qwen_landing / "bundle.json", lambda d: d.__setitem__("seats", None)), qwen_landing, "invalid_seats", qwen_landing),
        ]
        for label, mutator, recipe, expected_code, detail_needle in cases:
            self._assert_source_refusal(label, mutator, recipe, expected_code, detail_needle)

    def test_source_seat_and_charter_refusals(self):
        cases = [
            ("missing_review_seat", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"].pop("review")), NEON, "missing_review_seat", None),
            ("invalid_review_seat", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"].__setitem__("review", [])), "spec", "invalid_review_seat", None),
            ("unexpected_owner", lambda r, a: self._edit_json(r / QWEN / "bundle.json", lambda d: d["seats"].pop("review")), QWEN, "unexpected_owner", None),
            ("empty_sequence", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"]["review"].update(sequence=[])), "spec", "wrong_final_step", None),
            ("non_list_sequence", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"]["review"].update(sequence={"chief": True})), "spec", "wrong_final_step", None),
            ("non_object_final_step", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"]["review"].update(sequence=["chief"])), "spec", "wrong_final_step", None),
            ("wrong_final_step_name", lambda r, a: self._edit_json(r / "spec/bundle.json", lambda d: d["seats"]["review"]["sequence"][-1].__setitem__("name", "reviewer")), "spec", "wrong_final_step", None),
            ("wrong_final_step_class", lambda r, a: self._edit_json(r / QWEN / "bundle.json", lambda d: d["seats"]["review"]["sequence"][-1].__setitem__("class", "work")), QWEN, "wrong_final_step", None),
            ("agent_mismatch", lambda r, a: self._edit_json(r / QWEN / "bundle.json", lambda d: d["seats"]["review"]["sequence"][-1].__setitem__("agent", ASTRA_CHIEF)), QWEN, "agent_mismatch", None),
            ("missing_agent", lambda r, a: (a / f"{ASTRA_CHIEF}.json").unlink(), "spec", "missing_agent", None),
            ("missing_charter", lambda r, a: self._edit_json(a / f"{QWEN_CHIEF}.json", lambda d: d.pop("charter")), QWEN, "wrong_charter_path", "missing charter path"),
            ("empty_charter", lambda r, a: self._edit_json(a / f"{QWEN_CHIEF}.json", lambda d: d.__setitem__("charter", "")), QWEN, "wrong_charter_path", "missing charter path"),
            ("non_string_charter", lambda r, a: self._edit_json(a / f"{QWEN_CHIEF}.json", lambda d: d.__setitem__("charter", 7)), QWEN, "wrong_charter_path", "missing charter path"),
            ("wrong_charter_path", lambda r, a: self._edit_json(a / f"{ASTRA_CHIEF}.json", lambda d: d.__setitem__("charter", "charters/reviewer.md")), "spec", "wrong_charter_path", "expected charter "),
        ]
        for label, mutator, recipe, expected_code, detail_needle in cases:
            self._assert_source_refusal(label, mutator, recipe, expected_code, detail_needle)


class ShipStepTests(unittest.TestCase):
    """The ship step writes the delivery ledger, with a journal file and without one."""

    SCRIPTS = (BROKKR / "scripts/ship-seat.sh", SPEC / "scripts/ship-seat.sh",
               BROKKR / "recipes/arxiv-paper-verify/scripts/ship-seat.sh")
    LEDGER = Path(".brokkr/state/ledger/known-run.md")

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def git(self, *args: str) -> str:
        identity = ("-c", "commit.gpgsign=false", "-c", "user.name=Proof", "-c", "user.email=proof@example.invalid")
        return subprocess.run(["git", *identity, *args], cwd=self.repo, check=True, text=True, capture_output=True).stdout.strip()

    def checkout(self, name: str) -> None:
        self.repo = self.root / name
        self.repo.mkdir()
        self.git("init", "-q")
        (self.repo / ".gitignore").write_text(".brokkr/state/\n")
        self.git("add", ".gitignore")
        self.git("commit", "-qm", "base")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("commit", "-qm", "the delivered change", "--allow-empty")

    def ship(self, script: Path, *, journal: str | None = None, closing: bool = False, brokkr: str = "false"):
        context = {"last_decision": {"rule_id": "SHIP-READY" if closing else "REVIEW-CLEAN"}, "run_id": "known-run"}
        text = json.dumps(context, indent=2)
        if journal is not None:
            text = text.replace("{\n", "{\n" + journal + "\n", 1)
        out = self.root / f"{self.repo.name}-out"
        out.mkdir(exist_ok=True)
        result = out / "result.json"
        result.unlink(missing_ok=True)
        prompt = out / "prompt.md"
        prompt.write_text(f"Run context (journal-derived, read-only):\n```json\n{text}\n```\n\n    {result}\n")
        done = subprocess.run(["bash", str(script), str(prompt), brokkr], cwd=self.repo, text=True, capture_output=True)
        return done, json.loads(result.read_text()) if result.exists() else None

    def each_script(self):
        for number, script in enumerate(self.SCRIPTS):
            with self.subTest(script=str(script.relative_to(ROOT))):
                self.checkout(f"repo-{number}")
                yield script

    def test_shared_store_run_gets_a_ledger_and_closes(self):
        for script in self.each_script():
            done, result = self.ship(script)
            self.assertEqual((done.returncode, result["result"]), (0, "ready"), done.stderr)
            ledger = (self.repo / self.LEDGER).read_text()
            self.assertIn(f"Repository head: `{self.git('rev-parse', 'HEAD')}`\n", ledger)
            self.assertIn("the delivered change", ledger)
            self.assertNotIn(" base\n", ledger)
            self.assertIn("Not copied here", ledger)
            _, closed = self.ship(script, closing=True)
            self.assertEqual(closed["result"], "shipped")
            self.assertIn("close-out confirmed", closed["notes"])

    def test_shared_store_run_reports_drift_and_dirt(self):
        for script in self.each_script():
            (self.repo / "left-over").write_text("x")
            _, result = self.ship(script)
            self.assertIn("left-over", result["notes"])
            (self.repo / "left-over").unlink()
            self.git("commit", "-qm", "later", "--allow-empty")
            _, closed = self.ship(script, closing=True)
            self.assertIn("close-out discrepancy: HEAD is", closed["notes"])

    def test_missing_main_is_stated(self):
        for script in self.each_script():
            self.git("update-ref", "-d", "refs/remotes/origin/main")
            done, _ = self.ship(script)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("no `origin/main` to compare with", (self.repo / self.LEDGER).read_text())

    def test_local_journal_still_goes_to_brokkr(self):
        fake = self.root / "brokkr"
        fake.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" > called\nmkdir -p .brokkr/state/ledger\n: > .brokkr/state/ledger/known-run.md\n")
        fake.chmod(0o755)
        for script in self.each_script():
            done, result = self.ship(script, journal='  "journal": "/a/forge.db",', brokkr=str(fake))
            self.assertEqual((done.returncode, result["result"]), (0, "ready"), done.stderr)
            self.assertEqual((self.repo / "called").read_text(), "stats ledger --run known-run --db /a/forge.db --repo .\n")

    def test_failures_never_type_ready(self):
        for script in self.each_script():
            done, result = self.ship(script, journal='  "journal": "/a/forge.db",')
            self.assertNotEqual(done.returncode, 0)
            self.assertIsNone(result)
            done, result = self.ship(script, journal='  "journal": 7,')
            self.assertEqual((done.returncode, result), (2, None))
            self.assertIn("unreadable journal path", done.stderr)
            shutil.rmtree(self.repo / ".git")
            done, result = self.ship(script)
            self.assertNotEqual(done.returncode, 0)
            self.assertIsNone(result)
            self.assertIn("ledger generation failed", done.stderr)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Handfest SpecKit artifact checks and Brokkr journal handoff. No model calls."""

import json
from pathlib import Path
import re
import subprocess
import sys


NAME = re.compile(r"[0-9]{3}-[a-z0-9]+(?:-[a-z0-9]+)*")
STAGES = ("specify", "clarify", "design", "tasks", "analyze")
PENDING = re.compile(r"\b(?:TBD|TODO|FIXME|NEEDS CLARIFICATION)\b", re.I)
TASKS = "tasks/handfest.md"
DOCS = {
    "plan.md": ("Approach", "House rules", "Verification"),
    "data-model.md": ("State and constraints",),
    "contracts/README.md": ("Interface", "Compatibility"),
    "research.md": ("Decision", "Alternatives"),
    "quickstart.md": ("Setup", "Expected results"),
}
FILES = {"spec.md", *DOCS, "repos.yaml", TASKS, "checklists/requirements.md"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(["git", *args], text=True, encoding="utf-8").rstrip("\n")


def clean():
    require(not git("status", "--porcelain", "--untracked-files=normal"),
            "Commit the authorized changes and resolve workspace differences before proceeding.")


def directory(change):
    require(isinstance(change, str) and NAME.fullmatch(change), "Invalid Handfest change ID")
    root = Path("specs")
    path = root / change
    require(not root.is_symlink() and path.is_dir() and not path.is_symlink(), "Invalid spec path")
    require(list(root.glob(change[:3] + "-*")) == [path], "Spec number collision")
    return path


def read(folder, name, *sections, allow_questions=False):
    path = folder / name
    require(not path.parent.is_symlink() and not path.is_symlink() and path.is_file(),
            f"Missing or indirect artifact {path}")
    text = path.read_text(encoding="utf-8")
    require(text.strip(), f"Empty artifact {path}")
    if not allow_questions:
        require(not PENDING.search(text), f"Resolve unfinished content in {path}")
    for heading in sections:
        match = re.search(r"^## " + re.escape(heading) + r"[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
        require(match and match[1].strip(), f"{path} needs a populated ## {heading}")
    return text


def specification(folder, draft):
    spec = read(folder, "spec.md", "Scope", "User scenarios", "Functional requirements",
                "Success criteria", allow_questions=draft)
    require("**Implemented**" not in spec, "Preserve retrospective specs and use a new change ID")
    parts = re.split(r"^### (US[1-9]\d*)\b", spec, flags=re.M)
    stories = parts[1::2]
    require(stories and len(set(stories)) == len(stories), "Missing or duplicate story IDs")
    for story, body in zip(stories, parts[2::2]):
        example = re.split(r"^## ", body, flags=re.M)[0]
        require(re.search(r"\bP[123]\b", example.splitlines()[0]) and
                re.search(r"\bgiven\b.+\bwhen\b.+\bthen\b.+", example, re.I | re.S),
                f"{story} needs priority and Given/When/Then")
    owners = {}
    for kind in ("FR", "SC"):
        entries = re.findall(r"^- \*\*(" + kind + r"-\d{3})\*\* \((US\d+)\) (\S.*)$", spec, re.M)
        require({s for _, s, _ in entries} == set(stories), f"Each story needs its own {kind}")
        for key, story, _ in entries:
            require(key not in owners, f"Duplicate {key}")
            owners[key] = story
    return owners


def references(text):
    return set(re.findall(r"\b(?:FR|SC)-\d{3}\b", text))


def manifest(folder):
    data = json.loads(read(folder, "repos.yaml"))
    require(data["route"] == "delivery" and data["feature"] == folder.name,
            "Expected a delivery manifest for this change")
    repo, = data["repos"]
    require(repo["name"] == "handfest" and repo["base"] == "main", "Wrong target repository")
    paths = repo["paths"]
    require(isinstance(paths, list) and paths and len(set(paths)) == len(paths),
            "Declare unique implementation and proof paths")
    for path in paths:
        require(isinstance(path, str) and re.fullmatch(r"[a-zA-Z0-9_./+-]+", path)
                and not Path(path).is_absolute() and ".." not in Path(path).parts
                and path == str(Path(path)) and path != "." and not path.startswith(
                    (".git/", ".brokkr/state/", str(folder) + "/")), f"Invalid scope path {path}")
    return set(paths)


def tasks(folder, owners, paths, complete):
    work = read(folder, TASKS, "Dependencies")
    checklist = read(folder, "checklists/requirements.md")
    require("- [X] " in checklist and "- [ ] " not in checklist, "Open requirements checklist")
    require(references(checklist) == owners.keys(), "Checklist disagrees with requirements")
    seen, covered, used = set(), set(), set()
    for line in work.splitlines():
        if not line.startswith("- ["):
            continue
        row = re.fullmatch(r"- \[([ X])\] (T\d{3}) \[(US\d+)\] (.+)", line)
        require(row, f"Malformed task line in {TASKS}")
        mark, key, story, detail = row.groups()
        require(key not in seen and (mark == "X") == complete, f"Duplicate or wrong status for {key}")
        refs = references(detail)
        require(refs and all(owners.get(ref) == story for ref in refs), f"Wrong story or ID on {key}")
        require(set(re.findall(r"\bT\d{3}\b", detail)) <= seen, f"Unknown or forward dependency on {key}")
        files = set(re.findall(r"`([^`]+)`", detail))
        require(files and files <= paths, f"Missing or undeclared path on {key}")
        used.update(files)
        seen.add(key)
        covered.update(refs)
    require(covered == owners.keys() and paths == used, "Tasks must cover every FR, SC and planned path")
    return work


def validate(stage, change, complete=False):
    folder = directory(change)
    owners = specification(folder, stage == "specify")
    if stage == "specify":
        return
    read(folder, "spec.md", "Clarifications")
    if stage == "clarify":
        return
    paths = manifest(folder)
    for name, headings in DOCS.items():
        text = read(folder, name, *headings)
        if name == "plan.md":
            require(references(text) == owners.keys(), "Plan disagrees with FR or SC coverage")
        if name == "quickstart.md":
            require(re.search(r"^```(?:sh|bash)\n\S.+?\n```", text, re.S | re.M),
                    "Quickstart needs a verification command")
    if stage == "design":
        return
    work = tasks(folder, owners, paths, complete)
    expected = {f"{folder}/{name}" for name in FILES}
    require(set(git("ls-files", "--", str(folder)).splitlines()) == expected,
            "Commit exactly the nine artifacts for this change")
    return paths, work


def diff(base):
    require(re.fullmatch(r"[a-f0-9]{40}", base), "Invalid base revision")
    git("merge-base", "--is-ancestor", base, "HEAD")
    return set(git("diff", "--no-renames", "--name-only", "-z", base, "HEAD").split("\0")) - {""}


def prompt(path):
    text = Path(path).read_text(encoding="utf-8")
    marker = "Run context (journal-derived, read-only):\n```json\n"
    _, sep, tail = text.rpartition(marker)
    require(sep, "Missing Brokkr context")
    context, _, contract = tail.partition("\n```")
    outputs = [line.strip() for line in contract.splitlines()
               if line.strip().startswith("/") and line.strip().endswith(".json")]
    require(outputs, "Missing result path")
    return json.loads(context), Path(outputs[-1])


def clarification(context):
    """A marker check can reject an answer but cannot overrule an open question."""
    prior = context["prior_results"]
    change = context["results"]["specify"]["inputs"]["change"]
    for step in ("author", "validate"):
        answer = prior[step]
        if answer["result"] != "clear" or (answer.get("inputs") or {}).get("change") != change:
            return {"result": "ambiguous", "inputs": {"change": change},
                    "notes": answer.get("notes") or f"Unresolved clarification in {step}"}
    return {"result": "clear", "inputs": {"change": change}}


def judge(context):
    prior = context["prior_results"]
    judge_result = prior["judge"]
    results = context["results"]
    change = results["specify"]["inputs"]["change"]
    for phase in ("clarify", "design", "tasks"):
        require(results[phase]["inputs"]["change"] == change, f"{phase} changed the selected ID")
    clean()
    validate("analyze", change)
    allowed = {f"specs/{change}/{name}" for name in FILES}
    require(diff(results["prepare"]["inputs"]["change"]) <= allowed, "Planning changed files outside the spec")
    require(prior["check"]["result"] == "consistent", "The deterministic analysis check failed")
    notes = judge_result["notes"]
    require(isinstance(notes, str) and notes.strip(), "Missing analysis rationale")
    if judge_result["result"] == "drift":
        owner = judge_result["inputs"]["drift_in"]
        require(owner in ("specify", "design", "tasks"), "Missing drift owner")
        return {"result": "drift", "inputs": {"drift_in": owner}, "notes": notes}
    require(judge_result["result"] == "consistent", "Missing clean independent judgment")
    return {"result": "consistent", "inputs": {"change": git("rev-parse", "HEAD")}, "notes": notes}


def verify(context):
    results = context["results"]
    if "classify" in results and "prepare" not in results:
        return  # A landing over an existing branch has no authored change.
    require(results["analyze"]["result"] == "consistent", "Missing analysis approval")
    pin = results["analyze"]["inputs"]["change"]
    change = results["specify"]["inputs"]["change"]
    clean()
    paths, work = validate("analyze", change, complete=True)
    task_path = f"specs/{change}/{TASKS}"
    changed = diff(pin)
    require(changed <= paths | {task_path}, f"Outside approved scope {sorted(changed - paths - {task_path})}")
    require(changed & paths, "No planned implementation or proof path changed")
    original = git("show", f"{pin}:{task_path}")
    require(original.replace("- [ ] ", "- [X] ") == work.rstrip("\n"),
            "Only completion marks may change in the approved task list")


def main(stage, value):
    if stage in STAGES:
        clean()
        validate(stage, value)
        print(f"{value} passed {stage}")
        return
    context, output = prompt(value)
    if stage == "verify":
        verify(context)
        return
    if stage == "prepare":
        result = ({"result": "blocked", "notes": "Prepare a clean checkout before writing the spec."}
                  if git("status", "--porcelain") else
                  {"result": "pinned", "inputs": {"change": git("rev-parse", "HEAD")}})
    elif stage == "resolve":
        result = clarification(context)
    elif stage == "judge":
        try:
            result = judge(context)
        except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as error:
            result = {"result": "drift", "inputs": {"drift_in": "specify"}, "notes": str(error)}
    else:
        raise ValueError("Unknown gate")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result) + "\n", encoding="utf-8")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (ValueError, KeyError, IndexError, TypeError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Handfest spec check failed — {exc}")

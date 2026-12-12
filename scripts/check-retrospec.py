#!/usr/bin/env python3
"""Check retrospective specs against the Git objects they describe."""

import argparse
from collections import defaultdict
from functools import lru_cache
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SPECS = ROOT / "specs"
ARTIFACTS = (
    "spec.md", "plan.md", "research.md", "data-model.md", "contracts/README.md",
    "tasks/handfest.md", "checklists/requirements.md", "quickstart.md", "repos.yaml",
)
EVIDENCE = re.compile(r"\[`([^`]+)`\]\(\.\./\.\./\.\./([^#)]+)#L(\d+)\)")
ERRORS = (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(
        ["git", *args], cwd=ROOT, text=True, encoding="utf-8"
    ).rstrip("\n")


@lru_cache(maxsize=None)
def tree(revision):
    return set(git("ls-tree", "-r", "--name-only", revision).splitlines())


@lru_cache(maxsize=None)
def lines(revision, path):
    return git("show", f"{revision}:{path}").splitlines()


@lru_cache(maxsize=None)
def changed(commit, revision):
    git("merge-base", "--is-ancestor", commit, revision)
    return set(git("diff-tree", "--root", "--first-parent", "-m", "-r",
                   "--no-commit-id", "--name-only", commit).splitlines())


def repository(name, manifest):
    require(manifest["feature"] == name and manifest["route"] == "retrospec",
            "incorrect feature or route")
    repo, = manifest["repos"]
    require(repo["name"] == "handfest" and repo["base"] and repo["branch"],
            "missing Handfest branch information")
    revision, commit = repo["snapshot_sha"], repo["implementation_sha"]
    for pin in (revision, commit):
        require(re.fullmatch("[0-9a-f]{40}", pin), f"invalid pin {pin}")
    for kind in ("sources", "evidence"):
        paths = repo[kind]
        require(paths and len(paths) == len(set(paths)), f"empty or repeated {kind}")
        missing = set(paths) - tree(revision)
        require(not missing, f"paths absent at {revision[:7]} {sorted(missing)}")
    paths = set(repo["sources"] + repo["evidence"])
    require(paths & changed(commit, revision), f"unrelated implementation {commit}")
    return revision, paths, set(repo["evidence"])


def check_links(folder, docs, paths):
    for filename, text in docs.items():
        for link in re.findall(r"\[[^\]\n]*\]\(([^)#\s]+)(?:#[^)]*)?\)", text):
            if "://" in link:
                continue
            target = (folder / filename).parent / link
            normalized = target.resolve().relative_to(ROOT)
            require(str(normalized) in paths or target.is_file(),
                    f"broken link in {filename} to {link}")


def check_symbols(docs, revision, paths):
    for name in ("contracts/README.md", "data-model.md"):
        anchors = re.findall(r"\[`(\w+)`\]\((?:\.\./)+([^#)]+\.rs)#L(\d+)\)", docs[name])
        for symbol, path, number in anchors:
            require(path in paths, f"undeclared source {path}")
            content = lines(revision, path)
            line = int(number)
            pattern = r"\b(?:fn|struct|trait|enum|type)\s+" + re.escape(symbol) + r"\b"
            require(1 <= line <= len(content) and re.search(pattern, content[line - 1]),
                    f"lost definition of {symbol} at {path} line {line}")


def unique_ids(pattern, text):
    ids = re.findall(pattern, text, re.MULTILINE)
    require(ids and len(ids) == len(set(ids)), f"missing or duplicate IDs for {pattern}")
    return set(ids)


def traceability(docs, revision, evidence):
    spec = docs["spec.md"]
    tasks = docs["tasks/handfest.md"]
    checklist = docs["checklists/requirements.md"]
    stories = unique_ids(r"^### (US\d+)\b", spec)
    require("**Implemented**" in spec and "US1" in stories, "missing implementation or US1")
    require("```bash\n" in docs["quickstart.md"], "missing verification command")
    require(not re.search(r"^- \[ \]", tasks, re.M), "unfinished retrospective task")
    task_ids = unique_ids(r"^- \[X\] (T\d{3})\b", tasks)
    require(task_ids == set(re.findall(r"\bT\d{3}\b", checklist)), "task links disagree")
    require(set(re.findall(r"\[(US\d+)\]", tasks)) == stories, "task stories disagree")
    for kind in ("FR", "SC"):
        ids = unique_ids(r"^- \*\*(" + kind + r"-\d{3})\*\*", spec)
        for text in (checklist, tasks):
            require(ids == set(re.findall(r"\b" + kind + r"-\d{3}\b", text)),
                    f"{kind} traceability mismatch")
    sections = re.split(r"^## (US\d+)\b", checklist, flags=re.M)
    by_story = dict(zip(sections[1::2], sections[2::2]))
    require(set(by_story) == stories, "checklist stories disagree")
    for story, section in by_story.items():
        scenario = re.split(r"^### " + story + r"\b", spec, flags=re.M)[1]
        scenario = re.split(r"^##", scenario, flags=re.M)[0]
        require(all(f"**{word}**" in scenario for word in ("Given", "when", "then")),
                f"{story} missing acceptance example")
        for kind in ("FR", "SC"):
            refs = re.findall(r"(" + kind + r"-\d{3})\*\* \(" + story + r"\)", spec)
            require(refs and all(ref in section for ref in refs), f"{story} missing {kind}")
        anchors = EVIDENCE.findall(section)
        require(anchors, f"{story} lacks evidence")
        for token, path, number in anchors:
            require(path in evidence, f"undeclared evidence {path}")
            content = lines(revision, path)
            line = int(number)
            pattern = re.escape(token)
            if path.endswith(".rs"):
                pattern = r"\bfn\s+" + pattern + r"\s*\("
            require(1 <= line <= len(content) and re.search(pattern, content[line - 1]),
                    f"{story} lost {token} at {path} line {line}")
    return len(stories)


def coverage(revision, records, previous=""):
    # A range update can advance one feature beyond the last full inventory.
    # Retain the older table's assignments for that feature until the next scan.
    archived = defaultdict(set)
    for row in previous.splitlines():
        path = re.match(r"\| \[`([^`]+)`\]", row)
        if path:
            for name in re.findall(r"\]\(([^/]+)/spec.md\)", row):
                archived[name].add(path[1])
    owners = defaultdict(list)
    for name, (pin, paths) in records.items():
        for path in paths if pin == revision else archived[name]:
            owners[path].append(f"[{name[:3]}]({name}/spec.md)")
    # Avoid recursively inventorying earlier spec artifacts.
    expected = {p for p in tree(revision) if not re.match(
        r"specs/(?:\d{3}-[^/]+/|(?:README|assurance|coverage)\.md$)", p)}
    missing = expected - owners.keys()
    require(not missing, f"unmapped paths at {revision[:7]} {sorted(missing)}")
    out = ["# File coverage", "", f"Snapshot {revision}", "",
           f"{len(expected)} tracked files. Shared files can support multiple responsibilities.",
           "Use the snapshot when following a path that has since changed.", "",
           "| Repository path | Specs |", "| --- | --- |"]
    for path in sorted(expected):
        out.append(f"| [`{path}`](../{path}) | {' · '.join(owners[path])} |")
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--map", metavar="REV", help="print the full path map at REV")
    args = parser.parse_args()
    catalog = (SPECS / "README.md").read_text(encoding="utf-8")
    notes = (SPECS / "assurance.md").read_text(encoding="utf-8")
    check_links(SPECS, {"README.md": catalog, "assurance.md": notes}, {"specs/coverage.md"})
    records, numbers = {}, set()
    stories = 0
    for folder in sorted(SPECS.glob("[0-9][0-9][0-9]-*")):
        try:
            match = re.fullmatch(r"(\d{3})-[a-z0-9]+(?:-[a-z0-9]+)*", folder.name)
            require(match and match[1] not in numbers, "invalid or repeated spec number")
            numbers.add(match[1])
            manifest = json.loads((folder / "repos.yaml").read_text(encoding="utf-8"))
            if manifest["route"] == "delivery":
                # Prospective work is validated at its own planning and verification gates.
                # The historical coverage map below still requires all of its original IDs.
                require(manifest["feature"] == folder.name, "wrong prospective feature")
                continue
            require(f"]({folder.name}/spec.md)" in catalog, "absent from catalog")
            docs = {p: (folder / p).read_text(encoding="utf-8") for p in ARTIFACTS}
            for p, text in docs.items():
                require(text.strip() and not re.search(r"\b(TODO|TBD|FIXME)\b", text),
                        f"empty or unfinished {p}")
            revision, paths, evidence = repository(folder.name, manifest)
            check_links(folder, docs, paths)
            check_symbols(docs, revision, paths)
            stories += traceability(docs, revision, evidence)
            records[folder.name] = (revision, paths)
        except ERRORS as exc:
            raise ValueError(f"{folder.name} — {exc}") from exc
    require(records, "no feature folders")
    if args.map:
        print(coverage(git("rev-parse", "--verify", "--end-of-options",
                           args.map + "^{commit}"), records), end="")
        return
    report = (SPECS / "coverage.md").read_text(encoding="utf-8")
    match = re.search(r"^Snapshot ([0-9a-f]{40})$", report, re.M)
    require(match, "missing coverage snapshot")
    require(report == coverage(match[1], records, report), "stale coverage map, review --map output")
    files = sum(line.startswith("| [") for line in report.splitlines())
    print(f"OK — {len(records)} specs, {stories} stories, {len(records) * len(ARTIFACTS)} artifacts, "
          f"{files} files at {match[1][:7]}")


if __name__ == "__main__":
    try:
        main()
    except ERRORS as error:
        sys.exit(f"Retrospec check failed — {error}")

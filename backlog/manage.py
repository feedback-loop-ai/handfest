"""Generate the Git backlog index and compare its mapped issues with GitHub."""

import argparse
import json
import subprocess
from graphlib import TopologicalSorter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = "feedback-loop-ai/handfest"
URL = f"https://github.com/{REPO}"


def read_plan():
    plan = json.loads((ROOT / "roadmap.json").read_text())
    docs = {}
    for group, records in plan.items():
        folder = ROOT / group
        if {p.stem for p in folder.glob("*.md")} != set(records):
            raise ValueError(f"{group} files and roadmap IDs differ")
        for key in records:
            title, body = (folder / f"{key}.md").read_text().strip().split("\n\n", 1)
            criteria = "Acceptance" if group == "stories" else "Completion"
            if not title.startswith(f"# {key} — ") or not body.partition(
                f"## {criteria} criteria\n\n"
            )[2].strip():
                raise ValueError(f"Check title and criteria for {key}")
            docs[key] = (title[2:], body)
    stories, epics = plan["stories"], plan["epics"]
    if {s["epic"] for s in stories.values()} != set(epics):
        raise ValueError("Check story parents and empty epics")
    if {e["milestone"] for e in epics.values()} != set(plan["milestones"]):
        raise ValueError("Check epic milestones and empty milestones")
    numbers = [x["github"] for x in [*stories.values(), *epics.values()]]
    if len(set(numbers)) != len(numbers):
        raise ValueError("Duplicate GitHub issue")
    graph = {}
    for key, s in stories.items():
        graph[key] = set(s["requires"]) | set(s["integrate"])
        if graph[key] - stories.keys():
            raise ValueError(f"Unknown dependency for {key}")
    TopologicalSorter(graph).prepare()
    return plan, docs


def index(plan, docs):
    lines = ["# Delivery index", "", "[How to update this backlog](README.md)", ""]
    for m, milestone in plan["milestones"].items():
        lines += [f"## [{docs[m][0]}](milestones/{m}.md)", "",
                  docs[m][1].split("\n")[0], "",
                  f"[GitHub milestone]({URL}/milestone/{milestone['github']})", ""]
        for e, epic in plan["epics"].items():
            if epic["milestone"] != m:
                continue
            n = epic["github"]
            lines += [f"### [{docs[e][0]}](epics/{e}.md) · [#{n}]({URL}/issues/{n})", "",
                      docs[e][1].split("\n")[0], "",
                      "| Story | Priority | Shipment | Integration | Spec directory | GitHub |",
                      "| --- | ---: | --- | --- | --- | --- |"]
            for k, s in plan["stories"].items():
                if s["epic"] != e:
                    continue
                req = ", ".join(a if v == "shipped" else f"{a} ({v})"
                                for a, v in s["requires"].items())
                joined = ", ".join(s["integrate"])
                n = s["github"]
                lines.append(f"| [{docs[k][0]}](stories/{k}.md) | {s['priority']} | "
                             f"{req or '—'} | {joined or '—'} | `{s['spec']}` | "
                             f"[#{n}]({URL}/issues/{n}) |")
            lines.append("")
    return "\n".join(lines)


def issue_text(key, plan, docs):
    title, body = docs[key]
    if key in plan["stories"]:
        group = "stories"
        s = plan[group][key]
        e = s["epic"]
        parent = plan["epics"][e]
        intro = (f"**{parent['milestone']} · {e}** · Parent #{parent['github']} "
                 f"· Priority {s['priority']}")
        body += f"\n\n## Delivery\n\nPlanned specification `specs/{s['spec']}/`"
        if s["requires"]:
            body += "\n\nRequires " + ", ".join(
                f"{a} ({v})" for a, v in s["requires"].items())
        if s["integrate"]:
            body += "\n\nVerify integration with " + ", ".join(s["integrate"])
    else:
        group = "epics"
        intro = f"**{plan[group][key]['milestone']} · Epic**"
        if key in ("E03", "E06", "E09"):
            body += "\n\nRelated discussion " + ("#19" if key == "E03" else "#20")
    return {"title": title, "body": f"{intro}\n\n{body}\n\n---\nGit source in "
            f"`backlog/{group}/{key}.md`. Discuss changes here and update scope in Git first."}


def github(plan, docs, apply):
    query = """{organization(login:"feedback-loop-ai"){projectV2(number:1){
      items(first:100){nodes{content{... on Issue {
        repository{nameWithOwner} number title body parent{number} milestone{number title}
      }}}}}}}"""
    raw = subprocess.check_output(["gh", "api", "graphql", "-f", "query=" + query])
    items = json.loads(raw)["data"]["organization"]["projectV2"]["items"]["nodes"]
    issues = {}
    for node in items:
        issue = node["content"] or {}
        if issue.get("repository", {}).get("nameWithOwner") == REPO:
            issues[issue["number"]] = issue
    changes = {}
    for k, entry in (plan["epics"] | plan["stories"]).items():
        n = entry["github"]
        issue = issues.get(n)
        if not issue:
            raise ValueError(f"{k} missing from first 100 project items")
        parent = plan["epics"][entry["epic"]] if "epic" in entry else {}
        m = (parent or entry)["milestone"]
        if ((issue["parent"] or {}).get("number") != parent.get("github")
                or issue["milestone"] != {"number": plan["milestones"][m]["github"], "title": m}):
            raise ValueError(f"Check GitHub hierarchy for {k} (#{n})")
        expected = issue_text(k, plan, docs)
        if any(issue[field] != value for field, value in expected.items()):
            if not issue["title"].startswith(k + " — "):
                raise ValueError(f"Check issue identity for {k} (#{n})")
            changes[n] = expected
    if changes and not apply:
        raise SystemExit(f"GitHub text differs for issues {list(changes)}")
    for n, fields in changes.items():
        subprocess.run(["gh", "api", "--method", "PATCH", f"repos/{REPO}/issues/{n}",
                        "--input", "-", "--silent"], input=json.dumps(fields),
                       text=True, check=True)
    print(f"GitHub hierarchy verified. Updated {len(changes)} issues.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    for flag in ("generate", "github", "apply"):
        modes.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    plan, docs = read_plan()
    path = ROOT / "index.md"
    content = index(plan, docs)
    if args.generate:
        path.write_text(content)
    elif path.read_text() != content:
        raise SystemExit("Index out of date. Run with --generate.")
    print(", ".join(f"{len(v)} {k}" for k, v in plan.items()))
    if args.github or args.apply:
        github(plan, docs, args.apply)


if __name__ == "__main__":
    main()

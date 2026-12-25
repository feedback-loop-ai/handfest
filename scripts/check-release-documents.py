#!/usr/bin/env python3
"""Check what the v0.1.0 documents offer, the operator checklist, the release notes and the record.

Exit 1 names each violation. --record adds the rules for the rehearsal record.
"""

import argparse
import html
from pathlib import Path
import re
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
import workflow  # noqa: E402

VERSION = "0.1.0"
NOTES = f"docs/releases/v{VERSION}.md"
CHECKLIST = "docs/reference/release-checklist.md"
RECORD = "docs/reference/release-rehearsal.md"
FIXED = ("README.md", "packaging/README.md", "docs/status.md", "docs/product-brief.md", "packaging/pages/index.html", NOTES)
UNSIGNED = "no signed repository"
INSTALL = re.compile(r"\b(?:apt|apt-get|aptitude|dnf|yum|zypper)\b[^\n]*?\b(?:install|in|localinstall|reinstall|upgrade)\b"
                     r"[^\n]*\bhandfest", re.I)
ADDRESS = re.compile(r"github\.io/handfest/(?:apt|rpm)|deb \[signed-by|sources\.list\.d/handfest|"
                     r"yum\.repos\.d/handfest|handfest-archive-keyring|handfest\.repo\b", re.I)
PACKAGE = re.compile(r"\.(?:deb|rpm)\b")
TREE = f"https://github.com/feedback-loop-ai/handfest/blob/v{VERSION}/"
LIMIT = re.compile(r"^- \*\*(.+?)\*\* .*Source: \[[^\]]+\]\(([^)]+)\): \"([^\"]+)\"$")
LIMITS = (
    "Clock before the lock", "Slow file locks beside waiting readers", "Mail suite", "New resource gates",
    "Unreviewed P-256 verifier", "Deferred advisory", "No verified channel", "No APT or DNF",
)
GROUPS = ("Tested by a machine here", "Shown only by the real run", "Done by a person")


def flat(text):
    return " ".join(text.split())


def section(text, title):
    """Return the text below one heading, up to the next heading of the same or a higher level."""
    lines, inside, level = [], False, 0
    for line in text.splitlines():
        heading = re.match(r"(#+) (.+)", line)
        if heading and inside and len(heading[1]) <= level:
            break
        if heading and heading[2].strip() == title:
            inside, level = True, len(heading[1])
        elif inside:
            lines.append(line)
    return "\n".join(lines)


def rows(text):
    """Return the cells of every table row, without heads and rulers."""
    found = []
    for line in text.splitlines():
        if line.startswith("| ") and not re.match(r"\| -+ \|", line):
            found.append([cell.strip() for cell in re.split(r"(?<!\\)\|", line.strip().strip("|"))])
        elif re.match(r"\| ?-+", line) and found:
            found.pop()
    return found


def bare(cell):
    return cell.strip("`")


def offers(root):
    """Find APT and DNF instructions and packages without the required words."""
    names = [*FIXED, *(str(path.relative_to(root)) for path in sorted((root / "docs/guides").glob("*.md")))]
    problems = []
    for name in names:
        if not (root / name).is_file():
            continue
        text = html.unescape((root / name).read_text(encoding="utf-8")).replace("\\\n", " ")
        plain = re.sub(r"</?code>", "", text)
        for pattern, what in ((INSTALL, "offers a package manager command"), (ADDRESS, "names a Handfest APT or DNF source")):
            if found := pattern.search(plain):
                problems.append(f"{name}: {what}: {flat(found[0])[:80]}")
        if PACKAGE.search(plain) and UNSIGNED not in flat(plain):
            problems.append(f"{name}: mentions .deb or .rpm files without the words '{UNSIGNED}'")
    return problems


def matrix_items(root):
    """Ask the matrix for its item names."""
    done = subprocess.run([sys.executable, str(root / "scripts/release-matrix.py"), "--list"],
                          capture_output=True, text=True, check=True)
    return done.stdout.split()


def checklist(root, items):
    """Require a section for each job and each item once, in the machine group alone."""
    text = (root / CHECKLIST).read_text(encoding="utf-8")
    problems = []
    for job in workflow.jobs(root / ".github/workflows/release.yml"):
        body = section(text, f"`{job}`")
        problems += [f"{CHECKLIST}: job {job} has no '{word}'" for word in ("Published:", "Half done:", "To do:")
                     if word not in body]
    named = {group: [bare(cells[0]) for cells in rows(section(text, group))] for group in GROUPS}
    problems += [f"{CHECKLIST}: group '{group}' is empty" for group in GROUPS if not named[group]]
    machine = named[GROUPS[0]]
    problems += [f"{CHECKLIST}: item {item} is listed {machine.count(item)} times" for item in items if machine.count(item) != 1]
    problems += [f"{CHECKLIST}: unknown item {name}" for name in machine if name not in items]
    every = [name for group in GROUPS for name in named[group]]
    problems += [f"{CHECKLIST}: {name} is in two groups" for name in sorted(set(every)) if every.count(name) > 1 and name not in machine]
    problems += [f"{CHECKLIST}: {name} is a machine item in another group" for group in GROUPS[1:] for name in named[group] if name in items]
    return problems


def workspace_version(root):
    return tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]


def notes(root):
    """Require the notes of the workspace version, and each limit with a source that says it."""
    if workspace_version(root) != VERSION:
        return []
    if not (root / NOTES).is_file():
        return [f"{NOTES}: missing"]
    problems, held = [], set()
    for line in (root / NOTES).read_text(encoding="utf-8").splitlines():
        if not line.startswith("- **"):
            continue
        if not (limit := LIMIT.match(line)):
            problems.append(f"{NOTES}: limit without a source: {line[:60]}")
            continue
        title, link, quote = limit[1].rstrip("."), *limit.groups()[1:]
        held.add(title)
        path = root / link.removeprefix(TREE).split("#")[0]
        if not link.startswith(TREE) or not path.is_file():
            problems.append(f"{NOTES}: {title}: no such source: {link}")
        elif flat(quote) not in flat(path.read_text(encoding="utf-8")):
            problems.append(f"{NOTES}: {title}: the source does not say: {quote[:60]}")
    return problems + [f"{NOTES}: missing limit: {title}" for title in LIMITS if title not in held]


def record(root, items):
    """Require every observation and item row with its evidence, and one verdict."""
    text = (root / RECORD).read_text(encoding="utf-8")
    problems = []
    for title, count in (("Core observations", 23), ("Release observations", 16)):
        found = rows(section(text, title))
        if len(found) != count:
            problems.append(f"{RECORD}: {title}: {len(found)} rows, expected {count}")
        for cells in found:
            if len(cells) != 7:
                problems.append(f"{RECORD}: {title}: {cells[:2]} has {len(cells)} cells, expected 7")
            elif cells[3] != "open" and not (cells[4] and re.search(r"[0-9a-f]{7,40}", cells[5]) and cells[6]):
                problems.append(f"{RECORD}: {title}: {bare(cells[1])} is closed without check, revision and observation")
    results = rows(section(text, "Matrix results"))
    named = [bare(cells[0]) for cells in results]
    problems += [f"{RECORD}: item {item} has {named.count(item)} result rows" for item in items if named.count(item) != 1]
    problems += [f"{RECORD}: unknown item {name}" for name in named if name not in items]
    for cells in results:
        if len(cells) != 5 or cells[1] not in ("passed", "failed", "not run"):
            problems.append(f"{RECORD}: item {bare(cells[0])} has no valid outcome")
        elif cells[1] != "passed" and not cells[4]:
            problems.append(f"{RECORD}: item {bare(cells[0])} is {cells[1]} without a reason")
    verdicts = re.findall(r"\*\*Verdict: (\w+)\.\*\*", text)
    if len(verdicts) != 1 or verdicts[0] not in ("ready", "blocked"):
        problems.append(f"{RECORD}: expected one verdict, found {len(verdicts)}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--record", action="store_true", help="also check the rehearsal record")
    parser.add_argument("--root", type=Path, default=ROOT, help="tree to check")
    args = parser.parse_args()
    items = matrix_items(args.root)
    problems = offers(args.root) + checklist(args.root, items) + notes(args.root)
    if args.record:
        problems += record(args.root, items)
    for problem in problems:
        print(f"VIOLATION {problem}", file=sys.stderr)
    print(f"{len(problems)} violations")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

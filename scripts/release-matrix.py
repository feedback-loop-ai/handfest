#!/usr/bin/env python3
"""Run every locally runnable release check once on a fresh clone of the committed content.

Each item reports the revision, its command and one outcome: passed, failed or not run. Exit 0: no
item failed. Exit 1: an item failed. Exit 2: refused before any item. Nothing is retried, and the
checkout and the caller's home stay unchanged.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from typing import Callable, NamedTuple


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
INHERITED = ("PATH", "CARGO_HOME", "RUSTUP_HOME", "LANG", "LC_ALL")
OUTCOMES = ("passed", "failed", "not run")


class Refused(Exception):
    """The run cannot start."""


class Result(NamedTuple):
    """What one item found. `reason` is required unless it passed."""

    outcome: str
    reason: str = ""
    notes: tuple = ()
    command: str = ""


class Item(NamedTuple):
    """One check: a command line, or a function that takes the context."""

    id: str
    check: list | Callable
    tools: tuple = ()
    suite: bool = False
    aside: bool = False


class Context:
    """The clone, the environment and the shared builds of one run."""

    def __init__(self, clone, revision, work, out, tmpdirs):
        self.clone, self.revision, self.work, self.out = clone, revision, work, out
        self.tmpdirs, self.results, self.logs = tmpdirs, [], {}
        self.waiting, self.lock = {}, threading.Lock()
        home = work / "home"
        home.mkdir(mode=0o700)
        self.env = {name: os.environ[name] for name in INHERITED if name in os.environ}
        self.env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))
        self.env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
        self.env |= {"HOME": str(home), "TMPDIR": str(tmpdirs[0]), "CARGO_NET_OFFLINE": "true",
                     "CARGO_TERM_COLOR": "never", "CARGO_TARGET_DIR": str(work / "target"),
                     "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}

    def wait(self, name):
        """Return the records of an item that runs beside the others, once it is finished."""
        return [future.result() for future in self.waiting.get(name, ())]

    def run(self, item_id, command, cwd=None, **variables):
        """Run one command in the clone, append its output to the item's log and return it."""
        log = self.out / f"{item_id}.log"
        try:
            done = subprocess.run(command, cwd=cwd or self.clone, env=self.env | variables, text=True,
                                  errors="replace", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, check=False)
        except OSError as error:
            done = subprocess.CompletedProcess(command, 127, f"cannot run: {error}\n")
        with log.open("a", encoding="utf-8") as stream:
            stream.write(f"$ {' '.join(map(str, command))}\n{done.stdout}[exit {done.returncode}]\n")
        return done


def judge(done, notes=()):
    """Turn one finished command into a result. NOT RUN lines never count as passed."""
    lines = [line for line in done.stdout.splitlines() if line.strip()]
    if done.returncode:
        return Result("failed", f"exit {done.returncode}: {lines[-1] if lines else 'no output'}", tuple(notes))
    if skipped := [line for line in lines if line.startswith("NOT RUN:")]:
        return Result("not run", "; ".join(dict.fromkeys(skipped)), tuple(notes))
    return Result("passed", "", tuple(notes))


def filesystem(path):
    """Name the kind of file system that holds a directory."""
    done = subprocess.run(["stat", "-f", "-c", "%T", str(path)], capture_output=True, text=True, check=False)
    return done.stdout.strip() or "unknown"


def run_item(context, item, tmpdir):
    """Run one item once and return its record."""
    name = f"{item.id}-{context.tmpdirs.index(tmpdir)}" if item.suite else item.id
    missing = [tool for tool in item.tools if not shutil.which(tool, path=context.env.get("PATH"))]
    command = item.check if isinstance(item.check, list) else ["scripts/release-matrix.py", "--only", item.id]
    if missing:
        result = Result("not run", f"missing tool: {', '.join(missing)}")
    elif isinstance(item.check, list):
        variables = {}
        if item.suite:
            variables = {"TMPDIR": str(tmpdir), "CARGO_TARGET_DIR": str(context.work / f"target-{item.id}")}
        result = judge(context.run(name, item.check, **variables))
    else:
        try:
            result = item.check(context)
        except Exception as error:  # one broken check must not hide the other results
            result = Result("failed", f"the check stopped: {type(error).__name__}: {error}")
    if result.outcome not in OUTCOMES or (result.outcome != "passed" and not result.reason):
        result = Result("failed", f"the check gave no valid outcome: {result.outcome!r}")
    notes = list(result.notes)
    if item.suite:
        notes.append(f"TMPDIR on {filesystem(tmpdir)}, beside the other suite runs and further items")
    record = {"id": item.id, "revision": context.revision, "command": result.command or " ".join(command),
              "outcome": result.outcome, "reason": result.reason, "notes": notes, "log": f"{name}.log"}
    context.results.append(record)
    print(f"{result.outcome.upper():8} {item.id} {context.revision[:12]} {record['command']}"
          + (f" | {result.reason}" if result.reason else "") + "".join(f" | {note}" for note in notes), flush=True)
    return record


def run_items(context, items):
    """Run the suites and the items marked aside beside each other, all other items one after another."""
    with ThreadPoolExecutor(max_workers=16) as pool:
        for item in items:
            if item.suite or item.aside:
                context.waiting[item.id] = [pool.submit(run_item, context, item, tmpdir) for tmpdir in
                                            (context.tmpdirs if item.suite else context.tmpdirs[:1])]
        for item in items:
            if not (item.suite or item.aside):
                run_item(context, item, context.tmpdirs[0])
        for name in context.waiting:
            context.wait(name)


def git(repository, *arguments):
    """Run git without the caller's configuration."""
    env = os.environ | {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(["git", "-C", str(repository), *arguments], env=env, capture_output=True, text=True, check=False)
    if done.returncode:
        raise Refused(f"git {arguments[0]} failed: {done.stderr.strip()}")
    return done.stdout


def committed(repository):
    """Return HEAD, or refuse a tree whose content HEAD does not name."""
    if git(repository, "status", "--porcelain"):
        raise Refused("the working tree has uncommitted or untracked files")
    return git(repository, "rev-parse", "HEAD").strip()


def versions(env):
    """Record the tools that the results depend on."""
    found = {}
    for tool, *flags in (("rustc", "--version"), ("cargo", "--version"), ("cargo-deny", "--version"),
                         ("python3", "--version"), ("git", "--version"), ("gpg", "--version"),
                         ("dpkg-deb", "--version"), ("nfpm", "--version"), ("createrepo_c", "--version")):
        if path := shutil.which(tool, path=env.get("PATH")):
            done = subprocess.run([path, *flags], env=env, cwd=ROOT, capture_output=True, text=True, check=False)
            found[tool] = (done.stdout.splitlines() or ["unknown"])[0]
        else:
            found[tool] = "missing"
    return found


def run_matrix(items, repository, out, tmpdirs, complete=True):
    """Run the items on a fresh clone and write results.json. Return the exit status."""
    revision = committed(repository)
    # A shell starts a background job with SIGINT ignored, and every check would inherit that.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    out.mkdir(parents=True, exist_ok=True)
    umask = os.umask(0o022)
    os.umask(umask)
    with tempfile.TemporaryDirectory(prefix="hm-", dir=tmpdirs[-1]) as temporary:
        work = Path(temporary).resolve()
        git(repository, "clone", "--quiet", "--no-hardlinks", str(repository), str(work / "clone"))
        context = Context(work / "clone", revision, work, out, tmpdirs)
        run_items(context, items)
        digests = {name: hashlib.sha256((work / "clone" / name).read_bytes()).hexdigest()
                   for name in ("Cargo.lock", "deny.toml") if (work / "clone" / name).is_file()}
    order = {item.id: place for place, item in enumerate(items)}
    context.results.sort(key=lambda record: (order[record["id"]], record["log"]))
    counts = {outcome: sum(r["outcome"] == outcome for r in context.results) for outcome in OUTCOMES}
    (out / "results.json").write_text(json.dumps({
        "revision": revision, "complete": complete, "umask": f"{umask:04o}", "tools": versions(context.env),
        "digests": digests, "counts": counts, "results": context.results}, indent=2) + "\n", encoding="utf-8")
    print(f"SUMMARY revision={revision} passed={counts['passed']} failed={counts['failed']} "
          f"not_run={counts['not run']} {'complete' if complete else 'selection'}")
    return 1 if counts["failed"] else 0


def load(name):
    """Import a neighbouring script whose name holds a hyphen."""
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


def table():
    """Return every item of the matrix in its order."""
    checks, packages = load("release-checks"), load("release-packages")
    core = ["-p", "handfest-core", "--no-default-features", "--locked"]
    script = "python3"
    return [
        Item("test", ["cargo", "test", "--workspace", "--locked", "--no-fail-fast"], suite=True),
        Item("test-all", ["cargo", "test", "--workspace", "--all-features", "--locked", "--no-fail-fast"], suite=True),
        Item("fmt", ["cargo", "fmt", "--all", "--", "--check"]),
        Item("clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"]),
        Item("clippy-all", ["cargo", "clippy", "--workspace", "--all-targets", "--all-features", "--locked",
                            "--", "-D", "warnings"]),
        Item("core-host", ["cargo", "check", *core]),
        Item("core-thumb", checks.core_thumb),
        Item("core-clippy", ["cargo", "clippy", *core, "--all-targets", "--", "-D", "warnings"]),
        Item("core-test", ["cargo", "test", *core]),
        Item("rustdoc", checks.rustdoc),
        Item("repro-programs", checks.repro_programs),
        Item("repro-archives", checks.repro_archives),
        Item("repro-packages", packages.repro_packages),
        Item("hooks", checks.hooks, aside=True),
        Item("hooks-mounts", checks.hooks_mounts),
        Item("installed-guidance", checks.installed_guidance),
        *(Item(f"packaging-{mask}-{kind}", checks.packaging(mask, kind), aside=True)
          for mask in ("022", "077") for kind in ("plain", "signing")),
        Item("channels", checks.channels),
        Item("workflow", [script, "scripts/test-release-workflow.py"]),
        Item("bootstrap", checks.bootstrap),
        Item("release-concerns", checks.release_concerns),
        Item("package-core", checks.package_core),
        Item("package-anchors", checks.package_anchors),
        Item("observations", checks.observations),
        Item("sizes", checks.sizes),
        Item("deny", checks.deny, tools=("cargo-deny",)),
        Item("dependency-policy", [script, "scripts/test-dependency-policy.py"], tools=("cargo-deny",)),
        Item("retrospec", checks.scripts("retrospec", "check-retrospec.py", "test-retrospec.py")),
        Item("packet", checks.scripts("packet", "check-review-packet.py", "test-review-packet.py"), aside=True),
        Item("documents", checks.scripts("documents", "check-release-documents.py", "test-release-documents.py")),
        Item("brief", checks.brief),
        Item("spec-delivery", [script, "scripts/test-spec-delivery.py"]),
        Item("story-documents", checks.story_documents),
        Item("matrix-rules", [script, "scripts/test-release-matrix.py"], aside=True),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="directory for logs and results.json, outside the tracked tree")
    parser.add_argument("--tmpdir", type=Path, action="append", help="repeat both suites with TMPDIR here")
    parser.add_argument("--only", action="append", help="run only this item")
    parser.add_argument("--list", action="store_true", help="print the item names")
    args = parser.parse_args()
    items = table()
    if args.list:
        print("\n".join(item.id for item in items))
        return 0
    try:
        known = [item.id for item in items]
        if unknown := sorted(set(args.only or ()) - set(known)):
            raise Refused(f"unknown item: {', '.join(unknown)}")
        chosen = [item for item in items if not args.only or item.id in args.only]
        tmpdirs = [path.resolve() for path in args.tmpdir or [Path(tempfile.gettempdir())]]
        if missing := [str(path) for path in tmpdirs if not path.is_dir()]:
            raise Refused(f"no such directory: {', '.join(missing)}")
        committed(ROOT)
        out = (args.out or Path(tempfile.mkdtemp(prefix="release-matrix-"))).resolve()
        print(f"results in {out}")
        return run_matrix(chosen, ROOT, out, tmpdirs, len(chosen) == len(items))
    except Refused as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.modules["release-matrix"] = sys.modules["__main__"]
    sys.exit(main())

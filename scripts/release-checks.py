"""The checks of the release matrix that need more than one command. See scripts/release-matrix.py."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
import workflow  # noqa: E402

matrix = sys.modules.get("release-matrix") or sys.modules["__main__"]
Result, judge = matrix.Result, matrix.judge
PROGRAMS = ("handfest", "handfest-approver", "handfest-mcp", "handfest-exec", "handfest-http")
GROUPS = ("core", "release", "linked")
CHANNELS = ("tarballs", "homebrew", "apt", "dnf", "nix", "aur")
TARGET = "x86_64-unknown-linux-gnu"
FLOW = ".github/workflows/release.yml"
DOCUMENT = "docs/reference/verified-evidence.md"
HISTORICAL = "f49a673035cf1cc217d08e74ba1a41781357225f"
NEEDS_TREE = "no historical tree was given on the command line"
MOUNTS = "NOT RUN: SC-012 "
PASSED = re.compile(r"^test (?:.*::)?([a-z0-9_]+) \.\.\. ok$", re.M)
REAL_RUN = "macOS and arm64 are shown only by the real run"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def combine(results, notes=(), command=""):
    """Join partial results: any failure fails, then any part not run counts as not run."""
    for outcome in ("failed", "not run"):
        if reasons := [result.reason for result in results if result.outcome == outcome]:
            return Result(outcome, "; ".join(reasons), tuple(notes), command)
    return Result("passed", "", tuple(notes), command)


def core_thumb(context):
    """Check core for a bare-metal target, if the toolchain has it."""
    target = "thumbv7em-none-eabihf"
    root = context.run("core-thumb", ["rustc", "--print", "sysroot"]).stdout.strip()
    if not (Path(root) / "lib/rustlib" / target).is_dir():
        return Result("not run", f"missing target: {target}")
    command = ["cargo", "check", "-p", "handfest-core", "--no-default-features", "--locked", "--target", target]
    return judge(context.run("core-thumb", command))._replace(command=" ".join(command))


def rustdoc(context):
    command = ["cargo", "doc", "--workspace", "--no-deps", "--all-features", "--locked", "--keep-going"]
    return judge(context.run("rustdoc", command, RUSTDOCFLAGS="-D warnings"))._replace(
        command='RUSTDOCFLAGS="-D warnings" ' + " ".join(command))


def builds(context):
    """Make two release builds in separate target directories, once in a run."""
    with context.lock:
        if not hasattr(context, "release_builds"):
            made = []
            for side in ("a", "b"):
                target = context.work / f"release-{side}"
                done = context.run("repro-programs", ["cargo", "build", "--release", "--locked", "--all-features",
                                                      "--bins", "--target", TARGET], CARGO_TARGET_DIR=str(target))
                if done.returncode:
                    raise RuntimeError(f"release build {side} failed: exit {done.returncode}")
                made.append(target / TARGET / "release")
            context.release_builds = made
        return context.release_builds


def differences(first, second, names):
    """Name each file whose bytes differ between two directories."""
    return [name for name in names if sha256(first / name) != sha256(second / name)]


def repro_programs(context):
    first, second = builds(context)
    notes = [f"{name} {sha256(first / name)}" for name in PROGRAMS] + [REAL_RUN]
    if unequal := differences(first, second, PROGRAMS):
        return Result("failed", f"programs differ: {', '.join(unequal)}", tuple(notes))
    return Result("passed", "", tuple(notes))


def archive(context, item, programs, place):
    """Run the workflow's own archive step on one set of programs and return the archive."""
    tree = context.work / place
    if not tree.exists():
        context.run(item, ["git", "clone", "--quiet", str(context.clone), str(tree)])
    release = tree / "target" / TARGET / "release"
    shutil.rmtree(release, ignore_errors=True)
    release.mkdir(parents=True)
    for name in PROGRAMS:
        shutil.copy(programs / name, release / name)
    script = workflow.script(context.clone / FLOW, "build", "Package release tarball and SHA-256")
    done = context.run(item, ["bash", "-c", script], cwd=tree, TARGET=TARGET, PLATFORM="linux-x86_64")
    if done.returncode:
        raise RuntimeError(f"archive step failed: {done.stdout.strip()[-300:]}")
    return tree / "dist/handfest-linux-x86_64.tar.gz"


def repro_archives(context):
    digests = []
    for programs in builds(context):
        for _ in range(2):
            digests.append(sha256(archive(context, "repro-archives", programs, "archives")))
            time.sleep(1.1)
    notes = (f"archive digests: {' '.join(digests)}", REAL_RUN)
    if len(set(digests)) != 1:
        return Result("failed", "archives of equal programs differ", notes)
    return Result("passed", "", notes)


def without(done, part):
    """Return a finished command without its NOT RUN lines that hold this text."""
    kept = [line for line in done.stdout.splitlines() if not (line.startswith("NOT RUN:") and part in line)]
    return subprocess.CompletedProcess(done.args, done.returncode, "\n".join(kept))


def historical(context, item):
    """Extract the plugins with the historical installer, and return the arguments that name them."""
    legacy = context.work / f"legacy-{item}"
    legacy.mkdir()
    context.run(item, ["bash", "-c", f"git archive {HISTORICAL} plugins | tar -x -C {legacy}"])
    return [str(legacy)] if (legacy / "plugins/install.sh").is_file() else []


def plugin_programs(context):
    programs = builds(context)[0]
    return {"HANDFEST_BIN": str(programs / "handfest"), "HANDFEST_MCP_BIN": str(programs / "handfest-mcp")}


def hooks(context):
    """Run the hook suite, any plugin test program that it does not start itself, and the parts with a historical tree.

    Only the rows with real mounts may be left out. They have an item of their own.
    """
    variables = plugin_programs(context)
    folder = context.clone / "plugins/tests"
    suite = (folder / "test-hooks.sh").read_text(encoding="utf-8")
    done = [context.run("hooks", ["bash", "plugins/tests/test-hooks.sh"], **variables)]
    extra = [path.name for path in sorted(folder.glob("test-*")) if path.name != "test-hooks.sh"
             and path.name not in suite and not re.search(rf"\b{re.escape(path.stem[5:])}\b", suite)]
    done += [context.run("hooks", ["python3" if name.endswith(".py") else "bash", f"plugins/tests/{name}"], **variables)
             for name in extra]
    tree = historical(context, "hooks")
    if tree:
        done[0] = without(done[0], NEEDS_TREE)
        done += [context.run("hooks", ["python3", "-I", f"plugins/tests/{name}", *tree], **variables)
                 for name in ("test-installed-guidance.py", "test-reserved-record.py")]
    parts = [without(run, MOUNTS) for run in done]
    notes = ["the rows with real mounts are the item hooks-mounts",
             "historical installer: " + ("given" if tree else "not in this clone")]
    notes.append(f"programs outside the hook suite: {', '.join(extra) or 'none'}")
    return combine([judge(run) for run in parts], notes, "bash plugins/tests/test-hooks.sh")


def hooks_mounts(context):
    """Run the placement tests of the hook suite. This item is not run while the machine refuses real mounts."""
    return judge(context.run("hooks-mounts", ["python3", "-I", "plugins/tests/test-operator-placement.py"],
                             **plugin_programs(context)))


def installed_guidance(context):
    """Run the installed guidance test under a short and a long temporary path, with the historical installer."""
    tree = historical(context, "installed-guidance")
    long = context.work / "l"
    long = long / ("long-temporary-directory-" + "x" * 60)
    long.mkdir(parents=True, mode=0o700)
    results, notes = [], []
    for tmpdir in (context.env["TMPDIR"], str(long)):
        command = ["python3", "-I", "plugins/tests/test-installed-guidance.py", *tree]
        run = context.run("installed-guidance", command, TMPDIR=tmpdir,
                          HANDFEST_BIN=str(builds(context)[0] / "handfest"))
        results.append(judge(run))
        notes.append(f"TMPDIR of {len(tmpdir)} characters: {results[-1].outcome}")
    if not tree:
        notes.append("the historical installer is not in this clone")
    return combine(results, notes, "python3 -I plugins/tests/test-installed-guidance.py [historical tree]")


def packaging(mask, kind):
    """Return the check that runs the packaging suite under one umask and git configuration."""
    def check(context):
        name = f"packaging-{mask}-{kind}"
        config = context.work / f"gitconfig-{kind}"
        config.write_text("" if kind == "plain" else
                          "[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = /bin/false\n[user]\n\tsigningkey = none\n")
        done = context.run(name, ["bash", "-c", f"umask {mask} && exec ./scripts/test-packaging.sh"],
                           GIT_CONFIG_GLOBAL=str(config), HANDFEST_BIN=str(builds(context)[0] / "handfest"))
        context.logs[name] = done.stdout
        notes = [line for line in done.stdout.splitlines() if line.startswith(("STAND-IN:", "SKIPPED channel"))]
        return judge(done, dict.fromkeys(notes))
    return check


def channel_results(text):
    """Derive one result for each channel from the named lines of the packaging suite."""
    results = []
    for channel in CHANNELS:
        if re.search(rf"^PASS: channel {channel}: ", text, re.M):
            results.append(Result("passed", "", (f"{channel}: passed",)))
        elif skipped := re.search(rf"^SKIPPED channel {channel}: (.+)$", text, re.M):
            results.append(Result("not run", f"{channel}: {skipped[1]}", (f"{channel}: not run",)))
        else:
            results.append(Result("failed", f"{channel}: no PASS line", (f"{channel}: failed",)))
    return results


def channels(context):
    name = "packaging-022-plain"
    context.wait(name)
    if name not in context.logs:
        packaging("022", "plain")(context)
    results = channel_results(context.logs[name])
    notes = [note for result in results for note in result.notes]
    stand_ins = [line for line in context.logs[name].splitlines() if line.startswith("STAND-IN:")]
    return combine(results, [*notes, *dict.fromkeys(stand_ins)], "named PASS lines of ./scripts/test-packaging.sh")


def snapshot(root):
    """Return the mode of every file and directory under a home. One name holds a device and an inode number."""
    return {re.sub(r"\.published\.\d+\.\d+$", ".published.DEVICE.INODE", str(path.relative_to(root))): f"{stat.S_IMODE(path.lstat().st_mode):04o}"
            for path in sorted(root.rglob("*"))}


def leaked(root, other):
    """Name the installed text files that mention another home."""
    return [str(path.relative_to(root)) for path in sorted(root.rglob("*"))
            if path.is_file() and path.suffix in (".md", ".json", ".toml", ".sh")
            and str(other) in path.read_text(encoding="utf-8", errors="replace")]


def bootstrap_home(context, tarball, custom):
    """Install, initialize and install the plugins in one disposable user home."""
    user = context.work / ("custom-user" if custom else "default-user")
    user.mkdir(mode=0o700)
    home = user / "selected home" if custom else user / ".handfest"
    chosen = ["--handfest-home", str(home)] if custom else []
    variables = {"HOME": str(user)} | ({"HANDFEST_HOME": str(home)} if custom else {})
    programs = user / ".local/bin"
    for command in (
        ["bash", "packaging/install-release.sh", "--tarball", str(tarball), "--sums", f"{tarball}.sha256", *chosen],
        [str(programs / "handfest"), "keygen", "--out", str(user / "human.key.json")],
        [str(programs / "handfest"), "init", "--principal-name", "alice", "--key", str(user / "human.key.json")],
        ["bash", "plugins/install.sh", *chosen],
    ):
        done = context.run("bootstrap", command, **variables)
        if done.returncode:
            raise RuntimeError(f"{Path(command[0]).name} {command[1]} failed: {done.stdout.strip()[-300:]}")
    return programs, home


def compare_homes(first, second):
    """Return every difference between the default and the custom home."""
    (programs, home), (other_programs, other) = first, second
    found = [f"program {name}" for name in differences(programs, other_programs, PROGRAMS)]
    left, right = snapshot(home), snapshot(other)
    found += [f"{path}: {left.get(path)} and {right.get(path)}" for path in sorted({*left, *right})
              if left.get(path) != right.get(path)]
    found += [f"{path} names the default home" for path in leaked(other, home)]
    found += [f"{path} names the custom home" for path in leaked(home, other)]
    for root in (home, other):
        profile = json.loads((root / "profile.json").read_text(encoding="utf-8"))
        found += [f"{key} is outside the home" for key in ("mandates_dir", "ledger_path", "policy_map_path")
                  if not profile[key].startswith(f"{root}/")]
    return found


def bootstrap(context):
    tarball = archive(context, "bootstrap", builds(context)[0], "archives")
    first, second = bootstrap_home(context, tarball, False), bootstrap_home(context, tarball, True)
    built = differences(builds(context)[0], first[0], PROGRAMS)
    if found := [f"{name} differs from the build" for name in built] + compare_homes(first, second):
        return Result("failed", "; ".join(found))
    return Result("passed", "", (f"default and custom home: {len(snapshot(first[1]))} equal paths and modes",))


def initialize(context, program, home, cwd, *options, **variables):
    return context.run("release-concerns", [str(program), "init", "--principal-name", "alice", "--agent-name", "agent",
                                            *options], cwd=cwd, **variables, **({"HANDFEST_HOME": home} if home else {}))


def release_concerns(context):
    """Check the concerns of the release review register that no named test holds alone."""
    program, base = builds(context)[0] / "handfest", context.work / "concerns"
    key = base / "human.key.json"
    (base / "elsewhere").mkdir(parents=True)
    (base / "tree/.git").mkdir(parents=True)
    context.run("release-concerns", [str(program), "keygen", "--out", str(key)])
    found, notes = [], []

    def require(passed, text):
        (notes if passed else found).append(text)

    inside = initialize(context, program, str(base / "tree/home"), base, "--key", str(key))
    require(inside.returncode != 0 and not (base / "tree/home/profile.json").exists(), "init refuses a Git work tree")
    (base / "file").write_text("kept")
    conflict = initialize(context, program, str(base / "file"), base, "--key", str(key))
    require(conflict.returncode != 0 and (base / "file").read_text() == "kept", "init refuses a path that is a file")

    first = initialize(context, program, "home", base, "--key", "human.key.json")
    profile = base / "home/profile.json"
    before = profile.read_bytes() if profile.is_file() else b""
    again = initialize(context, program, "../home", base / "elsewhere", "--key", "../human.key.json")
    require(first.returncode == again.returncode == 0 and before == profile.read_bytes(),
            "the same profile from another working directory")
    named = json.loads(before or "{}")
    require(all(named.get(name, "").startswith(f"{base}/home/")
                for name in ("mandates_dir", "ledger_path", "policy_map_path")), "the profile names absolute paths")

    script = ('for n in 1 2 3 4 5 6 7 8; do "$0" init --principal-name alice --agent-name agent --key "$1" '
              '> "$2/$n.json" & pids="$pids $!"; done; good=0; for p in $pids; do wait "$p" && good=$((good+1)); done; '
              'echo "started=8 succeeded=$good"')
    outputs = base / "parallel"
    outputs.mkdir()
    together = context.run("release-concerns", ["bash", "-c", script, str(program), str(key), str(outputs)],
                           HANDFEST_HOME=str(base / "shared"))
    succeeded = int(re.search(r"succeeded=(\d+)", together.stdout)[1])
    identities = {json.loads(path.read_text())["agent_key_id"] for path in outputs.glob("*.json") if path.stat().st_size}
    after = initialize(context, program, str(base / "shared"), base, "--key", str(key))
    held = json.loads((base / "shared/profile.json").read_text()) if after.returncode == 0 else {}
    require(succeeded >= 1 and identities == {held.get("agent_key_id")},
            f"eight parallel init calls on one home: {succeeded} succeeded with one agent key, and a later call agrees")
    modes = snapshot(base / "shared")
    require(modes.get("agent.key.json") == "0600" and not [name for name in modes if ".tmp" in name],
            "the shared home holds one private agent key and no temporary file")
    audit = context.run("release-concerns", [str(program), "audit", "--ledger", str(base / "shared/state/handfest-ledger.sqlite")])
    require(audit.returncode == 0, "the ledger of the shared home passes its audit")
    if found:
        return Result("failed", "not held: " + "; ".join(found), tuple(notes))
    return Result("passed", "", tuple(notes))


def lock_entries(path):
    """Return the packages of a lockfile, without the local core package."""
    text = path.read_text(encoding="utf-8")
    entries = {tuple(re.findall(r'^(?:name|version|checksum) = "([^"]+)"', block, re.M))
               for block in text.split("[[package]]")[1:]}
    return {entry for entry in entries if entry[0] != "handfest-core"}


def package(context, item, crate, *patched):
    """Package a crate, extract it outside the checkout and return its directory, notes and result."""
    done = context.run(item, ["cargo", "package", "--offline", "--locked", "--no-verify", "-p", "handfest-core",
                              *(["-p", crate] if patched else [])])
    if done.returncode:
        return None, [], judge(done)
    notes = [line.strip() for line in done.stdout.splitlines() if "yanked" in line] or [
        "no yanked warning from the local registry index"]
    place = context.work / f"extracted-{item}"
    (place / "crates").mkdir(parents=True)
    names = ["handfest-core", *patched]
    for name in names:
        crate_file = next((context.work / "target/package").glob(f"{name}-[0-9]*.crate"))
        context.run(item, ["tar", "-xzf", str(crate_file), "-C", str(place / "crates")])
        notes.append(f"{crate_file.name} {sha256(crate_file)}")
    return place, notes, None


def graph(context, item):
    """Note the policy inputs and the paths of every duplicate dependency."""
    notes = [f"{name} {sha256(context.clone / name)}" for name in ("Cargo.lock", "deny.toml")]
    for target in ([], ["--target", "all"]):
        done = context.run(item, ["cargo", "tree", "--offline", "--locked", "--all-features", *target, "-d", "--depth", "1",
                                  "-e", "normal,build,dev"])
        heads = [line.split(" (")[0] for line in done.stdout.splitlines() if re.match(r"[a-z]", line)]
        notes.append(f"duplicates{' for all targets' if target else ''}: {', '.join(dict.fromkeys(heads)) or 'none'}")
    return notes


def missing_files(text, crate):
    """Name the repository files that the build of an extracted crate could not read."""
    return sorted({os.path.normpath(f"crates/{crate}/{path}") for path in re.findall(r"couldn't read `([^`]+)`", text)})


def packaged_tests(context, item, place, crate, options, allowed, notes):
    """Build and test an extracted crate, then add each missing file as a stand-in. Only allowed files may be missing."""
    target = {"CARGO_TARGET_DIR": str(context.work / "target-packages")}
    built = context.run(item, ["cargo", "build", "--offline", "--all-features", *options], cwd=crate, **target)
    if built.returncode:
        return judge(built, notes)
    notes.append("the library builds as packaged")
    found = []
    while True:
        done = context.run(item, ["cargo", "test", "--offline", "--all-features", "--no-fail-fast", *options],
                           cwd=crate, **target)
        new = [name for name in missing_files(done.stdout, crate.name) if name not in found]
        if not done.returncode or not new:
            break
        targets = sorted(set(re.findall(r"could not compile `[^`]+` \((.+?)\)", done.stdout)))
        notes.append(f"as packaged these targets do not compile: {', '.join(targets)}")
        for name in new:
            (place / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(context.clone / name, place / name)
        found += new
    copies = f" with byte-identical copies as STAND-IN of {', '.join(found)}" if found else ""
    notes.append(f"{len(PASSED.findall(done.stdout))} tests passed{copies}")
    if done.returncode:
        return judge(done, notes)
    if sorted(found) != allowed:
        return Result("failed", f"test targets need files outside the package: {', '.join(found) or 'none'}; "
                                f"expected {', '.join(allowed) or 'none'}", tuple(notes))
    return Result("passed", "", tuple(notes))


def package_core(context):
    """Build and test core from its package alone."""
    place, notes, failed = package(context, "package-core", "handfest-core")
    if failed:
        return failed
    crate = next((place / "crates").glob("handfest-core-*"))
    return packaged_tests(context, "package-core", place, crate, ["--locked"], [], notes + graph(context, "package-core"))


def package_anchors(context):
    """Build anchors from its package with only the packaged core, as packaged."""
    item = "package-anchors"
    place, notes, failed = package(context, item, "handfest-anchors", "handfest-anchors")
    if failed:
        return failed
    core, crate = (next((place / "crates").glob(f"{name}-*")) for name in ("handfest-core", "handfest-anchors"))
    before = lock_entries(crate / "Cargo.lock")
    patch = ["--config", f'patch.crates-io.handfest-core.path="{core}"']
    result = packaged_tests(context, item, place, crate, patch, [], notes)
    if lock_entries(crate / "Cargo.lock") != before:
        return Result("failed", "the patched build changed another lock entry", tuple(notes))
    return result


def tests_passed(context):
    """Return the names of the tests that passed with default and with all features, from the suites if they ran."""
    if not hasattr(context, "named_tests"):
        context.named_tests = []
        for suite, features in (("test", []), ("test-all", ["--all-features"])):
            if records := context.wait(suite):
                texts = [(context.out / record["log"]).read_text(encoding="utf-8") for record in records]
                names = set.intersection(*(set(PASSED.findall(text)) for text in texts))
                context.named_tests.append((names, 0))
                continue
            done = context.run("observations", ["cargo", "test", "--locked", "--no-fail-fast", "-p", "handfest-core",
                                                "-p", "handfest-cli", "-p", "handfest-ledger", "-p", "handfest-mcp",
                                                *features])
            context.named_tests.append((set(PASSED.findall(done.stdout)), done.returncode))
    return context.named_tests


def judge_row(row, passed, outcomes):
    """Return the state of one observation and what was seen. It stays open unless every check of it passed."""
    seen, held = [], bool(row["tests"] or row["items"] or row["read"])
    for name in row["tests"]:
        states = [name in names for names in passed]
        held &= all(states)
        seen.append(f"{name}: {'passed in both configurations' if all(states) else 'not passed in both configurations'}")
    for name in row["items"]:
        held &= outcomes.get(name) == "passed"
        seen.append(f"item {name}: {outcomes.get(name, 'not run in this selection')}")
    if row["read"]:
        seen.append(f"also rests on a reading of {', '.join(row['read'])}, which this run did not repeat")
    if partial := row.get("partial"):
        held = False
        seen.append(f"open part: {partial}")
    return "held" if held else "open", seen


def observations(context):
    """Judge the 23 core, the 16 release and the linked observations from the named tests and items."""
    rows = json.loads((context.clone / "scripts/release-observations.json").read_text(encoding="utf-8"))
    passed = [names for names, _ in tests_passed(context)]
    for name in {name for group in GROUPS for row in rows[group] for name in row["items"]}:
        context.wait(name)
    outcomes = {}
    for record in context.results:  # A suite has a record for each directory. One that did not pass decides.
        if outcomes.get(record["id"], "passed") == "passed":
            outcomes[record["id"]] = record["outcome"]
    judged, still_open = [], []
    for group in GROUPS:
        for row in rows[group]:
            state, seen = judge_row(row, passed, outcomes)
            ruling, severity = row.get("ruling", group), row.get("severity", "none stated")
            judged.append({"group": group, "ruling": ruling, "id": row["id"], "severity": severity,
                           "state": state, "seen": seen})
            if state == "open":
                still_open.append(f"{ruling} {row['id']} ({severity}): {'; '.join(seen)}")
    (context.out / "observations.json").write_text(json.dumps(judged, indent=2) + "\n", encoding="utf-8")
    notes = [f"{len(rows['core'])} core, {len(rows['release'])} release and {len(rows['linked'])} linked rows, {len(still_open)} open"]
    broken = [f"exit {code}" for _, code in context.named_tests if code]
    if still_open or broken:
        return Result("failed", "; ".join([*still_open, *broken]), tuple(notes))
    return Result("passed", "", tuple(notes))


def sizes(context):
    """Hold the line limits of the house rules. Clippy holds the limits of each function."""
    listed = context.run("sizes", ["git", "ls-files", "crates", "packaging", "plugins", "scripts"]).stdout.split("\n")
    over = {}
    for name in listed:
        if name.endswith((".rs", ".py", ".sh")):
            lines = len((context.clone / name).read_text(encoding="utf-8").splitlines())
            test = re.search(r"(^|/)(tests?|fixtures)/|test", name)
            if lines > (2000 if test else 800):
                over[name] = lines
    notes = ["functions: Clippy with clippy.toml, items clippy and clippy-all"]
    if over:
        return Result("failed", "over the limit: " + ", ".join(f"{k} ({v})" for k, v in over.items()), tuple(notes))
    return Result("passed", "", tuple(notes))


def deny(context):
    """Run the four dependency checks and name the advisory data."""
    homes = sorted((Path(context.env["CARGO_HOME"]) / "advisory-dbs").glob("advisory-db-*"))
    command = ["cargo-deny", "--offline", "--locked", "--all-features", "check", "licenses", "bans", "sources"]
    if not homes:
        part = judge(context.run("deny", command))
        return part if part.outcome == "failed" else Result("not run", "no local advisory database; licenses, bans and sources passed")
    command.append("advisories")
    database = context.run("deny", ["git", "-C", str(homes[0]), "log", "-1", "--format=%H of %cI"]).stdout.strip()
    done = context.run("deny", command)
    yanked = sorted(set(re.findall(r"detected yanked crate.*", done.stdout)))
    summary = done.stdout.strip().splitlines()[-1:]
    return judge(done, [f"advisory database {database}", *summary, f"yanked: {', '.join(yanked) or 'none'}"])._replace(
        command=" ".join(command))


def scripts(item, *names):
    """Return a check that runs Python scripts of the repository one after another."""
    def check(context):
        runs = [judge(context.run(item, ["python3", f"scripts/{name}"])) for name in names]
        reasons = [run._replace(reason=f"{name}: {run.reason}") for name, run in zip(names, runs)]
        return combine(reasons, (), " && ".join(f"python3 scripts/{name}" for name in names))
    return check


def brief(context):
    """Run the document check that HF-101 published, on the present product brief."""
    text = (context.clone / "specs/063-hf-101/quickstart.md").read_text(encoding="utf-8")
    section = text.split("## Document check", 1)[1]
    program = re.search(r"<<'PY'\n(.*?)\nPY\n", section, re.S)[1]
    done = context.run("brief", ["python3", "-I", "-c", program])
    if "No module named 'markdown_it'" in done.stdout:
        return Result("not run", "missing Python module: markdown_it")
    return judge(done, ["the seven recorded index editions are local files and were not given"])._replace(
        command="python3 -I - < document check of specs/063-hf-101/quickstart.md")


def story_documents(context):
    names = [path.name for path in sorted((context.clone / "scripts").glob("check-hf2*-documents.py"))]
    return scripts("story-documents", *names)(context)._replace(notes=(f"{len(names)} checks",))

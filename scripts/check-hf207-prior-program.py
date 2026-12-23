#!/usr/bin/env python3
"""Hold HF-207 to the programs of its planning base.

Extracts the planning base into a new temporary directory outside this checkout and builds it there
with its own target directory. By default it runs the captured case of hf207_compat_tests against
the base's programs, which proves that the committed values are the base's. It then upgrades a
ledger with this checkout's program and requires the base's program to refuse to audit, check and
write it and to leave its bytes unchanged. --capture writes the values instead; they were captured
once, before the first product edit. Everything it made is deleted. No network is used.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BASE = "7853add27e31511707a8bcc7044b64c310ae45e0"
CRATE = "crates/handfest-cli"
TEST = f"{CRATE}/tests/hf207_compat_tests.rs"
VALUES = f"{CRATE}/tests/fixtures/hf207-base.json"
MARKER = "HF207-OBSERVED "
# The one case that the base can pass. The file compiles there as a whole.
CASE = "hf207_values_without_an_identity_are_those_of_the_base"


class Failed(Exception):
    """A requirement that does not hold."""


def extract_base(work: Path) -> Path:
    tree = work / "base"
    tree.mkdir()
    archive = subprocess.run(
        ["git", "-C", str(ROOT), "archive", BASE], check=True, stdout=subprocess.PIPE
    )
    subprocess.run(["tar", "-x", "-C", str(tree)], input=archive.stdout, check=True)
    return tree


def cargo(tree: Path, target: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["cargo", *args[:1], "--locked", "--offline", "-p", "handfest-cli", *args[1:]],
        cwd=tree,
        env={**os.environ, "CARGO_TARGET_DIR": str(target)},
        stdout=subprocess.PIPE,
        text=True,
        check=False,
    )


def run_base_case(work: Path) -> tuple[int, str]:
    """Runs the captured case of this checkout against the programs of the base."""
    tree = extract_base(work)
    shutil.copyfile(ROOT / TEST, tree / TEST)
    if (ROOT / VALUES).exists():
        shutil.copyfile(ROOT / VALUES, tree / VALUES)
    test = ["test", "--test", "hf207_compat_tests", "--", "--exact", CASE, "--nocapture"]
    result = cargo(tree, work / "base-target", *test)
    return result.returncode, result.stdout


def program(tree: Path, target: Path) -> Path:
    if cargo(tree, target, "build", "--bin", "handfest").returncode != 0:
        raise Failed(f"{tree} does not build")
    return target / "debug" / "handfest"


def run(args: list) -> subprocess.CompletedProcess:
    return subprocess.run([str(arg) for arg in args], capture_output=True, text=True, check=False)


def done(args: list) -> str:
    result = run(args)
    if result.returncode != 0:
        raise Failed(f"{args}: {result.stdout}{result.stderr}")
    return result.stdout.strip()


class Site:
    """A synthetic key, a grant for it, and a ledger in a directory of its own."""

    def __init__(self, directory: Path, current: Path) -> None:
        self.current = current
        self.ledger = directory / "ledger" / "ledger.sqlite"
        self.ledger.parent.mkdir(parents=True)
        self.key, self.grant = directory / "key.json", directory / "grant.json"
        self.key_id = done([current, "keygen", "--out", self.key])
        words = directory / "grant.hf"
        words.write_text(
            f'HANDFEST v1\nFROM org "acme" (key: {self.key_id})\n'
            f'TO agent "bot" (key: {self.key_id})\nDELEGATION max 0 hops\n'
            'ALLOW mail.send\nON mailbox "ops-*"\nLIMIT 9 calls\n',
            encoding="utf-8",
        )
        done([current, "sign", "--mandate", words, "--key", self.key, "--out", self.grant,
              "--valid-from", "2026-11-24T00:00:00Z", "--valid-until", "2026-11-26T00:00:00Z"])

    def audit(self, handfest: Path) -> list:
        return [handfest, "audit", "--ledger", self.ledger]

    def check(self, handfest: Path) -> list:
        return [handfest, "check", "--ledger", self.ledger, "--chain", self.grant, "--unpinned",
                "--actor-key", self.key_id, "--action", "mail.send", "--resource-kind", "mailbox",
                "--resource-id", "ops-main", "--now", "2026-11-24T18:00:00Z"]

    def revoke(self, handfest: Path) -> list:
        return [handfest, "revoke", "--ledger", self.ledger, "--key", self.key, "--target-mandate",
                "sha256:" + "5" * 64, "--by-name", "acme", "--effective", "2026-11-24T18:00:00Z"]

    def digests(self) -> dict:
        """The name and digest of every file in the ledger's directory."""
        files = sorted(self.ledger.parent.iterdir())
        return {file.name: hashlib.sha256(file.read_bytes()).hexdigest() for file in files}


def refuse_upgraded(work: Path) -> None:
    """The base's program works on the ledger until this checkout's program upgrades it."""
    current = program(ROOT, work / "current-target")
    base = program(work / "base", work / "base-target")
    site = Site(work / "site", current)
    commands = {"audit": site.audit, "check": site.check, "revoke": site.revoke}
    for command in (site.check, site.revoke, site.audit):
        done(command(base))
    done([current, "upgrade-ledger", "--ledger", site.ledger])
    before = site.digests()
    for name, command in commands.items():
        result = run(command(base))
        if result.returncode == 0 or '"permit"' in result.stdout:
            raise Failed(f"the base's {name} took the upgraded ledger: {result.stdout}")
        if site.digests() != before:
            raise Failed(f"the base's {name} changed the upgraded ledger")
        reason = (result.stderr.strip() or result.stdout.strip()).splitlines()[-1]
        print(f"the base's {name} refuses the upgraded ledger: {reason}")
    done(site.check(current))
    done(site.audit(current))


def capture(work: Path) -> None:
    """Writes what the base's programs did. The comparison that follows in the test may fail."""
    _, output = run_base_case(work)
    lines = [line for line in output.splitlines() if MARKER in line]
    if len(lines) != 1:
        raise Failed(f"the base printed no values:\n{output}")
    values = json.loads(lines[0].split(MARKER, 1)[1])
    text = json.dumps(values, indent=2, ensure_ascii=False)
    (ROOT / VALUES).write_text(text + "\n", encoding="utf-8")
    print(f"captured {VALUES} from {BASE[:7]}")


def compare(work: Path) -> None:
    code, output = run_base_case(work)
    if code != 0 or "1 passed" not in output:
        raise Failed(f"the committed values are not those of the base:\n{output}")
    print(f"the committed values are those of {BASE[:7]}")
    refuse_upgraded(work)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--capture", action="store_true", help="write the values of the base")
    parser.add_argument(
        "--work-dir",
        type=Path,
        help="existing directory for the temporary trees, if the default is too small",
    )
    options = parser.parse_args()
    if options.work_dir is not None and options.work_dir.resolve().is_relative_to(ROOT):
        parser.error("the work directory must lie outside this checkout")
    with tempfile.TemporaryDirectory(prefix="hf207-prior-", dir=options.work_dir) as made:
        try:
            (capture if options.capture else compare)(Path(made))
        except (Failed, subprocess.CalledProcessError) as error:
            print(f"FAILED: {error}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

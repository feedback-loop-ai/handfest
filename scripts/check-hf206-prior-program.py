#!/usr/bin/env python3
"""Show what a program of the HF-206 planning base does with a limit over a period of time.

Extracts the planning base into a new temporary directory outside this checkout and builds its
`handfest` and the one of this checkout, each with a target directory of its own there. The current
program signs a windowed mandate and records two permits and a denial under it. The base's program
must refuse the text at fmt and sign and the signed file at verify and check, leave the ledger as
it is byte for byte, and accept the ledger at audit. Everything made is deleted. No network is used.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BASE = "7853add27e31511707a8bcc7044b64c310ae45e0"
WINDOW = "in any 1 hour"
ENVELOPE = ["--valid-from", "2026-11-24T00:00:00Z", "--valid-until", "2026-11-26T00:00:00Z"]


class Failed(Exception):
    """A requirement that does not hold."""


def build(tree: Path, target: Path) -> Path:
    command = ["cargo", "build", "--locked", "--offline", "-p", "handfest-cli", "--bin", "handfest"]
    environment = {**os.environ, "CARGO_TARGET_DIR": str(target)}
    subprocess.run(command, cwd=tree, env=environment, check=True)
    return target / "debug" / "handfest"


def build_base(work: Path) -> Path:
    tree = work / "base"
    tree.mkdir()
    archive = subprocess.run(
        ["git", "-C", str(ROOT), "archive", BASE], check=True, stdout=subprocess.PIPE
    )
    subprocess.run(["tar", "-x", "-C", str(tree)], input=archive.stdout, check=True)
    return build(tree, work / "base-target")


def run(program: Path, site: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(program), *args], cwd=site, capture_output=True, text=True, check=False
    )


def expect(result: subprocess.CompletedProcess, code: int) -> str:
    if result.returncode != code:
        raise Failed(f"{result.args} ended with {result.returncode}, not {code}:\n{result.stderr}")
    return result.stdout


def sign_args(name: str) -> list[str]:
    files = ["--mandate", f"{name}.hf", "--key", "owner.key", "--out", f"{name}.json"]
    return ["sign", *files, *ENVELOPE]


def record(program: Path, site: Path) -> list[str]:
    """Signs a windowed mandate, records two permits and a denial, and returns the check."""
    owner, actor = (
        expect(run(program, site, "keygen", "--out", f"{name}.key"), 0).strip()
        for name in ("owner", "actor")
    )
    text = (
        f'HANDFEST v1\nFROM org "acme" (key: {owner})\nTO agent "bot" (key: {actor})\n'
        'DELEGATION max 0 hops\nALLOW pay.transfer\nON account "ops-*"\n'
    )
    (site / "windowed.hf").write_text(f"{text}LIMIT 2 calls {WINDOW}\n", encoding="utf-8")
    (site / "lifetime.hf").write_text(f"{text}LIMIT 2 calls\n", encoding="utf-8")
    expect(run(program, site, *sign_args("windowed")), 0)
    check = ["check", "--ledger", "ledger.sqlite", "--chain", "windowed.json"]
    check += ["--actor-key", actor, "--unpinned", "--now", "2026-11-24T18:00:00Z"]
    check += ["--action", "pay.transfer", "--resource-kind", "account"]
    check += ["--resource-id", "ops-main", "--facts", "{}"]
    for code in (0, 0, 1):
        verdict = json.loads(expect(run(program, site, *check), code))
        if code == 1 and f"(2/2 {WINDOW})" not in verdict["reason"]:
            raise Failed(f"not a denial by the window: {verdict}")
    return check


def refuse(base: Path, site: Path, *args: str) -> None:
    result = run(base, site, *args)
    if result.stdout or WINDOW not in result.stderr:
        raise Failed(f"{args[0]} of the base does not refuse the limit: {result}")
    expect(result, 1)
    print(f"{args[0]} of the base refuses: {result.stderr.strip().splitlines()[0]}")


def compare(work: Path) -> None:
    current = build(ROOT, work / "current-target")
    base = build_base(work)
    site = work / "site"
    site.mkdir()
    check = record(current, site)
    # The base's program works in this directory: it formats and signs the same text without it.
    expect(run(base, site, "fmt", "lifetime.hf"), 0)
    expect(run(base, site, *sign_args("lifetime")), 0)
    before = (site / "ledger.sqlite").read_bytes()
    signed = (site / "windowed.json").read_bytes()
    refuse(base, site, "fmt", "windowed.hf")
    refuse(base, site, *sign_args("windowed"))
    refuse(base, site, "verify", "windowed.json")
    refuse(base, site, *check)
    if (site / "windowed.json").read_bytes() != signed:
        raise Failed("the base wrote a signed file for the text it refuses")
    if (site / "ledger.sqlite").read_bytes() != before:
        raise Failed("the base changed the ledger")
    print("the base leaves the ledger as it is")
    audit = json.loads(expect(run(base, site, "audit", "--ledger", "ledger.sqlite"), 0))
    calls = [count["committed"] for count in audit["coverage"]["calls"]]
    if (audit["status"], audit["verified_receipts"], calls) != ("ok", 3, [2]):
        raise Failed(f"the base does not accept the ledger: {audit}")
    print("audit of the base reports ok on two windowed permits and a denial")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--work-dir",
        type=Path,
        help="existing directory for the temporary trees, if the default is too small",
    )
    options = parser.parse_args()
    if options.work_dir is not None and options.work_dir.resolve().is_relative_to(ROOT):
        parser.error("the work directory must lie outside this checkout")
    with tempfile.TemporaryDirectory(prefix="hf206-prior-", dir=options.work_dir) as made:
        try:
            compare(Path(made))
        except (Failed, subprocess.CalledProcessError) as error:
            print(f"FAILED: {error}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

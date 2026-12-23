#!/usr/bin/env python3
"""Hold the frozen single-chain values of HF-205 to the programs of its planning base.

Extracts the planning base into a new temporary directory outside this checkout and builds it there
with its own target directory. By default it runs hf205_compat_tests against the base's programs,
which proves that the committed values are the base's. Then the program of this checkout writes a
permit and a no match of `check --candidate`, and the base's program audits that ledger. --capture
writes the values instead. Everything it made is deleted. No network is used.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BASE = "30965c255a88e464cb2a617bd68793737eaaa050"
CRATE = "crates/handfest-cli"
TEST = f"{CRATE}/tests/hf205_compat_tests.rs"
VALUES = f"{CRATE}/tests/fixtures/hf205-base.json"
MARKER = "HF205-OBSERVED "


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


def run_base_test(work: Path) -> tuple[int, str]:
    """Runs the compatibility test of this checkout against the programs of the base."""
    tree = extract_base(work)
    shutil.copyfile(ROOT / TEST, tree / TEST)
    if (ROOT / VALUES).exists():
        shutil.copyfile(ROOT / VALUES, tree / VALUES)
    result = cargo(
        tree, work / "base-target", "test", "--test", "hf205_compat_tests", "--", "--nocapture"
    )
    return result.returncode, result.stdout


def capture(work: Path) -> None:
    """Writes what the base's programs did. The comparison that follows in the test may fail."""
    _, output = run_base_test(work)
    lines = [line for line in output.splitlines() if MARKER in line]
    if len(lines) != 1:
        raise Failed(f"the base printed no values:\n{output}")
    values = json.loads(lines[0].split(MARKER, 1)[1])
    text = json.dumps(values, indent=2, ensure_ascii=False)
    (ROOT / VALUES).write_text(text + "\n", encoding="utf-8")
    print(f"captured {VALUES} from {BASE[:7]}")


def compare(work: Path) -> None:
    code, output = run_base_test(work)
    if code != 0 or "1 passed" not in output:
        raise Failed(f"the committed values are not those of the base:\n{output}")
    print(f"the committed values are those of {BASE[:7]}")
    audit_with_base(work)


def run(program: Path, cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(program), *args], cwd=cwd, capture_output=True, text=True, check=False
    )


def expect(result: subprocess.CompletedProcess, code: int) -> str:
    if result.returncode != code:
        raise Failed(f"{result.args} ended with {result.returncode}, not {code}:\n{result.stderr}")
    return result.stdout


def write_selections(program: Path, site: Path) -> list[str]:
    """Writes a permit and a no match, and returns the operands of the check that permits."""
    owner, actor = (
        expect(run(program, site, "keygen", "--out", f"{name}.key"), 0).strip()
        for name in ("owner", "actor")
    )
    grants = []
    for name in ("one", "two"):
        draft = (
            f'HANDFEST v1\nFROM org "{name}" (key: {owner})\nTO agent "bot" (key: {actor})\n'
            'DELEGATION max 0 hops\nALLOW pay.transfer\nON account "ops-*"\n'
            "LIMIT 5 calls\n  AND 50.0 USD sum(resource.amount)\n"
        )
        (site / f"{name}.hf").write_text(draft, encoding="utf-8")
        sign = ["sign", "--mandate", f"{name}.hf", "--key", "owner.key", "--out", f"{name}.json"]
        window = ["--valid-from", "2026-11-24T00:00:00Z", "--valid-until", "2026-11-26T00:00:00Z"]
        expect(run(program, site, *sign, *window), 0)
        grants += ["--candidate", f"{name}.json"]
    check = ["check", "--ledger", "ledger.sqlite", *grants, "--actor-key", actor, "--unpinned"]
    check += ["--now", "2026-11-24T18:00:00Z", "--action", "pay.transfer"]
    check += ["--resource-kind", "account", "--resource-id", "ops-main", "--facts"]
    permit = json.loads(expect(run(program, site, *check, '{"resource.amount":20.5}'), 0))
    if permit["verdict"] != "permit" or len(permit["chain_ids"]) != 1:
        raise Failed(f"not a permit of one chain: {permit}")
    denial = json.loads(expect(run(program, site, *check, '{"resource.amount":500.0}'), 1))
    if len(denial["candidates"]) != 2:
        raise Failed(f"not a no match of two chains: {denial}")
    return [*check, '{"resource.amount":20.5}']


def audit_with_base(work: Path) -> None:
    """The base's program accepts what this checkout's program recorded for candidates."""
    target = work / "current-target"
    if cargo(ROOT, target, "build", "--bin", "handfest").returncode != 0:
        raise Failed("the program of this checkout does not build")
    site = work / "site"
    site.mkdir()
    check = write_selections(target / "debug" / "handfest", site)
    base = work / "base-target" / "debug" / "handfest"
    audit = json.loads(expect(run(base, site, "audit", "--ledger", "ledger.sqlite"), 0))
    if (audit["status"], audit["verified_receipts"]) != ("ok", 2):
        raise Failed(f"the base does not accept the ledger: {audit}")
    print("the base's audit reports ok on a permit and a no match of this program")
    before = (site / "ledger.sqlite").read_bytes()
    refusal = run(base, site, *check)
    if "unexpected argument '--candidate'" not in refusal.stderr:
        raise Failed(f"the base does not refuse --candidate: {refusal}")
    if refusal.returncode != 2 or (site / "ledger.sqlite").read_bytes() != before:
        raise Failed(f"the base went on after an unknown option: {refusal}")
    print("the base refuses --candidate as an unknown option")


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
    with tempfile.TemporaryDirectory(prefix="hf205-prior-", dir=options.work_dir) as made:
        try:
            (capture if options.capture else compare)(Path(made))
        except (Failed, subprocess.CalledProcessError) as error:
            print(f"FAILED: {error}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

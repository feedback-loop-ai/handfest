#!/usr/bin/env python3
"""HF-904 trials of what the staging and placement checks keep from the agent."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # the checkout stays clean
_SPEC = importlib.util.spec_from_file_location("operator_proof", Path(__file__).resolve().with_name("proof-operator.py"))
proof = importlib.util.module_from_spec(_SPEC)
sys.modules["operator_proof"] = proof
_SPEC.loader.exec_module(proof)
guidance = proof.guidance
ok = guidance.ok
quoted, Bench = proof.quoted, proof.Bench

DISPLAY = [chr(code) for code in guidance.FORBIDDEN_DISPLAY_CHARS]


def test_isolation(base: Path, real: str) -> None:
    """Shared directories, private files and enforcement files stay physically apart."""
    bench = Bench(base, real)
    default, shared = bench.home.user / ".handfest", bench.home.base / "shared"
    shared.mkdir()
    agent = bench.home.keys / "agent.key.json"
    agent.write_text("inert\n")
    command = 'handfest_check_staging "$@" && printf "%s\\n%s" "$handfest_staging" "$handfest_resource_q"'

    def staging(path: object, name: str = "*", private: tuple = (), code: str = "") -> None:
        operands = (path, name, bench.home.signer, agent, *private)
        if code:
            assert bench.stops("adoption.staging." + code, command, operands).out == b""
        else:
            physical = os.path.realpath(path)
            assert bench.passes(command, operands).out.decode() == physical + "\n" + quoted(f"{physical}/{name}")

    staging(shared)
    staging(shared, "notes.txt")
    (bench.home.base / "shared-sibling").mkdir()
    staging(bench.home.base / "shared-sibling")
    alias = bench.home.base / "alias"
    alias.symlink_to(shared)
    staging(alias)
    for home in (bench.root, default):
        for path in (home, home / "mandates", home.parent):
            path.mkdir(exist_ok=True)
            staging(path, code="shared")
        alias.unlink()
        alias.symlink_to(home / "mandates")
        staging(alias, code="shared")
    for path in ("relative", str(shared) + "*", f"{shared}/bad\u202e"):
        staging(path, code="display")
    staging(shared / "missing", code="shared")
    for name in ("", ".", "..", "a/b", "a*", "a\u200f"):
        staging(shared, name, code="display")
    for character in DISPLAY:
        real_parent = bench.home.base / f"odd{character}"
        real_parent.mkdir()
        alias.unlink()
        alias.symlink_to(real_parent)
        staging(alias, code="shared")
    staging(shared, private=(shared.parent / "missing key",), code="private")
    (shared / "key").write_text("inert\n")
    staging(shared, private=(shared / "key",), code="private")
    (bench.home.base / "key alias").symlink_to(shared / "key")
    staging(shared, private=(bench.home.base / "key alias",), code="private")
    (shared / "key").unlink()
    os.link(agent, bench.home.base / "agent twin")
    staging(shared, code="private")
    (bench.home.base / "agent twin").unlink()
    (shared / "link").symlink_to("/nonexistent")
    staging(shared, code="shared")
    (shared / "link").unlink()
    staging(shared)
    placed = 'handfest_check_placement "$@"'
    other, inside = bench.home.base / "writable", bench.root / "mandates"
    other.mkdir()
    alias.unlink()
    alias.symlink_to(bench.root)
    program = bench.stand_ins / "handfest-mcp"
    trusted = ("--", "mcp", f"{bench.stand_ins}:/usr/bin:/bin", program, "--", bench.home.signer)
    bench.passes(placed, (other, shared, *trusted))
    for roots in ((bench.home.base,), (other, inside), (other, alias), (other, bench.root / "state"), (bench.stand_ins,), (other, bench.home.base / "none"),
                  ()):
        bench.stops("adoption.placement.exposed", placed, (*roots, *trusted))
    ok("SC-008 staging and enforcement placement: both homes, both directions, aliases, siblings, 14 display characters and private files")


def main() -> int:
    return proof.run_trials("OPERATOR-PLACEMENT", (test_isolation,))


if __name__ == "__main__":
    raise SystemExit(main())

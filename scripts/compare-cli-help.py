#!/usr/bin/env python3
"""Compare the --help output of two sets of the five Handfest programs, byte for byte.

Every program, every subcommand that either side lists and the approver's hidden popup mode are run
with a fixed environment. Exit 0: all equal. Exit 1: a difference. Exit 2: nothing to compare.
"""

import argparse
from pathlib import Path
import subprocess
import sys


PROGRAMS = ("handfest", "handfest-approver", "handfest-mcp", "handfest-exec", "handfest-http")
POPUP = ("handfest-approver", "--internal-popup-prompt")
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "HOME": "/", "LC_ALL": "C", "COLUMNS": "100"}


class Refused(Exception):
    """The two sides cannot be compared."""


def help_of(side, command):
    """Return exit status, stdout and stderr of `command --help` on one side."""
    try:
        run = subprocess.run(
            [str(side / command[0]), *command[1:], "--help"], env=ENVIRONMENT, cwd="/",
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Refused(f"cannot run {side / command[0]}: {error}") from error
    return run.returncode, run.stdout, run.stderr


def subcommands(output):
    """Name the subcommands in the Commands section of one help text."""
    names, inside = [], False
    for line in output.decode("utf-8", "replace").splitlines():
        if line == "Commands:":
            inside = True
        elif inside and not line.strip():
            break
        elif inside and line.startswith("  ") and line[2:3].strip():
            names.append(line.split()[0])
    return names


def compare(base, head):
    """Walk both command trees. Return the number of commands and the differing ones."""
    pending = [(name,) for name in PROGRAMS] + [POPUP]
    compared, differing = 0, []
    while pending:
        command = pending.pop(0)
        left, right = help_of(base, command), help_of(head, command)
        name = " ".join(command)
        if left[0] != 0 and right[0] != 0:
            raise Refused(f"`{name} --help` fails on both sides")
        compared += 1
        if left != right:
            differing.append(name)
        left_names, right_names = subcommands(left[1]), subcommands(right[1])
        if command == ("handfest",) and not (left_names and right_names):
            raise Refused("the handfest program lists no subcommand")
        for child in sorted({*left_names, *right_names} - {"help"}):
            if (child in left_names) != (child in right_names):
                differing.append(f"{name} {child} (listed on one side only)")
            else:
                pending.append((*command, child))
    return compared, differing


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--head", required=True, type=Path)
    args = parser.parse_args()
    try:
        compared, differing = compare(args.base.resolve(), args.head.resolve())
    except Refused as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2
    for name in differing:
        print(f"DIFFERENT: {name}", file=sys.stderr)
    print(f"{compared} commands compared, {len(differing)} different")
    return 1 if differing else 0


if __name__ == "__main__":
    sys.exit(main())

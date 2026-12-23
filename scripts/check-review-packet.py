#!/usr/bin/env python3
"""Run the P-256 review packet's own command blocks in a fresh clone of committed content."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
PACKET = "docs/reference/p256-review-packet.md"
FENCE = "```"
COMMAND = re.compile(r"sh packet:(\S*)(?: tools:(\S*))?( network)?")
EXPECT = re.compile(r"expect:(\S*)")
IDENTIFIER = re.compile(r"[a-z0-9-]+")
TOOLS = re.compile(r"[A-Za-z0-9._+-]+(,[A-Za-z0-9._+-]+)*")
RULE = re.compile(r"([1-9][0-9]*) (\S.*)")
INHERITED = ("PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "TMPDIR")
FIXED = {
    "LC_ALL": "C",
    "CARGO_NET_OFFLINE": "true",
    "CARGO_TERM_COLOR": "never",
    "RUSTUP_AUTO_INSTALL": "0",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
}
TAIL = 40
LINK_MODE = "120000 "


class Refused(Exception):
    """The packet, the repository or the invocation cannot be used."""


class Command(NamedTuple):
    name: str
    script: str
    tools: list
    network: bool
    rules: list


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        raise Refused(message)


def fences(text):
    """Yield the line number, info string and body of each fenced block."""
    opened = None
    for number, line in enumerate(text.split("\n"), 1):
        if opened is None:
            if line.startswith(FENCE):
                opened = number, line[len(FENCE):], []
            elif FENCE in line or "~~~" in line:
                raise Refused(f"line {number}: fence must start at column 0 with three backticks")
        elif line == FENCE:
            yield opened
            opened = None
        elif line.lstrip().startswith(FENCE):
            raise Refused(f"line {number}: fence must close with exactly three backticks")
        else:
            opened[2].append(line)
    if opened is not None:
        raise Refused(f"line {opened[0]}: unterminated fence")


def add(blocks, kind, name, number, value):
    if not IDENTIFIER.fullmatch(name):
        raise Refused(f"line {number}: malformed id '{name}'")
    if name in blocks:
        raise Refused(f"line {number}: duplicate {kind} '{name}'")
    blocks[name] = value


def parse_rule(line, number):
    match = RULE.fullmatch(line)
    if match is None:
        raise Refused(f"line {number}: malformed rule '{line}'")
    return int(match[1]), match[2]


def parse(text):
    """Return the packet's commands in order, or refuse the whole packet."""
    commands, expected = {}, {}
    for number, info, body in fences(text):
        if info == "text":
            continue
        if match := EXPECT.fullmatch(info):
            rules = [parse_rule(line, number + offset) for offset, line in enumerate(body, 1)]
            add(expected, "expect", match[1], number, rules)
        elif match := COMMAND.fullmatch(info):
            name, tools, network = match.groups()
            add(commands, "command", name, number,
                Command(name, "\n".join(body), (tools or "").split(","), bool(network), []))
            if not TOOLS.fullmatch(tools or ""):
                raise Refused(f"line {number}: command '{name}' needs tools:<name>,<name>")
        else:
            raise Refused(f"line {number}: unknown info string '{info}'")
    for name, rules in expected.items():
        if name not in commands:
            raise Refused(f"expect '{name}' has no command")
        commands[name].rules.extend(rules)
    offline = [command for command in commands.values() if not command.network]
    for command in offline:
        if not command.rules:
            raise Refused(f"offline command '{command.name}' has no rules")
    if not offline:
        raise Refused("no offline command")
    return list(commands.values())


def clone_committed(repository, clone, env):
    """Clone HEAD of the repository and return its revision and packet text."""
    try:
        subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", "--",
                        str(repository.resolve()), str(clone)], env=env, check=True)
        revision = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=clone, env=env,
                                  check=True, text=True, stdout=subprocess.PIPE).stdout.strip()
        index = subprocess.run(["git", "ls-files", "--stage", "-z"], cwd=clone, env=env,
                               check=True, stdout=subprocess.PIPE).stdout
    except FileNotFoundError as error:
        raise Refused("tool 'git' not available") from error
    except subprocess.CalledProcessError as error:
        raise Refused("cannot clone committed content") from error
    packet = clone / PACKET
    if packet.is_symlink() or not packet.is_file():
        raise Refused(f"{PACKET} is not a committed file")
    for entry in index.decode("utf-8", "backslashreplace").split("\0"):
        if entry.startswith(LINK_MODE):
            raise Refused(f"{entry.partition(chr(9))[2]} is a committed symbolic link")
    try:
        return revision, packet.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise Refused(f"{PACKET} is not UTF-8 text") from error


def failure(command, clone, env):
    """Run one block and return the reason it failed, or None."""
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-u", "-o", "pipefail", "-c", command.script],
        cwd=clone, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    lines = done.stdout.decode("utf-8", "replace").rstrip("\n").split("\n")
    reason = f"exit status {done.returncode}" if done.returncode else None
    for count, prefix in command.rules:
        found = sum(line.startswith(prefix) for line in lines)
        if reason is None and found != count:
            reason = f"expected {count} line(s) starting '{prefix}', found {found}"
    if reason is not None:
        print("\n".join(lines[-TAIL:]), file=sys.stderr, flush=True)
    return reason


def check(command, clone, env):
    """Return the result word and the output line of one command."""
    if command.network:
        return "NOT-VERIFIED", f"NOT-VERIFIED {command.name}: needs network"
    for tool in ("bash", *command.tools):
        if shutil.which(tool, path=env.get("PATH")) is None:
            return "NOT-VERIFIED", f"NOT-VERIFIED {command.name}: tool '{tool}' not available"
    reason = failure(command, clone, env)
    if reason is not None:
        return "FAIL", f"FAIL {command.name}: {reason}"
    return "PASS", f"PASS {command.name}"


def current_umask():
    umask = os.umask(0o077)
    os.umask(umask)
    return umask


def review(repository, temporary):
    """Run every offline block of the committed packet and return the exit status."""
    env = {name: os.environ[name] for name in INHERITED if name in os.environ}
    env |= {**FIXED, "CARGO_TARGET_DIR": str(temporary / "target")}
    clone = temporary / "clone"
    revision, text = clone_committed(repository, clone, env)
    commands = parse(text)
    results = []
    for command in commands:
        result, line = check(command, clone, env)
        results.append(result)
        print(line, flush=True)
    passed, failed, skipped = map(results.count, ("PASS", "FAIL", "NOT-VERIFIED"))
    print(f"SUMMARY passed={passed} failed={failed} not_verified={skipped} "
          f"revision={revision} umask={current_umask():04o}")
    if failed:
        return 1
    return 2 if skipped > sum(command.network for command in commands) else 0


def main():
    parser = Arguments(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT, metavar="DIR",
                        help="repository whose HEAD is checked")
    try:
        repository = parser.parse_args().repo
        with tempfile.TemporaryDirectory(prefix="review-packet-") as temporary:
            return review(repository, Path(temporary).resolve())
    except Refused as error:
        print(f"REFUSED: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

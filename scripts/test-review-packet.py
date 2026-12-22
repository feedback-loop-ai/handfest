#!/usr/bin/env python3
"""Exercise the review packet runner on temporary repositories and disposable clones."""

import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/check-review-packet.py"
PACKET = "docs/reference/p256-review-packet.md"
IDENTITY = ("-c", "user.name=packet-test", "-c", "user.email=none",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null")


def git(repo, *args):
    done = subprocess.run(
        ["git", "-C", str(repo), *IDENTITY, *args], check=True, text=True, capture_output=True,
        env={"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
    )
    return done.stdout.strip()


def commit(repo, files):
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--message", "packet")
    return git(repo, "rev-parse", "HEAD")


def run(repo, umask=0o022, **extra):
    return subprocess.run(
        [sys.executable, str(RUNNER), "--repo", str(repo)], text=True, capture_output=True,
        env={**os.environ, **extra}, umask=umask,
    )


def fence(info, body):
    return f"```{info}\n{body}\n```\n"


def command(name, script, *rules, tools="bash", network=False):
    text = fence(f"sh packet:{name} tools:{tools}{' network' * network}", script)
    return text + fence(f"expect:{name}", "\n".join(rules)) if rules else text


GOOD = command("good", "echo ready", "1 ready")


class Scratch(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.repo = self.scratch / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "--quiet")

    def check(self, packet, status, lines, files=(), **extra):
        """Commit a packet and require the exact exit status and output lines."""
        revision = commit(self.repo, {PACKET: packet, **dict(files)})
        done = run(self.repo, **extra)
        *results, summary = done.stdout.splitlines()
        passed, failed = (sum(line.startswith(word) for line in lines) for word in ("PASS", "FAIL"))
        self.assertEqual(results, lines, done.stderr)
        self.assertEqual(summary, f"SUMMARY passed={passed} failed={failed} not_verified="
                         f"{len(lines) - passed - failed} revision={revision} umask=0022")
        self.assertEqual(done.returncode, status, done.stderr)
        return done


class Outcomes(Scratch):
    def test_passing_packet_ignores_prose_and_text_fences(self):
        self.check("# Packet\n\n" + fence("text", "exit 1") + GOOD, 0, ["PASS good"])

    def test_every_block_is_attempted_after_a_failure(self):
        packet = command("bad", "exit 3", "1 ready") + GOOD
        self.check(packet, 1, ["FAIL bad: exit status 3", "PASS good"])

    def test_shell_stops_at_errors_unset_names_and_broken_pipes(self):
        for script in ("false", 'echo "$HF106_UNSET"', "false | cat"):
            with self.subTest(script=script):
                commit(self.repo, {PACKET: command("strict", f"{script}\necho ready", "1 ready")})
                done = run(self.repo)
                self.assertRegex(done.stdout, "^FAIL strict: exit status [1-9]")
                self.assertEqual(done.returncode, 1)

    def test_expected_lines_are_counted_exactly(self):
        for found, script in ((0, "echo other"), (2, "echo ready; echo ready now")):
            with self.subTest(found=found):
                self.check(command("count", script, "1 ready"), 1, [
                    f"FAIL count: expected 1 line(s) starting 'ready', found {found}"])
        self.check(command("later", "echo ready", "1 ready", "2 done"), 1,
                   ["FAIL later: expected 2 line(s) starting 'done', found 0"])
        self.check(command("prefix", "echo not ready; echo ready >&2", "1 ready"), 0, ["PASS prefix"])

    def test_failure_shows_the_last_forty_lines(self):
        done = self.check(command("long", "seq 1 50; exit 1", "1 1"), 1, ["FAIL long: exit status 1"])
        self.assertEqual(done.stderr.splitlines(), [str(n) for n in range(11, 51)])

    def test_altered_reviewed_file_is_named(self):
        digest = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"  # "hello\n"
        packet = command("reviewed-files", "sha256sum --check --strict <<'EOF'\n"
                         f"{digest}  a.txt\nEOF", "1 a.txt: OK", tools="sha256sum")
        self.check(packet, 0, ["PASS reviewed-files"], {"a.txt": "hello\n"})
        done = self.check(packet, 1, ["FAIL reviewed-files: exit status 1"], {"a.txt": "altered\n"})
        self.assertIn("a.txt: FAILED", done.stderr.splitlines())

    def test_uncommitted_and_ignored_content_does_not_reach_the_clone(self):
        packet = command("clean", "cat a.txt; ls", "1 committed", "1 a.txt")
        revision = commit(self.repo, {PACKET: packet, "a.txt": "committed\n", ".gitignore": "ignored\n"})
        (self.repo / "a.txt").write_text("edited\n", encoding="utf-8")
        (self.repo / "ignored").write_text("local\n", encoding="utf-8")
        (self.repo / PACKET).write_text(command("clean", "true", "1 never"), encoding="utf-8")
        done = run(self.repo)
        self.assertEqual(done.stdout.splitlines()[0], "PASS clean", done.stderr)
        self.assertIn(f"revision={revision} ", done.stdout)
        (self.repo / PACKET).write_text(command("ls", "ls", "1 ignored"), encoding="utf-8")
        git(self.repo, "commit", "--quiet", "--all", "--message", "look for the ignored file")
        self.assertEqual(run(self.repo).stdout.splitlines()[0],
                         "FAIL ls: expected 1 line(s) starting 'ignored', found 0")

    def test_network_block_is_reported_and_never_run(self):
        marker = self.scratch / "marker"
        packet = GOOD + command("fetch", f"touch '{marker}'", network=True)
        self.check(packet, 0, ["PASS good", "NOT-VERIFIED fetch: needs network"])
        self.assertFalse(marker.exists())

    def test_missing_tool_is_not_a_pass(self):
        marker = self.scratch / "marker"
        absent = command("absent", f"touch '{marker}'", "1 ready", tools="bash,hf106-absent")
        line = "NOT-VERIFIED absent: tool 'hf106-absent' not available"
        self.check(absent + GOOD, 2, [line, "PASS good"])
        self.assertFalse(marker.exists())
        self.check(absent + command("bad", "exit 1", "1 ready"), 1,
                   [line, "FAIL bad: exit status 1"])

    def test_commands_see_only_the_contract_environment(self):
        names = ("LC_ALL", "CARGO_NET_OFFLINE", "CARGO_TERM_COLOR", "RUSTUP_AUTO_INSTALL",
                 "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "HF106_CANARY", "CARGO_HOME")
        script = "\n".join(f'echo "{name}=${{{name}-absent}}"' for name in names)
        script += '\ncase "$CARGO_TARGET_DIR" in "$TMPDIR"/*) echo private target;; esac'
        self.check(command("env", script, "1 LC_ALL=C", "1 CARGO_NET_OFFLINE=true",
                           "1 CARGO_TERM_COLOR=never", "1 RUSTUP_AUTO_INSTALL=0",
                           "1 GIT_CONFIG_NOSYSTEM=1", "1 GIT_CONFIG_GLOBAL=/dev/null",
                           "1 HF106_CANARY=absent", "1 CARGO_HOME=/hf106/cargo", "1 private target"),
                   0, ["PASS env"], HF106_CANARY="leaked", CARGO_HOME="/hf106/cargo",
                   LC_ALL="C.UTF-8", CARGO_TARGET_DIR="/hf106/target", TMPDIR=str(self.scratch))

    def test_caller_git_variables_do_not_redirect_the_clone(self):
        self.check(GOOD, 0, ["PASS good"], GIT_DIR=str(self.scratch / "elsewhere"))

    def test_umask_is_inherited_and_the_clone_is_removed(self):
        temporary = self.scratch / "tmp"
        temporary.mkdir()
        commit(self.repo, {PACKET: command("mask", "umask", "1 0002")})
        done = run(self.repo, umask=0o002, TMPDIR=str(temporary))
        self.assertEqual(done.stdout.splitlines()[0], "PASS mask", done.stderr)
        self.assertTrue(done.stdout.endswith(" umask=0002\n"), done.stdout)
        self.assertEqual(list(temporary.iterdir()), [])


class Refusals(Scratch):
    def refuse(self, reason):
        done = run(self.repo)
        self.assertEqual((done.stdout, done.returncode), (f"REFUSED: {reason}\n", 1), done.stderr)

    def test_packet_grammar(self):
        marker = self.scratch / "marker"
        first = command("first", f"touch '{marker}'", "1 ready")  # six lines
        column = "line 7: fence must start at column 0 with three backticks"
        for reason, rest in (
            ("line 7: unterminated fence", "```text\nnever closed\n"),
            (column, "  ```text\n```\n"),
            (column, "~~~text\n~~~\n"),
            (column, "> ```text\n"),
            ("line 8: fence must close with exactly three backticks", "```text\n ```\n```\n"),
            ("line 8: fence must close with exactly three backticks", "```text\n````\n```\n"),
            ("line 7: unknown info string ''", fence("", "true")),
            ("line 7: unknown info string 'sh'", fence("sh", "true")),
            ("line 7: unknown info string 'bash'", fence("bash", "true")),
            ("line 7: unknown info string '`text'", "````text\n```\n"),
            ("line 7: unknown info string 'sh packet:x tools:bash later'",
             fence("sh packet:x tools:bash later", "true")),
            ("line 7: malformed id 'X'", fence("sh packet:X tools:bash", "true")),
            ("line 7: malformed id ''", fence("expect:", "1 ready")),
            ("line 7: command 'x' needs tools:<name>,<name>", fence("sh packet:x", "true")),
            ("line 7: command 'x' needs tools:<name>,<name>", fence("sh packet:x tools:a,,b", "true")),
            ("line 7: duplicate command 'first'", fence("sh packet:first tools:bash", "true")),
            ("line 7: duplicate expect 'first'", fence("expect:first", "1 ready")),
            ("expect 'x' has no command", fence("expect:x", "1 ready")),
            ("offline command 'x' has no rules", command("x", "true")),
            ("offline command 'x' has no rules", command("x", "true") + "```expect:x\n```\n"),
            ("line 8: malformed rule 'ready'", fence("expect:x", "ready")),
            ("line 9: malformed rule '0 ready'", fence("expect:x", "1 ready\n0 ready")),
            ("line 8: malformed rule '-1 ready'", fence("expect:x", "-1 ready")),
            ("line 8: malformed rule '1 '", fence("expect:x", "1 ")),
            ("line 8: malformed rule ''", fence("expect:x", "")),
        ):
            with self.subTest(reason=reason, rest=rest):
                commit(self.repo, {PACKET: first + rest})
                self.refuse(reason)
                self.assertFalse(marker.exists())

    def test_packet_without_an_offline_command(self):
        for packet in ("# Packet\n", command("fetch", "true", network=True)):
            with self.subTest(packet=packet):
                commit(self.repo, {PACKET: packet})
                self.refuse("no offline command")

    def test_packet_must_be_committed_text(self):
        commit(self.repo, {"a.txt": "other\n"})
        path = self.repo / PACKET
        path.parent.mkdir(parents=True)
        path.write_text(GOOD, encoding="utf-8")
        self.refuse(f"{PACKET} is not a committed file")
        outside = self.scratch / "outside.md"
        path.rename(outside)
        path.symlink_to(outside)
        commit(self.repo, {})
        self.refuse(f"{PACKET} is not a committed file")
        path.unlink()
        path.write_bytes(b"\xff\n")
        commit(self.repo, {})
        self.refuse(f"{PACKET} is not UTF-8 text")

    def test_repository_must_have_committed_content(self):
        self.refuse("cannot clone committed content")
        self.repo = self.scratch
        self.refuse("cannot clone committed content")

    def test_unknown_argument_is_refused(self):
        done = subprocess.run([sys.executable, str(RUNNER), "--skip"], text=True, capture_output=True)
        self.assertEqual((done.stdout, done.returncode),
                         ("REFUSED: unrecognized arguments: --skip\n", 1))


if __name__ == "__main__":
    unittest.main()

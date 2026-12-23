#!/usr/bin/env python3
"""Exercise the review packet runner on temporary repositories and disposable clones."""

from collections import Counter
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/check-review-packet.py"
PACKET = "docs/reference/p256-review-packet.md"
RECORD = "docs/reference/p256-dependency-decision.md"
P256 = "crates/handfest-anchors/src/p256.rs"
FIXTURES = "crates/handfest-anchors/tests/fixtures/p256"
JSON_NUM = "crates/handfest-core/src/json_num.rs"
OFFLINE = {  # rules in each expect block
    "reviewed-files": 42,
    "toolchain": 2,
    "corpora": 4,
    "primitive": 1,
    "adapter-ssh-sk": 2,
    "adapter-webauthn": 2,
    "evidence": 1,
    "mcp-revocation": 1,
    "duplicate-versions": 1,
    "owner-decision": 4,
}
NETWORK = ("fetch", "nist-upstream", "wycheproof-upstream", "upstream-statements", "crate-archives")
REVIEWED = (  # every file of the here-document, each with one rule
    P256,
    "crates/handfest-anchors/src/p256_tests.rs",
    "crates/handfest-anchors/src/ssh_sk_p256.rs",
    "crates/handfest-anchors/src/ssh_sk_p256_tests.rs",
    "crates/handfest-anchors/src/ssh_sk.rs",
    "crates/handfest-anchors/src/webauthn_p256.rs",
    "crates/handfest-anchors/src/webauthn_p256_tests.rs",
    "crates/handfest-anchors/src/webauthn_p256_signer.rs",
    "crates/handfest-anchors/src/webauthn_p256_signer_tests.rs",
    "crates/handfest-anchors/src/fido2.rs",
    "crates/handfest-anchors/tests/webauthn_p256_tests.rs",
    "crates/handfest-anchors/src/lib.rs",
    "crates/handfest-anchors/src/revocation.rs",
    "crates/handfest-anchors/src/error.rs",
    "crates/handfest-anchors/src/lower_hex.rs",
    "crates/handfest-anchors/src/evidence.rs",
    "crates/handfest-core/src/base64.rs",
    "crates/handfest-core/src/exact_json.rs",
    JSON_NUM,
    "crates/handfest-core/src/envelope.rs",
    "crates/handfest-core/src/lib.rs",
    "crates/handfest-core/src/gate.rs",
    "crates/handfest-core/src/gate/evaluation.rs",
    "crates/handfest-core/src/gate_errors.rs",
    "crates/handfest-core/src/revocation.rs",
    "crates/handfest-core/src/evidence.rs",
    "crates/handfest-core/src/evidence/properties.rs",
    "crates/handfest-anchors/tests/p256_conformance.rs",
    "crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp",
    "crates/handfest-anchors/tests/fixtures/p256/ecdsa_secp256r1_sha256_p1363_test.json",
    "crates/handfest-anchors/tests/fixtures/p256/LICENSE.wycheproof",
    "crates/handfest-anchors/tests/fixtures/p256/manifest.json",
    "crates/handfest-anchors/tests/fixtures/p256/.gitattributes",
    "crates/handfest-mcp/tests/p256_revocation_conformance.rs",
    "crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json",
    "Cargo.toml",
    "Cargo.lock",
    "crates/handfest-anchors/Cargo.toml",
    "crates/handfest-core/Cargo.toml",
    "crates/handfest-mcp/Cargo.toml",
    "deny.toml",
    "rust-toolchain.toml",
)
UMASK = os.umask(0o077)
os.umask(UMASK)
sys.dont_write_bytecode = True
PARSE = runpy.run_path(str(RUNNER))["parse"]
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


def run(repo, umask=UMASK, stdin="", **extra):
    return subprocess.run(
        [sys.executable, str(RUNNER), "--repo", str(repo)], text=True, capture_output=True,
        env={**os.environ, **extra}, umask=umask, input=stdin,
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
                         f"{len(lines) - passed - failed} revision={revision} umask={UMASK:04o}")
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

    def test_missing_bash_is_not_a_pass(self):
        tools = self.scratch / "tools"
        tools.mkdir()
        (tools / "git").symlink_to(shutil.which("git"))
        self.check(command("block", "echo ready", "1 ready", tools="cat"), 2,
                   ["NOT-VERIFIED block: tool 'bash' not available"], PATH=str(tools))

    def test_clone_shares_no_file_with_the_repository(self):
        script = "stat --format='links %h' .git/objects/??/* | sort --unique"
        self.check(command("links", script, "1 links 1", "1 links"), 0, ["PASS links"])

    def test_commands_cannot_read_the_callers_input(self):
        commit(self.repo, {PACKET: command("input", "read -r line || echo empty", "1 empty")})
        done = run(self.repo, stdin="from the caller\n")
        self.assertEqual(done.stdout.splitlines()[0], "PASS input", done.stderr)

    def test_output_that_is_not_utf8_is_still_compared(self):
        self.check(command("bytes", "printf '\\377\\n'; echo ready", "1 ready"), 0, ["PASS bytes"])

    def test_commands_see_only_the_contract_environment(self):
        names = ("LC_ALL", "CARGO_NET_OFFLINE", "CARGO_TERM_COLOR", "RUSTUP_AUTO_INSTALL",
                 "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "HF106_CANARY", "CARGO_HOME", "HOME",
                 "RUSTUP_HOME")
        script = "\n".join(f'echo "{name}=${{{name}-absent}}"' for name in names)
        script += '\ncase "$CARGO_TARGET_DIR" in "$TMPDIR"/*) echo private target;; esac'
        self.check(command("env", script, "1 LC_ALL=C", "1 CARGO_NET_OFFLINE=true",
                           "1 CARGO_TERM_COLOR=never", "1 RUSTUP_AUTO_INSTALL=0",
                           "1 GIT_CONFIG_NOSYSTEM=1", "1 GIT_CONFIG_GLOBAL=/dev/null",
                           "1 HF106_CANARY=absent", "1 CARGO_HOME=/hf106/cargo", "1 HOME=/hf106/home",
                           "1 RUSTUP_HOME=/hf106/rustup", "1 private target"),
                   0, ["PASS env"], HF106_CANARY="leaked", CARGO_HOME="/hf106/cargo",
                   HOME="/hf106/home", RUSTUP_HOME="/hf106/rustup",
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

    def refuse_link(self, link, target, home):
        """Commit one link beside a packet in home that passes unless the link is refused."""
        marker = self.scratch / "marker"
        home.mkdir(parents=True)
        packet = command("read", f"touch '{marker}'; cat a.txt", "1 ready")
        (home / Path(PACKET).name).write_text(packet, encoding="utf-8")
        for file in {self.scratch / "a.txt", self.repo / "a.txt"} - {self.repo / link}:
            file.write_text("ready\n", encoding="utf-8")
        (self.repo / link).parent.mkdir(exist_ok=True)
        (self.repo / link).symlink_to(target)
        commit(self.repo, {})
        self.refuse(f"{link} is a committed symbolic link")
        self.assertFalse(marker.exists())

    def test_packet_directory_linked_outside_the_repository(self):
        outside = self.scratch / "reference"
        self.refuse_link("docs/reference", outside, outside)

    def test_directory_above_the_packet_directory_linked_outside(self):
        outside = self.scratch / "docs"
        self.refuse_link("docs", outside, outside / "reference")

    def test_packet_directory_linked_inside_the_repository(self):
        self.refuse_link("docs/reference", "../other", self.repo / "other")

    def test_linked_file_that_a_block_reads(self):
        self.refuse_link("a.txt", self.scratch / "a.txt", self.repo / "docs/reference")

    def test_repository_must_have_committed_content(self):
        self.refuse("cannot clone committed content")
        self.repo = self.scratch
        self.refuse("cannot clone committed content")

    def test_missing_git_is_refused(self):
        commit(self.repo, {PACKET: GOOD})
        done = run(self.repo, PATH=str(self.scratch))
        self.assertEqual((done.stdout, done.returncode), ("REFUSED: tool 'git' not available\n", 1),
                         done.stderr)

    def test_unknown_argument_is_refused(self):
        done = subprocess.run([sys.executable, str(RUNNER), "--skip"], text=True, capture_output=True)
        self.assertEqual((done.stdout, done.returncode),
                         ("REFUSED: unrecognized arguments: --skip\n", 1))


def difference(kind, actual, expected):
    """Name every item that is missing, repeated or not expected."""
    actual, expected = Counter(list(actual)), Counter(list(expected))
    return [f"missing {kind} {item}" for item in sorted((expected - actual).elements())] + [
        f"unexpected {kind} {item}" for item in sorted((actual - expected).elements())]


def inventory(text):
    """Compare a packet with the blocks, rule counts and reviewed files listed above."""
    commands = PARSE(text)
    problems = difference("offline block", [c.name for c in commands if not c.network], OFFLINE)
    problems += difference("network block", [c.name for c in commands if c.network], NETWORK)
    for command in commands:
        wanted = OFFLINE.get(command.name)
        if wanted is not None and len(command.rules) != wanted:
            problems.append(f"{command.name} has {len(command.rules)} rule(s), expected {wanted}")
        if command.name == "reviewed-files":
            listed = re.findall(r"^[0-9a-f]{64}  (.+)$", command.script, re.MULTILINE)
            problems += difference("reviewed file", listed, REVIEWED)
    return problems


class PacketInventory(unittest.TestCase):
    def test_real_packet_holds_every_block_rule_and_reviewed_file(self):
        self.assertEqual(inventory((ROOT / PACKET).read_text(encoding="utf-8")), [])

    def test_network_checks_stop_at_a_mismatch_under_plain_bash(self):
        """Feed wrong downloads to each block, as a reviewer without the runner would see them."""
        commands = {c.name: c for c in PARSE((ROOT / PACKET).read_text(encoding="utf-8"))}
        with tempfile.TemporaryDirectory() as scratch:
            curl = Path(scratch) / "curl"
            curl.write_text('#!/bin/bash\nwhile [ "$1" != --output ]; do shift; done\n'
                            'case "$2" in\n'
                            f"*/license) cp '{ROOT / FIXTURES / 'LICENSE.wycheproof'}' \"$2\" ;;\n"
                            f"*.zip) cp '{scratch}/wrong.zip' \"$2\" ;;\n"
                            '*) echo wrong > "$2" ;;\nesac\n', encoding="utf-8")
            curl.chmod(0o755)
            with zipfile.ZipFile(Path(scratch) / "wrong.zip", "w") as archive:
                archive.write(ROOT / FIXTURES / "nist-cavp-fips186-4-sigver.rsp",
                              "186-4ecdsatestvectors/SigVer.rsp")
            for name in NETWORK[1:]:
                with self.subTest(name=name):
                    done = subprocess.run(
                        ["bash", "-c", commands[name].script], cwd=ROOT, text=True, capture_output=True,
                        env={"PATH": f"{scratch}:{os.environ['PATH']}", "TMPDIR": scratch})
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertRegex(done.stdout, "FAILED|differ")


def real_block(name):
    """Return one command of the real packet with its rules, as packet text."""
    block = next(c for c in PARSE((ROOT / PACKET).read_text(encoding="utf-8")) if c.name == name)
    return command(name, block.script, *(f"{count} {prefix}" for count, prefix in block.rules),
                   tools=",".join(block.tools))


class OwnerDecision(Scratch):
    """Run the packet's own block over copies of the decision record."""

    def test_recorded_decision_passes(self):
        self.check(real_block("owner-decision"), 0, ["PASS owner-decision"],
                   {RECORD: (ROOT / RECORD).read_text(encoding="utf-8")})

    def test_damaged_decision_is_named(self):
        record = (ROOT / RECORD).read_text(encoding="utf-8")
        made = ("Owner decision for v0.1: **keep the current verifier**, made on 2026-12-23 "
                "by the project owner.\n")
        limits = ("The decision is for one release, v0.1. It closes no gap, accepts no library "
                  "and is no evidence that the verifier is correct.\n")
        for name, old, new in (
            ("removed decision", made, ""),
            ("not made", made, "Owner decision: **not made**\n"),
            ("other choice", "**keep the current verifier**, made", "**adopt p256**, made"),
            ("other date", "made on 2026-12-23 by", "made on 2026-12-22 by"),
            ("other scope", "Owner decision for v0.1:", "Owner decision for v1.0:"),
            ("other text", "> Keep Handfest's own P-256 verifier for v0.1. Do not describe it as "
             "independently reviewed.", "> Keep Handfest's own P-256 verifier for v0.1."),
            ("text continued", "before the choice is treated as final.\n",
             "before the choice is treated as final. It is safe.\n"),
            ("removed limits", limits, ""),
            ("wider limits", "for one release, v0.1. It", "for every release. It"),
            ("second decision", limits, limits + "\nOwner decision: **not made**\n"),
        ):
            with self.subTest(name=name):
                self.assertEqual(record.count(old), 1, old)
                self.check(real_block("owner-decision"), 1, ["FAIL owner-decision: exit status 1"],
                           {RECORD: record.replace(old, new)})


class ReviewedFiles(Scratch):
    """Run the packet's own block over copies of the reviewed files."""

    def setUp(self):
        super().setUp()
        for name in REVIEWED:
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.repo / name)

    def test_dropped_digest_line_is_named(self):
        packet = real_block("reviewed-files")
        self.check(packet, 0, ["PASS reviewed-files"])
        for name in REVIEWED:
            with self.subTest(name=name):
                line = re.search(rf"^[0-9a-f]{{64}}  {re.escape(name)}\n", packet, re.MULTILINE)[0]
                self.check(packet.replace(line, ""), 1, [
                    f"FAIL reviewed-files: expected 1 line(s) starting '{name}: OK', found 0"])

    def test_every_altered_file_is_named(self):
        for name in REVIEWED:
            with self.subTest(name=name):
                content = (self.repo / name).read_bytes()
                (self.repo / name).write_bytes(content + b"\n")
                done = self.check(real_block("reviewed-files"), 1, ["FAIL reviewed-files: exit status 1"])
                self.assertEqual([line for line in done.stderr.splitlines() if line.endswith(": FAILED")],
                                 [f"{name}: FAILED"])
                (self.repo / name).write_bytes(content)


class PacketControls(unittest.TestCase):
    """Damage committed content in a disposable clone. Full runs need the populated Cargo cache."""

    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.repo = Path(scratch.name) / "clone"
        git(ROOT, "clone", "--quiet", "--no-hardlinks", str(ROOT), str(cls.repo))
        cls.base = git(cls.repo, "rev-parse", "HEAD")
        cls.packet = (cls.repo / PACKET).read_text(encoding="utf-8")

    def setUp(self):
        self.addCleanup(git, self.repo, "reset", "--quiet", "--hard", self.base)

    def edit(self, *changes):
        """Commit the packet with each old text, present exactly once, replaced."""
        text = self.packet
        for old, new in changes:
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        commit(self.repo, {PACKET: text})

    def full_run(self, failing=None, reason=None):
        """Require one named failure, or none, with every other block passing."""
        done = run(self.repo)
        lines = [f"FAIL {name}: {reason}" if name == failing else f"PASS {name}" for name in OFFLINE]
        self.assertEqual(sorted(done.stdout.splitlines()[:-1]), sorted(
            lines + [f"NOT-VERIFIED {name}: needs network" for name in NETWORK]), done.stderr)
        failed = int(failing is not None)
        self.assertIn(f"SUMMARY passed={10 - failed} failed={failed} not_verified=5 ", done.stdout)
        self.assertEqual(done.returncode, failed)
        return done

    def test_failing_command_is_named(self):
        script = next(c.script for c in PARSE(self.packet) if c.name == "primitive")
        self.edit((script, "false"))
        self.full_run("primitive", "exit status 1")

    def test_altered_reviewed_file_is_named(self):
        for name in (P256, JSON_NUM):
            with self.subTest(name=name):
                source = (self.repo / name).read_text(encoding="utf-8")
                commit(self.repo, {name: source + "// altered\n"})
                done = self.full_run("reviewed-files", "exit status 1")
                self.assertEqual([line for line in done.stderr.splitlines() if line.endswith(": FAILED")],
                                 [f"{name}: FAILED"])
                git(self.repo, "reset", "--quiet", "--hard", self.base)

    def test_wrong_expected_count_is_named(self):
        self.edit(('"accepted":3,', '"accepted":4,'))
        wrong = ('HF105 {"check":"p256_conformance_nist_sigver","counts":{"accepted":4,'
                 '"declared":15,"executed":15,"refused":12,"unsupported":0}}')
        self.full_run("corpora", f"expected 1 line(s) starting '{wrong}', found 0")

    def test_changed_inventory_is_named(self):
        start = self.packet.index("```sh packet:corpora ")
        end = self.packet.index("```\n", self.packet.index("```expect:corpora\n")) + len("```\n")
        blocks = self.packet[start:end]
        prose = re.sub("(?m)^```(sh packet|expect):corpora.*$", "```text", blocks)
        rule = "1 test result: ok. 28 passed; 0 failed; 0 ignored;\n"
        digest = re.search(rf"^[0-9a-f]{{64}}  {re.escape(P256)}\n", self.packet, re.MULTILINE)[0]
        number = re.search(rf"^[0-9a-f]{{64}}  {re.escape(JSON_NUM)}\n", self.packet, re.MULTILINE)[0]
        fetch = "```sh packet:fetch tools:cargo network\ncargo fetch --locked\n```\n"
        for changes, problems in (
            ([(blocks, "")], ["missing offline block corpora"]),
            ([(blocks, prose)], ["missing offline block corpora"]),
            ([(rule, "")], ["corpora has 3 rule(s), expected 4"]),
            ([(digest, ""), (f"1 {P256}: OK\n", "")],
             ["reviewed-files has 41 rule(s), expected 42", f"missing reviewed file {P256}"]),
            ([(digest, digest.replace("p256.rs", "p256_tests.rs"))],
             [f"missing reviewed file {P256}", f"unexpected reviewed file {REVIEWED[1]}"]),
            ([(number, "")], [f"missing reviewed file {JSON_NUM}"]),
            ([(fetch, "")], ["missing network block fetch"]),
            ([(fetch, fetch.replace("packet:fetch", "packet:other"))],
             ["missing network block fetch", "unexpected network block other"]),
        ):
            with self.subTest(problems=problems):
                self.edit(*changes)
                self.assertEqual(inventory((self.repo / PACKET).read_text(encoding="utf-8")), problems)
                git(self.repo, "reset", "--quiet", "--hard", self.base)

    def test_restored_clone_passes(self):
        self.edit(('"accepted":3,', '"accepted":4,'))
        git(self.repo, "reset", "--quiet", "--hard", self.base)
        self.assertEqual(inventory((self.repo / PACKET).read_text(encoding="utf-8")), [])
        self.assertIn(f"revision={self.base} ", self.full_run().stdout)


if __name__ == "__main__":
    unittest.main()

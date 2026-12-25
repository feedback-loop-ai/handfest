#!/usr/bin/env python3
"""Run the release workflow's own step scripts on synthetic inputs in disposable directories.

No network, no real key, no tag on this checkout. A part that needs a missing tool prints NOT RUN.
"""

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
import workflow  # noqa: E402

FLOW = ROOT / ".github/workflows/release.yml"
PROGRAMS = ("handfest", "handfest-approver", "handfest-mcp", "handfest-exec", "handfest-http")
LICENCES = ("LICENSE-MIT", "LICENSE-APACHE")
KEY, PASSPHRASE = "HANDFEST_APT_SIGNING_KEY", "HANDFEST_APT_SIGNING_KEY_PASSPHRASE"
ARCHIVE = "handfest-linux-x86_64.tar.gz"
NOTICE = "::notice::HANDFEST_APT_SIGNING_KEY is not set"
OLD_TAR = ('tar -C "$STAGE_DIR" -czf "dist/${ARCHIVE}" handfest handfest-approver handfest-mcp '
           "handfest-exec handfest-http LICENSE-MIT LICENSE-APACHE\n")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Steps(unittest.TestCase):
    """A disposable repository in which one step of the workflow runs."""

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.work / "repo"
        self.bin = self.work / "bin"
        self.bin.mkdir()
        self.home = self.work / "home"
        self.home.mkdir()
        self.output = self.work / "output"
        self.repo.mkdir()
        for name in ("Cargo.toml", *LICENCES):
            shutil.copy2(ROOT / name, self.repo / name)
        for name in ("packaging", "docs/releases"):
            if (ROOT / name).is_dir():
                shutil.copytree(ROOT / name, self.repo / name)
        for command in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "synthetic"]):
            self.call(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *command])

    def call(self, command, **variables):
        """Run a command in the repository with a small, fixed environment."""
        environment = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.home), "LC_ALL": "C",
                       "TMPDIR": tempfile.gettempdir(), "GIT_CONFIG_GLOBAL": "/dev/null",
                       "GIT_CONFIG_NOSYSTEM": "1", "GITHUB_OUTPUT": str(self.output)}
        return subprocess.run(command, cwd=self.repo, env=environment | variables, text=True, check=False,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)

    def run_step(self, job, name, script=None, **variables):
        self.output.unlink(missing_ok=True)
        text = script or workflow.script(FLOW, job, name)
        return self.call(["bash", "-e", "-c", text], **variables)

    def outputs(self):
        return self.output.read_text() if self.output.exists() else ""

    def stub(self, name, text):
        (self.bin / name).write_text("#!/usr/bin/env bash\n" + text)
        (self.bin / name).chmod(0o755)


class Gate(Steps):
    def gate(self, tag):
        return self.run_step("verify", "Verify tag matches Cargo.toml workspace version", TAG_NAME=tag)

    def test_accepted_and_refused_tags(self):
        manifest = self.repo / "Cargo.toml"
        held, version = re.search(r'^version = "(([0-9.]+)[^"]*)"', manifest.read_text(), re.M).groups()
        manifest.write_text(manifest.read_text().replace(f'version = "{held}"', f'version = "{version}"', 1))
        run = self.gate(f"v{version}")
        self.assertEqual((run.returncode, self.outputs()), (0, "is_stable=true\n"), run.stdout)
        print(f"accepted tag v{version}: is_stable=true")
        for tag in (version, "v0.1", f"v{version}+build", f"v{version}-", "v9.9.9", f"v{version}-rc.1", f"vv{version}"):
            with self.subTest(tag=tag):
                run = self.gate(tag)
                self.assertEqual((run.returncode, self.outputs()), (1, ""), run.stdout)
                self.assertIn("ERROR:", run.stdout)
                print(f"refused tag {tag}: {run.stdout.strip()}")
        manifest.write_text(manifest.read_text().replace(f'version = "{version}"', f'version = "{version}-rc.1"', 1))
        run = self.gate(f"v{version}-rc.1")
        self.assertEqual((run.returncode, self.outputs()), (0, "is_stable=false\n"), run.stdout)
        print(f"accepted tag v{version}-rc.1 for a pre-release version: is_stable=false")

    def test_jobs_that_run_for_each_tag(self):
        jobs = workflow.jobs(FLOW)
        for tag, stable, present, expected in (
            ("v0.1.0", "true", "false", {"signing-key", "tap"}),
            ("v0.1.0", "true", "true", {"signing-key", "pages", "tap"}),
            ("v0.1.0-rc.1", "false", None, set()),
        ):
            values = {"verify.is_stable": stable, "signing-key.present": present}
            started = {name for name in ("signing-key", "pages", "tap")
                       if workflow.runs(jobs[name]["if"], tag, values)}
            self.assertEqual(started, expected, (tag, present))
        self.assertEqual(jobs["pages"]["needs"], ["verify", "publish", "signing-key"])
        self.assertNotIn("environment", jobs["signing-key"])


class Archives(Steps):
    def setUp(self):
        super().setUp()
        self.release = self.repo / "target/x86_64-unknown-linux-gnu/release"
        self.release.mkdir(parents=True)
        for name in PROGRAMS:
            (self.release / name).write_text(f'#!/bin/sh\necho "synthetic {name}"\n')
            (self.release / name).chmod(0o755)

    def build(self, script=None):
        run = self.run_step("build", "Package release tarball and SHA-256", script,
                            TARGET="x86_64-unknown-linux-gnu", PLATFORM="linux-x86_64")
        self.assertEqual(run.returncode, 0, run.stdout)
        return sha256(self.repo / "dist" / ARCHIVE)

    def twice(self, script=None):
        first = self.build(script)
        time.sleep(1.1)
        for number, name in enumerate((*PROGRAMS, *LICENCES)):
            path = (self.release if name in PROGRAMS else self.repo) / name
            os.utime(path, (1_000_000_000 + number,) * 2)
        for name in LICENCES:
            (self.repo / name).chmod(0o600)
        return first, self.build(script)

    def test_two_builds_are_equal(self):
        first, second = self.twice()
        self.assertEqual(first, second)
        print(f"two archives at different times: {first} {second}")
        line = (self.repo / "dist" / f"{ARCHIVE}.sha256").read_text()
        self.assertEqual(line, f"{second}  {ARCHIVE}\n")
        epoch = int(self.call(["git", "log", "-1", "--format=%ct"]).stdout)
        with tarfile.open(self.repo / "dist" / ARCHIVE) as archive:
            held = [(m.name, m.mode, m.uid, m.gid, m.uname, m.gname, m.mtime, m.isreg()) for m in archive]
        self.assertEqual(held, [(name, 0o755 if name in PROGRAMS else 0o644, 0, 0, "", "", epoch, True)
                                for name in (*PROGRAMS, *LICENCES)])

    def test_the_former_tar_line_gives_other_bytes(self):
        text = workflow.script(FLOW, "build", "Package release tarball and SHA-256")
        former, count = re.subn(r"python3 packaging/make-archive\.py .*\\\n.*\n", lambda _: OLD_TAR, text)
        self.assertEqual(count, 1)
        self.assertNotEqual(*self.twice(former))

    def test_installer_reads_the_archive(self):
        self.build()
        dist = self.repo / "dist"
        run = self.call(["bash", "packaging/install-release.sh", "--tarball", str(dist / ARCHIVE),
                         "--sums", str(dist / f"{ARCHIVE}.sha256"), "--bin-dir", str(self.work / "installed"),
                         "--handfest-home", str(self.work / "handfest")])
        self.assertEqual(run.returncode, 0, run.stdout)
        for name in PROGRAMS:
            self.assertEqual(sha256(self.work / "installed" / name), sha256(self.release / name))

    def test_writer_refusals_leave_no_file(self):
        stage, out = self.work / "stage", self.work / "out.tar.gz"

        def fill():
            shutil.rmtree(stage, ignore_errors=True)
            stage.mkdir()
            for name in (*PROGRAMS, *LICENCES):
                (stage / name).write_text(name)

        def missing():
            (stage / "handfest-exec").unlink()

        def extra():
            (stage / "other").write_text("")

        def link():
            missing()
            (stage / "handfest-exec").symlink_to("handfest")

        def folder():
            missing()
            (stage / "handfest-exec").mkdir()

        for change, mtime in ((missing, "1"), (extra, "1"), (link, "1"), (folder, "1"),
                              (fill, ""), (fill, "-1"), (fill, "1.5"), (fill, "now")):
            with self.subTest(change=change.__name__, mtime=mtime):
                fill()
                change()
                out.write_text("stale")
                before = {p.name for p in self.work.iterdir()} - {out.name}
                run = self.call(["python3", "packaging/make-archive.py", "--stage", str(stage), "--out",
                                 str(out), f"--mtime={mtime}"])
                self.assertEqual(run.returncode, 1, run.stdout)
                self.assertIn("no archive written", run.stdout)
                self.assertEqual({p.name for p in self.work.iterdir()}, before)


class Packager(Steps):
    """The packages step with a stand-in for the download. Its `nfpm` leaves a mark when it runs."""

    NAME = "Build .deb and .rpm via pinned nfpm (same compiled binaries)"
    SUMS = "packaging/nfpm-checksums.txt"

    def setUp(self):
        super().setUp()
        self.version = (ROOT / "packaging/nfpm-version.txt").read_text().strip()
        self.archive = f"nfpm_{self.version}_Linux_x86_64.tar.gz"
        self.served = self.work / "served"
        self.served.mkdir()
        (self.repo / "dist").mkdir()
        tool = self.work / "nfpm"
        tool.write_text(f'#!/usr/bin/env bash\ntouch "{self.work}/ran"\nprintf %s "$SOURCE_DATE_EPOCH" > "${{@: -1}}"\n')
        with tarfile.open(self.served / self.archive, "w:gz") as archive:
            archive.add(tool, "nfpm")
        self.digest = sha256(self.served / self.archive)
        (self.served / "checksums.txt").write_text(f"{self.digest}  {self.archive}\n")
        self.stub("curl", f'printf "%s\\n" "$2" >> "{self.work}/asked"\ncp "{self.served}/${{2##*/}}" "$4"\n')

    def package(self):
        run = self.run_step("build", self.NAME, TARGET="x86_64-unknown-linux-gnu", PKG_ARCH="amd64",
                            RPM_ARCH="x86_64", NFPM_ARCH="x86_64", TAG_NAME="v0.1.0")
        return run, (self.work / "ran").exists()

    def test_a_replaced_download_with_its_own_list_never_runs(self):
        run, ran = self.package()
        self.assertEqual((run.returncode != 0, ran), (True, False), run.stdout)
        self.assertIn(f"{self.archive}: FAILED", run.stdout)
        self.assertEqual(list((self.repo / "dist").iterdir()), [])
        print("a replaced nfpm with a matching upstream list is refused before it runs")

    def test_only_a_digest_of_this_repository_admits_the_download(self):
        sums = self.repo / self.SUMS
        for text in ("", f"{self.digest}  nfpm_0.0.1_Linux_x86_64.tar.gz\n"):
            with self.subTest(text=text):
                sums.write_text(text)
                run, ran = self.package()
                self.assertEqual((run.returncode != 0, ran), (True, False), run.stdout)
        sums.write_text(f"{self.digest}  {self.archive}\n")
        run, ran = self.package()
        self.assertEqual((run.returncode, ran), (0, True), run.stdout)
        time = self.call(["git", "log", "-1", "--format=%ct"]).stdout.strip()
        packages = [path for path in (self.repo / "dist").iterdir() if path.suffix != ".sha256"]
        self.assertEqual([path.read_text() for path in packages], [time] * 2)
        asked = (self.work / "asked").read_text().split()
        self.assertEqual({url.rsplit("/", 1)[1] for url in asked}, {self.archive})

    def test_each_linux_build_has_one_recorded_digest(self):
        arches = re.findall(r'nfpm_arch: (\w+)', FLOW.read_text())
        names = re.findall(r"^[0-9a-f]{64}  (\S+)$", (ROOT / self.SUMS).read_text(), re.M)
        self.assertEqual(len((ROOT / self.SUMS).read_text().splitlines()), len(names))
        self.assertEqual(sorted(names), sorted(f"nfpm_{self.version}_Linux_{arch}.tar.gz" for arch in arches))
        self.assertEqual(len(names), 2)


class Publish(Steps):
    def setUp(self):
        super().setUp()
        (self.repo / "dist").mkdir()

    def sums(self):
        return self.run_step("publish", "Aggregate deterministic SHA256SUMS")

    def test_checksums_are_aggregated_and_checked(self):
        self.assertIn("no .sha256 files found", self.sums().stdout)
        dist = self.repo / "dist"
        for name in ("b.tar.gz", "a.deb"):
            (dist / name).write_text(name)
            (dist / f"{name}.sha256").write_text(f"{sha256(dist / name)}  {name}\n")
        run = self.sums()
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertEqual((dist / "SHA256SUMS").read_text(),
                         f"{sha256(dist / 'a.deb')}  a.deb\n{sha256(dist / 'b.tar.gz')}  b.tar.gz\n")
        (dist / "a.deb").write_text("changed")
        self.assertNotEqual(self.sums().returncode, 0)

    def create(self, tag):
        self.stub("gh", f'printf "%s\\n" "$@" > "{self.work}/gh.args"\n')
        (self.repo / "dist/SHA256SUMS").write_text("")
        run = self.run_step("publish", "Create GitHub Release", TAG_NAME=tag, GITHUB_REF_NAME=tag,
                            GITHUB_REPOSITORY="example/handfest", GH_TOKEN="synthetic")
        self.assertEqual(run.returncode, 0, run.stdout)
        return (self.work / "gh.args").read_text().splitlines()

    def test_release_takes_the_notes_of_its_own_tag(self):
        common = ["--repo", "example/handfest", "--verify-tag", "--title"]
        notes = "docs/releases/v0.1.0.md"
        self.assertEqual((self.repo / notes).read_bytes(), (ROOT / notes).read_bytes())
        for tag in ("v0.1.1", "v0.1.0-rc.1"):
            (self.repo / f"docs/releases/{tag}.md").unlink(missing_ok=True)
        for tag, flags in (("v0.1.0", ["--notes-file", notes]), ("v0.1.1", ["--generate-notes"]),
                           ("v0.1.0-rc.1", ["--prerelease", "--generate-notes"])):
            with self.subTest(tag=tag):
                self.assertEqual(self.create(tag), ["release", "create", tag, "dist/SHA256SUMS", *common,
                                                    f"Handfest {tag}", *flags])

    def test_checkout_comes_first_and_no_repository_code_runs(self):
        steps = workflow.jobs(FLOW)["publish"]["steps"]
        self.assertTrue(steps[0]["uses"].startswith("actions/checkout@"))
        self.assertIs(steps[0]["with"]["persist-credentials"], False)
        self.assertTrue(steps[1]["uses"].startswith("actions/download-artifact@"))
        for entry in steps:
            self.assertNotRegex(entry.get("run", ""), r"\./|python3|bash |scripts/|packaging/")


class SigningKey(Steps):
    def report(self, **variables):
        run = self.run_step("signing-key", "Report whether the signing key is present", **variables)
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertFalse((self.repo / "site").exists())
        return self.outputs(), run.stdout

    def test_absent_key_gives_a_notice(self):
        for variables in ({}, {KEY: ""}, {PASSPHRASE: "synthetic"}):
            with self.subTest(variables=variables):
                output, text = self.report(**variables)
                self.assertEqual(output, "present=false\n")
                self.assertEqual(len(text.splitlines()), 1, text)
                self.assertIn(NOTICE, text)
                self.assertIn(".deb and .rpm files come from no signed repository", text)
        print(text.strip())

    def test_present_key_is_reported_and_not_shown(self):
        self.assertEqual(self.report(**{KEY: "synthetic-key-text"}), ("present=true\n", ""))


class Pages(Steps):
    def setUp(self):
        for tool in ("gpg", "dpkg-deb", "dpkg-scanpackages"):
            if not shutil.which(tool):
                print(f"NOT RUN: the pages build step needs {tool}")
                self.skipTest(f"{tool} is missing")
        super().setUp()
        control = self.work / "package/DEBIAN"
        control.mkdir(parents=True)
        control.chmod(0o755)
        (control / "control").write_text(
            "Package: handfest\nVersion: 0.1.0-1\nArchitecture: amd64\nSection: utils\nPriority: optional\n"
            "Maintainer: Test <test@example.invalid>\nDescription: synthetic\n")
        dist = self.repo / "dist"
        dist.mkdir()
        run = self.call(["dpkg-deb", "--root-owner-group", "--build", str(control.parent),
                         str(dist / "handfest_0.1.0_amd64.deb")])
        self.assertEqual(run.returncode, 0, run.stdout)
        (dist / "handfest-0.1.0-1.x86_64.rpm").write_text("synthetic rpm")
        print("STAND-IN: a stub writes the RPM metadata of the synthetic package")
        self.stub("createrepo_c", 'mkdir -p "$3/repodata"\nprintf "<repomd/>\\n" > "$3/repodata/repomd.xml"\n')

    def gpg(self, *arguments):
        home = self.work / "gnupg"
        home.mkdir(mode=0o700, exist_ok=True)
        return self.call(["gpg", "--homedir", str(home), "--batch", *arguments])

    def key(self, passphrase):
        """Make a disposable signing key and return its armored private part."""
        self.addCleanup(self.call, ["gpgconf", "--homedir", str(self.work / "gnupg"), "--kill", "all"])
        loopback = ("--pinentry-mode", "loopback", "--passphrase", passphrase)
        run = self.gpg(*loopback, "--quick-generate-key", "Synthetic <t@example.invalid>", "ed25519", "sign", "1d")
        self.assertEqual(run.returncode, 0, run.stdout)
        path = self.work / "key.asc"
        run = self.gpg(*loopback, "--armor", "--output", str(path), "--export-secret-keys")
        self.assertEqual(run.returncode, 0, run.stdout)
        return path.read_text()

    def build(self, **variables):
        return self.run_step("pages", "Build signed APT and DNF repositories", **variables)

    def test_unusable_keys_leave_nothing_to_deploy(self):
        good = self.key("right")
        for name, variables, message in (
            ("unset", {}, "refusing to publish unsigned repositories"),
            ("empty", {KEY: ""}, "refusing to publish unsigned repositories"),
            ("unimportable", {KEY: "not a key"}, "no valid OpenPGP data"),
            ("cannot sign", {KEY: good, PASSPHRASE: "wrong"}, "signing failed"),
        ):
            with self.subTest(name=name):
                shutil.rmtree(self.repo / "site", ignore_errors=True)
                run = self.build(**variables)
                self.assertNotEqual(run.returncode, 0, run.stdout)
                self.assertIn(message, run.stdout)
                self.assertFalse((self.repo / "site/index.html").exists())
                self.assertFalse((self.repo / "site/rpm").exists())
                print(f"key {name}: step failed with exit {run.returncode}")

    def test_working_key_signs_both_repositories(self):
        run = self.build(**{KEY: self.key("right"), PASSPHRASE: "right"})
        self.assertEqual(run.returncode, 0, run.stdout)
        site = self.repo / "site"
        for signature, signed in (("apt/dists/stable/Release.gpg", "apt/dists/stable/Release"),
                                  ("rpm/repodata/repomd.xml.asc", "rpm/repodata/repomd.xml")):
            check = self.gpg("--verify", str(site / signature), str(site / signed))
            self.assertEqual(check.returncode, 0, check.stdout)
        self.assertEqual((site / "index.html").read_bytes(), (ROOT / "packaging/pages/index.html").read_bytes())
        print("a working synthetic key signs the APT and DNF trees")


class Tap(Steps):
    def test_absent_token_warns_and_opens_nothing(self):
        script = self.repo / "packaging/open-channel-pr.sh"
        script.write_text(f'#!/bin/sh\ntouch "{self.work}/opened"\n')
        name = "Open Homebrew tap PR (when HANDFEST_TAP_TOKEN is configured)"
        for token, opened in (("", False), ("synthetic", True)):
            run = self.run_step("tap", name, TAG_NAME="v0.1.0", HANDFEST_TAP_TOKEN=token)
            self.assertEqual(run.returncode, 0, run.stdout)
            self.assertEqual("::warning::HANDFEST_TAP_TOKEN is not configured" in run.stdout, not opened)
            self.assertEqual((self.work / "opened").exists(), opened)


if __name__ == "__main__":
    unittest.main()

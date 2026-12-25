"""The unsigned Debian and RPM package check of the release matrix, for amd64 alone.

It builds from the programs of the first release build, compares two builds with and without a fixed
source date, checks the contents and builds local unsigned indexes in a temporary directory. It
downloads and installs nothing, and no index leaves that directory.
"""

import gzip
import hashlib
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ElementTree

matrix = sys.modules.get("release-matrix") or sys.modules["__main__"]
Result = matrix.Result
ITEM = "repro-packages"
PROGRAMS = ("handfest", "handfest-approver", "handfest-mcp", "handfest-exec", "handfest-http")
DOCUMENTS = {"plugins/systemd/handfest-approver.service.example": "examples/handfest-approver.service",
             "LICENSE-MIT": "LICENSE-MIT", "LICENSE-APACHE": "LICENSE-APACHE"}
FILES = {f"/usr/bin/{name}": (name, 0o755) for name in PROGRAMS} | {
    f"/usr/share/doc/handfest/{target}": (source, 0o644) for source, target in DOCUMENTS.items()}
SIDES = {"deb": ("dpkg-deb", "dpkg-scanpackages"), "rpm": ("rpm", "rpm2cpio", "cpio", "createrepo_c")}
GLIBC = {"deb": r"libc6 \(>= (\d+)\.(\d+)\)", "rpm": r"^glibc >= (\d+)\.(\d+)$"}
ARCHITECTURE = {"deb": "amd64", "rpm": "x86_64"}
ROOT_OWNER = ("root", "root")
SPACES = {"c": "http://linux.duke.edu/metadata/common", "r": "http://linux.duke.edu/metadata/repo"}


class Broken(Exception):
    """A part ran and did not pass."""


def require(passed, text):
    if not passed:
        raise Broken(text)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def run(context, command, cwd, **variables):
    """Run one packaging command. A failure fails the part."""
    done = context.run(ITEM, command, cwd=cwd, **variables)
    require(done.returncode == 0, f"{command[0]} exit {done.returncode}: {done.stdout.strip()[-200:]}")
    return done.stdout


def missing_tools(context, names):
    return [name for name in names if not shutil.which(name, path=context.env.get("PATH"))]


def build(context, stage, form, target, epoch):
    """Build one package after moving every input's time."""
    time.sleep(1.1)
    for path in stage.rglob("*"):
        if path.is_file():
            path.touch()
    run(context, ["nfpm", "package", "--config", "rendered.yaml", "--packager", form, "--target", str(target)],
        stage, **({"SOURCE_DATE_EPOCH": epoch} if epoch else {}))
    return target.read_bytes()


def deb_contents(context, package, place):
    """Return files (bytes, mode, owner), architecture, version and dependencies of a .deb."""
    plain = place / "data.tar"
    run(context, ["bash", "-c", 'dpkg-deb --fsys-tarfile "$0" > "$1"', str(package), str(plain)], place)
    files = {}
    with tarfile.open(plain) as archive:
        for member in archive:
            if not member.isdir():
                body = archive.extractfile(member).read() if member.isreg() else None
                files["/" + member.name.removeprefix("./").lstrip("/")] = (body, member.mode, (member.uname, member.gname))
    fields = [run(context, ["dpkg-deb", "-f", str(package), name], place).strip()
              for name in ("Architecture", "Version", "Depends")]
    return files, *fields


def rpm_contents(context, package, place):
    """Return files (bytes, mode, owner), architecture, version and dependencies of an .rpm."""
    out = place / "rpm-files"
    out.mkdir()
    run(context, ["bash", "-c", 'rpm2cpio "$0" | cpio -idm --quiet', str(package)], out)
    listed = run(context, ["rpm", "-qp", "--qf", "[%{FILENAMES} %{FILEMODES:octal} %{FILEUSERNAME} %{FILEGROUPNAME}\\n]",
                           str(package)], place)
    files = {}
    for line in listed.splitlines():
        name, mode, user, group = line.rsplit(" ", 3)
        if not stat.S_ISDIR(int(mode, 8)):
            path = out / name.lstrip("/")
            files[name] = (path.read_bytes() if path.is_file() else None, stat.S_IMODE(int(mode, 8)), (user, group))
    query = [run(context, ["rpm", "-qp", "--qf", f"%{{{name}}}", str(package)], place).strip() for name in ("ARCH", "VERSION")]
    return files, *query, run(context, ["rpm", "-qp", "--requires", str(package)], place)


def packaged(form, version):
    """Both formats mark a pre-release with a tilde, so that it sorts before the release. RPM allows no hyphen after it."""
    version = version.replace("-", "~", 1)
    return version.replace("-", "_") if form == "rpm" else version


def check_contents(form, found, stage, version):
    """Require exactly the eight files with their bytes, modes and owner, and the declared platform."""
    files, architecture, held, depends = found
    require(set(files) == set(FILES), f"{form} files differ: {sorted(set(files) ^ set(FILES))}")
    for name, (source, mode) in FILES.items():
        place = stage / "bin" / source if source in PROGRAMS else stage / source
        body, held_mode, owner = files[name]
        require(body == place.read_bytes(), f"{form} {name}: other bytes")
        require(held_mode == mode, f"{form} {name}: mode {held_mode:04o}, expected {mode:04o}")
        require(owner == ROOT_OWNER, f"{form} {name}: owner {'/'.join(owner)}")
    require(architecture == ARCHITECTURE[form], f"{form} architecture {architecture!r}")
    held = held.rsplit("-", 1)[0] if form == "deb" else held  # without the package revision
    require(held == packaged(form, version), f"{form} version {held!r}")
    needed = re.search(GLIBC[form], depends, re.M)
    require(needed and (int(needed[1]), int(needed[2])) >= (2, 39), f"{form} C library dependency: {depends.strip()!r}")


def deb_index(context, package, place, version):
    """Build an unsigned APT index of one package and compare every entry."""
    plain, packed = place / "Packages", place / "Packages.gz"
    run(context, ["bash", "-c", "dpkg-scanpackages --multiversion . > Packages && gzip -nk Packages"], place)
    data = package.read_bytes()
    for body in (plain.read_text(), gzip.decompress(packed.read_bytes()).decode()):
        fields = dict(re.findall(r"^([A-Za-z0-9-]+): (.+)$", body, re.M))
        wanted = {"Filename": f"./{package.name}", "Size": str(len(data)), "Architecture": "amd64", "SHA256": sha256(data)}
        held = {name: fields.get(name) for name in wanted}
        require(held == wanted and fields.get("Version", "").rsplit("-", 1)[0] == packaged("deb", version), f"APT index entry differs: {held}")


def rpm_index(context, package, place, version):
    """Build unsigned RPM metadata of one package and compare the entry and the checksums."""
    run(context, ["createrepo_c", "--checksum", "sha256", "--general-compress-type", "gz", "."], place)
    data = package.read_bytes()
    root = ElementTree.fromstring((place / "repodata/repomd.xml").read_bytes())
    entry = next((node for node in root.findall("r:data", SPACES) if node.get("type") == "primary"), None)
    require(entry is not None, "repomd.xml names no primary metadata")
    packed = (place / entry.find("r:location", SPACES).get("href")).read_bytes()
    plain = gzip.decompress(packed)
    require(entry.find("r:checksum", SPACES).text == sha256(packed), "repomd.xml checksum of the compressed metadata")
    require(entry.find("r:open-checksum", SPACES).text == sha256(plain), "repomd.xml checksum of the plain metadata")
    nodes = ElementTree.fromstring(plain).findall("c:package", SPACES)
    require(len(nodes) == 1, f"primary metadata holds {len(nodes)} packages")
    held = (nodes[0].find("c:location", SPACES).get("href").removeprefix("./"), nodes[0].find("c:size", SPACES).get("package"),
            nodes[0].find("c:arch", SPACES).text, nodes[0].find("c:version", SPACES).get("ver"),
            nodes[0].find("c:checksum", SPACES).text)
    require(held == (package.name, str(len(data)), "x86_64", packaged("rpm", version), sha256(data)), f"RPM index entry differs: {held}")


def part(name, function, passed, failed):
    """Run one part and note how it ended."""
    try:
        function()
        passed.append(name)
    except (Broken, OSError, ValueError, AttributeError, KeyError, tarfile.TarError, ElementTree.ParseError) as error:
        failed.append(f"{name}: {error}")


def prepare(context, programs, stage):
    """Copy the inputs and render the tracked configuration as the build job does."""
    (stage / "bin").mkdir(parents=True)
    for name in PROGRAMS:
        shutil.copy(programs / name, stage / "bin" / name)
    for name in DOCUMENTS:
        (stage / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(context.clone / name, stage / name)
    version = tomllib.loads((context.clone / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    names = "${HANDFEST_PKG_VERSION} ${HANDFEST_PKG_ARCH} ${HANDFEST_PKG_BIN_DIR}"
    run(context, ["bash", "-c", 'envsubst "$0" < "$1" > rendered.yaml', names, str(context.clone / "packaging/nfpm.yaml")],
        stage, HANDFEST_PKG_VERSION=version, HANDFEST_PKG_ARCH="amd64", HANDFEST_PKG_BIN_DIR="bin")
    return version


def check_side(context, form, stage, work, version, notes):
    """Run every part of one package format. Return the passed parts, the failed ones and the missing tools."""
    passed, failed, made = [], [], []
    epoch = context.run(ITEM, ["git", "log", "-1", "--format=%ct"]).stdout.strip()

    def twice(source_date):
        pair = []
        for count in ("first", "second"):
            place = work / f"{form}-{'dated' if source_date else 'undated'}-{count}"
            place.mkdir()
            pair.append(build(context, stage, form, place / f"handfest.{form}", source_date))
            notes.append(f"{form} {'with' if source_date else 'without'} source date, {count}: {sha256(pair[-1])}")
            if source_date:
                made.append(place / f"handfest.{form}")
        return pair[0] == pair[1]

    def undated():
        notes.append(f"{form} without a source date: {'equal' if twice('') else 'two builds differ'}")

    part(f"{form} equal with a source date",
         lambda: require(twice(epoch), "two builds with SOURCE_DATE_EPOCH differ"), passed, failed)
    part(f"{form} built without a source date", undated, passed, failed)
    missing = missing_tools(context, SIDES[form])
    if made and not missing:
        place = work / f"{form}-index"
        place.mkdir()
        package = Path(shutil.copy(made[-1], place))
        contents, index = (deb_contents, deb_index) if form == "deb" else (rpm_contents, rpm_index)
        part(f"{form} contents", lambda: check_contents(form, contents(context, package, work), stage, version), passed, failed)
        part(f"{form} index", lambda: index(context, package, place, version), passed, failed)
    return passed, failed, missing


def repro_packages(context):
    """Build, compare, inspect and index the unsigned packages with the pinned packaging tool."""
    wanted = (context.clone / "packaging/nfpm-version.txt").read_text().strip()
    missing = missing_tools(context, ["nfpm", "envsubst", *SIDES["deb"], *SIDES["rpm"]])
    if {"nfpm", "envsubst"} & set(missing):
        return Result("not run", f"missing tools: {', '.join(missing)}; no part passed")
    held = re.search(r"\d+\.\d+\.\d+", context.run(ITEM, ["nfpm", "--version"]).stdout)
    if not held or held[0] != wanted:
        return Result("not run", f"nfpm {held[0] if held else 'of unknown version'} found, {wanted} wanted; no part passed")
    tool = Path(shutil.which("nfpm", path=context.env.get("PATH")))
    notes = [f"nfpm {wanted} {sha256(tool.read_bytes())}"]
    passed, failed, absent = [], [], []
    with tempfile.TemporaryDirectory(dir=context.work) as temporary:
        stage, work = Path(temporary) / "stage", Path(temporary) / "work"
        work.mkdir()
        try:
            version = prepare(context, matrix.load("release-checks").builds(context)[0], stage)
        except Broken as error:
            return Result("failed", str(error), tuple(notes))
        for form in SIDES:
            for total, some in zip((passed, failed, absent), check_side(context, form, stage, work, version, notes)):
                total.extend(some)
    parts = f"passed parts: {', '.join(passed) or 'none'}"
    if failed:
        return Result("failed", "; ".join(failed), (*notes, parts))
    if absent:
        return Result("not run", f"missing tools: {', '.join(absent)}; {parts}", tuple(notes))
    return Result("passed", "", (*notes, parts))

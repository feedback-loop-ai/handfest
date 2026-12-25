#!/usr/bin/env python3
"""Write the release archive so that equal inputs give equal bytes.

The stage must hold exactly the five programs and the two licence files. Order, owners, modes and
times are fixed, so only the file contents and --mtime (the commit time of the source revision)
decide the result. Any refusal leaves no output file.
"""

import argparse
import gzip
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile


MEMBERS = (
    ("handfest", 0o755), ("handfest-approver", 0o755), ("handfest-mcp", 0o755),
    ("handfest-exec", 0o755), ("handfest-http", 0o755),
    ("LICENSE-MIT", 0o644), ("LICENSE-APACHE", 0o644),
)


def write_archive(stage, stream, mtime):
    """Write every member of the stage in the fixed order."""
    names = {name for name, _ in MEMBERS}
    if extra := sorted(set(os.listdir(stage)) - names):
        raise ValueError(f"the stage holds other files: {', '.join(extra)}")
    with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as packed, \
            tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, mode in MEMBERS:
            status = os.lstat(stage / name)
            if not stat.S_ISREG(status.st_mode):
                raise ValueError(f"{name} is not a regular file")
            member = tarfile.TarInfo(name)
            member.size, member.mode, member.mtime = status.st_size, mode, mtime
            with open(stage / name, "rb") as source:
                archive.addfile(member, source)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stage", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--mtime", required=True)
    args = parser.parse_args()
    temporary = None
    try:
        args.out.unlink(missing_ok=True)
        if not re.fullmatch(r"[0-9]+", args.mtime, re.ASCII):
            raise ValueError(f"--mtime must be a non-negative integer, got {args.mtime!r}")
        with tempfile.NamedTemporaryFile(dir=args.out.parent, delete=False) as stream:
            temporary = Path(stream.name)
            write_archive(args.stage, stream, int(args.mtime))
        temporary.chmod(0o644)
        temporary.replace(args.out)
    except (OSError, ValueError, tarfile.TarError) as error:
        if temporary:
            temporary.unlink(missing_ok=True)
        print(f"ERROR: no archive written: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

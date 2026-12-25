# Contracts: 073-hf-111

## Interface

### Release matrix

`python3 scripts/release-matrix.py [--out DIR] [--tmpdir DIR]... [--only ID]... [--list]`

| Exit | Meaning |
| --- | --- |
| 0 | No item failed. The summary still counts items not run |
| 1 | At least one item failed |
| 2 | Refused before any item: uncommitted or untracked files, an unknown item or a bad argument |

An advisory result names the revision of the advisory database. It runs committed content in a fresh clone with its own build directory and a disposable `HOME`. `CARGO_HOME` and `RUSTUP_HOME` are inherited, Cargo is offline and the git configuration is empty. Each `--tmpdir` repeats the two workspace suites with `TMPDIR` there and names its file system. It never retries.

### Unsigned package check

The matrix item `repro-packages`. It needs `nfpm` at exactly the version of `packaging/nfpm-version.txt` and `envsubst`; `dpkg-deb` and `dpkg-scanpackages` for the Debian side; `rpm`, `rpm2cpio`, `cpio` and `createrepo_c` for the RPM side. It downloads and installs none of them. All files are made in a temporary directory from copies of the inputs, with the input file times changed and more than a second between two builds.

| Part | Passes when |
| --- | --- |
| Builds with `SOURCE_DATE_EPOCH` at the commit time | the two `.deb` files are equal, and the two `.rpm` files are equal |
| Builds as the workflow runs `nfpm`, without it | always; equal or different is noted for each format, and a difference is a finding of the record |
| Contents of each package | exactly the eight files of `nfpm.yaml`, owned by root; the five programs equal the built ones byte for byte at mode 0755; both licence files and the service example at 0644; architecture `amd64` or `x86_64`; a C library dependency of at least 2.39 |
| Local unsigned indexes (`dpkg-scanpackages`; `createrepo_c` with gzip) | location, size, version, architecture and SHA-256 in the plain and compressed APT index and in the RPM primary metadata match the package, and `repomd.xml` checksums match both forms of that metadata |

The outcome is `failed` if any part that ran did not pass; otherwise `not run` if any part could not run, with a reason that names each missing tool, or the found and the wanted `nfpm` version, and the parts that did pass; otherwise `passed`. An unsigned index never leaves the temporary directory.

### Signing key job

| Input | Output | Run |
| --- | --- | --- |
| secret unset or empty, stable tag | `present=false` and one `::notice::` saying that the signed APT and DNF repositories are left out and that the `.deb` and `.rpm` files come from no signed repository | `pages` is skipped; the run can end green |
| secret set, stable tag | `present=true` | `pages` runs as today; a failed import, signature, upload or deployment fails the run |
| pre-release tag | job skipped | `pages` and `tap` skipped, as today |

The job has `permissions: {}`, no `environment`, no checkout and no action.

### Release creation

If `docs/releases/${TAG_NAME}.md` exists, `gh release create` takes it with `--notes-file`. Otherwise it takes `--generate-notes`. Other flags are unchanged.

### Archive writer

`python3 packaging/make-archive.py --stage DIR --out FILE --mtime SECONDS`

Exit 0 writes the archive. It exits non-zero and leaves no output file when a member is missing or is not a regular file, when the stage holds anything else, or when `--mtime` is not a non-negative integer. The workflow passes `git log -1 --format=%ct`.

### Dependency check

CI job `dependencies` runs `cargo-deny --locked --all-features check licenses bans sources advisories`. It fails on a licence or source outside the policy, a second duplicate version, any advisory other than `RUSTSEC-2026-0620` (unmaintained and unsound included) and a lockfile that would have to change. A yanked version is a warning.

`bash scripts/install-cargo-deny.sh <root> [url]` installs the pinned tool under `<root>`, run from the checkout root. The URL defaults to the crates.io download of the pinned version; CI gives none. It exits non-zero before extracting anything when the download fails or the digest differs.

### Help comparison

`python3 scripts/compare-cli-help.py --base DIR --head DIR`, each directory holding the five binaries.

| Exit | Meaning |
| --- | --- |
| 0 | Same command tree and the same `--help` bytes and exit status everywhere. It prints the number of commands compared |
| 1 | A difference. It names each command |
| 2 | A binary is missing or cannot run, a `--help` fails on both sides, or the `handfest` binary lists no subcommand |

### Document checks

`python3 scripts/check-release-documents.py [--record]` exits 1 and names each violation:

- a `v0.1.0` document (README, packaging README, guides, status, product brief, pages index, release notes) with an `apt`, `apt-get`, `dnf`, `yum` or `zypper` command that installs Handfest, or with the Handfest APT source or DNF repository address;
- such a document that mentions `.deb` or `.rpm` without the words "no signed repository";
- a job of `release.yml` with no section in the checklist, or a matrix item that is not exactly once in the checklist's machine group;
- missing release notes while the workspace version is 0.1.0, a required limit without its source link, or a link whose file or quoted source text is absent;
- with `--record`: not exactly 23 core and 16 release rows, a closed row without check, revision and observation, not exactly one verdict, not exactly one result row for every item that `release-matrix.py --list` names, or a `not run` row without a reason.

### Checklist and release notes

`docs/reference/release-checklist.md` has, in this order: what a tag does job by job, with what is published, what is half done and what to do; three tables (machine here, real run only, person); the signing key and tap token cases; how to switch APT and DNF on; the terminal prompt trial with exact commands and expected lines, marked not performed. `docs/releases/v0.1.0.md` uses absolute links to the tagged tree.

## Compatibility

- **Programs and libraries:** no change of behavior. The `--help` output of every command stays byte for byte equal, although three doc comments of the CLI change.
- **Release assets:** same names, checksum files and attestations. Archive bytes and member metadata change; member names are the same, so the installer, Homebrew, AUR and Nix read them as before.
- **Pre-release tags and `tap`:** unchanged.
- **Stable tag without the key:** was a failed `pages` job; becomes a green run without repositories.
- **Stable tag with the key:** unchanged. The deployed index is the one of the tagged tree, which for `v0.1.0` has no install command.
- **`deny.toml`:** licence, source and duplicate rules unchanged apart from the one exception.
- **Git:** the packaging suite needs git 2.32 or newer for `GIT_CONFIG_GLOBAL`.

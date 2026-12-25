# Research: 073-hf-111

Read at the planning base `b70e4a03`, in the design phase, and rechecked at `56c8071c` after the second clarify pass, which changed only the change directory. The sandbox of this phase has no Rust toolchain, so nothing that needs Cargo, rustdoc or Cargo Deny was run here.

## Decision

### Read from the tree

| Fact | Source |
| --- | --- |
| The release jobs are `verify`, `build` (four platforms), `publish`, then `pages` and `tap`, both for stable tags only | [release.yml](../../.github/workflows/release.yml) |
| `pages` declares the `github-pages` environment and exits 1 without the signing key, after `publish` has created the public release | the same |
| `publish` has no checkout and creates the release with `--generate-notes` | the same |
| The archive step runs `tar -czf` on a staging directory. Times, owners and licence file modes come from the runner | the same |
| `nfpm` is pinned by version and its checksum list comes from the same upstream release. The build job that runs it holds `id-token` and `attestations` write | the same |
| The packaging suite holds its YAML parser in a here-document and has 1983 lines, against a ceiling of 2,000 | [test-packaging.sh](../../scripts/test-packaging.sh) |
| The suite extracts the APT and DNF recipes from `packaging/README.md` and `packaging/pages/index.html` and pins the exact `needs` and `if` of `pages` and `tap` | the same |
| A Rust test also requires `<h2>Debian / Ubuntu (APT)</h2>` in the pages index, after the upgrade warning | [transition_cli_tests.rs](../../crates/handfest-cli/tests/transition_cli_tests.rs) |
| The APT fixture builds its `DEBIAN` directory with the caller's umask and discards the output of `dpkg-deb` | [test-repo-builders.sh](../../scripts/test-repo-builders.sh) |
| Product brief edition 2 still describes two prompt corrections as not delivered. Both are delivered on this base | [product-brief.md](../../docs/product-brief.md) |

### Observed in this phase

- `python3 scripts/check-retrospec.py` fails: `047-install-harness-skills — undeclared evidence plugins/tests/test-installer-refusals.py`.
- In a disposable clone, the 047 change of the plan (pin `b70e4a03`, one evidence path, one line citation from 290 to 292), with a delivery `repos.yaml` for 073 in place, made the check print `OK — 61 specs, 122 stories, 549 artifacts, 307 files at 8c38fc6`. The clone was deleted.
- `python3 scripts/test-retrospec.py` passes (5 tests).
- All eleven `scripts/check-hf2*-documents.py` exit 0.
- `python3 scripts/check-review-packet.py` here reports `passed=2 failed=1 not_verified=12`. The failure is `reviewed-files`; the rest lack Cargo. Seven digests differ: anchors `lib.rs`, core `lib.rs`, `gate.rs`, `gate/evaluation.rs`, `gate_errors.rs`, `Cargo.toml` and `Cargo.lock`. The approved `deny.toml` change adds an eighth.
- All 23 test names of the core observation table exist under the same names in `crates/handfest-core/tests`.
- A search of the doc comments of the approver, CLI and ledger sources for raw `<...>` tags outside code spans finds three lines: CLI `main.rs` 67, `check.rs` 48 and `replay.rs` 32, all of them also command help. This is a text search, not rustdoc. `handfest-exec/src/main.rs` 39 has the same tag; its binary shares its library's name, so `cargo doc` is read not to document it, and the HF-205 record names only three failing crates.

### Sources of statements left for the refresh

Found by searching for `release rehearsal`, `HF-111` and `refresh`. It may not be complete.

- `specs/`: 065-hf-103 (plan, "Stale sentences"), 072-hf-110, 075-hf-202, 076-hf-203, 077-hf-204, 078-hf-205, 079-hf-206, 080-hf-207, 081-hf-208, 082-hf-209, 083-hf-210, 084-hf-211, 085-hf-212, 126-hf-903, 127-hf-904, 134-hf-911.
- `docs/reference/`, the delivery records of: decision replay, embedded facts, exact draft, grant selection, list gate, mail conformance, operation, resource gate, run broker, test determinism, wait gate, windowed limits.

### Not run, to be established by the implementation

- The rustdoc warnings. The file list in the plan comes from reading doc comments, from the [HF-205 record](../../docs/reference/grant-selection-delivery.md) (approver, CLI and ledger fail "on the same links and tags") and from the [HF-204 record](../../docs/reference/list-gate-delivery.md) (ledger fails on the `WitnessProof` link).
- The exact `skip` and `[advisories]` syntax of Cargo Deny 0.20.2, and the command that fetches only its advisory database.
- Whether the `rust_version` of the `cargo-deny` 0.20.2 crate is at most 1.98.0.
- Whether the SHA-256 of the `cargo-deny` 0.20.2 crate can be read here from the local Cargo cache or the index.
- Whether the packaging suite has a further umask or git dependence after the two found ones.

### Unsigned packages

- The [earlier comparison](../../.brokkr/state/tasks/handfest-roadmap/UNSIGNED-PACKAGES.md), on other revisions, found the packages different between two runs of the workflow's step and equal with `SOURCE_DATE_EPOCH` set, with input file times alone not enough. It says where to look and is no result here.
- At the time of this reading the `build` job rendered `nfpm.yaml` and set no `SOURCE_DATE_EPOCH`. It sets it since the repairs after the first review. The packaging suite renders and validates that file and never runs `nfpm`.
- On this host in design: `dpkg-deb`, `dpkg-scanpackages`, `cpio` and `envsubst` are on `PATH`; `nfpm`, `rpm`, `rpm2cpio` and `createrepo_c` are not.
- Not verified, for lack of the tools: the form of the version output of `nfpm` 2.41.1, the RPM query formats and the `createrepo_c` compression option. The stub cases prove the outcome rules alone.

## Alternatives

### Unsigned package check

One matrix item that runs what the present tools allow and reports `not run` for the rest. Listing the package builds only as not proved was the simpler choice, but then a machine that has `nfpm` skips the check silently and the record can omit a handed-over observation. Separate items for each format were the other choice; one item with a reason that names each missing tool says the same with less. Setting `SOURCE_DATE_EPOCH` in the workflow was left out here, because the specification leaves package reproducibility outside the repairs. The first review asked for it, and it was then done.

### How the pages job learns that there is no key

| Choice | For | Against |
| --- | --- | --- |
| **A separate job `signing-key` reads the secret and `pages` depends on its output (chosen)** | A skipped job never enters the `github-pages` environment, so neither a disabled Pages setting nor a deployment rule can turn the run red. The secret is in one step of a job with no checkout, no action and no permission | One more job. The pinned `needs` and `if` of `pages` change. A key stored as an environment secret is not seen there, so it must be a repository secret |
| Simpler: a step in `pages` sets an output and every later step has an `if` | No new job | The job enters the environment before any step runs, which breaks FR-010. One missed condition publishes |
| An output of `verify` | No new job | The job that runs `cargo test`, with its build scripts, would receive the signing key |
| A repository variable as a switch | Explicit | A second thing to set, which can disagree with the key |

The signing step keeps its own refusal of an unset key, so no unsigned repository can be published even if the job condition is wrong.

### Equal archives

A Python script of the standard library writes the archive with fixed order, owners, modes and times. The simpler choice, `tar --sort=name --mtime --owner` with `gzip -n`, needs GNU tar and a second branch for the bsdtar of the macOS runners, and that branch could not be tested here. Cost: one new file in the release path, and compressed bytes may differ between machines with different zlib builds. The claim is for one machine with the same inputs.

### Release notes on the public release

`publish` checks out the tagged tree and passes `docs/releases/<tag>.md` with `--notes-file` when that file exists, else `--generate-notes` as today. Choosing the file by the exact tag means a later version cannot inherit the `v0.1.0` notes. The alternative, `gh release edit` by hand, leaves the public release without the limits for a time.

### Where the kept recipes live

The current pages index moves unchanged to `packaging/pages/index-apt-dnf.html` and the two README recipes move, with their headings, to `packaging/apt-dnf-install.md`. Every existing assertion keeps its text and changes only the file it reads, and switching on is a copy back. HTML comments around the recipes would leave commands in the published page.

### Installing Cargo Deny in CI

| Choice | For | Against |
| --- | --- | --- |
| **Download the `.crate` of one version, compare a recorded SHA-256, build it with its own lockfile (chosen)** | Version and digest are both tracked. The digest is the registry index checksum, which this run may read | Some minutes of build in CI |
| A release binary from GitHub by version and digest | Fast | The run has no source it can read for the digest |
| `cargo install cargo-deny --version` | Short | No digest is recorded here |
| A third-party action by commit | Short | The commit does not fix what the action downloads |

The advisory database stays current at each run on purpose.

### Shape of the matrix

One driver with a table of items and one module for the checks that need more than one command. A shell script was the simpler choice, but it cannot keep three outcomes, records and the refusal of a dirty tree readable within the size limits. Channel results are read from named `PASS` lines of the packaging suite, not from a second set of manifest validators.

### Proving that the help is unchanged

`compare-cli-help.py` compares two sets of built programs, so the proof is against the planning base itself and nothing about the help is frozen for later work. A tracked copy of the expected help was the alternative: one build instead of two, but every later help change would have to update it, and a copy made after the edit proves nothing. Commands typed by hand were the simpler choice, but they miss a subcommand and compare only what was remembered.

### Showing that the matrix fails on a real defect

SC-001 asks for the real checks. The matrix test commits a defect in a disposable clone and runs the command there with `--only`, so two cheap items (`fmt`, `documents`) show the path from a real check to exit 1. Breaking every item was the alternative and repeats each check's own tests.

### Doc comments that are also help text

Three CLI doc comments hold `<hex>`, which rustdoc reads as an HTML tag, and clap prints the same comments as help. The plan keeps the help bytes with an explicit `help` or `about` string and puts backticks in the doc comment. This adds attribute lines, which the plan reads as documentation text under FR-024. The simpler choice, backticks or other wording in the comment alone, changes what `--help` prints. A lint suppression is forbidden by the house rules.

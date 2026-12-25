# Plan: 073-hf-111 (HF-111)

Source: [specification](spec.md) · [research](research.md) · [data model](data-model.md) · [contracts](contracts/README.md) · [quickstart](quickstart.md) · [paths](repos.yaml). Planning base `b70e4a03`.

## Approach

Repair the release tooling first, then measure, then write the documents. Commit each finished group.

### Trust boundaries touched

| Boundary | Change | Guard |
| --- | --- | --- |
| Signing key | a new job reads it to learn whether it is there | no checkout, no action, `permissions: {}`; the signing step still refuses an unset key |
| Public release (`contents: write`) | `publish` checks out the tagged tree to read the notes | pinned action, `persist-credentials: false`, no repository code runs in the job |
| Attested build (`id-token`, `attestations`) | a repository script writes the archive | same trust as the build scripts of that job; fixed member list, refusal of anything else |
| CI on pull requests | builds and runs Cargo Deny | `contents: read`, no secret, version and digest pinned |

### 1. Checks that depend on the machine (FR-021, SC-007)

- [test-packaging.sh](../../scripts/test-packaging.sh): at the start export `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1` and unset `GIT_CONFIG_PARAMETERS` and `GIT_CONFIG_COUNT`.
- [test-repo-builders.sh](../../scripts/test-repo-builders.sh): `chmod 0755` the fixture's `DEBIAN` directory and `0644` its control file, and show the output of `dpkg-deb` when it fails. No global `umask`, so the programs under test stay tested under the caller's mask.
- Move the YAML parser here-document to `scripts/lib/mini_yaml.py` (imported without writing bytecode). This keeps the suite below 2,000 lines. Its assertions do not change.
- Proof: four runs (umask 022 and 077, an empty and a signing git configuration whose signer is `/bin/false`), and on a disposable copy without each repair the matching run fails. A further mask or git dependence found by these runs is repaired the same way inside these two files.

### 2. Equal archives (FR-022, FR-004, SC-008)

New `packaging/make-archive.py`, writing the [archive of the data model](data-model.md#archive). The `build` job calls it in place of `tar`. The checksum lines stay. Proof in `scripts/test-release-workflow.py`: run the step's own script twice, more than a second apart and with different file times on the inputs, and compare digests; with the `tar` line restored on a copy they differ. The installer reads an archive of the new writer in the same test. macOS and arm64 are listed as shown only by the real run.

### 3. A tag without a signing key (FR-010, FR-011, FR-014, SC-003)

In [release.yml](../../.github/workflows/release.yml): `publish` takes the pinned checkout as its first step, before the artifact download, because a later checkout would clean the downloaded files. A new job `signing-key` (needs `verify` and `publish`, the existing stable-tag condition) with one step that writes `present`. `pages` gets `needs: [verify, publish, signing-key]` and the existing condition and `needs.signing-key.outputs.present == 'true'`. The steps of `pages` and the whole of `tap` and `verify` are unchanged. The suite's pinned expressions are updated to these exact strings, and it pins the new job's needs, condition, permissions, single step and lack of `uses` and `environment`.

`scripts/lib/workflow.py` returns the script of a named step, so that tests run the workflow's own text. `scripts/test-release-workflow.py` runs:

- the key step with no key (notice, `present=false`, no repository) and with a key (`present=true`);
- the pages build step with an unusable synthetic key (it fails, nothing to deploy) and with a disposable synthetic key (signed APT and DNF trees, `createrepo_c` replaced by a named stand-in when absent);
- the version gate with accepted and refused tags and both outputs (FR-003);
- the checksum aggregation on synthetic sums;
- the release creation step with a stub `gh`: with a notes file, without one and for a pre-release;
- the tap step without a token.

The packaging suite runs this test, so the release `verify` job does too.

The important tradeoff is the separate job. A switch on a step inside `pages` is smaller, but the `github-pages` environment is entered before any step, so a disabled Pages setting or a deployment rule could still turn the `v0.1.0` run red. The price is that the key has to be a repository secret: an environment secret is not seen by the new job, and the repositories would be left out with the notice. The checklist says this. See [research](research.md#how-the-pages-job-learns-that-there-is-no-key).

### 4. No APT or DNF for v0.1.0 (FR-012, FR-013, SC-004)

- `git mv packaging/pages/index.html packaging/pages/index-apt-dnf.html`, unchanged apart from a leading HTML comment that says it is not published for `v0.1.0`. The `pages` job copies only `index.html`. New `index.html`: what Handfest is, the upgrade warning, the Releases link and that the attached `.deb` and `.rpm` files come from no signed repository.
- The APT and DNF sections of [packaging/README.md](../../packaging/README.md) move with their headings and code to `packaging/apt-dnf-install.md`, which begins by saying that neither repository is offered for `v0.1.0` and that neither exists. The README marks both channels as not offered for `v0.1.0`, says how to switch them on and that the key is optional.
- The suite's recipe extraction, behavior tests and page greps read the two new places with their text unchanged. `upgrade_warning_precedes_install_step` in [transition_cli_tests.rs](../../crates/handfest-cli/tests/transition_cli_tests.rs) keeps its assertion on the APT heading, reads it in `index-apt-dnf.html` and also requires the warning in `index.html`.
- `status.md`, `product-brief.md`, `guides/quickstart.md` and the release notes say "not offered in v0.1.0".
- New `scripts/check-release-documents.py` with the [document rules](contracts/README.md#document-checks), and `scripts/test-release-documents.py`, which restores a recipe and breaks each other rule on disposable copies. The suite runs both.

Switching on later: set the repository secret, copy the recipes and the index back without their notices, and change the check in the same reviewed change.

### 5. Release notes, checklist and record (FR-009, FR-015 to FR-020, SC-005, SC-006)

- `docs/releases/v0.1.0.md`: the limits of FR-019, each with an absolute link to its source; also that no APT or DNF is offered and no channel is verified. `publish` passes it as in [release creation](contracts/README.md#release-creation).
- The checklist's machine group names `repro-packages` like every item and says that an item which the record reports as `not run` was tested by nothing: the real `build` job builds the packages but neither compares two builds nor indexes them without the key. A person can run the item on a machine that has the tools.
- `docs/reference/release-checklist.md`: the jobs in order `verify`, `build`, `publish`, `signing-key`, `pages`, `tap`, each with what is published, what is half done and what to do. A failed platform leaves no release, while the other artifacts and attestations exist. A repeated run fails at `gh release create` when the release exists; the other jobs can be run again. Then the key and token cases, the three groups and the person's duties of FR-017.
- The `--prompt tty` trial in the checklist follows [the terminal prompt reference](../../docs/reference/cli.md#terminal-prompt): a disposable `HANDFEST_HOME`, a synthetic `--key`, `handfest-approver --prompt tty`, `handfest request` from a second terminal, the question `Approve and sign this mandate? [yes/N]:`, the line after `yes` and after `n`, and what the caller receives. It is recorded as not performed.
- `docs/reference/release-rehearsal.md`: the record described in the [data model](data-model.md#state-and-constraints).

### 6. Dependency policy and CI (FR-025 to FR-027, SC-010, SC-011)

- [deny.toml](../../deny.toml): the one `skip` and the `[advisories]` section. Set `yanked` to warn and make unmaintained and unsound advisories fail; confirm the 0.20.2 key names in the installed tool's documentation.
- [ci.yml](../../.github/workflows/ci.yml): a job `dependencies` on `ubuntu-24.04`: the pinned checkout commit of `release.yml`, `rustup show active-toolchain`, `scripts/install-cargo-deny.sh`, the check. The job has `permissions: contents: read`. The other job is not edited.
- `scripts/install-cargo-deny.sh <root> [url]`: download the `.crate` of the pinned version (the default URL, or the one given for a test), compare the digest, extract into a new temporary directory outside the checkout and run `cargo install --locked --path` on it. It is started from the checkout root and stays there, so that `rust-toolchain.toml` selects the toolchain; a build from inside the extracted directory would take the runner's default.
- `scripts/cargo-deny-pin.txt`: the digest is the SHA-256 of the 0.20.2 `.crate`, taken from the local Cargo cache or read from the registry index (`https://index.crates.io/ca/rg/cargo-deny`), never guessed. If neither can be read, that is a blocker to report. The same index entry gives the `rust_version` of the crate; if it is newer than the pinned toolchain, the CI job cannot build it and that is a blocker too. The run downloads no crate and no tool from a registry, so the download and build of the CI job are shown only by the real CI run and are listed so.
- `scripts/test-dependency-policy.py`, offline, on disposable copies:
  - the four checks pass;
  - without the `skip`, and with the `skip` moved to another version, bans fails;
  - with a second duplicate (a local path package with an existing name and another version) bans fails;
  - with a synthetic advisory added to a copy of the advisory database, advisories fails and names it;
  - a `file://` URL of a wrong file, and one of a missing file, stop the installer before extraction;
  - the CI job names only the pinned checkout, the toolchain file, the install script (without a URL) and the installed binary.

  The advisory database is data, not a package: the implementer may fetch it once, before the matrix, with Cargo Deny's database-only fetch. The matrix itself stays offline and names the database revision in the advisory result. Without a local advisory database the advisory cases and item are `not run`, and the verdict then cannot be ready.

### 7. rustdoc and the retrospective record (FR-023, FR-024, SC-009)

- rustdoc: fix the broken `CommandRunner` links in approver `tmux.rs`, the private link in `protocol.rs`, the `<hex>` tags in CLI `check.rs`, `main.rs` and `replay.rs` and the `WitnessProof` link in ledger `anchored.rs`. These are read, not yet run. The other approver and CLI files in [repos.yaml](repos.yaml) may change only if the pinned rustdoc names them. A warning in any further file is a plan defect to report.
- The CLI comments with `<hex>` are also clap help. Keep the help text with an explicit `help` or `about` string and use backticks in the doc comment. clap drops the final period of a doc comment, so the string has none. No other code line changes.
- New `scripts/compare-cli-help.py --base DIR --head DIR` for the proof of SC-009: build the five binaries of the planning base `b70e4a03` in a disposable copy and those of the changed tree, then compare the bytes of `--help` for every binary and, recursively, every subcommand that either side lists, plus the hidden popup mode of the approver. It runs the programs with a fixed minimal environment. The [contract](contracts/README.md#help-comparison) gives its refusals. On a disposable copy without one explicit string it fails. `test-release-matrix.py` also drives it with stub programs: a changed byte, a subcommand on one side only, a missing binary and an empty command list each get the exit of the contract.
- [047 repos.yaml](../047-install-harness-skills/repos.yaml): `snapshot_sha` becomes `b70e4a031f6f7a1281fdde1d97cea2d5bb2755d3`, evidence gains `plugins/tests/test-installer-refusals.py`, and its checklist cites `test-hooks.sh#L292`. The checker and `implementation_sha` stay.

### 8. The matrix (FR-001 to FR-008, FR-033, FR-034, SC-001, SC-002, SC-014, SC-015)

`scripts/release-matrix.py` (driver and item table), `scripts/release-checks.py` (the items with more than one command) and `scripts/release-packages.py` (the [unsigned package check](contracts/README.md#unsigned-package-check)), standard library only, each under 800 lines. `scripts/test-release-matrix.py` has two parts. With a synthetic item table: a dirty tree is refused, a failing item gives exit 1, a missing tool gives `not run`, each item runs once and the tracked tree is unchanged. With the real item table (SC-001): in a disposable clone it commits one named defect and runs that clone's own command with `--only`, once with a misformatted line in core `lib.rs` (`fmt` fails) and once with an APT install command restored in the README (`documents` fails). Each gives exit 1, names the item as `failed` and leaves the tracked trees unchanged.

| Items | What runs |
| --- | --- |
| `fmt`, `clippy`, `clippy-all` | the gate commands |
| `test`, `test-all` | both suites, once for each `--tmpdir` (memory and disk) |
| `core-host`, `core-thumb`, `core-clippy`, `core-test` | core without default features |
| `rustdoc` | all nine crates with warnings denied |
| `hooks`, `hooks-mounts`, `installed-guidance` | the hook suite with its parts that need the historical installer; its rows with real mounts, not run where the machine refuses them; the installed guidance terminal test under a short and a long `TMPDIR` |
| `packaging-*` | the suite under the four mask and git combinations |
| `channels` | one result for each of the six channels from named `PASS` lines of the suite; a missing line is `failed`, a skipped tool `not run` |
| `workflow` | the tests of steps 2 and 3 |
| `bootstrap` | `install-release.sh` from a locally built archive, then `handfest init` and `plugins/install.sh`, in a default and a custom home under a disposable `HOME`; compare programs, modes and named paths |
| `release-concerns` | the concerns of the release register: agreement of installed instructions, templates and commands with the profile and ledger; Git work tree refusal; output conflicts; paths from another directory; parallel `init` on one home; a stored revocation that `init` accepts and one it refuses for its signature; the actor and revocation examples |
| `repro-programs`, `repro-archives` | two release builds in separate target directories; the archive step twice on each set |
| `repro-packages` | unsigned `.deb` and `.rpm` with the pinned `nfpm` from one set of those programs: two builds with `SOURCE_DATE_EPOCH`, as the workflow runs it, and two without, their contents and modes, and local unsigned APT and RPM indexes; a missing tool gives `not run` and names it ([below](#unsigned-linux-packages)) |
| `package-core`, `package-anchors` | `cargo package --offline --locked --no-verify`, extraction outside the checkout, build and all-feature tests; anchors patched to the extracted core and lock entries compared |
| `observations` | the 23 and 16 rows against the named results; structural rows are read and marked so |
| `sizes` | file line limits; function limits are Clippy's |
| `deny`, `dependency-policy` | step 6 |
| `retrospec`, `packet`, `documents`, `brief`, `spec-delivery`, `story-documents` | the retrospective and packet checks and tests, the check of step 4, the [HF-101 document check](../063-hf-101/quickstart.md#document-check) at the brief's revision, `test-spec-delivery.py` and the `check-hf2*-documents.py` |

#### Unsigned Linux packages

The brief's [unsigned package section](../../.brokkr/state/tasks/handfest-roadmap/HF-111.md#unsigned-linux-packages) asks for the payloads and the local indexes apart from the tarball timestamps, and the specification's assumptions report package reproducibility only if the pinned tool is here. `repro-packages` does both under the [contract](contracts/README.md#unsigned-package-check). It takes `nfpm` from `PATH`, only at the version of [nfpm-version.txt](../../packaging/nfpm-version.txt), downloads nothing and changes no workflow. It renders [nfpm.yaml](../../packaging/nfpm.yaml) with `envsubst` for the same three variables as the `build` job, for amd64 alone, from the programs of the first `repro-programs` build. The release builds are made once in a run, on first need, so that `--only` works for each item that uses them. The workflow sets `SOURCE_DATE_EPOCH` to the time of the commit. A difference with it fails the item. A difference without it is only noted.

The record holds a line for every matrix item, this one included, and `--record` refuses a record without it. A missing package tool does not block the verdict: the commission does not list package builds among its local checks. `nfpm` was not found on this host in design, so without it here the line says `not run` and nothing has tested the packages' reproducibility or indexes.

`package-core` and `package-anchors` require that the package builds and passes its tests without any file from outside it. A missing file fails the item. The tests that read files of the repository are excluded from both packages. The package items record yanked warnings, the lock and policy digests and the `cargo tree -d` paths. The record holds the suite results in memory and on disk, the MCP response order and shutdown timing, ledger lock and journal errors and the receipt fixtures of the joint trial, each from the named tests.

Order of measurement: commit steps 1 to 7 and the matrix; that commit M is the content revision of the packet and the evidence revision of the brief. Write the documents. Run the full matrix at the documents commit F, on the same tools. The record states the results at F; the commit after it changes only the record and task marks, which `git diff F..HEAD` shows, and the document checks run again on it. A failed item is recorded and rated, never retried.

### 9. Documents (FR-028 to FR-032, SC-012, SC-013)

- [product-brief.md](../../docs/product-brief.md): edition 3 with evidence revision M, delivered states for every merged story and correction, refreshed line links, no APT or DNF path, and no description of how the old prompt defects worked. Its check is the HF-101 document check and a reading of each line range. The HF-101 section check is not run, because it requires a note about a defect that is corrected. The record says so.
- Statements left for this refresh (FR-028): before editing, search `specs/` and `docs/reference/` for `release rehearsal`, `HF-111` and `refresh`, starting from the [sources found in design](research.md#sources-of-statements-left-for-the-refresh). The record holds one row for each statement that a source names in the brief or the packet: source, statement, and `corrected` or `kept` with the reason. A source that names none is listed as such.
- Review packet: reissue for M with new digests, results and duplicate statement; add an "HF-111 recheck" to the [decision record](../../docs/reference/p256-dependency-decision.md) from a reading of `git diff a5fadd8 M` over the reviewed files. Change the reviewed list in `test-review-packet.py` only if a file on the verifier path was added or split. The packet still asks for a first review.
- [status.md](../../docs/status.md): this revision, the channel rows and one list of tests that depend on load or time, from the [HF-103 record](../../docs/reference/test-determinism-delivery.md), answering the items it hands to HF-111.
- [security-model.md](../../docs/security-model.md): correct its stated revision and any claim that the code contradicts; add none without reading the code.
- No host path, person's name or account in any file. Search the diff before each commit.

### Findings known before implementation

| Finding | Where | Note |
| --- | --- | --- |
| The `nfpm` checksum list is fetched from the same upstream release; this repository records no digest | `release.yml` | Not commissioned for repair. The job holds `id-token` and `attestations` write and `nfpm` runs before the attest steps, so the design author reads this as at least medium, which by FR-009 blocks the verdict. The record rates it from the evidence; the operator decides whether to commission a pin. Commissioned and repaired: `packaging/nfpm-checksums.txt` |
| The `nfpm` step set no `SOURCE_DATE_EPOCH`, so two builds of the same programs give different `.deb` and `.rpm` bytes. [Seen at an earlier revision](../../.brokkr/state/tasks/handfest-roadmap/UNSIGNED-PACKAGES.md), not on this one | `release.yml` | Repaired after the first review: the step now sets it to the time of the commit, and `repro-packages` shows equal builds |
| Packaged anchors tests read a document outside the package | `verified_evidence/compatibility.rs` | The release publishes no crate. Repaired after the first review: the packages leave these tests out |
| The existing CI job uses actions by tag | `ci.yml` | Outside the new dependency check. Repaired after the first review: every action is named by its commit |

### Errors and refusals

Matrix exit codes and the refusals of the archive writer, installer and document check are in [contracts](contracts/README.md). No library error type changes. No data migrates.

## House rules

- No new dependency, no `Cargo.lock` change, no `unsafe`, no `#[allow]`. Scripts use the Python standard library. Cargo Deny is a CI tool.
- No change of program behavior. Source edits are documentation text and, for equal help output, clap help strings. One test file follows its moved recipe. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried.
- Every new refusal has a test that fails without it, on a disposable copy with its own `CARGO_TARGET_DIR`, deleted afterwards.
- Production files and scripts stay under 800 lines, test files under 2,000.
- No Rust production logic changes, so no new Rust coverage claim is made.
- Exceptions (FR-027): the CI toolchain is pinned by version through `rust-toolchain.toml`, as in the release workflow, without a tracked digest. The hosted runner and its utilities are not pinned. The advisory database is current at each run.
- No tag, signature with a real key, publication, upload, remote write or push. Commit locally.

## Verification

Commands are in [quickstart](quickstart.md). Run the three gates of the house rules after every group that touches Rust.

| Requirement | Step | Proof |
| --- | --- | --- |
| FR-001, FR-002, SC-001 | 8 | `test-release-matrix.py`: synthetic table cases, and two committed defects that the real command reports as `failed`; `git status` is empty after a run |
| FR-003 | 3, 8 | gate cases of the workflow test |
| FR-004 | 2, 8 | `repro-programs` and `repro-archives` reported apart |
| FR-005 | 8 | `bootstrap` comparison of both homes |
| FR-006 | 4, 8 | `channels`: synthetic artifacts, wrong and placeholder sums refused, tracked manifests keep placeholders |
| FR-007 | 8 | the two package items |
| FR-008 | 8 | 23 rows; a correction is credited only after the independent review of this delivery |
| FR-009, SC-002 | 5, 8 | record with findings and one verdict; `check-release-documents.py --record` |
| FR-010, FR-011, SC-003 | 3 | workflow test cases; suite pins |
| FR-012, FR-013, SC-004 | 4 | the document check fails on a restored recipe; all earlier recipe checks pass |
| FR-014 | 3 | tap step and pre-release cases; `git diff` shows `tap` unchanged |
| FR-015, FR-016, FR-017, FR-018, SC-005 | 5 | document check for jobs and groups; a reviewer follows the trial steps; recorded as not performed |
| FR-019, FR-020, SC-006 | 5, 3 | limits with sources checked; the stub `gh` receives the notes file; `v0.1.1` gets generated notes |
| FR-021, SC-007 | 1 | four runs and two mutations |
| FR-022, SC-008 | 2 | equal digests; unequal without the writer |
| FR-023, FR-024, SC-009 | 7 | retrospective check and tests; rustdoc of all nine crates; `compare-cli-help.py` against the planning base |
| FR-025, FR-026, FR-027, SC-010, SC-011 | 6 | `test-dependency-policy.py`; `git diff b70e4a03 -- Cargo.lock` is empty |
| FR-028, FR-029, FR-030, FR-031, FR-032, SC-012, SC-013 | 9 | brief, packet and story document checks; one answered row per left-over statement in the record; a reviewer repeats numbers; a search of the diff |
| FR-033, SC-014 | 8 | 16 rows from `release-concerns` and named tests; a concern that cannot be checked stays open |
| FR-034, SC-015 | 8 | each named observation has a result with command and revision, or `not run` with a reason |
| FR-034, SC-015 (unsigned packages, also the specification's assumption on `.deb` and `.rpm`) | 8 | `repro-packages` has a result line in the record, or the `--record` check fails; its outcome rules are proved with stub tools in `test-release-matrix.py` |

Behavior of the real workflow on GitHub, the download and build in the new CI job, macOS, arm64, attestation, Pages, the tap, real channel installs and the terminal trial are not proved here. `.deb` and `.rpm` builds with `nfpm` are proved here for amd64 only if `repro-packages` finds its tools; the workflow's download of `nfpm`, arm64 packages and package installation are never proved here.

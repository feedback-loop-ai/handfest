# HF-111 · Rehearse the first tagged release and its package channels

Source story: [HF-111 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-111.md) (v0.1, issue 32), with the records it links and the commission of this run. It is the last story of v0.1, and the operator decides on the tag `v0.1.0` from its record. The planning base is `b70e4a03`, which holds every other story of v0.1 and v0.2.

Results in the linked records were made on earlier revisions. They say what to look at. None of them is a result of this story.

## Outcome

The operator can decide whether to tag `v0.1.0` from one record of this revision: what a machine tested, what only the real release run can show, what a person must still do, what happens on the tag, and what is known not to work.

## Scope

In scope:

- a local release matrix for the five programs that can be repeated, and its recorded results;
- an operator release checklist and the release notes for `v0.1.0`;
- one change of release behavior that the operator decided: without the package signing key the signed APT and DNF repositories are left out and the run still succeeds;
- the release-readiness repairs of FR-021 to FR-024: the packaging suite's dependence on umask and git configuration, equal archives from equal sources, the evidence declaration of retrospective spec 047 and rustdoc warnings in three crates;
- the dependency policy exception that the operator approved and a dependency check in CI;
- one refresh each of the documents that earlier stories left for this one.

Non-goals:

- any change of library or program behavior. A defect found is reported with its evidence;
- any change of `Cargo.lock` or of a dependency;
- a tag, a signature, a real key, a publication, a release, an upload, a remote write, or a request to a package registry beyond reading its index;
- creating, asking for or printing a secret;
- an independent review of the P-256 verifier, or any claim that one happened;
- offering APT or DNF for `v0.1.0`;
- a channel or platform sign-off. All channels stay unverified;
- removing, relaxing, ignoring, serializing or retrying any test, assertion or timeout.

## Terms

- **This revision:** the planning base together with the commits of this change. A result names the exact commit on which it was obtained.
- **Record:** the tracked report of the matrix results, the findings and the readiness verdict.
- **Matrix item:** one check of the release matrix, with one command and one outcome.
- **Outcome of an item:** `passed`, `failed` or `not run`. `not run` carries its reason and never counts as passed.
- **Signing key:** the repository secret that signs the APT and DNF repositories. In this story it exists only as synthetic keys in disposable directories.
- **Disposable copy:** a copy of the checkout with its own build directory that is deleted after use.

## User scenarios

### US1 The release matrix on this revision (P1)

As the operator, I repeat every locally runnable release check with one command and read what passed, what failed and what was not run.

**Given** a clean checkout of this revision, **when** the operator runs the matrix command, **then** every matrix item reports the revision, its command and its outcome, the command fails if any item failed, and the tracked files and the operator's own directories are unchanged.

**Given** a machine that lacks a tool that one item needs, **when** the matrix runs, **then** that item is reported as not run with the missing tool, and is not counted as passed.

### US2 A tag without a signing key gives a release without APT and DNF (P1)

As the operator, I can tag `v0.1.0` without a signing key and get a successful release run that offers no APT or DNF repository.

**Given** a stable tag and no signing key, **when** the release run reaches the package repository step, **then** it states in a plain notice that the signed APT and DNF repositories are left out, publishes no repository, signed or unsigned, and the run succeeds.

**Given** a stable tag and a signing key that cannot be imported or cannot sign, **when** the release run reaches that step, **then** the run fails and publishes no repository.

**Given** a reader of the README, the packaging documents, the pages index or the `v0.1.0` release notes, **when** they look for a way to install, **then** none of them offers APT or DNF, and each place that mentions the attached `.deb` and `.rpm` files says that they come from no signed repository.

### US3 A checklist and release notes to act on (P1)

As the operator, I follow one checklist before and after the tag, and publish release notes that state the known limits.

**Given** the checklist, **when** one job of the release run fails after the public release exists, **then** the operator finds there what is published, what is missing and what to do, without reading the workflow.

**Given** a person at a real terminal who follows the `--prompt tty` steps, **when** they answer as written, **then** they see the stated result or know that the release is not ready.

### US4 Release checks that give the same answer on every machine (P2)

As a maintainer, I get the same result from the release checks whatever my shell and git settings are.

**Given** a umask of 077 and a user git configuration that signs every commit, **when** the packaging suite runs, **then** it passes as it does under a umask of 022 and an empty git configuration.

**Given** one source revision and one set of built programs, **when** the release archives are made twice at different times, **then** the two archives are byte for byte equal.

### US5 A dependency check that runs by itself (P1)

As a maintainer, I learn from CI when a new dependency problem appears.

**Given** this revision, **when** the dependency check runs, **then** licences, sources, duplicate versions and advisories pass with exactly one named duplicate exception and one named ignored advisory.

**Given** a second duplicate version or a different advisory, **when** the check runs, **then** it fails and names it.

### US6 Documents that match this revision (P2)

As a release reader, I find documents whose claims and numbers hold on this revision.

**Given** the refreshed documents, **when** a reviewer repeats a number's command or follows a claim to the code, **then** the number is reproduced and the code does what the document says.

## Failure cases

- The working tree has uncommitted changes: the matrix does not report results under a clean revision name.
- A matrix item fails under load: the failure is recorded as seen, with its output. It is not retried until it passes.
- Temporary files in memory and on disk can give different ledger results: each suite result names the storage it used.
- A tool is missing, such as `cargo-deny`, `nfpm`, `createrepo_c`, `nix`, `brew`, `makepkg` or a bare-metal target: the item is not run. A stand-in result is named as a stand-in.
- The local registry index reports a locked version as yanked: the record names each, its effect on a repeated build and what the release owner has to follow up. The lockfile stays.
- A test target of an extracted Cargo package needs a repository file that the package does not hold: the record names the target and the file.
- The signing key is absent although an earlier release published repositories: those stay as they were and the run succeeds. The checklist says so.
- The Homebrew tap token is absent: the tap job succeeds with a warning and opens no pull request.
- One platform build fails: no release is created, and the checklist names what the successful platforms have already produced.
- The release already exists and the run is repeated: the checklist says which jobs can be run again.
- A pre-release tag: the existing behavior stays, a GitHub pre-release with no repository and no tap request.
- A digest or commit for a newly pinned tool cannot be established from a source that the run may read: no value is guessed, and the blocker is reported.
- A check cannot be kept without relaxing an existing assertion beyond FR-013: the blocker is reported.

## Functional requirements

- **FR-001** (US1) One tracked command repeats every locally runnable matrix item: format check, Clippy with default and all features, both workspace test suites, core without default features including the bare-metal check, rustdoc with warnings denied, the hook and plugin tests, the packaging suite, bootstrap, the version gate, reproducibility of the programs, reproducibility of the archives, channel metadata, checksums, extracted Cargo packages, the dependency checks, the retrospective record check, the review packet checks and the document checks.
- **FR-002** (US1) Each result names the revision, the command and the outcome, and the record says what was not run and why. A failed item makes the command fail. No item is retried.
- **FR-003** (US1) The version gate item runs the gate that the release workflow itself holds against synthetic tags, both accepted and refused, including the stable and pre-release outputs.
- **FR-004** (US1) Reproducibility is reported twice and apart: the five programs from two builds in separate clean build directories, and the release archives made from them.
- **FR-005** (US1) Bootstrap runs in a default and in a custom Handfest home under a disposable user home, and the two are compared: installed programs, file modes and the paths that the installed instructions name.
- **FR-006** (US1) The metadata of tarballs, Homebrew, APT, DNF, Nix and AUR is rendered and checked from synthetic artifacts and their checksums in disposable directories. A wrong and a placeholder checksum are refused. The tracked manifests keep their placeholders.
- **FR-007** (US1) The Cargo packages of core and anchors are built, extracted outside the checkout and built and tested there, with anchors using only the packaged core. The record gives the lockfile and policy digests, the versions and dependency paths of any yanked or duplicate crate, and each test target that needs a file from outside its package.
- **FR-008** (US1) The record keeps one result for each of the 23 earlier core observations in the brief, with its severity and ruling, the revision, a repeatable check and the observed behavior. Named tests run in both configurations, renamed tests name their replacement, and the structural observation is assessed on the code path. A correction is credited only after independent review.
- **FR-009** (US1) The record lists every finding with severity and evidence and ends with one verdict, ready or blocked, with the reasons. An open finding of medium or higher severity blocks.
- **FR-010** (US2) For a stable tag without a signing key, the release run leaves out the signed APT and DNF repositories with a plain notice and succeeds. That success does not depend on GitHub Pages being enabled or on the rules of its deployment environment. No unsigned repository is ever published.
- **FR-011** (US2) With a signing key present, any failure to import it, to sign or to publish the repositories fails the run.
- **FR-012** (US2) For `v0.1.0` the README, the packaging documents, the guides, the status page, the product brief, the pages index and the release notes offer no APT or DNF installation path and no package manager command that installs Handfest through APT or DNF. Where they mention the attached `.deb` and `.rpm` files, they say that these come from no signed repository.
- **FR-013** (US2) The APT and DNF installation recipes are kept, not offered, for the day the repositories are switched on. Every existing check of them keeps its strength and follows the recipes to where they are kept, and a check fails if a `v0.1.0` document offers them again. The documents say how to switch the repositories on.
- **FR-014** (US2) The behavior of pre-release tags and of the Homebrew tap job does not change.
- **FR-015** (US3) The checklist puts each release check into one of three groups: tested by a machine here, shown only by the real release run (among them attestation, macOS, arm64, Pages and the tap), and done by a person.
- **FR-016** (US3) The checklist states what the release workflow does by itself when a `v*` tag is pushed, in order, and for each job what is published, what is half done and what to do if it fails. It covers a failure or omission in `pages` and in `tap`, with and without the signing key and the tap token, when the public release already exists.
- **FR-017** (US3) The checklist names what a person must do that no job does, at least: choosing the tagged commit and confirming its CI result, repeating the dependency check before the tag, the channel digest update and the AUR publication after it, the platform installations and the terminal prompt trial.
- **FR-018** (US3) The checklist gives the exact steps to try `--prompt tty` once in a real terminal, in a disposable home with a synthetic key, and the expected output for an approval and for a refusal. It is recorded as not performed until a person performs it.
- **FR-019** (US3) The release notes state the known limits in plain words, each traceable to the status page, the security model or a delivery record. They include at least: single ledger calls read the clock before the wait for the writer lock; lookups of `/proc/locks` slow file locks on the host while several readers wait; what HF-209 does not claim about Swarmail; the resource gates and the P-256 verifier are new, and the verifier has not been independently reviewed; the deferred advisory of FR-026; and that no channel is verified.
- **FR-020** (US3) The public release that the workflow creates for `v0.1.0` carries these notes from the moment it exists. A later version never gets the notes of `v0.1.0` in place of its own.
- **FR-021** (US4) The packaging suite passes or fails independently of the caller's umask and of the user's git configuration, and a failure of a package tool shows that tool's message.
- **FR-022** (US4) Two release archives made from the same programs, licence files and source revision are byte for byte equal. A release platform on which this cannot be shown here is listed as shown only by the real run.
- **FR-023** (US4) The retrospective record check passes, with spec 047 declaring the installer refusal test as evidence at a revision that holds it. The checker is not weakened.
- **FR-024** (US4) rustdoc with warnings denied succeeds for the approver, CLI and ledger crates, and the other crates still succeed. Only documentation text changes in source files.
- **FR-025** (US5) The dependency policy gets exactly one duplicate version exception, for `syn` 2.0.119, with its reason. Nothing else in the licence, source and duplicate rules changes, and `Cargo.lock` does not change.
- **FR-026** (US5) CI runs the licence, source, duplicate and advisory checks on every pull request and every push to the main branch. It ignores only RUSTSEC-2026-0620, named with its reason and its owner, and fails on any other advisory.
- **FR-027** (US5) Everything that check runs is pinned by version and digest or by commit. No floating tool decides its result.
- **FR-028** (US6) The product brief has a new edition and a new evidence revision, its own checks pass, and it calls no delivered story open or proposed.
- **FR-029** (US6) The P-256 review packet is reissued for this revision, and its check and its test pass. It still asks for a review and is none.
- **FR-030** (US6) The status page and the lists of tests that depend on load or time are refreshed once. The items and observations that the HF-103 record hands to this story are answered.
- **FR-031** (US6) The security model states nothing that the code does not do.
- **FR-032** (US6) Every number in a changed document comes from a run on this revision whose command is given. No tracked file added or changed here holds a host path, a person's name or an account, or says how the earlier prompt defects of HF-907 and HF-911 worked.

## Success criteria

- **SC-001** (US1) On a clean checkout one command reports every item of FR-001 with revision, command and outcome. A deliberately broken disposable copy makes it fail. The tracked tree is unchanged afterwards.
- **SC-002** (US1) The record holds 23 core observation results, the version gate's accepted and refused tags, two separate reproducibility results, both bootstrap homes, six channel results, the package and yanked-version results and one verdict.
- **SC-003** (US2) The repository publication taken from the workflow itself, run in a disposable copy, succeeds with the notice and produces no repository without a key; fails with an unusable synthetic key; and with a working synthetic key produces signed repositories, or records that last part as not run, or as run with a named stand-in.
- **SC-004** (US2) A check finds no APT or DNF installation command in any `v0.1.0` document of FR-012 and fails on a disposable copy that restores one. Every earlier recipe check still runs and passes.
- **SC-005** (US3) Every job of the workflow appears in the checklist with its failure state, every release check appears in exactly one of the three groups, and the terminal prompt steps can be followed without other documents.
- **SC-006** (US3) Each limit of FR-019 is in the release notes with its source, and a disposable run of the release creation step shows that these notes are what it would publish.
- **SC-007** (US4) The packaging suite passes under umask 022 and 077, each with an empty and with a commit-signing git configuration, and each repair has a check that fails without it on a disposable copy.
- **SC-008** (US4) Two archive runs at different times give equal digests, and without the repair they differ.
- **SC-009** (US4) `python3 scripts/check-retrospec.py` and `python3 scripts/test-retrospec.py` pass, and rustdoc with warnings denied passes for all nine crates.
- **SC-010** (US5) The four checks pass on this revision. Removing the exception, adding a second duplicate and presenting another advisory each make them fail on a disposable copy. `Cargo.lock` is unchanged.
- **SC-011** (US5) No step of the dependency check names a tool or action without a version and digest or a commit.
- **SC-012** (US6) The brief's checks, `python3 scripts/check-review-packet.py`, `python3 scripts/test-review-packet.py` and the existing document checks pass.
- **SC-013** (US6) A review finds no number without a command and no claim that the code contradicts, and a search of the change finds no host path, person, account or description of an earlier prompt defect.

## Assumptions

- The operator's decision of 2026-12-25 changes what the README, the packaging documents and the pages index may say. The packaging suite requires the APT and DNF recipes in two of them today and pins the condition of the `pages` job. Moving a check with its recipe, unchanged in what it asserts, and changing a pinned workflow condition so that it pins the decided behavior as exactly as before is not a relaxation. Removing a check is.
- The workflow creates the public release with generated notes today. FR-020 makes the tracked notes part of it, so that the limits do not wait on a manual step.
- The ignored advisory of FR-026 is the only addition besides the exception of FR-025, and both are operator decisions. A yanked version is reported and does not fail CI, because the lockfile may not change. The advisory data changes over time, so a new advisory can turn an unchanged commit red. That is intended.
- Naming the file is not enough for FR-023: the installer refusal test did not exist at the revision that spec 047 pins, so the checker still refuses. That record's pin and line citations may move to a revision that holds the file. No other retrospective record changes.
- The release workflow publishes no crate, so a test target that needs a repository file outside its package is reported and not repaired here.
- Reproducibility of the `.deb` and `.rpm` files is reported if the pinned packaging tool is available here, and otherwise recorded as not run. It is not one of the repairs.
- One finding is already known from reading the workflow. The packaging tool is pinned by version, but its checksum list is fetched from the same upstream release, so this repository records no digest for it. It is not on the list of repairs. The record reports and rates it, and FR-009 applies.
- Other tracked files that describe the earlier prompt defects and are not refreshed here are left as they are.
- Local results cover Linux on x86-64. Everything on macOS, arm64 and GitHub itself is for the real run or a person.

## Clarifications

- Does `v0.1.0` ship APT and DNF? No, not for now. Without the signing key the run succeeds and leaves them out, and a key that fails to sign still fails the run. Operator decision of 2026-12-25, in the commission.
- May the `.deb` and `.rpm` files stay on the release? Yes, if the documents say that they come from no signed repository. Same decision.
- How is the duplicate `syn` version settled? One exception for exactly 2.0.119 with its reason, and no other policy or lockfile change. Operator decision of 2026-12-25, in the commission.
- What happens to RUSTSEC-2026-0620? Deferred until after v0.1 by the operator's ruling of 2026-12-23. It concerns builds with nightly Rust on processors with AVX-512, and this repository pins stable. The check names it as ignored with this reason and the operator as its owner.

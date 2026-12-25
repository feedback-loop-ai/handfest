# Release rehearsal record for v0.1.0

This record says what was shown on one Linux x86_64 machine on 25 December 2026, without a tag, a signature or a publication. The [checklist](release-checklist.md) says what only the real run or a person can show.

| Item | Value |
| --- | --- |
| Revision of the results below | `986e3b38872b5ca01740ad6827e03d331c4d5c91` |
| Command | `python3 scripts/release-matrix.py --out <directory> --tmpdir /dev/shm --tmpdir <directory on disk>`, one complete run of 21 minutes |
| Outcomes | 38 passed, 0 failed, 1 not run. The two suites count twice, once for each temporary directory |
| Product source | That of `7b965c1c7561bcbaf4f2e2adf1f3ec942542483d`, which the product brief names. After it only tests and the manifests of two libraries changed. The review packet names `59e8d83cbe18321cc1b86e471199816d6ff13b54`, which holds those manifests |
| Umask | 0077 |
| Tools | rustc 1.98.0, Cargo Deny 0.20.2 with the advisory data of 24 December 2026, Python 3.14.4, Git 2.53.0, GnuPG 2.4.8, dpkg-deb 1.23.7, nfpm 2.41.1, RPM 6.0.1, createrepo_c 1.2.1 |
| `Cargo.lock` | SHA-256 `6249ad3f2a2cafcee5b30f7f39ff3e328b0fe58292c218436fe6efd8f96637d8` |
| `deny.toml` | SHA-256 `e54b29bfcd69d7a8573cc47d91b31da82f192b5c6d1c240c67543627ce26a6b1` |

The commit that holds this record changes only this record. The document checks ran again on it.

**Verdict: ready.** No finding is open and no item failed. One item was not run, because this machine refuses real mounts. The verdict covers what a machine can show here. The independent review of this delivery and the duties of a person in the checklist come before the tag.

## Findings

All were found in the rehearsal or in its three independent reviews, and all are repaired. None was a fault of a program.

| Finding | Severity | Repair | Evidence |
| --- | --- | --- | --- |
| The arm64 build for macOS asked for `macos-14`, which GitHub retired on 2 November 2026. It would never have started, and nothing would have been published | medium | It asks for `macos-15`. The checklist has a row on the machine labels | The trial on GitHub's machines below |
| The build job took `nfpm` and its checksum list from the same place, in a job that can write attestations | medium | `packaging/nfpm-checksums.txt` holds the digests. The job uses no other list | `test-release-workflow.py`: a replaced download with a matching upstream list never runs. The signature of the upstream list was checked with the certificate in the release, and neither the chain of the certificate nor the transparency log |
| The packaging suite asked for placeholder checksums in the tracked channel files. After the checksums of a release are merged, the next tag would have stopped in `verify` | medium | The suite asks that it leaves these files unchanged | The suite passed on a copy with other checksums |
| Three more tests held for version 0.1.0 alone: the version of a pre-release, notes for a later tag, and the rules for the notes | medium | Each now holds for other versions | The suite passed on a copy at 0.1.0-rc.1, and on one at 0.1.1 with notes of its own |
| The rules for the notes of 0.1.0 still held after the version of the workspace alone was raised, because the inner dependencies name 0.1.0 too | medium | They read the version of the workspace | `test-release-documents.py`: a later version and a pre-release are free of them |
| The test of the dependency policy did not see an exception for every version of a package, or an advisory without a reason | medium | It compares the whole policy, apart from the reasons | `test-dependency-policy.py`: twelve changes to the policy are seen |
| The packaging suite compared the tracked channel files once, before its last parts, and without their last line ends | low | It compares their digests there and at its end | A change in the last part fails the suite |
| A passed run of a doubled suite could hide a failed one in the observations. No row used it | low | One run that did not pass decides | `test-release-matrix.py` |
| No test asked that the older CI job names its actions by commit | low | Every action of both workflows has to | `test-dependency-policy.py` |
| Five changed files were missing in the list of paths of this story | low | Added | Read |
| A pre-release could not pass the package check, whose stand-in tools also knew version 0.1.0 alone, and its own notes failed a test | low | The checks take the version of the workspace, and know that both formats write `0.1.1-rc.1` as `0.1.1~rc.1` | `test-release-matrix.py`, and `repro-packages` passed with the real tools on a copy at 0.1.1-rc.1 |
| The release steps did not name the versions of the inner crates, and not that the `github-pages` environment has to admit tags | low | They do | Read |
| The packaging suite could fail without a cause. `grep -q` can end at its first match while the shell still writes into the pipe | low | No suite pipes into `grep -q` now | One of four packaging items failed in each of two earlier complete runs. All four passed here |
| `output_failure_on_a_closed_pipe_exits_one` could fail while a neighbouring test started a child that still held the closed end | low | The test uses a socket that is shut down, and holds a copy of the other end on purpose | It failed once in an earlier complete run |
| Tests of the core and anchors packages needed files from outside them | low | The packages leave these tests out. The repository runs them | Items `package-core` and `package-anchors` |
| Two builds of a `.deb` or `.rpm` differed | low | The workflow gives `nfpm` the time of the commit | Item `repro-packages`: with it two builds are equal, and without it they differ |
| The older CI job named actions by tag | low | It names them by commit | Read in `ci.yml` |
| The item `hooks` passed although parts of it were left out | low | The parts that need the historical installer run. The rows with real mounts are the item `hooks-mounts` | Item `matrix-rules` |
| The checklist did not name organization secrets | low | It does | Read |
| A test gave a text file to the real `createrepo_c`, which only a machine with that tool shows | low | A stub stands in for the tool in that test | Item `workflow` |

## Failures seen on the way

Each was kept. None was repeated until it passed. Each later complete run was made because something had changed.

| Item | Revision | What was seen | Answer |
| --- | --- | --- | --- |
| `hooks` | `62b2f549e4e4` | The interrupt cases of `test-operator-handoffs.py` failed | The shell had started the matrix with SIGINT ignored. The matrix now restores the default |
| `bootstrap` | `62b2f549e4e4` | Two homes differed in one file name | The name holds an inode number. The comparison now leaves it out |
| `packet` | `62b2f549e4e4`, `59e8d83cbe18` | Digests of changed files | Expected until the packet was reissued. It passes now |
| Two complete runs | `1ea9caa6a4c3`, `32350107aa26` | Ended from outside before the suites were done | Their partial results are not used below |
| `test` on disk, `packaging-022-plain`, two package items | `680d498d7ebd` | A complete run: 33 passed, 4 failed, 1 not run | Findings above |
| `packaging-022-signing`, two package items | `94b8f5ae17e8` | A complete run: 34 passed, 3 failed, 1 not run | Findings above |
| `repro-packages` | `59e8d83cbe18` | The RPM tool had no database directory and said so in its output | Given one. The item was not changed |
| `workflow` and the four packaging items | `0b7c2d10d6a2` | A complete run: 33 passed, 5 failed, all from the test with the text file | Finding above |

## Matrix results

| Item | Outcome | Revision | Command | Reason or note |
| --- | --- | --- | --- | --- |
| `test` | passed | `986e3b38872b` | `cargo test --workspace --locked --no-fail-fast` | 2,948 tests with temporary files in memory, and the same number on disk |
| `test-all` | passed | `986e3b38872b` | `cargo test --workspace --all-features --locked --no-fail-fast` | 2,974 tests with temporary files in memory, and the same number on disk |
| `fmt` | passed | `986e3b38872b` | `cargo fmt --all -- --check` |  |
| `clippy` | passed | `986e3b38872b` | `cargo clippy --workspace --all-targets --locked -- -D warnings` |  |
| `clippy-all` | passed | `986e3b38872b` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` |  |
| `core-host` | passed | `986e3b38872b` | `cargo check -p handfest-core --no-default-features --locked` |  |
| `core-thumb` | passed | `986e3b38872b` | `cargo check -p handfest-core --no-default-features --locked --target thumbv7em-none-eabihf` |  |
| `core-clippy` | passed | `986e3b38872b` | `cargo clippy -p handfest-core --no-default-features --locked --all-targets -- -D warnings` |  |
| `core-test` | passed | `986e3b38872b` | `cargo test -p handfest-core --no-default-features --locked` |  |
| `rustdoc` | passed | `986e3b38872b` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked --keep-going` |  |
| `repro-programs` | passed | `986e3b38872b` | `scripts/release-matrix.py --only repro-programs` | macOS and arm64 are shown only by the real run |
| `repro-archives` | passed | `986e3b38872b` | `scripts/release-matrix.py --only repro-archives` | macOS and arm64 are shown only by the real run |
| `repro-packages` | passed | `986e3b38872b` | `scripts/release-matrix.py --only repro-packages` | nfpm 2.41.1 06d55e97b9d80c00ad7283ff3cac738cd7e59f7705e26cc1f33f46522d6616c6; deb with source date, first: 2d5350ffee71957718aaff5d4c8f2093dc9503a6c4f4aa34ef9e990d2cd873e0; deb with source date, second: 2d5350ffee71957718aaff5d4c8f2093dc9503a6c4f4aa34ef9e990d2cd873e0; deb without source date, first: e835e3bd888a673f1b86a6d1b73e40957d31554c9bf587a0204cdcda99f3aa32; deb without source date, second: 91c18328c670459bd01f4e88ba9be90ef2006f6e60ffdede59aa4fb9f551c752; deb without a source date: two builds differ; rpm with source date, first: 46ef9d391786cb060b94db9faadb610681563d0e0018aa589c923ce0498705ca; rpm with source date, second: 46ef9d391786cb060b94db9faadb610681563d0e0018aa589c923ce0498705ca; rpm without source date, first: 78ebca4a39099d78f25493bb1b898192949785beb7639138fd276f0971292199; rpm without source date, second: 653d1f158bdcc6edb1da3f3baac03d5c670d88fc01b8fe2a5af4933d926a8b4b; rpm without a source date: two builds differ; passed parts: deb equal with a source date, deb built without a source date, deb contents, deb index, rpm equal with a source date, rpm built without a source date, rpm contents, rpm index |
| `hooks` | passed | `986e3b38872b` | `bash plugins/tests/test-hooks.sh` | the rows with real mounts are the item hooks-mounts; historical installer: given; programs outside the hook suite: none |
| `hooks-mounts` | not run | `986e3b38872b` | `scripts/release-matrix.py --only hooks-mounts` | NOT RUN: SC-012 SC-020 the same rows with a real mount and the unmodified blocks: unshare: write failed /proc/self/uid_map: Operation not permitted; NOT RUN: SC-012 a second mount of the host: /bin and /usr/bin are no two mounts of one directory here |
| `installed-guidance` | passed | `986e3b38872b` | `python3 -I plugins/tests/test-installed-guidance.py [historical tree]` | TMPDIR of 8 characters: passed; TMPDIR of 113 characters: passed |
| `packaging-022-plain` | passed | `986e3b38872b` | `scripts/release-matrix.py --only packaging-022-plain` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: a stub writes the RPM metadata of the synthetic package |
| `packaging-022-signing` | passed | `986e3b38872b` | `scripts/release-matrix.py --only packaging-022-signing` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: a stub writes the RPM metadata of the synthetic package |
| `packaging-077-plain` | passed | `986e3b38872b` | `scripts/release-matrix.py --only packaging-077-plain` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: a stub writes the RPM metadata of the synthetic package |
| `packaging-077-signing` | passed | `986e3b38872b` | `scripts/release-matrix.py --only packaging-077-signing` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: a stub writes the RPM metadata of the synthetic package |
| `channels` | passed | `986e3b38872b` | `named PASS lines of ./scripts/test-packaging.sh` | tarballs: passed; homebrew: passed; apt: passed; dnf: passed; nix: passed; aur: passed; STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: a stub writes the RPM metadata of the synthetic package |
| `workflow` | passed | `986e3b38872b` | `python3 scripts/test-release-workflow.py` |  |
| `bootstrap` | passed | `986e3b38872b` | `scripts/release-matrix.py --only bootstrap` | default and custom home: 18 equal paths and modes |
| `release-concerns` | passed | `986e3b38872b` | `scripts/release-matrix.py --only release-concerns` | init refuses a Git work tree; init refuses a path that is a file; the same profile from another working directory; the profile names absolute paths; eight parallel init calls on one home: 1 succeeded with one agent key, and a later call agrees; the shared home holds one private agent key and no temporary file; the ledger of the shared home passes its audit |
| `package-core` | passed | `986e3b38872b` | `scripts/release-matrix.py --only package-core` | no yanked warning from the local registry index; the library builds as packaged; 437 tests passed |
| `package-anchors` | passed | `986e3b38872b` | `scripts/release-matrix.py --only package-anchors` | no yanked warning from the local registry index; the library builds as packaged; 172 tests passed |
| `observations` | passed | `986e3b38872b` | `scripts/release-matrix.py --only observations` | 23 core, 16 release and 5 linked rows, 0 open |
| `sizes` | passed | `986e3b38872b` | `scripts/release-matrix.py --only sizes` | functions: Clippy with clippy.toml, items clippy and clippy-all |
| `deny` | passed | `986e3b38872b` | `cargo-deny --offline --locked --all-features check licenses bans sources advisories` | advisory database bc59f0e1a3b483937cc168f612e1fee83e0216ec of 2026-12-24T13:07:25+01:00; advisories ok, bans ok, licenses ok, sources ok; yanked: none |
| `dependency-policy` | passed | `986e3b38872b` | `python3 scripts/test-dependency-policy.py` |  |
| `retrospec` | passed | `986e3b38872b` | `python3 scripts/check-retrospec.py && python3 scripts/test-retrospec.py` |  |
| `packet` | passed | `986e3b38872b` | `python3 scripts/check-review-packet.py && python3 scripts/test-review-packet.py` |  |
| `documents` | passed | `986e3b38872b` | `python3 scripts/check-release-documents.py && python3 scripts/test-release-documents.py` |  |
| `brief` | passed | `986e3b38872b` | `python3 -I - < document check of specs/063-hf-101/quickstart.md` | the seven recorded index editions are local files and were not given |
| `spec-delivery` | passed | `986e3b38872b` | `python3 scripts/test-spec-delivery.py` |  |
| `story-documents` | passed | `986e3b38872b` | `python3 scripts/check-hf202-documents.py && python3 scripts/check-hf203-documents.py && python3 scripts/check-hf204-documents.py && python3 scripts/check-hf205-documents.py && python3 scripts/check-hf206-documents.py && python3 scripts/check-hf207-documents.py && python3 scripts/check-hf208-documents.py && python3 scripts/check-hf209-documents.py && python3 scripts/check-hf210-documents.py && python3 scripts/check-hf211-documents.py && python3 scripts/check-hf212-documents.py` | 11 checks |
| `matrix-rules` | passed | `986e3b38872b` | `python3 scripts/test-release-matrix.py` |  |

## What the results show

**Programs.** Two release builds in separate directories gave five equal programs. That is shown for this machine. The trial below built the other platforms once, so nothing says that two of their builds are equal.

| Program | SHA-256 |
| --- | --- |
| `handfest` | `cbd6565a73569fe3dbbcb64623dae23c6a6286f085945b3fdc51c9086db43bec` |
| `handfest-approver` | `30e169b012789a456d424593dd065146d1d13a1cd5a87e1eb53f2b6e338eb634` |
| `handfest-mcp` | `4500a1b5657f51cd4adc9df7cf7803fa5c100d7fa73f27e0715453a67eb30aa5` |
| `handfest-exec` | `03640766de9fac0e0991ec5dd3c7f1f9be1c3d6b7ccf8e70ce21af4246b52d6e` |
| `handfest-http` | `acf96a7096675c72d12988e2228d020e79a0d0ad91f672e24c3484be14ac6104` |

**GitHub's machines.** At `5983e3de7d9793ab7f878ac6e5e0cecffaf122bd` the steps of `verify` and `build` ran on 25 December 2026 on the machines that the workflow names, in a run without a tag, an attestation, an upload or a publication ([run 51810966709](https://github.com/feedback-loop-ai/handfest/actions/runs/51810966709)). All four platforms built. Each program started from its own archive, and both Linux builds made a `.deb` and an `.rpm` with the packaging tool whose digest this repository holds. `verify` passed. The step that compares the tag was left out, and item `workflow` runs it.

**Archives.** Four runs of the workflow's own archive step on these programs gave one digest, `8924b6fae0627425f72bce8679d6edd6c4dc1e1df51e6678abd07a35ae5f6784`. The time in the archive is that of the commit, so another commit gives another digest.

**Tags.** The workflow's own step accepts `v0.1.0`, and `v0.1.0-rc.1` only for a workspace of that version. It refuses `0.1.0`, `v0.1`, `v0.1.0+build`, `v0.1.0-`, `v9.9.9` and `vv0.1.0`. Item `workflow`.

**Homes.** The default and the custom home hold 18 equal paths with equal modes and the same five programs, and no file names the other home. Item `bootstrap`.

**Channels.** Tarballs, Homebrew, APT, DNF, Nix and AUR passed with synthetic files, checksums and keys. A stub wrote the RPM metadata. Nothing was published to a channel or installed from one.

**Cargo packages.** `handfest-core-0.1.0.crate` `fea2d691b63af6f1a494a39e77d447c7d77006fc66f54b505147b5c96f824c13`, `handfest-anchors-0.1.0.crate` `bc846c9db1ad995d9fe2d0cf32ea02930e755541e5b6d5c9d2665a268bc5ecc3`. The digest of a package changes with the commit that Cargo writes into it. Neither the local registry index nor the advisory check named a yanked version.

**Packages.** Two builds of the `.deb` and of the `.rpm` for amd64 were equal. Each holds the eight declared files with their bytes, modes and owner, and unsigned indexes of both formats name it rightly. Item `repro-packages`.

**Dependencies.** Two packages are locked twice, for this machine and for all targets. Items `package-core` and `deny`.

| Package | Version | Comes in through |
| --- | --- | --- |
| `getrandom` | 0.2.17 | `rand_core` 0.6.4, which `ed25519-dalek` 2.2.0, `handfest-anchors` and `handfest-approver` use |
| `getrandom` | 0.4.3 | `tempfile` 3.27.0, only a dev-dependency |
| `syn` | 2.0.119 | `curve25519-dalek-derive` 0.1.1, `curve25519-dalek` 4.1.3, `ed25519-dalek` 2.2.0. The one exception of the policy |
| `syn` | 3.0.10 | `clap_derive` 4.6.9 and `serde_derive` 1.0.230, and for other targets `thiserror-impl` 2.0.21 |

**Help texts.** `python3 scripts/compare-cli-help.py --base <programs of main at 5be65e28> --head <programs of this change>` compared 22 commands and found no difference.

## Core observations

Severity and ruling are those of the story brief and are unchanged. **Held** means that every named check passed. A correction is credited only after the independent review of this delivery, and all 23 rows await it.

| Ruling | Observation | Severity | State | Check | Revision | Observed |
| --- | --- | --- | --- | --- | --- | --- |
| 101 | `A12` | medium | held | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `986e3b38872b` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `A15` | low | held | `decimal_and_timestamp_boundary_round_trips` | `986e3b38872b` | Preserve an exactly representable sum across mantissa limits and constrain timestamp round trips to four-digit years. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `A3` | high | held | `ast_rejects_injection_control_chars_and_invalid_invariants`, `canonical_round_trip_and_idempotence` | `986e3b38872b` | Invalid fields and scales are refused before rendering. Valid mandates round-trip canonically. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `A6` | high | held | `gate_rejects_negative_prior_quota_snapshot_sums` | `986e3b38872b` | Reject negative prior sums before adding the request. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `A9` | medium | held | `lattice_enforces_actor_kind_preservation_on_handoff`, `gate_rejects_actor_kind_reclassification_on_handoff` | `986e3b38872b` | Check both actor kind and key at handoff and enforce the decision at runtime. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C2` | medium | held | `ast_rejects_injection_control_chars_and_invalid_invariants`, `canonical_round_trip_and_idempotence` | `986e3b38872b` | Invalid fields and scales are refused before rendering. Valid mandates round-trip canonically. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C3` | medium | held | `gate_canonical_determinism_and_byte_for_byte_receipt_replay`, `ast_equality_is_canonical_and_order_independent` | `986e3b38872b` | Clause order preserves the denial, canonical bytes, ID and receipt. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C4` | medium | held | `gate_rejects_negative_prior_quota_snapshot_sums` | `986e3b38872b` | Reject negative prior sums before adding the request. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C5` | medium | held | `decimal_and_timestamp_boundary_round_trips` | `986e3b38872b` | Preserve an exactly representable sum across mantissa limits and constrain timestamp round trips to four-digit years. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C6` | medium | held | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `986e3b38872b` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C7` | medium | held | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `986e3b38872b` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C8` | low | held | `parse_mandate_requires_terminal_lf_after_every_final_clause` | `986e3b38872b` | Require a terminal LF after every permitted final clause. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C9` | low | held | `gate_denies_leaf_proof_signer_mismatch_and_broken_attenuation` | `986e3b38872b` | Deny a signer mismatch and a broken parent link independently. Seen: the named tests passed with default and all features, in memory and on disk |
| 135 | `decimal-denial-replay` | medium | held | `gate_decimal_predicate_denial_replays_identically_across_scales` | `986e3b38872b` | Equal decimal values at different scales have identical denial receipts. Seen: the named tests passed with default and all features, in memory and on disk |
| 135 | `interval-implies-prefix` | medium | held | `lattice_string_interval_implies_prefix` | `986e3b38872b` | Check prefix implication at an exclusive string upper endpoint. Seen: the named tests passed with default and all features, in memory and on disk |
| 135 | `resource-control-characters` | medium | held | `gate_rejects_resource_control_characters_and_escapes_receipts` | `986e3b38872b` | Refuse invalid resource identifiers and escape receipt text. Seen: the named tests passed with default and all features, in memory and on disk |
| 279 | `action-control-characters` | low | held | `gate_rejects_action_control_characters_and_escapes_receipts` | `986e3b38872b` | Refuse invalid actions and escape actions in denial receipts. Seen: the named tests passed with default and all features, in memory and on disk |
| 279 | `ast-equality-canonical-order` | low | held | `ast_equality_is_canonical_and_order_independent` | `986e3b38872b` | Validate structural equality after reordering clauses. Seen: the named tests passed with default and all features, in memory and on disk |
| 279 | `interval-implies-prefix` | medium | held | `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `986e3b38872b` | Check prefix implication with a joint lower bound and shared exclusive upper bound. Seen: the named tests passed with default and all features, in memory and on disk |
| 279 | `unsatisfiable-scalar-boundaries` | low | held | `lattice_rejects_unsatisfiable_scalar_boundary_predicates` | `986e3b38872b` | Refuse impossible string and decimal boundaries including gaps between adjacent values. Seen: the named tests passed with default and all features, in memory and on disk |
| 421 | `interval-implies-in` | medium | held | `lattice_bounded_int_and_timestamp_interval_implies_in_set`, `lattice_bounded_decimal_interval_implies_in_set`, `gate_permits_bounded_discrete_interval_attenuated_from_parent_in_set` | `986e3b38872b` | Accept fully covered integer, timestamp and decimal ranges. Retain the HF-104 count cutoffs. Seen: the named tests passed with default and all features, in memory and on disk |
| 421 | `redundant-authorization-canonicalization` | low | held | `gate_canonical_determinism_and_byte_for_byte_receipt_replay`, reading of `crates/handfest-core/src/ast/mandate.rs`, `crates/handfest-core/src/gate.rs`, `crates/handfest-core/src/cnl.rs` | `986e3b38872b` | Inspect construction, borrowed authorization and rendering for repeat cloning or sorting. Receipt replay alone cannot prove this. Seen: the named tests passed with default and all features, in memory and on disk; `sort` and `dedup` stand only in the construction of a mandate (`ast/mandate.rs`). Authorization borrows the chain: `gate.rs` clones request fields and the verdict, and no mandate. Rendering sorts nothing |
| 421 | `timestamp-predicate-domain` | medium | held | `lattice_enforces_rfc3339_timestamp_domain_bounds`, `gate_fails_closed_on_out_of_range_fact_timestamps`, `gate_fails_closed_on_out_of_range_now_timestamps` | `986e3b38872b` | Constrain lattice timestamps, fact timestamps and evaluation time to years 0000 through 9999. Seen: the named tests passed with default and all features, in memory and on disk |

## Release observations

The wording is that of the concern of each group in the review register. No wording was inferred for a single observation. These 16 rows await the independent review as well.

| Ruling | Observation | Severity | State | Check | Revision | Observed |
| --- | --- | --- | --- | --- | --- | --- |
| 04c55403 | `5403A3` | high | held | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `986e3b38872b` | Installed instructions, templates and commands agree with the selected public profile and ledger. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed; item `bootstrap` passed |
| 04c55403 | `5403C11` | medium | held | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `986e3b38872b` | Installed instructions, templates and commands agree with the selected public profile and ledger. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed; item `bootstrap` passed |
| 04c55403 | `5403C13` | medium | held | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `986e3b38872b` | Installed instructions, templates and commands agree with the selected public profile and ledger. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed; item `bootstrap` passed |
| 04c55403 | `5403C23` | low | held | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `986e3b38872b` | Installed instructions, templates and commands agree with the selected public profile and ledger. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed; item `bootstrap` passed |
| 04c55403 | `5403A5` | high | held | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `986e3b38872b` | Git work tree refusal, output conflicts and paths that stay the same from another working directory. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C5` | high | held | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `986e3b38872b` | Git work tree refusal, output conflicts and paths that stay the same from another working directory. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C7` | medium | held | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `986e3b38872b` | Git work tree refusal, output conflicts and paths that stay the same from another working directory. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C9` | medium | held | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `986e3b38872b` | Git work tree refusal, output conflicts and paths that stay the same from another working directory. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403A7` | medium | held | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `986e3b38872b` | Atomic creation, concurrent retries and shared inputs at initialization. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed |
| 04c55403 | `5403C3` | high | held | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `986e3b38872b` | Atomic creation, concurrent retries and shared inputs at initialization. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed |
| 04c55403 | `5403C21` | medium | held | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `986e3b38872b` | Atomic creation, concurrent retries and shared inputs at initialization. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed |
| 04c55403 | `5403A9` | medium | held | `init_accepts_an_existing_ledger_with_a_genuine_stored_revocation`, `verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names` | `986e3b38872b` | init accepts a genuine stored revocation and refuses one for its signature. Seen: the named tests passed with default and all features, in memory and on disk |
| 04c55403 | `5403C19` | medium | held | `init_accepts_an_existing_ledger_with_a_genuine_stored_revocation`, `verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names` | `986e3b38872b` | init accepts a genuine stored revocation and refuses one for its signature. Seen: the named tests passed with default and all features, in memory and on disk |
| 04c55403 | `5403C15` | medium | held | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `986e3b38872b` | Actor and revocation examples agree with the public profile. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed |
| 04c55403 | `5403C17` | medium | held | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `986e3b38872b` | Actor and revocation examples agree with the public profile. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed |
| 04c55403 | `5403A11` | low | held | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `986e3b38872b` | Actor and revocation examples agree with the public profile. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed |

## Other observations handed to this story

| Observation | State | Check | Revision | Observed |
| --- | --- | --- | --- | --- |
| `mcp-response-order` | held | `round8_eof_behind_64_notifications_aborts_tools_call_in_o1_without_burning_quota`, `mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons` | `986e3b38872b` | Every MCP response arrives, with its own ID and in order, also when the client ends its input behind 64 notifications. Seen: the named tests passed with default and all features, in memory and on disk |
| `mcp-shutdown-time` | held | `tools_call_permit_forwards_verbatim_relays_response_and_persists_receipt`, `subprocess_binary_smoke_test`, `pending_request_observes_cancellation_and_client_eof_on_silent_upstream` | `986e3b38872b` | A session whose client ends its input early still gives every reply, and a silent upstream ends within its bound. The ledger is checked apart from this. Seen: the named tests passed with default and all features, in memory and on disk |
| `ledger-lock-and-journal` | held | `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors`, `audit_snapshot_stays_consistent_under_concurrent_writes`, `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit`, `audit_snapshot_isolates_concurrent_writer_between_verify_and_track_record` | `986e3b38872b` | Readers beside writers see no false lock or journal error, in memory and on disk. Seen: the named tests passed with default and all features, in memory and on disk |
| `ledger-hardlink-lock` | held | `hardlink_open_read_only_preserves_writer_lock_and_limit_one_across_processes` | `986e3b38872b` | The observation of HF-103: a child process waits for the writer lock of a hard-linked ledger and gets it. Seen: the named tests passed with default and all features, in memory and on disk |
| `joint-trial-fixtures` | held | `t014_constructor_and_revocation_clock_boundaries`, `t015_multi_item_permit_denial_empty_pregate_and_consulted_sensitivity`, `t017_public_v2_producers_extend_frozen_v1_prefix_without_mutating_sqlite` | `986e3b38872b` | The receipt fixtures that failed to compile in the joint trial compile and pass. Seen: the named tests passed with default and all features, in memory and on disk |
| Terminal check of the installed guidance under a long path | held | item `installed-guidance` | `986e3b38872b` | Passed with a `TMPDIR` of 8 and of 113 characters |
| Document that the packaged anchors tests read | held | item `package-anchors` | `986e3b38872b` | The package leaves out the tests that read files of the repository. All others pass from the package alone |
| File and function sizes | held | items `sizes`, `clippy` and `clippy-all` | `986e3b38872b` | No file and no function is over its limit |
| Unsigned packages and their indexes | held | item `repro-packages` | `986e3b38872b` | Every part passed |
| Items of the HF-103 record | held | reading, and the suites | `986e3b38872b` | The line links and rows of the brief are corrected. The refreshed documents state no number of workspace tests. [Status](../status.md#7-tests-that-depend-on-load-or-time) has the one list of tests that depend on load. The hard-link test passed in all four suite runs and stays on that list |

The suites ran beside each other and beside further items on forty processors of a busy machine. A passing run shows that the ordering, shutdown and lock tests held this time. It does not show how often they fail under more load.

## Statements left for this story

Found with `git grep -nE 'release rehearsal|HF-111|[Rr]efresh' -- specs docs/reference`, which was repeated on the final text. "Brief" is the product brief and "packet" the P-256 review packet. Each list was compared with edition 3 entry by entry.

| Source | Statement | Answer |
| --- | --- | --- |
| `specs/126-hf-903/spec.md`, `specs/126-hf-903/plan.md`, `docs/reference/revocation-authentication.md` | Brief: the open limit on stored signatures, the sentence before the v0.2 table, the HF-102, HF-902 and HF-903 rows, the row on four integrations, line links | Corrected |
| `specs/134-hf-911/spec.md`, `specs/134-hf-911/plan.md`, `docs/reference/terminal-prompt-delivery.md` | Brief: the answer at the prompt, the open limit, the rows on HF-103, HF-907 and HF-911, the owner question, the approver row | Corrected |
| `specs/065-hf-103/plan.md`, `docs/reference/test-determinism-delivery.md` | Brief: line links into three test files, rows on HF-103, HF-907 and HF-911. Lists of tests that depend on load | Corrected |
| `specs/070-hf-108/spec.md`, `docs/reference/p256-dependency-decision.md` | Packet: reissue. Decision record: no production code calls `satisfies` | Corrected. The [recheck](p256-dependency-decision.md#hf-111-recheck) names the caller. The dated table keeps its sentence, because it was true at its revision |
| `specs/072-hf-110/plan.md`, `specs/074-hf-201/spec.md`, `docs/reference/domain-profile-delivery.md` | Packet: not reissued | Corrected |
| `specs/075-hf-202/spec.md`, `docs/reference/embedded-facts-delivery.md` | Brief: rows on HF-109 and HF-202, issue 20, the core and gate members, two gap rows, line links. Packet: core digests | Corrected. The limit of the HF-109 row is kept: a receipt still does not hold its inputs |
| `specs/076-hf-203/spec.md`, `docs/reference/resource-gate-delivery.md` | Brief: the prerequisite sentence, HF-203, issue 20, four member rows, the gap row, line links. Packet: core digests, and `gate/evaluation/scope.rs` is not in its list | Corrected. The list is kept: that file belongs to the policy gate, which the packet places out of scope |
| `specs/077-hf-204/plan.md`, `docs/reference/list-gate-delivery.md` | Brief: HF-204, issue 20, four member rows, two gap rows, line links. Packet: core digests | Corrected |
| `specs/078-hf-205/plan.md`, `docs/reference/grant-selection-delivery.md` | Brief: HF-205, issue 20, four member rows, the gap row, line links. Packet: core `lib.rs` | Corrected. The `handfest-cli` and `handfest-ledger` rows do not name the choice among chains. They are kept so, because they stay true and the HF-205, core and gate rows name it |
| `specs/079-hf-206/plan.md`, `docs/reference/windowed-limits-delivery.md` | Brief: HF-206, issue 20, four member rows, the gap row, line links. Packet: core digests | Corrected. The `handfest-cli` row is kept: it stays true |
| `specs/080-hf-207/plan.md`, `docs/reference/operation-delivery.md` | Brief: HF-207, transactions and audit without identified operations, what an interrupted write or a lost record stops, three member rows, line links. Packet: core `lib.rs` | Corrected |
| `specs/081-hf-208/spec.md`, `docs/reference/wait-gate-delivery.md` | Brief: HF-208, issue 20, the gate member, the gap row | Corrected |
| `specs/082-hf-209/spec.md`, `docs/reference/mail-conformance-delivery.md` | Brief: the v0.2 milestone row, HF-209, issue 20, the Swarmail row | Corrected. There is still no pilot |
| `specs/083-hf-210/spec.md`, `docs/reference/exact-draft-delivery.md` | Brief: HF-210. Packet: digests of the base | Corrected |
| `specs/084-hf-211/spec.md`, `docs/reference/run-broker-delivery.md` | Brief: HF-211, the Brokkr row, the MCP member | Corrected |
| `specs/085-hf-212/spec.md`, `docs/reference/decision-replay-delivery.md` | Brief: HF-109, HF-212, the evidence decision row, two member rows, the gap row on replay, the HF-410 sentence, line links | Corrected |
| `specs/127-hf-904/plan.md` | Brief: the corrections table, the milestone row and the harness setup row | The first two are corrected. The third is kept: it stays true |
| `specs/130-hf-907/research.md` | Duplicate versions stay open for the rehearsal. It names no sentence of the brief or the packet | None. The policy exception answers it |
| `specs/043-mcp-discovery`, `specs/044-mcp-invocation`, `specs/045-mcp-chain-reload`, `specs/047-install-harness-skills`, `specs/048-mcp-client-templates`, `specs/063-hf-101`, `specs/068-hf-106`, `specs/README.md` | The words occur in another sense, or name this story only as a later one | None |

**Checks of the brief.** The document check of HF-101 passed at the revision above, item `brief`. Each linked line range was printed and read, and one was moved. The section check of HF-101 was not run: it requires a note about a defect that is corrected now.

**Security model.** These claims were followed to the code at `7b965c1c7561bcbaf4f2e2adf1f3ec942542483d`: signature prefixes and closed envelopes, presence flags, the reloader, queue bounds, loopback, process start, the two popup places, the lock wait of 5 seconds, 64 descriptors, 16 candidates and 64 mandates, 1,000 rows for a list, the authentication of stored revocations and its one exception, the structural calls, the clock before and under the lock, the refusal of profiled grants, witnessing in two commands, and that no program uses the three library gates. None was contradicted. The statements on the mail suite and on filesystems that were not exercised rest on their delivery records and were read only.

## Not run

* The rows of the placement tests with real mounts, item `hooks-mounts`. This machine refuses them.
* The section check of the product brief, for the reason above.
* The five network checks of the review packet.
* The terminal trial by a person, and everything that the checklist names for the real run or a person: attestation, publication, installation on macOS and arm64, Pages and the tap.

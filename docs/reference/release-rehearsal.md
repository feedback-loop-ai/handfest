# Release rehearsal record for v0.1.0

This record says what was shown on one Linux x86_64 machine on 25 December 2026, without a tag, a signature or a publication. The [checklist](release-checklist.md) says what only the real run or a person can show.

| Item | Value |
| --- | --- |
| Revision of the results below | `94b8f5ae17e801eb0a39a15888f58e3e4a4bbcbf` |
| Command | `python3 scripts/release-matrix.py --out <directory> --tmpdir /dev/shm --tmpdir /tmp`, one complete run of 26 minutes |
| Outcomes | 34 passed, 3 failed, 1 not run. The two suites count twice, once for each temporary directory |
| Product source | That of `7b965c1c7561bcbaf4f2e2adf1f3ec942542483d`, which the product brief and the review packet name |
| Release tools | Last changed in `49507ac24066ace5d4ba8d32362852abd031fead`. After that only documents changed |
| Umask | 0077 |
| Tools | rustc 1.98.0, Cargo Deny 0.20.2 with the advisory data of 24 December 2026, Python 3.14.4, Git 2.53.0, GnuPG 2.4.8, dpkg-deb 1.23.7. `nfpm` and `createrepo_c` are missing |
| `Cargo.lock` | SHA-256 `6249ad3f2a2cafcee5b30f7f39ff3e328b0fe58292c218436fe6efd8f96637d8` |
| `deny.toml` | SHA-256 `e54b29bfcd69d7a8573cc47d91b31da82f192b5c6d1c240c67543627ce26a6b1` |

The commit that holds this record changes only this record, the task marks and two rows of the [status page](../status.md#7-tests-that-depend-on-load-or-time), which said that two failures were seen once. The document checks ran again on it.

**Verdict: blocked.** One finding is medium and open: the packaging tool of the release job has no recorded digest. Three items failed. Their causes are known, each is rated low, and none is a fault of a program.

## Findings

| Finding | Severity | State | Evidence |
| --- | --- | --- | --- |
| The build job downloads `nfpm` and its checksum list from the same place, and this repository records no digest. The job can write attestations, and `nfpm` runs before the attest steps | medium | open, needs a decision of the operator | Read in `release.yml` |
| The packaging suite can fail without a cause in the product. `scripts/test-install-release.sh` pipes a text into `grep -q` under `pipefail`. If `grep` ends at its first match while the shell still writes, the pipe counts as failed. The `verify` job runs this suite, so a tag can stop there, before anything is published | low | open, repair outside this change | In each of the two complete runs one of the four packaging items failed, for the words `Platform:` and `osascript`. The same form, repeated beside 24 busy loops, failed in 1 of 12,000 trials. With a pause between two writes it fails with status 141 |
| The test `output_failure_on_a_closed_pipe_exits_one` can fail. A child that a neighbouring test is starting can still hold a copy of the closed end | low | open, repair outside this change | Failed once, in the earlier complete run, item `test` on disk. With a copy held on purpose the program exits 0. Without one it exits 1 and says `Broken pipe` |
| The tests of the core package need two files from outside it: `docs/examples/domain-profiles/mail-v1.json` and `object-storage-v1.json`. The library builds as packaged | low | open | Item `package-core` |
| The tests of the anchors package need `docs/reference/verified-evidence.md` and a fixture of the MCP crate from outside it. The library builds as packaged. The plan expected only the first | low | open | Item `package-anchors` |
| The packaging step sets no source date. Whether two package builds differ was not measured, because `nfpm` is missing here | low | open | Read in `release.yml`. Item `repro-packages` |
| The existing CI job uses actions by tag and not by commit. The new job `dependencies` uses the pinned checkout | low | open | Read in `ci.yml` |

## Failures seen on the way

Each was kept. None was repeated until it passed. The second complete run was made because the status page had changed.

| Item | Revision | What was seen | Answer |
| --- | --- | --- | --- |
| `hooks` | `62b2f549e4e4` | The interrupt cases of `test-operator-handoffs.py` failed | The shell had started the matrix with SIGINT ignored. The matrix now restores the default |
| `bootstrap` | `62b2f549e4e4` | Two homes differed in one file name | The name holds an inode number. The comparison now leaves it out |
| `packet` | `62b2f549e4e4` | Digests of changed files | Expected until the packet was reissued. It passes now |
| Two complete runs | `1ea9caa6a4c3`, `32350107aa26` | Ended from outside before the suites were done | Their partial results are not used below |
| `test` on disk, `packaging-022-plain` | `680d498d7ebd` | The first complete run: 33 passed, 4 failed, 1 not run. These two failed beside the two package items | Findings above |
| `packaging-022-signing` | `94b8f5ae17e8` | The run below | Finding above |

## Matrix results

| Item | Outcome | Revision | Command | Reason or note |
| --- | --- | --- | --- | --- |
| `test` | passed | `94b8f5ae17e8` | `cargo test --workspace --locked --no-fail-fast` | 2,948 tests with temporary files in memory, and the same number on disk |
| `test-all` | passed | `94b8f5ae17e8` | `cargo test --workspace --all-features --locked --no-fail-fast` | 2,974 tests with temporary files in memory, and the same number on disk |
| `fmt` | passed | `94b8f5ae17e8` | `cargo fmt --all -- --check` |  |
| `clippy` | passed | `94b8f5ae17e8` | `cargo clippy --workspace --all-targets --locked -- -D warnings` |  |
| `clippy-all` | passed | `94b8f5ae17e8` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` |  |
| `core-host` | passed | `94b8f5ae17e8` | `cargo check -p handfest-core --no-default-features --locked` |  |
| `core-thumb` | passed | `94b8f5ae17e8` | `cargo check -p handfest-core --no-default-features --locked --target thumbv7em-none-eabihf` |  |
| `core-clippy` | passed | `94b8f5ae17e8` | `cargo clippy -p handfest-core --no-default-features --locked --all-targets -- -D warnings` |  |
| `core-test` | passed | `94b8f5ae17e8` | `cargo test -p handfest-core --no-default-features --locked` |  |
| `rustdoc` | passed | `94b8f5ae17e8` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked --keep-going` |  |
| `repro-programs` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only repro-programs` | macOS and arm64 are shown only by the real run |
| `repro-archives` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only repro-archives` | macOS and arm64 are shown only by the real run |
| `repro-packages` | not run | `94b8f5ae17e8` | `scripts/release-matrix.py --only repro-packages` | missing tools: nfpm, rpm, rpm2cpio, createrepo_c; no part passed |
| `hooks` | passed | `94b8f5ae17e8` | `bash plugins/tests/test-hooks.sh` | NOT RUN: SC-002 legacy control 5403C11 and its real upgrade: no historical tree was given on the command line; NOT RUN: SC-010 trials 2 to 9 on a home of the historical installer: no historical tree was given on the command line; NOT RUN: SC-012 SC-020 the same rows with a real mount and the unmodified blocks: unshare: unshare failed: No space left on device; programs outside the hook suite: none |
| `installed-guidance` | passed | `94b8f5ae17e8` | `python3 -I plugins/tests/test-installed-guidance.py [historical tree]` | TMPDIR of 8 characters: passed; TMPDIR of 104 characters: passed |
| `packaging-022-plain` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only packaging-022-plain` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `packaging-022-signing` | failed | `94b8f5ae17e8` | `scripts/release-matrix.py --only packaging-022-signing` | exit 1: FAIL: install-release.sh --check-only missing 'osascript'; STAND-IN: a stub writes the RPM metadata of channel dnf |
| `packaging-077-plain` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only packaging-077-plain` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `packaging-077-signing` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only packaging-077-signing` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `channels` | passed | `94b8f5ae17e8` | `named PASS lines of ./scripts/test-packaging.sh` | tarballs: passed; homebrew: passed; apt: passed; dnf: passed; nix: passed; aur: passed; STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `workflow` | passed | `94b8f5ae17e8` | `python3 scripts/test-release-workflow.py` |  |
| `bootstrap` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only bootstrap` | default and custom home: 18 equal paths and modes |
| `release-concerns` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only release-concerns` | init refuses a Git work tree; init refuses a path that is a file; the same profile from another working directory; the profile names absolute paths; eight parallel init calls on one home: 2 succeeded with one agent key, and a later call agrees; the shared home holds one private agent key and no temporary file; the ledger of the shared home passes its audit |
| `package-core` | failed | `94b8f5ae17e8` | `scripts/release-matrix.py --only package-core` | test targets need files outside the package: docs/examples/domain-profiles/mail-v1.json, docs/examples/domain-profiles/object-storage-v1.json; expected none; no yanked warning from the local registry index; the library builds as packaged; as packaged these targets do not compile: test "profiled_observation_tests"; 445 tests passed with byte-identical copies as STAND-IN of docs/examples/domain-profiles/mail-v1.json, docs/examples/domain-profiles/object-storage-v1.json |
| `package-anchors` | failed | `94b8f5ae17e8` | `scripts/release-matrix.py --only package-anchors` | test targets need files outside the package: crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json, docs/reference/verified-evidence.md; expected docs/reference/verified-evidence.md; no yanked warning from the local registry index; the library builds as packaged; as packaged these targets do not compile: test "hf903_authenticator_tests", test "verified_evidence_tests"; 226 tests passed with byte-identical copies as STAND-IN of crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json, docs/reference/verified-evidence.md |
| `observations` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only observations` | 23 core, 16 release and 5 linked rows, 0 open |
| `sizes` | passed | `94b8f5ae17e8` | `scripts/release-matrix.py --only sizes` | functions: Clippy with clippy.toml, items clippy and clippy-all |
| `deny` | passed | `94b8f5ae17e8` | `cargo-deny --offline --locked --all-features check licenses bans sources advisories` | advisory database bc59f0e1a3b483937cc168f612e1fee83e0216ec of 2026-12-24T13:07:25+01:00; advisories ok, bans ok, licenses ok, sources ok; yanked: none |
| `dependency-policy` | passed | `94b8f5ae17e8` | `python3 scripts/test-dependency-policy.py` |  |
| `retrospec` | passed | `94b8f5ae17e8` | `python3 scripts/check-retrospec.py && python3 scripts/test-retrospec.py` |  |
| `packet` | passed | `94b8f5ae17e8` | `python3 scripts/check-review-packet.py && python3 scripts/test-review-packet.py` |  |
| `documents` | passed | `94b8f5ae17e8` | `python3 scripts/check-release-documents.py && python3 scripts/test-release-documents.py` |  |
| `brief` | passed | `94b8f5ae17e8` | `python3 -I - < document check of specs/063-hf-101/quickstart.md` | the seven recorded index editions are local files and were not given |
| `spec-delivery` | passed | `94b8f5ae17e8` | `python3 scripts/test-spec-delivery.py` |  |
| `story-documents` | passed | `94b8f5ae17e8` | `python3 scripts/check-hf202-documents.py && python3 scripts/check-hf203-documents.py && python3 scripts/check-hf204-documents.py && python3 scripts/check-hf205-documents.py && python3 scripts/check-hf206-documents.py && python3 scripts/check-hf207-documents.py && python3 scripts/check-hf208-documents.py && python3 scripts/check-hf209-documents.py && python3 scripts/check-hf210-documents.py && python3 scripts/check-hf211-documents.py && python3 scripts/check-hf212-documents.py` | 11 checks |
| `matrix-rules` | passed | `94b8f5ae17e8` | `python3 scripts/test-release-matrix.py` |  |

## What the results show

**Programs.** Two release builds in separate directories gave five equal programs. macOS and arm64 are shown only by the real run.

| Program | SHA-256 |
| --- | --- |
| `handfest` | `cbd6565a73569fe3dbbcb64623dae23c6a6286f085945b3fdc51c9086db43bec` |
| `handfest-approver` | `30e169b012789a456d424593dd065146d1d13a1cd5a87e1eb53f2b6e338eb634` |
| `handfest-mcp` | `4500a1b5657f51cd4adc9df7cf7803fa5c100d7fa73f27e0715453a67eb30aa5` |
| `handfest-exec` | `03640766de9fac0e0991ec5dd3c7f1f9be1c3d6b7ccf8e70ce21af4246b52d6e` |
| `handfest-http` | `acf96a7096675c72d12988e2228d020e79a0d0ad91f672e24c3484be14ac6104` |

**Archives.** Four runs of the workflow's own archive step on these programs gave one digest, `629d0d9d9f04d1eb3dd54e0d02fe58b15e2a3a1d9054a68c77f08f0e16e07331`. The time in the archive is that of the commit, so another commit gives another digest.

**Tags.** The workflow's own step accepts `v0.1.0`, and `v0.1.0-rc.1` only for a workspace of that version. It refuses `0.1.0`, `v0.1`, `v0.1.0+build`, `v0.1.0-`, `v9.9.9` and `vv0.1.0`. Item `workflow`.

**Homes.** The default and the custom home hold 18 equal paths with equal modes and the same five programs, and no file names the other home. Item `bootstrap`.

**Channels.** Tarballs, Homebrew, APT, DNF, Nix and AUR passed with synthetic files, checksums and keys. A stub wrote the RPM metadata. Nothing was published to a channel or installed from one.

**Cargo packages.** `handfest-core-0.1.0.crate` `bc7e6e1dffe3d5bfe07fd15f2ef53dd4328f84530858eba6c931a9387c68d972`, `handfest-anchors-0.1.0.crate` `ad1ddceeffd98202ace6c986bc4c60ac7ce191cfd15731461c4da0a359af4015`. The digest of a package changes with the commit that Cargo writes into it. Neither the local registry index nor the advisory check named a yanked version.

**Dependencies.** `getrandom` and `syn` are locked twice, for this machine and for all targets. The policy accepts `syn` 2.0.119 alone, and the second `getrandom` comes in only through a dev-dependency. Items `package-core` and `deny`.

## Core observations

Severity and ruling are those of the story brief and are unchanged. **Held** means that every named check passed. A correction is credited only after the independent review of this delivery, and all 23 rows await it.

| Ruling | Observation | Severity | State | Check | Revision | Observed |
| --- | --- | --- | --- | --- | --- | --- |
| 101 | `A12` | medium | held | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `94b8f5ae17e8` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `A15` | low | held | `decimal_and_timestamp_boundary_round_trips` | `94b8f5ae17e8` | Preserve an exactly representable sum across mantissa limits and constrain timestamp round trips to four-digit years. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `A3` | high | held | `ast_rejects_injection_control_chars_and_invalid_invariants`, `canonical_round_trip_and_idempotence` | `94b8f5ae17e8` | Invalid fields and scales are refused before rendering. Valid mandates round-trip canonically. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `A6` | high | held | `gate_rejects_negative_prior_quota_snapshot_sums` | `94b8f5ae17e8` | Reject negative prior sums before adding the request. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `A9` | medium | held | `lattice_enforces_actor_kind_preservation_on_handoff`, `gate_rejects_actor_kind_reclassification_on_handoff` | `94b8f5ae17e8` | Check both actor kind and key at handoff and enforce the decision at runtime. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C2` | medium | held | `ast_rejects_injection_control_chars_and_invalid_invariants`, `canonical_round_trip_and_idempotence` | `94b8f5ae17e8` | Invalid fields and scales are refused before rendering. Valid mandates round-trip canonically. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C3` | medium | held | `gate_canonical_determinism_and_byte_for_byte_receipt_replay`, `ast_equality_is_canonical_and_order_independent` | `94b8f5ae17e8` | Clause order preserves the denial, canonical bytes, ID and receipt. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C4` | medium | held | `gate_rejects_negative_prior_quota_snapshot_sums` | `94b8f5ae17e8` | Reject negative prior sums before adding the request. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C5` | medium | held | `decimal_and_timestamp_boundary_round_trips` | `94b8f5ae17e8` | Preserve an exactly representable sum across mantissa limits and constrain timestamp round trips to four-digit years. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C6` | medium | held | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `94b8f5ae17e8` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C7` | medium | held | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `94b8f5ae17e8` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C8` | low | held | `parse_mandate_requires_terminal_lf_after_every_final_clause` | `94b8f5ae17e8` | Require a terminal LF after every permitted final clause. Seen: the named tests passed with default and all features, in memory and on disk |
| 101 | `C9` | low | held | `gate_denies_leaf_proof_signer_mismatch_and_broken_attenuation` | `94b8f5ae17e8` | Deny a signer mismatch and a broken parent link independently. Seen: the named tests passed with default and all features, in memory and on disk |
| 135 | `decimal-denial-replay` | medium | held | `gate_decimal_predicate_denial_replays_identically_across_scales` | `94b8f5ae17e8` | Equal decimal values at different scales have identical denial receipts. Seen: the named tests passed with default and all features, in memory and on disk |
| 135 | `interval-implies-prefix` | medium | held | `lattice_string_interval_implies_prefix` | `94b8f5ae17e8` | Check prefix implication at an exclusive string upper endpoint. Seen: the named tests passed with default and all features, in memory and on disk |
| 135 | `resource-control-characters` | medium | held | `gate_rejects_resource_control_characters_and_escapes_receipts` | `94b8f5ae17e8` | Refuse invalid resource identifiers and escape receipt text. Seen: the named tests passed with default and all features, in memory and on disk |
| 279 | `action-control-characters` | low | held | `gate_rejects_action_control_characters_and_escapes_receipts` | `94b8f5ae17e8` | Refuse invalid actions and escape actions in denial receipts. Seen: the named tests passed with default and all features, in memory and on disk |
| 279 | `ast-equality-canonical-order` | low | held | `ast_equality_is_canonical_and_order_independent` | `94b8f5ae17e8` | Validate structural equality after reordering clauses. Seen: the named tests passed with default and all features, in memory and on disk |
| 279 | `interval-implies-prefix` | medium | held | `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `94b8f5ae17e8` | Check prefix implication with a joint lower bound and shared exclusive upper bound. Seen: the named tests passed with default and all features, in memory and on disk |
| 279 | `unsatisfiable-scalar-boundaries` | low | held | `lattice_rejects_unsatisfiable_scalar_boundary_predicates` | `94b8f5ae17e8` | Refuse impossible string and decimal boundaries including gaps between adjacent values. Seen: the named tests passed with default and all features, in memory and on disk |
| 421 | `interval-implies-in` | medium | held | `lattice_bounded_int_and_timestamp_interval_implies_in_set`, `lattice_bounded_decimal_interval_implies_in_set`, `gate_permits_bounded_discrete_interval_attenuated_from_parent_in_set` | `94b8f5ae17e8` | Accept fully covered integer, timestamp and decimal ranges. Retain the HF-104 count cutoffs. Seen: the named tests passed with default and all features, in memory and on disk |
| 421 | `redundant-authorization-canonicalization` | low | held | `gate_canonical_determinism_and_byte_for_byte_receipt_replay`, reading of `crates/handfest-core/src/ast/mandate.rs`, `crates/handfest-core/src/gate.rs`, `crates/handfest-core/src/cnl.rs` | `94b8f5ae17e8` | Inspect construction, borrowed authorization and rendering for repeat cloning or sorting. Receipt replay alone cannot prove this. Seen: the named tests passed with default and all features, in memory and on disk; `sort` and `dedup` stand only in the construction of a mandate (`ast/mandate.rs`). Authorization borrows the chain: `gate.rs` clones request fields and the verdict, and no mandate. Rendering sorts nothing |
| 421 | `timestamp-predicate-domain` | medium | held | `lattice_enforces_rfc3339_timestamp_domain_bounds`, `gate_fails_closed_on_out_of_range_fact_timestamps`, `gate_fails_closed_on_out_of_range_now_timestamps` | `94b8f5ae17e8` | Constrain lattice timestamps, fact timestamps and evaluation time to years 0000 through 9999. Seen: the named tests passed with default and all features, in memory and on disk |

## Release observations

The wording is that of the concern of each group in the review register. No wording was inferred for a single observation. These 16 rows await the independent review as well.

| Ruling | Observation | Severity | State | Check | Revision | Observed |
| --- | --- | --- | --- | --- | --- | --- |
| 04c55403 | `5403A3` | high | held | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `94b8f5ae17e8` | Installed instructions, templates and commands agree with the selected public profile and ledger. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed; item `bootstrap` passed |
| 04c55403 | `5403C11` | medium | held | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `94b8f5ae17e8` | Installed instructions, templates and commands agree with the selected public profile and ledger. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed; item `bootstrap` passed |
| 04c55403 | `5403C13` | medium | held | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `94b8f5ae17e8` | Installed instructions, templates and commands agree with the selected public profile and ledger. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed; item `bootstrap` passed |
| 04c55403 | `5403C23` | low | held | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `94b8f5ae17e8` | Installed instructions, templates and commands agree with the selected public profile and ledger. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed; item `bootstrap` passed |
| 04c55403 | `5403A5` | high | held | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `94b8f5ae17e8` | Git work tree refusal, output conflicts and paths that stay the same from another working directory. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C5` | high | held | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `94b8f5ae17e8` | Git work tree refusal, output conflicts and paths that stay the same from another working directory. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C7` | medium | held | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `94b8f5ae17e8` | Git work tree refusal, output conflicts and paths that stay the same from another working directory. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C9` | medium | held | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `94b8f5ae17e8` | Git work tree refusal, output conflicts and paths that stay the same from another working directory. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403A7` | medium | held | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `94b8f5ae17e8` | Atomic creation, concurrent retries and shared inputs at initialization. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed |
| 04c55403 | `5403C3` | high | held | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `94b8f5ae17e8` | Atomic creation, concurrent retries and shared inputs at initialization. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed |
| 04c55403 | `5403C21` | medium | held | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `94b8f5ae17e8` | Atomic creation, concurrent retries and shared inputs at initialization. Seen: the named tests passed with default and all features, in memory and on disk; item `release-concerns` passed |
| 04c55403 | `5403A9` | medium | held | `init_accepts_an_existing_ledger_with_a_genuine_stored_revocation`, `verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names` | `94b8f5ae17e8` | init accepts a genuine stored revocation and refuses one for its signature. Seen: the named tests passed with default and all features, in memory and on disk |
| 04c55403 | `5403C19` | medium | held | `init_accepts_an_existing_ledger_with_a_genuine_stored_revocation`, `verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names` | `94b8f5ae17e8` | init accepts a genuine stored revocation and refuses one for its signature. Seen: the named tests passed with default and all features, in memory and on disk |
| 04c55403 | `5403C15` | medium | held | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `94b8f5ae17e8` | Actor and revocation examples agree with the public profile. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed |
| 04c55403 | `5403C17` | medium | held | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `94b8f5ae17e8` | Actor and revocation examples agree with the public profile. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed |
| 04c55403 | `5403A11` | low | held | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `94b8f5ae17e8` | Actor and revocation examples agree with the public profile. Seen: the named tests passed with default and all features, in memory and on disk; item `installed-guidance` passed; item `hooks` passed |

## Other observations handed to this story

| Observation | State | Check | Revision | Observed |
| --- | --- | --- | --- | --- |
| `mcp-response-order` | held | `round8_eof_behind_64_notifications_aborts_tools_call_in_o1_without_burning_quota`, `mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons` | `94b8f5ae17e8` | Every MCP response arrives, with its own ID and in order, also when the client ends its input behind 64 notifications. Seen: the named tests passed with default and all features, in memory and on disk |
| `mcp-shutdown-time` | held | `tools_call_permit_forwards_verbatim_relays_response_and_persists_receipt`, `subprocess_binary_smoke_test`, `pending_request_observes_cancellation_and_client_eof_on_silent_upstream` | `94b8f5ae17e8` | A session whose client ends its input early still gives every reply, and a silent upstream ends within its bound. The ledger is checked apart from this. Seen: the named tests passed with default and all features, in memory and on disk |
| `ledger-lock-and-journal` | held | `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors`, `audit_snapshot_stays_consistent_under_concurrent_writes`, `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit`, `audit_snapshot_isolates_concurrent_writer_between_verify_and_track_record` | `94b8f5ae17e8` | Readers beside writers see no false lock or journal error, in memory and on disk. Seen: the named tests passed with default and all features, in memory and on disk |
| `ledger-hardlink-lock` | held | `hardlink_open_read_only_preserves_writer_lock_and_limit_one_across_processes` | `94b8f5ae17e8` | The observation of HF-103: a child process waits for the writer lock of a hard-linked ledger and gets it. Seen: the named tests passed with default and all features, in memory and on disk |
| `joint-trial-fixtures` | held | `t014_constructor_and_revocation_clock_boundaries`, `t015_multi_item_permit_denial_empty_pregate_and_consulted_sensitivity`, `t017_public_v2_producers_extend_frozen_v1_prefix_without_mutating_sqlite` | `94b8f5ae17e8` | The receipt fixtures that failed to compile in the joint trial compile and pass. Seen: the named tests passed with default and all features, in memory and on disk |
| Terminal check of the installed guidance under a long path | held | item `installed-guidance` | `94b8f5ae17e8` | Passed with a `TMPDIR` of 8 and of 104 characters |
| Document that the packaged anchors tests read | open | item `package-anchors` | `94b8f5ae17e8` | The package does not hold it. With a byte-identical copy, and one of the MCP fixture, 226 tests passed. Finding above |
| File and function sizes | held | items `sizes`, `clippy` and `clippy-all` | `94b8f5ae17e8` | No file and no function is over its limit |
| Unsigned packages and their indexes | not run | item `repro-packages` | `94b8f5ae17e8` | `nfpm`, `rpm`, `rpm2cpio` and `createrepo_c` are missing here |
| Items of the HF-103 record | held | reading, and the suites | `94b8f5ae17e8` | The line links and rows of the brief are corrected. The refreshed documents state no number of workspace tests. [Status](../status.md#7-tests-that-depend-on-load-or-time) has the one list of tests that depend on load. The hard-link test passed in all four suite runs and stays on that list |

The suites ran beside each other and beside further items on eight processors of a busy machine. A passing run shows that the ordering, shutdown and lock tests held this time. It does not show how often they fail under more load.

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

* The unsigned package check, in every part, for the missing tools above.
* Two parts of `hooks`: trials 2 to 9 on a home of the historical installer, for which this item gives no historical tree, and the rows with a real mount, which this machine refuses. A third part that `hooks` leaves out, the legacy control for `5403C11` with its upgrade, passed in `installed-guidance`, which has that tree.
* The section check of the product brief, for the reason above.
* The five network checks of the review packet.
* The terminal trial by a person, and everything that the checklist names for the real run or a person: attestation, macOS, arm64, Pages, the tap, and the CI dependency job.

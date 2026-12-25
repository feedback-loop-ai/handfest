# Release rehearsal record for v0.1.0

This record says what was shown on one Linux x86_64 machine on 25 December 2026, without a tag, a signature or a publication. The [checklist](release-checklist.md) says what only the real run or a person can show.

| Item | Value |
| --- | --- |
| Measured revision of tools and code | `7b965c1c7561bcbaf4f2e2adf1f3ec942542483d` |
| Revision of the results below, with the documents | `1ea9caa6a4c350cd877dc7fe2c53d95ebabbd3c8` |
| Command | `python3 scripts/release-matrix.py --out <directory> --tmpdir /dev/shm --tmpdir /tmp` |
| Umask | 0077 |
| Cargo Deny | 0.20.2, advisory data of 24 December 2026 |
| Outcomes | 29 passed, 2 failed, 5 not run |

The complete run on this revision was stopped at 14 minutes by the time limit of the attempt. The eight items `sizes`, `deny`, `dependency-policy`, `retrospec`, `documents`, `brief`, `spec-delivery` and `story-documents` ran right after it as a selection on the same revision. Four items have no result.

**Verdict: blocked.** One finding is medium, items failed, and items have no result.

## Findings

| Finding | Severity | State | Evidence |
| --- | --- | --- | --- |
| The build job downloads `nfpm` and its checksum list from the same place, and this repository records no digest. The job can write attestations, and `nfpm` runs before the attest steps | medium | open, needs a decision of the operator | Read in `release.yml` |
| The tests of the core package need two files from outside it: `docs/examples/domain-profiles/mail-v1.json` and `object-storage-v1.json`. The library builds as packaged | low | open | Item `package-core` |
| The tests of the anchors package need `docs/reference/verified-evidence.md` and a fixture of the MCP crate from outside it. The library builds as packaged. The plan expected only the first | low | open | Item `package-anchors` |
| The packaging step sets no source date. Whether two package builds differ was not measured, because `nfpm` is missing here | low | open | Read in `release.yml`. Item `repro-packages` |
| The existing CI job uses actions by tag and not by commit. The new job `dependencies` uses the pinned checkout | low | open | Read in `ci.yml` |

## Failures seen on the way

Each was kept. None was repeated until it passed.

| Item | Revision | What was seen | Answer |
| --- | --- | --- | --- |
| `hooks` | `62b2f549e4e4` | The interrupt cases of `test-operator-handoffs.py` failed | The shell had started the matrix with SIGINT ignored. With it ignored the script failed again, with the default it passed. The matrix now restores the default |
| `bootstrap` | `62b2f549e4e4` | Two homes differed in one file name | The name holds an inode number. The comparison now leaves it out |
| `packet` | `62b2f549e4e4` | Digests of changed files | Expected until the packet was reissued. It passes now |
| `package-core`, `package-anchors` | `62b2f549e4e4` and later | Files outside the package | Findings above |
| `observations` | `79c20b046cc2` | A selection was stopped at 20 minutes, before the tests with all features ended | It now reads the results of the two suites |

## Matrix results

| Item | Outcome | Revision | Command | Reason or note |
| --- | --- | --- | --- | --- |
| `test` | not run | `1ea9caa6a4c3` | `cargo test --workspace --locked --no-fail-fast` | The run was stopped at 14 minutes, before this item ended in /dev/shm or in /tmp. No result was seen |
| `test-all` | not run | `1ea9caa6a4c3` | `cargo test --workspace --all-features --locked --no-fail-fast` | The run was stopped at 14 minutes, before this item ended in /dev/shm or in /tmp. No result was seen |
| `fmt` | passed | `1ea9caa6a4c3` | `cargo fmt --all -- --check` |  |
| `clippy` | passed | `1ea9caa6a4c3` | `cargo clippy --workspace --all-targets --locked -- -D warnings` |  |
| `clippy-all` | passed | `1ea9caa6a4c3` | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` |  |
| `core-host` | passed | `1ea9caa6a4c3` | `cargo check -p handfest-core --no-default-features --locked` |  |
| `core-thumb` | passed | `1ea9caa6a4c3` | `cargo check -p handfest-core --no-default-features --locked --target thumbv7em-none-eabihf` |  |
| `core-clippy` | passed | `1ea9caa6a4c3` | `cargo clippy -p handfest-core --no-default-features --locked --all-targets -- -D warnings` |  |
| `core-test` | passed | `1ea9caa6a4c3` | `cargo test -p handfest-core --no-default-features --locked` |  |
| `rustdoc` | passed | `1ea9caa6a4c3` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked --keep-going` |  |
| `repro-programs` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only repro-programs` | macOS and arm64 are shown only by the real run |
| `repro-archives` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only repro-archives` | macOS and arm64 are shown only by the real run |
| `repro-packages` | not run | `1ea9caa6a4c3` | `scripts/release-matrix.py --only repro-packages` | missing tools: nfpm, rpm, rpm2cpio, createrepo_c; no part passed |
| `hooks` | not run | `1ea9caa6a4c3` | `bash plugins/tests/test-hooks.sh` | Stopped with the run. It passed at 79c20b046cc2 in a selection, without the historical tree and without a real mount |
| `installed-guidance` | passed | `1ea9caa6a4c3` | `python3 -I plugins/tests/test-installed-guidance.py [historical tree]` | TMPDIR of 8 characters: passed; TMPDIR of 104 characters: passed |
| `packaging-022-plain` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only packaging-022-plain` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `packaging-022-signing` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only packaging-022-signing` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `packaging-077-plain` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only packaging-077-plain` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `packaging-077-signing` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only packaging-077-signing` | STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `channels` | passed | `1ea9caa6a4c3` | `named PASS lines of ./scripts/test-packaging.sh` | tarballs: passed; homebrew: passed; apt: passed; dnf: passed; nix: passed; aur: passed; STAND-IN: a stub writes the RPM metadata of channel dnf; STAND-IN: createrepo_c is missing, a stub writes the RPM metadata |
| `workflow` | passed | `1ea9caa6a4c3` | `python3 scripts/test-release-workflow.py` |  |
| `bootstrap` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only bootstrap` | default and custom home: 18 equal paths and modes |
| `release-concerns` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only release-concerns` | init refuses a Git work tree; init refuses a path that is a file; the same profile from another working directory; the profile names absolute paths; eight parallel init calls on one home: 1 succeeded with one agent key, and a later call agrees; the shared home holds one private agent key and no temporary file; the ledger of the shared home passes its audit |
| `package-core` | failed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only package-core` | test targets need files outside the package: docs/examples/domain-profiles/mail-v1.json, docs/examples/domain-profiles/object-storage-v1.json; expected none |
| `package-anchors` | failed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only package-anchors` | test targets need files outside the package: crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json, docs/reference/verified-evidence.md; expected docs/reference/verified-evidence.md |
| `observations` | not run | `1ea9caa6a4c3` | `scripts/release-matrix.py --only observations` | It waits for both suites and did not start. Its named tests passed with default features at 79c20b046cc2; the run with all features was stopped |
| `sizes` | passed | `1ea9caa6a4c3` | `scripts/release-matrix.py --only sizes` | functions: Clippy with clippy.toml, items clippy and clippy-all |
| `deny` | passed | `1ea9caa6a4c3` | `cargo-deny --offline --locked --all-features check licenses bans sources advisories` | advisory database bc59f0e1a3b483937cc168f612e1fee83e0216ec of 2026-12-24T13:07:25+01:00; advisories ok, bans ok, licenses ok, sources ok; yanked: none |
| `dependency-policy` | passed | `1ea9caa6a4c3` | `python3 scripts/test-dependency-policy.py` |  |
| `retrospec` | passed | `1ea9caa6a4c3` | `python3 scripts/check-retrospec.py && python3 scripts/test-retrospec.py` |  |
| `packet` | passed | `1ea9caa6a4c3` | `python3 scripts/check-review-packet.py && python3 scripts/test-review-packet.py` |  |
| `documents` | passed | `1ea9caa6a4c3` | `python3 scripts/check-release-documents.py && python3 scripts/test-release-documents.py` |  |
| `brief` | passed | `1ea9caa6a4c3` | `python3 -I - < document check of specs/063-hf-101/quickstart.md` | the seven recorded index editions are local files and were not given |
| `spec-delivery` | passed | `1ea9caa6a4c3` | `python3 scripts/test-spec-delivery.py` |  |
| `story-documents` | passed | `1ea9caa6a4c3` | `python3 scripts/check-hf202-documents.py && python3 scripts/check-hf203-documents.py && python3 scripts/check-hf204-documents.py && python3 scripts/check-hf205-documents.py && python3 scripts/check-hf206-documents.py && python3 scripts/check-hf207-documents.py && python3 scripts/check-hf208-documents.py && python3 scripts/check-hf209-documents.py && python3 scripts/check-hf210-documents.py && python3 scripts/check-hf211-documents.py && python3 scripts/check-hf212-documents.py` | 11 checks |
| `matrix-rules` | passed | `1ea9caa6a4c3` | `python3 scripts/test-release-matrix.py` |  |

**Reproducibility.** Two release builds in separate directories gave five equal programs. Four runs of the archive step on them gave one digest. macOS and arm64 are shown only by the real run.

**Tags.** The workflow's own step accepts `v0.1.0`, and `v0.1.0-rc.1` only for a matching version. It refuses `0.1.0`, `v0.1`, `v0.1.0+build`, `v0.1.0-`, `v9.9.9` and `vv0.1.0`. Item `workflow`.

**Dependencies.** No yanked version was reported. `getrandom` and `syn` are locked twice. The policy accepts `syn` 2.0.119 alone, and `getrandom` 0.4.3 comes in only through a dev-dependency.

## Core observations

Severity and ruling are those of the [product brief](../product-brief.md) before this delivery and are unchanged. All 39 rows are open, because the run with all features did not end. This says that the evidence is missing, not that a test failed. A correction is credited only after the independent review of this delivery.

| Ruling | Observation | Severity | State | Check | Revision | Observed |
| --- | --- | --- | --- | --- | --- | --- |
| 101 | `A12` | medium | open | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `79c20b046cc2` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. the named tests passed with default features. With all features they were not seen |
| 101 | `A15` | low | open | `decimal_and_timestamp_boundary_round_trips` | `79c20b046cc2` | Preserve an exactly representable sum across mantissa limits and constrain timestamp round trips to four-digit years. the named tests passed with default features. With all features they were not seen |
| 101 | `A3` | high | open | `ast_rejects_injection_control_chars_and_invalid_invariants`, `canonical_round_trip_and_idempotence` | `79c20b046cc2` | Invalid fields and scales are refused before rendering. Valid mandates round-trip canonically. the named tests passed with default features. With all features they were not seen |
| 101 | `A6` | high | open | `gate_rejects_negative_prior_quota_snapshot_sums` | `79c20b046cc2` | Reject negative prior sums before adding the request. the named tests passed with default features. With all features they were not seen |
| 101 | `A9` | medium | open | `lattice_enforces_actor_kind_preservation_on_handoff`, `gate_rejects_actor_kind_reclassification_on_handoff` | `79c20b046cc2` | Check both actor kind and key at handoff and enforce the decision at runtime. the named tests passed with default features. With all features they were not seen |
| 101 | `C2` | medium | open | `ast_rejects_injection_control_chars_and_invalid_invariants`, `canonical_round_trip_and_idempotence` | `79c20b046cc2` | Invalid fields and scales are refused before rendering. Valid mandates round-trip canonically. the named tests passed with default features. With all features they were not seen |
| 101 | `C3` | medium | open | `gate_canonical_determinism_and_byte_for_byte_receipt_replay`, `ast_equality_is_canonical_and_order_independent` | `79c20b046cc2` | Clause order preserves the denial, canonical bytes, ID and receipt. the named tests passed with default features. With all features they were not seen |
| 101 | `C4` | medium | open | `gate_rejects_negative_prior_quota_snapshot_sums` | `79c20b046cc2` | Reject negative prior sums before adding the request. the named tests passed with default features. With all features they were not seen |
| 101 | `C5` | medium | open | `decimal_and_timestamp_boundary_round_trips` | `79c20b046cc2` | Preserve an exactly representable sum across mantissa limits and constrain timestamp round trips to four-digit years. the named tests passed with default features. With all features they were not seen |
| 101 | `C6` | medium | open | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `79c20b046cc2` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. the named tests passed with default features. With all features they were not seen |
| 101 | `C7` | medium | open | `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `79c20b046cc2` | Reject incompatible lower bounds and prefixes. Recognize the strict implied upper bound. the named tests passed with default features. With all features they were not seen |
| 101 | `C8` | low | open | `parse_mandate_requires_terminal_lf_after_every_final_clause` | `79c20b046cc2` | Require a terminal LF after every permitted final clause. the named tests passed with default features. With all features they were not seen |
| 101 | `C9` | low | open | `gate_denies_leaf_proof_signer_mismatch_and_broken_attenuation` | `79c20b046cc2` | Deny a signer mismatch and a broken parent link independently. the named tests passed with default features. With all features they were not seen |
| 135 | `decimal-denial-replay` | medium | open | `gate_decimal_predicate_denial_replays_identically_across_scales` | `79c20b046cc2` | Equal decimal values at different scales have identical denial receipts. the named tests passed with default features. With all features they were not seen |
| 135 | `interval-implies-prefix` | medium | open | `lattice_string_interval_implies_prefix` | `79c20b046cc2` | Check prefix implication at an exclusive string upper endpoint. the named tests passed with default features. With all features they were not seen |
| 135 | `resource-control-characters` | medium | open | `gate_rejects_resource_control_characters_and_escapes_receipts` | `79c20b046cc2` | Refuse invalid resource identifiers and escape receipt text. the named tests passed with default features. With all features they were not seen |
| 279 | `action-control-characters` | low | open | `gate_rejects_action_control_characters_and_escapes_receipts` | `79c20b046cc2` | Refuse invalid actions and escape actions in denial receipts. the named tests passed with default features. With all features they were not seen |
| 279 | `ast-equality-canonical-order` | low | open | `ast_equality_is_canonical_and_order_independent` | `79c20b046cc2` | Validate structural equality after reordering clauses. the named tests passed with default features. With all features they were not seen |
| 279 | `interval-implies-prefix` | medium | open | `lattice_prefix_with_lower_bound_implies_shared_upper_prefix` | `79c20b046cc2` | Check prefix implication with a joint lower bound and shared exclusive upper bound. the named tests passed with default features. With all features they were not seen |
| 279 | `unsatisfiable-scalar-boundaries` | low | open | `lattice_rejects_unsatisfiable_scalar_boundary_predicates` | `79c20b046cc2` | Refuse impossible string and decimal boundaries including gaps between adjacent values. the named tests passed with default features. With all features they were not seen |
| 421 | `interval-implies-in` | medium | open | `lattice_bounded_int_and_timestamp_interval_implies_in_set`, `lattice_bounded_decimal_interval_implies_in_set`, `gate_permits_bounded_discrete_interval_attenuated_from_parent_in_set` | `79c20b046cc2` | Accept fully covered integer, timestamp and decimal ranges. Retain the HF-104 count cutoffs. the named tests passed with default features. With all features they were not seen |
| 421 | `redundant-authorization-canonicalization` | low | open | `gate_canonical_determinism_and_byte_for_byte_receipt_replay`, reading of `crates/handfest-core/src/ast/mandate.rs`, `crates/handfest-core/src/gate.rs`, `crates/handfest-core/src/cnl.rs` | `79c20b046cc2` | Inspect construction, borrowed authorization and rendering for repeat cloning or sorting. Receipt replay alone cannot prove this. the named tests passed with default features. With all features they were not seen; sorting stands only in the construction of a mandate, and `gate.rs` clones request fields and no mandate |
| 421 | `timestamp-predicate-domain` | medium | open | `lattice_enforces_rfc3339_timestamp_domain_bounds`, `gate_fails_closed_on_out_of_range_fact_timestamps`, `gate_fails_closed_on_out_of_range_now_timestamps` | `79c20b046cc2` | Constrain lattice timestamps, fact timestamps and evaluation time to years 0000 through 9999. the named tests passed with default features. With all features they were not seen |

## Release observations

The wording is that of the concern of each group in the review register. No wording was inferred for a single observation.

| Ruling | Observation | Severity | State | Check | Revision | Observed |
| --- | --- | --- | --- | --- | --- | --- |
| 04c55403 | `5403A3` | high | open | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `79c20b046cc2` | Installed instructions, templates and commands agree with the selected public profile and ledger the named tests passed with default features. With all features they were not seen; item `installed-guidance` passed; item `hooks` not run; item `bootstrap` passed |
| 04c55403 | `5403C11` | medium | open | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `79c20b046cc2` | Installed instructions, templates and commands agree with the selected public profile and ledger the named tests passed with default features. With all features they were not seen; item `installed-guidance` passed; item `hooks` not run; item `bootstrap` passed |
| 04c55403 | `5403C13` | medium | open | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `79c20b046cc2` | Installed instructions, templates and commands agree with the selected public profile and ledger the named tests passed with default features. With all features they were not seen; item `installed-guidance` passed; item `hooks` not run; item `bootstrap` passed |
| 04c55403 | `5403C23` | low | open | `resolve_init_dir_precedence_and_empty_rejection`, `shell_quote_handles_safe_and_special_strings`, item `installed-guidance`, item `hooks`, item `bootstrap` | `79c20b046cc2` | Installed instructions, templates and commands agree with the selected public profile and ledger the named tests passed with default features. With all features they were not seen; item `installed-guidance` passed; item `hooks` not run; item `bootstrap` passed |
| 04c55403 | `5403A5` | high | open | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `79c20b046cc2` | Git work tree refusal, output conflicts and paths that stay the same from another working directory the named tests passed with default features. With all features they were not seen; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C5` | high | open | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `79c20b046cc2` | Git work tree refusal, output conflicts and paths that stay the same from another working directory the named tests passed with default features. With all features they were not seen; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C7` | medium | open | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `79c20b046cc2` | Git work tree refusal, output conflicts and paths that stay the same from another working directory the named tests passed with default features. With all features they were not seen; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403C9` | medium | open | `reject_git_worktree_catches_git_dir_and_file`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns`, item `bootstrap` | `79c20b046cc2` | Git work tree refusal, output conflicts and paths that stay the same from another working directory the named tests passed with default features. With all features they were not seen; item `release-concerns` passed; item `bootstrap` passed |
| 04c55403 | `5403A7` | medium | open | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `79c20b046cc2` | Atomic creation, concurrent retries and shared inputs at initialization the named tests passed with default features. With all features they were not seen; item `release-concerns` passed |
| 04c55403 | `5403C3` | high | open | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `79c20b046cc2` | Atomic creation, concurrent retries and shared inputs at initialization the named tests passed with default features. With all features they were not seen; item `release-concerns` passed |
| 04c55403 | `5403C21` | medium | open | `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, item `release-concerns` | `79c20b046cc2` | Atomic creation, concurrent retries and shared inputs at initialization the named tests passed with default features. With all features they were not seen; item `release-concerns` passed |
| 04c55403 | `5403A9` | medium | open | `init_accepts_an_existing_ledger_with_a_genuine_stored_revocation`, `verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names` | `79c20b046cc2` | init accepts a genuine stored revocation and refuses one for its signature the named tests passed with default features. With all features they were not seen |
| 04c55403 | `5403C19` | medium | open | `init_accepts_an_existing_ledger_with_a_genuine_stored_revocation`, `verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged`, `init_rejects_corrupt_ledger_non_file_paths_and_invalid_names` | `79c20b046cc2` | init accepts a genuine stored revocation and refuses one for its signature the named tests passed with default features. With all features they were not seen |
| 04c55403 | `5403C15` | medium | open | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `79c20b046cc2` | Actor and revocation examples agree with the public profile the named tests passed with default features. With all features they were not seen; item `installed-guidance` passed; item `hooks` not run |
| 04c55403 | `5403C17` | medium | open | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `79c20b046cc2` | Actor and revocation examples agree with the public profile the named tests passed with default features. With all features they were not seen; item `installed-guidance` passed; item `hooks` not run |
| 04c55403 | `5403A11` | low | open | `profile_schema_rejects_unknown_fields`, `principal_key_args_into_source_and_signer_kind_flags`, `resolve_principal_key_rejects_malformed_inputs_fail_closed`, `resolve_principal_key_succeeds_for_all_five_interfaces`, item `installed-guidance`, item `hooks` | `79c20b046cc2` | Actor and revocation examples agree with the public profile the named tests passed with default features. With all features they were not seen; item `installed-guidance` passed; item `hooks` not run |

## Statements left for this story

Found by a search for the refresh before the release rehearsal and for HF-111 in the specifications and delivery records.

| Source | Statement | Answer |
| --- | --- | --- |
| `specs/065-hf-103/plan.md` | Brief: line links into three test files. Rows on HF-103, HF-907 and HF-911 | Corrected |
| `specs/078-hf-205/plan.md`, `specs/079-hf-206/plan.md` | Brief: roadmap rows, issue 20, four crate rows, the gap row on embedded authorization and line links | Corrected |
| `specs/082-hf-209/spec.md` | Brief: v0.2 milestone row, HF-209 row, issue 20 and the Swarmail row | Corrected |
| `specs/083-hf-210/spec.md`, `specs/084-hf-211/spec.md` | Brief: HF-210 and HF-211 rows, the Brokkr row and the MCP crate row. Review packet | Corrected, and the packet is reissued |
| `specs/126-hf-903/spec.md`, `specs/134-hf-911/spec.md` | Brief and packet are due for a refresh | Corrected. The single sentences of the first source were not compared one by one |
| `docs/reference/test-determinism-delivery.md` | One ledger test with a hard link failed in 1 of 25 runs under load | Kept, and listed in [Status](../status.md#7-tests-that-depend-on-load-or-time) |

## Not run

* Both workspace suites on the revision above. An earlier `cargo test --workspace --locked` passed at `492aea90`, before the release tooling was added.
* The unsigned package check, in every part: `nfpm`, `rpm`, `rpm2cpio` and `createrepo_c` are missing here.
* The observations on MCP response order, shutdown time, and ledger lock and journal errors in memory and on disk. They are part of the suites.
* The terminal trial by a person, and everything that the checklist names for the real run or a person.

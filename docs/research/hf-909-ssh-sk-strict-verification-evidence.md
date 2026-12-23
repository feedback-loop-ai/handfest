# HF-909 strict SSH-SK verification evidence

The existing guard on the grant path is sufficient for the entry function and the shared verifier, and it is unchanged. The revocation path of the same verifier had no equivalent guard: three defects passed the whole workspace suite. One test, `ssh_sk_revocation_propagates_strict_verification_errors`, closes that gap. Review then found that the registry dispatch in front of both entries was also untested. A second test, `ssh_sk_registry_propagates_strict_verification_errors`, closes it. Production code is correct and unchanged.

[Specification](../../specs/132-hf-909/spec.md) · [Trial commands](../../specs/132-hf-909/quickstart.md) · [HF-901 record](hf-901-ssh-sk-ed25519-fixture-evidence.md)

## Revisions

| Role | Revision |
| --- | --- |
| Joined baseline, merge of pull request #69 | `77b81c18d7a02b0979e6d5b4a2559ae901d36a36` |
| Its first parent, with HF-105 and HF-901. Inventory parent. | `552f6662922a54398e3e20124a4b0cbf60648f4e` |
| Its second parent, same tree as the baseline | `b2b17411e12abec256ae405cf1fbacb3ab8a1574` |
| Join commit that edited the guard, parents `d019384` and `552f666` | `234570655daa71d234218941154d032058cd1f66` |
| HF-107 line without HF-901. Inventory parent. | `d019384f8c525799eda24d2c3949e63fba760fce` |
| Approved plan, no code change since the baseline | `90233fcab799bca375ef178233d5758034fd3220` |

`b2b1741` already holds the joined tests, so it is not an independent parent for the inventory.

| Baseline file | Git blob |
| --- | --- |
| `crates/handfest-anchors/src/ssh_sk.rs` | `5b459ceaa7eff919b4ac59452d98dba2f9fffae7` |
| `crates/handfest-anchors/src/evidence.rs` | `078a063adcb28e72a3b76ec8693978b0d94ff374` |
| `crates/handfest-anchors/tests/ssh_sk_tests.rs` | `efc823be84195b9cbe05f1592392a8f7ec2100ef` |

Both production blobs are the same at `d019384`. The join changed no production text on this path. It changed only the test's expectation.

## What the contracts require

The obligations were derived and approved in the [data model](../../specs/132-hf-909/data-model.md#required-behavior-fr-001) before this delivery ran any comparison. Sources: [HF-901 contract](../../specs/124-hf-901/contracts/README.md#interface), [HF-901 record C5](hf-901-ssh-sk-ed25519-fixture-evidence.md#c5--strict-verification-and-error-propagation), [HF-107 matrix](../../specs/069-hf-107/contracts/README.md#matrix-for-both-grants-and-revocations), [HF-107 boundaries](../../specs/069-hf-107/contracts/README.md#compatibility-boundaries), [HF-107 wire](../../specs/069-hf-107/contracts/README.md#wire-ledger-and-source) and [HF-107 requirements](../../specs/069-hf-107/spec.md#functional-requirements).

| ID | Required on grants and revocations | Clause |
| --- | --- | --- |
| O1 | Check the act's header for scheme `ssh-sk-ed25519` and passkey rank, and return its refusal. | HF-107 matrix and boundaries |
| O2 | Decode the assertion from lowercase hex. Refuse malformed text before any trusted result exists. | HF-107 boundaries |
| O3 | Verify over the act's own payload. Both signing domains are preserved. | HF-107 wire, HF-901 contract |
| O4 | Give the decoded bytes, signer key and payload to the shared verifier and return its error at once. | HF-901 C5, HF-107 boundaries |
| O5 | The verifier parses SSHSIG under `handfest-v1-envelope`, matches the embedded key, requires user presence, builds the signed data from application, flags, counter and payload, verifies strictly and returns `InvalidSignature` on failure. | HF-107 matrix, HF-901 C5 |
| O6 | Claim user verification only when the signed bit `0x04` is set. | HF-107 matrix |
| O7 | The proof carries the six signed fields. | HF-107 FR-004 |
| O8 | Return the result through evidence attachment for this envelope, with presence verified and user verification never verified. | HF-107 FR-004 and matrix |
| O9 | No other success path and no alternate verifier. | HF-901 C5 |

Revocations differ only in O1 (revocation header) and O3 (revocation payload). HF-105 covers P-256. It requires the strict selector to keep passing by exact name and adds no Ed25519 behavior.

## The changed expectation, line by line

Pinned grant entry, `552f666` to the baseline: 7 lines removed, 5 added, 0 unexplained.

| Change | Line | Plain meaning | Reason |
| --- | --- | --- | --- |
| Removed | `let _parsed = verify_sshsig_blob(..)?;` | The verified assertion was thrown away. | O6 needs its flags |
| Added | `let parsed = verify_sshsig_blob(..)?;` | Same call, same arguments, same `?`. The result is kept. | O4 |
| Added | `let uv_claimed = (parsed.flags & 0x04) != 0;` | Read the user-verification bit from flags that passed verification. | O6 |
| Removed | two blank lines | Layout. The comparison ignores whitespace. | None needed |
| Removed | `Ok(VerifiedMandate {` and its closing `})` | Direct construction. The evidence field is now private. | HF-107 FR-009, evidence-free construction |
| Removed | `ast: header.ast,` | The act moves into the call below. | O8 |
| Removed | `proof,` | The proof moves into the call below. | O7 |
| Added | `crate::evidence::attach_authenticator_flags_mandate(` | Build the result through evidence attachment. | O8 |
| Added | `signed, header.ast, proof, false, uv_claimed,` | This envelope, its checked act, its six-field proof, never verified, claimed per the signed bit. | O6, O7, O8 |
| Added | `)` | The call's outcome is the function's outcome, errors included. | O9 |

The unchanged entry lines meet O1, O2, O3 and O7. The pinned verifier text is identical to `552f666` and meets O5. The function's production text is identical too.

The new revocation pin names private helpers and matches production exactly, so the match itself proves nothing. What justifies each of its 25 lines is the obligation in this table.

| Pinned revocation lines | Plain meaning | Obligation |
| --- | --- | --- |
| Signature, 3 lines | Takes a signed revocation. Returns a verified one or a typed refusal. | O1 |
| `let header =` / `validate_revocation_header(..)?;` | Revocation header check for this scheme and rank. | O1 |
| `let sshsig_bytes =` / `decode_lower_hex_vec(..)..?;` | Decode the assertion or refuse. | O2 |
| `let payload = revocation_signing_payload(signed);` | The revocation payload, not the grant payload. | O3 |
| `let parsed = verify_sshsig_blob(..)?;` | Shared strict verifier. Its error is returned. | O4, O5 |
| `let uv_claimed = ..;` | Claim from the verified flags. | O6 |
| `attach_authenticator_flags_revocation(` / `signed,` / `header.ast,` | Result only through attachment, for this envelope and act. | O8 |
| `VerifiedAnchorProof {` to `},`, 8 lines | The six signed proof fields. | O7 |
| `false,` | User verification is never verified. | O8 |
| `uv_claimed,` | It is claimed per the signed bit. | O6 |
| `)` and `}` | The call's outcome is the only outcome. | O9 |

## The existing guard still works

Trials on copies of the approved plan's commit. Each ran the exact strict test with the guard printing its two comparisons. Except for `c5`, every copy built.

| Trial | Altered function | Entry matches | Verifier matches | Result |
| --- | --- | --- | --- | --- |
| `b0`, the `552f666` guard on the joined sources | none | no | yes | Fails at its first assertion, line 1205 |
| `c-original` | none | yes | yes | Passes |
| `c-normal`, `verify` for `verify_strict` | `verify_sshsig_blob` | yes | no | Fails at line 1481 |
| `c-suppressed`, `?` removed | `verify_sshsig_blob` | yes | no | Fails at line 1481 |
| `c-uv_early_ordinary`, ordinary verification for UP+UV | `verify_sshsig_blob` | yes | no | Fails at line 1481 |
| `c-entry_early_bypass`, the rewritten control | `verify_ssh_sk_ed25519` | no | yes | Fails at line 1481 |
| `c5`, the control as written before the join | `verify_ssh_sk_ed25519` | not run | not run | Does not build: `cannot construct VerifiedMandate with struct literal syntax due to private fields` |

Both `b0` comparison values come from a text comparison of the two revisions, because the old guard prints none. Line 1481 is `assert!(has_strict_ssh_sk_verification_path(source))`.

The rewritten control is the same bypass as the original. Insert point, `yubikey-ssh-sk` condition, six proof fields and the return before any payload or verification are unchanged. Only the constructor differs, because the old one no longer compiles.

## The revocation gap at the baseline

Each defect was placed in `verify_revocation_ssh_sk_ed25519` and the whole workspace suite ran with all features.

| Defect | Result before this change |
| --- | --- |
| None | Passes |
| `r-ordinary`, an ordinary-verification copy of the verifier | **Passes: uncaught** |
| `r-early`, success for one anchor ID before verification | **Passes: uncaught** |
| `r-swallow`, a bad signature accepted while missing presence is still refused | **Passes: uncaught** |
| `r-early-all`, unconditional success | Refused by `hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces` (binding is `Err(Unattached)`, expected `Ok(())`) and by `hf107_revocation_adapters_refuse_header_text_and_packet` (the one-byte assertion `00` accepted) |
| `r-swallow-all`, every verifier error discarded | Refused by `hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces` (missing presence accepted) |

This is a gap in the tests. The production function meets every obligation, so it is not a security hold.

The revocation test closes the three uncaught cells. It first checks that a valid revocation verifies and that changing only its signed counter returns the exact `InvalidSignature` diagnostic. It then pins the entry and refuses the same three defects in memory.

## The dispatch gap found in review

Callers reach both entries through `AnchorRegistry`, which calls the `SshSkEd25519Verifier` methods. Review showed that a defect there passed every test. The trial changes one method to turn `InvalidSignature("signature error")` into success through the attachment helper. The whole workspace suite ran with all features on each copy.

| Altered method | At `2648f90`, before the registry test | At the delivered revision |
| --- | --- | --- |
| None | 1116 passed | 1117 passed |
| `verify`, grants | **1116 passed: uncaught** | Only `ssh_sk_registry_propagates_strict_verification_errors` fails, line 1807: got `Ok(..)` |
| `verify_revocation`, revocations | **1116 passed: uncaught** | Only `ssh_sk_registry_propagates_strict_verification_errors` fails, line 1815: got `Ok(..)` |

The altered grant method, applied to a copy. The revocation method is the same with the revocation names.

```rust
match verify_ssh_sk_ed25519(signed) {
    Err(AnchorError::InvalidSignature(message)) if message == "signature error" => {
        let header =
            validate_envelope_header(signed, SSH_SK_ED25519_SCHEME, AssuranceLevel::Passkey)?;
        let proof = VerifiedAnchorProof {
            anchor_id: signed.anchor_id.clone(),
            assurance: header.assurance,
            signer_key: header.signer_key,
            actor_kind: header.actor_kind,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        };
        crate::evidence::attach_authenticator_flags_mandate(
            signed, header.ast, proof, false, false,
        )
    }
    other => other,
}
```

The test sends one valid assertion per act through the default registry, changes only the signed counter, and requires the exact strict-verification error. The [specification](../../specs/132-hf-909/spec.md#clarifications) left the dispatch out of scope and the [interface contract](../../specs/132-hf-909/contracts/README.md#compatibility) planned one new test. This second test answers the review finding and goes beyond both.

The counter fixture is now shared by both new tests. Before changing the counter, it checks that the assertion has the expected bytes and that the original signature verifies strictly.

## Results on the delivered revision

Tested revision: `7b6ded0079e2689b13562b7191882fe35a7cb895`. Everything in this section ran on it, except the parent inventories and parent packaging runs, which are from the first delivery. The commit that updates this record changes nothing else. Toolchain: cargo 1.98.0, offline.

### Every defect on both acts

Each defect was built into its own copy and the three exact tests ran, one test each. "Mandate" is `ssh_sk_mandate_propagates_strict_verification_errors`. "Revocation" is `ssh_sk_revocation_propagates_strict_verification_errors`. "Registry" is `ssh_sk_registry_propagates_strict_verification_errors`. All three pass on the unaltered copy.

| Act | Defect | Trial | Failing test and check | Mandate or revocation, the other one | Registry |
| --- | --- | --- | --- | --- | --- |
| Grant | Ordinary verification, in the entry | `g-ordinary` | Mandate, source comparison, line 1481 | Passes | Passes |
| Grant | Early success | `entry_early_bypass` | Mandate, source comparison, line 1481 | Passes | Fails, line 1807 |
| Grant | Discarded error, in the entry | `g-swallow` | Mandate, source comparison, line 1481 | Passes | Fails, line 1807 |
| Revocation | Ordinary verification, in the entry | `r-ordinary` | Revocation, source comparison, line 1750 | Passes | Passes |
| Revocation | Early success | `r-early` | Revocation, source comparison, line 1750 | Passes | Passes |
| Revocation | Discarded error, in the entry | `r-swallow` | Revocation, changed counter, line 1696: got `Ok(..)`, expected `Err(InvalidSignature("signature error"))` | Passes | Fails, line 1815 |
| Both | Ordinary verification in the shared verifier | `normal` | Mandate, source comparison, line 1481 | Passes | Passes |
| Both | Discarded error in the shared verifier | `suppressed` | Mandate, source comparison, line 1481 | Revocation also fails, line 1696 | Fails, line 1807 |

The three revocation-entry rows are the cells no check covered at the baseline.

An early return for an anchor ID that no fixture uses (`hf909-unused-anchor`) was tried on each act. In the whole SSH test file, 15 tests passed and only that act's guard failed. No valid fixture would have noticed.

### Can attachment succeed after failed strict verification?

**In isolation, yes for both acts. In the delivered code, no for both acts.** `attach_authenticator_flags_mandate` and `attach_authenticator_flags_revocation` check that envelope, act, proof and assertion text agree. They never check the signature. HF-107 states this: "A postcondition is not authentication." Both are private to the crate. The two callers examined here reach them only after `?` on the strict verifier.

A disposable probe gave each act a well-formed envelope with an invalid signature.

| Sources | Grant | Revocation |
| --- | --- | --- |
| Delivered | `Err(InvalidSignature("signature error"))` | `Err(InvalidSignature("signature error"))` |
| `g-swallow` | `Ok`, presence `Verified` | `Err(InvalidSignature("signature error"))` |
| `r-swallow` | `Err(InvalidSignature("signature error"))` | `Ok`, presence `Verified` |

So the caller's `?` is the only protection. The mandate and revocation tests guard it in each entry, and the registry test guards the refusal through the dispatch.

### Test inventory

Counts are the runner's own listing, all packages.

| Revision | Default features | All features | SSH test file |
| --- | --- | --- | --- |
| `552f666` | 961 | 973 | 13 |
| `d019384` | 930 | 942 | 12 |
| Delivered | 1103 | 1115 | 16 |

- Against `552f666`: 0 removed, 142 added. 140 come from HF-107 and two from this story.
- Against `d019384`: 2 removed, 175 added. 173 come from the `552f666` line and two from this story.
- The differences are the same under default and all features. Every name is in the [appendix](#appendix-every-added-test).

| Entry missing at its old place | What happened |
| --- | --- |
| `ssh_sk_signer_from_key_path_resolves_pub_and_companion_without_reading_private_key`, anchors | Replaced by HF-901 in `33d1e71` with `ssh_sk_signer_uses_original_handle_for_signing` and `ssh_sk_ed25519_loads_public_file_with_opaque_comment` |
| `resolve_signer_loads_ssh_sk_pub_and_companion_pub_without_reading_private_key`, CLI | Replaced by HF-901 in `33d1e71` with `resolve_signer_loads_ssh_sk_pub_and_companion_pub` and the read observer below |
| `ssh_sk_companion_lookup_observes_reads_at_both_entry_points`, CLI | Moved in `2345706` from `main_tests.rs` to `ssh_sk_read_observer_tests.rs`. Its runner name did not change, so the listings show no difference. |

SSH test file: `552f666` plus `hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces` (`9d73db2`) plus the revocation and registry tests gives 16.

### Named checks and gates

| Command | Result |
| --- | --- |
| The strict test, the revocation test, the registry test, `ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation`, `ssh_sk_signer_signs_and_verifies_revocation_via_registry`, each by exact name | 1 passed each |
| `cargo test -p handfest-anchors --locked --test ssh_sk_tests` | 16 passed |
| `cargo test -p handfest-cli --locked`, with the HF-901 CLI fixtures and read observer | 107 passed |
| `cargo test -p handfest-core --locked --no-default-features base64::tests` | 2 passed |
| `cargo test --workspace --locked hf107_`, grants and revocations | 136 passed |
| Five HF-105 checks | 297 records, 5 of them summaries |
| `cargo test -p handfest-mcp --locked --test p256_revocation_conformance` | 1 passed |
| HF-105 replay block, unchanged: two runs against the pinned records, with its own refusal controls | Exit 0, no unexpected verdict |
| HF-105 isolated package block, unchanged | Exit 0, 49 passed |
| `cargo fmt --all -- --check` | Exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, and again with `--all-features` | Exit 0 |
| `cargo test --workspace --locked` | 1105 passed, 0 failed, 0 ignored |
| `cargo test --workspace --all-features --locked` | 1117 passed, 0 failed, 0 ignored |
| `./scripts/test-packaging.sh` | **Exit 2 under umask 0077. Exit 0 with 14 checks under umask 022.** See below. |
| Test file diff | 192 lines added against the baseline, 0 deleted, 1816 lines in total. No new ignore, serialization, retry, timeout or lint suppression. |

The suites report two more passes than the inventory because two ledger tests start the test binary again as a child process, and each child prints its own summary.

| HF-105 check | Declared | Executed | Accepted | Refused | Unsupported |
| --- | --- | --- | --- | --- | --- |
| `p256_conformance_nist_sigver` | 15 | 15 | 3 | 12 | 0 |
| `p256_conformance_wycheproof_p1363` | 262 | 241 | 173 | 68 | 21 |
| `p256_conformance_fixture_integrity` | 5 | 5 | 5 | 0 | 0 |
| `p256_conformance_ssh_sk` | 4 | 4 | 2 | 2 | 0 |
| `p256_conformance_webauthn` | 6 | 6 | 1 | 5 | 0 |

### The packaging failure

The delivery sandbox runs with umask 0077. The packaging test then creates a `DEBIAN` directory with mode 0700, and `dpkg-deb` refuses it: `control directory has bad permissions 700 (must be >=0755 and <=0775)`. The same command ran on copies of all three revisions.

| Revision | umask 0077 | umask 022 |
| --- | --- | --- |
| `552f666` | Exit 2 after 8 checks | Exit 0, 14 checks |
| `d019384` | Exit 2 after 8 checks | Exit 0, 14 checks |
| Delivered | Exit 2 after 8 checks | Exit 0, 14 checks |

This story does not cause it and does not change the script.

## Limits

- The source comparisons bind the two entries and the shared verifier. They do not bind `parse_sshsig_blob`, `build_sk_signed_data` or the attachment helpers.
- The dispatch is checked at runtime only. The registry test catches a discarded signature error there. It cannot see ordinary verification in the dispatch or a branch that its fixtures never take.
- They fail on any edit to those functions, including a harmless one. Redo the line mapping before changing a pinned text.
- The attachment helpers have other callers in `ssh_sk_p256.rs`, `webauthn_p256.rs` and `fido2.rs`. Those schemes are outside this story and were not examined.
- No runtime test here tells strict from ordinary verification. Only the source comparison does.
- Fixtures use synthetic software keys. No device was used, and the packaging checks ran on Linux only.
- Raw logs and copy diffs are not committed. The [quickstart](../../specs/132-hf-909/quickstart.md) reproduces them, except the [dispatch trial](#the-dispatch-gap-found-in-review), whose defect is printed above, the registry column of the defect matrix and the unused-anchor trial. Its named-checks loop does not select the registry test.
- The registry test goes beyond the approved plan, which named one new test. Review asked for it. `change_signed_counter` repeats part of an older helper, because this story may not edit existing test lines.

## If another story merges first

| Story | Recheck |
| --- | --- |
| HF-110 | Base and parents, ledger inventory, all gates |
| HF-910 | The same, and whether temporary test files must still be kept in memory. This checkout has no HF-910 brief, so its effect is unknown. |
| HF-907 | Base and parents, approver inventory, all gates |
| HF-904 | Base and parents, inventory, packaging checks, all gates |

For any of them, compare the three blobs under [Revisions](#revisions). The test file blob now also includes this story's added lines. A change to `ssh_sk.rs` or `evidence.rs` reopens the derivation and every trial. A change to the test file reopens the trials and the inventory.

## Integration with main

The operator merged main `a5c4eb9fea6bb54c58dc34999d622922454ceba4` on 23 December 2026 and repeated the gates on the merged tree. `ssh_sk.rs`, `evidence.rs` and the SSH test file on main are the blobs under [Revisions](#revisions), so no trial is reopened. Main brought HF-908's tests, four HF-107 guard tests, SQLite 3.54.1, serde_json 1.0.157, minimum Rust 1.89 and two corrected timing tests.

| Gate on the merged tree | Result |
| --- | --- |
| Format, Clippy with default and all features | Exit 0 |
| `cargo test --workspace --locked` | 1109 passed, 0 failed |
| `cargo test --workspace --all-features --locked` | 1121 passed, 0 failed |
| Core without default features: tests, Clippy, `thumbv7em-none-eabihf` check | 226 passed, exit 0, exit 0 |
| Hook suite | Exit 0 |
| `./scripts/test-packaging.sh`, umask 022 | Exit 0, 14 checks |

Main alone gives 1107 and 1119 passes, so the two tests of this story are the only difference. Temporary test files were in memory. HF-110, HF-910, HF-907 and HF-904 are still not merged, and their rows above stay open.

## Appendix: every added test

Grouped by the commit that introduced each name. All-features listing.

<details><summary>Added since 552f666 (142)</summary>

**`9d73db2`** feat(hf-107): separate verified identity, signature, seal and authenticator evidence (T001-T032) (100)

- anchors src/lib.rs: `ssh_sk_p256::tests::hf107_ssh_sk_p256::hf107_ssh_sk_p256_human_org_attributed_flags_binding_and_namespaces`, `webauthn_p256::tests::hf107_webauthn_p256::hf107_webauthn_decoded_size`, `webauthn_p256::tests::hf107_webauthn_p256::hf107_webauthn_human_org_attributed_pinned_custom_origin_and_flags`
- anchors tests/fido2_tests.rs: `hf107_fido2::hf107_fido2_flag_bit_patterns_unrelated_bits_and_revocation`
- anchors tests/openpgp_tests.rs: `hf107_openpgp::hf107_openpgp_human_and_org_both_acts_unattached_and_all_requirements_absent`
- anchors tests/piv_tests.rs: `hf107_piv_human_and_org_both_acts_unattached_and_all_requirements_absent`
- anchors tests/ssh_sk_tests.rs: `hf107_ssh_sk_ed25519::hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces`
- anchors tests/verified_evidence_tests.rs: `assertions::hf107_assertion_binding_direct_registry_matched_and_stale`, `assertions::hf107_assertion_binding_fido2_and_unregistered_custom`, `assertions::hf107_assertion_binding_outer_chain_and_revocation_paths`, `assertions::hf107_attachment_postconditions_callback_and_syntax_errors`, `assertions::hf107_attachment_postconditions_legacy_precedence_and_pre_reseal`, `assertions::hf107_attachment_postconditions_malformed_hex_stages`, `assertions::hf107_attachment_postconditions_shape_vs_words_and_bounds`, `assertions::hf107_attachment_postconditions_words_and_wrong_envelope`, `assertions::hf107_bulk_and_snapshot_distinct_and_same_id_orders`, `assertions::hf107_bulk_and_snapshot_same_id_replacement_and_merge`, `assertions::hf107_concurrent_results_early_failure_and_stuck_child_deadline`, `assertions::hf107_concurrent_results_grants`, `assertions::hf107_concurrent_results_revocations`, `compatibility::hf107_downstream_examples`, `compatibility::hf107_v1_envelopes_48_literal_codec_controls`, `compatibility::hf107_v1_envelopes_canonical_assurances_and_actor_kinds`, `compatibility::hf107_v1_envelopes_delayed_key_proof_18_comparisons`, `compatibility::hf107_v1_envelopes_fido2_max_size_excess_and_rp_hash`, `compatibility::hf107_v1_envelopes_historical_authorization_36_matrix`, `compatibility::hf107_v1_envelopes_historical_authorization_nonempty_36`, `compatibility::hf107_v1_envelopes_historical_raw_vectors_and_serde_guards`, `compatibility::hf107_v1_envelopes_key_revocation_90_and_delayed_18_comparisons`, `compatibility::hf107_v1_envelopes_noncanonical_labels_postconditions_and_canonical_kinds`, `compatibility::hf107_v1_envelopes_org_and_attributed_fido2_and_ed25519_matrix`, `compatibility::hf107_v1_envelopes_org_and_attributed_fido2_matrix`, `compatibility::hf107_v1_envelopes_positional_and_48_literal_codec_controls`, `compatibility::hf107_v1_envelopes_serde_unknown_and_duplicate_assurance`, `compatibility::hf107_v1_envelopes_structural_equality_and_bidirectional_inequality`, `properties::hf107_requirement_matrix_decoded_subject_and_property_mismatch`, `properties::hf107_requirement_matrix_decoded_subject_mismatch`, `properties::hf107_requirement_matrix_dual_claims_and_swapped_issuer_statements`, `properties::hf107_requirement_matrix_non_signature_does_not_satisfy_signature`, `properties::hf107_requirement_matrix_qes_label_still_refused_on_ed25519`, `properties::hf107_requirement_matrix_revocation_seal_authority`, `properties::hf107_requirement_matrix_revocation_sig_authority`, `properties::hf107_requirement_matrix_wallet_and_qes_isolation`, `properties::hf107_subject_components_human_and_org_peers`, `properties::hf107_subject_components_org_competing_and_agent_service`, `properties::hf107_subject_components_org_peer_mismatch`, `properties::hf107_subject_components_registry_qualified_order`, `properties::hf107_subject_components_sig_seal_union_32_cases`, `properties::hf107_subject_components_wrong_kind_and_origin_precedence`
- approver tests/socket_and_client_tests.rs: `hf107_approver::hf107_approver_evidence_bounded_peer_cancel_and_stuck_child`, `hf107_approver::hf107_approver_evidence_issuer_and_subject_controls`, `hf107_approver::hf107_approver_evidence_matched_and_swapped_both_origins`, `hf107_approver::hf107_approver_evidence_signed_subject_controls_both_directions`, `hf107_downstream_client_error_example`
- cli src/main.rs: `tests::hf107_cli_unit::hf107_cli_cutoffs_production_snapshot_identical_proofs`, `tests::hf107_cli_unit::hf107_cli_cutoffs_production_snapshot_unequal_ends_and_identical_proofs`, `tests::hf107_cli_unit::hf107_file_refusals_and_ledger_classifiers`, `tests::hf107_cli_unit::hf107_ledger_classifiers`, `tests::hf107_cli_unit::hf107_stored_signature_refusal`, `tests::hf107_downstream_ledger_error_example`
- cli tests/revocation_cli_tests.rs: `hf107_cli_int::hf107_authenticated_writes_fido2_and_claims_only`, `hf107_cli_int::hf107_cli_cutoffs_companion`, `hf107_cli_int::hf107_cli_cutoffs_identical_proofs`, `hf107_cli_int::hf107_cli_cutoffs_orig_and_empty`, `hf107_cli_int::hf107_cli_cutoffs_unequal_ends`, `hf107_prepare_reads_candidate`, `hf107_write_and_read_row`
- core doc: `crates/handfest-core/src/evidence.rs - evidence::attach_mandate (line 340)`, `crates/handfest-core/src/evidence.rs - evidence::attach_mandate (line 374)`, `crates/handfest-core/src/evidence.rs - evidence::attach_revocation (line 444)`, `crates/handfest-core/src/evidence.rs - evidence::attach_revocation (line 479)`
- core src/lib.rs: `envelope::tests::hf107_hex_length_boundaries_exact_and_bounded`, `envelope::tests::hf107_hex_length_boundaries_framing_and_error_display`, `evidence::tests::hf107_opaque_debug`, `evidence::tests::hf107_sealing_and_binding_error_display_and_sources`
- core tests/evidence_tests.rs: `hf107_cnl_required_lines`, `hf107_sealing_and_binding_act_signer_and_proof_fields`, `hf107_sealing_and_binding_direct_target_mandate`, `hf107_sealing_and_binding_direct_target_revocation`, `hf107_sealing_and_binding_first_attachment_and_empty_tokens`, `hf107_sealing_and_binding_individual_proof_mismatches`, `hf107_sealing_and_binding_org_seal_and_ordinary_sig_claim`, `hf107_sealing_and_binding_proof_shape_and_already_attached`, `hf107_sealing_and_binding_remaining_subject_and_sig_claim_branches`, `hf107_sealing_and_binding_simultaneous_shape_and_already_attached`, `hf107_sealing_and_binding_subject_order_and_wrong_kind`, `hf107_sealing_and_binding_view_free_projection_mandate`, `hf107_sealing_and_binding_view_free_projection_revocation`, `hf107_sealing_and_binding_view_hex_and_inclusive_bounds`, `hf107_sealing_and_binding_within_origin_claimed_subject_order`, `hf107_sealing_and_binding_within_origin_subject_order`, `hf107_sealing_and_binding_wrong_kind_origin_precedence`, `hf107_typed_spellings`
- ledger tests/revocation_tests.rs: `hf107_ledger_compat::hf107_row_compatibility_20_pairs_and_corrupt_precedence`, `hf107_ledger_compat::hf107_row_compatibility_pinned_sql_duplicate_conflict_and_corrupt`
- mcp tests/round11_tests.rs: `hf107_mcp::hf107_forwarded_evidence_issuer_statement_variants`, `hf107_mcp::hf107_forwarded_evidence_matched_and_legacy_only_grant_and_revocation`, `hf107_mcp::hf107_forwarded_evidence_refusals_and_issuer_variants`, `hf107_mcp::hf107_forwarded_evidence_signed_subject_controls_both_directions`
- pep tests/pep_tests.rs: `hf107_pep_tests::hf107_replacement_preserves_attached_evidence_and_recovers_on_empty_chain`

**`e7e8150`** Bind HF-107 BY-source, typed-cause and window-start refusals and close whole-function coverage gaps (15)

- anchors src/lib.rs: `ssh_sk_p256::tests::hf107_ssh_sk_p256::hf107_ssh_sk_p256_refuses_runner_output_and_malformed_envelopes`
- anchors tests/anchors_tests.rs: `hf107_anchor_error_display_and_source`, `hf107_revocation_adapters_refuse_header_text_and_packet`
- anchors tests/verified_evidence_tests.rs: `assertions::hf107_attachment_postconditions_revocation_by_source`, `compatibility::hf107_downstream_resolver_rejects_each_unusable_candidate`
- approver tests/socket_and_client_tests.rs: `hf107_approver::hf107_approver_evidence_each_window_bound_must_match`, `hf107_approver::hf107_approver_evidence_verifier_refusal_keeps_typed_cause`, `hf107_approver::hf107_client_error_display_and_source`
- cli tests/revocation_cli_tests.rs: `hf107_check_refuses_bad_facts_and_missing_chain`, `hf107_verify_judges_revocations_by_system_clock_without_now`, `hf107_verify_refuses_parented_root_missing_input_and_bad_now`
- core tests/evidence_tests.rs: `hf107_cnl_actor_clause_refusals`, `hf107_cnl_delegation_action_and_resource_clause_refusals`, `hf107_cnl_spaces_end_key_and_action_tokens`
- ledger tests/revocation_tests.rs: `hf107_ledger_compat::hf107_row_record_refuses_damaged_ledger_state`

**`3581cdd`** Bind HF-107 revocation window-start, scheme and bulk-insert refusals and clock and count faults (5)

- anchors tests/anchors_tests.rs: `hf107_bulk_revocations_refuse_entry_the_snapshot_rejects`, `hf107_direct_revocation_verifiers_refuse_foreign_scheme`, `hf107_revocation_each_window_bound_must_match`
- cli src/main.rs: `tests::hf107_cli_unit::hf107_verify_refuses_unusable_system_clock`
- ledger src/lib.rs: `sqlite::tests::hf107_revocation_count_fault_refuses_insert`

**`93622de`** Exercise evidence errors, presence claims, required headers and ledger-read refusals (4)

- anchors tests/anchors_tests.rs: `hf107_checked_empty_binding_preserves_error_and_source`
- cli src/main.rs: `tests::hf107_checked_empty_revocation_source_fails_before_verification`
- core src/lib.rs: `evidence::tests::hf107_checked_empty_required_header_keeps_the_missing_line_and_cursor`
- core tests/evidence_tests.rs: `hf107_checked_empty_claims_distinguish_presence_alone`

**`0841135`** Correct HF-107 review findings across core, anchors, CLI, PEP and ledger tests (4)

- anchors src/lib.rs: `evidence::tests::hf107_authenticator_flag_helpers_propagate_checked_view_refusal`
- anchors tests/verified_evidence_tests.rs: `assertions::hf107_authenticate_evidence_malformed_signature_vectors`
- cli src/main.rs: `tests::hf107_cli_unit::hf107_cli_error_propagation`
- core src/lib.rs: `envelope::tests::hf107_payload_capacity_allocation_limit`

**`3bf34a2`** Bind HF-107 downstream probes to candidate builds and split FIFO sidecar test (3)

- anchors tests/verified_evidence_tests.rs: `compatibility::hf107_downstream_examples_ignore_stale_pairs_when_current_build_present`
- approver tests/socket_and_client_tests.rs: `hf107_downstream_client_error_ignores_stale_metadata`
- cli src/main.rs: `tests::hf107_downstream_ledger_error_ignores_stale_metadata`

**`13423d9`** Consolidate HF-107 Cargo artifact resolution and cover mixed layouts (3)

- anchors tests/verified_evidence_tests.rs: `compatibility::hf107_downstream_examples_mixed_layout_uses_active_build_unit`
- approver tests/socket_and_client_tests.rs: `hf107_downstream_client_error_mixed_layout_uses_active_build_unit`
- cli src/main.rs: `tests::hf107_downstream_ledger_error_mixed_layout_uses_active_build_unit`

**`2a4064a`** Isolate both assertion inquiries and both claim-source directions on each act (3)

- anchors tests/verified_evidence_tests.rs: `properties::hf107_requirement_matrix_dual_claims_and_swapped_issuer_statements_revocation`
- core tests/evidence_tests.rs: `hf107_sealing_and_binding_view_free_projection_mandate_satisfies`, `hf107_sealing_and_binding_view_free_projection_revocation_satisfies`

**`bf2b4b7`** Exercise exact envelope and timestamp outcomes at both HF-107 act boundaries (2)

- anchors tests/verified_evidence_tests.rs: `assertions::hf107_attachment_postconditions_exact_syntax_and_competing_faults`, `compatibility::hf107_v1_envelopes_inclusive_limits_and_invalid_shapes`

**`991d4b2`** Guard strict SSH-SK verification errors on the revocation entry (1)

- anchors tests/ssh_sk_tests.rs: `ssh_sk_revocation_propagates_strict_verification_errors`

**`7b6ded0`** Bind strict SSH-SK refusals through the registry on both acts (1)

- anchors tests/ssh_sk_tests.rs: `ssh_sk_registry_propagates_strict_verification_errors`

**`3bb3164`** Replay authoritative cutoff pairs and prove atomic write refusals on both claim paths (1)

- cli src/main.rs: `tests::hf107_cli_unit::hf107_cli_cutoffs_self_renunciation_all_sources`

</details>

<details><summary>Added since d019384 (175)</summary>

**`e75dd8e`** Implement HF-109 versioned decision receipts and evidence commitment (96)

- core src/lib.rs: `receipt::codec::tests::collection_reservation_traces`, `receipt::codec::tests::destination_layout_boundaries_and_actual_decode_injection`, `receipt::codec::tests::private_accumulator_and_sealing_match_oracle_across_scales_and_orders`, `receipt::codec::tests::private_accumulator_unequal_length_keys_and_group_orders`, `receipt::codec::tests::protected_refusal_variants_retain_their_wire_codes`, `receipt::codec::tests::utf8_reader_capacity_and_copy_traces`, `receipt::codec::tests::wire_count_conversion_and_recovery`
- core tests/receipt_v2_codec_tests.rs: `legacy_denial_reason_is_available_only_through_typed_receipt_fields`, `legacy_public_error_projections_keep_their_typed_ast_causes`, `raw_inputs_have_value_independent_debug_output`, `rehashed_corrupt_domain_is_rejected_before_receipt_version_parsing`, `t005_frozen_one_sum_and_two_sum_vectors_and_inverse_order_refusal`, `t005_t006_repeated_chain_ids_and_max_scale_zero_mantissa`, `t005_t006_unequal_length_keys_and_five_noncanonical_permutations`, `t006_all_five_display_contracts`, `t006_complete_wire_code_table_0_through_255`, `t006_decoder_timestamp_matrix_and_request_sum_key_grammar`, `t006_domain_shape_matrix_and_synthetic_v2_cursor_links`, `t006_exhaustive_raw_and_freshly_hashed_prefix_truncation_sweeps`, `t006_framing_and_receipt_error_display_contracts`, `t006_redacted_actor_charge_key_and_decimal_diagnostics_and_v2_views`, `t006_redacted_decimal_diagnostic_and_v2_views`, `t006_request_and_sum_key_grammar_and_second_actor_scheme`, `t006_signed_and_noncanonical_decimals_and_empty_permit_chain`, `t006_single_charge_and_verdict_mutations_against_original_hash`, `t006_single_field_mutations_against_original_hash_all_fail`, `t006_surplus_body_byte_trailing_bytes_before_hash_check`, `t006_synthetic_v2_cursor_links_and_tip_matrix`, `t006_unterminated_prefixes_and_option_verdict_flags`, `t006_version_header_short_domain_and_flag_matrix`
- core tests/receipt_v2_evidence_tests.rs: `t015_consulted_value_and_identity_mutation_changes_digest`, `t015_final_genesis_max_decimal_and_boolean_vectors`, `t015_five_final_genesis_evidence_and_frame_vectors`, `t015_isolated_scope_18_and_scope_20_absence_vs_explicit_zero`, `t015_isolated_scope_20_sum_absence_vs_explicit_zero`, `t015_multi_item_permit_denial_empty_pregate_and_consulted_sensitivity`, `t015_t016_all_four_root_proof_actor_kinds_and_human_restore`, `t015_t016_distinct_prior_substitution_and_unused_input_invariance`, `t015_t016_per_hop_call_priors_and_all_four_proof_actor_kinds`, `t015_wrong_type_tag_isolation_int_ts_and_bool`, `t016_competing_authoritative_revocations_parity_and_short_circuit`, `t016_confidential_markers_absent_from_encoded_bytes_and_diagnostics`, `t016_empty_and_disjoint_revocations_and_pre_revocation_actor_refusal`, `t016_expired_revocation_proof_parity_and_unread_expiry`, `t016_pre_revocation_actor_refusal_omits_scope_12_for_all_snapshots`, `t016_revocation_non_authoritative_and_competing_authoritative_parity`, `t016_unused_facts_priors_assurance_and_disjoint_revocations_invariance`
- core tests/receipt_v2_gate_tests.rs: `hf109_mixed_reference_frames`, `marked_request_fields_survive_the_wire_but_never_appear_in_diagnostics`, `string_prefix_is_evaluated_after_the_fact_type_check`, `t013_asymmetric_two_hop_and_distinct_same_key_priors`, `t013_max_positive_i128_decimal_scale_zero_permit`, `t013_mixed_quotas_28_place_delta_zero_vs_absent_and_scale_invariance`, `t013_raw_evaluated_request_fields_on_permit`, `t013_t014_max_decimal_and_repeated_call_bounds`, `t013_t014_repeated_sum_bounds_three_sum_priors_and_raw_evaluated_requests`, `t013_three_sum_priors_in_one_mandate_permit`, `t014_constructor_and_revocation_clock_boundaries`, `t014_empty_chain_clock_cases_on_real_gate`, `t014_facts_from_gt_predicate_and_zero_width_revocation_proof`, `t014_linked_evaluated_denial_after_two_sum_genesis_and_recovery`, `t014_linked_evaluated_denial_and_two_hop_root_vs_child_failures`, `t014_linked_pregate_rejected_text_inclusive_timestamps_and_empty_chain_clocks`, `t014_pregate_exact_rejected_request_text_six_trials`, `t014_pregate_inclusive_timestamps_and_exact_rejected_text`, `t014_raw_evaluated_request_fields_on_three_reached_denials`, `t014_three_sum_priors_isolated_limit_crossings_and_restore`
- core tests/receipt_v2_refusal_tests.rs: `t014_attenuation_structural_and_hop_overflow_refusals`, `t014_call_and_sum_quota_first_refusals_codes_20_21_and_23_through_28`, `t014_child_action_selector_refusal_and_merge_permit`, `t014_child_resource_and_action_selector_refusals`, `t014_predicate_contradictions_at_attenuation`, `t014_predicate_first_refusals_codes_16_through_19`, `t014_proof_metadata_and_validity_all_ten_subbranches`, `t014_request_shape_and_selector_precedence`, `t014_runtime_structure_clock_and_actor_refusals`, `t014_selector_precedence_five_rows`, `t014_selector_precedence_four_refusals`, `t016_competing_key_revocations_root_and_leaf`, `t016_competing_mandate_and_key_subjects_priority`, `t016_cyclic_key_authority_change`, `t016_shared_key_visits_permit_sets`, `t016_skipped_candidates_before_later_denial`, `t016_skipped_mandate_revocations_role_0_series`, `t016_three_hop_matched_child_mandate`, `t016_three_hop_middle_issuer_revoking_leaf_key`
- ledger tests/receipt_version_compatibility_tests.rs: `t017_current_v1_emission_matches_prepared_revision_checkpoints`, `t017_current_v1_pregate_emission_matches_prepared_checkpoint`, `t017_downgrade_precedence_hash_before_version_before_link_and_recovery`, `t017_frozen_v1_empty_id_pregate_denial_and_empty_permit_refusal`, `t017_frozen_v1_prefix_mixed_cursor_regression_recovery_and_empty_id_denial`, `t017_frozen_v1_prefix_two_v2_successors_and_repeated_version_regression`, `t017_public_v2_evaluated_denial_extends_frozen_v1_prefix`, `t017_public_v2_pregate_denial_extends_frozen_v1_prefix`, `t017_public_v2_producers_extend_frozen_v1_prefix_without_mutating_sqlite`, `t017_v2_reference_fixture_loader_rejects_malformed_missing_extra_and_duplicate_rows`

**`c981563`** Add offline NIST and Wycheproof P-256 conformance checks (25)

- anchors tests/p256_conformance.rs: `fixture_validation_attributes_malformed_manifest_suite`, `fixture_validation_binds_source_digests`, `fixture_validation_preserves_nist_source_location_and_reason`, `fixture_validation_preserves_wycheproof_context`, `fixture_validation_rejects_duplicate_case_id`, `fixture_validation_rejects_duplicate_manifest_keys`, `fixture_validation_rejects_duplicate_raw_disposition`, `fixture_validation_rejects_empty_selection`, `fixture_validation_rejects_inconsistent_counts`, `fixture_validation_rejects_ineligible_wycheproof_exclusion`, `fixture_validation_rejects_invalid_expected_outcome`, `fixture_validation_rejects_invalid_suite_evidence`, `fixture_validation_rejects_label_status_mismatch`, `fixture_validation_rejects_mismatched_source_file_identity`, `fixture_validation_rejects_missing_conditional_rationale`, `fixture_validation_rejects_missing_decision`, `fixture_validation_rejects_reordered_inventory`, `fixture_validation_rejects_trailing_json`, `fixture_validation_rejects_unknown_verdict_label`, `fixture_validation_rejects_unmatched_decision`, `fixture_validation_rejects_wycheproof_source_metadata`, `nist_explicit_digest_passes_verbatim`, `p256_conformance_fixture_integrity`, `p256_conformance_nist_sigver`, `p256_conformance_wycheproof_p1363`

**`f89f3a5`** Measure interval membership and prove decimal cardinality and gate attenuation boundaries (15)

- core src/lib.rs: `ast::decimal::discrete_count_contract::adjacent_and_skipped_bands`, `ast::decimal::discrete_count_contract::inclusive_partial_lengths_and_checked_sum`, `ast::decimal::discrete_count_contract::scale_precedes_order_and_equivalent_encodings_count_once`, `lattice::domain::interval_probe_counts::decimal_adjacent_pair`, `lattice::domain::interval_probe_counts::decimal_interior_gap`, `lattice::domain::interval_probe_counts::decimal_nonadjacent`, `lattice::domain::interval_probe_counts::decimal_undersized`, `lattice::domain::interval_probe_counts::decimal_width`, `lattice::domain::interval_probe_counts::integer_billion`, `lattice::domain::interval_probe_counts::integer_coverage_and_gap`, `lattice::domain::interval_probe_counts::integer_full_width`, `lattice::domain::interval_probe_counts::integer_one_over_capacity`
- core tests/gate_tests.rs: `gate_wide_integer_interval_attenuation`
- core tests/lattice_tests.rs: `lattice_bounded_decimal_transitions_and_interior_gap`, `lattice_bounded_integer_cardinality_and_contradiction`

**`98b9de4`** Prove revocation order, restart and denial invariants through CLI, SQLite and MCP (10)

- cli tests/revocation_cli_tests.rs: `duplicate_cutoffs::restarting_does_not_promote_the_transient_file`, `duplicate_cutoffs::same_id_does_not_skip_signature_binding_or_window_validation`, `duplicate_cutoffs::valid_file_cannot_hide_corrupt_history_or_unauthenticated_stored_signature`, `duplicate_cutoffs::verify_and_check_agree_for_each_target_file_order_and_storage_assignment`
- ledger tests/revocation_tests.rs: `duplicate_cutoffs::both_decisions_share_the_earliest_cutoff_in_either_order_and_source`, `duplicate_cutoffs::corrupt_history_rejects_both_decisions_before_any_write`, `duplicate_cutoffs::each_denial_adds_one_attributed_receipt_and_preserves_every_hops_usage`, `duplicate_cutoffs::reopening_preserves_the_original_envelope_without_promoting_transient_data`
- mcp tests/revocation_mcp_tests.rs: `duplicate_cutoffs::discovery_honors_either_earlier_proof_without_writing_receipts_or_charges`, `duplicate_cutoffs::mapped_and_unmapped_denials_reference_their_receipts_and_never_reach_upstream`

**`33d1e71`** Exercise SSH-SK public file selection, strict verification and CLI fixture contracts (5)

- anchors tests/ssh_sk_tests.rs: `ssh_sk_ed25519_loads_public_file_with_opaque_comment`, `ssh_sk_mandate_propagates_strict_verification_errors`, `ssh_sk_signer_uses_original_handle_for_signing`
- cli src/main.rs: `tests::resolve_signer_loads_ssh_sk_pub_and_companion_pub`, `tests::ssh_sk_read_observer::ssh_sk_companion_lookup_observes_reads_at_both_entry_points`

**`f0ca288`** Add pre-signed SSH-SK and WebAuthn P-256 adapter cases and refusal regressions (5)

- anchors src/lib.rs: `ssh_sk_p256::tests::p256_conformance_ssh_sk`, `ssh_sk_p256::tests::ssh_p256_checks_revocation_fields_before_verification`, `ssh_sk_p256::tests::ssh_p256_signer_checks_software_runner_results`, `ssh_sk_p256::tests::ssh_sk_p256_presigned_revocation_emits_envelope`, `webauthn_p256::tests::p256_conformance_webauthn`

**`53a34f7`** Apply the earliest admitted revocation cutoff in snapshots and both matchers (5)

- core tests/revocation_tests.rs: `competing_applicable_distinct_ids_pin_hop_target_and_id_precedence`, `earliest_cutoff_mandate_and_key_targets_all_us1_times_orders_and_rewind`, `same_id_admission_validates_before_lookup_and_preserves_snapshot`, `tied_cutoffs_retain_incumbent_and_match_single_statement_controls`, `unrelated_unauthorized_and_separate_applicable_ids`

**`4d0b71c`** Refuse unknown P-256 manifest suites and source fields and test every loader refusal (3)

- anchors tests/p256_conformance.rs: `fixture_validation_rejects_malformed_manifest_structure`, `fixture_validation_rejects_malformed_nist_fields`, `fixture_validation_rejects_malformed_wycheproof_fields`

**`c112807`** Exercise unbounded and nonnumeric interval refusal and the private defensive guards (3)

- core src/lib.rs: `lattice::domain::interval_probe_counts::defensive_reversed_bounds_refuse_before_lookup`, `lattice::domain::interval_probe_counts::incomplete_and_string_bounds_do_not_prove_membership`, `lattice::domain::interval_probe_counts::refuses_empty_parent_before_lookup`

**`fb754e0`** Prove revocation denials leave initial quotas intact before rewind (HF-905) (2)

- ledger tests/revocation_tests.rs: `duplicate_cutoffs::denial_only_audit_rejects_call_row_without_permit`, `duplicate_cutoffs::denial_only_audit_rejects_sum_row_without_permit`

**`991d4b2`** Guard strict SSH-SK verification errors on the revocation entry (1)

- anchors tests/ssh_sk_tests.rs: `ssh_sk_revocation_propagates_strict_verification_errors`

**`7b6ded0`** Bind strict SSH-SK refusals through the registry on both acts (1)

- anchors tests/ssh_sk_tests.rs: `ssh_sk_registry_propagates_strict_verification_errors`

**`ba8f4c6`** Bind HF-109 receipt checks to full frames and v1 parity (1)

- core tests/receipt_v2_codec_tests.rs: `v1_inputs_keep_rendered_text_and_refuse_empty_permits_and_downgrades`

**`c71608d`** Prove the call counter limit and digest byte identity for HF-109 (1)

- core tests/receipt_v2_refusal_tests.rs: `t016_call_counter_reaches_u64_max_then_refuses_overflow`

**`795e2bf`** Read every field of HF-109 mixed-history receipts and views (1)

- ledger tests/receipt_version_compatibility_tests.rs: `t017_every_v2_reference_row_decodes_to_its_literal_fields`

**`6980b41`** Check a pre-signed SSH-SK P-256 revocation through the MCP snapshot (1)

- mcp tests/p256_revocation_conformance.rs: `ssh_sk_p256_revocation_reaches_mcp_snapshot`

</details>

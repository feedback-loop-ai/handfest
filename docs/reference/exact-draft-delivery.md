# Exact-draft approval delivery record

HF-210 shows with a local example that what leaves is the one draft that its sender approved, at most once for each durable claim, or nothing. The [guide](../guides/exact-draft-approval.md) describes the order and its limits. This record holds what was observed, what stays unproved, which sentences were corrected, what other stories must recheck and which documents are stale. The example sends no mail, and nothing here says that any service supports this order.

| Revision | Full SHA |
| --- | --- |
| Planning base | `038eacac7dc6b30572283941eaf3b4012b2c21e6` |
| Last change to code and tests, gates, coverage and guard trials measured here | `c5a3a088dcec33b8d7b441a08257e22ccbeed932` |

Every result was observed on 24 December 2026 by the implementer on Linux, with synthetic data, disposable keys and no network. The commits after the measured revision add the document check, this record and completion marks only.

## Result

All cases are in the target `hf210` of `handfest-pep`.

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `draft_cases::frozen_vectors`, `dispatch_cases::one_send_one_permit_one_charge`, `approval_cases::the_agents_or_another_keys_signature_sends_nothing`, `another_kind_name_or_attribute_is_refused`, `a_policy_with_another_owner_refuses_at_admission` and `an_empty_window_is_a_signature_refusal` |
| SC-002 | Met | The cases of `review_cases`, `leak_cases::markers_appear_nowhere_forbidden`, `outbox_modes`, `every_draft_refusal_is_a_fixed_text` and `every_outcome_and_failure_is_a_fixed_text`, and `draft_cases::blinding_changes_the_digest` |
| SC-003 | Met | `draft_cases::each_item_changes_the_digest` and `order_and_domain_case_do_not`, `approval_cases::each_edit_is_refused_with_nothing_changed` and `other_content_under_the_approved_bytes_is_refused` |
| SC-004 | Met | The cases of `change_cases`, `approval_cases::a_grant_without_a_digest_is_refused` and `handfest_denies_another_digest` |
| SC-005 | Met | `draft_cases::each_refused_input_has_its_cause`, `each_refused_attachment_has_its_cause`, `bounds_and_one_beyond`, `malformed_addresses_are_refused`, `a_proposal_cannot_name_identity_or_blinding` and `two_drafts_of_one_proposal_differ` |
| SC-006 | Met | `retry_cases::a_stop_after_each_step`, `a_dead_process_after_each_step`, `two_attempts_one_call`, `two_admissions_one_intent`, `a_second_publication_changes_nothing`, `a_file_in_the_way_of_an_intent_is_a_fault`, `intent_is_durable_before_the_first_call`, `an_unusable_outbox_is_a_store_failure`, `a_dispatch_without_an_intent_is_named`, `a_claim_that_cannot_be_made_sends_nothing`, `an_unwritable_outcome_is_not_sent_again`, `an_unusable_key_file_records_nothing` and `a_retry_uses_the_key_file_of_the_intent` |
| SC-007 | Met | `approval_cases::another_identity_is_another_draft`, `retry_cases::other_content_under_a_used_identity`, `a_second_identity_is_denied_and_uncharged` and `a_later_signature_does_not_revive` |
| SC-008 | Met | The four cases of `revoke_cases` |
| SC-009 | Met | `dispatch_cases::the_resource_gate_refuses_the_approval`, `leak_cases::the_example_names_no_gate_and_no_socket`, and the shared support, which asserts at the end of each case that no approval has more than one charge |
| SC-010 | Met | The cases of `provider_cases` |
| SC-011 | Met | `example_cases::prints_exactly_these_lines`, and the next sections |

## Gates

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --offline --workspace --all-targets --locked -- -D warnings`, also with `--all-features` | 0 | |
| `cargo test --workspace --locked --offline --no-fail-fast` | 0 | 2604 |
| The same with `--all-features` | 0 | 2630 |
| `cargo test --offline --locked -p handfest-pep --test hf210` | 0 | 71 |
| `cargo run --offline --locked -p handfest-pep --example draft_send` | 0 | |
| `cargo +1.89.0 check --offline --locked -p handfest-pep --all-targets`, the oldest supported compiler | 0 | |
| `python3 scripts/check-hf210-documents.py`, also with `--self-test` | 0 | |
| The unchanged checks of HF-202, HF-203, HF-205, HF-206, HF-207, HF-208 and HF-212, each with `--self-test` | 0 | |

No test failed and none was ignored in these runs. `hf903_http_tests`, which is sensitive to load and belongs to HF-103, passed in both workspace runs.

The example prints the review that the sender reads between two marker lines, and then these lines. None of them holds a bcc address, a subject or a body.

```text
The approved send: accepted by the provider
  provider calls so far: 1
The same send asked for again: accepted by the provider
  provider calls so far: 1
An edited draft under that approval: refused: the signed text does not approve this draft
Another send, revoked after its claim: not handed off: RevokedMandate
  provider calls so far: 1
Effects at the provider, which is a fake and sends no mail: 1
```

### What stayed the same

* The unchanged-library check of the [quickstart](../../specs/083-hf-210/quickstart.md#unchanged-library-check) passes: no manifest, lock file or library source differs from the planning base, and no library source is new. On a disposable copy it failed for a changed source and for an added one.
* `git diff --diff-filter=MDR --name-only` against the planning base names four documents and no test. No test, assertion or timeout was removed, relaxed, ignored, serialized or retried.
* At the measured revision the largest example file has 375 lines and the largest test file 635. Clippy enforces the limits on functions. No lint is suppressed.
* A process may keep at most 64 descriptors of ledgers that are opened for reading only while a ledger is open for writing. The concurrent cases together passed that, so their shared support audits through a writable handle. No case was serialized for it.

## Coverage of added code

Measured with `cargo +nightly-2026-10-22 llvm-cov --offline --locked --branch -p handfest-pep --test hf210 --no-default-ignore-filename-regex`, which exited 0 with 71 tests passed. The help of `cargo-llvm-cov` 0.9.1 does not list the last flag. The tool accepts it: with it the report holds the ten measured files of the example, and without it none. **1120 of 1123 lines and 104 of 104 branch arms were reached.**

| File | Lines | Branch arms |
| --- | ---: | ---: |
| `approval.rs` | 70 of 70 | 2 of 2 |
| `codec.rs` | 145 of 145 | 14 of 14 |
| `draft.rs` | 154 of 154 | 36 of 36 |
| `flow.rs` | 126 of 127 | 2 of 2 |
| `host.rs` | 194 of 196 | 18 of 18 |
| `outbox.rs` | 111 of 111 | 12 of 12 |
| `outcome.rs` | 118 of 118 | 0 of 0 |
| `proposal.rs` | 87 of 87 | 10 of 10 |
| `provider.rs` | 12 of 12 | 2 of 2 |
| `review.rs` | 103 of 103 | 8 of 8 |

| Not reached | Why |
| --- | --- |
| `host.rs`, `Authorization::ActorMismatch` | The request's actor is the configured agent, and only an approval that names this agent is an intent |
| `host.rs`, a permit verdict on the receipt of a denial | The ledger returns no such record. The line answers with a denial all the same |
| `flow.rs`, the word for an edited draft that was admitted | It would be printed only if the comparison of the approval failed |
| `main.rs` | It holds the system's random source and printing. Only the run of the example reaches it, and it is not in the measured target |

Two errors share a line with their success, so the line count does not show them: an error of the builder or renderer of the approval text, whose parties and address were judged before, and the refusal of a candidate set that holds the one chain that was just verified. Both are answered as `NotThisApproval`.

## Guard trials

Each trial removed or changed one guard on a clone outside the checkout, with a target directory of its own. The first 111 rows ran at `c5a3a08`, and the last 11 at `2adef6a`, which has the same code and tests. The copy still compiled, the named case failed, and the copies were deleted. Each ran `cargo test --offline --locked -p handfest-pep --test hf210` with the named case, or the beginning of its name, as the filter. The assertion is the first panic in the output. All 122 failed as required. Every case of the target has at least one, except the two that only run a host in a process of its own for another case.

`outbox_modes` runs its host in a process with umask 0. Its first form passed a trial with wider modes, because the umask of the machine took them away.

| Guard removed | In | Failing case | Assertion |
| --- | --- | --- | --- |
| The length before a text | `codec.rs` | `draft_cases::frozen_vectors` | `draft_cases.rs:74` |
| The blinding bytes | `codec.rs` | `draft_cases::blinding_changes_the_digest` | `draft_cases.rs:231` |
| One item, the subject | `codec.rs` | `draft_cases::each_item_changes_the_digest` | `draft_cases.rs:241` |
| The count of each recipient list | `codec.rs` | `draft_cases::each_item_changes_the_digest` | `draft_cases.rs:74` |
| Sorting of recipients | `draft.rs` | `draft_cases::order_and_domain_case_do_not` | `draft_cases.rs:251` |
| Lower-casing of domains | `draft.rs` | `draft_cases::order_and_domain_case_do_not` | `draft_cases.rs:256` |
| Decoder: the format name | `codec.rs` | `draft_cases::the_decoder_accepts_only_what_the_encoder_writes` | `draft_cases.rs:596` |
| Decoder: the version | `codec.rs` | `draft_cases::the_decoder_accepts_only_what_the_encoder_writes` | `draft_cases.rs:599` |
| Decoder: trailing bytes | `codec.rs` | `draft_cases::the_decoder_accepts_only_what_the_encoder_writes` | `draft_cases.rs:593` |
| Decoder: comparison with its own encoding | `codec.rs` | `draft_cases::the_decoder_accepts_only_what_the_encoder_writes` | `draft_cases.rs:605` |
| Decoder: truncated bytes | `codec.rs` | `draft_cases::the_decoder_accepts_only_what_the_encoder_writes` | `codec.rs:109` |
| Decoder: a length above its bound | `codec.rs` | `draft_cases::the_decoder_judges_a_length_before_it_reads` | `draft_cases.rs:559` |
| The form of an identity | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:532` |
| Address: 5 bytes lowered to 4 | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:532` |
| Address: 256 bytes raised to 257 | `codec.rs`, `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:530` |
| Address form | `draft.rs` | `draft_cases::malformed_addresses_are_refused` | `draft_cases.rs:440` |
| Two labels in a domain | `draft.rs` | `draft_cases::malformed_addresses_are_refused` | `draft_cases.rs:440` |
| Duplicate recipients | `draft.rs` | `draft_cases::each_refused_input_has_its_cause` | `draft_cases.rs:309` |
| Duplicates that differ in letter case | `draft.rs` | `draft_cases::each_refused_input_has_its_cause` | `draft_cases.rs:309` |
| At least one recipient | `draft.rs` | `draft_cases::each_refused_input_has_its_cause` | `draft_cases.rs:338` |
| Control characters of a subject other than a line feed | `draft.rs` | `draft_cases::each_refused_input_has_its_cause` | `draft_cases.rs:309` |
| Empty attachment name | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:532` |
| The backslash in an attachment name | `draft.rs` | `draft_cases::each_refused_attachment_has_its_cause` | `draft_cases.rs:359` |
| An attachment name used twice | `draft.rs` | `draft_cases::each_refused_attachment_has_its_cause` | `draft_cases.rs:383` |
| The subtype of a media type | `draft.rs` | `draft_cases::each_refused_attachment_has_its_cause` | `draft_cases.rs:359` |
| The bound of the input, raised by one | `proposal.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:540` |
| The version of a proposal | `proposal.rs` | `draft_cases::each_refused_input_has_its_cause` | `draft_cases.rs:309` |
| The cause of a repeated member | `proposal.rs` | `draft_cases::each_refused_input_has_its_cause` | `draft_cases.rs:343` |
| Unknown members of a proposal | `proposal.rs` | `draft_cases::a_proposal_cannot_name_identity_or_blinding` | `draft_cases.rs:411` |
| Unknown members of an attachment entry | `proposal.rs` | `draft_cases::each_refused_attachment_has_its_cause` | `draft_cases.rs:359` |
| The name of a missing member | `proposal.rs` | `draft_cases::each_member_is_required_and_no_other_is_known` | `draft_cases.rs:401` |
| One content for each entry of a proposal | `proposal.rs` | `draft_cases::each_refused_attachment_has_its_cause` | `draft_cases.rs:359` |
| The bound of recipients, 64, raised by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:530` |
| The bound of recipients, 64, lowered by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:529` |
| The bound of the subject, 1,024 bytes, raised by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:530` |
| The bound of the subject, 1,024 bytes, lowered by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:529` |
| The bound of the body, 65,536 bytes, raised by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:530` |
| The bound of the body, 65,536 bytes, lowered by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:529` |
| The bound of attachments, 16, raised by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:530` |
| The bound of attachments, 16, lowered by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:529` |
| The bound of an attachment name, 128 bytes, raised by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:530` |
| The bound of an attachment name, 128 bytes, lowered by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:529` |
| The bound of a media type, 128 bytes, raised by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:530` |
| The bound of a media type, 128 bytes, lowered by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:529` |
| The bound of a content, 1,048,576 bytes, raised by one | `draft.rs` | `draft_cases::bounds_and_one_beyond` | `draft_cases.rs:530` |
| The digest condition in the approval text | `approval.rs` | `approval_cases::handfest_denies_another_digest` | `approval_cases.rs:99` |
| The text comparison, for another kind, name or attribute | `approval.rs` | `approval_cases::another_kind_name_or_attribute_is_refused` | `approval_cases.rs:166` |
| The text comparison, for a grant without a digest | `approval.rs` | `approval_cases::a_grant_without_a_digest_is_refused` | `approval_cases.rs:78` |
| All causes of the policy screen but one | `approval.rs` | `approval_cases::the_screen_names_why_the_policy_refuses` | `approval_cases.rs:177` |
| The refusal of an empty window | `approval.rs` | `approval_cases::an_empty_window_is_a_signature_refusal` | `approval_cases.rs:207` |
| `LIMIT 1 call` in the text | `approval.rs` | `approval_cases::the_approval_is_this_text` | `approval_cases.rs:59` |
| Escaping of all but line feeds | `review.rs` | `review_cases::imitation_and_unprintable_text_stay_inside_their_field` | `review_cases.rs:116` |
| Escaping of unprintable characters | `review.rs` | `review_cases::imitation_and_unprintable_text_stay_inside_their_field` | `review_cases.rs:111` |
| Escaping in the signed text | `review.rs` | `review_cases::the_signed_text_shows_what_is_not_printable` | `review_cases.rs:207` |
| Wrapping, for a long mailbox | `review.rs` | `review_cases::a_long_mailbox_makes_no_label` | `review_cases.rs:156` |
| Wrapping, for the body | `review.rs` | `review_cases::imitation_and_unprintable_text_stay_inside_their_field` | `review_cases.rs:124` |
| The final colon of a label | `review.rs` | `review_cases::a_long_mailbox_makes_no_label` | `review_cases.rs:156` |
| The time refusal, by writing the time unchecked | `review.rs` | `review_cases::a_time_that_cannot_be_written_gives_no_screen` | `review_cases.rs:228` |
| The bcc field of the review | `review.rs` | `review_cases::every_bound_item_and_the_window` | `review_cases.rs:83` |
| The digest of a content in the review | `codec.rs` | `review_cases::other_content_gives_no_screen` | `review_cases.rs:240` |
| Admission: the count of contents | `codec.rs` | `approval_cases::other_content_under_the_approved_bytes_is_refused` | `approval_cases.rs:274` |
| Admission: the length of a content | `codec.rs` | `approval_cases::other_content_under_the_approved_bytes_is_refused` | `approval_cases.rs:277` |
| Admission: the digest of a content | `codec.rs` | `approval_cases::other_content_under_the_approved_bytes_is_refused` | `approval_cases.rs:274` |
| Publication by rename | `outbox.rs` | `retry_cases::a_second_publication_changes_nothing` | `retry_cases.rs:74` |
| The identity bytes | `codec.rs` | `approval_cases::another_identity_is_another_draft` | `approval_cases.rs:314` |
| Comparison with the kept intent | `host.rs` | `retry_cases::other_content_under_a_used_identity` | `retry_cases.rs:148` |
| A fault of the outbox read as an absent intent | `outbox.rs` | `retry_cases::an_unusable_outbox_is_a_store_failure` | `retry_cases.rs:123` |
| The policy screen at admission | `host.rs` | `approval_cases::a_policy_with_another_owner_refuses_at_admission` | `approval_cases.rs:301` |
| The text comparison at admission | `host.rs` | `approval_cases::each_edit_is_refused_with_nothing_changed` | `approval_cases.rs:243` |
| The signature check | `approval.rs` | `approval_cases::the_agents_or_another_keys_signature_sends_nothing` | `approval_cases.rs:287` |
| A file is added that uses `ResourceGate` | `late.rs` | `leak_cases::the_example_names_no_gate_and_no_socket` | `leak_cases.rs:48` |
| Comparison: the identity | `host.rs` | `change_cases::each_comparison_alone` | `change_cases.rs:210` |
| Comparison: the signed text | `host.rs` | `change_cases::each_comparison_alone` | `change_cases.rs:215` |
| Comparison: the payload of the permit | `host.rs` | `change_cases::each_comparison_alone` | `change_cases.rs:217` |
| Comparison: the contents | `host.rs` | `change_cases::each_comparison_alone` | `change_cases.rs:221` |
| Verification of contents at load | `codec.rs` | `change_cases::no_stage_lets_a_changed_item_through` | `change_cases.rs:101` |
| The single read: the draft is read again after the comparison | `host.rs` | `change_cases::a_change_after_the_comparison_is_not_read` | `change_cases.rs:184` |
| No record for no answer | `host.rs` | `provider_cases::each_behavior_with_and_without_a_key` | `provider_cases.rs:33` |
| Recording an answer | `host.rs` | `provider_cases::each_behavior_with_and_without_a_key` | `provider_cases.rs:40` |
| The stable idempotency key | `host.rs` | `provider_cases::a_restored_outbox_sends_twice` | `provider_cases.rs:67` |
| The exact form of a stored outcome | `outcome.rs` | `provider_cases::a_stored_outcome_reads_back` | `provider_cases.rs:123` |
| The identity in the idempotency key | `host.rs` | `provider_cases::a_restored_outbox_sends_twice` | `provider_cases.rs:76` |
| The claim lookup, after a stop | `host.rs` | `retry_cases::a_stop_after_each_step` | `retry_cases.rs:183` |
| The claim lookup, after a dead process | `host.rs` | `retry_cases::a_dead_process_after_each_step` | `retry_cases.rs:183` |
| `create_new` of the claim | `outbox.rs` | `retry_cases::two_attempts_one_call` | `retry_cases.rs:253` |
| Stopping at another claim error | `outbox.rs` | `retry_cases::a_claim_that_cannot_be_made_sends_nothing` | `retry_cases.rs:310` |
| Reporting an answer that was not recorded | `host.rs` | `retry_cases::an_unwritable_outcome_is_not_sent_again` | `retry_cases.rs:326` |
| A key in place of a file that cannot be read | `host.rs` | `retry_cases::an_unusable_key_file_records_nothing` | `retry_cases.rs:348` |
| Cutting a longer key file to 32 bytes | `host.rs` | `retry_cases::an_unusable_key_file_records_nothing` | `retry_cases.rs:348` |
| The key file that the intent names | `host.rs` | `retry_cases::a_retry_uses_the_key_file_of_the_intent` | `retry_cases.rs:390` |
| `LIMIT 1 call`, for a second identity | `approval.rs` | `retry_cases::a_second_identity_is_denied_and_uncharged` | `retry_cases.rs:418` |
| Keeping the first approval | `host.rs`, `outbox.rs` | `retry_cases::a_later_signature_does_not_revive` | `retry_cases.rs:439` |
| The check after the claim | `host.rs` | `revoke_cases::each_withdrawal_at_each_point` | `revoke_cases.rs:133` |
| The policy of the check is the earlier one | `host.rs` | `revoke_cases::each_withdrawal_at_each_point` | `revoke_cases.rs:133` |
| The revocations of the check are the earlier ones | `host.rs` | `revoke_cases::each_withdrawal_at_each_point` | `revoke_cases.rs:133` |
| Closing on an error | `host.rs` | `revoke_cases::a_check_that_fails_sends_nothing` | `revoke_cases.rs:189` |
| Stopping on an error | `host.rs` | `revoke_cases::a_check_that_fails_sends_nothing` | `revoke_cases.rs:187` |
| Unreadable revocations read as an empty set before the call | `host.rs` | `revoke_cases::an_unreadable_source_sends_nothing` | `revoke_cases.rs:226` |
| The same after the claim | `host.rs` | `revoke_cases::an_unreadable_source_sends_nothing` | `revoke_cases.rs:243` |
| An unreadable policy passed as no policy | `host.rs` | `revoke_cases::an_unreadable_source_sends_nothing` | `revoke_cases.rs:226` |
| An unreadable policy not refused at admission | `host.rs` | `revoke_cases::an_unreadable_source_sends_nothing` | `revoke_cases.rs:219` |
| The redacted `Debug` of the draft | `draft.rs` | `leak_cases::markers_appear_nowhere_forbidden` | `leak_cases.rs:100` |
| The redacted `Debug` of the parcel | `codec.rs` | `leak_cases::markers_appear_nowhere_forbidden` | `leak_cases.rs:100` |
| The file mode, 0644 | `outbox.rs` | `leak_cases::outbox_modes` | `leak_cases.rs:292` |
| The directory mode, 0755 | `outbox.rs` | `leak_cases::outbox_modes` | `leak_cases.rs:287` |
| A bcc address printed outside the review | `flow.rs` | `example_cases::prints_exactly_these_lines` | `example_cases.rs:79` |
| The revocation of the demonstration | `flow.rs` | `example_cases::prints_exactly_these_lines` | `example_cases.rs:79` |
| The comparison of the demonstration's provider for a known key | `provider.rs` | `example_cases::the_provider_of_the_demonstration_honors_keys` | `example_cases.rs:120` |
| One message of a refused draft | `draft.rs` | `leak_cases::every_draft_refusal_is_a_fixed_text` | `leak_cases.rs:375` |
| The message of an unknown outcome, as accepted | `outcome.rs` | `leak_cases::every_outcome_and_failure_is_a_fixed_text` | `leak_cases.rs:411` |
| Any fault of the rename taken as another attempt | `outbox.rs` | `retry_cases::a_file_in_the_way_of_an_intent_is_a_fault` | `retry_cases.rs:88` |
| The signature check, called directly | `approval.rs` | `approval_cases::only_the_senders_signature_of_the_exact_text_counts` | `approval_cases.rs:118` |
| The refusal of a kept draft that no longer checks, reported as unknown | `host.rs` | `change_cases::a_change_between_two_runs_keeps_the_earlier_charge` | `change_cases.rs:161` |
| The contents in the handoff | `host.rs` | `dispatch_cases::one_send_one_permit_one_charge` | `dispatch_cases.rs:44` |
| The contents of a parcel | `codec.rs` | `draft_cases::a_parcel_is_read_from_its_bytes` | `draft_cases.rs:222` |
| The drawn identity, replaced by a fixed one | `host.rs` | `draft_cases::two_drafts_of_one_proposal_differ` | `draft_cases.rs:632` |
| One directory for one identity | `outbox.rs` | `retry_cases::two_admissions_one_intent` | `retry_cases.rs:52` |
| Any entry of the outbox read as an intent | `outbox.rs` | `retry_cases::an_unfinished_directory_is_no_intent` | `retry_cases.rs:101` |
| The intent step before the call, reported after it | `host.rs` | `retry_cases::intent_is_durable_before_the_first_call` | `retry_cases.rs:287` |
| The name of a missing intent | `host.rs` | `retry_cases::a_dispatch_without_an_intent_is_named` | `retry_cases.rs:300` |
| The end of the checks: one more check after the comparison | `host.rs` | `revoke_cases::after_the_check_it_is_too_late` | `revoke_cases.rs:151` |
| The approval pins no profile: it pins an unknown one | `approval.rs` | `dispatch_cases::the_resource_gate_refuses_the_approval` | `dispatch_cases.rs:106` |

The document check removes each of its 70 statements and restores each of its 3 corrected sentences in a copy, one at a time, and each time it fails.

## What stays unproved

* **No test shows that a synced file or directory reached the disk.** The example syncs each file and the directory that names it, before it goes on. The cases show that a sync of the outbox or of a claim that fails stops the send. Only a loss of power could tell, and none was tried. Without the sync of the attempt's own directory, of a written file, or without the temporary file of the outcome, every case still passes. A claim or an outcome whose own sync failed is read back while the machine runs and can be lost with its power. A lost claim was never followed by a handoff, and a lost outcome reads as unknown. The three cases of a failing sync take the read permission of a directory away, so they need a user who is not a superuser. The cases of a dead process show what survives the process and not what survives the machine.
* No real provider, mailbox or network was used. The fake provider honors keys because it was written to. What a provider does with an idempotency key, with hidden recipients or with the received bytes is its own.
* Nothing shows that a sender reads the review, that it runs out of the agent's reach, or that a terminal shows the characters that the example prints.
* A clock that is set back between the decision and the check is not detected on this path.
* Two hosts with two outboxes or two ledgers for one mailbox were not tried. The guide asks for one of each, and nothing enforces it.
* A witnessed ledger was not tried. `dispatch` takes any ledger that takes identified calls.
* The example ran on Linux only. It is written for Unix. The message that other systems get was not compiled.
* The time of a send on a large ledger was not measured. Each identified call and each fresh check verifies the whole ledger, as [operations](operations.md#cost-and-busy-writers) says.
* The bounds of a draft are choices of the example and were compared with no provider or mail standard.

## Corrected sentences

The three searches of the [plan](../../specs/083-hf-210/plan.md#sentences-and-comments-that-this-story-makes-false) and their pass over source comments were repeated at `74e5d35`, which holds the whole example, and compared with the same searches at the planning base. Every source comment that is new is one of this story's files. No comment of the base is gone.

| Place | What the base said | What was added |
| --- | --- | --- |
| [Status page](../status.md), lead | The list of what was added ends without this story | The example of exact-draft approval, before the words that HF-208's check requires |
| Status page, table | No row | A row that says example only, no mail, no stable format and no exactly-once delivery |
| [Embedding guide](../guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects), section 10 | A queued effect such as a send is one `handoff` | The registration lives in memory, a send that keeps one decision over a restart is an identified operation, and one send never uses both |
| [Operations](operations.md#what-the-host-does-around-the-calls) | Get authority just before the claim | A host that must notice what changes while it claims asks once more after the claim. The sentences that HF-207's check requires stay |
| [Guide index](../guides/README.md) | No row | A row for the guide |

No further false sentence was found. That is not proof that none exists.

**Source comments.** Of the searched words, 66 comment lines in 38 files, 219 in 77 and 2 in 2 stand in the base, and all of them stand there still. They speak of other things under the same words, or of parts that this story uses as they say. The [plan](../../specs/083-hf-210/plan.md#sentences-and-comments-that-this-story-makes-false) judges each group, and the finished source changes no judgment. Of this story's own comments one said too much: that a kept intent is handed off "at most once ever". A restored outbox can hand it off again, so it now says once at most while the outbox keeps its claim.

**Comments of HF-207's interface.** Two lines of the comment on `check_fresh_authority` in `crates/handfest-pep/src/operation.rs` read as incomplete. They were completed when the stories were joined: `recorded` can also be the record of the authority that the committing call gave, and a host that must notice what changes while it claims asks once more after the claim. No library code changed.

## Joined with the stories before it

The story was joined with HF-204, HF-211 and HF-911 and with the last corrections of HF-207. Its results, coverage and guard trials above are those of the story alone, at the named revisions. On the joined tree the 78 cases of `hf210` pass, and so do the document checks of every story.

| Story | Settled |
| --- | --- |
| HF-204 | `dispatch_cases::the_resource_gate_refuses_the_approval` still refuses, and no list gate decides a send. The pages of both stories keep their statements |
| HF-211 | The run broker example has no operation that sends. The introduction of the status page names both examples |

A review found that `dispatch` trusted an earlier `admit` to have made the intent durable. After an `admit` that failed at that sync, or died before it, the intent could be handed off, and a loss of power could then have dropped it with its claim. `dispatch` now syncs the outbox itself before the identified call. Each of these changes on the joined tree fails the named test:

| Changed | Failing test |
| --- | --- |
| No sync of the outbox in `dispatch`, or in `admit` | `retry_cases::an_intent_that_is_not_durable_is_not_sent` |
| A failed sync of a claim is ignored | `retry_cases::a_claim_that_is_not_durable_is_not_sent` |
| A claim without an outcome reads as accepted | `retry_cases::an_attempt_beside_a_claimed_one_is_told_unknown` and others |
| The attempt that loses the claim reports accepted | `retry_cases::an_attempt_that_loses_the_claim_is_told_unknown` |
| No bound on the recipients of all roles together, which the decoder does not judge | `draft_cases::bounds_and_one_beyond` |
| No bound in `draft.rs` on the subject, the body, the number of attachments, an attachment name or a media type, one at a time, while the decoder keeps its own | the same |
| Decoder: the format name alone, or trailing bytes alone, while the comparison with its own encoding stays | `draft_cases::the_decoder_accepts_only_what_the_encoder_writes` |
| `admit` syncs only an intent that it published itself | `retry_cases::an_intent_that_is_not_durable_is_not_sent` |
| The attempt that loses the claim reports unknown although an outcome is recorded | `retry_cases::an_attempt_that_loses_the_claim_reads_the_recorded_outcome` |
| The sync after an outcome is put in place | `retry_cases::an_outcome_that_is_not_durable_is_reported` |
| Fewer characters allowed in a local part, a domain or a media type | `draft_cases::every_allowed_character_is_accepted` |

The rows above for the format name and for trailing bytes, at the earlier revisions, had changed the comparison with the encoding too. They did not show these checks alone. Two cases with another thread now fail, and do not hang, if a dispatch ends before the point where the two meet.

One line stays without a case: the outcome of an attempt that loses a claim which is then gone. Nothing in the example removes a claim.

## Rechecks with other stories

The rows below are as the story left them. The section above settles those of HF-204 and HF-211. Those of HF-103 and HF-209 are open.

Repeat each row on the tree that holds both changes, whichever merges first. No code of another story was copied. For every document that a row names, recheck also that the statements of both stories stay and that the document checks of both pass on the merged tree.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-204 | At `5ab724a`, shared: `docs/guides/README.md`, `docs/guides/embedding-facts.md`, `docs/status.md`. It also changes pep `chain.rs`, `facts.rs`, `lib.rs` and `resource.rs`, ledger `lib.rs` and `resource.rs`, the security model, the domain profiles guide and `scripts/check-hf203-documents.py` | Build and run the `hf210` target. `dispatch_cases::the_resource_gate_refuses_the_approval` still refuses. No list gate decides a send. Repeat the three searches. Run `check-hf204-documents.py` and `check-hf210-documents.py` |
| HF-211 | At `aaeaab6`, shared: `docs/guides/README.md`, `docs/status.md`. Its `examples/run_broker/`, `docs/guides/run-broker.md` and `docs/reference/run-broker-contract.md` | A broker that sends for a run uses this order or states that it does not send. The status lead keeps both new names and the words that HF-208's check requires. Run `check-hf211-documents.py` and `check-hf210-documents.py` |
| HF-103 | `hf903_http_tests`; `retry_cases` with its barriers and child processes; `revoke_cases::a_check_that_fails_sends_nothing`, which waits for the ledger's own 5 seconds; `leak_cases::outbox_modes` with its child process | It owns the load-sensitive HTTP target, which this story does not change. Run the `hf210` target under its changes |
| HF-209 | Its mail profile and `docs/examples/domain-profiles` | A profiled `mail.send` grant is no approval of a draft here. Nothing of its reading, search or waiting is read as sending |

## Stale documents, left unchanged

Both are refreshed once before the release rehearsal.

| Document | What is stale |
| --- | --- |
| [Product brief](../product-brief.md), line 143 | The row of HF-210 says "Proposed" |
| [P-256 review packet](p256-review-packet.md) | Nothing of this story: it names none of its files. `python3 scripts/check-review-packet.py` fails its `reviewed-files` check for `Cargo.toml`, `Cargo.lock` and five library sources, all of which are those of the planning base |

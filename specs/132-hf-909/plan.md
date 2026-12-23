# HF-909 plan · Keep the strict SSH-SK guard effective

## Approach

The existing guard is sufficient for the grant entry and the shared strict verifier. It does not cover the SSH-SK Ed25519 revocation entry. This comes from reading the sources and from a text-only evaluation of the comparisons. Nothing was compiled or run, because this design seat has no Rust toolchain. The delivery confirms the gap by trial before it adds anything.

Keep every existing line of the test file. Append one revocation test and its helpers at the end, as described in the [interface contract](contracts/README.md). If the baseline trials show that existing checks already refuse all revocation defects, leave the file unchanged and say so in the record.

| Path | Status | Change |
| --- | --- | --- |
| `crates/handfest-anchors/tests/ssh_sk_tests.rs` | Existing | Append only. No existing line changes, so links to line numbers stay valid. |
| `docs/research/hf-909-ssh-sk-strict-verification-evidence.md` | Proposed | The evidence record. |

Read but never edited: [`ssh_sk.rs`](../../crates/handfest-anchors/src/ssh_sk.rs) (`verify_ssh_sk_ed25519`, `verify_revocation_ssh_sk_ed25519`, `verify_sshsig_blob`) and [`evidence.rs`](../../crates/handfest-anchors/src/evidence.rs) (`attach_authenticator_flags_mandate`, `attach_authenticator_flags_revocation`).

Work in this order. Each step depends on the one before it.

1. Record the parents and the three baseline blobs from the specification.
2. Write the contract obligations and line mapping from the [data model](data-model.md) into the record. A pinned line without a clause stops the story.
3. On the approval commit, run the pre-join guard against the joined sources, the four existing controls and the revocation defects.
4. Append the revocation test.
5. On the delivered revision, run the two by three matrix and the evidence attachment probe.
6. Reconcile the inventories, run the gates and finish the record.

| Requirement | How it is met |
| --- | --- |
| FR-001 | Obligations O1 to O9 state both paths from HF-901 and HF-107 clauses. |
| FR-002 | The data model maps every removed and added line of the pinned entry text, and every line of the new revocation text. The verifier text is unchanged. HF-105 requires the strict selector to keep passing and imposes no new Ed25519 behavior. |
| FR-003 | The four controls are trialled one by one with both comparisons reported. The old struct-literal form of the early bypass is shown beside the rewritten one. |
| FR-004 | The matrix names a failing check for every act and defect, including a conditional early return. |
| FR-005 | Revocation defects are trialled against the whole workspace before any test is added. The addition matches the grant protection: a signed-counter refusal, a pinned function and controls. |
| FR-006 | A disposable probe presents an invalid signature on each act, with and without a discarded error. |
| FR-007 | [Quickstart](quickstart.md) trials use one `git archive` copy per defect, with a paired unaltered run. |
| FR-008 | The test diff has zero deleted lines. No ignore, serial, retry or timeout change. |
| FR-009 | Per-package runner listings for `552f666`, `d019384` and the delivered revision, default and all features. |
| FR-010 | Named selectors for the strict test, the controls, HF-901, HF-107 and HF-105, plus the HF-105 replay block. |
| FR-011 | Format, Clippy, tests and packaging with temporary files in memory. |
| FR-012 | The record holds revisions, commands, results, limits, original names and the merge recheck list. |

| Success criterion | Measurable check |
| --- | --- |
| SC-001 | 7 removed and 5 added entry lines mapped, verifier diff empty, every revocation line mapped, zero unexplained. |
| SC-002 | Four rows, each with altered function, build result, both comparison values, refusal and passing original. |
| SC-003 | Six cells, each with a named failing check and a passing original. The baseline gap cells are marked. |
| SC-004 | Yes or no per act, with the printed result with and without the defect. Delivered sources return `AnchorError::InvalidSignature`. |
| SC-005 | Zero unnamed differences. The three static entries are confirmed by the listings. |
| SC-006 | 297 records per run, 5 of them summaries, zero unexpected verdicts, MCP revocation passing. |
| SC-007 | All commands recorded on one revision, zero failed and zero newly ignored tests, no production file in the diff. |

**Interfaces, errors, trust boundary.** No public interface, error variant, wire format, stored data or dependency changes, so there is no migration. The boundary under test is untrusted assertion bytes becoming a verified result. It must refuse with `AnchorError::InvalidSignature` before evidence is attached.

**Findings so far.** Both production callers reach the attachment helper only after `?` on `verify_sshsig_blob`. The helper itself verifies no signature, so it would return success for an unverified assertion if a caller let one through. This matches the approved contract that a postcondition is not authentication. No product defect and no production security gap was found by reading. The missing revocation check is a test gap.

**Exceptions.** A pinned function text resembles copying production text. It is acceptable only with the clause mapping of step 2, as settled in the specification's clarifications. The pin does not cover `build_sk_signed_data`, `parse_sshsig_blob`, the attachment helpers or the `AnchorVerifier` dispatch.

## House rules

- Binding tests (rules 6 and 10): the new runtime assertion is made to fail by the swallowed-error trial, and the new pin by the ordinary-verification and early-return trials. Errors are compared by exact value.
- Ceilings: keep each new function at 100 lines or fewer and the test file under 2,000 lines. It has 1,624 now.
- Scope (rules 4 and 5): reuse `extract_unique_fn_item`, `SshSigSpec`, `sign_sk_sshsig` and `fixture_signed_data`. Add no trait, flag, dependency or production item.
- Lints: no `#[allow]`. Deterministic offline fixtures only, with synthetic software keys.

## Verification

The [quickstart](quickstart.md) holds the commands. In short:

```text
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_mandate_propagates_strict_verification_errors -- --exact
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_revocation_propagates_strict_verification_errors -- --exact
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
./scripts/test-packaging.sh
```

The evidence covers FR-001, FR-002, FR-003, FR-004, FR-005, FR-006, FR-007, FR-008, FR-009, FR-010, FR-011 and FR-012, and is judged against SC-001, SC-002, SC-003, SC-004, SC-005, SC-006 and SC-007. A command that cannot run leaves its claim recorded as unproven.

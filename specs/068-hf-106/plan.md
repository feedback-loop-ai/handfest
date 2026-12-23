# HF-106 design · P-256 dependency decision and review packet

## Approach

Refresh the four delivered files on the new base. Do not rewrite them. No Rust source, fixture, manifest, lockfile, `deny.toml`, toolchain or workflow file changes. The base and the content under comparison are `0be4a6717802d36d081f94afcf433a07ac9ec063`. Every reviewed path below is byte-identical between that commit and the revision this design was written on (compared with `git diff`).

| Path | State | What changes |
| --- | --- | --- |
| `docs/reference/p256-dependency-decision.md` | on this branch since `eea207e`, not on `main` | New basis, the owner decision, the HF-107 recheck, six integration entries, rechecked numbers, two corrected claims |
| `docs/reference/p256-review-packet.md` | same | New reviewed set of 42 files in one list, new scope and question, two new offline blocks |
| `scripts/check-review-packet.py` | same | Refuses committed symbolic links |
| `scripts/test-review-packet.py` | same | Tests for that refusal, the new inventory, a dropped reviewed file and a damaged owner decision |

No new path is proposed. Read-only inputs are the [verifier](../../crates/handfest-anchors/src/p256.rs), the two adapters, the files listed in [reviewed files](data-model.md#reviewed-files) and the [HF-105 record](../../docs/reference/p256-conformance.md). The runner still holds no command of its own.

[Packet grammar and runner interface](contracts/README.md) · [Record contents and reviewed files](data-model.md) · [Evidence and alternatives](research.md) · [Verification](quickstart.md)

Order of work: the runner with its tests, then the record's `Status` lines, then the packet, then the rest of the record. Commit before running the runner, because it reads committed content only. Record results last. Commits after the results may change only the record and the task marks.

### The recommendation and the decision

The recommendation the record states does not change. **Interim: keep the current verifier, change nothing yet, and do not describe it as reviewed.** The project owner answered it on 2026-12-23:

> Keep Handfest's own P-256 verifier for v0.1. Do not describe it as independently reviewed. An independent review and an evaluation of p256 in a disposable copy stay open before the choice is treated as final.

The record holds that text in [fixed lines](data-model.md#owner-decision-lines), and a packet block checks them. The decision is for v0.1 only. It closes no gap, accepts no library and is not evidence that the verifier is correct. The record states neither that the open review and evaluation block the release nor that they are waived.

These observations still reopen the choice, and none is enough alone:

1. The current verifier disagrees with a reference on any input, or the outside reviewer reports a finding of medium severity or higher in its arithmetic or point validation.
2. A dated independent audit is located that covers the curve arithmetic of the exact release and features to be used.
3. The owner declines to fund the review or to maintain the arithmetic.

Adoption follows only for a `p256` line that also passes the [library evaluation](data-model.md#library-evaluation). If no line passes, the verifier stays and the record names the failed item. A false accept is fixed at once in its own change and does not by itself permit adoption.

Keeping the verifier means owning a 713-line module that no located outside party has reviewed. Switching today buys no located audit either, since upstream says 0.14.0's curve arithmetic has none, and it adds duplicate versions under a policy that denies them (0.14.0) or takes a line whose last release in the retained index is from April 2023 (0.13.2). Those resolver results date from the earlier basis and are rechecked or marked unverified.

### The main tradeoff

The reviewed set grows from 30 files to 42. HF-107 added four of the 12 new entries, which hold signed-transcript framing, evidence sealing and binding and their properties. It changed three more, the core files that define what both adapters return, which the old list did not hold. The other five are unchanged since `552f666` and the old list lacked them: the public-API test of the WebAuthn adapter, the proof-shape check and its errors, and the core and MCP manifests. A wider set means that more later changes fail the runner and need a new packet revision, and that a reviewer gets large files of which only parts are in scope. A narrow set would be cheaper to maintain and would let the code that builds what a caller receives change unnoticed. The [rule and the files](data-model.md#reviewed-files) are written down, so the owner can ask for a different line.

### Functional requirements

| Requirement | Design |
| --- | --- |
| FR-001 | The five criterion sections stay, each with a row for the current verifier, 0.14.0 and 0.13.2. The maintenance row now says that `ecdsa` 0.17.0 is yanked in the retained index copy. Declared Rust is compared with 1.89. |
| FR-002 | Primitive, adapter and revocation figures come from the packet's replay on the new content, in three tables. Both test gaps stay `open, low`. |
| FR-003 | "What adopting would change" is reread against HF-107: the adapters now attach evidence, the exports grew, and the P-256 types still do not leave the anchors crate. [Research](research.md#hf-107-recheck) has the facts. Undemonstrated effects keep their unverified entry. |
| FR-004 | The seven earlier statements get a new outcome each, row 2 against 1.89. The record holds one recommendation, its conditions, the open questions, the missing evidence and the decision lines above. |
| FR-005 | Every claim, including each `Status` bullet, carries one of five [classes](data-model.md#claim-classes). The quoted decision is a ruling with its attribution, not a claim. |
| FR-006 | The packet's digest block is one here-document of 42 files with one rule each. `json_num.rs` moves into it. The rule for the set and the named exclusions, of called code and of tests, are in the [data model](data-model.md#reviewed-files). |
| FR-007 | The runner adds one refusal, for any committed symbolic link. Two packet blocks are added: `evidence` for the proof fields and `owner-decision` for the record. [Tests](contracts/README.md#runner-tests) fail without the refusal, without a digest line and on a damaged decision. |
| FR-008 | No tracked line cites local run state. The added lines since the new base are scanned and then read. The owner is "the project owner" everywhere. |
| FR-009 | The record gains an `HF-107 recheck` section and one [integration entry](data-model.md#integration-rows) each for HF-910, HF-904, HF-907, HF-108, HF-110 and HF-201. |
| FR-010 | [Research](research.md#what-the-new-base-changes) lists every figure `main` changed or could have changed, with how to recheck it. Figures this design could not rerun are rerun by the implementer or recorded as unverified with the command. |
| FR-011 | One count (42), one base, one decision across record, packet, planning files and tests. Task and checklist headers state no completion state at all. |

### Success criteria

| Criterion | Evidence |
| --- | --- |
| SC-001 | Five sections with three rows each, one recommendation, observable conditions, the decision lines. The `owner-decision` block is the documented check, and a runner test damages the text, date and scope. |
| SC-002 | The `corpora`, `adapter-ssh-sk` and `adapter-webauthn` expectations keep their figures, and the record repeats them. The three conformance test functions are unchanged since the earlier basis. One helper that the WebAuthn test calls, `assert_p256_mandate`, now builds its expected value with `VerifiedMandate::legacy` because of HF-107. A different observed figure is reported upstream. |
| SC-003 | The seven recheck rows, and `git diff` from `0be4a67` showing no dependency, lock, policy, toolchain, workflow or production change. The only code is the runner and its test. |
| SC-004 | Under both umasks, runner exit 0 with `passed=10 failed=0 not_verified=5`. A failing command, an altered file, a wrong expected result, a dropped digest line and a linked parent directory each fail by name, and the restored clone passes. |
| SC-005 | The scan of added lines and the tracked-link check in [quickstart](quickstart.md). |
| SC-006 | A read of every mention of test, review and audit. External review is listed as outstanding. |
| SC-007 | Gate results on the delivery revision, with temporary-file location, every failure and every gate not run. The disk limit stays open under HF-910, and earlier failures stay listed. |
| SC-008 | The HF-107 result and six integration entries. |
| SC-009 | Every digest, count, line number and version is compared at `0be4a67`, or carries the revision it came from, or is unverified with its command. |
| SC-010 | The count check in [quickstart](quickstart.md) and the inventory test give 42. The header check finds no completion statement. |

The findings of the last review are covered as follows: the linked parent directory by FR-007, `json_num.rs` by FR-006, the two counts by FR-011, the yanked release by FR-001, the headers by FR-011, the unclassed status bullet by FR-005 and the disk limit by SC-007.

## House rules

The [house rules](../../docs/house-rules.md) apply as follows.

- **Dependencies.** None is added. The runner uses the Python standard library, `git` and `bash`. The packet blocks also use `cargo`, `sha256sum`, `awk`, `grep`, `sort`, `uniq` and `paste`.
- **Rule 11.** The rule allows audited cryptographic primitives. Neither side has a located audit of its P-256 arithmetic, so the rule does not settle the choice. The owner decision does, for v0.1.
- **Fail closed.** A committed link, an unknown fence, a malformed block, an empty command set, uncommitted content and a missing tool never produce a pass.
- **Exception, coverage (rule 10).** The repository has no Python coverage tool. Each runner refusal is bound by a named test with the exact message. Line and branch percentages are not claimed. Rust coverage is untouched.
- **No weakened test.** No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. Expected counts in the packet tests rise with the packet. The one case that removed the separate `json_num.rs` line now removes its line in the list and expects the same message.
- **Complexity.** The scripts keep the repository ceilings.
- **Evidence words.** Tests and Brokkr reviews are internal. Nothing in this change is an independent audit.

## Verification

[Quickstart](quickstart.md) holds the commands: the runner and its tests under both umasks, the document checks, the scope diff, and `cargo fmt`, locked Clippy, the locked workspace tests under both umasks and `witness-ots`.

This design seat had no `cargo`, `rustc` or `cargo-deny`. Nothing was built, and no resolver or advisory check ran. The two new expected results were derived from the source, so the first real run is their proof. The implementation must run the runner with every offline tool present. A block that reports a missing tool leaves its task open.

The runner alone passes a packet from which a whole block was removed. Only its tests catch that, so both are run whenever the packet or a reviewed file changes. No gate in CI or in the default workspace tests runs the packet. A later change to a reviewed file leaves those gates green and makes the runner fail by name, which is intended. Temporary files in memory give no evidence about slow disks.

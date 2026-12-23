# HF-106 · Prepare the cryptographic dependency decision and independent review

## Scope

The project owner has one decision record that holds the evidence, the recommendation and their decision for v0.1 on Handfest's own P-256 verifier, and can hand an outside reviewer a packet that the reviewer reproduces from public sources and this repository alone.

Source story: [HF-106](../../backlog/stories/HF-106.md) · [issue 43](https://github.com/feedback-loop-ai/handfest/issues/43) · [issue 19](https://github.com/feedback-loop-ai/handfest/issues/19). Prerequisite: [HF-105 conformance evidence](../../docs/reference/p256-conformance.md). Verifier under comparison: [p256.rs](../../crates/handfest-anchors/src/p256.rs).

In scope are the decision record, the independent-review packet, and a test or documented check that the packet's commands work from a clean clone. The record, packet, check and tests delivered earlier by this change are the starting point. They are kept where they still hold and corrected where they are wrong, missing or stale. No requirement, limitation or finding is dropped.

**Non-goals.** Making or extending the dependency choice. Changing a dependency, a manifest, the lockfile, `deny.toml`, the toolchain, a workflow or production code. Updating `curve25519-dalek`, which the project owner leaves until after v0.1. Closing the HF-105 test gaps or the ledger timing defect. Commissioning, performing or claiming an independent audit. Contacting a reviewer, publishing, pushing or changing an issue. Comparing other primitives such as Ed25519 or SHA-256, except where adopting a P-256 library would change them.

## Owner decision

The project owner made this decision on 2026-12-23, in answer to this story's recommendation:

> Keep Handfest's own P-256 verifier for v0.1. Do not describe it as independently reviewed. An independent review and an evaluation of p256 in a disposable copy stay open before the choice is treated as final.

Its scope is v0.1. It is a decision for one release. It closes no gap, accepts no library and is not evidence that the verifier is correct. The conditions that would reopen it stay.

## Assumptions

- The base and the content under comparison are those of `0be4a6717802d36d081f94afcf433a07ac9ec063`, `main` with HF-107, HF-908, HF-909 and the dependency updates. It replaces `552f6662922a54398e3e20124a4b0cbf60648f4e`, the earlier basis of this change. The reviewed files are identified by content digest, because a committed packet cannot name its own commit.
- A result, digest, count or line number obtained at the earlier basis says nothing about the new content until it is checked again. Earlier results may stay as dated history with their revision.
- The maintained library compared in depth is RustCrypto `p256`, the example issue 19 names. Two release lines matter: 0.14.0, which the earlier metadata comparison tried, and 0.13. Retained registry metadata for 0.13.2 declares the `sha2` 0.10 line that the workspace already uses, so costs found for 0.14.0 cannot be assumed for 0.13. Other maintained libraries are listed with the reason each was not compared in depth.
- Conformance results exist only for the current verifier. No library has been run against the HF-105 corpora. Such a result stays unverified unless it is produced offline without changing this workspace's dependencies or lockfile.
- HF-105 results are replayed at the content under comparison before they are reused. The adapters and their tests have changed since HF-105's final test revision `4d0b71cd79eced0d70e5256952f6fef7c4510166`.
- Work is offline. A statement that needs the network, a missing tool or a missing package stays unverified and names the exact command or source that would check it.
- The verification gates keep temporary test files in memory. Their results say nothing about slow disks.

### Repository observations to recheck

These come from reading files and comparing digests while revising this specification. Nothing was built and no Cargo command was run.

- Twelve of the 30 digests in the current packet do not match the new content: `ssh_sk_p256.rs`, `ssh_sk_p256_tests.rs`, `ssh_sk.rs`, `webauthn_p256.rs`, `webauthn_p256_tests.rs`, `fido2.rs`, `lib.rs`, `revocation.rs`, `error.rs` and `lower_hex.rs` in the anchors crate, the workspace `Cargo.toml` and `Cargo.lock`. `p256.rs`, the HF-105 fixtures and `deny.toml` match.
- Code on the P-256 path now reaches files that the current packet does not list. The adapters call [anchors evidence.rs](../../crates/handfest-anchors/src/evidence.rs), which uses [core evidence.rs](../../crates/handfest-core/src/evidence.rs), and `lower_hex.rs` calls [core envelope.rs](../../crates/handfest-core/src/envelope.rs).
- The workspace declares Rust 1.89 and the toolchain file pins 1.98.0. The lockfile holds `serde` 1.0.230, `serde_json` 1.0.157, `rusqlite` 0.41.1, `libsqlite3-sys` 0.39.1 and `curve25519-dalek` 4.1.3.
- `deny.toml` denies multiple versions, yet the lockfile still holds two versions each of `getrandom` and `syn`, and no CI workflow runs `cargo deny`. The result of `cargo deny` on this content is unverified here. The record cannot present a single-version graph as the present state.
- The commission says that RUSTSEC-2026-0459 (SQLite) is resolved on `main` and that RUSTSEC-2026-0620 (`curve25519-dalek`) is open. No advisory check was run here.
- Both low HF-105 test gaps are present. Every `Qx`, `Qy`, `R` and `S` value in the selected NIST group is 32 bytes with no leading zero byte, and the fixture loader parses every suite other than NIST as Wycheproof.
- The module comment in `p256.rs` says the arithmetic is constant-time, while verification branches on scalar bits. Its inputs are public in verification. This is a question for the outside reviewer, not a property the record may assert.
- Issue 19 calls the existing `ed25519-dalek` and `sha2` dependencies audited. The repository holds no evidence for that, so the record treats it as unverified.
- The CI and release workflows run tests only on Linux x86_64 runners. Building for a release target is not a test on that target.

## User scenarios

### US1 Decide with the evidence in front of me (P1)

Given the decision record, when the project owner reads it, then each comparison criterion shows what is known about the current verifier and about each compared release line, how it is known and what is not known, followed by a recommendation, the conditions that would change it and the decision made for v0.1 with its date and scope.

Given the recorded decision, when a reader looks for what it settles, then the record shows it as a choice for v0.1 only, with the independent review and the `p256` evaluation still open, no gap closed, no library accepted and no claim that the verifier is correct or independently reviewed.

Given an earlier statement that no retained source supports, or that `main` has since made false, when the record uses the subject, then it marks the statement unverified or corrects it and does not repeat it as fact.

Given a criterion where only one side has results, such as the HF-105 corpora, when the record compares the two, then it shows the missing side as not run and draws no parity or superiority from it.

### US2 Reproduce the review evidence from outside (P1)

Given only a fresh clone of the repository and the public sources the packet names, when an outside reviewer follows the packet, then they identify the reviewed files, run its commands and obtain the stated results, without asking for any local record.

Given a packet command that fails, a reviewed file whose content differs from its stated digest, or a result that differs from the stated one, when the clean-clone check runs, then the check fails and names the command, file or result.

Given a command that needs the network or a tool that is not available, when the check runs, then it reports that command as not verified and does not count it as passed.

Given committed content in which the packet, or any directory above it inside the repository, is a symbolic link, when the check runs, then it refuses the packet and runs none of its commands.

Given a reviewed file that is left out of the digest command while its expected result remains, when the check runs, then it fails and names the file.

### US3 Tell what is established from what is still owed (P2)

Given a passing internal test or a Brokkr review, when the record or packet mentions it, then it is labeled internal, and external independent review is shown as still outstanding.

Given a later revision that joins HF-910, HF-904, HF-907, HF-108, HF-110 or HF-201, when someone integrates it, then the record tells them which statements were bound to this revision and how to recheck each one.

Given the delivered record, packet, planning artifacts and tests, when a reader compares them, then they give the same number of reviewed files, the same compared revision and the same decision, and no header states a completion state that the file below it contradicts.

## Failure cases

- A comparison criterion is empty or filled with a claim that has no source. The record is incomplete.
- A resolver or package count can change when the registry publishes new versions. It is reproducible from fully pinned inputs, or it is labeled as a dated observation.
- The check passes against the author's working copy, uncommitted files, ignored local state or content reached through a symbolic link. It proves nothing about a clean clone.
- The check runs its own copy of the commands and the packet drifts from it. The check is not accepted.
- A required upstream source is unreachable for the reviewer. The packet states what stays unreproduced and gives the retained digest.
- A workspace test fails because of the known ledger timing defect. The failure is recorded as observed and is not rerun away or relabeled as a pass.
- Evidence would not settle the choice. The record still states one recommendation, which may be an interim one, says what the evidence does not settle and how to close that gap. The owner decision does not remove that statement.
- The decision is worded or used as an audit, as acceptance of a library, as closing a gap or as a choice for a release after v0.1. The record is wrong.
- A number, version, digest or result from the earlier basis appears as a statement about the new content without a new check. The delivery is wrong.
- The analysis finds a security gap. The delivery reports a security hold.

## Functional requirements

- **FR-001** (US1) The decision record must compare the current verifier with the maintained library on conformance results, audit evidence, portability, licensing and long-term maintenance cost. Audit evidence names authors, covered code, release, features, limitations and date, or says that none was located and where was searched. Portability separates declared, built and tested platforms and toolchain versions. Licensing covers the added dependency graph and the repository's permissive policy, and distinguishes declared direct licenses from checked transitive ones. Maintenance cost states that `ecdsa` 0.17.0 is yanked in the retained index copy.
- **FR-002** (US1) The record must use the HF-105 results as replayed at the content under comparison, keeping primitive corpus, adapter and revocation results apart, with their limits. It must show both open low test gaps, at their recorded severity, as limits of the conformance evidence.
- **FR-003** (US1) The record must state what adopting each compared release line would change: dependency versions and policy exceptions, typed refusals, accepted key and signature encodings, adapter rules such as WebAuthn low-S, proof fields, public exports, callers, and the work of owning either choice over time. Effects not demonstrated here are marked unverified.
- **FR-004** (US1) Each statement reused from the earlier metadata comparison must be rechecked and reported as confirmed, corrected or unverified, with what it was checked against. The record must give a recommendation, the conditions that would change it, the unresolved questions, the review evidence still needed and the owner decision: the text above, quoted unchanged, attributed to "the project owner", dated 2026-12-23 and scoped to v0.1. It must say that the decision is for one release, closes no gap, accepts no library and is no evidence that the verifier is correct, and it must keep the conditions that would reopen it.
- **FR-005** (US3) Every factual claim in the record and packet, including status and summary lines, must be distinguishable as checked here, internal test result, upstream statement, external review evidence or unverified. Each unverified claim names the exact command or source that would check it. Internal tests and Brokkr reviews must never be described as an independent audit, and the verifier must never be described as independently reviewed.
- **FR-006** (US2) The review packet must identify the reviewed files and their digests in one list, with one expected result for each file, the review scope and open questions, public sources with immutable identifiers and checksums, the toolchain, features and platforms, each command with its expected result, what it does not cover, and what a report from the reviewer must state: who reviewed, which content, what was and was not covered, findings and date. The reviewed set is decided from the source: it holds the code that both P-256 adapters run to verify a grant or a revocation and the proof they return, with the tests, fixtures and build inputs. Code that is called on that path and left outside the set is named as out of scope.
- **FR-007** (US2) A test or documented check must exercise the packet's own commands in a fresh clone of committed content, compare digests and expected results, and fail on any difference. It must report every command it did not run, with the reason. It must refuse a packet reached through a symbolic link at any level inside the clone, and a test must fail when that guard is removed. The check and the workspace tests must pass under umask 0022 and under umask 0002.
- **FR-008** (US2) Tracked files added or changed by this story must hold no local operational record or path to one, private or home-directory path, personal or email address, credential, private signing material or draft review text. The owner is named only as "the project owner". Test data is local and disposable, and no live signing occurs.
- **FR-009** (US3) The record must state what rechecking HF-107, which is now part of the content, found in the adapters, proof fields, exports, callers and reviewed set. It must name the statements that depend on this revision, and for each of HF-910, HF-904, HF-907, HF-108, HF-110 and HF-201 what must be rechecked when it merges. None of the six is merged into the content under comparison, so no conflict or compatibility with them is asserted.
- **FR-010** (US1) Every number, version, digest, line number, lockfile digest, resolver example, policy result and toolchain statement in the record and packet that `main` changed or could have changed must be checked again at the content under comparison, or marked unverified with the command that checks it. The record must show RUSTSEC-2026-0459 as resolved on `main` and RUSTSEC-2026-0620 as open, with the project owner's choice to leave that update until after v0.1, each with its source or check.
- **FR-011** (US3) The record, packet, planning artifacts and tests must agree on the number of reviewed files, the compared revision and the decision. The task list and checklist must hold no statement of completion that marking or not marking a task makes false.

## Success criteria

- **SC-001** (US1) All five criteria have an entry for the current verifier, `p256` 0.14.0 and `p256` 0.13, with zero blank cells and each claim classed and sourced. The record holds one recommendation, at least one observable condition that would reopen the choice and the owner decision with its quoted text, date and scope. No current statement in a tracked file of this change says that the decision is not made, and both a documented check and a test fail when the decision, its date or its scope is missing or altered.
- **SC-002** (US1) The record's HF-105 figures match the packet's replay at the content under comparison: 15 NIST cases with 3 accepted and 12 refused, 262 Wycheproof cases with 173 accepted, 68 refused and 21 unsupported, 4 SSH-SK and 6 WebAuthn adapter cases. A replay that gives other figures is reported, not adjusted to fit. Both test gaps appear as open and low.
- **SC-003** (US1) Each earlier statement on audit status, declared Rust version and license, the `sha2` feature link, the package counts, the duplicated package names, repeated offline resolution and the registry checksum has its own recheck outcome. The diff from the content under comparison changes no dependency declaration, lockfile, `deny.toml`, toolchain file, workflow or production code. The only code it adds is the test or check of FR-007.
- **SC-004** (US2) In a fresh clone with a populated Cargo cache, under umask 0022 and again under umask 0002, the check runs every packet command marked offline and all pass. A command is left out of that set only when it needs the network or a tool that is not available. It lists the remaining commands as unverified with a count. On disposable copies, a failing command, an altered reviewed file, a wrong expected result, a reviewed file dropped from the digest command and a symbolic link in place of a directory above the packet each make the check fail and name the item, and the restored packet passes.
- **SC-005** (US2) Inspection of every line this story adds finds zero items excluded by FR-008. The packet links to no untracked or ignored file.
- **SC-006** (US3) A review of each mention of tests, reviews and audits finds no internal result presented as independent audit, no claim without a class and no unverified claim without its command or source. External review is listed as outstanding.
- **SC-007** (US3) Format, locked Clippy with warnings denied and the locked workspace tests are run on the delivery revision. The tests run once under umask 0022 and once under 0002, affected optional features are exercised, and every result is recorded with its revision, temporary-file location and any failure. A gate that cannot run is reported as not run. The ledger limit on disk stays stated as open and owned by HF-910, and earlier recorded failures stay listed with their revisions.
- **SC-008** (US3) The record has a result for the HF-107 recheck and at least one integration entry for each of HF-910, HF-904, HF-907, HF-108, HF-110 and HF-201, each naming the dependent statement, or stating why none is affected, and the action that rechecks it.
- **SC-009** (US1) Every digest, count, line number and version the packet and record state for this repository matches the content under comparison or carries the revision it was obtained at, and every statement not rechecked is marked unverified with its command.
- **SC-010** (US3) The record, packet, planning artifacts and tests give one reviewed-file count, equal to the number of entries in the packet's list, and no header contradicts the marks below it.

## Clarifications

Recorded on 2026-12-22 and revised on 2026-12-23 for the new base and the owner decision. No question is left open for the project owner to answer before design. Each answer comes from the HF-106 commission, the [story](../../backlog/stories/HF-106.md), a prerequisite record or a file in this repository. "Read" means read, not built or run.

| # | Question | Answer | Source |
| --- | --- | --- | --- |
| Q1 | Who chooses the dependency, and may the record recommend one? | The project owner chooses, and did so on 2026-12-23 for v0.1: keep Handfest's own verifier, as quoted under [Owner decision](#owner-decision). The record states one recommendation, what would change it and that decision. No later phase, gate or review changes it or extends it past v0.1. | Commission, owner decision of 2026-12-23; story, acceptance criteria |
| Q2 | Which content and which HF-105 results are compared? | `0be4a6717802d36d081f94afcf433a07ac9ec063`, with the HF-105 results replayed there. `552f6662922a54398e3e20124a4b0cbf60648f4e` is the earlier basis and is history. | Commission; `git diff` from `0be4a67` to the starting commit shows only files of this change (read) |
| Q3 | Is a comparison acceptable when only the current verifier has conformance results? | Yes. The library side is shown as not run, with the command or source that would produce it. It supports no parity or superiority claim. | Commission: what cannot be checked offline stays unverified |
| Q4 | May earlier statements be checked against the retained copies of public material? | Yes, as a check of the copy. The record names the public source and the digest of what was compared. Whether upstream still says the same is unverified and names the command that fetches it. A packet command never needs a retained local copy. | Commission: check again, work offline, reproducible from public sources and this repository |
| Q5 | Can the packet rely on the reproduction steps of the HF-105 record? | Not as they stand. By default its block requires `HEAD` to be `4d0b71c`, and its byte comparison reads inputs that are not in Git. The packet states its own commands and names the public NIST archive and the pinned Wycheproof commit for the byte checks. | [HF-105 record](../../docs/reference/p256-conformance.md), Reproduce and Limits (read) |
| Q6 | What may a reviewer need besides a clone? | The pinned toolchain and a Cargo cache filled from public registries under the committed lockfile. The packet lists the fetch command. It needs the network, so the offline check reports it as not run. | Commission; SC-004; [toolchain file](../../rust-toolchain.toml) |
| Q7 | What happens to the two open low test gaps? | They stay open and visible as limits of the conformance evidence. This story does not fix them. Their severity and open state come from the commission. The HF-105 record does not list them. | Commission; [fixture loader](../../crates/handfest-anchors/tests/p256_conformance.rs), `parse_corpus` and the NIST values (read) |
| Q8 | Is release line 0.13 a maintained alternative? | It is compared, as FR-001 requires. Its continuing upstream maintenance is not established here and is marked unverified. | SC-001; offline posture of the commission |
| Q9 | Does a later change to a reviewed file fail the check? | Yes. The packet describes fixed content, and US2 requires a differing file to fail. Whether the check runs inside the default workspace gates is left to design, which must say in the integration list what a later story will see. | US2; FR-007; FR-009 |
| Q10 | Is check code allowed when production code is frozen? | Yes. A test or check that only verifies the packet is required. It adds no dependency. | Commission; story, delivery and verification; [house rules](../../docs/house-rules.md), section 11 |
| Q11 | What is known about HF-910? | It has no story file in this checkout. HF-904, HF-907, HF-108, HF-110 and HF-201 have briefs under [backlog stories](../../backlog/stories/), and none of the six is merged. The HF-105 record gives it the open ledger timing defect. Its integration entry covers the workspace gate statements and asserts nothing else about it. | [HF-105 record](../../docs/reference/p256-conformance.md), Failed attempts (read) |
| Q12 | What if a test that this story did not change fails under either umask or on the known ledger defect? | The failure is recorded as observed. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried to pass, and FR-007 is not reported as met for that run. | Commission; [house rules](../../docs/house-rules.md); failure cases above |
| Q13 | Which files are reviewed now that HF-107 changed the path? | FR-006 gives the rule and design applies it to the source. The set covers what either adapter runs, for a grant or for a revocation, not only what the two share. The earlier list and its count are not carried over unchecked. | Commission: new base; observations above (read) |
| Q14 | What did the last review of the earlier delivery find, and where is each finding required? | Nothing above low. The symlinked parent directory: FR-007 and SC-004. `json_num.rs` checked apart from the list without an expected result: FR-006 and SC-004. Two different file counts: FR-011 and SC-010. The yanked `ecdsa` 0.17.0: FR-001. Stale task and checklist headers: FR-011 and SC-010. An unclassed status bullet: FR-005 and SC-006. The on-disk ledger limit owned by HF-910: SC-007. | Commission, findings at `eea207e` |
| Q15 | Does the open `curve25519-dalek` advisory change the P-256 comparison? | It is recorded as an open workspace advisory with the owner's deferral. The current P-256 verifier has no registry dependency. This story neither updates the crate nor treats the deferral as closing the advisory. | Commission; [p256.rs](../../crates/handfest-anchors/src/p256.rs) (read) |
| Q16 | Which FR-005 class does the owner decision carry? | The quoted decision is a ruling, not a finding about the software. Its source is its attribution to the project owner, with date and scope. It is never presented as an internal test result, an upstream statement or external review evidence. Each factual statement made around it keeps its own class. | Commission, owner decision of 2026-12-23; FR-004; FR-005 |
| Q17 | Do the independent review and the `p256` evaluation block the v0.1 release, and does this story carry them out? | The decision keeps the verifier for v0.1 and leaves both open before the choice is treated as final. It states no release condition, so the record says neither that they block v0.1 nor that they are waived. This story performs no independent review and marks neither item closed, whatever library metadata or offline output it records. | Owner decision text; non-goals |
| Q18 | What supports the advisory states that FR-010 names, and what of the other advisories in the earlier policy baseline? | RUSTSEC-2026-0459: the SQLite update on `main`, commit `bcba1b2`, with `libsqlite3-sys` 0.39.1 in the lockfile. RUSTSEC-2026-0620: the commission, with `curve25519-dalek` 4.1.3 still locked. The earlier baseline also lists RUSTSEC-2026-0649, 0650 and 0659 against `serde_json` 1.0.154 and a yanked `serde` 1.0.229. Commit `4713425` states that the update to 1.0.157 fixes the three and replaces that `serde`. These are statements of the project, not a run of an advisory check. The check is `cargo deny check advisories` against a named database revision, and until it is run the result stays unverified. The earlier table is history of `552f666`. | `git log` of `bcba1b2` and `4713425`; lockfile (read) |
| Q19 | What if a retained copy that an earlier check compared is no longer at hand? | This phase found matching copies of the `p256` README, manifest and index entry only, not of the `ecdsa`, `elliptic-curve`, `ed25519-dalek`, `sha2` or `rfc6979` entries. A statement taken from a missing copy keeps its earlier check date and copy digest and is not reported as checked again. Whether it still holds is unverified and names the command that fetches the public source. This includes the yanked `ecdsa` 0.17.0, which the last review confirmed in the copy. | Q4; FR-010; commission, finding at `eea207e`; digest comparison in this phase |
| Q20 | SC-003 allows no code beyond the FR-007 check. Where does the SC-001 check of the decision belong? | It is part of that check and its tests. It reads the tracked record, adds no dependency and changes no product code. | Commission: carry the decision into the tests; Q10 |

**Checked, with no further question.** Actor and authority (Q1). Trust inputs (Q4, Q6). Normal and refusal paths (US2 and the failure cases). Boundaries (the non-goals, Q10). Concurrency: the story adds no shared state to the product, and SC-004 damages only disposable copies. Compatibility (Q2, Q9, Q13). Delivery prerequisites: HF-105 is in the content under comparison (Q2). Measurable success (SC-001 to SC-010).

**Compared again in this phase.** 12 of the 30 digests in the current packet differ from the files, as the observations above state. The toolchain versions and the locked versions named there match the files. No Cargo command and no advisory check was run.

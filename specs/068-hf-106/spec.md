# HF-106 · Prepare the cryptographic dependency decision and independent review

## Scope

The project owner can decide whether to keep Handfest's own P-256 verifier or adopt a maintained library from one decision record, and can hand an outside reviewer a packet that the reviewer reproduces from public sources and this repository alone.

Source story: [HF-106](../../backlog/stories/HF-106.md) · [issue 43](https://github.com/feedback-loop-ai/handfest/issues/43) · [issue 19](https://github.com/feedback-loop-ai/handfest/issues/19). Prerequisite: [HF-105 conformance evidence](../../docs/reference/p256-conformance.md). Verifier under comparison: [p256.rs](../../crates/handfest-anchors/src/p256.rs).

In scope are the decision record, the independent-review packet, and a test or documented check that the packet's commands work from a clean clone.

**Non-goals.** Making the dependency choice. Changing a dependency, a manifest, the lockfile, `deny.toml`, the toolchain or production code. Closing the HF-105 test gaps or the ledger timing defect. Commissioning, performing or claiming an independent audit. Contacting a reviewer, publishing, pushing or changing an issue. Comparing other primitives such as Ed25519 or SHA-256, except where adopting a P-256 library would change them.

## Assumptions

- The content under comparison is that of `552f6662922a54398e3e20124a4b0cbf60648f4e`, the merge of HF-105 into `main`. HF-105's final test revision `4d0b71cd79eced0d70e5256952f6fef7c4510166` is its ancestor. The earlier metadata comparison used an HF-105 candidate, which this story does not use as a basis. The reviewed files are identified by content digest, because a committed packet cannot name its own commit.
- The maintained library compared in depth is RustCrypto `p256`, the example issue 19 names. Two release lines matter: 0.14.0, which the earlier comparison tried, and 0.13. Retained registry metadata for 0.13.2 declares the `sha2` 0.10 line that the workspace already uses, so costs found for 0.14.0 cannot be assumed for 0.13. Other maintained libraries are listed with the reason each was not compared in depth.
- Conformance results exist only for the current verifier. No library has been run against the HF-105 corpora. Such a result stays unverified unless it is produced offline without changing this workspace's dependencies or lockfile.
- The `handfest-anchors` sources, tests and fixtures, the manifest of the workspace, its lockfile, `deny.toml` and the toolchain file are the same at `4d0b71cd79eced0d70e5256952f6fef7c4510166` and at the content under comparison. `handfest-core` and `handfest-mcp` are not. HF-105 results are therefore replayed at the content under comparison before they are reused.
- Work is offline. A statement that needs the network, a missing tool or a missing package stays unverified and names the exact command or source that would check it.
- The verification gates keep temporary test files in memory. Their results say nothing about slow disks.

### Repository observations to recheck

These come from reading files. Nothing was built or run while writing this specification.

- `deny.toml` denies multiple versions, yet the current lockfile already holds two versions each of `getrandom` and `syn`, and no CI workflow runs `cargo deny`. Whether `cargo deny check bans` fails today is unverified. The record cannot present a single-version graph as the present state.
- Both low HF-105 test gaps are present. Every `Qx`, `Qy`, `R` and `S` value in the selected NIST group is 32 bytes with no leading zero byte, and the fixture loader parses every suite other than NIST as Wycheproof.
- The module comment in `p256.rs` says the arithmetic is constant-time, while verification branches on scalar bits. Its inputs are public in verification. This is a question for the outside reviewer, not a property the record may assert.
- Issue 19 calls the existing `ed25519-dalek` and `sha2` dependencies audited. The repository holds no evidence for that, so the record treats it as unverified.
- The CI and release workflows run tests only on Linux x86_64 runners. Building for a release target is not a test on that target.

## User scenarios

### US1 Decide with the evidence in front of me (P1)

Given the decision record, when the owner reads it, then each comparison criterion shows what is known about the current verifier and about each compared release line, how it is known, what is not known, a recommendation, the conditions that would change it, and an owner decision that is still open.

Given an earlier statement that no retained source supports, when the record uses the subject, then it marks the statement unverified or corrects it and does not repeat it as fact.

Given a criterion where only one side has results, such as the HF-105 corpora, when the record compares the two, then it shows the missing side as not run and draws no parity or superiority from it.

### US2 Reproduce the review evidence from outside (P1)

Given only a fresh clone of the repository and the public sources the packet names, when an outside reviewer follows the packet, then they identify the reviewed files, run its commands and obtain the stated results, without asking for any local record.

Given a packet command that fails, a reviewed file whose content differs from its stated digest, or a result that differs from the stated one, when the clean-clone check runs, then the check fails and names the command, file or result.

Given a command that needs the network or a tool that is not available, when the check runs, then it reports that command as not verified and does not count it as passed.

### US3 Tell what is established from what is still owed (P2)

Given a passing internal test or a Brokkr review, when the record or packet mentions it, then it is labeled internal, and external independent review is shown as still outstanding.

Given a later revision that joins HF-107, HF-910, HF-904 or HF-907, when someone integrates it, then the record tells them which statements were bound to this revision and how to recheck each one.

## Failure cases

- A comparison criterion is empty or filled with a claim that has no source. The record is incomplete.
- A resolver or package count can change when the registry publishes new versions. It is reproducible from fully pinned inputs, or it is labeled as a dated observation.
- The check passes against the author's working copy, uncommitted files or ignored local state. It proves nothing about a clean clone.
- The check runs its own copy of the commands and the packet drifts from it. The check is not accepted.
- A required upstream source is unreachable for the reviewer. The packet states what stays unreproduced and gives the retained digest.
- A workspace test fails because of the known ledger timing defect. The failure is recorded as observed and is not rerun away or relabeled as a pass.
- Evidence would not settle the choice. The record still states one recommendation, which may be an interim one, says what the evidence does not settle and how to close that gap, and leaves the decision open.

## Functional requirements

- **FR-001** (US1) The decision record must compare the current verifier with the maintained library on conformance results, audit evidence, portability, licensing and long-term maintenance cost. Audit evidence names authors, covered code, release, features, limitations and date, or says that none was located and where was searched. Portability separates declared, built and tested platforms and toolchain versions. Licensing covers the added dependency graph and the repository's permissive policy, and distinguishes declared direct licenses from checked transitive ones.
- **FR-002** (US1) The record must use the HF-105 results at the assumed content, keeping primitive corpus, adapter and revocation results apart, with their limits. It must show both open low test gaps, at their recorded severity, as limits of the conformance evidence.
- **FR-003** (US1) The record must state what adopting each compared release line would change: dependency versions and policy exceptions, typed refusals, accepted key and signature encodings, adapter rules such as WebAuthn low-S, callers, and the work of owning either choice over time. Effects not demonstrated here are marked unverified.
- **FR-004** (US1) Each statement reused from the earlier metadata comparison must be rechecked and reported as confirmed, corrected or unverified, with what it was checked against. The record must give a recommendation, the conditions that would change it, the unresolved questions, the review evidence still needed and an owner decision recorded as not made.
- **FR-005** (US3) Every factual claim in the record and packet must be distinguishable as checked here, internal test result, upstream statement, external review evidence or unverified. Each unverified claim names the exact command or source that would check it. Internal tests and Brokkr reviews must never be described as an independent audit.
- **FR-006** (US2) The review packet must identify the reviewed files and their digests, the review scope and open questions, public sources with immutable identifiers and checksums, the toolchain, features and platforms, each command with its expected result, what it does not cover, and what a report from the reviewer must state: who reviewed, which content, what was and was not covered, findings and date.
- **FR-007** (US2) A test or documented check must exercise the packet's own commands in a fresh clone of committed content, compare digests and expected results, and fail on any difference. It must report every command it did not run, with the reason. The check and the workspace tests must pass under umask 0022 and under umask 0002.
- **FR-008** (US2) Tracked files added or changed by this story must hold no local operational record or path to one, private or home-directory path, personal or email address, credential, private signing material or draft review text. Test data is local and disposable, and no live signing occurs.
- **FR-009** (US3) The record must name the statements that depend on this revision, and for each of HF-107, HF-910, HF-904 and HF-907 what must be rechecked at integration. None of the four is in this checkout, so no conflict or compatibility with them is asserted.

## Success criteria

- **SC-001** (US1) All five criteria have an entry for the current verifier, `p256` 0.14.0 and `p256` 0.13, with zero blank cells and each claim classed and sourced. The record holds one recommendation, at least one observable condition that would change it and an owner decision marked open.
- **SC-002** (US1) The record's HF-105 figures match the packet's replay: 15 NIST cases with 3 accepted and 12 refused, 262 Wycheproof cases with 173 accepted, 68 refused and 21 unsupported, 4 SSH-SK and 6 WebAuthn adapter cases. Both test gaps appear as open and low.
- **SC-003** (US1) Each earlier statement on audit status, declared Rust version and license, the `sha2` feature link, the package counts, the duplicated package names, repeated offline resolution and the registry checksum has its own recheck outcome. The diff from the assumed content changes no dependency declaration, lockfile, `deny.toml`, toolchain file or production code. The only code it adds is the test or check of FR-007.
- **SC-004** (US2) In a fresh clone with a populated Cargo cache, under umask 0022 and again under umask 0002, the check runs every packet command marked offline and all pass. A command is left out of that set only when it needs the network or a tool that is not available. It lists the remaining commands as unverified with a count. On disposable copies, a failing command, an altered reviewed file and a wrong expected result each make the check fail and name the item, and the restored packet passes.
- **SC-005** (US2) Inspection of every line this story adds finds zero items excluded by FR-008. The packet links to no untracked or ignored file.
- **SC-006** (US3) A review of each mention of tests, reviews and audits finds no internal result presented as independent audit, and no unverified claim without its command or source. External review is listed as outstanding.
- **SC-007** (US3) Format, locked Clippy with warnings denied and the locked workspace tests are run on the delivery revision. The tests run once under umask 0022 and once under 0002, affected optional features are exercised, and every result is recorded with its revision, temporary-file location and any failure. A gate that cannot run is reported as not run.
- **SC-008** (US3) The integration list has at least one entry for each of HF-107, HF-910, HF-904 and HF-907, each naming the dependent statement, or stating why none is affected, and the action that rechecks it.

## Clarifications

Recorded on 2026-12-22 during the clarify phase. No question needed a new operator ruling. Each answer comes from the HF-106 commission, the [story](../../backlog/stories/HF-106.md), a prerequisite record or a file in this repository. "Read" means read, not built or run: no Cargo command was run in this phase. The library choice is not answered here and stays with the owner.

| # | Question | Answer | Source |
| --- | --- | --- | --- |
| Q1 | Who chooses the dependency, and may the record recommend one? | The project owner chooses. The record states one recommendation and what would change it, and leaves the owner decision open. No later phase, gate or review fills it in. | Commission; story, acceptance criteria |
| Q2 | Which content and which HF-105 results are compared? | The merge `552f6662922a54398e3e20124a4b0cbf60648f4e`, with the HF-105 results replayed there. The earlier candidate `dc02027` is not a basis. | Commission; `git diff` from `4d0b71c` to `552f666` |
| Q3 | Is a comparison acceptable when only the current verifier has conformance results? | Yes. The library side is shown as not run, with the command or source that would produce it. It supports no parity or superiority claim. | Commission: what cannot be checked offline stays unverified |
| Q4 | May earlier statements be checked against the retained copies of public material? | Yes, as a check of the copy. The record names the public source and the digest of what was compared. Whether upstream still says the same is unverified and names the command that fetches it. A packet command never needs a retained local copy. | Commission: check again, work offline, reproducible from public sources and this repository |
| Q5 | Can the packet rely on the reproduction steps of the HF-105 record? | Not as they stand. By default its block requires `HEAD` to be `4d0b71c`, and its byte comparison reads inputs that are not in Git. The packet states its own commands and names the public NIST archive and the pinned Wycheproof commit for the byte checks. | [HF-105 record](../../docs/reference/p256-conformance.md), Reproduce and Limits (read) |
| Q6 | What may a reviewer need besides a clone? | The pinned toolchain and a Cargo cache filled from public registries under the committed lockfile. The packet lists the fetch command. It needs the network, so the offline check reports it as not run. | Commission; SC-004; [toolchain file](../../rust-toolchain.toml) |
| Q7 | What happens to the two open low test gaps? | They stay open and visible as limits of the conformance evidence. This story does not fix them. Their severity and open state come from the commission. The HF-105 record does not list them. | Commission; [fixture loader](../../crates/handfest-anchors/tests/p256_conformance.rs), `parse_corpus` and the NIST values (read) |
| Q8 | Is release line 0.13 a maintained alternative? | It is compared, as FR-001 requires. Its continuing upstream maintenance is not established here and is marked unverified. | SC-001; offline posture of the commission |
| Q9 | Does a later change to a reviewed file fail the check? | Yes. The packet describes fixed content, and US2 requires a differing file to fail. Whether the check runs inside the default workspace gates is left to design, which must say in the integration list what a later story will see. | US2; FR-007; FR-009 |
| Q10 | Is check code allowed when production code is frozen? | Yes. A test or check that only verifies the packet is required. It adds no dependency. | Commission; story, delivery and verification; [house rules](../../docs/house-rules.md), section 11 |
| Q11 | What is known about HF-910? | It has no story file in this checkout. The HF-105 record gives it the open ledger timing defect. Its integration entry covers the workspace gate statements and asserts nothing else about it. | [HF-105 record](../../docs/reference/p256-conformance.md), Failed attempts (read) |
| Q12 | What if a test that this story did not change fails under either umask or on the known ledger defect? | The failure is recorded as observed. No test or production code is weakened to pass, and FR-007 is not reported as met for that run. | Commission; [house rules](../../docs/house-rules.md); failure cases above |

**Checked, with no further question.** Actor and authority (Q1). Trust inputs (Q4, Q6). Normal and refusal paths (US2 and the failure cases). Boundaries (the non-goals, Q10). Concurrency: the story adds no shared state to the product, and SC-004 damages only disposable copies. Compatibility (Q2, Q9). Delivery prerequisites: HF-105 is merged (Q2). Measurable success (SC-001 to SC-008).

**Rechecked by reading at this revision.** The lockfile holds two versions each of `getrandom` and `syn` and no other duplicated name. No workflow runs `cargo deny`. CI tests run on `ubuntu-latest`. Every selected NIST `Qx`, `Qy`, `R` and `S` value is 32 bytes with no leading zero byte, and `parse_corpus` sends every suite other than NIST to the Wycheproof parser. None of this replaces the rechecks that FR-004 requires of the delivery.

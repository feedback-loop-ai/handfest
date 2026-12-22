# HF-106 design · P-256 dependency decision and review packet

## Approach

Write two documents and one small runner. No Rust source, fixture, manifest, lockfile, `deny.toml`, toolchain or workflow file changes. The content under comparison is `552f6662922a54398e3e20124a4b0cbf60648f4e`, and HEAD differed from it only in this change's `spec.md` when this design was written.

| Path | State | Role |
| --- | --- | --- |
| `docs/reference/p256-dependency-decision.md` | proposed | Decision record for the owner |
| `docs/reference/p256-review-packet.md` | proposed | Packet for the outside reviewer. It is the only home of the commands and expected results |
| `scripts/check-review-packet.py` | proposed | Clones committed content and runs the packet's own blocks |
| `scripts/test-review-packet.py` | proposed | Refusal tests for the runner and the disposable-copy controls of SC-004 |

Existing inputs, all read-only: [p256.rs](../../crates/handfest-anchors/src/p256.rs), [ssh_sk_p256.rs](../../crates/handfest-anchors/src/ssh_sk_p256.rs), [webauthn_p256.rs](../../crates/handfest-anchors/src/webauthn_p256.rs), [webauthn_p256_signer.rs](../../crates/handfest-anchors/src/webauthn_p256_signer.rs), [p256_conformance.rs](../../crates/handfest-anchors/tests/p256_conformance.rs) and the [HF-105 record](../../docs/reference/p256-conformance.md).

The runner holds no command of its own, so it cannot drift from the packet. [Packet grammar and runner interface](contracts/README.md) · [Record contents and reviewed files](data-model.md) · [Evidence and alternatives](research.md) · [Verification](quickstart.md)

Order of work: the runner with its tests, then the packet, then the record. Commit before running the runner, because it reads committed content only. Record results last. Commits after the results may change only the record and the task marks.

### The recommendation the record states

**Interim: keep the current verifier, change nothing yet, and do not describe it as reviewed.** Close two gaps before treating the choice as settled: an independent review of the current verifier and adapters, and a disposable evaluation of `p256` against the HF-105 corpora and the dependency policy. The owner decision stays `not made`.

Any of these observations opens adoption of a maintained library:

1. The current verifier disagrees with a reference on any input, or the outside reviewer reports a finding of medium severity or higher in its arithmetic or point validation.
2. A dated independent audit is located that covers the curve arithmetic of the exact release and features to be used.
3. The owner declines to fund the review or to maintain the arithmetic.

None of them is enough alone. Under every condition the recommendation changes to adoption only for a `p256` line that also passes the evaluation below. If no line passes, the verifier stays and the record says which item failed. A false accept in the current verifier is a separate matter: it is fixed at once in its own change, without waiting for the evaluation, and it does not by itself permit adoption.

The [evaluation](data-model.md#library-evaluation) first records two baselines on the unchanged workspace: `cargo deny check` and a Rust 1.88.0 check. It judges one change per line: `p256` added with no other version change. A line then passes when:

- every primitive case matches on accept or refuse, whatever error the library returns, and none of the 21 wrong-width signatures is accepted;
- the adapter and revocation tests pass unedited in a disposable clone, with their exact diagnostics;
- it adds no `cargo deny` violation or exception beyond the baseline;
- it builds with what it adds on the declared Rust 1.88, and upstream still fixes it.

It has not been run, and neither have the baselines. 0.14.0 is expected to fail the policy item, because the retained example gained seven duplicated names. The owner may still grant an exception or ask for a wider upgrade to be evaluated. Both are theirs to decide.

Typed refusal reasons are not a pass condition. A library that refuses the right inputs would otherwise fail for naming them differently. Losing `P256Error` detail is recorded as a cost of adoption.

The baseline matters because the lockfile already holds two versions each of `getrandom` and `syn` while `deny.toml` denies duplicates with no skip. An absolute demand that `cargo deny` accept the graph might be one that no library could meet.

The tradeoff: keeping the verifier means owning a 713-line verifier module that no located outside party has reviewed. Switching today buys no located audit either, since upstream says 0.14.0's curve arithmetic has none. It also adds duplicate versions under a policy that denies them (0.14.0), or takes a line whose last release in the retained index is from April 2023 (0.13.2).

### Functional requirements

| Requirement | Design |
| --- | --- |
| FR-001 | Five criterion sections in the record, each with a row for the current verifier, 0.14.0 and 0.13.2. Audit rows carry authors, code, release, features, limitations and date, or `none located` with the places searched. Portability separates declared, built and tested. Licensing separates declared direct from checked transitive. |
| FR-002 | The conformance section uses HF-105 figures only as replayed by the packet, in three separate tables: primitive corpora, adapters, revocation. Both test gaps appear as `open, low`. |
| FR-003 | "What adopting would change" covers versions and exceptions, refusals including lost typed reasons, unjudged dependency variants, encodings, adapter rules, public exports, callers, test signers and ownership, per line. Undemonstrated effects cite an unverified entry. |
| FR-004 | Seven recheck rows from [research](research.md#earlier-statements), each `confirmed`, `corrected` or `unverified` with what was compared. One recommendation, its conditions, unresolved questions, missing review evidence and `Owner decision: **not made**`. |
| FR-005 | Every claim carries one of five classes. Each unverified claim cites a numbered entry that holds an exact command or source. See [claim classes](data-model.md#claim-classes). |
| FR-006 | The packet lists reviewed files and digests, scope and questions, public sources with identifiers and checksums, toolchain, features, platforms, commands with expected results, exclusions and the required report fields. |
| FR-007 | The runner clones committed content, runs every offline block, compares exit status and counted output lines, and reports each block it did not run. Its tests [bind the set](contracts/README.md#runner-tests) of blocks, reviewed files and rule counts, so none can drop out unnoticed. Runner and tests run under umask 0022 and 0002. |
| FR-008 | Local run state is never cited by path. The added lines are scanned and then read. The runner's tests use temporary repositories and no key. |
| FR-009 | "Statements bound to this revision" has one row each for HF-107, HF-910, HF-904 and HF-907, listed under [integration](data-model.md#integration-rows). |

### Success criteria

| Criterion | Evidence |
| --- | --- |
| SC-001 | Five sections with three rows each, no empty cell, one recommendation, observable conditions, open decision. |
| SC-002 | The packet's `corpora`, `adapter-ssh-sk` and `adapter-webauthn` expectations hold the figures, and the record repeats the same ones. |
| SC-003 | The seven recheck rows, and `git diff` from `552f666` showing no change to dependency, lock, policy, toolchain or production files. The only added code is the runner and its test. |
| SC-004 | Under both umasks, runner exit 0 with `passed=8 failed=0 not_verified=5` and each network block listed. A failing command, an altered file and a wrong expected result fail by name, a removed block fails the inventory test, and the restored clone passes. |
| SC-005 | The scan of added lines and the tracked-link check in [quickstart](quickstart.md). |
| SC-006 | A read of every mention of test, review and audit, with external review listed as outstanding. |
| SC-007 | Gate results in the record with revision, temporary-file location and every failure. |
| SC-008 | The four integration rows. |

## House rules

The [house rules](../../docs/house-rules.md) apply as follows.

- **Dependencies.** None is added. The runner uses the Python standard library, `git` and `bash`, which the repository's scripts already use. The packet's own blocks also use `cargo`, `sha256sum`, `awk`, `sort`, `uniq` and `paste`.
- **Rule 11 and this decision.** The rule allows audited cryptographic primitives as dependencies. Neither side has a located audit of its P-256 curve arithmetic, so the record states that the rule does not settle the choice.
- **Exception, coverage (rule 10).** The repository has no Python coverage tool. Each runner refusal is instead bound by a named test that asserts the exact message and fails when the guard is removed. Line and branch percentages are not claimed. Rust coverage is untouched.
- **Fail closed.** Unknown fences, malformed blocks, an empty command set, uncommitted packets and missing tools never produce a pass.
- **Complexity.** The scripts keep the repository ceilings: functions up to 100 lines and files up to 800.
- **Evidence words.** Tests and Brokkr reviews are internal. Nothing in this change is an independent audit.

## Verification

[Quickstart](quickstart.md) holds the commands: the runner and its tests under both umasks, the document checks, the scope diff, and `cargo fmt`, locked Clippy and the locked workspace tests under both umasks plus `witness-ots`. No optional feature is affected. `witness-ots` is run anyway because the CLI feature builds on the anchors crate.

Nothing was built or run while designing: this seat has no `cargo`, `rustc` or `cargo-deny`. Expected output lines were derived from the test sources, so the first real run is their proof. If an observed line differs, find out why before changing the expectation. A figure that differs from SC-002 returns to the specification.

The runner alone passes a packet from which a whole block was removed. Only its tests catch that, so both are run whenever the packet changes. This story adds no gate to CI or to the default workspace tests. A later change to a reviewed file leaves those gates green and makes the runner fail by name, which is intended. Temporary files in memory give no evidence about slow disks. On a disk, the inherited ledger lock timeouts may fail the workspace tests. Record the failure as observed.

This checkout cannot show HF-107, HF-910, HF-904 or HF-907. Integration must recheck the statements listed for them.

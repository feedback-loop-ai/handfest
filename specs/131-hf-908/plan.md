# Plan for the evidence-free wide-interval regression

## Approach

Add one assertion to [`gate_wide_integer_interval_attenuation`](../../crates/handfest-core/tests/gate_tests.rs#L1764) and deliver the proof that the integration lost nothing. The [specification](spec.md) and [story](../../.brokkr/state/tasks/handfest-roadmap/HF-908.md) are the decision record.

Current behavior, read at `77b81c18d7a02b0979e6d5b4a2559ae901d36a36`:

- The `bind` closure already builds every mandate with [`VerifiedMandate::legacy`](../../crates/handfest-core/src/evidence.rs#L607). The compilation failure in the story is not expected on this revision.
- [`VerifiedMandate`](../../crates/handfest-core/src/gate.rs#L41) has a `pub(crate) evidence` field. Its equality compares only AST and proof, and authorization does not read the attachment. Nothing in the test would notice an attachment.
- [`has_evidence_attachment`](../../crates/handfest-core/src/evidence.rs#L617) is the public observation.

The whole implementation is these five added lines, directly after `let chain = [root.clone(), bind(child, AssuranceLevel::LocalKey)];` and before either gate call:

```rust
        assert_eq!(
            chain.each_ref().map(|m| m.has_evidence_attachment()),
            [false, false],
            "upper {upper}"
        );
```

It reads the array that both gate calls receive, so it covers the parent and both children. A failure prints which hop carries evidence and which child bound was running. No other line changes.

The closure keeps the method chain at 53 characters, within rustfmt's default `chain_width` of 60, so it stays on one line and the statement stays five lines. The repository has no rustfmt configuration. The path form `map(VerifiedMandate::has_evidence_attachment)` makes a 62-character chain that rustfmt would split.

| Path | Status | Change |
| --- | --- | --- |
| [`crates/handfest-core/tests/gate_tests.rs`](../../crates/handfest-core/tests/gate_tests.rs) | Existing | Add the assertion above. 1,839 lines become 1,844, within the 2,000-line test ceiling. |

No tracked path is proposed. Control edits exist only in disposable copies. The delivery record goes to `.brokkr/state/hf908/record.md`, which Git ignores, and its summary goes into the implementation result notes.

| Requirement | Design |
| --- | --- |
| FR-001 | Keep the test name, the legacy constructor and the AST and proof inputs as they are. Run the exact name on the delivered revision. |
| FR-002 | The added assertion checks each submitted mandate, on both loop iterations. |
| FR-003 | Additions only. Bounds, signers, actor kinds, assurance values, policy, request, fact, usage, time, outcomes, existing assertions and the HF-104 probe, count and lattice tests stay byte for byte. |
| FR-004 | Restore the original `bind` literal in a disposable copy, record the compiler output, then restore. Run the core gate tests on `552f6662` and `d019384f` for comparison. |
| FR-005 | Print the same observation from the HF-104 revision `4249a889` and from the delivered test, then compare the two byte for byte. It covers both ASTs, all proof fields, the gate inputs, both chain results, verdicts and receipts. |
| FR-006 | Apply three expectation edits and three evidence edits one at a time, check the failing assertion, restore and rerun. Repeat the evidence edits without the added check. |
| FR-007 | Compare runner listings of both parents and the delivered revision, name every difference and complete the record described in the [state model](data-model.md). |

The exact edits and commands are in the [quickstart](quickstart.md). The fixture values are in the [state model](data-model.md) and the observable behavior in the [contract](contracts/README.md).

Stop instead of working around any of these: the pinned toolchain or locked dependencies are unavailable; a product defect appears, which is reported for a separate story; an existing test or timeout fails, which is reported with its output and never relaxed or retried; a control fails for any reason other than its intended one. A security gap is reported as `security-hold`. Planning found none: the legacy constructor grants no authority outside the test.

## House rules

The change is test-only. It adds no production code, dependency, public item, error type, lint override or `unsafe`, and it does not touch `no_std` core behavior. The assertion compares exact values. Its failing branch is bound by three disposable mutations, and every control names the assertion it must hit. The function stays under 100 lines and within the nesting ceiling, which all-target Clippy checks. The story rules out a committed negative test and committed assertions on proof values, so both proofs are shown once at delivery and are not guarded afterwards. [House rules](../../docs/house-rules.md)

## Verification

| Success criterion | Evidence and measurable check |
| --- | --- |
| SC-001 | The exact-name run reports `1 passed; 0 failed; 0 ignored` with default features, `--all-features` and `--no-default-features`. `handfest-core` declares no features, so these compile the same code. |
| SC-002 | Evidence on the parent, the wide child and the narrow child each panics at the added assertion with the expected array and bound. The same three edits pass once the assertion is removed. Restored source passes. |
| SC-003 | `git diff --numstat` from the approval commit, leaving out the task list, shows only `5 0` for `gate_tests.rs`. The file keeps 28 `#[test]` functions. Formatting, all-target Clippy, default and all-feature locked workspace tests and the three core no-default-features commands exit zero. |
| SC-004 | With the literal restored, the gate test target reports one error, at `gate_tests.rs:1780`, about a private field. No test runs. The full diagnostic is recorded. The restored source passes. |
| SC-005 | The two observation lines from each revision are identical, receipt hashes included. Moving one `valid_until` by one second changes the comparison while the test still passes. |
| SC-006 | Each expectation edit compiles, panics at the line of its own assertion and leaves the original passing before and after. |
| SC-007 | Recorded runs show 1 exact regression, 3 evidence unit tests, 24 evidence integration tests, 12 interval probe tests, 3 decimal count tests and 4 bounded lattice tests. Every listing difference has a name and a reason. |

The verification gate keeps temporary test files in memory, so the local runs set `TMPDIR` to a short private directory under `/dev/shm`.

Before delivery, check whether HF-110, HF-910, HF-907 or HF-904 has merged. After any of them, restate the parents and implementation base, redo the inventory and rerun the workspace gates. For HF-110, repeat the regression, comparison and controls too. Do the same for HF-910 if its diff touches core sources or `gate_tests.rs`, and for HF-907 or HF-904 if either unexpectedly touches core.

Planning ran no build, test or formatter because its environment has no `cargo`, `rustc` or `rustfmt`. Statements about formatting, compilation and execution are expectations for implementation and verification to establish.

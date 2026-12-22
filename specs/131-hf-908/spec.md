# HF-908 · Keep the wide-interval regression compatible with verified evidence

## Scope

A maintainer can run the HF-104 wide-interval regression on the revision that integrates HF-107, with its original mandates and proofs, and the regression itself refuses a fixture that carries authenticated evidence. Source story: [HF-908](../../.brokkr/state/tasks/handfest-roadmap/HF-908.md). Prerequisites: [HF-104](../../.brokkr/state/tasks/handfest-roadmap/HF-104.md) and [HF-107](../../.brokkr/state/tasks/handfest-roadmap/HF-107.md).

The delivery starts at `77b81c18d7a02b0979e6d5b4a2559ae901d36a36`. The fixture already uses the supported legacy constructor there, so the compilation failure in the brief is expected to be gone. What remains is one missing requirement in [`gate_wide_integer_interval_attenuation`](../../crates/handfest-core/tests/gate_tests.rs#L1764), which nothing in it checks today, and the proof the story asks for.

The only implementation path is `crates/handfest-core/tests/gate_tests.rs`, and the only change to it adds the check that the fixture carries no authenticated evidence. Delivery also records the reproduction, comparison, controls, inventory and gate results.

Non-goals: production code, manifests, policy, proof semantics, other stories' specifications and other fixtures. No existing test, assertion or timeout is removed, relaxed, ignored, serialized or retried. No new in-tree assertions on proof values are added; their preservation is shown by comparison with the original definition. A product defect stops the delivery and is reported for a separate story. A security gap is reported as `security-hold`.

Assumptions: all controls use disposable copies outside the tracked tree and local fixture values. Scratch files go under `.brokkr/state/hf908`, never `.brokkr/state/scratch`. The verification gate keeps temporary test files in memory. A Rust toolchain matching [rust-toolchain.toml](../../rust-toolchain.toml) is available to implementation and verification.

## User scenarios

### US1 Run the original wide-interval case with evidence-free mandates (P1)

Given the integrated revision, a parent with `n IN {0, 1, 2}`, children with `0 <= n <= 1_000_000_000` and `0 <= n <= 2`, and their original proofs, when the maintainer runs the regression, then the wide chain is refused for failed attenuation, the narrow chain is permitted, both receipts verify with their ordered mandate identities, and the parent and both children carry no authenticated evidence.

Given a disposable copy in which the parent or a child carries authenticated evidence with the same AST and proof, when the maintainer runs the delivered regression, then it fails at the evidence check. Given the same alteration without the added check, when the regression runs, then every earlier assertion passes, which shows that the check is needed.

### US2 Check that nothing was lost in the integration (P2)

Given the accepted parent revisions, when a reviewer restores the original struct literal on a disposable copy, then the core gate tests fail to compile at that literal for the private evidence field alone. When the reviewer restores the delivered source, then the tests pass again.

Given the original HF-104 definition and the delivered one, when the reviewer compares what each submits to the gate and what the gate returns, then the values agree, and each deliberately altered expectation fails its own assertion.

## Functional requirements

- **FR-001** (US1) The regression keeps its name and runs on the integrated revision. Its parent and child mandates are built with the supported HF-107 legacy constructor from the same AST and proof as the original HF-104 definition.
- **FR-002** (US1) The regression must fail if any mandate it submits to the gate, the parent or either child, carries authenticated evidence.
- **FR-003** (US1) Preserve the wide policy, both children, the distinct validity bounds 2026-11-24T17:00:00Z and 2026-11-25T02:00:00Z, the signer keys, actor kinds, the `QualifiedQes` parent and `LocalKey` child assurance, the request, fact, empty usage and fixed time, both outcomes and every existing assertion. The HF-104 interval probe, decimal count and bounded lattice checks stay unchanged.
- **FR-004** (US2) Reproduce the original compilation failure on a disposable copy of the delivered revision and compare it with both parent revisions named in the clarifications. Restore and repeat the passing run.
- **FR-005** (US2) Compare the delivered fixture with the original HF-104 definition at its own revision, covering both ASTs, every proof field, both chain results, both verdicts and both receipts.
- **FR-006** (US2) Run independent expectation controls for the wide outcome, the narrower verdict and the ordered receipt identities, plus the evidence controls of US1. Each must fail only for its intended reason. Restore and repeat after the controls.
- **FR-007** (US2) Reconcile the test inventory of the actual parents with the delivered revision and account for every difference by name. Record the parent revisions, commands, results, limitations and original regression names, and state what to recheck for unmerged stories.

## Success criteria

- **SC-001** (US1) The exact-name run of `gate_wide_integer_interval_attenuation` reports one passed test and none failed or ignored in the default, all-feature and core no-default-features builds. A run that matches no test does not count.
- **SC-002** (US1) Evidence attached to the parent alone, and separately to a child, each makes the delivered regression fail at the evidence check and at no earlier assertion. The same alterations without the added check pass. Restored source passes.
- **SC-003** (US1) Apart from task completion marks, the implementation diff from the approved plan touches only `crates/handfest-core/tests/gate_tests.rs` and removes no line from it. The file keeps its 28 named tests. Formatting, all-target Clippy with warnings denied, locked default and all-feature workspace tests, and the no-default-features core check, Clippy and tests pass.
- **SC-004** (US2) With the original literal restored, the only compiler error from the core gate test target is at that literal and concerns the private field, so no test in the target runs. The record gives the exact diagnostic. Restoring the delivered source passes.
- **SC-005** (US2) The comparison in FR-005 shows no difference, including the receipt hashes. A one-value alteration to a validity bound on a disposable copy is detected, so the comparison can see the values it claims to preserve.
- **SC-006** (US2) Each of the three expectation controls fails at its own assertion with no compilation error, and the original expectations pass before and after each control.
- **SC-007** (US2) The record lists and shows executed the exact regression, the core evidence unit and integration tests, the twelve interval probe tests, the three decimal count tests and the four bounded lattice tests. The test runner's listing of the delivered revision and both parents leaves no difference unnamed.

## Clarifications

- **What are the parents?** HF-104 shipped at `4249a889408b9f2110709732e0317b3adf9f0322`. Pull request #69 (`77b81c18`) has first parent `552f6662922a54398e3e20124a4b0cbf60648f4e`, which contains HF-104 and not HF-107, and second parent `b2b17411e12abec256ae405cf1fbacb3ab8a1574`. Within that branch, integration commit `234570655daa71d234218941154d032058cd1f66` joins the HF-107 revision `d019384f8c525799eda24d2c3949e63fba760fce`, which does not contain HF-104, with `552f6662`. The two sides to compare are therefore `552f6662` and `d019384f`. `gate_tests.rs` is identical at `4249a889` and `552f6662`.
- **What did the textual join break?** A Git merge of `d019384f` with `4249a889` has no conflicts and leaves one struct literal in the core tests, at `gate_tests.rs:1780`. A merge of `d019384f` with `552f6662` leaves that same literal and the same `gate_tests.rs` bytes. It also leaves three receipt fixture literals in `common/receipt_v2_oracle.rs` and `receipt_v2_gate_tests.rs`, and textual conflicts in five test files outside core. Those belong to other stories and are already resolved on main.
- **What did the HF-107 delivery already change?** HF-107's own commits moved the other fixtures in `gate_tests.rs` to the legacy constructor. Integration commit `23457065` changed only the wide-interval fixture relative to the textual join of that file, with the same AST and proof.
- **What did the original definition and its uses require?** At HF-104, `VerifiedMandate` had two public fields, the AST and the proof. HF-107 added a [private evidence field](../../crates/handfest-core/src/gate.rs#L44), and the [legacy constructor](../../crates/handfest-core/src/evidence.rs#L607) stores both values unchanged with no attachment. The fixture reads the parent's `WHERE` clauses, clones the parent, and passes both chains to chain verification and authorization. None of these uses needs an attachment.
- **Must the test itself assert the absence of evidence?** Yes. The brief's first criterion says to require it, and `gate_tests.rs` has no such check. Mandate equality compares only the AST and proof, and authorization does not read the attachment, so a fixture that gained evidence would pass every current assertion. The public observation is `has_evidence_attachment`.
- **What is verified so far?** Specification used Git objects and source reading only. Its seat has no Rust toolchain, so no build or test has been run. Every compilation and execution statement above is an expectation for implementation and verification to establish.
- **What is the starting inventory?** Counting `#[test]` functions under `crates/` by file and name gives 968 at `552f6662`, 933 at `d019384f`, 1106 in their union and 1104 at the starting revision. `gate_tests.rs` has 28, 27 and 28; `d019384f` lacks only the wide-interval case. Three differences from the union account for the total:
  - `ssh_sk_signer_from_key_path_resolves_pub_and_companion_without_reading_private_key` in `handfest-anchors/tests/ssh_sk_tests.rs` is only on the `d019384f` side. Main had already replaced it with `ssh_sk_signer_uses_original_handle_for_signing` (`33d1e71`).
  - `resolve_signer_loads_ssh_sk_pub_and_companion_pub_without_reading_private_key` in `handfest-cli/src/main_tests.rs` is only on that side. The same commit replaced it with `resolve_signer_loads_ssh_sk_pub_and_companion_pub`.
  - `ssh_sk_companion_lookup_observes_reads_at_both_entry_points` moved from `main_tests.rs` to `ssh_sk_read_observer_tests.rs` in `23457065` and runs once.

  Documentation examples and script checks are outside this count. The runner listings required by SC-007 are the delivery evidence.
- **What must be rechecked if another story merges first?** HF-110, HF-910, HF-907 and HF-904 are not merged. After any of them, restate the parents and the implementation base, redo the inventory and rerun the workspace gates. HF-110 may change receipts or storage, so also repeat the regression, the comparison and the controls. This checkout has no HF-910 brief, so inspect its diff and do the same if it touches core sources or `gate_tests.rs`. HF-907 concerns popup approval and HF-904 installed guidance; if either unexpectedly touches core, repeat the regression checks too.

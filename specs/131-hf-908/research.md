# Research for the wide-interval fixture

## Decision

Assert `has_evidence_attachment` for both entries of the submitted `chain`, with `assert_eq!` against `[false, false]` and the child bound as the message. [Test](../../crates/handfest-core/tests/gate_tests.rs#L1764) · [Observation](../../crates/handfest-core/src/evidence.rs#L617)

The tradeoff is a five-line statement instead of a one-line one. The extra lines buy a failure that says which mandate on which iteration carried evidence, so each of the three controls shows that it failed for its own reason.

Prove preservation by comparing output with the HF-104 definition at its own revision. `Cargo.lock`, the workspace and core manifests and `rust-toolchain.toml` are identical between `4249a889` and `77b81c18`, and the printed types keep their fields, so equal inputs should print equally.

## Alternatives

- **Deliver the proof and leave the test as it is.** This is the smallest option. The story requires the fixture to carry no authenticated evidence, and a fixture that gained it would pass every current assertion. Rejected.
- **`assert!(chain.iter().all(|m| !m.has_evidence_attachment()));`** It satisfies the requirement in one line. All three controls would fail with the same message and location, and the wide-child and narrow-child failures could not be told apart. Rejected for that reason only.
- **Pass `VerifiedMandate::has_evidence_attachment` to `map` as a path.** It means the same as the closure, but the chain is 62 characters and rustfmt's default `chain_width` is 60. The statement would take seven lines, which changes the planned diff for no gain. The closure is 53 characters. Clippy's lint against such closures, `redundant_closure_for_method_calls`, is pedantic and is not enabled here.
- **Assert inside `bind`.** It checks what the constructor returned, not what reaches the gate. Evidence attached to `root` after binding would pass.
- **Check `inspect(..)` for `Absent`.** It asks about one evidence property at a time. An attachment with another property would pass.
- **Commit a negative test or assertions on proof values.** The specification excludes both. The cost is that a later edit moving a validity bound while still containing the fixed time would go unnoticed, because receipts do not hash proof fields. [Receipt hash](../../crates/handfest-core/src/gate.rs#L169)
- **Rebuild the fixture or add a test helper for evidence-free mandates.** The supported constructor is already in use, and a helper would have one consumer.

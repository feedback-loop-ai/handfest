# Wide-interval regression contract

## Interface

The only interface is the test `gate_wide_integer_interval_attenuation` in [`gate_tests.rs`](../../../crates/handfest-core/tests/gate_tests.rs#L1764). Its inputs are the local fixtures in the [state model](../data-model.md).

| Submitted chain | Chain result | Verdict and receipt |
| --- | --- | --- |
| Parent and wide child | Hop-0 `AttenuationFailed` carrying `PredicateNotImplied` for the parent's `n IN {0, 1, 2}` | `Deny` with that error's text |
| Parent and narrow child | `Ok(())` | `Permit` |

Each receipt carries the returned verdict, the parent and child identities in that order and a verifying hash. These are existing assertions.

The added refusal belongs to the test, not the gate: if any submitted mandate reports `has_evidence_attachment()`, the test panics before the gate is called for that chain. The message names the child bound and shows the flag for each hop. The gate's own handling of attached evidence is unchanged.

The trust boundary is unchanged. `VerifiedMandate::legacy` records values that no anchor verified, which is what these local proofs are. The controls additionally call the public [`seal_mandate_evidence` and `attach_mandate`](../../../crates/handfest-core/src/evidence.rs#L243) in disposable copies to produce an attachment. No product code or committed change gains that call.

## Compatibility

No public API, wire form, stored data, policy, manifest or proof semantics change, and there is nothing to migrate. The test keeps its name, so filters that select it still work. It uses public items that exist since HF-107 and therefore does not compile on a revision without HF-107, which already holds for its legacy constructor call. The workspace minimum Rust version is 1.88, which has `each_ref`.

# HF-909 research

## Decision

Leave the grant guard untouched. Add `ssh_sk_revocation_propagates_strict_verification_errors` with two detectors that mirror the grant protection from [HF-901](../../docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md#c5--strict-verification-and-error-propagation):

1. A runtime refusal. A valid revocation verifies, then changing only the signed counter returns the exact `InvalidSignature` diagnostic. It catches a swallowed verification error even if someone later updates the pinned text.
2. A pinned `verify_revocation_ssh_sk_ed25519` with three controls. It catches ordinary verification inside the entry and a conditional early return, which valid fixtures cannot see.

The shared `verify_sshsig_blob` stays pinned once, by the existing guard.

**Why anything is added.** Predicted by reading, to be confirmed by trial:

| Revocation defect | Caught today? |
| --- | --- |
| `verify` for `verify_strict` in the shared verifier | Yes, by the grant guard. |
| Entry calls an ordinary-verification copy of the verifier | No. |
| Unconditional early success without evidence | Yes, by the HF-107 valid-evidence binding assertion and the adapter packet refusal. |
| Every verifier error discarded | Yes, by the HF-107 missing-presence cases. |
| Early success behind a condition | No. |
| Signature error discarded while the presence refusal stays | No. No case gives this entry a bad signature. |

**Main tradeoff.** A pinned function fails on any edit, including a harmless refactor, and sees nothing inside the functions it calls. The cost is accepted because it is the only dependency-free check here that refuses a branch no fixture takes. Whoever updates the pin must redo the clause mapping.

## Alternatives

| Option | Benefit | Why not |
| --- | --- | --- |
| Deliver the proof only and change no test | Smallest | Leaves three revocation defects unrefused, if the trials confirm the prediction. It remains the outcome if they do not. |
| Runtime refusal only, no pin | No source text, survives refactors | Valid signatures agree under both verification modes, and a conditional branch is never taken. FR-004 is not met. |
| Crafted signature with a small-order `R`, which ordinary verification accepts and strict verification refuses | A behavioral strictness check that also reaches called functions | Needs scalar arithmetic outside the repository and an opaque pinned vector, and still misses conditional branches. It exceeds the grant protection. It could be its own story for all Ed25519 adapters. |
| Add the revocation text to the existing guard function | One function | Changes the old guard and what its controls mean, and mixes two paths under a grant test name. |
| Parse the source into a syntax tree | Less sensitive to layout | Needs a new dependency. |
| Make both entries share one production function | One place to guard | A product edit, excluded by the brief. |

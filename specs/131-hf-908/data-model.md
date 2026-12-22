# Data model

## State and constraints

Nothing is persisted and no type changes. The test holds three `VerifiedMandate` values in memory, each with a public `ast`, a public `proof` and a crate-private optional `evidence` attachment. The test must see no attachment on any of them. [Type](../../crates/handfest-core/src/gate.rs#L41) · [Legacy constructor](../../crates/handfest-core/src/evidence.rs#L607)

| Proof field | Parent | Wide child and narrow child |
| --- | --- | --- |
| `anchor_id` | `test-anchor` | `test-anchor` |
| `assurance` | `QualifiedQes` | `LocalKey` |
| `signer_key` | `ed25519:9b1e44a0` | `ed25519:3c8d19f2` |
| `actor_kind` | `Human` | `Agent` |
| `valid_from` | `2026-11-24T17:00:00Z` | `2026-11-24T17:00:00Z` |
| `valid_until` | `2026-11-25T02:00:00Z` | `2026-11-25T02:00:00Z` |

The parent allows `n IN {0, 1, 2}`. The children require `0 <= n <= 1_000_000_000` and `0 <= n <= 2`. The request actor is `ed25519:7f01aa99`, the fact is `n = 1`, usage is empty, the time is `2026-11-24T18:01:30Z` and there is no previous receipt.

The delivery record in `.brokkr/state/hf908/record.md` is untracked run evidence. It holds:

- the parent revisions `552f6662922a54398e3e20124a4b0cbf60648f4e` and `d019384f8c525799eda24d2c3949e63fba760fce`, the HF-104 revision `4249a889408b9f2110709732e0317b3adf9f0322`, the integration commit `234570655daa71d234218941154d032058cd1f66`, the second parent `b2b17411e12abec256ae405cf1fbacb3ab8a1574` of the merge, the approval commit and the delivered commit
- every command, its exit status and its decisive output, including the compiler diagnostic, the observation lines and each control's panic text
- the original regression names, the named inventory differences, limitations and what to recheck for unmerged stories

It must hold fixture values only, with no personal data or credentials.

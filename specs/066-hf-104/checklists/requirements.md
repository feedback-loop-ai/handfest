# Requirements quality checklist

- [X] FR-001 identifies the observable cutoff before the first membership lookup and specifies a gate request whose verified fact satisfies both predicates, making attenuation the cause of denial.
- [X] FR-002 separates cardinality from coverage with the same child interval and equal-sized covered and gapped parent sets.
- [X] FR-003 defines all helper outcomes, scopes invalid scales to internal tests and explains conservative refusal through a skipped-band lower bound above supported parent set capacity.
- [X] FR-004 specifies pre-walk refusal for unavailable or oversized counts and requires full coverage when an interval fits. The state model gives bounds for both counting and the walk.
- [X] SC-001 names both wide integer intervals and requires a per-invocation zero-probe assertion that fails when the cutoff is bypassed even though the results still deny.
- [X] SC-002 specifies exact lattice outcomes, typed gate attenuation at hop 0, and a permit control. The plan binds each receipt to the returned verdict, chain IDs and a verifying hash.
- [X] SC-003 supplies exact outcomes for same-band, adjacent, nonadjacent, reversed, overflowing and invalid-scale inputs. It distinguishes a nonadjacent count that fits in u128 from arithmetic overflow.
- [X] SC-004 specifies covered and missing-endpoint cases, refusal for a nonadjacent pair with both endpoints present, and measurable probe and fixed-representation bounds.
- [X] The brief and review ledger map to the integer cutoff and gate evidence and the decimal helper contract. Each story has implementation and proof tasks, the task paths match the design manifest, and prerequisites precede their consumers.

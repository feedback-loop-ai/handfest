# Requirements quality checklist

- [X] FR-001 identifies the cutoff before the first membership lookup and uses a gate request whose verified fact satisfies both predicates, making attenuation the cause of denial. The measured path derives its bound from the same parent set it probes.
- [X] FR-002 distinguishes cardinality from coverage with the same child interval and equal-sized covered and gapped parent sets. The lattice task expects the exact parent predicate on refusal and covers contradictory child bounds separately.
- [X] FR-003 defines all helper outcomes, requires scale validation before ordering and explains conservative refusal through a skipped-band lower bound above supported parent set capacity.
- [X] FR-004 specifies pre-walk refusal for unavailable or oversized counts and full coverage when an interval fits. The state model gives bounds for both counting and the walk.
- [X] SC-001 names both wide integer intervals and requires per-invocation zero-probe assertions. The task list requires both the cutoff and set-length mutations to expose probes while the results still refuse.
- [X] SC-002 specifies exact lattice outcomes, typed gate attenuation at hop 0 and a permit control. The gate tasks bind each receipt to the returned verdict, chain IDs and a verifying hash, and require the named test's passing line in the recorded output.
- [X] SC-003 supplies exact outcomes for same-band, adjacent, nonadjacent, reversed, overflowing and invalid-scale inputs. The proof task references the plan's [supplemental table](../plan.md#supplemental-verification-fixtures) for both outer transitions, equivalent encodings, the negative-to-central transition and the three adjacent-overflow cases.
- [X] SC-004 specifies covered and missing-endpoint cases, pre-walk refusal for a nonadjacent interval or an undersized parent set, an equal-sized interior-gap refusal and measurable bounds for probes and counting work.
- [X] The brief and review ledger map to the integer cutoff and gate evidence and the decimal helper contract. Each story has implementation and proof tasks, the task paths match the design manifest, and prerequisites precede their consumers.

# Design record · Authority and timing for mandate and key revocation

## Observed decision

`parse_canonical_revocation` checks the text and `RevocationSnapshot::insert` validates the verified statement. `check_chain_revocations` walks root to leaf, checking the mandate, grantor key and grantee key at each hop. Within each check it visits statements in ID order.

## Inferred rationale

Checking authority against the chain allows a single statement to apply to descendants. Results depend on the exact chain and snapshot presented.

## Alternative and tradeoff

An unconditional global target list would let unrelated parties block grants by publishing a matching target.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

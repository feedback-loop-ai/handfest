# Design record · Reproducible hashes for decision receipts

## Observed decision

`build_receipt` formats the operation and sets the digest using `DecisionReceipt::compute_hash`. SHA-256 starts with `HANDFEST-RECEIPT-v1` and a zero byte, then consumes the predecessor tag and optional digest, chain count and IDs, actor scheme and value, action, resource, timestamp and verdict.

## Inferred rationale

Explicit tags and length prefixes separate fields deterministically while requiring implementations to agree on their exact order.

## Alternative and tradeoff

Hashing a display JSON document would make the digest depend on key order and formatting choices.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

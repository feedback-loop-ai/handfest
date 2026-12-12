# Design record · Request a verified signature through a Unix socket

## Observed decision

The daemon validates the socket path and permissions, decodes a bounded request and prepares canonical terms for approval. It passes the remaining time to the prompt and checks elapsed time before signing. The client uses `request_and_verify_signature` before writing the result.

## Inferred rationale

Separating the daemon and independently checking its output reduces the trust required of the submitting process and the socket response. Serialized prompts can delay concurrent requests.

## Alternative and tradeoff

Returning a signature without the full signed envelope would require clients to reconstruct the exact canonical metadata independently.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

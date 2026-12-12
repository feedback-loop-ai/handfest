# Data model · Refresh MCP mandate files during a session

## State and constraints

- Each signed mandate JSON file is limited to 4 MiB. Unix fingerprints use file identity, ownership, mode, size and timestamps. The non-Unix fallback includes a content digest.
- The optional last fingerprint represents a verified chain. A failed reload forces another attempt on the next check.

## Type definitions

[`FileFingerprint`](../../crates/handfest-mcp/src/reloader.rs#L53) · [`ContentDigestFingerprint`](../../crates/handfest-mcp/src/reloader.rs#L46)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)

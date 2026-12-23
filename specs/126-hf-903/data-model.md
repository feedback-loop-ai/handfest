# HF-903 data model

No table, column, hash, receipt or file format changes. All types below are in memory.

## Entities

| Type | Home | Content |
| --- | --- | --- |
| Stored revocation row | SQLite `revocations` table (unchanged) | ID, canonical words, anchor, assurance, actor kind, signer key, window, signature text, previous and entry hash |
| `StoredRevocation` (existing) | `handfest-ledger` | A structurally checked row: ID, unattached `VerifiedRevocation`, signature text. Its name keeps; it asserts nothing about the signature |
| `RevocationAuthenticator` (new) | `handfest-core` | One operation from envelope fields and signature to `VerifiedRevocation` or `RevocationAuthError` |
| `NoRevocationAuthenticator` (new) | `handfest-core` | Always returns `NoAuthenticator` |
| `AnchorRevocationAuthenticator<V>` (new) | `handfest-anchors` | Owns one `AnchorVerifier` |
| `SqliteLedger<A>` (changed) | `handfest-ledger` | Connection, handle guard, authenticator `A` |

`seq` is the row's 1-based position; the structural check already requires contiguous sequence numbers, so no field is added to `StoredRevocation`.

## State and constraints

A row is in one of three states for one operation; nothing is persisted about it.

| State | Reached by | Effect |
| --- | --- | --- |
| Structurally invalid | Column, encoding, chain or proof-shape check fails | Existing `LedgerError::Integrity`, unchanged, before any authentication |
| Unauthenticated | No authenticator, unsupported scheme, refusal, or a result that does not match | `LedgerError::RevocationAuthentication`; the transaction rolls back |
| Authenticated | The authenticator accepts and the result matches the row | Admitted to this operation's snapshot |

Constraints:

1. All rows are structurally checked before the first is authenticated, so structural messages do not depend on the verifier.
2. Rows are authenticated in sequence; the first failure ends the operation and is the one named. Rows unrelated to the request count too.
3. A match means the returned statement and proof equal the row's. If the result carries evidence, it must bind the row's envelope and signature (`check_revocation_binding`).
4. A snapshot built from rows exists only inside the operation that read them. Nothing is cached between operations.
5. Admission order is unchanged: stored rows first, then `extend_from(extra)`, so the stored copy stays the incumbent on an equal cutoff and the strictly earlier cutoff wins (HF-102).
6. The authenticator must not access the ledger (it runs under the lock) and its answer must not depend on the current time: the validity window of a revocation is applied by the gate, as today.
7. With no stored rows the authenticator is never called, whatever its type.

## Compatibility of data

Existing ledgers need no migration. A ledger whose rows all verify behaves as before. A ledger holding a row the selected verifier refuses (including placeholder signatures written through the API) stops enforcing, on purpose.

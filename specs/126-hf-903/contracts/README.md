# HF-903 contracts

## Interface

Names are the proposed public surface; the delivery may adjust private helpers.

### handfest-core: `revocation_auth` (new, `no_std` + alloc, no I/O)

```rust
pub trait RevocationAuthenticator {
    /// Verifies one stored or supplied revocation envelope.
    /// Must not access the ledger and must not depend on the current time.
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError>;
}

pub enum RevocationAuthError {
    NoAuthenticator,
    UnsupportedScheme(Box<dyn core::error::Error + Send + Sync>),
    Refused(Box<dyn core::error::Error + Send + Sync>),
    ResultMismatch,
}

pub struct NoRevocationAuthenticator; // always Err(NoAuthenticator)
```

`UnsupportedScheme` and `Refused` display the source unchanged. `handfest-ledger` re-exports the three items.

### handfest-anchors: `revocation_authenticator` (new)

```rust
pub struct AnchorRevocationAuthenticator<V: AnchorVerifier = AnchorRegistry>;

impl<V: AnchorVerifier> AnchorRevocationAuthenticator<V> {
    pub fn new(verifier: V) -> Self;
    /// Same verification, keeping the `AnchorError`.
    pub fn verify_fields(&self, fields: RawEnvelopeFields<'_>, signature_hex: &str)
        -> Result<VerifiedRevocation, AnchorError>;
}
impl AnchorRevocationAuthenticator<AnchorRegistry> {
    pub fn default_registry() -> Self;
}
impl<V: AnchorVerifier> RevocationAuthenticator for AnchorRevocationAuthenticator<V> { .. }
```

`AnchorError::UnsupportedKeyScheme` maps to `UnsupportedScheme`; every other error to `Refused`. It uses the verifier it was given and nothing else. A custom `AnchorVerifier` that does not implement `verify_revocation` keeps the trait default and therefore refuses every stored row.

### handfest-ledger

```rust
pub struct SqliteLedger<A = NoRevocationAuthenticator> { .. }

impl SqliteLedger<NoRevocationAuthenticator> { /* open, open_existing, open_read_only, open_in_memory, init */ }
impl<A> SqliteLedger<A> {
    pub fn with_revocation_authenticator<B: RevocationAuthenticator>(self, authenticator: B)
        -> SqliteLedger<B>;
    // record_revocation*, record_denial*, list_stored_revocations, verify_integrity, audits
}
impl<A: RevocationAuthenticator> SqliteLedger<A> {
    // evaluate_and_record*, record_denial_with_revocations*, load_revocations
}
impl<A: RevocationAuthenticator> ReceiptLedger for SqliteLedger<A> { .. } // and ReadSnapshotLedger, TransactionalLedger

LedgerError::RevocationAuthentication {
    revocation_id: RevocationId,
    seq: u64,
    source: RevocationAuthError,
}

impl StoredRevocation {
    pub fn with_envelope_fields<R>(&self, f: impl FnOnce(RawEnvelopeFields<'_>, &str) -> R) -> R;
}
```

Display: `ledger integrity error: stored revocation <id> at seq <seq> failed authentication: <source>`. `Error::source` returns the `RevocationAuthError`. `Debug` for `SqliteLedger` stays opaque and still names the type. The `ReceiptLedger` trait signatures do not change.

### Errors at host boundaries (existing boundaries, new cause)

| Surface | On an unauthenticated row |
| --- | --- |
| CLI `check` | Non-zero exit, `ledger evaluation failed: <error>`, classified with integrity errors |
| CLI `verify`, `audit`, `init` | Unchanged codes and messages |
| MCP `tools/call` | JSON-RPC `-32603`, `handfest ledger evaluation failed: <error>` |
| MCP `tools/list` | `handfest ledger revocation verification failed: <error>`; no tool listed |
| MCP early denial | `handfest ledger denial recording failed` |
| HTTP | `500`, `ledger_error` |
| exec | Runtime error from the ledger error |
| `GateEngine` | `PepError::Ledger` |

No tool is called, no upstream effect happens and no credential is loaded in any of them.

### Trust boundaries

The database file and anyone who can call `record_revocation` are untrusted for enforcement. The host that selects the verifier is trusted. An authenticator is code the host chose; the ledger still refuses a result that does not match the row. Shipped programs use `AnchorRegistry::default_registry()` and take no new flag.

## Compatibility

- **Embedding callers** that enforce against stored revocations must attach an authenticator. Without one they get `NoAuthenticator` once a row exists. This is the intended break.
- **Source**: code writing `SqliteLedger` without parameters keeps compiling. Functions that take `&mut SqliteLedger` accept only the unattached type and need a parameter if they are handed an attached one.
- **`LedgerError`** gains a variant: exhaustive matches need an arm, including the compiled snippet in `docs/reference/verified-evidence.md`.
- **Behaviour**: `load_revocations` authenticates; `list_stored_revocations` and audits stay structural. A snapshot from `load_revocations` may now carry evidence attachments.
- **Unchanged**: receipts, hashes, rulings on genuine ledgers, schema, command-line flags, CLI `verify`/`audit`/`init` output.

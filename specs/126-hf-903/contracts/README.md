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

| Variant | `Display` | `Error::source` |
| --- | --- | --- |
| `NoAuthenticator` | `no revocation authenticator is configured` | `None` |
| `UnsupportedScheme(e)` | the text of `e`, unchanged | `Some(e)` |
| `Refused(e)` | the text of `e`, unchanged | `Some(e)` |
| `ResultMismatch` | `authenticator result does not match the stored revocation` | `None` |

For the two wrapping variants `source` returns the boxed error itself, so a caller of the anchor adapter can `downcast_ref::<AnchorError>()`. The enum derives `Debug` only; tests assert the variant, the exact text and, where it wraps, the downcast value. `handfest-ledger` re-exports the three items.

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

Display: `ledger integrity error: stored revocation <id> at seq <seq> failed authentication: <source>`, where `<source>` is the `RevocationAuthError` text above. `Error::source` returns the `RevocationAuthError`. `Debug` for `SqliteLedger` stays opaque and still names the type.

### `ReceiptLedger` and `TransactionalLedger` contract

No signature changes, but the fail-closed contract written on the traits gains a duty. `GateEngine` and every proxy decide through this seam, so another backend must owe the same as `SqliteLedger`. Add to the list on `ReceiptLedger`:

> - `evaluate_and_record`, `evaluate_and_record_with_revocations`, `record_denial_with_revocations` and `load_revocations` use a stored revocation only after its signature has been verified, by the verifier the ledger's owner selected, on the record read in the same atomic operation that produces the result. A record that fails, or that cannot be verified because no verifier is configured, refuses the whole operation with `LedgerError::RevocationAuthentication`: no record is skipped and structure alone is never enough. An implementation that holds no stored revocations has nothing to verify.
> - `list_stored_revocations`, `verify_integrity`, `track_record`, `audit_snapshot` and `verified_chain_hashes` are structural: they do not verify signatures. `record_denial` consults no stored revocations.

Add to the list on `TransactionalLedger`:

> - `evaluate_and_record_atomic` and `record_denial_with_revocations_atomic` owe the same authentication inside their exclusive transaction.

The method documentation of `load_revocations` changes from "Loads and integrity-verifies" to "Loads, integrity-verifies and authenticates", and that of `list_stored_revocations` says it is structural. `ReadSnapshotLedger` returns hashes only and stays structural. `AnchoredLedger` meets the clause by delegating to its inner ledger.

This is a duty on implementers that the compiler cannot enforce: the ledger type parameter protects `SqliteLedger` only. The in-repository test ledgers hold no stored revocations, are never asked for one, or delegate to `SqliteLedger`, and need no change.

### Errors at host boundaries (existing boundaries, new cause)

`<error>` is the `LedgerError` display above, which names the record. These are the texts the existing code produces; none of the host code changes to produce them.

| Surface | What the caller gets on an unauthenticated row | What the process does |
| --- | --- | --- |
| CLI `check`, plain and witnessed | stderr `error: ledger evaluation failed: <error>`; exit failure. No JSON code and no classifier on this path (`witness.rs`, `evaluate_with_witness`) | one-shot |
| CLI `verify`, `audit`, `init` | unchanged codes and messages | one-shot |
| MCP `tools/call`, mapped | JSON-RPC `-32603`, `handfest ledger evaluation failed: <error>` | ends |
| MCP `tools/call`, early denial | JSON-RPC `-32603`, `handfest ledger denial recording failed: <error>` | ends |
| MCP `tools/list` | JSON-RPC `-32603`, `handfest ledger revocation verification failed: <error>`; no tool listed | ends |
| HTTP, decision or early denial | `500`, `ledger_error`, message `<error>` | ends |
| exec | stderr line with code `runtime_error`, message `ledger error: <error>` | one-shot |
| `GateEngine` | `PepError::Ledger(LedgerError::RevocationAuthentication { .. })` | library; the caller decides |

"Ends" is existing behaviour for any ledger error: the MCP handler and HTTP `serve_connection` answer the request and then return the error, so `McpProxy::run` or `serve_listener` returns and the program exits with a failure and a `runtime_error` line (`ledger error: <error>` for MCP, `PEP engine error: ledger error: <error>` for HTTP). Startup reads no stored rows, so a restarted host starts and ends again at its next enforcing request. Tests for the MCP and HTTP programs assert the response, then the exit and its line, and restart between cases.

No tool is called, no upstream effect happens and no credential is loaded in any of them.

### Trust boundaries

The database file and anyone who can call `record_revocation` are untrusted for enforcement. The host that selects the verifier is trusted. An authenticator is code the host chose; the ledger still refuses a result that does not match the row. Shipped programs use `AnchorRegistry::default_registry()` and take no new flag.

## Compatibility

- **Embedding callers** that enforce against stored revocations must attach an authenticator. Without one they get `NoAuthenticator` once a row exists. This is the intended break.
- **Source**: code writing `SqliteLedger` without parameters keeps compiling. Functions that take `&mut SqliteLedger` accept only the unattached type and need a parameter if they are handed an attached one.
- **Other `ReceiptLedger` implementations** that hold stored revocations compile unchanged but no longer meet the written contract until they authenticate or refuse.
- **`LedgerError`** gains a variant: exhaustive matches need an arm, including the compiled snippet in `docs/reference/verified-evidence.md`.
- **Behaviour**: `load_revocations` authenticates; `list_stored_revocations` and audits stay structural. A snapshot from `load_revocations` may now carry evidence attachments.
- **Unchanged**: receipts, hashes, rulings on genuine ledgers, schema, command-line flags, CLI `verify`/`audit`/`init` output.

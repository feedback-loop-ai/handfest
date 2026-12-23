//! Transport-agnostic Policy Enforcement Point (PEP) runtime for `HANDFEST v1`.
//!
//! Provides a single audited enforcement kernel shared by MCP (`handfest-mcp`), CLI
//! (`handfest-exec`), and HTTP/REST (`handfest-http`) adapters:
//! - [`Clock`], [`SystemClock`], and [`FixedClock`] for deterministic UTC timestamps
//! - [`verify_mandate_chain`], [`verify_mandate_chain_with`], [`verify_revocations`], and
//!   [`verify_revocations_with`]
//! - [`GateEngine`] for atomic chain/revocation evaluation, quota accounting, and pre-gate denial
//!   receipts
//! - [`authorize_candidates`] for one decision over several chains of one actor, of which it charges
//!   one; no proxy uses it
//! - [`authorize_operation`] for one intended action over one or more chains, which a retry under the
//!   same identity finds again instead of charging it twice, and [`check_fresh_authority`] before a
//!   recorded permit is acted on; no proxy uses them
//! - [`FactProvider`] and [`decide_profiled`] for servers that decide on grants pinned to a domain
//!   profile, with [`verify_profiled_mandate_chain`]; no adapter uses them
//! - [`CredentialSource`] and [`SecretString`] for fail-closed, redacted secret loading outside
//!   agent-writable workspaces

mod chain;
mod clock;
mod engine;
mod error;
mod facts;
mod operation;
mod secret;
mod select;
mod trust;

pub use chain::{
    load_signed_mandates_files, load_signed_revocations_files, parse_signed_mandate_json,
    validate_verified_chain, verify_mandate_chain, verify_mandate_chain_with,
    verify_profiled_mandate_chain, verify_profiled_mandate_chain_with, verify_revocations,
    verify_revocations_with,
};
pub use clock::{Clock, FixedClock, RuntimeClock, SystemClock};
pub use engine::{GateDecision, GateEngine, PreGateDenial};
pub use error::PepError;
pub use facts::{
    decide_profiled, FactProvider, FactQuery, FactsUnavailable, HostState, ProfiledEvaluation,
};
pub use handfest_core::Verdict;
pub use handfest_ledger::{
    Authorization, DispatchAuthority, FreshAuthorityError, OperationCall, OperationError,
    OperationLedger, OperationRecord, ReceiptLedger, SelectError, SelectionLedger,
};
pub use operation::{authorize_operation, check_fresh_authority};
#[cfg(unix)]
pub use secret::UNIX_O_NONBLOCK;
pub use secret::{
    decode_credential_source, is_valid_env_var_name, validate_absolute_clean_path,
    CredentialSource, SecretError, SecretString,
};
pub use select::authorize_candidates;
pub use trust::{resolve_trust_mode, TrustConfigError, TrustFlags, TrustMode};

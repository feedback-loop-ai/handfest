//! Transport-agnostic Policy Enforcement Point (PEP) runtime for `HANDFEST v1`.
//!
//! Provides a single audited enforcement kernel shared by MCP (`handfest-mcp`), CLI
//! (`handfest-exec`), and HTTP/REST (`handfest-http`) adapters:
//! - [`Clock`], [`SystemClock`], and [`FixedClock`] for deterministic UTC timestamps
//! - [`verify_mandate_chain`], [`verify_mandate_chain_with`], [`verify_revocations`], and
//!   [`verify_revocations_with`]
//! - [`GateEngine`] for atomic chain/revocation evaluation, quota accounting, and pre-gate denial
//!   receipts
//! - [`FactProvider`] and [`decide_profiled`] for servers that decide on grants pinned to a domain
//!   profile, with [`verify_profiled_mandate_chain`]; no adapter uses them
//! - [`CredentialSource`] and [`SecretString`] for fail-closed, redacted secret loading outside
//!   agent-writable workspaces

mod capture;
mod chain;
mod clock;
mod engine;
mod error;
mod facts;
mod record;
mod replay;
mod secret;
mod trust;

pub use capture::{
    profiled_record, Capture, CaptureFailure, CaptureFault, CaptureSources, ChainEnvelopes,
    DenialReporter, ProfiledDecisionSources,
};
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
pub use handfest_ledger::ReceiptLedger;
pub use record::{
    DecisionRecord, DirectoryRecords, GrantInputs, ProfiledRecordInputs, RecordDirError,
    RecordError, RecordNames, RecordStore, RecordWriteError, RecordedInputs, RecordedItem,
    RecordedObservation, RecordedState, RecordedTrust, RecordsUnreadable, Redactable,
    MAX_RECORD_BYTES, MAX_RECORD_CHAIN, MAX_RECORD_DEPTH, MAX_RECORD_FACTS, MAX_RECORD_REVOCATIONS,
    MAX_RECORD_SUMS, MAX_RECORD_USAGE,
};
pub use replay::{
    replay_ledger, replay_receipt, AcceptedTrust, CheckState, EntryCause, ReplayFailure,
    ReplayReport, ReplayResult, ReplayScope, ReplayedEntry, ReproducedReceipt, RunCause,
    StatedTrust,
};
#[cfg(unix)]
pub use secret::UNIX_O_NONBLOCK;
pub use secret::{
    decode_credential_source, is_valid_env_var_name, validate_absolute_clean_path,
    CredentialSource, SecretError, SecretString,
};
pub use trust::{
    load_accepted_trust, resolve_trust_inputs, resolve_trust_mode, AcceptedTrustError,
    PolicyDocument, TrustConfigError, TrustFlags, TrustInputs, TrustMode,
};

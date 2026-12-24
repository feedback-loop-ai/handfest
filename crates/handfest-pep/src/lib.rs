//! Transport-agnostic Policy Enforcement Point (PEP) runtime for `HANDFEST v1`.
//!
//! Provides one audited enforcement kernel shared by the MCP (`handfest-mcp`), CLI
//! (`handfest-exec`), and HTTP/REST (`handfest-http`) adapters, and beside it the gates of a
//! server that enforces profiled grants itself, one for single calls, one for lists and searches and
//! one for waits:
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
//! - [`ResourceGate`] for an embedding server that enforces such grants, with
//!   [`verify_mandate_envelopes`]: it decides before it opens the resource, records and charges the
//!   decision, and only then runs the server's use; no adapter uses it
//! - [`ListGate`] for the lists and searches of such a server, over its own [`ListView`]: it returns
//!   only rows whose fields the caller may read, one page and one recorded decision for each call; no
//!   adapter uses it
//! - [`WaitGate`] for the callers of such a server who wait, for streams and for queued effects: it
//!   decides each event anew through a [`ResourceGate`] and judges once more before the use; no
//!   adapter uses it
//! - [`MonotonicClock`] and [`SystemMonotonicClock`] for ages that no change of the wall clock moves
//! - [`CredentialSource`] and [`SecretString`] for fail-closed, redacted secret loading outside
//!   agent-writable workspaces

mod capture;
mod chain;
mod clock;
mod engine;
mod error;
mod facts;
mod list;
mod operation;
mod record;
mod replay;
mod resource;
mod secret;
mod select;
mod trust;
mod wait;

pub use capture::{
    profiled_record, Capture, CaptureFailure, CaptureFault, CaptureSources, ChainEnvelopes,
    DenialReporter, ProfiledDecisionSources,
};
pub use chain::{
    load_signed_mandates_files, load_signed_revocations_files, parse_signed_mandate_json,
    validate_verified_chain, verify_mandate_chain, verify_mandate_chain_with,
    verify_mandate_envelopes, verify_mandate_envelopes_with, verify_profiled_mandate_chain,
    verify_profiled_mandate_chain_with, verify_revocations, verify_revocations_with,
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
pub use list::{
    ListGate, ListGateCall, ListGateError, ListOutcome, ListRecord, ListRequest, ListView,
};
pub use operation::{authorize_operation, check_fresh_authority};
pub use record::{
    DecisionRecord, DirectoryRecords, GrantInputs, ProfiledRecordInputs, RecordDirError,
    RecordError, RecordNames, RecordStore, RecordWriteError, RecordedInputs, RecordedItem,
    RecordedObservation, RecordedState, RecordedTrust, RecordsUnreadable, Redactable,
    MAX_RECORD_BYTES, MAX_RECORD_CHAIN, MAX_RECORD_FACTS, MAX_RECORD_REVOCATIONS, MAX_RECORD_SUMS,
    MAX_RECORD_USAGE,
};
pub use replay::{
    replay_ledger, replay_receipt, AcceptedTrust, CheckState, EntryCause, ReplayFailure,
    ReplayReport, ReplayResult, ReplayScope, ReplayedEntry, ReproducedReceipt, RunCause,
    StatedTrust,
};
pub use resource::{
    Caller, GateCall, GateOutcome, GateRecord, Operation, Permit, RefusedCall, ResourceGate,
    ViewUnavailable,
};
#[cfg(unix)]
pub use secret::UNIX_O_NONBLOCK;
pub use secret::{
    decode_credential_source, is_valid_env_var_name, validate_absolute_clean_path,
    CredentialSource, SecretError, SecretString,
};
pub use select::authorize_candidates;
pub use trust::{
    load_accepted_trust, resolve_trust_inputs, resolve_trust_mode, AcceptedTrustError,
    PolicyDocument, TrustConfigError, TrustFlags, TrustInputs, TrustMode,
};
pub use wait::{
    Attempt, Cancelled, Canceller, CheckReport, EndCause, Ended, Event, LimitsError,
    MonotonicClock, NotAttempted, NotRegistered, Outcome, Registering, RegistrationId,
    RevocationSource, RevocationSourceUnavailable, ServerRevocations, SourceFault, SourceReading,
    SystemMonotonicClock, WaitGate, WaitLimits, Withholding,
};

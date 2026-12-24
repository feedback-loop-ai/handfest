//! The seam through which a host asks for one intended action under an operation identity, so that a
//! retry returns the recorded decision instead of making and charging another.

use std::fmt;
use std::path::{Path, PathBuf};

use handfest_core::ast::KeyId;
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts};
use handfest_core::operation::{Commitment, CommitmentInputs, CommitmentKey, OperationId, Payload};
use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::select::{CandidateSet, SelectionError};
use handfest_core::trust::{TrustBinding, TrustDenial};
use handfest_core::Verdict;
use rusqlite::{Connection, OptionalExtension};

use crate::schema::{printed_command, quote_path, LedgerLayout};
use crate::sqlite::IN_MEMORY_PATH;
use crate::{CommitOutcome, LedgerError, LoadChainHashes, ReceiptLedger, TransactionalLedger};

/// Inputs of one attempt of an operation. The host supplies all of them, none of them a model.
///
/// It holds no time: a call that judges reads the host's clock itself. Without `trust` the call
/// establishes no owner binding and no evidence requirement.
#[derive(Clone, Copy)]
pub struct OperationCall<'a> {
    pub operation: &'a OperationId,
    pub key: &'a CommitmentKey,
    pub payload: Payload,
    pub candidates: &'a CandidateSet,
    pub request: &'a ActionRequest,
    pub facts: &'a VerifiedFacts,
    pub extra_revocations: &'a RevocationSnapshot,
    pub trust: Option<&'a TrustBinding>,
}

impl OperationCall<'_> {
    pub(crate) fn commitment(&self) -> Commitment {
        let inputs = CommitmentInputs {
            candidates: self.candidates,
            request: self.request,
            facts: self.facts,
            tenant: self.trust.and_then(TrustBinding::tenant),
            payload: self.payload,
        };
        Commitment::compute(self.key, self.operation, &inputs)
    }
}

/// The decision that a ledger holds for an operation, as it was committed. It gives no authority.
#[derive(Clone, PartialEq, Eq)]
pub struct OperationRecord {
    position: u64,
    receipt: ReceiptV2,
    reason: Option<String>,
}

impl OperationRecord {
    pub(crate) const fn new(position: u64, receipt: ReceiptV2, reason: Option<String>) -> Self {
        Self {
            position,
            receipt,
            reason,
        }
    }

    /// The 1-based position of the decision among all receipts of the ledger.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    #[must_use]
    pub const fn receipt(&self) -> &ReceiptV2 {
        &self.receipt
    }

    /// The reason of a denial. Absent on a permit.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Whether the decision was a permit when it was recorded. That is no permission to act now.
    #[must_use]
    pub fn is_permit(&self) -> bool {
        match self.receipt.verdict() {
            VerdictV2::Permit => true,
            VerdictV2::Deny(_) => false,
        }
    }
}

/// Says whether there is a reason and not its text, which can quote observed values.
impl fmt::Debug for OperationRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationRecord")
            .field("position", &self.position)
            .field("receipt", &self.receipt)
            .field("has_reason", &self.reason.is_some())
            .finish()
    }
}

/// Authority to hand one operation to its provider, as of the time it was judged.
///
/// Only the call that committed the permit and a successful check for fresh authority give one.
///
/// A committed permit has it:
///
/// ```
/// use handfest_ledger::{Authorization, DispatchAuthority};
/// fn send(_: DispatchAuthority) {}
/// fn act(result: Authorization) {
///     if let Authorization::Permitted(authority) = result {
///         send(authority);
///     }
/// }
/// ```
///
/// A replayed record is none, whatever its verdict:
///
/// ```compile_fail,E0308
/// use handfest_ledger::{Authorization, DispatchAuthority};
/// fn send(_: DispatchAuthority) {}
/// fn act(result: Authorization) {
///     if let Authorization::Replayed(record) = result {
///         send(record);
///     }
/// }
/// ```
///
/// Its parts can be read:
///
/// ```
/// use handfest_core::operation::Payload;
/// use handfest_ledger::{DispatchAuthority, OperationRecord};
/// fn read(authority: &DispatchAuthority) -> (&OperationRecord, Payload) {
///     (authority.record(), authority.payload())
/// }
/// ```
///
/// They cannot be put together outside this crate, from fields or by a constructor:
///
/// ```compile_fail,E0451
/// use handfest_core::operation::Payload;
/// use handfest_ledger::{DispatchAuthority, OperationRecord};
/// fn forge(record: OperationRecord, payload: Payload) -> DispatchAuthority {
///     DispatchAuthority { record, payload }
/// }
/// ```
///
/// ```compile_fail,E0624
/// use handfest_core::operation::Payload;
/// use handfest_ledger::{DispatchAuthority, OperationRecord};
/// fn forge(record: OperationRecord, payload: Payload) -> DispatchAuthority {
///     DispatchAuthority::new(record, payload)
/// }
/// ```
///
/// The record can be copied and the authority cannot:
///
/// ```
/// use handfest_ledger::{DispatchAuthority, OperationRecord};
/// fn keep(authority: &DispatchAuthority) -> OperationRecord {
///     OperationRecord::clone(authority.record())
/// }
/// ```
///
/// ```compile_fail,E0277
/// use handfest_ledger::DispatchAuthority;
/// fn twice(authority: &DispatchAuthority) -> DispatchAuthority {
///     Clone::clone(authority)
/// }
/// ```
#[derive(Debug)]
#[must_use = "authority is given for one handoff"]
pub struct DispatchAuthority {
    record: OperationRecord,
    payload: Payload,
}

impl DispatchAuthority {
    pub(crate) const fn new(record: OperationRecord, payload: Payload) -> Self {
        Self { record, payload }
    }

    /// The recorded permit.
    #[must_use]
    pub const fn record(&self) -> &OperationRecord {
        &self.record
    }

    /// The payload that the record is bound to. Compare it with the bytes that will be sent.
    #[must_use]
    pub const fn payload(&self) -> Payload {
        self.payload
    }
}

/// The result of an identified call.
#[must_use]
pub enum Authorization {
    /// This call committed a permit.
    Permitted(DispatchAuthority),
    /// This call committed a denial, or found no eligible chain. It is final for the identity.
    Denied(OperationRecord),
    /// The request names another actor than the candidates were built for. That denial is recorded
    /// and bound to no identity.
    ActorMismatch {
        reason: String,
        receipt: Box<ReceiptV2>,
    },
    /// An earlier call committed this decision. It gives no authority, whatever its verdict.
    Replayed(OperationRecord),
}

/// Shows no reason text.
impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Permitted(authority) => f.debug_tuple("Permitted").field(authority).finish(),
            Self::Denied(record) => f.debug_tuple("Denied").field(record).finish(),
            Self::ActorMismatch { receipt, .. } => f
                .debug_struct("ActorMismatch")
                .field("receipt", receipt)
                .finish_non_exhaustive(),
            Self::Replayed(record) => f.debug_tuple("Replayed").field(record).finish(),
        }
    }
}

/// Why an identified call gave no result.
#[derive(Debug)]
pub enum OperationError {
    /// The ledger at this path has no table for operation identities. A ledger in memory has no
    /// file to upgrade, so it never takes an identified call.
    NotUpgraded(PathBuf),
    /// The identity is recorded for this actor with another commitment. Nothing of the recorded
    /// request is told.
    Conflict,
    /// The rule refused the request as a whole. Nothing was recorded or charged.
    Refused(SelectionError),
    /// The ledger failed. Nothing was recorded or charged, unless the failure is that of the commit
    /// itself or of publishing its checkpoint, which the error then says. No authority was given.
    Ledger(LedgerError),
}

impl fmt::Display for OperationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUpgraded(path) if path.as_os_str() == IN_MEMORY_PATH => f.write_str(
                "a ledger in memory cannot record operation identities; use a ledger file after: \
                 handfest upgrade-ledger --ledger <PATH>",
            ),
            Self::NotUpgraded(path) => write!(
                f,
                "ledger {} does not record operation identities until it is upgraded; run: {}",
                quote_path(path),
                printed_command("handfest upgrade-ledger --ledger", path, "")
            ),
            Self::Conflict => {
                f.write_str("the operation identity is already recorded for a different request")
            }
            Self::Refused(refused) => refused.fmt(f),
            Self::Ledger(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for OperationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotUpgraded(_) | Self::Conflict => None,
            Self::Refused(refused) => Some(refused),
            Self::Ledger(err) => Some(err),
        }
    }
}

impl From<LedgerError> for OperationError {
    fn from(err: LedgerError) -> Self {
        Self::Ledger(err)
    }
}

impl From<SelectionError> for OperationError {
    fn from(refused: SelectionError) -> Self {
        Self::Refused(refused)
    }
}

/// Why a check gave no fresh authority. It recorded and charged nothing.
#[derive(Debug)]
pub enum FreshAuthorityError {
    /// Whatever refuses a replay, and a conflict.
    Operation(OperationError),
    /// Nothing is recorded for this actor and identity.
    NoRecord,
    /// The recorded decision is a denial, which is final.
    RecordedDenial,
    /// The permit that was passed is not the one that is recorded.
    OtherRecord,
    /// The request names another actor than the candidates were built for.
    ActorMismatch,
    /// The gate or the trust policy refuses the recorded chain now.
    Refused {
        code: RefusalCode,
        reason: String,
        /// The policy's refusal, present exactly for [`RefusalCode::TrustPolicy`].
        denial: Option<TrustDenial>,
    },
}

impl fmt::Display for FreshAuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation(err) => err.fmt(f),
            Self::NoRecord => f.write_str("no decision is recorded for the operation identity"),
            Self::RecordedDenial => f.write_str("the operation was denied, which is final"),
            Self::OtherRecord => {
                f.write_str("the permit is not the one that is recorded for the operation")
            }
            Self::ActorMismatch => {
                f.write_str("the request names another actor than the candidates were built for")
            }
            Self::Refused { reason, .. } => {
                write!(
                    f,
                    "the recorded grant no longer permits the request: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for FreshAuthorityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Operation(err) => Some(err),
            Self::NoRecord
            | Self::RecordedDenial
            | Self::OtherRecord
            | Self::ActorMismatch
            | Self::Refused { .. } => None,
        }
    }
}

impl From<OperationError> for FreshAuthorityError {
    fn from(err: OperationError) -> Self {
        Self::Operation(err)
    }
}

impl From<LedgerError> for FreshAuthorityError {
    fn from(err: LedgerError) -> Self {
        Self::Operation(OperationError::Ledger(err))
    }
}

/// Decisions under an operation identity, for [`ReceiptLedger`] backends that support them.
///
/// Every implementation must uphold the same fail-closed contract:
/// - In one exclusive write transaction: authenticate every stored revocation as [`ReceiptLedger`]
///   requires, verify the whole ledger, look the identity up in the scope of the candidates' actor,
///   and only then record or return anything. A new decision, its identity and its charges are
///   committed together or not at all.
/// - Judge as [`crate::SelectionLedger`] does. Bind a permit, a denial and a request without an
///   eligible chain to the identity, and a request of another actor to none.
/// - Return an existing record only for an equal commitment and only as it was committed, without
///   judging, writing or charging. Refuse another commitment with [`OperationError::Conflict`].
/// - Call `now` exactly once where a request is judged: inside the transaction, after the
///   verification and the lookup and just before the judgment. Never call it for a replay, a
///   conflict or a refusal before the judgment. On a witnessed ledger the checks before a write
///   come first. `now` runs while the ledger is locked, so it must not use the ledger.
/// - Give authority only as [`Authorization::Permitted`], after the commit, or from
///   [`Self::fresh_authority`].
///
/// [`DispatchAuthority`] can be built only in this crate, so a new backend is a module of it.
pub trait OperationLedger: ReceiptLedger {
    /// Decides, records and charges the operation, or returns what is recorded for it.
    fn authorize_operation(
        &mut self,
        call: OperationCall<'_>,
        now: &dyn Fn() -> i64,
    ) -> Result<Authorization, OperationError>;

    /// Judges the recorded permit of the operation again and gives authority if it still holds.
    ///
    /// `call` holds the inputs of the identified call, with the current revocations and policy, and
    /// `recorded` is the permit that the host holds. In the same kind of transaction as the call,
    /// and after the same checks, only the recorded chain is judged, with usage less the
    /// operation's own charge, so a lifetime limit that is used up refuses nothing. A limit over a
    /// period that later operations have filled does. Nothing is written. On a
    /// witnessed ledger everything that refuses a write refuses this first.
    fn fresh_authority(
        &mut self,
        call: OperationCall<'_>,
        recorded: &OperationRecord,
        now: &dyn Fn() -> i64,
    ) -> Result<DispatchAuthority, FreshAuthorityError>;
}

/// [`TransactionalLedger`] whose hooks can also run around an identified call.
pub trait TransactionalOperationLedger: TransactionalLedger + OperationLedger {
    /// Executes [`OperationLedger::authorize_operation`] with the hooks and the atomicity contract
    /// of [`TransactionalLedger::evaluate_and_record_atomic`].
    ///
    /// `before_insert` runs first, also for a call that turns out to be a replay. `before_commit`
    /// sees the one ruling that is recorded and does not run where none is.
    fn authorize_operation_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        call: OperationCall<'_>,
        now: &dyn Fn() -> i64,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<Authorization, OperationError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(
            P,
            &Verdict,
            &ReceiptV2,
            [u8; 32],
            LoadChainHashes<'_>,
        ) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>;

    /// Executes [`OperationLedger::fresh_authority`] and runs `before_check` first inside its
    /// transaction. An error of it refuses the check.
    fn fresh_authority_atomic<FPre>(
        &mut self,
        call: OperationCall<'_>,
        recorded: &OperationRecord,
        now: &dyn Fn() -> i64,
        before_check: FPre,
    ) -> Result<DispatchAuthority, FreshAuthorityError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>;
}

/// Accepts only the layout that holds operation identities.
pub(crate) fn require_operations(layout: LedgerLayout, path: &Path) -> Result<(), OperationError> {
    match layout {
        LedgerLayout::V2Operations => Ok(()),
        LedgerLayout::V2 => Err(OperationError::NotUpgraded(path.to_path_buf())),
        LedgerLayout::V1 | LedgerLayout::PreRevocation | LedgerLayout::Empty => {
            Ok(layout.require_writable(path)?)
        }
    }
}

/// Reads the record of `operation` in the scope of `actor`, with its stored commitment.
///
/// The caller has verified the whole ledger in the same transaction, which gave `v1_count`.
pub(crate) fn find_recorded(
    conn: &Connection,
    v1_count: u64,
    actor: &KeyId,
    operation: &OperationId,
) -> Result<Option<([u8; 32], OperationRecord)>, LedgerError> {
    let found = conn
        .query_row(
            "SELECT commitment, seq, frame, detail FROM operations JOIN receipts_v2 ON seq = entry_seq
             WHERE actor_key = ?1 AND identity_digest = ?2",
            (actor.to_string(), operation.digest()),
            |row| {
                let (commitment, seq) = (row.get::<_, [u8; 32]>(0)?, row.get::<_, i64>(1)?);
                Ok((commitment, seq, row.get::<_, Vec<u8>>(2)?, row.get(3)?))
            },
        )
        .optional()?;
    let Some((commitment, seq, frame, reason)) = found else {
        return Ok(None);
    };
    let receipt = ReceiptV2::decode(&frame)
        .map_err(|err| LedgerError::Integrity(format!("corrupt receipt frame: {err}")))?;
    let record = OperationRecord::new(position_after(v1_count, seq), receipt, reason);
    Ok(Some((commitment, record)))
}

/// The position among all receipts of the `seq`th v2 record. SQLite numbers rows from 1.
pub(crate) const fn position_after(v1_count: u64, seq: i64) -> u64 {
    v1_count.saturating_add(seq.unsigned_abs())
}

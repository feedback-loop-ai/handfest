//! The gate for one operation on one resource of a server that enforces profiled grants itself
//! (HF-203). It filters no rows: a list or a search goes through [`ListGate`](crate::ListGate).
//!
//! The server supplies a view of its resource and one use of it. [`ResourceGate`] decides before the
//! view is opened, has the facts observed through that view, records and charges the decision in one
//! ledger transaction, and runs the use only after a permit is committed.

use std::fmt;
use std::marker::PhantomData;

use handfest_core::ast::KeyId;
use handfest_core::gate::{
    ActionRequest, QuotaSnapshot, RefusedResource, ResourceQuestion, ResourceRefusal,
    ResourceRuling, RevocationSnapshot, VerifiedMandate,
};
use handfest_core::profile::{ProfileFacts, ProfileRef, ProfileRegistry, ProfileRegistryError};
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2};
use handfest_core::trust::{TenantId, TrustBinding};
use handfest_ledger::{
    LedgerError, Recorded, ResourceCall, ResourceLedger, Screening, UnverifiedCall,
};

use crate::clock::Clock;
use crate::facts::{observe_required, FactProvider};

/// What a caller asks for. It has no member for a caller, a tenant or a fact: the server's own
/// authentication gives the first two in a [`Caller`], and its view gives the facts.
///
/// ```
/// use handfest_pep::Operation;
///
/// let operation = Operation {
///     action: "mail.code.read".into(),
///     resource_kind: "message".into(),
///     resource_id: "message/inbox/1".into(),
/// };
/// ```
///
/// An actor is refused (`E0560`), and so are a tenant and a fact:
///
/// ```compile_fail
/// use handfest_pep::Operation;
///
/// let operation = Operation {
///     actor_key: "ed25519:claimed".into(),
///     action: "mail.code.read".into(),
///     resource_kind: "message".into(),
///     resource_id: "message/inbox/1".into(),
/// };
/// ```
///
/// ```compile_fail
/// use handfest_pep::Operation;
///
/// let operation = Operation {
///     tenant: "acme".into(),
///     action: "mail.code.read".into(),
///     resource_kind: "message".into(),
///     resource_id: "message/inbox/1".into(),
/// };
/// ```
///
/// ```compile_fail
/// use handfest_pep::Operation;
///
/// let operation = Operation {
///     facts: "none".into(),
///     action: "mail.code.read".into(),
///     resource_kind: "message".into(),
///     resource_id: "message/inbox/1".into(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub action: String,
    pub resource_kind: String,
    /// One stable ID of the resource, untrusted until the view has looked it up.
    pub resource_id: String,
}

/// Who asks, as the server's own authentication established it. Never fill it from the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub actor_key: KeyId,
    /// The caller's tenant, or none in a server with a single one.
    pub tenant: Option<TenantId>,
}

/// One call of the gate.
#[derive(Clone, Copy)]
pub struct GateCall<'a> {
    /// The grants whose envelopes were verified, for example with
    /// [`verify_mandate_envelopes`](crate::verify_mandate_envelopes), in the order they were
    /// presented. The gate judges their structure and records a chain that does not hold.
    pub chain: &'a [VerifiedMandate],
    pub caller: &'a Caller,
    pub operation: &'a Operation,
    /// Fresh for each call, unpredictable, and kept with the recorded inputs.
    pub blinding: EvidenceBlinding,
}

/// The resource could not be opened, or, in a [`ListGate`](crate::ListGate), the collection could not
/// be opened or [`ListView::candidates`](crate::ListView::candidates) could not produce its rows. It
/// carries no detail, so that nothing about the resource can reach a receipt or a message: log the
/// cause on your own side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewUnavailable;

impl fmt::Display for ViewUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the resource could not be opened")
    }
}

impl std::error::Error for ViewUnavailable {}

/// Shows that the gate committed a permit for one operation. It says nothing about the server's
/// policy choice or about other paths to the resource.
///
/// Only the gate makes one (`E0451`):
///
/// ```
/// # use handfest_pep::Permit;
/// fn again(permit: Permit<'_>) -> Permit<'_> {
///     permit
/// }
/// ```
///
/// ```compile_fail
/// # use handfest_pep::Permit;
/// fn again(permit: Permit<'_>) -> Permit<'_> {
///     Permit { ..permit }
/// }
/// ```
///
/// It cannot be cloned (`E0277`):
///
/// ```
/// # use handfest_pep::Permit;
/// fn cloneable(_: &impl Clone) {}
/// fn check(permit: Permit<'_>) {
///     cloneable(permit.receipt());
/// }
/// ```
///
/// ```compile_fail
/// # use handfest_pep::Permit;
/// fn cloneable(_: &impl Clone) {}
/// fn check(permit: Permit<'_>) {
///     cloneable(&permit);
/// }
/// ```
///
/// It cannot be kept beyond the use (`E0521`), unlike a copy of its receipt:
///
/// ```
/// # use handfest_ledger::ResourceLedger;
/// # use handfest_pep::{Clock, FactProvider, GateCall, Operation, ResourceGate, ViewUnavailable};
/// fn serve<L: ResourceLedger, C: Clock, V: FactProvider>(
///     gate: &mut ResourceGate<L, C>,
///     call: GateCall<'_>,
///     open: impl FnOnce(&Operation) -> Result<V, ViewUnavailable>,
/// ) {
///     let mut kept = None;
///     let _ = gate.enforce(call, open, |_, permit| {
///         kept = Some(permit.receipt().clone());
///         Ok::<(), ()>(())
///     });
/// }
/// ```
///
/// ```compile_fail
/// # use handfest_ledger::ResourceLedger;
/// # use handfest_pep::{Clock, FactProvider, GateCall, Operation, ResourceGate, ViewUnavailable};
/// fn serve<L: ResourceLedger, C: Clock, V: FactProvider>(
///     gate: &mut ResourceGate<L, C>,
///     call: GateCall<'_>,
///     open: impl FnOnce(&Operation) -> Result<V, ViewUnavailable>,
/// ) {
///     let mut kept = None;
///     let _ = gate.enforce(call, open, |_, permit| {
///         kept = Some(permit);
///         Ok::<(), ()>(())
///     });
/// }
/// ```
#[derive(Debug)]
pub struct Permit<'call> {
    receipt: ReceiptV2,
    operation: Operation,
    call: PhantomData<&'call ()>,
}

impl Permit<'_> {
    /// The committed receipt.
    #[must_use]
    pub const fn receipt(&self) -> &ReceiptV2 {
        &self.receipt
    }

    /// The operation that was decided. Use exactly this action and this resource.
    #[must_use]
    pub const fn operation(&self) -> &Operation {
        &self.operation
    }
}

/// What the judgment that sealed `receipt` read. With the server's own inputs it reproduces that
/// receipt; the previous receipt hash and the decision time are members of it.
///
/// Observations and usage are confidential. The debug form shows the receipt alone.
#[derive(Clone)]
pub struct GateRecord {
    pub receipt: ReceiptV2,
    /// Everything the view supplied, or nothing when it was not asked.
    pub facts: ProfileFacts,
    /// The authenticated stored revocations and those of the server.
    pub revocations: RevocationSnapshot,
    /// The usage that the ledger read before it judged: that of every grant once the view was asked,
    /// also where an earlier check then refused, and none before that.
    pub usage: QuotaSnapshot,
}

impl fmt::Debug for GateRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateRecord")
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

/// A recorded refusal, which charged nothing.
#[derive(Debug, Clone)]
pub struct RefusedCall {
    /// Why, as a type. Match on its cause instead of reading its text.
    pub refusal: ResourceRefusal,
    pub record: GateRecord,
}

impl RefusedCall {
    pub(crate) fn new(recorded: Recorded<RefusedResource>, facts: ProfileFacts) -> Self {
        let RefusedResource { receipt, refusal } = recorded.outcome;
        Self {
            refusal,
            record: GateRecord {
                receipt,
                facts,
                revocations: recorded.revocations,
                usage: recorded.usage,
            },
        }
    }
}

/// Outcome of [`ResourceGate::enforce`]. Its debug form tells whether the use succeeded and shows
/// neither its value nor its error.
#[must_use]
pub enum GateOutcome<T, E> {
    Refused(RefusedCall),
    /// The permit was committed and charged, and the use ran once. A failed use keeps its charge.
    Permitted {
        used: Result<T, E>,
        record: GateRecord,
    },
}

impl<T, E> fmt::Debug for GateOutcome<T, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refused) => f.debug_tuple("Refused").field(refused).finish(),
            Self::Permitted { used, record } => f
                .debug_struct("Permitted")
                .field("use_succeeded", &used.is_ok())
                .field("record", record)
                .finish(),
        }
    }
}

/// Enforces grants under one domain definition and one trust policy, on one ledger.
///
/// Every gate has a policy. There is no mode without one. A server that shares its ledger with
/// other programs opens one gate per handle; the ledger orders them.
///
/// The ledger calls the clock and its own revocation authenticator inside its transaction, while
/// the server may hold a view. [`ResourceLedger`] states what both owe: they finish within a
/// bounded time and never wait for that view or for the ledger.
pub struct ResourceGate<L, C> {
    pub(crate) policy: TrustBinding,
    pub(crate) registry: ProfileRegistry,
    pub(crate) revocations: RevocationSnapshot,
    pub(crate) ledger: L,
    pub(crate) clock: C,
}

impl<L: ResourceLedger, C: Clock> ResourceGate<L, C> {
    /// `definition` is the exact document that `reference` names, from the server's own
    /// configuration. The gate refuses grants that pin any other.
    pub fn new(
        policy: TrustBinding,
        reference: ProfileRef,
        definition: &[u8],
        ledger: L,
        clock: C,
    ) -> Result<Self, ProfileRegistryError> {
        Ok(Self {
            policy,
            registry: ProfileRegistry::build(&[(reference, definition)])?,
            revocations: RevocationSnapshot::new(),
            ledger,
            clock,
        })
    }

    /// Sets the verified revocations that the server knows itself. They apply beside the stored
    /// ones. A second call replaces the set of the first, so pass all of them at once.
    #[must_use]
    pub fn with_revocations(mut self, revocations: RevocationSnapshot) -> Self {
        self.revocations = revocations;
        self
    }

    /// Records the refusal of a call whose envelopes did not verify, so that there is no chain. It
    /// names no mandate and reads no stored revocation.
    pub fn refuse_unverified(
        &mut self,
        caller: &Caller,
        operation: &Operation,
    ) -> Result<RefusedCall, LedgerError> {
        let refused = self.ledger.record_resource_unverified(UnverifiedCall {
            policy: &self.policy,
            caller_tenant: caller.tenant.as_ref(),
            request: &request(caller, operation),
            clock: &|| self.clock.now_unix(),
        })?;
        let unread = Recorded {
            outcome: refused,
            usage: QuotaSnapshot::new(),
            revocations: RevocationSnapshot::new(),
        };
        Ok(RefusedCall::new(unread, ProfileFacts::new()))
    }

    /// Decides one call and, only after its permit is committed and charged, runs `use_view` once.
    ///
    /// 1. All that needs no observation is judged first: tenant, grants, clock, proofs, actor,
    ///    revocations, request, signed `ALLOW` and `ON` terms, trust policy. A refusal is recorded,
    ///    and `open` does not run.
    /// 2. `open` gives a view that holds the resource still: a lock, or an immutable snapshot.
    /// 3. The view is asked once for the facts the grants need. If it cannot answer, each is
    ///    unknown, which refuses. Grants that need no fact are decided all the same, and a permit
    ///    is charged and used.
    /// 4. The ledger judges everything again, from the start and at a new clock reading, records the
    ///    result and charges a permit, in one transaction.
    /// 5. `use_view` gets the same view and the [`Permit`]. The view is dropped when the call ends,
    ///    whatever the outcome, also when the server's code panics.
    ///
    /// The gate holds no ledger lock while `open`, the view or `use_view` runs.
    ///
    /// # Errors
    ///
    /// An error means that no permit was given and the use did not run. It does not say that
    /// nothing was recorded: a commit can persist and still report a failure. The error of the use
    /// itself is not one of these. It is in [`GateOutcome::Permitted`].
    pub fn enforce<V, T, E>(
        &mut self,
        call: GateCall<'_>,
        open: impl FnOnce(&Operation) -> Result<V, ViewUnavailable>,
        use_view: impl for<'call> FnOnce(&mut V, Permit<'call>) -> Result<T, E>,
    ) -> Result<GateOutcome<T, E>, LedgerError>
    where
        V: FactProvider,
    {
        let request = request(call.caller, call.operation);
        let resource_call = ResourceCall {
            question: ResourceQuestion {
                chain: call.chain,
                registry: &self.registry,
                policy: &self.policy,
                caller_tenant: call.caller.tenant.as_ref(),
                request: &request,
                blinding: call.blinding,
            },
            extra_revocations: &self.revocations,
            clock: &|| self.clock.now_unix(),
        };
        let use_view = |view: &mut V, permit: Permit<'_>, _: Committed<'_>| use_view(view, permit);
        let ledger = &mut self.ledger;
        run_order(ledger, resource_call, call.operation, open, use_view)
    }
}

/// What the transaction that committed a permit judged on, beside the question and its clock.
pub(crate) struct Committed<'a> {
    pub(crate) facts: &'a ProfileFacts,
    pub(crate) usage: &'a QuotaSnapshot,
    pub(crate) revocations: &'a RevocationSnapshot,
}

/// The one order of a call on a server's own resource, as [`ResourceGate::enforce`] states it.
pub(crate) fn run_order<L, V, T, E>(
    ledger: &mut L,
    call: ResourceCall<'_>,
    operation: &Operation,
    open: impl FnOnce(&Operation) -> Result<V, ViewUnavailable>,
    use_view: impl for<'call> FnOnce(&mut V, Permit<'call>, Committed<'_>) -> Result<T, E>,
) -> Result<GateOutcome<T, E>, LedgerError>
where
    L: ResourceLedger,
    V: FactProvider,
{
    let resolved = match ledger.screen_resource(call)? {
        Screening::Clear(resolved) => resolved,
        Screening::Refused(recorded) => {
            let refused = RefusedCall::new(recorded, ProfileFacts::new());
            return Ok(GateOutcome::Refused(refused));
        }
    };
    let Ok(mut view) = open(operation) else {
        let recorded = ledger.record_resource_unavailable(call)?;
        let refused = RefusedCall::new(recorded, ProfileFacts::new());
        return Ok(GateOutcome::Refused(refused));
    };
    let facts = observe_required(&resolved, call.question.request, &mut view);
    let Recorded {
        outcome,
        usage,
        revocations,
    } = ledger.record_resource_decision(call, &facts)?;
    match outcome {
        ResourceRuling::Refused(outcome) => {
            let recorded = Recorded {
                outcome,
                usage,
                revocations,
            };
            Ok(GateOutcome::Refused(RefusedCall::new(recorded, facts)))
        }
        ResourceRuling::Permit(receipt) => {
            let permit = Permit {
                receipt: receipt.clone(),
                operation: operation.clone(),
                call: PhantomData,
            };
            let committed = Committed {
                facts: &facts,
                usage: &usage,
                revocations: &revocations,
            };
            let used = use_view(&mut view, permit, committed);
            let record = GateRecord {
                receipt,
                facts,
                revocations,
                usage,
            };
            Ok(GateOutcome::Permitted { used, record })
        }
    }
}

pub(crate) fn request(caller: &Caller, operation: &Operation) -> ActionRequest {
    ActionRequest {
        actor_key: caller.actor_key.clone(),
        action: operation.action.clone(),
        resource_kind: operation.resource_kind.clone(),
        resource_id: operation.resource_id.clone(),
    }
}

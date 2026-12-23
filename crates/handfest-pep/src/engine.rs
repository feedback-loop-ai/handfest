//! Transport-agnostic Policy Enforcement Point gate engine.

use std::fmt;

use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{
    check_chain_revocations, verify_chain_runtime, ActionRequest, RevocationSnapshot,
    VerifiedFacts, VerifiedMandate,
};
use handfest_core::receipt::ReceiptV2;
use handfest_core::trust::{TrustBinding, TrustDenial, TrustRuling};
use handfest_core::Verdict;
use handfest_ledger::{
    AtomicEvalRequest, DecisionReadsLedger, LedgerError, ReceiptLedger, SqliteLedger,
    TrustPolicyLedger,
};

use crate::capture::Capture;
use crate::chain::validate_verified_chain;
use crate::clock::Clock;
use crate::error::PepError;

/// Outcome of an atomic [`GateEngine::authorize`] evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// Request permitted; quotas incremented and hash-chained receipt persisted.
    Permit { receipt: ReceiptV2 },
    /// Request denied; quotas untouched and hash-chained denial receipt persisted.
    Deny { reason: String, receipt: ReceiptV2 },
}

/// Outcome of recording a pre-gate (mapping / validation) denial receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreGateDenial {
    /// Effective denial reason (chain/revocation failure takes precedence over mapping error).
    pub reason: String,
    /// Hash-chained denial receipt persisted to the ledger.
    pub receipt: ReceiptV2,
}

/// A trust policy together with the policy entry point of the ledger that applies it.
struct InstalledTrust<L> {
    binding: TrustBinding,
    evaluate: fn(&mut L, AtomicEvalRequest<'_>, &TrustBinding) -> Result<TrustRuling, LedgerError>,
}

/// A capture together with the reading entry point of the ledger that it rules through.
struct InstalledCapture<L> {
    capture: Capture,
    evaluate: fn(
        &Capture,
        &mut L,
        AtomicEvalRequest<'_>,
        Option<&TrustBinding>,
    ) -> Result<TrustRuling, PepError>,
}

/// Transport-agnostic fail-closed authorization engine over a verified mandate chain,
/// tamper-evident [`ReceiptLedger`], and [`Clock`].
///
/// The engine reads stored revocations only through the ledger it is given, both for decisions and
/// for discovery ([`Self::check_revocation_status`], [`Self::is_chain_active`]). A
/// [`SqliteLedger`] authenticates every stored revocation inside the deciding transaction with the
/// authenticator the caller attached to it. Without one it refuses a ledger that holds any stored
/// revocation, and the engine returns that refusal as `PepError::Ledger`.
pub struct GateEngine<C: Clock, L: ReceiptLedger = SqliteLedger> {
    verified_chain: Vec<VerifiedMandate>,
    chain_ids: Vec<MandateId>,
    actor_key: KeyId,
    ledger: L,
    clock: C,
    extra_revocations: RevocationSnapshot,
    trust: Option<InstalledTrust<L>>,
    capture: Option<InstalledCapture<L>>,
}

impl<C: Clock, L: ReceiptLedger> fmt::Debug for GateEngine<C, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateEngine")
            .field("chain_len", &self.verified_chain.len())
            .field("actor_key", &self.actor_key)
            .finish_non_exhaustive()
    }
}

impl<C: Clock, L: ReceiptLedger> GateEngine<C, L> {
    /// Constructs a validated [`GateEngine`] over a verified mandate chain and [`ReceiptLedger`].
    ///
    /// Until [`Self::with_trust_policy`] installs a trust policy, the engine establishes no owner
    /// binding and no evidence requirement.
    pub fn new(
        verified_chain: Vec<VerifiedMandate>,
        actor_key: KeyId,
        ledger: L,
        clock: C,
    ) -> Result<Self, PepError> {
        let chain_ids = validate_verified_chain(&verified_chain)?;
        actor_key
            .validate()
            .map_err(|err| PepError::InvalidChain(format!("invalid actor_key: {err}")))?;
        Ok(Self {
            verified_chain,
            chain_ids,
            actor_key,
            ledger,
            clock,
            extra_revocations: RevocationSnapshot::new(),
            trust: None,
            capture: None,
        })
    }

    /// Attaches static verified revocations enforced alongside revocations persisted in `ledger`.
    #[must_use]
    pub fn with_revocations(mut self, revocations: RevocationSnapshot) -> Self {
        self.extra_revocations = revocations;
        self
    }

    /// Installs an operator trust policy, which then also rules on every decision of this engine.
    ///
    /// It stays installed when [`Self::replace_verified_chain`] replaces the chain.
    #[must_use]
    pub fn with_trust_policy(mut self, binding: TrustBinding) -> Self
    where
        L: TrustPolicyLedger,
    {
        self.trust = Some(InstalledTrust {
            binding,
            evaluate: L::evaluate_and_record_with_trust,
        });
        self
    }

    /// Installs a capture, which then writes a record of every decision that this engine evaluates.
    ///
    /// A permit is then returned only once its record is durable, else as [`PepError::Capture`]. A
    /// denial is returned unchanged. Denials before the evaluation have no record. The capture must
    /// hold the envelopes of the installed chain, revocations and trust policy.
    #[must_use]
    pub fn with_capture(mut self, capture: Capture) -> Self
    where
        L: DecisionReadsLedger,
    {
        self.capture = Some(InstalledCapture {
            capture,
            evaluate: Capture::evaluate::<L>,
        });
        self
    }

    /// Returns `true` when an installed trust policy is certain to refuse `action` on
    /// `resource_kind`, or on `resource_id` when it is fixed. See [`TrustBinding::forecloses`].
    #[must_use]
    pub fn trust_forecloses(
        &self,
        action: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> bool {
        self.trust.as_ref().is_some_and(|trust| {
            trust
                .binding
                .forecloses(&self.verified_chain, action, resource_kind, resource_id)
        })
    }

    /// Returns the current UTC Unix timestamp from the configured [`Clock`].
    #[must_use]
    pub fn now_unix(&self) -> i64 {
        self.clock.now_unix()
    }

    /// Borrows the verified mandate chain (root first, leaf last).
    #[must_use]
    pub fn verified_chain(&self) -> &[VerifiedMandate] {
        &self.verified_chain
    }

    /// Atomically replaces the active verified mandate chain after validating all structural
    /// invariants (root parent absence, parent digest linking, and monotonic lattice narrowing).
    pub fn replace_verified_chain(
        &mut self,
        verified_chain: Vec<VerifiedMandate>,
    ) -> Result<(), PepError> {
        let chain_ids = validate_verified_chain(&verified_chain)?;
        self.verified_chain = verified_chain;
        self.chain_ids = chain_ids;
        Ok(())
    }

    /// Borrows the ordered [`MandateId`] digests for the verified chain.
    #[must_use]
    pub fn chain_ids(&self) -> &[MandateId] {
        &self.chain_ids
    }

    /// Borrows the concrete acting [`KeyId`].
    #[must_use]
    pub const fn actor_key(&self) -> &KeyId {
        &self.actor_key
    }

    /// Borrows the underlying [`ReceiptLedger`].
    #[must_use]
    pub const fn ledger(&self) -> &L {
        &self.ledger
    }

    /// Mutably borrows the underlying [`ReceiptLedger`].
    ///
    /// An evaluation called on the ledger itself passes by an installed trust policy: it establishes
    /// no owner binding and no evidence requirement. It passes by an installed capture as well.
    #[must_use]
    pub fn ledger_mut(&mut self) -> &mut L {
        &mut self.ledger
    }

    /// Consumes the engine and returns its underlying [`ReceiptLedger`].
    #[must_use]
    pub fn into_ledger(self) -> L {
        self.ledger
    }

    /// Atomically evaluates `request` and `facts` at `self.now_unix()`, persists a hash-chained
    /// receipt, and increments chain quotas on [`GateDecision::Permit`].
    pub fn authorize(
        &mut self,
        request: &ActionRequest,
        facts: &VerifiedFacts,
    ) -> Result<GateDecision, PepError> {
        let now = self.clock.now_unix();
        self.authorize_at(request, facts, now)
    }

    /// Atomically evaluates `request` and `facts` at an explicit UTC Unix timestamp `now`.
    ///
    /// If `request.actor_key != self.actor_key`, records a pre-gate denial attributed to
    /// `self.actor_key` without incrementing any quotas.
    pub fn authorize_at(
        &mut self,
        request: &ActionRequest,
        facts: &VerifiedFacts,
        now: i64,
    ) -> Result<GateDecision, PepError> {
        self.authorize_at_ruled(request, facts, now)
            .map(|(decision, _)| decision)
    }

    /// [`Self::authorize_at`] together with the typed cause when the trust policy refused.
    ///
    /// An actor mismatch is recorded before the policy is consulted and so has no cause.
    pub fn authorize_at_ruled(
        &mut self,
        request: &ActionRequest,
        facts: &VerifiedFacts,
        now: i64,
    ) -> Result<(GateDecision, Option<TrustDenial>), PepError> {
        if request.actor_key != self.actor_key {
            let denial = self.record_pre_gate_denial(
                request,
                format!(
                    "request actor_key '{}' does not match engine actor_key '{}'",
                    request.actor_key, self.actor_key
                ),
                now,
            )?;
            let decision = GateDecision::Deny {
                reason: denial.reason,
                receipt: denial.receipt,
            };
            return Ok((decision, None));
        }
        let eval = AtomicEvalRequest {
            chain: &self.verified_chain,
            request,
            facts,
            extra_revocations: &self.extra_revocations,
            now,
        };
        let (verdict, receipt, denial) = match (&self.capture, &self.trust) {
            (Some(installed), trust) => {
                let binding = trust.as_ref().map(|trust| &trust.binding);
                let ruling =
                    (installed.evaluate)(&installed.capture, &mut self.ledger, eval, binding)?;
                (ruling.verdict, ruling.receipt, ruling.denial)
            }
            (None, Some(trust)) => {
                let ruling = (trust.evaluate)(&mut self.ledger, eval, &trust.binding)?;
                (ruling.verdict, ruling.receipt, ruling.denial)
            }
            (None, None) => {
                let (verdict, receipt) = self.ledger.evaluate_and_record_with_revocations(
                    eval.chain,
                    eval.request,
                    eval.facts,
                    eval.extra_revocations,
                    eval.now,
                )?;
                (verdict, receipt, None)
            }
        };
        let decision = match verdict {
            Verdict::Permit => GateDecision::Permit { receipt },
            Verdict::Deny { reason } => GateDecision::Deny { reason, receipt },
        };
        Ok((decision, denial))
    }

    /// Checks combined persisted + static revocations for the mandate chain at `evaluated_at`.
    ///
    /// Returns `Err(PepError::Ledger(_))` if loading persisted revocations fails (fail-closed on
    /// tamper), `Ok(Err(reason))` if a mandate in the chain is revoked, or `Ok(Ok(()))` if clear.
    pub fn check_revocation_status(
        &self,
        evaluated_at: i64,
    ) -> Result<Result<(), String>, PepError> {
        let mut combined = self.ledger.load_revocations()?;
        combined.extend_from(&self.extra_revocations);
        Ok(
            check_chain_revocations(&self.verified_chain, &combined, evaluated_at)
                .map_err(|deny| deny.to_string()),
        )
    }

    /// Returns `Ok(true)` iff the chain is active for `actor_key` at `evaluated_at` and not
    /// revoked, `Ok(false)` if expired/inactive/revoked, or `Err(PepError::Ledger(_))` on ledger
    /// integrity failure.
    pub fn is_chain_active(&self, evaluated_at: i64) -> Result<bool, PepError> {
        let rev_status = self.check_revocation_status(evaluated_at)?;
        Ok(
            verify_chain_runtime(&self.verified_chain, &self.actor_key, evaluated_at).is_ok()
                && rev_status.is_ok(),
        )
    }

    /// Records a pre-gate denial receipt (e.g. unmapped tool/route or invalid arguments) without
    /// modifying quota counters.
    ///
    /// Preserves strict precedence: runtime chain failure (e.g. expired mandate) > active
    /// revocation > `mapping_reason`.
    pub fn record_pre_gate_denial(
        &mut self,
        denial_request: &ActionRequest,
        mapping_reason: String,
        now: i64,
    ) -> Result<PreGateDenial, PepError> {
        let (reason, receipt) = self.ledger.record_denial_with_revocations(
            &self.verified_chain,
            &self.actor_key,
            denial_request,
            &self.extra_revocations,
            now,
            mapping_reason,
        )?;
        Ok(PreGateDenial { reason, receipt })
    }

    /// Records an audited denial receipt when no valid mandate chain is currently available (for
    /// example, after a hot-reload failure), persisting empty `chain_ids` (`[]`) attributed to
    /// `self.actor_key` without consulting any stale previously loaded chain and without modifying
    /// quota counters.
    pub fn record_chain_unavailable_denial(
        &mut self,
        request: &ActionRequest,
        reason: &str,
        now: i64,
    ) -> Result<ReceiptV2, PepError> {
        let denial_req = ActionRequest {
            actor_key: self.actor_key.clone(),
            action: request.action.clone(),
            resource_kind: request.resource_kind.clone(),
            resource_id: request.resource_id.clone(),
        };
        Ok(self
            .ledger
            .record_denial(Vec::new(), &denial_req, now, reason.to_string())?)
    }
}

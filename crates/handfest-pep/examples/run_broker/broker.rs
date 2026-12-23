//! The broker: one gate for each realm on one ledger, and one way to the store.
//!
//! It stands for a server that does not exist. Whoever calls it has authenticated the caller.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use handfest_anchors::{AnchorRevocationAuthenticator, SignedMandate};
use handfest_core::ast::{KeyId, Scalar};
use handfest_core::gate::{ActionRequest, RefusalCause};
use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::{TenantId, TrustPolicy};
use handfest_ledger::{LedgerError, SqliteLedger};
use handfest_pep::{
    verify_mandate_envelopes, Caller, Clock, FactProvider, FactQuery, FactsUnavailable, GateCall,
    GateOutcome, ResourceGate, ViewUnavailable,
};

use crate::mapping::{map, Mapped, Precondition, DEFINITION, PROFILE_ID, PROFILE_SHA256};
use crate::store::{claim, Closed, Held, Hold, Run, Store, StoreFault};

pub(crate) type Setup<T> = Result<T, Box<dyn std::error::Error>>;

type FileLedger = SqliteLedger<AnchorRevocationAuthenticator>;

/// What a client asks. All of it is untrusted, and none of it is a caller or a fact.
#[derive(Debug, Clone)]
pub(crate) struct Request {
    /// Only selects a row of the table.
    pub(crate) operation: String,
    /// The realm and the name only address a lookup.
    pub(crate) realm: String,
    pub(crate) name: String,
    /// The head that the client has seen. It is only compared with the stored one.
    pub(crate) head: Option<u64>,
    /// The line to append.
    pub(crate) line: String,
    /// Whatever else the client states, for example a worker or a platform.
    #[expect(
        dead_code,
        reason = "nothing in the broker may read what a client states"
    )]
    pub(crate) claims: BTreeMap<String, String>,
}

/// What the caller gets. A refusal does not say why: the reason is in the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reply {
    Refused,
    Viewed(Run),
    /// The name of the run that the entry became.
    Claimed(String),
    /// The new head.
    Appended(u64),
    Cancelled,
}

#[derive(Debug)]
pub(crate) enum BrokerError {
    /// The caller has no realm, or one that this broker does not serve. Nothing is recorded.
    UnknownRealm,
    /// The store is unchanged.
    Ledger(LedgerError),
    /// The permit and its charge stand.
    ChangeFailed(StoreFault),
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownRealm => f.write_str("the caller has no realm that is served here"),
            Self::Ledger(source) => write!(
                f,
                "the store is unchanged and the state of the ledger is unknown: {source}"
            ),
            Self::ChangeFailed(source) => write!(f, "permitted and charged, but {source}"),
        }
    }
}

impl std::error::Error for BrokerError {}

impl From<LedgerError> for BrokerError {
    fn from(source: LedgerError) -> Self {
        Self::Ledger(source)
    }
}

pub(crate) struct Broker<C> {
    /// Each gate has the policy bound to its realm and the one definition of the table.
    gates: BTreeMap<TenantId, ResourceGate<FileLedger, C>>,
    /// Records only operations that do not map. A gate has no entry for one.
    denials: FileLedger,
    clock: C,
    store: Store,
    log: Vec<Closed>,
    refusals: Vec<RefusalCause>,
}

/// The hold, with the label that was read under it.
struct View<'a> {
    hold: Hold<'a>,
    platform: Option<String>,
    observed_at: i64,
}

impl FactProvider for View<'_> {
    /// Answers with what was read when the view was opened, so it never fails.
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        let field = "work.platform";
        let mut facts = ProfileFacts::new();
        // The field occurs once. A second item would be kept too, and refuse as a duplicate.
        let _ = match self.platform.clone() {
            Some(label) => facts.insert_verified(
                field,
                ProfileObservation {
                    value: Scalar::Str(label),
                    unit: None,
                    producer: "broker.store".into(),
                    resource_kind: query.request.resource_kind.clone(),
                    resource_id: query.request.resource_id.clone(),
                    observed_at: self.observed_at,
                    max_age_seconds: 30,
                    profile: query.profile.digest(),
                },
            ),
            None => facts.insert_unknown(field),
        };
        Ok(facts)
    }
}

impl<C: Clock + Clone> Broker<C> {
    /// Opens the ledger at `path` once for each of `realms` and once for unmapped operations.
    pub(crate) fn new(
        path: &Path,
        policy: &TrustPolicy,
        realms: &[TenantId],
        clock: C,
        store: Store,
    ) -> Setup<Self> {
        let mut gates = BTreeMap::new();
        for realm in realms {
            let policy = policy.clone().bind(Some(realm.clone()))?;
            let ledger = open_ledger(path)?;
            let gate = ResourceGate::new(policy, revision()?, DEFINITION, ledger, clock.clone())?;
            gates.insert(realm.clone(), gate);
        }
        Ok(Self {
            gates,
            denials: open_ledger(path)?,
            clock,
            store,
            log: Vec::new(),
            refusals: Vec::new(),
        })
    }

    /// Why views did not open, oldest first.
    pub(crate) fn log(&self) -> &[Closed] {
        &self.log
    }

    /// Why the gate refused, oldest first. Like [`Self::log`] it is for the operator and no caller.
    pub(crate) fn refusals(&self) -> &[RefusalCause] {
        &self.refusals
    }

    /// The one way to the store. `caller` comes from the broker's own authentication, `grants` is one
    /// chain as it was presented, and `blinding` is fresh for each call.
    pub(crate) fn handle(
        &mut self,
        caller: &Caller,
        grants: &[SignedMandate],
        request: &Request,
        blinding: EvidenceBlinding,
    ) -> Result<Reply, BrokerError> {
        let realm = caller.tenant.as_ref().ok_or(BrokerError::UnknownRealm)?;
        let gate = self.gates.get_mut(realm);
        let gate = gate.ok_or(BrokerError::UnknownRealm)?;
        let Some(asked) = map(&request.operation, &request.realm, &request.name) else {
            let (words, now) = (unmapped(caller), self.clock.now_unix());
            let reason = "unmapped_operation".to_string();
            self.denials
                .record_denial(Vec::new(), &words, now, reason)?;
            return Ok(Reply::Refused);
        };
        let operation = asked.operation();
        let Ok(chain) = verify_mandate_envelopes(grants) else {
            let refused = gate.refuse_unverified(caller, &operation)?;
            self.refusals.push(refused.refusal.cause);
            return Ok(Reply::Refused);
        };
        let call = GateCall {
            chain: &chain,
            caller,
            operation: &operation,
            blinding,
        };
        let worker = &caller.actor_key;
        let open = |_: &_| {
            let hold = self.store.hold(realm, &asked);
            let view = hold.and_then(|hold| open(hold, &asked, worker, request.head, &self.clock));
            view.map_err(|closed| {
                self.log.push(closed);
                ViewUnavailable
            })
        };
        let outcome = gate.enforce(call, open, |view, _permit| {
            perform(&mut view.hold, worker, &request.line)
        })?;
        match outcome {
            GateOutcome::Refused(refused) => {
                self.refusals.push(refused.refusal.cause);
                Ok(Reply::Refused)
            }
            GateOutcome::Permitted { used, .. } => used.map_err(BrokerError::ChangeFailed),
        }
    }
}

/// Checks the preconditions of the row and reads the label, all under the hold. A read that fails
/// gives no view, so that nothing is permitted after it, whether or not a grant needs the label.
fn open<'a>(
    hold: Hold<'a>,
    asked: &Mapped,
    worker: &KeyId,
    head: Option<u64>,
    clock: &impl Clock,
) -> Result<View<'a>, Closed> {
    let run = hold.run();
    let met = |rule: Precondition| match rule {
        // The lookup has settled it: no queue and no run is ever removed.
        Precondition::Exists => true,
        Precondition::WaitingEntry => hold.front().is_some(),
        Precondition::NotCancelled => run.is_some_and(|run| !run.cancelled),
        Precondition::Assigned => run.is_some_and(|run| run.assigned.as_ref() == Some(worker)),
        Precondition::HeadStored => run.is_some_and(|run| Some(run.head()) == head),
    };
    if let Some(rule) = asked.row.preconditions.iter().find(|rule| !met(**rule)) {
        return Err(Closed::Unmet(*rule));
    }
    let observed_at = clock.now_unix();
    let platform = hold.platform().map_err(Closed::Fault)?;
    Ok(View {
        hold,
        platform,
        observed_at,
    })
}

/// Makes the one change or disclosure that the hold was taken for.
fn perform(hold: &mut Hold<'_>, worker: &KeyId, line: &str) -> Result<Reply, StoreFault> {
    Ok(match hold.change()? {
        Held::View(run) => Reply::Viewed(Run::clone(run)),
        Held::Claim(queue) => Reply::Claimed(claim(queue, worker)?),
        Held::Append(run) => {
            run.lines.push(line.to_string());
            Reply::Appended(run.head())
        }
        Held::Cancel(run) => {
            run.cancelled = true;
            Reply::Cancelled
        }
    })
}

/// The recorded words of an operation that does not map. None of them comes from the request.
fn unmapped(caller: &Caller) -> ActionRequest {
    ActionRequest {
        actor_key: caller.actor_key.clone(),
        action: "broker.unmapped".into(),
        resource_kind: "unmapped".into(),
        resource_id: "unmapped".into(),
    }
}

/// The one revision that belongs to the table.
pub(crate) fn revision() -> Setup<ProfileRef> {
    let digest = ProfileDigest::parse(PROFILE_SHA256)?;
    Ok(ProfileRef::new(PROFILE_ID, digest)?)
}

/// Without the authenticator every call fails once anyone records a revocation in the ledger.
fn open_ledger(path: &Path) -> Setup<FileLedger> {
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    Ok(SqliteLedger::open(path)?.with_revocation_authenticator(authenticator))
}

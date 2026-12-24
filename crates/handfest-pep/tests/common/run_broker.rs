//! One run broker on a ledger and a store of its own, shared by the test programs of HF-211.
//!
//! Included by path beside the modules of the example and `common/resource_gate.rs`.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use handfest_anchors::SignedMandate;
use handfest_core::ast::MandateId;
use handfest_core::gate::RefusalCause;
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2, VerdictV2};
use handfest_core::trust::TrustPolicy;
use handfest_ledger::{RecordedDecision, SqliteLedger};
use handfest_pep::Caller;

use crate::broker::{revision, Broker, BrokerError, Reply, Request};
use crate::fixture::{
    grant, host_grants, operator_grant, policy, realm_ids, realms, HOST, OPERATOR, OWNER,
};
use crate::gate_support::{Site, Ticks, BLINDING, NOW};
use crate::store::{Closed, Realms, Step, Store, StoreFault};

/// Every step of an operation that takes effect.
pub(crate) const ALL_STEPS: [Step; 5] = [
    Step::Lookup,
    Step::Hold,
    Step::Observe,
    Step::Change,
    Step::Release,
];

/// Who asks for what, under which grants.
#[derive(Clone)]
pub(crate) struct Ask {
    pub(crate) caller: Caller,
    pub(crate) grants: Vec<SignedMandate>,
    pub(crate) request: Request,
}

fn request(operation: &str, name: &str) -> Request {
    Request {
        operation: operation.into(),
        realm: "alpha".into(),
        name: name.into(),
        head: None,
        line: "a line".into(),
        claims: [].into(),
    }
}

impl Ask {
    /// The operator in alpha, whose grant allows every action of the definition.
    pub(crate) fn operator(operation: &str, name: &str) -> Self {
        Self {
            caller: OPERATOR.caller("alpha").unwrap(),
            grants: vec![operator_grant(&revision().unwrap()).unwrap()],
            request: request(operation, name),
        }
    }

    /// The worker host in alpha, under the operator's child on `terms`.
    pub(crate) fn host(terms: &str, operation: &str, name: &str) -> Self {
        Self {
            caller: HOST.caller("alpha").unwrap(),
            grants: host_grants(&revision().unwrap(), terms).unwrap(),
            request: request(operation, name),
        }
    }

    /// The worker host in `realm`, under a grant that the owner gave it directly.
    pub(crate) fn owned(terms: &str, realm: &str, operation: &str, name: &str) -> Self {
        let root = grant(&revision().unwrap(), None, [&OWNER, &HOST], 0, terms);
        let caller = HOST.caller(realm).unwrap();
        let grants = vec![root.unwrap()];
        let request = request(operation, name);
        let ask = Self {
            caller,
            grants,
            request,
        };
        ask.in_realm(realm)
    }

    pub(crate) fn in_realm(mut self, realm: &str) -> Self {
        self.request.realm = realm.into();
        self
    }

    pub(crate) fn at_head(mut self, head: impl Into<Option<u64>>) -> Self {
        self.request.head = head.into();
        self
    }

    pub(crate) fn claiming(mut self, claims: &[(&str, &str)]) -> Self {
        let owned = |(key, value): &(&str, &str)| ((*key).into(), (*value).into());
        self.request = Request {
            claims: claims.iter().map(owned).collect(),
            ..self.request
        };
        self
    }

    /// The same call with a signature on its last grant that is not genuine.
    pub(crate) fn forged(mut self) -> Self {
        self.grants.last_mut().unwrap().signature_hex = "00".repeat(64);
        self
    }

    pub(crate) fn ids(&self) -> Vec<MandateId> {
        let id = |grant: &SignedMandate| MandateId::sha256(grant.canonical_words.as_bytes());
        self.grants.iter().map(id).collect()
    }

    /// Every grant of the chain, as a permit charges them.
    pub(crate) fn charges(&self) -> BTreeSet<MandateId> {
        self.ids().into_iter().collect()
    }
}

/// A broker of `policy` for all realms, with a watcher of its own.
pub(crate) fn broker(
    path: &Path,
    policy: &TrustPolicy,
    clock: &Ticks,
    realms: &Arc<Realms>,
    watch: impl Fn(Step) -> Result<(), StoreFault> + 'static,
) -> Broker<Ticks> {
    let store = Store::new(Arc::clone(realms), Box::new(watch));
    Broker::new(path, policy, &realm_ids().unwrap(), clock.clone(), store).unwrap()
}

/// What one call did.
pub(crate) struct Found {
    pub(crate) reply: Result<Reply, BrokerError>,
    pub(crate) steps: Vec<Step>,
    /// The typed causes that the broker logged.
    pub(crate) closed: Vec<Closed>,
    /// The typed causes of the gate that the broker logged.
    pub(crate) causes: Vec<RefusalCause>,
    /// The rows that the ledger gained.
    pub(crate) recorded: Vec<RecordedDecision>,
    pub(crate) store_changed: bool,
}

pub(crate) struct Stand {
    pub(crate) site: Rc<Site>,
    pub(crate) clock: Ticks,
    pub(crate) realms: Arc<Realms>,
    pub(crate) broker: Broker<Ticks>,
    steps: Rc<RefCell<Vec<Step>>>,
}

impl Stand {
    pub(crate) fn new() -> Self {
        Self::watched(|_, _, _| Ok(()))
    }

    /// `watch` also gets the ledger's site and the clock.
    pub(crate) fn watched(
        watch: impl Fn(Step, &Site, &Ticks) -> Result<(), StoreFault> + 'static,
    ) -> Self {
        Self::build(&policy().unwrap(), watch)
    }

    pub(crate) fn under(policy: &TrustPolicy) -> Self {
        Self::build(policy, |_, _, _| Ok(()))
    }

    fn build(
        policy: &TrustPolicy,
        watch: impl Fn(Step, &Site, &Ticks) -> Result<(), StoreFault> + 'static,
    ) -> Self {
        let site = Rc::new(Site::new());
        let clock = Ticks::at(NOW);
        let realms = realms().unwrap();
        let steps = Rc::<RefCell<Vec<Step>>>::default();
        let watcher = {
            let (site, clock, steps) = (Rc::clone(&site), clock.clone(), Rc::clone(&steps));
            move |step| {
                steps.borrow_mut().push(step);
                watch(step, &site, &clock)
            }
        };
        let broker = broker(&site.path, policy, &clock, &realms, watcher);
        Self {
            site,
            clock,
            realms,
            broker,
            steps,
        }
    }

    pub(crate) fn recorded(&self) -> Vec<RecordedDecision> {
        recorded(&self.site.path)
    }

    /// Everything that the store holds, as one text.
    pub(crate) fn snapshot(&self) -> String {
        format!("{:?}", self.realms)
    }

    /// The call alone. It reads neither the ledger nor the store beside it.
    pub(crate) fn handle(&mut self, ask: &Ask) -> Result<Reply, BrokerError> {
        let blinding = EvidenceBlinding::new(BLINDING);
        self.broker
            .handle(&ask.caller, &ask.grants, &ask.request, blinding)
    }

    pub(crate) fn call(&mut self, ask: &Ask) -> Found {
        let (snapshot, rows) = (self.snapshot(), self.recorded().len());
        let (closed, causes) = (self.broker.log().len(), self.broker.refusals().len());
        self.steps.borrow_mut().clear();
        let reply = self.handle(ask);
        Found {
            reply,
            steps: self.steps.take(),
            closed: self.broker.log()[closed..].to_vec(),
            causes: self.broker.refusals()[causes..].to_vec(),
            recorded: self.recorded().split_off(rows),
            store_changed: self.snapshot() != snapshot,
        }
    }

    /// Requires that `ask` is permitted, charged and recorded once, and gives the reply.
    #[track_caller]
    pub(crate) fn permitted(&mut self, ask: &Ask) -> Reply {
        let found = self.call(ask);
        assert_eq!(found.steps, ALL_STEPS, "{:?}", found.closed);
        let [decision] = &found.recorded[..] else {
            panic!("{} rows", found.recorded.len());
        };
        assert_eq!(charged(decision), ask.charges());
        found.reply.unwrap()
    }

    /// Requires that `ask` is refused with this code and reason, recorded once without a charge, and
    /// changes nothing in the store. Gives the call for more to be asked of it.
    #[track_caller]
    pub(crate) fn refused(&mut self, ask: &Ask, code: u8, reason: &str) -> Found {
        let found = self.call(ask);
        assert_eq!(found.reply.as_ref().unwrap(), &Reply::Refused);
        let [decision] = &found.recorded[..] else {
            panic!("{} rows", found.recorded.len());
        };
        assert_eq!(decision.reason(), Some(reason));
        assert_eq!(denied(decision), Some(code));
        assert!(charged(decision).is_empty());
        assert!(!found.store_changed);
        assert!(!found.steps.contains(&Step::Change));
        found
    }
}

/// The rows of the ledger at `path`, as a second handle that only reads finds them. The audit also
/// requires that every counter is the sum of the recorded charges.
pub(crate) fn recorded(path: &Path) -> Vec<RecordedDecision> {
    let ledger = SqliteLedger::open_read_only(path).unwrap();
    let rows = ledger.list_receipts().unwrap();
    assert_eq!(ledger.verify_integrity().unwrap(), rows.len());
    rows
}

pub(crate) fn receipt(decision: &RecordedDecision) -> &ReceiptV2 {
    decision.receipt().as_v2().unwrap()
}

/// The code of a denial, or none for a permit.
pub(crate) fn denied(decision: &RecordedDecision) -> Option<u8> {
    match receipt(decision).verdict() {
        VerdictV2::Permit => None,
        VerdictV2::Deny(code) => Some(code.as_u8()),
    }
}

/// The grants that a decision charged, each with exactly one call.
#[track_caller]
pub(crate) fn charged(decision: &RecordedDecision) -> BTreeSet<MandateId> {
    let charges = receipt(decision).charges();
    assert!(charges.iter().all(|charge| charge.calls() == 1));
    charges.iter().map(|charge| charge.mandate_id()).collect()
}

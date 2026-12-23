//! A server's side of the wait gate, shared by several test programs (HF-208): two clocks that move
//! only when a test moves them, a ledger and a revocation source that follow a script, grants over
//! one folder and a view of one event.
//!
//! Included by path. Keys are disposable and all data is synthetic.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use handfest_anchors::{sign_revocation_with, verify_revocation, SignedRevocation};
use handfest_core::ast::{ActorDecl, MandateId};
use handfest_core::gate::{RefusedResource, ResourceRuling, RevocationSnapshot, VerifiedMandate};
use handfest_core::profile::ProfileFacts;
use handfest_core::receipt::{EvidenceBlinding, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_ledger::{
    LedgerError, Recorded, ResourceCall, ResourceLedger, Screening, StoredRevocationReader,
    UnverifiedCall,
};
use handfest_pep::{
    verify_mandate_envelopes, Attempt, Caller, CheckReport, Clock, EndCause, Event, FactProvider,
    FactQuery, FactsUnavailable, MonotonicClock, Operation, Permit, Registering, RegistrationId,
    ResourceGate, RevocationSource, RevocationSourceUnavailable, ServerRevocations, SourceReading,
    ViewUnavailable, WaitGate, WaitLimits,
};

#[path = "resource_gate.rs"]
pub(crate) mod base;

use base::{
    call, caller, grants, key, policy, reference, sound, Answer, FileLedger, Site, BLINDING,
    DEFINITION, END, NOW, START,
};

/// The watched folder, and one event in it.
pub(crate) const FOLDER: &str = "org/in/";
pub(crate) const FIRST: &str = "org/in/1";

/// The terms of a root over every mailbox and of its child over one folder.
pub(crate) const WATCH: [&str; 2] = [
    "ALLOW mail.*\nON mailbox \"org/*\"\nWHERE m.name PREFIX \"ab\"\n  AND m.size <= 64\nLIMIT 10 calls\n  AND 100.0 USD sum(m.cost)",
    "ALLOW mail.send\nON mailbox \"org/in/*\"\nWHERE m.name PREFIX \"ab\"\n  AND m.size <= 64\nLIMIT 5 calls\n  AND 10.0 USD sum(m.cost)",
];

/// The same folder without a condition or a sum, so that no fact is needed.
pub(crate) const FACTLESS: &str = "ALLOW mail.send\nON mailbox \"org/in/*\"\nLIMIT 9 calls";

/// A wall clock and a monotonic clock, shared by everything that reads or moves them.
#[derive(Clone)]
pub(crate) struct Time(Arc<Mutex<(i64, Duration)>>);

impl Time {
    pub(crate) fn at(wall: i64) -> Self {
        Self(Arc::new(Mutex::new((wall, Duration::from_secs(100)))))
    }

    pub(crate) fn wall(&self) -> i64 {
        self.0.lock().unwrap().0
    }

    pub(crate) fn monotonic(&self) -> Duration {
        self.0.lock().unwrap().1
    }

    pub(crate) fn set_wall(&self, wall: i64) {
        self.0.lock().unwrap().0 = wall;
    }

    pub(crate) fn set_monotonic(&self, monotonic: Duration) {
        self.0.lock().unwrap().1 = monotonic;
    }

    /// Moves both clocks on.
    pub(crate) fn pass(&self, seconds: u64) {
        self.set_wall(self.wall() + i64::try_from(seconds).unwrap());
        self.set_monotonic(self.monotonic() + Duration::from_secs(seconds));
    }
}

impl Clock for Time {
    fn now_unix(&self) -> i64 {
        self.wall()
    }
}

impl MonotonicClock for Time {
    fn monotonic_now(&self) -> Duration {
        self.monotonic()
    }
}

/// When a scripted act runs: before a method starts its transaction, or after it ended it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum At {
    Before,
    After,
}

type Act = Box<dyn FnOnce() -> Result<(), LedgerError>>;

/// What the ledger was asked, and what happens around it. Each act runs once.
#[derive(Default)]
pub(crate) struct Script {
    calls: RefCell<Vec<&'static str>>,
    acts: RefCell<Vec<(&'static str, At, Act)>>,
    /// The commit judges at this time and never calls the clock function.
    pub(crate) silent: Cell<Option<i64>>,
    /// Revocations that only the reader returns, as if they were stored.
    pub(crate) read_beside: RefCell<RevocationSnapshot>,
}

impl Script {
    pub(crate) fn on(&self, method: &'static str, at: At, act: impl FnOnce() + 'static) {
        let act = Box::new(|| {
            act();
            Ok(())
        });
        self.acts.borrow_mut().push((method, at, act));
    }

    /// The method reports an error, before it did anything or after it has committed.
    pub(crate) fn fail(&self, method: &'static str, at: At) {
        let act = Box::new(|| Err(LedgerError::Storage("injected".into())));
        self.acts.borrow_mut().push((method, at, act));
    }

    fn run(&self, method: &'static str, at: At) -> Result<(), LedgerError> {
        let mut acts = self.acts.borrow_mut();
        let found = acts.iter().position(|act| (act.0, act.1) == (method, at));
        let act = found.map(|index| acts.remove(index).2);
        drop(acts);
        act.map_or(Ok(()), |act| act())
    }

    fn around<T>(
        &self,
        method: &'static str,
        act: impl FnOnce() -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        self.calls.borrow_mut().push(method);
        self.run(method, At::Before)?;
        let result = act()?;
        self.run(method, At::After)?;
        Ok(result)
    }

    /// The methods called since the last time.
    pub(crate) fn calls(&self) -> Vec<&'static str> {
        self.calls.take()
    }
}

/// A real ledger file that follows a [`Script`].
pub(crate) struct Double {
    inner: FileLedger,
    script: Rc<Script>,
}

impl ResourceLedger for Double {
    fn record_resource_unverified(
        &mut self,
        call: UnverifiedCall<'_>,
    ) -> Result<RefusedResource, LedgerError> {
        self.inner.record_resource_unverified(call)
    }

    fn screen_resource<'a>(
        &mut self,
        call: ResourceCall<'a>,
    ) -> Result<Screening<'a>, LedgerError> {
        let inner = &mut self.inner;
        self.script.around("screen", || inner.screen_resource(call))
    }

    fn record_resource_unavailable(
        &mut self,
        call: ResourceCall<'_>,
    ) -> Result<Recorded<RefusedResource>, LedgerError> {
        let act = || self.inner.record_resource_unavailable(call);
        self.script.around("unavailable", act)
    }

    fn record_resource_decision(
        &mut self,
        call: ResourceCall<'_>,
        facts: &ProfileFacts,
    ) -> Result<Recorded<ResourceRuling>, LedgerError> {
        let silent = self.script.silent.get();
        let clock = || silent.unwrap_or_else(|| (call.clock)());
        let call = ResourceCall {
            clock: &clock,
            ..call
        };
        let act = || self.inner.record_resource_decision(call, facts);
        self.script.around("commit", act)
    }
}

impl StoredRevocationReader for Double {
    fn stored_revocations(&self) -> Result<RevocationSnapshot, LedgerError> {
        let act = || self.inner.stored_revocations();
        let mut stored = self.script.around("read", act)?;
        stored.extend_from(&self.script.read_beside.borrow());
        Ok(stored)
    }
}

type Reply = Result<SourceReading, RevocationSourceUnavailable>;

/// The server's own revocation source, which answers as a test tells it. An answer can move the
/// clocks.
#[derive(Clone)]
pub(crate) struct Feed {
    answer: Arc<Mutex<Box<dyn FnMut() -> Reply + Send>>>,
    asked: Arc<AtomicUsize>,
}

impl Feed {
    pub(crate) fn new(answer: impl FnMut() -> Reply + Send + 'static) -> Self {
        Self {
            answer: Arc::new(Mutex::new(Box::new(answer))),
            asked: Arc::default(),
        }
    }

    /// A source that always answers `revocations`, read at the present wall time.
    pub(crate) fn current(time: &Time, revocations: RevocationSnapshot) -> Self {
        let time = time.clone();
        Self::new(move || Ok(reading(&revocations, time.wall())))
    }

    pub(crate) fn answers(&self, answer: impl FnMut() -> Reply + Send + 'static) {
        *self.answer.lock().unwrap_or_else(PoisonError::into_inner) = Box::new(answer);
    }

    pub(crate) fn source(&self) -> ServerRevocations {
        ServerRevocations::Source(Box::new(self.clone()))
    }

    pub(crate) fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl RevocationSource for Feed {
    fn read(&mut self) -> Reply {
        self.asked.fetch_add(1, Ordering::SeqCst);
        // An answer that panicked before must not decide this one.
        let mut answer = self.answer.lock().unwrap_or_else(PoisonError::into_inner);
        (*answer)()
    }
}

pub(crate) fn reading(revocations: &RevocationSnapshot, read_at: i64) -> SourceReading {
    SourceReading {
        revocations: revocations.clone(),
        read_at,
    }
}

/// The genuine revocation of `target` by key `seed`, in force from `effective_at`.
pub(crate) fn revocation_from(
    seed: u8,
    target: RevocationTarget,
    effective_at: i64,
) -> SignedRevocation {
    let issuer = key(seed);
    let by = ActorDecl::new(ActorKind::Org, "A", issuer.key_id(), [].into()).unwrap();
    let ast = RevocationAst::new(by, target, effective_at, None).unwrap();
    let words = render_canonical_revocation(&ast);
    sign_revocation_with(&issuer, &words, "local-ed25519", START, END).unwrap()
}

pub(crate) fn known(signed: &SignedRevocation) -> RevocationSnapshot {
    let mut known = RevocationSnapshot::new();
    known.insert(verify_revocation(signed).unwrap()).unwrap();
    known
}

/// The signed delegated chain with `terms`, whose proofs all end at `until`.
pub(crate) fn chain_until(terms: &[&str], until: i64) -> Vec<VerifiedMandate> {
    let signed: Vec<_> = (1..)
        .zip(grants(1, terms))
        .map(|(seed, grant)| {
            let words = &grant.canonical_words;
            let again = key(seed).sign_mandate(words, "local-ed25519", START, until);
            again.unwrap()
        })
        .collect();
    verify_mandate_envelopes(&signed).unwrap()
}

/// Up to eight registrations, for one hour, with a revocation age of one second.
pub(crate) fn limits() -> WaitLimits {
    WaitLimits::new(8, 8, 3_600).unwrap()
}

/// The same with a revocation age of one minute.
pub(crate) fn patient() -> WaitLimits {
    limits().with_max_revocation_age(60).unwrap()
}

pub(crate) type Waits = WaitGate<Double, Time, Time>;
pub(crate) type Used = Attempt<&'static str, &'static str>;

/// How one event is offered. The default is a delivery of [`FIRST`] that is permitted and used.
#[derive(Clone, Copy)]
pub(crate) struct Offer<'a> {
    pub(crate) handoff: bool,
    pub(crate) resource: &'a str,
    pub(crate) blinding: [u8; 32],
    pub(crate) opens: bool,
    pub(crate) answers: bool,
    /// Runs while the view observes.
    pub(crate) during: &'a dyn Fn(),
    pub(crate) using: &'a dyn Fn(&Permit<'_>) -> Result<&'static str, &'static str>,
}

impl Default for Offer<'_> {
    fn default() -> Self {
        Self {
            handoff: false,
            resource: FIRST,
            blinding: BLINDING,
            opens: true,
            answers: true,
            during: &|| {},
            using: &|_| Ok("shown"),
        }
    }
}

/// The view of one event. Its facts are read before `during` runs.
struct EventView<'a> {
    time: &'a Time,
    offer: Offer<'a>,
}

impl FactProvider for EventView<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        assert_eq!(query.request.resource_id, self.offer.resource);
        let facts = sound(query, self.time.wall());
        (self.offer.during)();
        self.offer.answers.then_some(facts).ok_or(FactsUnavailable)
    }
}

/// One server with its ledger file, clocks, script and the grants of key 3.
pub(crate) struct Server {
    pub(crate) site: Site,
    pub(crate) time: Time,
    pub(crate) script: Rc<Script>,
    pub(crate) chain: Vec<VerifiedMandate>,
    /// How often a use has started.
    pub(crate) uses: Cell<u32>,
}

impl Server {
    pub(crate) fn new() -> Self {
        Self::with(chain_until(&WATCH, END))
    }

    pub(crate) fn with(chain: Vec<VerifiedMandate>) -> Self {
        Self {
            site: Site::new(),
            time: Time::at(NOW),
            script: Rc::default(),
            chain,
            uses: Cell::new(0),
        }
    }

    pub(crate) fn gate(&self) -> ResourceGate<Double, Time> {
        let ledger = Double {
            inner: self.site.open(),
            script: Rc::clone(&self.script),
        };
        let (policy, definition) = (policy(1, "[]"), DEFINITION.as_bytes());
        ResourceGate::new(policy, reference(), definition, ledger, self.time.clone()).unwrap()
    }

    pub(crate) fn waits(&self, limits: WaitLimits, revocations: ServerRevocations) -> Waits {
        WaitGate::new(self.gate(), self.time.clone(), limits, revocations)
    }

    pub(crate) fn watch(&self, waits: &mut Waits, caller: &Caller, watched: &str) -> Registering {
        waits.register(call(&self.chain, caller, &watching(watched)))
    }

    /// Registers key 3 for [`FOLDER`].
    #[track_caller]
    pub(crate) fn register(&self, waits: &mut Waits) -> RegistrationId {
        let Registering { outcome, ended } = self.watch(waits, &caller(), FOLDER);
        assert_eq!(ended, []);
        outcome.unwrap()
    }

    pub(crate) fn offer(&self, waits: &mut Waits, id: RegistrationId, offer: Offer<'_>) -> Used {
        let event = Event {
            resource_id: offer.resource,
            blinding: EvidenceBlinding::new(offer.blinding),
        };
        let open = |operation: &Operation| {
            assert_eq!(*operation, watching(offer.resource));
            let time = &self.time;
            let view = EventView { time, offer };
            offer.opens.then_some(view).ok_or(ViewUnavailable)
        };
        let using = |_: &mut EventView<'_>, permit: Permit<'_>| {
            self.uses.set(self.uses.get() + 1);
            (offer.using)(&permit)
        };
        if offer.handoff {
            waits.handoff(id, event, open, using)
        } else {
            waits.deliver(id, event, open, using)
        }
    }

    /// Delivers [`FIRST`] with nothing unusual.
    pub(crate) fn deliver(&self, waits: &mut Waits, id: RegistrationId) -> Used {
        self.offer(waits, id, Offer::default())
    }

    pub(crate) fn ids(&self) -> Vec<MandateId> {
        self.chain.iter().map(|vm| vm.ast.mandate_id()).collect()
    }

    /// The target of a revocation of the grant at `hop`.
    pub(crate) fn grant(&self, hop: usize) -> RevocationTarget {
        RevocationTarget::Mandate(self.ids()[hop])
    }

    /// The verdict of every receipt.
    pub(crate) fn verdicts(&self) -> Vec<VerdictV2> {
        let stored = self.site.open().list_receipts().unwrap();
        let verdict = |decision: &handfest_ledger::RecordedDecision| {
            let receipt = decision.receipt().as_v2().unwrap();
            receipt.verdict()
        };
        stored.iter().map(verdict).collect()
    }

    /// The calls and the cost that the ledger counts for each grant. The audit behind it requires
    /// that every counter is the sum of the charges in the receipts.
    pub(crate) fn charged(&self) -> Vec<(u64, String)> {
        let ledger = self.site.open();
        let coverage = ledger.audit_full_snapshot(None, true).unwrap().coverage;
        let of = |id: &MandateId| {
            let calls = coverage.calls.iter().find(|calls| calls.mandate_id == *id);
            let sum = coverage.sums.iter().find(|sum| sum.mandate_id == *id);
            (
                calls.map_or(0, |calls| calls.stored),
                sum.map_or("0".into(), |sum| sum.stored.to_string()),
            )
        };
        self.ids().iter().map(of).collect()
    }
}

/// A check with one blinding value for every registration.
pub(crate) fn check(waits: &mut Waits) -> CheckReport {
    waits.check(|_| EvidenceBlinding::new(BLINDING))
}

/// The registered action and kind on `resource_id`.
pub(crate) fn watching(resource_id: &str) -> Operation {
    Operation {
        action: "mail.send".into(),
        resource_kind: "mailbox".into(),
        resource_id: resource_id.into(),
    }
}

/// The one ending that a call reported.
#[track_caller]
pub(crate) fn only(ended: &[handfest_pep::Ended], id: RegistrationId) -> &EndCause {
    let [one] = ended else {
        panic!("not one ending: {ended:?}");
    };
    assert_eq!(one.id, id);
    &one.cause
}

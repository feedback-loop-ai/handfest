//! What one permitted, refused or failed call of the resource gate does to the server's resource, its
//! ledger and its use, and in what order (HF-203).

use std::cell::{Cell, RefCell};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, TryLockError};

use handfest_core::ast::{encode_lower_hex, MandateId, Scalar};
use handfest_core::gate::{
    authorize_profiled_v2, ActionRequest, DenyReason, ProfiledInputs, RefusalCause,
    RefusedResource, ResourceRuling, RuntimeChainError, VerifiedMandate,
};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileDigest, ProfileFacts, ProfileObservation, ProfileRefusal,
    ProfileRefusalCode as Code, ProfileRegistry, Supplied,
};
use handfest_core::receipt::{EvidenceBlinding, RefusalCode, VerdictV2};
use handfest_core::revocation::{RevocationId, RevocationTarget};
use handfest_ledger::{
    AnchoredLedger, CheckpointWitness, LedgerCheckpoint, LedgerError, Recorded, ResourceCall,
    ResourceLedger, Screening, SqliteLedger, UnpublishedState, UnverifiedCall, WitnessError,
    WitnessPolicy, WitnessProof,
};
use handfest_pep::{
    verify_mandate_envelopes, Clock, DecisionRecord, FactProvider, FactQuery, FactsUnavailable,
    GateOutcome, Operation, Permit, RefusedCall, ResourceGate, ViewUnavailable,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/resource_gate.rs"]
mod support;

use support::{
    call, caller, delegated, grants, operation, policy, reference, seen, sound, Answer, FileLedger,
    Site, Ticks, BLINDING, DEFINITION, NOW, TERMS,
};

type Log = Rc<RefCell<Vec<&'static str>>>;
/// How a view answers from the resource it holds.
type Source<'a> = dyn Fn(&FactQuery<'_>, &Message) -> Answer + 'a;

/// The server's resource.
struct Message {
    size: i64,
    body: &'static str,
}

/// A view that holds the lock on the resource until it is dropped.
struct Locked<'a> {
    log: &'a Log,
    message: MutexGuard<'a, Message>,
    source: &'a Source<'a>,
}

impl FactProvider for Locked<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        self.log.borrow_mut().push("observe");
        (self.source)(query, &self.message)
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        self.log.borrow_mut().push("release");
    }
}

/// A method of the ledger that reports `error`, before it did anything or after it committed.
struct Fault {
    method: &'static str,
    committed: bool,
    error: fn() -> LedgerError,
}

/// A ledger that logs each method that returned from its commit.
struct Traced<L> {
    inner: L,
    log: Log,
    fault: Option<Fault>,
}

impl<L> Traced<L> {
    fn run<T>(
        &mut self,
        method: &'static str,
        act: impl FnOnce(&mut L) -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        let fault = self.fault.take_if(|fault| fault.method == method);
        if let Some(fault) = fault.as_ref().filter(|fault| !fault.committed) {
            return Err((fault.error)());
        }
        let result = act(&mut self.inner)?;
        self.log.borrow_mut().push(method);
        fault.map_or(Ok(result), |fault| Err((fault.error)()))
    }
}

impl<L: ResourceLedger> ResourceLedger for Traced<L> {
    fn record_resource_unverified(
        &mut self,
        call: UnverifiedCall<'_>,
    ) -> Result<RefusedResource, LedgerError> {
        self.run("unverified", |inner| inner.record_resource_unverified(call))
    }

    fn screen_resource<'a>(
        &mut self,
        call: ResourceCall<'a>,
    ) -> Result<Screening<'a>, LedgerError> {
        self.run("screen", |inner| inner.screen_resource(call))
    }

    fn record_resource_unavailable(
        &mut self,
        call: ResourceCall<'_>,
    ) -> Result<Recorded<RefusedResource>, LedgerError> {
        self.run("unavailable", |inner| {
            inner.record_resource_unavailable(call)
        })
    }

    fn record_resource_decision(
        &mut self,
        call: ResourceCall<'_>,
        facts: &ProfileFacts,
    ) -> Result<Recorded<ResourceRuling>, LedgerError> {
        self.run("commit", |inner| {
            inner.record_resource_decision(call, facts)
        })
    }
}

/// One server with one resource, its ledger file and its clock.
struct Server {
    site: Site,
    clock: Ticks,
    log: Log,
    message: Mutex<Message>,
    chain: Vec<VerifiedMandate>,
    operation: Operation,
}

impl Server {
    fn new() -> Self {
        Self::with(delegated())
    }

    fn with(chain: Vec<VerifiedMandate>) -> Self {
        Self {
            site: Site::new(),
            clock: Ticks::at(NOW),
            log: Log::default(),
            message: Mutex::new(Message {
                size: 32,
                body: "hello",
            }),
            chain,
            operation: operation(),
        }
    }

    fn gate(&self) -> ResourceGate<Traced<FileLedger>, Ticks> {
        self.gate_with(self.site.open(), None)
    }

    fn gate_with<L: ResourceLedger>(
        &self,
        inner: L,
        fault: Option<Fault>,
    ) -> ResourceGate<Traced<L>, Ticks> {
        let log = Rc::clone(&self.log);
        let ledger = Traced { inner, log, fault };
        gate(ledger, self.clock.clone())
    }

    /// Opens the resource. A second view can be opened only once the first is released.
    fn open<'a>(&'a self, source: &'a Source<'a>) -> Locked<'a> {
        self.log.borrow_mut().push("open");
        let message = match self.message.try_lock() {
            Ok(message) => message,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => panic!("the resource is held"),
        };
        Locked {
            log: &self.log,
            message,
            source,
        }
    }

    fn enforce<L: ResourceLedger, C: Clock, T, E>(
        &self,
        gate: &mut ResourceGate<L, C>,
        source: &Source<'_>,
        use_it: impl FnOnce(&mut Locked<'_>, Permit<'_>) -> Result<T, E>,
    ) -> Result<GateOutcome<T, E>, LedgerError> {
        let caller = caller();
        gate.enforce(
            call(&self.chain, &caller, &self.operation),
            |_: &Operation| Ok(self.open(source)),
            |view, permit| {
                self.log.borrow_mut().push("use");
                use_it(view, permit)
            },
        )
    }

    /// A call whose view answers from `source` and whose use reads the body.
    fn read<L: ResourceLedger, C: Clock>(
        &self,
        gate: &mut ResourceGate<L, C>,
        source: &Source<'_>,
    ) -> Result<GateOutcome<&'static str, ()>, LedgerError> {
        self.enforce(gate, source, |view, _| Ok(view.message.body))
    }

    /// Sound facts read now, with the size of the message in the view.
    fn facts(&self, query: &FactQuery<'_>, message: &Message) -> Answer {
        changed(query, self.clock.now_unix(), "m.size", |seen| {
            seen.value = Scalar::Int(message.size);
        })
    }

    fn free(&self) -> bool {
        !matches!(self.message.try_lock(), Err(TryLockError::WouldBlock))
    }

    fn logged(&self) -> Vec<&'static str> {
        self.log.take()
    }

    fn ids(&self) -> Vec<MandateId> {
        self.chain.iter().map(|vm| vm.ast.mandate_id()).collect()
    }

    /// The number of receipts. The audit behind it also requires that every counter is the sum of
    /// the recorded charges.
    fn receipts(&self) -> usize {
        self.site.open().verify_integrity().unwrap()
    }

    /// The calls and the cost that `record` read as spent under each grant.
    fn spent(&self, record: &DecisionRecord) -> Vec<(u64, String)> {
        let usage = &record.usage;
        let of = |id| {
            let sum = usage.sum_for(id, "USD", "m.cost").to_string();
            (usage.calls_for(id), sum)
        };
        self.ids().iter().map(of).collect()
    }
}

fn gate<L: ResourceLedger, C: Clock>(ledger: L, clock: C) -> ResourceGate<L, C> {
    let definition = DEFINITION.as_bytes();
    ResourceGate::new(policy(1, "[]"), reference(), definition, ledger, clock).unwrap()
}

/// [`sound`] facts at `at` with the observation of one field changed.
fn changed(
    query: &FactQuery<'_>,
    at: i64,
    field: &str,
    change: impl Fn(&mut ProfileObservation),
) -> Answer {
    let mut facts = ProfileFacts::new();
    for (name, item) in sound(query, at).iter() {
        let Supplied::Observed(seen) = item else {
            panic!("a sound observation");
        };
        let mut seen = seen.clone();
        if name == field {
            change(&mut seen);
        }
        facts.insert_verified(name, seen).unwrap();
    }
    Ok(facts)
}

#[track_caller]
fn refused<T, E>(outcome: Result<GateOutcome<T, E>, LedgerError>) -> RefusedCall {
    match outcome.unwrap() {
        GateOutcome::Refused(refused) => refused,
        GateOutcome::Permitted { record, .. } => panic!("permitted: {record:?}"),
    }
}

#[track_caller]
fn permitted<T, E>(
    outcome: Result<GateOutcome<T, E>, LedgerError>,
) -> (Result<T, E>, DecisionRecord) {
    match outcome.unwrap() {
        GateOutcome::Permitted { used, record } => (used, record),
        GateOutcome::Refused(refused) => panic!("{refused:?}"),
    }
}

fn storage() -> LedgerError {
    LedgerError::Storage("injected".into())
}

const PERMITTED: [&str; 6] = ["screen", "open", "observe", "commit", "use", "release"];
/// What runs before the commit of a call whose commit fails.
const HELD: [&str; 4] = ["screen", "open", "observe", "release"];

#[test]
fn a_permit_is_committed_and_charged_before_the_use_of_the_same_view() {
    let server = Server::new();
    let mut gate = server.gate();
    let source = |query: &FactQuery<'_>, message: &Message| server.facts(query, message);
    let mut decided = None;
    let outcome = server.enforce(&mut gate, &source, |view, permit| {
        let reader = SqliteLedger::open_read_only(&server.site.path).unwrap();
        // The audit requires that the counters hold exactly the charges of the receipts.
        assert_eq!(reader.verify_integrity().unwrap(), 1);
        let stored = reader.list_receipts().unwrap();
        assert_eq!(stored[0].receipt().as_v2(), Some(permit.receipt()));
        assert_eq!(permit.operation(), &server.operation);
        decided = Some(permit.receipt().clone());
        Ok::<_, ()>(view.message.body)
    });
    let (used, record) = permitted(outcome);
    assert_eq!(server.logged(), PERMITTED);
    assert_eq!(used, Ok("hello"));
    assert_eq!(decided.as_ref(), Some(&record.receipt));
    assert_eq!(record.receipt.verdict(), VerdictV2::Permit);
    assert_eq!(record.receipt.chain_ids(), server.ids());
    assert_eq!(server.spent(&record), vec![(0, "0.0".into()); 2]);
    let mut charged: Vec<_> = record
        .receipt
        .charges()
        .iter()
        .map(|group| {
            let [sum] = group.sums() else {
                panic!("one sum");
            };
            (group.mandate_id(), group.calls(), sum.amount().to_string())
        })
        .collect();
    // The receipt lists its charges in the order of the mandate IDs.
    charged.sort_by_key(|(id, ..)| server.ids().iter().position(|hop| hop == id));
    let charges = server.ids().into_iter().map(|id| (id, 1, "1.5".into()));
    assert_eq!(charged, charges.collect::<Vec<_>>());

    // The existing version 2 evaluator gives the same receipt from the returned inputs.
    let registry = ProfileRegistry::build(&[(reference(), DEFINITION.as_bytes())]).unwrap();
    let resolved = resolve_profiled_chain(&server.chain, &registry).unwrap();
    let inputs = ProfiledInputs {
        request: &ActionRequest {
            actor_key: caller().actor_key,
            action: server.operation.action.clone(),
            resource_kind: server.operation.resource_kind.clone(),
            resource_id: server.operation.resource_id.clone(),
        },
        facts: &record.facts,
        usage: &record.usage,
        revocations: &record.revocations,
        prev_receipt_hash: None,
        blinding: EvidenceBlinding::new(BLINDING),
        now: NOW,
    };
    let again = authorize_profiled_v2(&resolved, &inputs);
    assert_eq!(again.receipt, record.receipt);

    let (_, next) = permitted(server.read(&mut gate, &source));
    assert_eq!(server.spent(&next), vec![(1, "1.5".into()); 2]);
    let previous = next.receipt.prev_receipt_hash();
    assert_eq!(previous, Some(record.receipt.receipt_hash()));
}

/// A witness that refuses every checkpoint.
#[derive(Debug, Clone)]
struct Refusing;

impl CheckpointWitness for Refusing {
    fn witness_kind(&self) -> &str {
        "refusing"
    }

    fn anchor(&self, _: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        Err(WitnessError::Backend("no witness today".into()))
    }

    fn verify(&self, _: &LedgerCheckpoint, _: &WitnessProof) -> Result<(), WitnessError> {
        Err(WitnessError::VerificationFailed("never made".into()))
    }
}

#[test]
fn an_error_of_the_ledger_runs_no_use_and_releases_the_view() {
    // What a witnessed ledger reports when it could not publish the checkpoint of a permit.
    let unpublished = || LedgerError::CheckpointUnpublished {
        state: UnpublishedState::Committed,
        log: PathBuf::from("checkpoints.jsonl"),
    };
    let committed = ["screen", "open", "observe", "commit", "release"];
    let nothing: &[&str] = &[];
    for (method, after, error, log, receipts) in [
        ("screen", false, storage as fn() -> LedgerError, nothing, 0),
        ("screen", true, storage, &["screen"], 0),
        ("commit", false, storage, &HELD, 0),
        ("commit", true, storage, &committed, 1),
        ("commit", true, unpublished, &committed, 1),
    ] {
        let server = Server::new();
        let fault = Fault {
            method,
            committed: after,
            error,
        };
        let mut gate = server.gate_with(server.site.open(), Some(fault));
        let source = |query: &FactQuery<'_>, message: &Message| server.facts(query, message);
        let found = server.read(&mut gate, &source).unwrap_err();
        assert_eq!(found.to_string(), error().to_string());
        assert_eq!(server.logged(), log, "{method} {after}");
        assert!(server.free());
        assert_eq!(server.receipts(), receipts, "{method} {after}");
        // The next call is judged with the charge that did persist.
        let (_, next) = permitted(server.read(&mut gate, &source));
        let calls = u64::try_from(receipts).unwrap();
        assert_eq!(next.usage.calls_for(&server.ids()[1]), calls);
    }
}

#[test]
fn an_error_of_the_other_two_ledger_methods_is_no_refusal() {
    for (committed, receipts) in [(false, 0), (true, 1)] {
        let fault = |method| {
            Some(Fault {
                method,
                committed,
                error: storage,
            })
        };
        let server = Server::new();
        let mut gate = server.gate_with(server.site.open(), fault("unavailable"));
        let caller = caller();
        let result = gate.enforce(
            call(&server.chain, &caller, &server.operation),
            |_| Err::<Locked<'_>, _>(ViewUnavailable),
            |_, _| -> Result<(), ()> { panic!("used") },
        );
        assert!(matches!(result, Err(LedgerError::Storage(_))));
        assert_eq!(server.receipts(), receipts);

        let server = Server::new();
        let mut gate = server.gate_with(server.site.open(), fault("unverified"));
        let result = gate.refuse_unverified(&caller, &server.operation);
        assert!(matches!(result, Err(LedgerError::Storage(_))));
        assert_eq!(server.receipts(), receipts);
    }
}

#[test]
fn a_witness_that_refuses_leaves_no_receipt_no_charge_and_no_use() {
    let server = Server::new();
    let log = server.site.dir.path().join("checkpoints.jsonl");
    let policy = WitnessPolicy::SyncStrict;
    let ledger =
        AnchoredLedger::with_checkpoint_file(server.site.open(), Refusing, policy, &log).unwrap();
    let mut gate = server.gate_with(ledger, None);
    let source = |query: &FactQuery<'_>, message: &Message| server.facts(query, message);
    let error = server.read(&mut gate, &source).unwrap_err();
    assert!(
        matches!(&error, LedgerError::Witness(WitnessError::Backend(text)) if text == "no witness today"),
        "{error:?}"
    );
    assert_eq!(server.logged(), HELD);
    assert!(server.free());
    drop(gate);
    assert_eq!(server.receipts(), 0);
}

#[test]
fn a_use_that_fails_or_panics_keeps_its_receipt_and_its_charge() {
    let server = Server::new();
    let mut gate = server.gate();
    let source = |query: &FactQuery<'_>, message: &Message| server.facts(query, message);
    let outcome = server.enforce(&mut gate, &source, |_, _| Err::<(), _>("disk full"));
    let (used, record) = permitted(outcome);
    assert_eq!(used, Err("disk full"));
    assert_eq!(record.receipt.verdict(), VerdictV2::Permit);
    assert_eq!(server.logged(), PERMITTED);
    assert!(server.free());
    assert_eq!(server.receipts(), 1);

    let panicked = catch_unwind(AssertUnwindSafe(|| {
        server.enforce(&mut gate, &source, |_, _| -> Result<(), ()> {
            panic!("the use fails")
        })
    }));
    assert!(panicked.is_err());
    assert_eq!(server.logged(), PERMITTED);
    assert!(server.free());
    assert_eq!(server.receipts(), 2);
    let (_, next) = permitted(server.read(&mut gate, &source));
    assert_eq!(server.spent(&next), vec![(2, "3.0".into()); 2]);
}

#[test]
fn a_view_or_a_source_that_panics_leaves_neither_receipt_nor_charge() {
    let server = Server::new();
    let mut gate = server.gate();
    let broken = |_: &FactQuery<'_>, _: &Message| -> Answer { panic!("the source fails") };
    let panicked = catch_unwind(AssertUnwindSafe(|| server.read(&mut gate, &broken)));
    assert!(panicked.is_err());
    assert_eq!(server.logged(), HELD);
    assert!(server.free());

    let caller = caller();
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        gate.enforce(
            call(&server.chain, &caller, &server.operation),
            |_| -> Result<Locked<'_>, ViewUnavailable> { panic!("the resource fails") },
            |_, _| Ok::<(), ()>(()),
        )
    }));
    assert!(panicked.is_err());
    assert_eq!(server.logged(), ["screen"]);
    assert_eq!(server.receipts(), 0);
    let source = |query: &FactQuery<'_>, message: &Message| server.facts(query, message);
    let (_, next) = permitted(server.read(&mut gate, &source));
    assert_eq!(server.spent(&next), vec![(0, "0.0".into()); 2]);
}

fn profile(code: Code, hop: Option<usize>, field: Option<&str>) -> RefusalCause {
    let field = field.map(str::to_string);
    RefusalCause::Profile(ProfileRefusal { code, hop, field })
}

/// Requires a recorded denial with this byte and cause, that names every grant and charges nothing.
#[track_caller]
fn assert_refused(server: &Server, found: &RefusedCall, byte: u8, cause: &RefusalCause) {
    assert_eq!(&found.refusal.cause, cause);
    let code = RefusalCode::from_u8(byte).unwrap();
    assert_eq!(found.refusal.code, code);
    let receipt = &found.record.receipt;
    assert_eq!(receipt.verdict(), VerdictV2::Deny(code));
    assert_eq!(receipt.chain_ids(), server.ids());
    assert!(receipt.charges().is_empty());
    let stored = server.site.open().list_receipts().unwrap();
    let last = stored.last().unwrap();
    assert_eq!(last.receipt().as_v2(), Some(receipt));
    assert_eq!(last.reason(), Some(found.refusal.reason.as_str()));
}

/// A call whose resource cannot be opened, after `meanwhile` ran during the attempt.
fn unavailable(server: &Server, meanwhile: impl Fn()) -> RefusedCall {
    let caller = caller();
    let outcome = server.gate().enforce(
        call(&server.chain, &caller, &server.operation),
        |_| {
            meanwhile();
            Err::<Locked<'_>, _>(ViewUnavailable)
        },
        |_, _| -> Result<(), ()> { panic!("used") },
    );
    refused(outcome)
}

#[test]
fn a_resource_that_cannot_be_opened_is_a_recorded_refusal_judged_again() {
    let server = Server::new();
    let found = unavailable(&server, || server.clock.0.set(NOW + 7));
    assert_refused(&server, &found, 1, &RefusalCause::ResourceUnavailable);
    assert_eq!(found.refusal.reason, "resource_unavailable");
    assert_eq!(found.record.receipt.timestamp(), NOW + 7);
    assert_eq!(server.logged(), ["screen", "unavailable"]);

    // A revocation that arrives during the attempt is the reason that is recorded.
    let server = Server::new();
    let id = server.ids()[0];
    let revoke = || server.site.revoke(1, RevocationTarget::Mandate(id));
    let found = unavailable(&server, revoke);
    let by = support::revocation(1, RevocationTarget::Mandate(id));
    let cause = RefusalCause::Revoked(DenyReason::MandateRevoked {
        hop: 0,
        mandate_id: id,
        revocation_id: RevocationId::sha256(by.canonical_words.as_bytes()),
    });
    assert_refused(&server, &found, 9, &cause);
    assert_eq!(found.record.revocations.len(), 1);

    // So is a clock that has left the range of a receipt.
    let server = Server::new();
    let found = unavailable(&server, || server.clock.0.set(i64::MAX));
    let timestamp = i64::MAX;
    let cause = RefusalCause::Proof(RuntimeChainError::InvalidTimestamp { timestamp });
    assert_refused(&server, &found, 4, &cause);
}

/// A receipt byte, its code and field, and the answer that must be refused with them.
type Row = (
    u8,
    Code,
    &'static str,
    Box<dyn Fn(&FactQuery<'_>) -> Answer>,
);

fn row(
    byte: u8,
    code: Code,
    field: &'static str,
    answer: impl Fn(&FactQuery<'_>) -> Answer + 'static,
) -> Row {
    (byte, code, field, Box::new(answer))
}

fn sized(query: &FactQuery<'_>, value: i64, producer: &str) -> ProfileObservation {
    seen(query, Scalar::Int(value), Some("bytes"), producer, NOW)
}

/// The sound facts but for the size, with what `supply` puts in its place.
fn resized(supply: fn(&FactQuery<'_>, &mut ProfileFacts)) -> impl Fn(&FactQuery<'_>) -> Answer {
    move |query| {
        let mut facts = ProfileFacts::new();
        for (name, item) in sound(query, NOW).iter() {
            if let (Supplied::Observed(seen), false) = (item, name == "m.size") {
                facts.insert_verified(name, seen.clone()).unwrap();
            }
        }
        supply(query, &mut facts);
        Ok(facts)
    }
}

/// The sound facts with the observation of the size changed.
fn altered(change: fn(&mut ProfileObservation)) -> impl Fn(&FactQuery<'_>) -> Answer {
    move |query| changed(query, NOW, "m.size", change)
}

fn unusable_answers() -> Vec<Row> {
    vec![
        row(35, Code::FactMissing, "m.size", resized(|_, _| ())),
        row(
            36,
            Code::DuplicateObservation,
            "m.size",
            resized(|query, facts| {
                let mut insert = || facts.insert_verified("m.size", sized(query, 32, "gateway"));
                insert().unwrap();
                insert().unwrap_err();
            }),
        ),
        row(
            37,
            Code::FactUnverified,
            "m.size",
            resized(|_, facts| facts.insert_unverified("m.size").unwrap()),
        ),
        row(
            38,
            Code::FactUnknown,
            "m.size",
            resized(|_, facts| facts.insert_unknown("m.size").unwrap()),
        ),
        // A source that cannot answer leaves every needed field unknown.
        row(38, Code::FactUnknown, "m.cost", |_| Err(FactsUnavailable)),
        row(
            47,
            Code::FactConflict,
            "m.size",
            resized(|query, facts| {
                for (value, producer) in [(32, "gateway"), (33, "meter")] {
                    let seen = sized(query, value, producer);
                    facts.insert_verified("m.size", seen).unwrap();
                }
            }),
        ),
    ]
}

fn unsound_observations() -> Vec<Row> {
    let size = |byte, code, change| row(byte, code, "m.size", altered(change));
    vec![
        size(39, Code::FactProducer, |seen| {
            seen.producer = "caller".into();
        }),
        size(40, Code::FactProfile, |seen| {
            seen.profile = ProfileDigest::sha256(b"another");
        }),
        size(41, Code::FactResource, |seen| {
            seen.resource_id = "org/b".into();
        }),
        row(42, Code::FactValue, "m.name", |query| {
            changed(query, NOW, "m.name", |seen| {
                seen.value = Scalar::Str("ab\n".into());
            })
        }),
        size(43, Code::FactType, |seen| seen.value = Scalar::Bool(true)),
        size(44, Code::FactUnit, |seen| seen.unit = None),
        size(45, Code::FactFuture, |seen| seen.observed_at = NOW + 1),
        size(46, Code::FactStale, |seen| seen.observed_at = NOW - 300),
        // The condition that both grants sign, judged at the root.
        size(19, Code::PredicateFailed, |seen| {
            seen.value = Scalar::Int(65);
        }),
    ]
}

const WITHOUT_USE: [&str; 5] = ["screen", "open", "observe", "commit", "release"];

#[test]
fn every_observation_refusal_is_recorded_without_a_charge_or_a_use() {
    let mut rows = unusable_answers();
    rows.extend(unsound_observations());
    let server = Server::new();
    for (byte, code, field, answer) in &rows {
        let source = |query: &FactQuery<'_>, _: &Message| answer(query);
        let found = refused(server.read(&mut server.gate(), &source));
        assert_refused(
            &server,
            &found,
            *byte,
            &profile(*code, Some(0), Some(field)),
        );
        assert_eq!(found.refusal.reason, code.as_str());
        assert_eq!(server.logged(), WITHOUT_USE, "{code:?}");
        assert!(server.free());
    }
    assert_eq!(server.receipts(), rows.len());
}

/// A failed source makes the needed fields unknown. Where the grants need none, it decides nothing.
#[test]
fn a_failed_source_neither_refuses_nor_exempts_grants_that_need_no_fact() {
    let terms = "ALLOW mail.send\nON mailbox \"org/a\"\nLIMIT 1 call";
    let server = Server::with(verify_mandate_envelopes(&grants(1, &[terms; 2])).unwrap());
    let failed = |query: &FactQuery<'_>, _: &Message| {
        assert!(query.fields.is_empty());
        Err(FactsUnavailable)
    };
    let (used, record) = permitted(server.read(&mut server.gate(), &failed));
    assert_eq!(used, Ok("hello"));
    assert_eq!(server.logged(), PERMITTED);
    assert_eq!(record.facts, ProfileFacts::new());
    assert_eq!(record.receipt.charges().len(), 2);

    // That permit was charged: it used up the only call.
    let found = refused(server.read(&mut server.gate(), &failed));
    let cause = profile(Code::CallsExhausted, Some(0), None);
    assert_refused(&server, &found, 21, &cause);
    assert_eq!(server.logged(), WITHOUT_USE);
    assert_eq!(server.receipts(), 2);
}

/// The commit judges at its own clock reading, not at that of the first transaction.
#[test]
fn a_fact_that_becomes_stale_before_the_commit_is_refused() {
    let server = Server::new();
    let slow = |query: &FactQuery<'_>, message: &Message| {
        let facts = server.facts(query, message);
        server.clock.0.set(server.clock.now_unix() + 300);
        facts
    };
    let found = refused(server.read(&mut server.gate(), &slow));
    let cause = profile(Code::FactStale, Some(0), Some("m.size"));
    assert_refused(&server, &found, 46, &cause);
    assert_eq!(found.record.receipt.timestamp(), NOW + 300);
    assert_eq!(server.logged(), WITHOUT_USE);
}

#[test]
fn an_exhausted_limit_is_refused_after_its_last_charge() {
    let server = Server::new();
    let source = |query: &FactQuery<'_>, message: &Message| server.facts(query, message);
    for _ in 0..5 {
        let (used, _) = permitted(server.read(&mut server.gate(), &source));
        assert_eq!(used, Ok("hello"));
    }
    server.logged();
    let found = refused(server.read(&mut server.gate(), &source));
    assert_refused(
        &server,
        &found,
        21,
        &profile(Code::CallsExhausted, Some(1), None),
    );
    assert_eq!(server.spent(&found.record), vec![(5, "7.5".into()); 2]);
    assert_eq!(server.logged(), WITHOUT_USE);
    assert_eq!(server.receipts(), 6);
}

/// A clock that runs `probe` at each reading, inside the transaction of the ledger.
struct Probing<'a> {
    clock: &'a Ticks,
    probe: &'a dyn Fn(),
}

impl Clock for Probing<'_> {
    fn now_unix(&self) -> i64 {
        (self.probe)();
        self.clock.now_unix()
    }
}

#[test]
fn the_view_holds_the_resource_from_before_the_observation_until_the_call_ends() {
    let server = Server::new();
    let free = RefCell::new(Vec::new());
    let probe = |at| free.borrow_mut().push((at, server.free()));
    let reading = || probe("clock");
    let clock = Probing {
        clock: &server.clock,
        probe: &reading,
    };
    let mut gate = gate(server.site.open(), clock);
    // Free at the first clock reading, held at each later step, and free after the call.
    let held = vec![
        ("clock", true),
        ("source", false),
        ("clock", false),
        ("use", false),
        ("after", true),
    ];
    let source = |query: &FactQuery<'_>, message: &Message| {
        probe("source");
        server.facts(query, message)
    };
    for result in [Ok(()), Err("disk full")] {
        let outcome = server.enforce(&mut gate, &source, |_, _| {
            probe("use");
            result
        });
        assert_eq!(permitted(outcome).0, result);
        probe("after");
        assert_eq!(free.take(), held);
    }
    server.message.lock().unwrap().size = 65;
    let found = refused(server.read(&mut gate, &source));
    probe("after");
    assert_eq!(found.refusal.code.as_u8(), 19);
    let refused = [&held[..3], &held[4..]].concat();
    assert_eq!(free.take(), refused);
}

/// A view of an immutable copy, for a store that keeps its versions.
struct Snapshot<'a> {
    copy: (i64, String),
    observe: &'a dyn Fn(&FactQuery<'_>, i64) -> Answer,
}

impl FactProvider for Snapshot<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        (self.observe)(query, self.copy.0)
    }
}

#[test]
fn a_change_beside_a_snapshot_view_alters_neither_the_decision_nor_the_data() {
    let server = Server::new();
    let current = RefCell::new((32, "first version".to_string()));
    let observe = |query: &FactQuery<'_>, size| {
        // Another writer replaces the message while the source answers.
        *current.borrow_mut() = (65, "second version".to_string());
        changed(query, NOW, "m.size", |seen| seen.value = Scalar::Int(size))
    };
    let caller = caller();
    let mut gate = server.gate();
    let mut read = || {
        gate.enforce(
            call(&server.chain, &caller, &server.operation),
            |_: &Operation| {
                Ok(Snapshot {
                    copy: current.borrow().clone(),
                    observe: &observe,
                })
            },
            |view, _| Ok::<_, ()>(view.copy.1.clone()),
        )
    };
    let (used, _) = permitted(read());
    assert_eq!(used.as_deref(), Ok("first version"));
    // The next call opens the new version and is judged on it.
    assert_eq!(refused(read()).refusal.code.as_u8(), 19);
}

/// A chain whose child covers every mailbox once.
fn once() -> Vec<VerifiedMandate> {
    let child = TERMS[1]
        .replace("\"org/a\"", "\"org/*\"")
        .replace("LIMIT 5 calls", "LIMIT 1 call");
    verify_mandate_envelopes(&grants(1, &[TERMS[0], &child])).unwrap()
}

#[test]
fn a_call_that_completes_during_the_observation_takes_the_last_charge() {
    let server = Server::with(once());
    let other = Operation {
        resource_id: "org/b".into(),
        ..operation()
    };
    let source = |query: &FactQuery<'_>, message: &Message| {
        let caller = caller();
        let mut second = gate(server.site.open(), server.clock.clone());
        let second_call = call(&server.chain, &caller, &other);
        let (outcome, counts) = support::count(&mut second, &server.clock, second_call);
        permitted(outcome).0.unwrap();
        assert_eq!(counts.used, 1);
        server.facts(query, message)
    };
    let found = refused(server.read(&mut server.gate(), &source));
    assert_refused(
        &server,
        &found,
        21,
        &profile(Code::CallsExhausted, Some(1), None),
    );
    assert_eq!(server.logged(), WITHOUT_USE);
    assert_eq!(server.spent(&found.record), vec![(1, "1.5".into()); 2]);
    assert_eq!(server.receipts(), 2);
}

#[test]
fn a_revocation_recorded_during_the_observation_refuses_the_call() {
    let server = Server::new();
    let id = server.ids()[1];
    let source = |query: &FactQuery<'_>, message: &Message| {
        server.site.revoke(1, RevocationTarget::Mandate(id));
        server.facts(query, message)
    };
    let found = refused(server.read(&mut server.gate(), &source));
    assert_eq!(found.refusal.code.as_u8(), 9);
    assert!(
        matches!(&found.refusal.cause, RefusalCause::Revoked(DenyReason::MandateRevoked { hop: 1, mandate_id, .. }) if *mandate_id == id),
        "{found:?}"
    );
    assert_eq!(server.logged(), WITHOUT_USE);
    assert_eq!(server.receipts(), 1);
}

/// The commit is one exclusive transaction. The second handle gives up after the ledger's own
/// bounded wait.
#[test]
fn a_write_from_the_clock_of_the_commit_finds_the_ledger_busy() {
    let server = Server::new();
    let second = RefCell::new(gate(server.site.open(), server.clock.clone()));
    let readings = Cell::new(0);
    let refusals = RefCell::new(Vec::new());
    let write = || {
        readings.set(readings.get() + 1);
        if readings.get() == 2 {
            let mut second = second.borrow_mut();
            let busy = second.refuse_unverified(&caller(), &server.operation);
            refusals.borrow_mut().push(busy.unwrap_err().to_string());
        }
    };
    let clock = Probing {
        clock: &server.clock,
        probe: &write,
    };
    let source = |query: &FactQuery<'_>, message: &Message| server.facts(query, message);
    let (used, _) = permitted(server.read(&mut gate(server.site.open(), clock), &source));
    assert_eq!(used, Ok("hello"));
    let refusals = refusals.into_inner();
    assert_eq!(refusals.len(), 1);
    assert!(refusals[0].contains("database is locked"), "{refusals:?}");
    assert_eq!(server.receipts(), 1);
}

const SECRET_SIZE: i64 = 7_316_255_049;
const SECRET_NAME: &str = "abel-canary-recipient";
/// A name that the signed prefix refuses.
const SECRET_STRANGER: &str = "canary-stranger-recipient";
const SECRET_VALUE: &str = "canary-value-of-the-use";
const SECRET_ERROR: &str = "canary-error-of-the-server";
const SECRET_BLINDING: [u8; 32] = *b"canary-blinding-value-32-bytes!!";

/// The bytes that must appear nowhere, each raw and in hexadecimal digits.
fn canaries() -> Vec<Vec<u8>> {
    let mut raw = vec![
        SECRET_SIZE.to_string().into_bytes(),
        SECRET_SIZE.to_be_bytes().to_vec(),
        SECRET_SIZE.to_le_bytes().to_vec(),
        SECRET_BLINDING.to_vec(),
    ];
    let texts = [SECRET_NAME, SECRET_STRANGER, SECRET_VALUE, SECRET_ERROR];
    raw.extend(texts.map(|text| text.as_bytes().to_vec()));
    // The debug form of a byte array.
    raw.push(format!("{SECRET_BLINDING:?}").into_bytes());
    let hex: Vec<_> = raw
        .iter()
        .map(|bytes| encode_lower_hex(bytes).into_bytes())
        .collect();
    raw.extend(hex);
    raw
}

#[track_caller]
fn assert_silent(name: &str, bytes: &[u8]) {
    for canary in canaries() {
        let found = bytes.windows(canary.len()).any(|part| part == canary);
        assert!(!found, "{name} holds {}", String::from_utf8_lossy(&canary));
    }
}

/// An error of the server's own store. It cannot pass the unit errors of the view.
fn store_failure() -> Result<(), String> {
    Err(SECRET_ERROR.to_string())
}

#[test]
fn no_observed_value_blinding_value_or_result_of_the_use_is_recorded_or_shown() {
    let terms = TERMS.map(|terms| terms.replace("m.size <= 64", "m.size <= 9000000000"));
    let chain =
        verify_mandate_envelopes(&grants(1, &terms.each_ref().map(String::as_str))).unwrap();
    let server = Server::with(chain);
    let caller = caller();
    let answer = |query: &FactQuery<'_>, size: i64| {
        let facts = changed(query, NOW, "m.size", |seen| seen.value = Scalar::Int(size))?;
        let name = seen(query, Scalar::Str(SECRET_NAME.into()), None, "gateway", NOW);
        let mut secret = ProfileFacts::new();
        for (field, item) in facts.iter() {
            let Supplied::Observed(seen) = item else {
                panic!("a sound observation");
            };
            let seen = if field == "m.name" { &name } else { seen };
            secret.insert_verified(field, seen.clone()).unwrap();
        }
        Ok(secret)
    };
    let sound = |query: &FactQuery<'_>, _: &Message| answer(query, SECRET_SIZE);
    let failing = |_: &FactQuery<'_>, _: &Message| {
        store_failure().map_err(|_| FactsUnavailable)?;
        Ok(ProfileFacts::new())
    };
    // The refusal is about this value.
    let refusing = |query: &FactQuery<'_>, _: &Message| {
        changed(query, NOW, "m.name", |seen| {
            seen.value = Scalar::Str(SECRET_STRANGER.into());
        })
    };
    let run = |source: &Source<'_>, opens: bool, used: Result<&'static str, &'static str>| {
        let mut call = call(&server.chain, &caller, &server.operation);
        call.blinding = EvidenceBlinding::new(SECRET_BLINDING);
        let open = |_: &Operation| {
            if !opens {
                store_failure().map_err(|_| ViewUnavailable)?;
            }
            Ok(server.open(source))
        };
        let outcome = server.gate().enforce(call, open, |_, permit| {
            assert_silent("permit", format!("{permit:?}").as_bytes());
            used
        });
        outcome.unwrap()
    };
    let mut kinds = Vec::new();
    for (name, outcome) in [
        ("permit", run(&sound, true, Ok(SECRET_VALUE))),
        ("failed use", run(&sound, true, Err(SECRET_ERROR))),
        ("failed source", run(&failing, true, Ok(SECRET_VALUE))),
        ("failed condition", run(&refusing, true, Ok(SECRET_VALUE))),
        ("unavailable", run(&sound, false, Ok(SECRET_VALUE))),
    ] {
        assert_silent(name, format!("{outcome:?}").as_bytes());
        let record = match &outcome {
            GateOutcome::Permitted { record, .. } => {
                kinds.push(0);
                record
            }
            GateOutcome::Refused(refused) => {
                kinds.push(refused.refusal.code.as_u8());
                assert_silent(name, format!("{refused:?}").as_bytes());
                assert_silent(name, refused.refusal.reason.as_bytes());
                &refused.record
            }
        };
        assert_silent(name, &record.receipt.encode());
        // The whole debug form of a record: neither an observation nor a usage total.
        let shown = format!("DecisionRecord {{ receipt: {:?}, .. }}", record.receipt);
        assert_eq!(format!("{record:?}"), shown);
    }
    assert_eq!(kinds, [0, 0, 38, 19, 1]);
    for error in [ViewUnavailable.to_string(), FactsUnavailable.to_string()] {
        assert_silent("unit error", error.as_bytes());
    }
    // Receipts, reasons and counters, as the file holds them.
    assert_silent("ledger", &std::fs::read(&server.site.path).unwrap());
}

#[test]
fn the_debug_form_of_a_permitted_outcome_tells_only_whether_the_use_succeeded() {
    /// Has no debug form of its own.
    struct Opaque;
    let server = Server::new();
    let source = |query: &FactQuery<'_>, message: &Message| server.facts(query, message);
    for (succeeds, shown) in [(true, "true"), (false, "false")] {
        let outcome = server.enforce(&mut server.gate(), &source, |_, _| {
            if succeeds {
                Ok(Opaque)
            } else {
                Err(Opaque)
            }
        });
        let outcome = outcome.unwrap();
        let text = format!("{outcome:?}");
        let GateOutcome::Permitted { record, .. } = &outcome else {
            panic!("refused: {text}");
        };
        let expected = format!("Permitted {{ use_succeeded: {shown}, record: {record:?} }}");
        assert_eq!(text, expected);
    }
}

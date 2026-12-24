//! Proofs of the HF-207 library entry points: where they read their clock, what they record and
//! what they refuse.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use handfest_anchors::{AnchorRevocationAuthenticator, Ed25519Keypair};
use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::select::{CandidateSet, SelectionError};
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_core::Verdict;
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    authorize_candidates, authorize_operation, check_fresh_authority, verify_mandate_chain,
    Authorization, Clock, FixedClock, FreshAuthorityError, OperationCall, OperationError,
    OperationRecord,
};
use tempfile::TempDir;

const NOW: i64 = 1_764_000_000;

type Chain = Vec<VerifiedMandate>;
type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;

fn pair(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn key(seed: u8) -> KeyId {
    pair(seed).key_id()
}

/// A root signed by key 1 for the actor with key 2. `name` alone tells roots apart.
fn chain(name: &str) -> Chain {
    let words = format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT 2 calls\n",
        key(1),
        key(2)
    );
    let signed = pair(1).sign_mandate(&words, "local-ed25519", NOW - 100, NOW + 100);
    verify_mandate_chain(&[signed.unwrap()]).unwrap()
}

fn set(names: &[&str]) -> CandidateSet {
    let chains = names.iter().map(|name| chain(name)).collect();
    CandidateSet::new(key(2), chains).unwrap()
}

fn request(resource: &str) -> ActionRequest {
    ActionRequest {
        actor_key: key(2),
        action: "pay.transfer".into(),
        resource_kind: "account".into(),
        resource_id: resource.into(),
    }
}

fn owned_by(seed: u8) -> TrustBinding {
    let owner = key(seed);
    let policy = format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"account","resource_pattern":"*","actions":["pay.transfer"],"owners":["{owner}"],"require":[]}}]}}"#
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    policy.bind(None).unwrap()
}

fn open(path: &Path) -> Ledger {
    SqliteLedger::open(path)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
}

/// An upgraded ledger of its own.
fn upgraded() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger.sqlite");
    drop(open(&path));
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    SqliteLedger::upgrade(&path, &authenticator).unwrap();
    (dir, path)
}

/// The inputs of one operation beside its ledger and its clock.
struct Ask<'a> {
    identity: &'a str,
    names: &'a [&'a str],
    resource: &'a str,
    trust: Option<TrustBinding>,
}

impl Ask<'_> {
    fn new(identity: &str) -> Ask<'_> {
        Ask {
            identity,
            names: &["one"],
            resource: "ops-main",
            trust: None,
        }
    }

    fn lend<T>(&self, run: impl FnOnce(OperationCall<'_>) -> T) -> T {
        run(OperationCall {
            operation: &OperationId::parse(self.identity).unwrap(),
            key: &CommitmentKey::new([0xc7; 32]),
            payload: Payload::Digest([0xe3; 32]),
            candidates: &set(self.names),
            request: &request(self.resource),
            facts: &VerifiedFacts::new(),
            extra_revocations: &RevocationSnapshot::new(),
            trust: self.trust.as_ref(),
        })
    }

    fn send(
        &self,
        ledger: &mut Ledger,
        clock: &dyn Clock,
    ) -> Result<Authorization, OperationError> {
        self.lend(|call| authorize_operation(ledger, call, clock))
    }

    fn check(
        &self,
        ledger: &mut Ledger,
        held: &OperationRecord,
        clock: &dyn Clock,
    ) -> Result<(), FreshAuthorityError> {
        let checked = self.lend(|call| check_fresh_authority(ledger, call, held, clock))?;
        assert_eq!(checked.record(), held);
        Ok(())
    }
}

/// A clock for calls that must not read one.
struct NoClock;

impl Clock for NoClock {
    fn now_unix(&self) -> i64 {
        panic!("the clock was read without a judgment")
    }
}

/// Counts its readings.
struct Counting(Cell<usize>);

impl Clock for Counting {
    fn now_unix(&self) -> i64 {
        self.0.set(self.0.get() + 1);
        NOW
    }
}

#[track_caller]
fn permitted(result: Result<Authorization, OperationError>) -> OperationRecord {
    match result {
        Ok(Authorization::Permitted(authority)) => authority.record().clone(),
        other => panic!("no permit was committed: {other:?}"),
    }
}

/// Neither entry point reads the clock before the ledger does.
#[test]
fn entry_points_leave_the_clock_to_the_ledger() {
    let (_dir, path) = upgraded();
    let mut ledger = open(&path);
    let ask = Ask::new("order-1");
    let clock = Counting(Cell::new(0));
    let held = permitted(ask.send(&mut ledger, &clock));
    assert_eq!(clock.0.get(), 1);
    ask.check(&mut ledger, &held, &clock).unwrap();
    assert_eq!(clock.0.get(), 2);

    let replay = ask.send(&mut ledger, &NoClock);
    assert!(
        matches!(&replay, Ok(Authorization::Replayed(record)) if *record == held),
        "{replay:?}"
    );
    let other = Ask {
        resource: "ops-other",
        ..Ask::new("order-1")
    };
    let conflict = other.send(&mut ledger, &NoClock);
    assert!(
        matches!(conflict, Err(OperationError::Conflict)),
        "{conflict:?}"
    );
    let conflict = other.check(&mut ledger, &held, &NoClock);
    assert!(
        matches!(
            conflict,
            Err(FreshAuthorityError::Operation(OperationError::Conflict))
        ),
        "{conflict:?}"
    );
    let unknown = Ask::new("order-2").check(&mut ledger, &held, &NoClock);
    assert!(
        matches!(unknown, Err(FreshAuthorityError::NoRecord)),
        "{unknown:?}"
    );
}

/// One and several chains, permits and denials, with and without a policy: the record is that of
/// the entry point without an identity, dated by the given clock.
#[test]
fn hf207_entry_point_gives_the_record_of_the_ledger() {
    let mut permits = 0;
    for names in [&["one"][..], &["one", "two", "three"]] {
        for trust in [None, Some(1), Some(9)] {
            for resource in ["ops-main", "other"] {
                let ask = Ask {
                    names,
                    resource,
                    trust: trust.map(owned_by),
                    ..Ask::new("order-1")
                };
                let clock = FixedClock::new(NOW + 7);
                let (_dir, path) = upgraded();
                let mut ledger = open(&path);
                let record = match ask.send(&mut ledger, &clock).unwrap() {
                    Authorization::Permitted(authority) => authority.record().clone(),
                    Authorization::Denied(record) => record,
                    other => panic!("{other:?}"),
                };
                let (_dir, path) = upgraded();
                let selection = authorize_candidates(
                    &mut open(&path),
                    &set(names),
                    &request(resource),
                    &VerifiedFacts::new(),
                    &RevocationSnapshot::new(),
                    ask.trust.as_ref(),
                    &clock,
                );
                let ruling = selection.unwrap().ruling().clone();
                assert_eq!(record.receipt(), &ruling.receipt);
                assert_eq!(record.receipt().timestamp(), NOW + 7);
                let reason = match ruling.verdict {
                    Verdict::Permit => None,
                    Verdict::Deny { reason } => Some(reason),
                };
                assert_eq!(record.reason(), reason.as_deref());
                permits += usize::from(record.is_permit());

                let actor = key(2);
                let identity = OperationId::parse("order-1").unwrap();
                let found = ledger.find_operation(&actor, &identity).unwrap();
                assert_eq!(found, Some(record));
            }
        }
    }
    assert_eq!(permits, 4);
}

/// The grant expires between the call and the check. The clock of each decides.
#[test]
fn hf207_check_judges_at_the_given_clock() {
    let (_dir, path) = upgraded();
    let mut ledger = open(&path);
    let ask = Ask::new("order-1");
    let held = permitted(ask.send(&mut ledger, &FixedClock::new(NOW)));
    ask.check(&mut ledger, &held, &FixedClock::new(NOW + 99))
        .unwrap();
    let refused = ask.check(&mut ledger, &held, &FixedClock::new(NOW + 100));
    assert!(
        matches!(refused, Err(FreshAuthorityError::Refused { .. })),
        "{refused:?}"
    );
}

/// A chain that pins a profile makes no candidate set, so no identity can be asked for with it.
#[test]
fn hf207_profiled_chain_is_refused() {
    let words = format!(
        "HANDFEST v1\nPROFILE ops.v1 {}\nFROM org \"p\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\n",
        MandateId::sha256(b"never loaded"),
        key(1),
        key(2)
    );
    let ast = handfest_core::cnl::parse_mandate(&words).unwrap();
    let mut profiled = chain("one");
    let proof = profiled.remove(0).proof;
    let profiled = vec![VerifiedMandate::legacy(ast, proof)];
    let refused = CandidateSet::new(key(2), vec![chain("one"), profiled]).unwrap_err();
    assert!(
        matches!(
            refused,
            SelectionError::UnsoundCandidate { candidate: 1, .. }
        ),
        "{refused:?}"
    );
}

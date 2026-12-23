//! Proofs of the HF-205 library entry point: its clock, its agreement with the engine and the
//! offline repetition of its choice.

use std::fs;
use std::path::{Path, PathBuf};

use handfest_anchors::{AnchorRevocationAuthenticator, Ed25519Keypair, SignedMandate};
use handfest_core::ast::{Decimal, KeyId, MandateId, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    ActionRequest, ChainStructureError, QuotaSnapshot, RevocationSnapshot, VerifiedFacts,
    VerifiedMandate,
};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::select::{select, CandidateSet, Selection, SelectionInputs};
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_core::Verdict;
use handfest_ledger::{RecordedDecision, SqliteLedger};
use handfest_pep::{
    authorize_candidates, verify_mandate_chain, verify_revocations, FixedClock, GateDecision,
    GateEngine, PepError,
};
use tempfile::TempDir;

const NOW: i64 = 1_764_000_000;
const TERMS: &str = "LIMIT 2 calls\n  AND 100.0 USD sum(resource.amount)\n";

type Chain = Vec<VerifiedMandate>;

fn pair(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn key(seed: u8) -> KeyId {
    pair(seed).key_id()
}

/// A root signed by key 1 for the actor with key 2. `name` alone tells roots apart.
fn root(name: &str) -> SignedMandate {
    let words = format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\n{TERMS}",
        key(1),
        key(2)
    );
    pair(1)
        .sign_mandate(&words, "local-ed25519", NOW - 100, NOW + 100)
        .unwrap()
}

fn chain(name: &str) -> Chain {
    verify_mandate_chain(&[root(name)]).unwrap()
}

fn id(chain: &Chain) -> MandateId {
    chain[0].ast.mandate_id()
}

fn set(names: &[&str]) -> CandidateSet {
    let chains = names.iter().map(|name| chain(name)).collect();
    CandidateSet::new(key(2), chains).unwrap()
}

fn request(actor: u8) -> ActionRequest {
    ActionRequest {
        actor_key: key(actor),
        action: "pay.transfer".into(),
        resource_kind: "account".into(),
        resource_id: "ops-main".into(),
    }
}

fn facts() -> VerifiedFacts {
    let amount = Decimal::parse("20.5").unwrap();
    VerifiedFacts::new().with("resource.amount", Scalar::Decimal(amount))
}

fn owned_by(seed: u8) -> TrustBinding {
    let owner = key(seed);
    let policy = format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"account","resource_pattern":"*","actions":["pay.transfer"],"owners":["{owner}"],"require":[]}}]}}"#
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    policy.bind(None).unwrap()
}

/// A revocation of the grant `name` by its signer.
fn revocation(name: &str) -> RevocationSnapshot {
    let grant = parse_mandate(&root(name).canonical_words).unwrap();
    let target = RevocationTarget::Mandate(grant.mandate_id());
    let ast = RevocationAst::new(grant.from().clone(), target, NOW, None).unwrap();
    let words = render_canonical_revocation(&ast);
    let signed = pair(1).sign_revocation(&words, "local-ed25519", NOW - 100, NOW + 100);
    verify_revocations(&[signed.unwrap()]).unwrap()
}

/// A ledger file that verifies its stored revocations as the commands do.
struct Site {
    _dir: TempDir,
    path: PathBuf,
}

impl Site {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ledger.sqlite");
        Self { _dir: dir, path }
    }

    fn copy(&self) -> Self {
        let copy = Self::new();
        fs::copy(&self.path, &copy.path).unwrap();
        copy
    }

    fn open(&self) -> SqliteLedger<AnchorRevocationAuthenticator> {
        SqliteLedger::open(&self.path)
            .unwrap()
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
    }

    fn authorize(
        &self,
        set: &CandidateSet,
        actor: u8,
        extra: &RevocationSnapshot,
        trust: Option<&TrustBinding>,
        now: i64,
    ) -> Selection {
        let (mut ledger, clock) = (self.open(), FixedClock::new(now));
        authorize_candidates(
            &mut ledger,
            set,
            &request(actor),
            &facts(),
            extra,
            trust,
            &clock,
        )
        .unwrap()
    }
}

/// Records and counters, after an audit that requires each to account for the other.
fn recorded(path: &Path) -> (Vec<RecordedDecision>, String) {
    let ledger = SqliteLedger::open_read_only(path).unwrap();
    let coverage = ledger.audit_full_snapshot(None, true).unwrap().coverage;
    let counters = format!("{:?} {:?}", coverage.calls, coverage.sums);
    (ledger.list_receipts().unwrap(), counters)
}

/// Each decision is repeated from the candidates and the usage that the receipts before it charge,
/// without the ledger.
#[test]
fn hf205_pure_rule_reproduces_ledger() {
    let set = set(&["one", "two", "three"]);
    let stopped = set.candidates()[0].chain()[0].ast.from().name().to_string();
    let extra = revocation(&stopped);
    let (admitting, refusing) = (owned_by(1), owned_by(2));
    let steps = [
        (Some(&admitting), NOW),
        (Some(&admitting), NOW + 1),
        (None, NOW + 2),
        (Some(&refusing), NOW + 3),
        (None, NOW + 4),
        (Some(&admitting), NOW + 5),
        (None, NOW + 100),
    ];
    let site = Site::new();
    let mut usage = QuotaSnapshot::new();
    let mut previous = None;
    let mut codes = Vec::new();
    for (at, (trust, now)) in steps.into_iter().enumerate() {
        let decided = site.authorize(&set, 2, &extra, trust, now);
        let repeated = select(
            &set,
            SelectionInputs {
                request: &request(2),
                facts: &facts(),
                usage: &usage,
                revocations: &extra,
                now,
                prev_receipt_hash: previous,
                trust,
            },
        );
        let (decisions, _) = recorded(&site.path);
        let recorded = decisions[at].receipt().as_v2().unwrap();
        let repeated = repeated.unwrap();
        assert_eq!(repeated, decided);
        assert_eq!(repeated.ruling().receipt.encode(), recorded.encode());
        let reason = match &repeated.ruling().verdict {
            Verdict::Permit => None,
            Verdict::Deny { reason } => Some(reason.as_str()),
        };
        assert_eq!(decisions[at].reason(), reason);
        assert_eq!(
            recorded.timestamp(),
            now,
            "the time is that of the given clock"
        );

        for group in recorded.charges() {
            let id = group.mandate_id();
            usage.set_calls(id, usage.calls_for(&id) + group.calls());
            for sum in group.sums() {
                let prior = usage.sum_for(&id, sum.unit(), sum.field());
                let next = prior.checked_add(&sum.amount()).unwrap();
                usage.set_sum(id, sum.unit(), sum.field(), next);
            }
        }
        previous = Some(recorded.receipt_hash());
        codes.push(match recorded.verdict() {
            VerdictV2::Permit => recorded.chain_ids().to_vec(),
            VerdictV2::Deny(code) => {
                assert_eq!(code, RefusalCode::PreGate);
                vec![]
            }
        });
    }
    // The first candidate is revoked, the second and the third have two calls each.
    let ids: Vec<_> = set
        .candidates()
        .iter()
        .map(|one| one.chain_ids().to_vec())
        .collect();
    let none = vec![];
    let expected = [&ids[1], &ids[1], &ids[2], &none, &ids[2], &none, &none];
    assert_eq!(codes.iter().collect::<Vec<_>>(), expected);
}

/// The denial of another actor's request under one candidate is the engine's, a revoked chain and
/// an expired one included.
#[test]
fn hf205_set_of_one_mismatch_equals_engine() {
    let one = set(&["one"]);
    let earlier = Site::new();
    let used = earlier.authorize(&one, 2, &RevocationSnapshot::new(), None, NOW);
    assert_eq!(used.ruling().verdict, Verdict::Permit);
    for (extra, now, reason) in [
        (
            RevocationSnapshot::new(),
            NOW,
            format!(
                "request actor_key '{}' does not match engine actor_key '{}'",
                key(3),
                key(2)
            ),
        ),
        (revocation("one"), NOW, "revoked".to_string()),
        (
            RevocationSnapshot::new(),
            NOW + 100,
            "validity window".to_string(),
        ),
    ] {
        let (site, copy) = (earlier.copy(), earlier.copy());
        let clock = FixedClock::new(now);
        let engine = GateEngine::new(chain("one"), key(2), copy.open(), clock);
        let mut engine = engine.unwrap().with_revocations(extra.clone());
        let decision = engine.authorize(&request(3), &facts()).unwrap();
        drop(engine);
        let GateDecision::Deny {
            reason: expected,
            receipt,
        } = decision
        else {
            panic!("another actor is permitted");
        };
        assert!(expected.contains(&reason), "{expected}");
        let Selection::ActorMismatch(ruling) = site.authorize(&one, 3, &extra, None, now) else {
            panic!("the request was judged");
        };
        assert_eq!(ruling.receipt, receipt);
        assert_eq!(ruling.receipt.chain_ids(), [id(&chain("one"))]);
        assert_eq!(ruling.verdict, Verdict::Deny { reason: expected });
        assert_eq!(recorded(&site.path), recorded(&copy.path));
    }
}

#[test]
fn hf205_two_roots_stay_refused() {
    let roots = verified_together(&["one", "two"]);
    let site = Site::new();
    let refused = GateEngine::new(roots.clone(), key(2), site.open(), FixedClock::new(NOW));
    assert!(matches!(
        refused.unwrap_err(),
        PepError::ChainStructure(ChainStructureError::AttenuationFailed { hop: 0, .. })
    ));
    let signed = [root("one"), root("two")];
    assert!(matches!(
        verify_mandate_chain(&signed).unwrap_err(),
        PepError::ChainStructure(ChainStructureError::AttenuationFailed { hop: 0, .. })
    ));
    let chains = roots.into_iter().map(|root| vec![root]).collect();
    let set = CandidateSet::new(key(2), chains).unwrap();
    let selection = site.authorize(&set, 2, &RevocationSnapshot::new(), None, NOW);
    assert_eq!(selection.ruling().verdict, Verdict::Permit);
}

fn verified_together(names: &[&str]) -> Chain {
    names.iter().flat_map(|name| chain(name)).collect()
}

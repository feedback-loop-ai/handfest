//! Capture of decisions by the library (HF-212). Keys, grants and policies are synthetic.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use handfest_anchors::{
    sign_revocation_with, AnchorRevocationAuthenticator, Ed25519Keypair, SignedMandate,
    SignedRevocation,
};
use handfest_core::ast::{ActorDecl, Decimal, MandateId, Scalar};
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::select::CandidateSet;
use handfest_core::trust::TrustPolicyError;
use handfest_core::{ActorKind, Verdict};
use handfest_ledger::{AtomicEvalRequest, AuditSnapshot, SqliteLedger, StoredRevocationReader};
use handfest_pep::{
    authorize_operation, load_accepted_trust, replay_ledger, verify_mandate_chain,
    verify_profiled_mandate_chain, verify_revocations, AcceptedTrust, Authorization, Capture,
    CaptureFailure, CaptureFault, CaptureSources, ChainEnvelopes, DecisionRecord, DirectoryRecords,
    EntryCause, FixedClock, GateDecision, GateEngine, OperationCall, PepError, PolicyDocument,
    RecordDirError, RecordError, RecordNames, RecordStore, RecordWriteError, RecordedInputs,
    RecordedTrust, RecordsUnreadable, Redactable, TrustConfigError, MAX_RECORD_FACTS,
};
use tempfile::TempDir;

const NOW: i64 = 5_000;
type Engine = GateEngine<FixedClock, SqliteLedger<AnchorRevocationAuthenticator>>;

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

/// A root grant and its child, by the disposable keys 1 and 2 to the actor with key 3.
fn grants(profile: &str, calls: u64) -> Vec<SignedMandate> {
    let mut link = String::new();
    let mut signed = Vec::new();
    for seed in [1, 2] {
        let text = format!(
            "HANDFEST v1\n{profile}{link}FROM org \"A\" (key: {})\nTO org \"B\" (key: {})\nDELEGATION max {} hops\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT {calls} calls\n  AND 100.0 USD sum(resource.amount)\n",
            key(seed).key_id(),
            key(seed + 1).key_id(),
            5 - seed,
        );
        link = format!("PARENT {}\n", MandateId::sha256(text.as_bytes()));
        let grant = key(seed).sign_mandate(&text, "local-ed25519", 1_000, 9_000);
        signed.push(grant.unwrap());
    }
    signed
}

fn id_of(grant: &SignedMandate) -> MandateId {
    MandateId::sha256(grant.canonical_words.as_bytes())
}

/// A revocation by key 1 from `effective`, with a proof whose window starts at `from`.
fn revocation(target: RevocationTarget, effective: i64, from: i64) -> SignedRevocation {
    let issuer = key(1);
    let by = ActorDecl::new(ActorKind::Org, "A", issuer.key_id(), BTreeMap::new()).unwrap();
    let words = RevocationAst::new(by, target, effective, None).unwrap();
    let words = render_canonical_revocation(&words);
    sign_revocation_with(&issuer, &words, "local-ed25519", from, 9_000).unwrap()
}

/// A single-tenant or multi-tenant policy under which key `owner` owns every account.
fn policy(owner: u8, tenants: &[&str]) -> String {
    let rule = |tenant: String| {
        format!(
            r#"{{{tenant}"resource_kind":"account","resource_pattern":"*","actions":["pay.transfer"],"owners":["{}"],"require":[]}}"#,
            key(owner).key_id()
        )
    };
    let rules: Vec<_> = tenants
        .iter()
        .map(|name| rule(format!(r#""tenant":"{name}","#)))
        .collect();
    let (tenancy, rules) = if rules.is_empty() {
        ("single", rule(String::new()))
    } else {
        ("multi", rules.join(","))
    };
    format!(r#"{{"schema":"handfest.trust-policy/v1","tenancy":"{tenancy}","rules":[{rules}]}}"#)
}

fn document(policy: &str, tenant: Option<&str>) -> PolicyDocument {
    PolicyDocument {
        bytes: policy.as_bytes().to_vec(),
        tenant: tenant.map(str::to_string),
    }
}

fn request(resource: &str) -> ActionRequest {
    ActionRequest {
        actor_key: key(3).key_id(),
        action: "pay.transfer".into(),
        resource_kind: "account".into(),
        resource_id: resource.into(),
    }
}

fn amount(text: &str) -> VerifiedFacts {
    let amount = Scalar::Decimal(Decimal::parse(text).unwrap());
    VerifiedFacts::new().with("resource.amount", amount)
}

/// Records in memory, with a switch that makes every write fail.
#[derive(Clone, Default)]
struct Memory(Arc<Mutex<Held>>);

#[derive(Default)]
struct Held {
    records: BTreeMap<MandateId, Vec<u8>>,
    fails: bool,
}

impl Memory {
    fn fail(&self, fail: bool) {
        self.0.lock().unwrap().fails = fail;
    }

    fn len(&self) -> usize {
        self.0.lock().unwrap().records.len()
    }

    fn record(&self, hash: MandateId) -> DecisionRecord {
        let bytes = self
            .read(&hash)
            .unwrap()
            .expect("the decision has a record");
        DecisionRecord::decode(&bytes).unwrap()
    }
}

impl RecordStore for Memory {
    fn names(&self) -> Result<RecordNames, RecordsUnreadable> {
        let records = self.0.lock().unwrap().records.keys().copied().collect();
        Ok(RecordNames {
            records,
            other_files: 0,
        })
    }

    fn read(&self, hash: &MandateId) -> Result<Option<Vec<u8>>, RecordError> {
        Ok(self.0.lock().unwrap().records.get(hash).cloned())
    }

    fn publish(&self, hash: &MandateId, bytes: &[u8]) -> Result<(), RecordWriteError> {
        let mut held = self.0.lock().unwrap();
        if held.fails {
            return Err(RecordWriteError::Taken);
        }
        held.records.insert(*hash, bytes.to_vec());
        Ok(())
    }
}

/// What one program is started with.
#[derive(Clone, Default)]
struct Setup {
    chain: Vec<SignedMandate>,
    supplied: Vec<SignedRevocation>,
    policy: Option<PolicyDocument>,
}

fn setup() -> Setup {
    Setup {
        chain: grants("", 5),
        ..Setup::default()
    }
}

type Reported = Arc<Mutex<Vec<CaptureFailure>>>;

/// A capture whose sources can differ from those of the engine, and what it reported.
fn capture(
    store: impl RecordStore + 'static,
    sources: &Setup,
) -> (Capture, ChainEnvelopes, Reported) {
    let chain = ChainEnvelopes::new(sources.chain.clone());
    let reported = Reported::default();
    let sink = Arc::clone(&reported);
    let sources = CaptureSources {
        chain: chain.clone(),
        revocations: sources.supplied.clone(),
        policy: sources.policy.clone(),
    };
    let report = Box::new(move |failure: &CaptureFailure| sink.lock().unwrap().push(*failure));
    (
        Capture::new(store, sources, report).unwrap(),
        chain,
        reported,
    )
}

fn open(ledger: &Path) -> SqliteLedger<AnchorRevocationAuthenticator> {
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    SqliteLedger::open(ledger)
        .unwrap()
        .with_revocation_authenticator(authenticator)
}

fn engine(ledger: &Path, setup: &Setup) -> Engine {
    let chain = verify_mandate_chain(&setup.chain).unwrap();
    let engine =
        GateEngine::new(chain, key(3).key_id(), open(ledger), FixedClock::new(NOW)).unwrap();
    let engine = engine.with_revocations(verify_revocations(&setup.supplied).unwrap());
    match &setup.policy {
        None => engine,
        Some(policy) => engine.with_trust_policy(policy.bind().unwrap()),
    }
}

/// The ledger of one test in a directory of its own.
struct Site {
    dir: TempDir,
    ledger: PathBuf,
}

impl Site {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let ledger = dir.path().join("ledger.sqlite");
        Self { dir, ledger }
    }

    /// Receipts, reasons, counters and entry hashes.
    fn content(&self) -> (Vec<String>, AuditSnapshot) {
        let ledger = SqliteLedger::open_read_only(&self.ledger).unwrap();
        let receipts = ledger.list_receipts().unwrap();
        let receipts = receipts
            .iter()
            .map(|receipt| format!("{receipt:?} {:?}", receipt.reason()));
        (
            receipts.collect(),
            ledger.audit_full_snapshot(None, true).unwrap(),
        )
    }

    fn files(&self) -> BTreeSet<String> {
        let entries = std::fs::read_dir(self.dir.path()).unwrap();
        entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    fn causes(&self, records: &dyn RecordStore, accepted: &AcceptedTrust) -> Vec<EntryCause> {
        let report = replay_ledger(&self.ledger, records, accepted, None);
        report.entries().iter().map(|entry| entry.cause).collect()
    }
}

fn accepted(setup: &Setup) -> AcceptedTrust {
    let binding = setup.policy.as_ref().map(|policy| policy.bind().unwrap());
    AcceptedTrust::new(binding.is_none(), binding.into_iter().collect())
}

fn receipt_of(decision: &GateDecision) -> &ReceiptV2 {
    match decision {
        GateDecision::Permit { receipt } | GateDecision::Deny { receipt, .. } => receipt,
    }
}

fn hash_of(decision: &GateDecision) -> MandateId {
    receipt_of(decision).receipt_hash()
}

fn verdict_of(decision: &GateDecision) -> VerdictV2 {
    receipt_of(decision).verdict()
}

fn failure_of(result: Result<GateDecision, PepError>) -> CaptureFailure {
    match result {
        Err(PepError::Capture(failure)) => failure,
        other => panic!("the permit was not withheld: {other:?}"),
    }
}

/// Replay reads an upgraded ledger as any other. An identified call is not captured, so it has no
/// record, and its replay adds no entry.
#[test]
fn hf207_replay_reads_an_upgraded_ledger() {
    let (site, setup, store) = (Site::new(), setup(), Memory::default());
    drop(open(&site.ledger));
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    SqliteLedger::upgrade(&site.ledger, &authenticator).unwrap();
    let decide = || {
        let (capture, _, _) = capture(store.clone(), &setup);
        let mut engine = engine(&site.ledger, &setup).with_capture(capture);
        engine.authorize_at_ruled(&request("ops-main"), &amount("1.0"), NOW)
    };
    let identified = || {
        let chain = verify_mandate_chain(&setup.chain).unwrap();
        let call = OperationCall {
            operation: &OperationId::parse("order-1").unwrap(),
            key: &CommitmentKey::new([7; 32]),
            payload: Payload::Absent,
            candidates: &CandidateSet::new(key(3).key_id(), vec![chain]).unwrap(),
            request: &request("ops-main"),
            facts: &amount("1.0"),
            extra_revocations: &RevocationSnapshot::new(),
            trust: None,
        };
        authorize_operation(&mut open(&site.ledger), call, &FixedClock::new(NOW)).unwrap()
    };
    decide().unwrap();
    assert!(matches!(identified(), Authorization::Permitted(_)));
    assert!(matches!(identified(), Authorization::Replayed(_)));
    decide().unwrap();
    assert_eq!(
        site.causes(&store, &accepted(&setup)),
        [
            EntryCause::Reproduced,
            EntryCause::NoRecord,
            EntryCause::Reproduced
        ]
    );

    let unrelated = RevocationTarget::Mandate(MandateId::sha256(b"another grant"));
    let stored = revocation(unrelated, 4_000, 1_500);
    let verified = handfest_anchors::verify_revocation(&stored).unwrap();
    let mut ledger = open(&site.ledger);
    ledger
        .record_revocation(&verified, &stored.signature_hex)
        .unwrap();
    let mut expected = RevocationSnapshot::new();
    expected.insert(verified).unwrap();
    assert_eq!(ledger.stored_revocations().unwrap(), expected);
}

#[test]
fn hf212_capture_changes_no_decision_and_records_each_one() {
    let root = id_of(&grants("", 5)[0]);
    let unrelated = RevocationTarget::Mandate(MandateId::sha256(b"another grant"));
    // One that becomes effective later applies to the chain and is recorded.
    let later = revocation(RevocationTarget::Mandate(root), 8_000, 1_500);
    let supplied = vec![revocation(unrelated, 4_000, 1_500), later.clone()];
    let base = Setup {
        supplied,
        ..setup()
    };
    let policies = [
        (None, None),
        (Some(document(&policy(1, &[]), None)), None),
        (
            Some(document(&policy(1, &["acme", "globex"]), Some("acme"))),
            None,
        ),
        (
            Some(document(&policy(9, &[]), None)),
            Some(RefusalCode::TrustPolicy),
        ),
    ];
    let requests = [
        ("ops-main", "2.5"),
        ("other", "2.5"),
        ("ops-main", "0.0"),
        ("ops-main", "99.0"),
        ("ops-main", "1.0"),
    ];
    for (policy, refusal) in policies {
        let setup = Setup {
            policy,
            ..base.clone()
        };
        let (off, on) = (Site::new(), Site::new());
        let store = Memory::default();
        let (capture, _, reported) = capture(store.clone(), &setup);
        let mut plain = engine(&off.ledger, &setup);
        let mut captured = engine(&on.ledger, &setup).with_capture(capture);
        let mut hashes = Vec::new();
        for (at, (resource, value)) in requests.into_iter().enumerate() {
            let (request, facts) = (request(resource), amount(value));
            let expected = plain.authorize_at_ruled(&request, &facts, NOW).unwrap();
            let decided = captured.authorize_at_ruled(&request, &facts, NOW).unwrap();
            assert_eq!(decided, expected);
            if at == 0 {
                let expected = refusal.map_or(VerdictV2::Permit, VerdictV2::Deny);
                assert_eq!(verdict_of(&decided.0), expected);
            }
            hashes.push(hash_of(&decided.0));
        }
        assert_eq!(on.content(), off.content());
        assert_eq!(off.files(), BTreeSet::from(["ledger.sqlite".to_string()]));
        assert!(reported.lock().unwrap().is_empty());
        assert_eq!(store.len(), requests.len());
        let record = store.record(hashes[0]);
        let revocations: Vec<_> = record
            .revocations
            .iter()
            .map(|item| item.value().unwrap())
            .collect();
        assert_eq!(revocations, [&later]);
        let causes = on.causes(&store, &accepted(&setup));
        assert_eq!(causes, vec![EntryCause::Reproduced; requests.len()]);
    }
}

#[test]
fn hf212_a_record_holds_what_the_deciding_transaction_read() {
    let site = Site::new();
    let chain = grants("", 5);
    let (root, child) = (id_of(&chain[0]), id_of(&chain[1]));
    let stored = [
        revocation(RevocationTarget::Key(key(3).key_id()), 8_000, 1_500),
        revocation(RevocationTarget::Mandate(child), 8_000, 1_500),
        revocation(
            RevocationTarget::Mandate(MandateId::sha256(b"other")),
            4_000,
            1_500,
        ),
    ];
    let mut ledger = open(&site.ledger);
    for signed in &stored {
        let verified = handfest_anchors::verify_revocation(signed).unwrap();
        ledger
            .record_revocation(&verified, &signed.signature_hex)
            .unwrap();
    }
    drop(ledger);
    let supplied = revocation(RevocationTarget::Mandate(root), 4_900, 1_500);
    let setup = Setup {
        chain: chain.clone(),
        supplied: vec![supplied.clone()],
        policy: Some(document(&policy(1, &["acme"]), Some("acme"))),
    };
    let store = Memory::default();
    let (capture, _, _) = capture(store.clone(), &setup);
    let mut engine = engine(&site.ledger, &setup).with_capture(capture);
    let request = request("ops-main");
    // The supplied revocation applies from 4900.
    let permit = engine
        .authorize_at(&request, &amount("2.5"), 4_800)
        .unwrap();
    assert!(matches!(permit, GateDecision::Permit { .. }));
    let denial = engine
        .authorize_at(&request, &amount("3.5"), 4_950)
        .unwrap();
    let revoked = VerdictV2::Deny(RefusalCode::RevokedMandate);
    assert_eq!(verdict_of(&denial), revoked);

    let first = store.record(hash_of(&permit));
    assert_eq!(
        (first.decided_at, first.previous_receipt_hash),
        (4_800, None)
    );
    assert!(first.usage.per_mandate.is_empty());
    let record = store.record(hash_of(&denial));
    assert_eq!(record.receipt_hash, hash_of(&denial));
    assert_eq!(record.decided_at, 4_950);
    assert_eq!(record.previous_receipt_hash, Some(hash_of(&permit)));
    let recorded: Vec<_> = record
        .chain
        .iter()
        .map(|item| item.value().unwrap().clone())
        .collect();
    assert_eq!(recorded, chain);
    assert_eq!(record.request, request);
    let revocations: Vec<_> = record
        .revocations
        .iter()
        .map(|item| item.value().unwrap())
        .collect();
    assert_eq!(revocations, [&stored[0], &stored[1], &supplied]);
    for id in [root, child] {
        let usage = &record.usage.per_mandate[&id];
        assert_eq!(usage.calls, 1);
        let sums: Vec<_> = usage.sums.values().map(ToString::to_string).collect();
        assert_eq!(sums, ["2.5"]);
    }
    let RecordedInputs::Grant(grant) = &record.inputs else {
        panic!("the record is a grant record")
    };
    let amount = grant.facts["resource.amount"].value();
    assert_eq!(amount, amount_of("3.5").as_ref());
    let RecordedTrust::Policy {
        policy: recorded,
        tenant,
    } = &grant.trust
    else {
        panic!("the decision was made under a policy")
    };
    assert_eq!(recorded.value(), Some(&policy(1, &["acme"])));
    assert_eq!(tenant.as_deref(), Some("acme"));
    let causes = site.causes(&store, &accepted(&setup));
    assert_eq!(causes, [EntryCause::Reproduced; 2]);
}

fn amount_of(text: &str) -> Option<Scalar> {
    amount(text).get("resource.amount").cloned()
}

#[test]
fn hf212_a_replaced_chain_is_recorded_with_its_own_envelopes() {
    let site = Site::new();
    let setup = setup();
    let store = Memory::default();
    let (capture, envelopes, _) = capture(store.clone(), &setup);
    let mut engine = engine(&site.ledger, &setup).with_capture(capture);
    let (request, facts) = (request("ops-main"), amount("1.0"));
    engine.authorize(&request, &facts).unwrap();

    let next = grants("", 4);
    let replaced = verify_mandate_chain(&next).unwrap();
    engine.replace_verified_chain(replaced).unwrap();
    let withheld = failure_of(engine.authorize(&request, &facts));
    assert_eq!(withheld.fault(), CaptureFault::InputsUnavailable);
    envelopes.replace(next.clone());
    let decision = engine.authorize(&request, &facts).unwrap();
    let record = store.record(hash_of(&decision));
    assert_eq!(record.chain[0].value(), Some(&next[0]));
    let expected = [
        EntryCause::Reproduced,
        EntryCause::NoRecord,
        EntryCause::Reproduced,
    ];
    assert_eq!(site.causes(&store, &accepted(&setup)), expected);
}

#[test]
fn hf212_a_profile_refusal_of_the_ordinary_evaluator_is_recorded() {
    let site = Site::new();
    let digest = MandateId::sha256(b"definition");
    let setup = Setup {
        chain: grants(&format!("PROFILE ops.v1 {digest}\n"), 5),
        ..setup()
    };
    let store = Memory::default();
    let (capture, _, _) = capture(store.clone(), &setup);
    let eval = AtomicEvalRequest {
        chain: &verify_profiled_mandate_chain(&setup.chain).unwrap(),
        request: &request("ops-main"),
        facts: &amount("1.0"),
        extra_revocations: &RevocationSnapshot::new(),
        now: NOW,
    };
    let ruling = capture
        .evaluate(&mut open(&site.ledger), eval, None)
        .unwrap();
    let refused = VerdictV2::Deny(RefusalCode::ProfileContextRequired);
    assert_eq!(ruling.receipt.verdict(), refused);
    assert!(matches!(ruling.verdict, Verdict::Deny { .. }));
    let causes = site.causes(&store, &accepted(&setup));
    assert_eq!(causes, [EntryCause::Reproduced]);
}

/// One permit of a program whose capture was given other sources than its engine.
fn permit_with(engine_setup: &Setup, sources: &Setup) -> Result<GateDecision, PepError> {
    let site = Site::new();
    let store = Memory::default();
    let (capture, _, _) = capture(store.clone(), sources);
    let mut engine = engine(&site.ledger, engine_setup).with_capture(capture);
    let decision = engine.authorize(&request("ops-main"), &amount("1.0"));
    assert_eq!(store.len(), usize::from(decision.is_ok()));
    let causes = site.causes(&store, &accepted(engine_setup));
    let expected = if decision.is_ok() {
        EntryCause::Reproduced
    } else {
        EntryCause::NoRecord
    };
    assert_eq!(
        causes,
        [expected],
        "the decision is in the ledger either way"
    );
    decision
}

#[track_caller]
fn assert_inputs_unavailable(engine_setup: &Setup, sources: &Setup) {
    let failure = failure_of(permit_with(engine_setup, sources));
    assert_eq!(failure.fault(), CaptureFault::InputsUnavailable);
}

#[test]
fn hf212_other_envelopes_than_the_verified_ones_are_not_recorded() {
    let setup = setup();
    assert!(permit_with(&setup, &setup).is_ok());
    let changes: [&dyn Fn(&mut SignedMandate); 7] = [
        &|signed| signed.canonical_words.push(' '),
        &|signed| signed.anchor_id.push('x'),
        &|signed| signed.assurance = "passkey".into(),
        &|signed| signed.actor_kind = "human".into(),
        &|signed| signed.signer_key = key(7).key_id().to_string(),
        &|signed| signed.valid_from += 1,
        &|signed| signed.valid_until += 1,
    ];
    for change in changes {
        let mut sources = setup.clone();
        change(&mut sources.chain[1]);
        assert_inputs_unavailable(&setup, &sources);
    }
    for chain in [setup.chain[..1].to_vec(), Vec::new(), grants("", 4)] {
        let sources = Setup {
            chain,
            ..setup.clone()
        };
        assert_inputs_unavailable(&setup, &sources);
    }
}

#[test]
fn hf212_another_policy_or_tenant_than_the_installed_one_is_not_recorded() {
    let under = |policy: Option<PolicyDocument>| Setup { policy, ..setup() };
    let (single, multi) = (policy(1, &[]), policy(1, &["acme", "globex"]));
    let choices = [
        under(None),
        under(Some(document(&single, None))),
        under(Some(document(&format!("{single}\n"), None))),
        under(Some(document(&multi, Some("acme")))),
        under(Some(document(&multi, Some("globex")))),
    ];
    for (at, installed) in choices.iter().enumerate() {
        for (other, sources) in choices.iter().enumerate() {
            if at == other {
                assert!(permit_with(installed, sources).is_ok());
            } else {
                assert_inputs_unavailable(installed, sources);
            }
        }
    }
}

#[test]
fn hf212_a_policy_that_does_not_bind_makes_no_capture() {
    let not_utf8 = PolicyDocument {
        bytes: vec![0xff],
        tenant: None,
    };
    let cases = [
        (not_utf8, TrustPolicyError::NotUtf8),
        (
            document(&policy(1, &["acme"]), None),
            TrustPolicyError::TenantRequired,
        ),
        (
            document(&policy(1, &[]), Some("acme")),
            TrustPolicyError::TenantForbidden,
        ),
        (
            document(&policy(1, &["acme"]), Some("not a name")),
            TrustPolicyError::InvalidTenant,
        ),
    ];
    for (policy, expected) in cases {
        let sources = CaptureSources {
            chain: ChainEnvelopes::new(grants("", 5)),
            revocations: Vec::new(),
            policy: Some(policy),
        };
        let refused = Capture::new(Memory::default(), sources, Box::new(|_| {}));
        assert_eq!(refused.unwrap_err(), expected);
    }
}

#[test]
fn hf212_a_supplied_revocation_is_recorded_as_the_evaluation_selected_it() {
    let root = RevocationTarget::Mandate(id_of(&grants("", 5)[0]));
    // The cutoff of the first two is 8000, whatever their windows are. The third is another one.
    let first = revocation(root.clone(), 8_000, 1_500);
    let tied = revocation(root.clone(), 8_000, 1_400);
    let earlier = revocation(RevocationTarget::Key(key(2).key_id()), 1_000, 6_000);
    let late = revocation(RevocationTarget::Key(key(2).key_id()), 1_000, 7_000);
    let supplied = |supplied: &[&SignedRevocation]| Setup {
        supplied: supplied.iter().map(|signed| (*signed).clone()).collect(),
        ..setup()
    };
    let installed = supplied(&[&first, &tied, &late, &earlier]);
    let site = Site::new();
    let store = Memory::default();
    let (capture, _, _) = capture(store.clone(), &installed);
    let mut engine = engine(&site.ledger, &installed).with_capture(capture);
    let decision = engine
        .authorize(&request("ops-main"), &amount("1.0"))
        .unwrap();
    let record = store.record(hash_of(&decision));
    let recorded: Vec<_> = record
        .revocations
        .iter()
        .map(|item| item.value().unwrap())
        .collect();
    assert_eq!(recorded, [&first, &earlier]);
    let causes = site.causes(&store, &accepted(&installed));
    assert_eq!(causes, [EntryCause::Reproduced]);

    // A held envelope of a revocation that the evaluation did not have is left out.
    assert!(permit_with(&setup(), &installed).is_ok());
    // So is one whose words no evaluation can have read.
    let mut unusable = first.clone();
    unusable.canonical_words.push(' ');
    let beside = supplied(&[&unusable, &first]);
    assert!(permit_with(&supplied(&[&first]), &beside).is_ok());
    assert_inputs_unavailable(&supplied(&[&first]), &supplied(&[&unusable]));
    assert_inputs_unavailable(&installed, &setup());
    assert_inputs_unavailable(&supplied(&[&first]), &supplied(&[&tied]));
    assert_inputs_unavailable(&supplied(&[&late]), &supplied(&[&late, &earlier]));
}

/// Only the root grant names the key of its issuer, and not as the receiving one.
#[test]
fn hf212_a_revocation_of_the_root_issuer_key_is_recorded() {
    let signed = revocation(RevocationTarget::Key(key(1).key_id()), 4_000, 1_500);
    for is_stored in [true, false] {
        let site = Site::new();
        let mut setup = setup();
        if is_stored {
            let verified = handfest_anchors::verify_revocation(&signed).unwrap();
            open(&site.ledger)
                .record_revocation(&verified, &signed.signature_hex)
                .unwrap();
        } else {
            setup.supplied = vec![signed.clone()];
        }
        let store = Memory::default();
        let (capture, _, _) = capture(store.clone(), &setup);
        let mut engine = engine(&site.ledger, &setup).with_capture(capture);
        let denial = engine
            .authorize(&request("ops-main"), &amount("1.0"))
            .unwrap();
        let revoked = VerdictV2::Deny(RefusalCode::RevokedKey);
        assert_eq!(verdict_of(&denial), revoked);
        let recorded = store.record(hash_of(&denial)).revocations;
        assert_eq!(recorded, [Redactable::Value(signed.clone())]);
        let causes = site.causes(&store, &accepted(&setup));
        assert_eq!(causes, [EntryCause::Reproduced]);
    }
}

#[test]
fn hf212_a_failed_write_withholds_a_permit_and_only_reports_a_denial() {
    let (off, on) = (Site::new(), Site::new());
    let setup = setup();
    let store = Memory::default();
    let (capture, _, reported) = capture(store.clone(), &setup);
    let mut plain = engine(&off.ledger, &setup);
    let mut captured = engine(&on.ledger, &setup).with_capture(capture);
    store.fail(true);

    let permit = plain
        .authorize(&request("ops-main"), &amount("1.0"))
        .unwrap();
    let error = captured.authorize(&request("ops-main"), &amount("1.0"));
    let failure = failure_of(error);
    assert_eq!(failure.fault(), CaptureFault::WriteFailed);
    assert_eq!(failure.receipt_hash(), hash_of(&permit));
    let message = "the decision is recorded and charged but not captured; nothing ran";
    assert_eq!(failure.message(), message);
    let line = format!(
        r#"{{"error":"capture_failed","code":"capture_write_failed","receipt_hash":"{}","message":"{message}"}}"#,
        hash_of(&permit)
    );
    assert_eq!(failure.to_json_line(), line);
    let source = std::error::Error::source(&failure).unwrap();
    assert_eq!(source.to_string(), "capture_write_failed");
    assert!(reported.lock().unwrap().is_empty());

    let denial = plain.authorize(&request("other"), &amount("1.0")).unwrap();
    let decided = captured.authorize(&request("other"), &amount("1.0"));
    assert_eq!(decided.unwrap(), denial);
    let reported = reported.lock().unwrap();
    let [report] = reported[..] else {
        panic!("one failed denial record: {reported:?}")
    };
    assert_eq!(report.receipt_hash(), hash_of(&denial));
    assert_eq!(report.message(), "the denial is recorded but not captured");
    // Receipts, charges and reasons are those of a program without capture.
    assert_eq!(on.content(), off.content());
    assert_eq!(store.len(), 0);

    store.fail(false);
    let next = captured.authorize(&request("ops-main"), &amount("1.0"));
    assert!(matches!(next, Ok(GateDecision::Permit { .. })));
}

#[test]
fn hf212_a_record_over_a_bound_withholds_a_permit_with_its_own_code() {
    let site = Site::new();
    let setup = setup();
    let store = Memory::default();
    let (capture, _, _) = capture(store.clone(), &setup);
    let mut engine = engine(&site.ledger, &setup).with_capture(capture);
    let mut facts = amount("1.0");
    for at in 1..MAX_RECORD_FACTS {
        facts.insert(format!("extra.f{at}"), Scalar::Bool(true));
    }
    assert!(engine.authorize(&request("ops-main"), &facts).is_ok());
    facts.insert("extra.last", Scalar::Bool(true));
    let failure = failure_of(engine.authorize(&request("ops-main"), &facts));
    assert_eq!(failure.fault(), CaptureFault::RecordTooLarge);
    let faults = [
        (CaptureFault::WriteFailed, "capture_write_failed", true),
        (
            CaptureFault::InputsUnavailable,
            "capture_inputs_unavailable",
            true,
        ),
        (
            CaptureFault::RecordTooLarge,
            "capture_record_too_large",
            false,
        ),
    ];
    for (fault, code, stops) in faults {
        assert_eq!((fault.code(), fault.stops_the_program()), (code, stops));
    }
    let causes = site.causes(&store, &accepted(&setup));
    assert_eq!(causes, [EntryCause::Reproduced, EntryCause::NoRecord]);
}

#[test]
fn hf212_denials_before_the_evaluation_leave_no_record() {
    let site = Site::new();
    let setup = setup();
    let store = Memory::default();
    let (capture, _, reported) = capture(store.clone(), &setup);
    let mut engine = engine(&site.ledger, &setup).with_capture(capture);
    let mut other_actor = request("ops-main");
    other_actor.actor_key = key(4).key_id();
    let denied = engine.authorize(&other_actor, &amount("1.0")).unwrap();
    assert_eq!(verdict_of(&denied), VerdictV2::Deny(RefusalCode::PreGate));
    let unmapped = "no mapping".to_string();
    engine
        .record_pre_gate_denial(&request("ops-main"), unmapped, NOW)
        .unwrap();
    assert_eq!(store.len(), 0);
    assert!(reported.lock().unwrap().is_empty());
    let causes = site.causes(&store, &accepted(&setup));
    assert_eq!(causes, [EntryCause::PreGateDenial; 2]);
}

#[test]
fn hf212_debug_forms_and_errors_of_a_capture_show_no_input() {
    let setup = Setup {
        policy: Some(document(&policy(1, &["acme"]), Some("acme"))),
        ..setup()
    };
    let sources = CaptureSources {
        chain: ChainEnvelopes::new(setup.chain.clone()),
        revocations: Vec::new(),
        policy: setup.policy.clone(),
    };
    let (capture, envelopes, _) = capture(Memory::default(), &setup);
    assert_eq!(format!("{sources:?}"), "CaptureSources { .. }");
    assert_eq!(format!("{capture:?}"), "Capture { .. }");
    assert_eq!(format!("{envelopes:?}"), "ChainEnvelopes { .. }");
    let policy = format!("{:?}", setup.policy.as_ref().unwrap());
    assert_eq!(policy, "PolicyDocument { .. }");
    let other = Setup {
        policy: None,
        ..setup.clone()
    };
    let error = permit_with(&other, &setup).unwrap_err().to_string();
    assert_eq!(
        error,
        "capture_inputs_unavailable: the decision is recorded and charged but not captured; nothing ran"
    );
}

#[test]
fn hf212_a_directory_store_serves_the_engine_and_the_replay() {
    use std::os::unix::fs::PermissionsExt;

    let site = Site::new();
    let records = site.dir.path().join("records");
    std::fs::create_dir(&records).unwrap();
    std::fs::set_permissions(&records, std::fs::Permissions::from_mode(0o700)).unwrap();
    let setup = setup();
    let store = DirectoryRecords::for_capture(&records).unwrap();
    let (capture, _, _) = capture(store, &setup);
    let mut engine = engine(&site.ledger, &setup).with_capture(capture);
    for resource in ["ops-main", "other"] {
        engine
            .authorize(&request(resource), &amount("1.0"))
            .unwrap();
    }
    let store = DirectoryRecords::for_replay(&records);
    let causes = site.causes(&store, &accepted(&setup));
    assert_eq!(causes, [EntryCause::Reproduced; 2]);
}

#[test]
fn hf212_write_and_trust_errors_name_their_cause() {
    let directory = RecordWriteError::Directory(RecordDirError::Open).to_string();
    let open = "the capture directory gives access to group or others";
    assert_eq!(directory, open);
    let taken = RecordWriteError::Taken.to_string();
    assert_eq!(taken, "the name of the record is taken");
    let full = RecordWriteError::Io(std::io::ErrorKind::StorageFull).to_string();
    assert_eq!(full, "the record cannot be written: no storage space");

    let absent = TempDir::new().unwrap().path().join("policy.json");
    let refused = load_accepted_trust(std::slice::from_ref(&absent), &[], false).unwrap_err();
    assert_eq!(refused.path(), Some(absent.as_path()));
    let source = std::error::Error::source(&refused).unwrap();
    assert!(source.is::<TrustConfigError>());
    assert_eq!(refused.to_string(), source.to_string());
    assert!(refused.to_string().contains("policy.json"), "{refused}");
}

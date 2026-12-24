//! Replay of one record against a held receipt (HF-212). Keys, grants and policies are synthetic.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use handfest_anchors::{
    sign_revocation_with, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair,
    SignedMandate, SignedRevocation,
};
use handfest_core::ast::{ActorDecl, Decimal, MandateId, Scalar, WindowLength};
use handfest_core::gate::{
    authorize_profiled_v2, authorize_v2_with_reason, ActionRequest, ProfiledDecisionV2,
    ProfiledInputs, QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
    VerifiedRevocation,
};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef,
    ProfileRegistry,
};
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::trust::{GateInputs, TenantId, TrustBinding, TrustPolicy};
use handfest_core::{ActorKind, Verdict};
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    decide_profiled, profiled_record, replay_ledger, replay_receipt, verify_mandate_chain,
    verify_profiled_mandate_chain, verify_revocations, AcceptedTrust, Capture, CaptureFault,
    CaptureSources, ChainEnvelopes, Clock, DecisionRecord, EntryCause, FactProvider, FactQuery,
    FactsUnavailable, FixedClock, GateDecision, GateEngine, GrantInputs, HostState,
    ProfiledDecisionSources, ProfiledRecordInputs, RecordError, RecordNames, RecordStore,
    RecordWriteError, RecordedInputs, RecordedItem, RecordedObservation, RecordedState,
    RecordedTrust, RecordsUnreadable, Redactable, ReplayResult, ReproducedReceipt, RunCause,
    StatedTrust,
};
use tempfile::TempDir;

const NOW: i64 = 5_000;
const LIMITS: &str = "LIMIT 5 calls\n  AND 100.0 USD sum(resource.amount)";

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

/// A root grant and its child, by the disposable keys 1 and 2 to the actor with key 3.
fn grants(profile: &str) -> Vec<SignedMandate> {
    grants_under(profile, LIMITS)
}

/// [`grants`] with these limits in both.
fn grants_under(profile: &str, limits: &str) -> Vec<SignedMandate> {
    let mut link = String::new();
    let mut signed = Vec::new();
    for seed in [1, 2] {
        let text = format!(
            "HANDFEST v1\n{profile}{link}FROM org \"A\" (key: {})\nTO org \"B\" (key: {})\nDELEGATION max {} hops\nALLOW pay.transfer\nON account \"ops-*\"\n{limits}\n",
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

/// A revocation of the root grant from 4000, with a proof whose window starts at `from`.
fn revocation(from: i64) -> SignedRevocation {
    revocation_of(RevocationTarget::Mandate(id_of(&grants("")[0])), from)
}

fn revocation_of(target: RevocationTarget, from: i64) -> SignedRevocation {
    let issuer = key(1);
    let by = ActorDecl::new(ActorKind::Org, "A", issuer.key_id(), BTreeMap::new()).unwrap();
    let words = RevocationAst::new(by, target, 4_000, None).unwrap();
    let words = render_canonical_revocation(&words);
    sign_revocation_with(&issuer, &words, "local-ed25519", from, 9_000).unwrap()
}

fn policy(owner: u8, tenants: &[&str]) -> String {
    let rule = |tenant: String| {
        format!(
            r#"{{{tenant}"resource_kind":"account","resource_pattern":"*","actions":["pay.transfer"],"owners":["{}"],"require":[]}}"#,
            key(owner).key_id()
        )
    };
    let (tenancy, rules) = if tenants.is_empty() {
        ("single", vec![rule(String::new())])
    } else {
        let rules = tenants
            .iter()
            .map(|name| rule(format!(r#""tenant":"{name}","#)));
        ("multi", rules.collect())
    };
    format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"{tenancy}","rules":[{}]}}"#,
        rules.join(",")
    )
}

fn bind(policy: &str, tenant: Option<&str>) -> TrustBinding {
    let tenant = tenant.map(|tenant| TenantId::parse(tenant).unwrap());
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    policy.bind(tenant).unwrap()
}

fn choice(policy: &str, tenant: Option<&str>) -> RecordedTrust {
    RecordedTrust::Policy {
        policy: Redactable::Value(policy.to_string()),
        tenant: tenant.map(str::to_string),
    }
}

/// Prior usage of the root grant only. The child has none, which stays visible.
fn prior_usage() -> QuotaSnapshot {
    let mut usage = QuotaSnapshot::new();
    let root = id_of(&grants("")[0]);
    usage.set_calls(root, 2);
    let amount = Decimal::parse("7.5").unwrap();
    usage.set_sum(root, "USD", "resource.amount", amount);
    usage
}

/// Decides on what `record` holds, as the deciding program does, and names the receipt in it.
fn decide(record: &mut DecisionRecord) -> ReceiptV2 {
    let signed: Vec<_> = record
        .chain
        .iter()
        .map(|item| item.value().unwrap().clone())
        .collect();
    let chain = verify_profiled_mandate_chain(&signed).unwrap();
    let revocations = record.revocations.iter();
    let revocations: Vec<_> = revocations
        .map(|item| item.value().unwrap().clone())
        .collect();
    let revocations = verify_revocations(&revocations).unwrap();
    let RecordedInputs::Grant(grant) = &record.inputs else {
        panic!("only grant records are decided here")
    };
    let facts = grant.facts.iter();
    let facts = facts.map(|(field, value)| (field.clone(), value.value().unwrap().clone()));
    let facts = VerifiedFacts(facts.collect());
    let receipt = match &grant.trust {
        RecordedTrust::Unpinned => {
            authorize_v2_with_reason(
                &chain,
                &record.request,
                &facts,
                &record.usage,
                &revocations,
                record.decided_at,
                record.previous_receipt_hash,
            )
            .1
        }
        RecordedTrust::Policy { policy, tenant } => {
            let inputs = GateInputs {
                chain: &chain,
                request: &record.request,
                facts: &facts,
                usage: &record.usage,
                revocations: &revocations,
                now: record.decided_at,
                prev_receipt_hash: record.previous_receipt_hash,
            };
            let binding = bind(policy.value().unwrap(), tenant.as_deref());
            binding.authorize(inputs).receipt
        }
    };
    record.receipt_hash = receipt.receipt_hash();
    receipt
}

/// The inputs of one permit without a trust policy.
fn permit() -> DecisionRecord {
    let amount = Scalar::Decimal(Decimal::parse("2.5").unwrap());
    let facts = [("resource.amount", amount), ("unread", Scalar::Int(1))];
    let facts = facts.map(|(field, value)| (field.to_string(), Redactable::Value(value)));
    DecisionRecord {
        receipt_hash: MandateId::sha256(b"not decided yet"),
        decided_at: NOW,
        previous_receipt_hash: Some(MandateId::sha256(b"the decision before")),
        chain: grants("").into_iter().map(Redactable::Value).collect(),
        request: ActionRequest {
            actor_key: key(3).key_id(),
            action: "pay.transfer".into(),
            resource_kind: "account".into(),
            resource_id: "ops-main".into(),
        },
        revocations: Vec::new(),
        usage: prior_usage(),
        inputs: RecordedInputs::Grant(GrantInputs {
            facts: BTreeMap::from(facts),
            trust: RecordedTrust::Unpinned,
        }),
    }
}

fn grant_of(record: &mut DecisionRecord) -> &mut GrantInputs {
    match &mut record.inputs {
        RecordedInputs::Grant(grant) => grant,
        RecordedInputs::Profiled(_) => panic!("the record is a grant record"),
    }
}

fn under(trust: RecordedTrust) -> DecisionRecord {
    let mut record = permit();
    grant_of(&mut record).trust = trust;
    record
}

fn unpinned() -> AcceptedTrust {
    AcceptedTrust::new(true, Vec::new())
}

fn replay(
    record: &DecisionRecord,
    receipt: &ReceiptV2,
    accepted: &AcceptedTrust,
) -> Result<ReproducedReceipt, EntryCause> {
    let bytes = record.encode().unwrap();
    let verifier = AnchorRegistry::default_registry();
    replay_receipt(&bytes, receipt, &verifier, accepted).map_err(|failure| failure.cause())
}

/// The cause that one change to a record gives.
fn cause(record: &DecisionRecord, change: impl FnOnce(&mut DecisionRecord)) -> EntryCause {
    let mut record = record.clone();
    let receipt = decide(&mut record);
    assert!(replay(&record, &receipt, &unpinned()).is_ok());
    change(&mut record);
    replay(&record, &receipt, &unpinned()).unwrap_err()
}

fn code(receipt: &ReceiptV2) -> Option<RefusalCode> {
    match receipt.verdict() {
        VerdictV2::Permit => None,
        VerdictV2::Deny(code) => Some(code),
    }
}

#[test]
fn hf212_permits_and_denials_are_rebuilt_byte_for_byte() {
    let mut outside = permit();
    outside.request.resource_id = "other".into();
    let mut exhausted = permit();
    exhausted.usage.set_calls(id_of(&grants("")[0]), 5);
    let mut revoked = permit();
    revoked.revocations = vec![Redactable::Value(revocation(1_500))];
    let mut late = permit();
    late.decided_at = 9_500;
    let cases = [
        (permit(), None),
        (outside, Some(RefusalCode::ResourceOutsideMandate)),
        (exhausted, Some(RefusalCode::CallQuotaExhausted)),
        (revoked, Some(RefusalCode::RevokedMandate)),
        (late, Some(RefusalCode::InvalidProof)),
    ];
    for (mut record, expected) in cases {
        let receipt = decide(&mut record);
        assert_eq!(code(&receipt), expected);
        let reproduced = replay(&record, &receipt, &unpinned()).unwrap();
        assert_eq!(reproduced.receipt_hash(), receipt.receipt_hash());
        assert_eq!(reproduced.trust(), &StatedTrust::Unpinned);
        assert!(reproduced.to_string().ends_with("no ledger was checked"));
    }
}

#[test]
fn hf212_a_refusal_of_a_profiled_chain_by_the_ordinary_evaluator_is_rebuilt() {
    let mut record = permit();
    let profile = format!("PROFILE {}\n", pinned());
    record.chain = grants(&profile)
        .into_iter()
        .map(Redactable::Value)
        .collect();
    let receipt = decide(&mut record);
    assert_eq!(code(&receipt), Some(RefusalCode::ProfileContextRequired));
    assert!(replay(&record, &receipt, &unpinned()).is_ok());
}

#[test]
fn hf212_each_change_to_a_grant_record_has_its_cause() {
    use EntryCause::{NameDiffers, PredecessorDiffers, ReceiptDiffers, SignatureInvalid};

    let record = permit();
    let root = id_of(&grants("")[0]);
    let child = id_of(&grants("")[1]);
    type Change<'a> = &'a dyn Fn(&mut DecisionRecord);
    let first = |record: &mut DecisionRecord, change: &dyn Fn(&mut SignedMandate)| {
        let mut signed = record.chain[0].value().unwrap().clone();
        change(&mut signed);
        record.chain[0] = Redactable::Value(signed);
    };
    let set_fact = |record: &mut DecisionRecord, value: Scalar| {
        let facts = &mut grant_of(record).facts;
        facts.insert("resource.amount".into(), Redactable::Value(value));
    };
    let decimal = |text: &str| Scalar::Decimal(Decimal::parse(text).unwrap());
    let cases: [(&str, EntryCause, Change<'_>); 19] = [
        ("name", NameDiffers, &|r| r.receipt_hash = root),
        ("signature", SignatureInvalid, &|r| {
            first(r, &|s| s.signature_hex = "ab".repeat(64))
        }),
        ("words", SignatureInvalid, &|r| {
            first(r, &|s| s.canonical_words.push(' '))
        }),
        ("window", SignatureInvalid, &|r| {
            first(r, &|s| s.valid_until += 1)
        }),
        ("a hop less", ReceiptDiffers, &|r| r.chain.truncate(1)),
        ("actor", ReceiptDiffers, &|r| {
            r.request.actor_key = key(4).key_id()
        }),
        ("action", ReceiptDiffers, &|r| {
            r.request.action = "pay.refund".into()
        }),
        ("kind", ReceiptDiffers, &|r| {
            r.request.resource_kind = "vault".into()
        }),
        ("resource", ReceiptDiffers, &|r| {
            r.request.resource_id = "ops-2".into()
        }),
        ("time", ReceiptDiffers, &|r| r.decided_at += 1),
        ("time without a date", ReceiptDiffers, &|r| {
            r.decided_at = i64::MAX
        }),
        ("fact absent", ReceiptDiffers, &|r| {
            grant_of(r).facts.clear()
        }),
        ("fact type", ReceiptDiffers, &|r| {
            set_fact(r, Scalar::Str("2.5".into()))
        }),
        ("fact value", ReceiptDiffers, &|r| {
            set_fact(r, decimal("2.51"))
        }),
        ("no predecessor", PredecessorDiffers, &|r| {
            r.previous_receipt_hash = None
        }),
        ("predecessor", PredecessorDiffers, &|r| {
            r.previous_receipt_hash = Some(root)
        }),
        ("calls", ReceiptDiffers, &|r| r.usage.set_calls(root, 3)),
        ("zero for no sum", ReceiptDiffers, &|r| {
            r.usage
                .set_sum(child, "USD", "resource.amount", Decimal::ZERO);
        }),
        ("revocation", ReceiptDiffers, &|r| {
            r.revocations.push(Redactable::Value(revocation(1_500)))
        }),
    ];
    for (name, expected, change) in cases {
        assert_eq!(cause(&record, change), expected, "{name}");
    }

    let mut revoked = permit();
    revoked.revocations = vec![Redactable::Value(revocation(1_500))];
    assert_eq!(cause(&revoked, |r| r.revocations.clear()), ReceiptDiffers);
    let forged = |r: &mut DecisionRecord| {
        let mut signed = revocation(1_500);
        signed.signature_hex = "ab".repeat(64);
        r.revocations = vec![Redactable::Value(signed)];
    };
    assert_eq!(cause(&revoked, forged), SignatureInvalid);
}

#[test]
fn hf212_a_record_that_cannot_be_judged_has_its_cause() {
    let mut record = permit();
    let receipt = decide(&mut record);
    record.chain[0] = Redactable::Redacted;
    // A removed input comes before every comparison.
    record.receipt_hash = MandateId::sha256(b"another receipt");
    let redacted = replay(&record, &receipt, &unpinned());
    assert_eq!(redacted, Err(EntryCause::RedactedInput));

    let verifier = AnchorRegistry::default_registry();
    for (bytes, expected) in [
        (&b"{}"[..], RecordError::Unreadable),
        (
            br#"{"schema":"handfest.decision-record/v2"}"#,
            RecordError::UnsupportedVersion,
        ),
    ] {
        let failure = replay_receipt(bytes, &receipt, &verifier, &unpinned()).unwrap_err();
        assert_eq!(failure.cause(), EntryCause::Record(expected));
        assert_eq!(failure.to_string(), expected.code());
    }
}

#[test]
fn hf212_two_proofs_of_one_revocation_keep_their_order() {
    let mut record = permit();
    let proofs = [revocation(1_500), revocation(1_400)];
    record.revocations = proofs.into_iter().map(Redactable::Value).collect();
    let reversed = cause(&record, |record| record.revocations.reverse());
    assert_eq!(reversed, EntryCause::ReceiptDiffers);
}

#[test]
fn hf212_only_a_trust_choice_that_the_caller_accepts_reproduces() {
    let (single, multi) = (policy(1, &[]), policy(1, &["acme", "globex"]));
    let choices = [
        (RecordedTrust::Unpinned, unpinned()),
        (
            choice(&single, None),
            AcceptedTrust::new(false, vec![bind(&single, None)]),
        ),
        (
            choice(&multi, Some("acme")),
            AcceptedTrust::new(false, vec![bind(&multi, Some("acme"))]),
        ),
        (
            choice(&multi, Some("globex")),
            AcceptedTrust::new(false, vec![bind(&multi, Some("globex"))]),
        ),
    ];
    for (stated, _) in &choices {
        let mut record = under(stated.clone());
        let receipt = decide(&mut record);
        assert_eq!(code(&receipt), None);
        for (accepted_choice, accepted) in &choices {
            let replayed = replay(&record, &receipt, accepted);
            if stated == accepted_choice {
                assert!(replayed.is_ok());
            } else {
                assert_eq!(replayed, Err(EntryCause::TrustNotAccepted));
            }
        }
        // A permit moved to another accepted choice that admits it has the same receipt.
        for (other, accepted) in &choices {
            grant_of(&mut record).trust = other.clone();
            assert!(replay(&record, &receipt, accepted).is_ok());
        }
    }
}

#[test]
fn hf212_a_choice_that_does_not_bind_is_not_accepted() {
    let (single, multi) = (policy(1, &[]), policy(1, &["acme"]));
    let accepted = vec![bind(&single, None), bind(&multi, Some("acme"))];
    let accepted = AcceptedTrust::new(true, accepted);
    let mut record = under(choice(&single, None));
    let receipt = decide(&mut record);
    let refused = [
        choice("{}", None),
        choice(&format!("{single}\n"), None),
        choice(&single, Some("acme")),
        choice(&multi, None),
        choice(&multi, Some("not a tenant")),
        choice(&multi, Some("globex")),
    ];
    for trust in refused {
        grant_of(&mut record).trust = trust;
        let replayed = replay(&record, &receipt, &accepted);
        assert_eq!(replayed, Err(EntryCause::TrustNotAccepted));
    }
}

#[test]
fn hf212_the_library_does_not_tell_which_accepted_policy_refused() {
    let (first, second) = (policy(8, &[]), policy(9, &["acme"]));
    let bindings = vec![bind(&first, None), bind(&second, Some("acme"))];
    let accepted = AcceptedTrust::new(true, bindings);
    let mut record = under(choice(&first, None));
    let receipt = decide(&mut record);
    assert_eq!(code(&receipt), Some(RefusalCode::TrustPolicy));
    let reproduced = replay(&record, &receipt, &accepted).unwrap();
    let id = |policy: &str| {
        TrustPolicy::from_json_bytes(policy.as_bytes())
            .unwrap()
            .id()
    };
    let stated = |policy: &str, tenant: Option<&str>| StatedTrust::Policy {
        policy: id(policy),
        tenant: tenant.map(|tenant| TenantId::parse(tenant).unwrap()),
    };
    assert_eq!(reproduced.trust(), &stated(&first, None));

    grant_of(&mut record).trust = choice(&second, Some("acme"));
    let reproduced = replay(&record, &receipt, &accepted).unwrap();
    assert_eq!(reproduced.trust(), &stated(&second, Some("acme")));
    grant_of(&mut record).trust = RecordedTrust::Unpinned;
    let admitted = replay(&record, &receipt, &accepted);
    assert_eq!(admitted, Err(EntryCause::ReceiptDiffers));
}

/// A verifier that accepts every envelope and vouches for a longer window than was signed.
struct Careless;

impl AnchorVerifier for Careless {
    fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        let mut verified = AnchorRegistry::default_registry().verify(signed)?;
        verified.proof.valid_until += 1;
        Ok(verified)
    }

    fn verify_revocation(
        &self,
        signed: &SignedRevocation,
    ) -> Result<VerifiedRevocation, AnchorError> {
        AnchorRegistry::default_registry().verify_revocation(signed)
    }
}

#[test]
fn hf212_what_a_verifier_returns_is_checked_against_the_envelope() {
    let mut record = permit();
    let receipt = decide(&mut record);
    let bytes = record.encode().unwrap();
    let failure = replay_receipt(&bytes, &receipt, &Careless, &unpinned()).unwrap_err();
    assert_eq!(failure.cause(), EntryCause::SignatureInvalid);
}

/// A verifier that accepts a revocation whose window is empty.
struct AcceptsEmptyWindow;

impl AnchorVerifier for AcceptsEmptyWindow {
    fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        AnchorRegistry::default_registry().verify(signed)
    }

    fn verify_revocation(
        &self,
        signed: &SignedRevocation,
    ) -> Result<VerifiedRevocation, AnchorError> {
        let mut as_signed = signed.clone();
        as_signed.valid_until = 9_000;
        let mut verified = AnchorRegistry::default_registry().verify_revocation(&as_signed)?;
        verified.proof.valid_until = signed.valid_until;
        Ok(verified)
    }
}

#[test]
fn hf212_a_revocation_that_is_not_admitted_is_invalid() {
    let mut record = permit();
    let receipt = decide(&mut record);
    let mut empty = revocation(4_500);
    empty.valid_until = empty.valid_from;
    record.revocations = vec![Redactable::Value(empty)];
    let bytes = record.encode().unwrap();
    let failure = replay_receipt(&bytes, &receipt, &AcceptsEmptyWindow, &unpinned()).unwrap_err();
    assert_eq!(failure.cause(), EntryCause::SignatureInvalid);
}

// Profile-aware decisions, which no shipped program makes.

const DEFINITION: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "ops.v1",
  "actions": { "pay.transfer": { "meaning": "Send money", "resource_kinds": ["account"] } },
  "resources": { "account": { "meaning": "One account", "id_scope": "ops-*" } },
  "facts": {
    "resource.amount": { "meaning": "Amount", "type": "decimal", "unit": "USD", "producers": ["bank", "desk"] }
  }
}
"#;

fn pinned() -> ProfileRef {
    let digest = ProfileDigest::sha256(DEFINITION.as_bytes());
    ProfileRef::new("ops.v1", digest).unwrap()
}

/// The clock and the source of one embedding call. Each counts its use.
struct Host {
    reads: Cell<usize>,
    producers: Vec<&'static str>,
}

impl Clock for Host {
    fn now_unix(&self) -> i64 {
        self.reads.set(self.reads.get() + 1);
        NOW
    }
}

struct Source<'a>(&'a Host);

impl FactProvider for Source<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        self.0.reads.set(self.0.reads.get() + 1);
        let mut facts = ProfileFacts::new();
        for (at, producer) in (0..).zip(&self.0.producers) {
            let observation = ProfileObservation {
                value: Scalar::Decimal(Decimal::new(25 + at, 1).unwrap()),
                unit: Some("USD".into()),
                producer: (*producer).to_string(),
                resource_kind: query.request.resource_kind.clone(),
                resource_id: query.request.resource_id.clone(),
                observed_at: NOW,
                max_age_seconds: 60,
                profile: query.profile.digest(),
            };
            facts
                .insert_verified("resource.amount", observation)
                .unwrap();
        }
        Ok(facts)
    }
}

/// One decision of the embedding call and its record, made with `blinding` and recorded with
/// `kept`.
fn embed(
    producers: Vec<&'static str>,
    blinding: [u8; 32],
    kept: [u8; 32],
) -> (ProfiledDecisionV2, Result<Vec<u8>, CaptureFault>) {
    embed_after(2, producers, blinding, kept)
}

/// [`embed`] with this number of earlier calls under the child grant.
fn embed_after(
    calls: u64,
    producers: Vec<&'static str>,
    blinding: [u8; 32],
    kept: [u8; 32],
) -> (ProfiledDecisionV2, Result<Vec<u8>, CaptureFault>) {
    let signed = grants(&format!("PROFILE {}\n", pinned()));
    let chain = verify_profiled_mandate_chain(&signed).unwrap();
    let registry = ProfileRegistry::build(&[(pinned(), DEFINITION.as_bytes())]).unwrap();
    let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
    let request = permit().request;
    // Usage of a mandate that is not in the chain, which the record leaves out.
    let mut usage = QuotaSnapshot::new();
    if calls > 0 {
        usage.set_calls(id_of(&signed[1]), calls);
    }
    let used = usage.clone();
    usage.set_calls(MandateId::sha256(b"another grant"), 3);
    let revocations = RevocationSnapshot::new();
    let host = Host {
        reads: Cell::new(0),
        producers,
    };
    let state = HostState {
        usage: &usage,
        revocations: &revocations,
        prev_receipt_hash: None,
        blinding: EvidenceBlinding::new(blinding),
    };
    let made = decide_profiled(&resolved, &request, &mut Source(&host), &host, state);
    let reads = host.reads.get();
    assert!(reads > 0);
    let inputs = ProfiledInputs {
        request: &request,
        facts: &made.facts,
        usage: &usage,
        revocations: &revocations,
        prev_receipt_hash: None,
        blinding: EvidenceBlinding::new(blinding),
        now: made.decision.receipt.timestamp(),
    };
    let sources = ProfiledDecisionSources {
        mandates: &signed,
        revocations: &[],
        definition: DEFINITION.as_bytes(),
        blinding: kept,
        inputs: &inputs,
        receipt: &made.decision.receipt,
    };
    let bytes = profiled_record(&sources, &AnchorRegistry::default_registry());
    assert_eq!(host.reads.get(), reads, "a record needs no clock or source");
    if let Ok(bytes) = &bytes {
        assert_eq!(DecisionRecord::decode(bytes).unwrap().usage, used);
    }
    (made.decision, bytes)
}

const BLINDING: [u8; 32] = [0x5c; 32];

#[test]
fn hf212_profiled_decisions_are_reproduced_from_their_records() {
    let cases = [
        (vec!["bank"], None),
        (vec!["bank", "desk"], Some(RefusalCode::ProfileFactConflict)),
        (vec![], Some(RefusalCode::ProfileFactMissing)),
    ];
    for (producers, expected) in cases {
        let (decision, bytes) = embed(producers, BLINDING, BLINDING);
        let (receipt, bytes) = (decision.receipt, bytes.unwrap());
        assert_eq!(code(&receipt), expected);
        let verifier = AnchorRegistry::default_registry();
        let reproduced = replay_receipt(&bytes, &receipt, &verifier, &unpinned()).unwrap();
        assert_eq!(reproduced.receipt_hash(), receipt.receipt_hash());
        assert_eq!(reproduced.trust(), &StatedTrust::Unpinned);
        assert!(reproduced.to_string().ends_with("no ledger was checked"));

        let pinned_only = AcceptedTrust::new(false, vec![bind(&policy(1, &[]), None)]);
        let refused = replay_receipt(&bytes, &receipt, &verifier, &pinned_only).unwrap_err();
        assert_eq!(refused.cause(), EntryCause::TrustNotAccepted);
    }
}

#[test]
fn hf212_each_change_to_a_profiled_record_has_its_cause() {
    let (decision, bytes) = embed(vec!["bank"], BLINDING, BLINDING);
    let record = DecisionRecord::decode(&bytes.unwrap()).unwrap();
    let changed = |change: &dyn Fn(&mut ProfiledRecordInputs)| {
        let mut record = record.clone();
        let RecordedInputs::Profiled(inputs) = &mut record.inputs else {
            panic!("the record is profiled")
        };
        change(inputs);
        replay(&record, &decision.receipt, &unpinned())
    };
    let observed = |inputs: &mut ProfiledRecordInputs,
                    change: &dyn Fn(&mut RecordedObservation)| {
        let RecordedState::Observed(seen) = &mut inputs.items[0].state else {
            panic!("the item was observed")
        };
        change(seen);
    };
    assert!(changed(&|_| {}).is_ok());
    let receipt_differs = Err(EntryCause::ReceiptDiffers);
    let two = Redactable::Value(Scalar::Decimal(Decimal::parse("2.6").unwrap()));
    assert_eq!(changed(&|i| i.items.clear()), receipt_differs);
    assert_eq!(
        changed(&|i| i.items.push(i.items[0].clone())),
        receipt_differs
    );
    assert_eq!(
        changed(&|i| i.items[0].state = RecordedState::Unknown),
        receipt_differs
    );
    assert_eq!(
        changed(&|i| i.items[0].state = RecordedState::Unverified),
        receipt_differs
    );
    assert_eq!(
        changed(&|i| observed(i, &|seen| seen.value = two.clone())),
        receipt_differs
    );
    assert_eq!(
        changed(&|i| observed(i, &|seen| seen.producer = "desk".into())),
        receipt_differs
    );
    assert_eq!(
        changed(&|i| observed(i, &|seen| seen.observed_at -= 1)),
        receipt_differs
    );
    assert_eq!(
        changed(&|i| i.blinding = Redactable::Value([0x5d; 32])),
        receipt_differs
    );
    let other = Redactable::Value(DEFINITION.replace("Amount", "Sum"));
    let unresolved = Err(EntryCause::ProfileUnresolved);
    assert_eq!(changed(&|i| i.definition = other.clone()), unresolved);

    let mut unprofiled = record.clone();
    unprofiled.chain = permit().chain;
    let replayed = replay(&unprofiled, &decision.receipt, &unpinned());
    assert_eq!(replayed, unresolved);
}

#[test]
fn hf212_no_record_is_returned_that_does_not_rebuild_its_receipt() {
    let (_, bytes) = embed(vec!["bank"], BLINDING, [0x5d; 32]);
    assert_eq!(bytes, Err(CaptureFault::InputsUnavailable));
}

/// One profile-aware decision over `facts` and `revocations`, and its record from the envelopes in
/// `held`.
fn decide_directly(
    facts: &ProfileFacts,
    revocations: &[SignedRevocation],
    held: &[SignedRevocation],
) -> (ReceiptV2, Result<Vec<u8>, CaptureFault>) {
    decide_under(LIMITS, &QuotaSnapshot::new(), facts, revocations, held)
}

/// [`decide_directly`] under these limits and this usage.
fn decide_under(
    limits: &str,
    usage: &QuotaSnapshot,
    facts: &ProfileFacts,
    revocations: &[SignedRevocation],
    held: &[SignedRevocation],
) -> (ReceiptV2, Result<Vec<u8>, CaptureFault>) {
    let signed = grants_under(&format!("PROFILE {}\n", pinned()), limits);
    let chain = verify_profiled_mandate_chain(&signed).unwrap();
    let registry = ProfileRegistry::build(&[(pinned(), DEFINITION.as_bytes())]).unwrap();
    let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
    let inputs = ProfiledInputs {
        request: &permit().request,
        facts,
        usage,
        revocations: &verify_revocations(revocations).unwrap(),
        prev_receipt_hash: None,
        blinding: EvidenceBlinding::new(BLINDING),
        now: NOW,
    };
    let receipt = authorize_profiled_v2(&resolved, &inputs).receipt;
    let sources = ProfiledDecisionSources {
        mandates: &signed,
        revocations: held,
        definition: DEFINITION.as_bytes(),
        blinding: BLINDING,
        inputs: &inputs,
        receipt: &receipt,
    };
    assert_eq!(format!("{sources:?}"), "ProfiledDecisionSources { .. }");
    let bytes = profiled_record(&sources, &AnchorRegistry::default_registry());
    (receipt, bytes)
}

#[test]
fn hf212_items_without_an_observation_are_recorded_as_they_were_supplied() {
    let field = "resource.amount";
    let mut unverified = ProfileFacts::new();
    unverified.insert_unverified(field).unwrap();
    let mut unknown = ProfileFacts::new();
    unknown.insert_unknown(field).unwrap();
    let (unverified_code, unknown_code) = (
        RefusalCode::ProfileFactUnverified,
        RefusalCode::ProfileFactUnknown,
    );
    for (facts, state, refusal) in [
        (unverified, RecordedState::Unverified, unverified_code),
        (unknown, RecordedState::Unknown, unknown_code),
    ] {
        let (receipt, bytes) = decide_directly(&facts, &[], &[]);
        assert_eq!(code(&receipt), Some(refusal));
        let record = DecisionRecord::decode(&bytes.unwrap()).unwrap();
        let RecordedInputs::Profiled(inputs) = &record.inputs else {
            panic!("the record is profiled")
        };
        let field = field.to_string();
        assert_eq!(inputs.items, [RecordedItem { field, state }]);
        assert!(replay(&record, &receipt, &unpinned()).is_ok());
    }
}

/// Usage of the periods of other grants is left out, as their counters are.
#[test]
fn hf206_a_profiled_record_holds_the_usage_of_its_periods() {
    let limits = "LIMIT 2 calls in any 1 hour";
    let signed = grants_under(&format!("PROFILE {}\n", pinned()), limits);
    let hour = WindowLength::from_seconds(3_600).unwrap();
    for (calls, expected) in [(1, None), (2, Some(RefusalCode::CallQuotaExhausted))] {
        let mut used = QuotaSnapshot::new();
        for grant in &signed {
            used.set_window_calls(id_of(grant), hour, calls);
        }
        let mut supplied = used.clone();
        supplied.set_window_calls(MandateId::sha256(b"another grant"), hour, 1);
        let (receipt, bytes) = decide_under(limits, &supplied, &ProfileFacts::new(), &[], &[]);
        assert_eq!(code(&receipt), expected);
        let mut record = DecisionRecord::decode(&bytes.unwrap()).unwrap();
        assert_eq!(record.usage, used);
        assert!(replay(&record, &receipt, &unpinned()).is_ok());
        record.usage.windows.clear();
        assert_eq!(
            replay(&record, &receipt, &unpinned()).unwrap_err(),
            EntryCause::ReceiptDiffers
        );
    }
}

/// The host kept a second answer although it was told of the duplicate, and the decision refused it.
#[test]
fn hf212_a_decision_on_a_duplicate_is_reproduced() {
    let mut facts = ProfileFacts::new();
    facts.insert_unknown("resource.amount").unwrap();
    facts.insert_unknown("resource.amount").unwrap_err();
    let (receipt, bytes) = decide_directly(&facts, &[], &[]);
    assert_eq!(
        code(&receipt),
        Some(RefusalCode::ProfileDuplicateObservation)
    );
    let record = DecisionRecord::decode(&bytes.unwrap()).unwrap();
    assert!(replay(&record, &receipt, &unpinned()).is_ok());
}

#[test]
fn hf212_a_profiled_record_holds_the_revocations_that_can_apply() {
    let none = ProfileFacts::new();
    let root = id_of(&grants(&format!("PROFILE {}\n", pinned()))[0]);
    let of_grant = revocation_of(RevocationTarget::Mandate(root), 1_500);
    let of_key = revocation_of(RevocationTarget::Key(key(1).key_id()), 1_500);
    let unrelated = revocation(1_500);
    for (applies, refusal) in [
        (&of_grant, RefusalCode::RevokedMandate),
        (&of_key, RefusalCode::RevokedKey),
    ] {
        let supplied = [unrelated.clone(), applies.clone()];
        let (receipt, bytes) = decide_directly(&none, &supplied, &supplied);
        assert_eq!(code(&receipt), Some(refusal));
        let record = DecisionRecord::decode(&bytes.unwrap()).unwrap();
        assert_eq!(record.revocations, [Redactable::Value(applies.clone())]);
        assert!(replay(&record, &receipt, &unpinned()).is_ok());
    }

    // Neither without the envelope that applied nor with another proof of the same revocation.
    let supplied = [of_grant];
    let other_proof = revocation_of(RevocationTarget::Mandate(root), 1_400);
    for held in [vec![], vec![other_proof]] {
        let (_, bytes) = decide_directly(&none, &supplied, &held);
        assert_eq!(bytes, Err(CaptureFault::InputsUnavailable));
    }
}

/// The definition of the root is there, but the chain does not resolve under it.
#[test]
fn hf212_a_chain_with_two_profiles_is_unresolved() {
    let (decision, bytes) = embed(vec!["bank"], BLINDING, BLINDING);
    let mut record = DecisionRecord::decode(&bytes.unwrap()).unwrap();
    let root = id_of(record.chain[0].value().unwrap()).to_string();
    let pin = format!("PROFILE {}\n", pinned());
    let other = format!("PROFILE ops.v1 {}\n", MandateId::sha256(b"definition"));
    for (profile, resolves) in [(pin.as_str(), true), ("", false), (&other, false)] {
        let [parent, child] = &grants(profile)[..] else {
            panic!("a chain has two grants")
        };
        let words = child
            .canonical_words
            .replace(&id_of(parent).to_string(), &root);
        let child = key(2).sign_mandate(&words, "local-ed25519", 1_000, 9_000);
        record.chain[1] = Redactable::Value(child.unwrap());
        let replayed = replay(&record, &decision.receipt, &unpinned());
        if resolves {
            assert!(replayed.is_ok());
        } else {
            assert_eq!(replayed, Err(EntryCause::ProfileUnresolved));
        }
    }
}

type Remove<'a> = &'a dyn Fn(&mut ProfiledRecordInputs);

#[test]
fn hf212_each_removed_input_of_a_profiled_record_is_insufficient() {
    let (decision, bytes) = embed(vec!["bank"], BLINDING, BLINDING);
    let bytes = bytes.unwrap();
    let removals: [Remove<'_>; 3] = [
        &|inputs| inputs.definition = Redactable::Redacted,
        &|inputs| inputs.blinding = Redactable::Redacted,
        &|inputs| {
            let RecordedState::Observed(seen) = &mut inputs.items[0].state else {
                panic!("the item was observed")
            };
            seen.value = Redactable::Redacted;
        },
    ];
    for remove in removals {
        for also_changed in [false, true] {
            let mut record = DecisionRecord::decode(&bytes).unwrap();
            let RecordedInputs::Profiled(inputs) = &mut record.inputs else {
                panic!("the record is profiled")
            };
            remove(inputs);
            if also_changed {
                record.decided_at += 1;
                record.receipt_hash = MandateId::sha256(b"another name");
            }
            let replayed = replay(&record, &decision.receipt, &unpinned());
            assert_eq!(replayed, Err(EntryCause::RedactedInput));
        }
    }
    let record = DecisionRecord::decode(&bytes).unwrap();
    assert!(replay(&record, &decision.receipt, &unpinned()).is_ok());
}

#[test]
fn hf212_an_unresolved_profile_is_named_between_trust_and_predecessor() {
    let (decision, bytes) = embed(vec!["bank"], BLINDING, BLINDING);
    let mut record = DecisionRecord::decode(&bytes.unwrap()).unwrap();
    record.previous_receipt_hash = Some(MandateId::sha256(b"another decision"));
    let judged = |record: &_, accepted: &_| replay(record, &decision.receipt, accepted);
    assert_eq!(
        judged(&record, &unpinned()),
        Err(EntryCause::PredecessorDiffers)
    );
    let RecordedInputs::Profiled(inputs) = &mut record.inputs else {
        panic!("the record is profiled")
    };
    inputs.definition = Redactable::Value(DEFINITION.replace("Amount", "Sum"));
    assert_eq!(
        judged(&record, &unpinned()),
        Err(EntryCause::ProfileUnresolved)
    );
    let pinned_only = AcceptedTrust::new(false, vec![bind(&policy(1, &[]), None)]);
    assert_eq!(
        judged(&record, &pinned_only),
        Err(EntryCause::TrustNotAccepted)
    );
}

/// Puts `decision` into a new ledger at `path` as its only entry, as a host's own backend would.
/// No shipped program records a profile-aware decision.
fn insert_only_entry(path: &Path, decision: &ProfiledDecisionV2) {
    let Verdict::Deny { reason } = &decision.verdict else {
        panic!("a denial charges nothing")
    };
    drop(SqliteLedger::open(path).unwrap());
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let script = r#"import hashlib, sqlite3, sys
_, path, frame, receipt, reason = sys.argv
c = sqlite3.connect(path)
link = c.execute("SELECT boundary_hash FROM coverage_boundary").fetchone()[0].split(":")[1]
text = len(reason.encode()).to_bytes(8, "big") + reason.encode()
seal = hashlib.sha256(b"HANDFEST-LEDGER-ENTRY-v1\0" + bytes.fromhex(link + receipt) + b"\1" + text)
c.execute("INSERT INTO receipts_v2 VALUES (1, ?, ?, ?)", (bytes.fromhex(frame), reason, "sha256:" + seal.hexdigest()))
c.commit()"#;
    let receipt = &decision.receipt;
    let output = Command::new("python3")
        .args(["-I", "-c", script])
        .arg(path)
        .args([
            hex(&receipt.encode()),
            hex(receipt.receipt_hash().as_bytes()),
        ])
        .arg(reason)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn hf212_a_profiled_entry_needs_the_record_of_its_host() {
    let dir = TempDir::new().unwrap();
    let ledger = dir.path().join("ledger.sqlite");
    let (decision, bytes) = embed_after(0, vec!["bank", "desk"], BLINDING, BLINDING);
    let refusal = code(&decision.receipt).unwrap();
    assert!((31..=47).contains(&refusal.as_u8()), "{refusal:?}");
    insert_only_entry(&ledger, &decision);
    let store = Listed::default();
    let causes = || {
        let report = replay_ledger(&ledger, &store, &unpinned(), None);
        assert_eq!(report.cause(), None);
        let causes: Vec<_> = report.entries().iter().map(|entry| entry.cause).collect();
        (causes, report.result())
    };
    let without = (vec![EntryCause::NoProfiledRecord], ReplayResult::Incomplete);
    assert_eq!(causes(), without);
    let hash = decision.receipt.receipt_hash();
    store.records.lock().unwrap().insert(hash, bytes.unwrap());
    let with = (vec![EntryCause::Reproduced], ReplayResult::Reproduced);
    assert_eq!(causes(), with);
}

type Records = Arc<Mutex<BTreeMap<MandateId, Vec<u8>>>>;

/// Records in memory. One decision is made at each point that `on` names.
#[derive(Default)]
struct Listed {
    records: Records,
    ledger: PathBuf,
    on: Vec<Point>,
}

#[derive(Clone, Copy, PartialEq)]
enum Point {
    BeforeListing,
    AfterListing,
    ReadOfUnlisted,
}

impl Listed {
    fn reach(&self, point: Point) {
        if self.on.contains(&point) {
            decide_on(&self.ledger, &self.records);
        }
    }
}

/// One captured denial, as another process makes it while a replay runs.
fn decide_on(ledger: &Path, records: &Records) -> MandateId {
    let sources = CaptureSources {
        chain: ChainEnvelopes::new(grants("")),
        revocations: Vec::new(),
        policy: None,
    };
    let capture = Capture::new(Sink(Arc::clone(records)), sources, Box::new(|_| ())).unwrap();
    let chain = verify_mandate_chain(&grants("")).unwrap();
    let ledger = SqliteLedger::open(ledger).unwrap();
    let clock = FixedClock::new(NOW);
    let mut engine = GateEngine::new(chain, key(3).key_id(), ledger, clock)
        .unwrap()
        .with_capture(capture);
    let mut request = permit().request;
    request.resource_id = "other".into();
    let decision = engine.authorize(&request, &VerifiedFacts::new()).unwrap();
    let GateDecision::Deny { receipt, .. } = decision else {
        panic!("the grants do not cover the resource")
    };
    receipt.receipt_hash()
}

/// Takes what a capture writes.
struct Sink(Records);

impl RecordStore for Sink {
    fn names(&self) -> Result<RecordNames, RecordsUnreadable> {
        Err(RecordsUnreadable)
    }

    fn read(&self, _: &MandateId) -> Result<Option<Vec<u8>>, RecordError> {
        Ok(None)
    }

    fn publish(&self, hash: &MandateId, bytes: &[u8]) -> Result<(), RecordWriteError> {
        self.0.lock().unwrap().insert(*hash, bytes.to_vec());
        Ok(())
    }
}

impl RecordStore for Listed {
    fn names(&self) -> Result<RecordNames, RecordsUnreadable> {
        self.reach(Point::BeforeListing);
        let names = RecordNames {
            records: self.records.lock().unwrap().keys().copied().collect(),
            other_files: 0,
        };
        self.reach(Point::AfterListing);
        Ok(names)
    }

    fn read(&self, hash: &MandateId) -> Result<Option<Vec<u8>>, RecordError> {
        let is_unlisted = !self.records.lock().unwrap().contains_key(hash);
        if is_unlisted {
            self.reach(Point::ReadOfUnlisted);
        }
        Ok(self.records.lock().unwrap().get(hash).cloned())
    }

    fn publish(&self, _: &MandateId, _: &[u8]) -> Result<(), RecordWriteError> {
        Err(RecordWriteError::Taken)
    }
}

#[test]
fn hf212_a_decision_made_during_a_replay_is_no_mismatch() {
    for point in [Point::BeforeListing, Point::AfterListing] {
        let dir = TempDir::new().unwrap();
        let store = Listed {
            ledger: dir.path().join("ledger.sqlite"),
            on: vec![point],
            ..Listed::default()
        };
        decide_on(&store.ledger, &store.records);
        let report = replay_ledger(&store.ledger, &store, &unpinned(), None);
        let causes: Vec<_> = report.entries().iter().map(|entry| entry.cause).collect();
        assert_eq!(causes, [EntryCause::Reproduced; 2]);
    }
}

#[test]
fn hf212_a_named_receipt_that_the_listing_did_not_hold_is_not_left_over() {
    let dir = TempDir::new().unwrap();
    let ledger = dir.path().join("ledger.sqlite");
    decide_on(&ledger, &Records::default());
    // The next decision on a copy tells the receipt that this ledger does not have yet.
    let ahead = dir.path().join("ahead.sqlite");
    fs::copy(&ledger, &ahead).unwrap();
    let next = decide_on(&ahead, &Records::default());
    let store = Listed {
        ledger: ledger.clone(),
        on: vec![Point::ReadOfUnlisted],
        ..Listed::default()
    };
    let report = replay_ledger(&ledger, &store, &unpinned(), Some(&next));
    assert_eq!(report.cause(), Some(RunCause::NothingReplayed));
    assert_eq!(report.result(), ReplayResult::Incomplete);
}

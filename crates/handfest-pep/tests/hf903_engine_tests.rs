//! HF-903: the engine decides, denies early and discovers only on stored revocations that the
//! verifier bound to its ledger authenticates.

use std::fs;
use std::path::Path;

use handfest_anchors::{
    revocation_signing_payload, verify_revocation, AnchorError, AnchorRevocationAuthenticator,
    AnchorVerifier, Ed25519Keypair, MandateSigner, SignedMandate, SignedRevocation,
};
use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::evidence::{
    check_revocation_binding, CheckedRevocationEnvelopeView, EnvelopeProofView,
    EvidenceBindingError, EvidenceRequirement, EvidenceStatus,
};
use handfest_core::gate::{
    check_chain_revocations, ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
    VerifiedRevocation,
};
use handfest_core::revocation::RevocationId;
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_ledger::{
    LedgerError, RecordedDecision, RevocationAuthError, RevocationAuthenticator, SqliteLedger,
};
use handfest_pep::{
    verify_mandate_chain, verify_revocations, verify_revocations_with, FixedClock, GateDecision,
    GateEngine, PepError,
};

#[path = "../../handfest-anchors/tests/verified_evidence/shared_fixtures.rs"]
#[expect(dead_code, reason = "only the shared cutoff cases are used here")]
mod shared_fixtures;

use shared_fixtures::cutoffs::{cases, signed, Input, T};

const FALLBACK: &str = "unmapped tool";

/// The grant that every shared cutoff revocation names, and the acting key.
fn chain() -> Vec<VerifiedMandate> {
    let issuer = Ed25519Keypair::from_secret_bytes([0x11; 32]);
    let words = format!(
        "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO human \"Fido\" (key: {})\nDELEGATION max 1 hop\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/*\"\nLIMIT 2 calls\n",
        issuer.key_id(),
        signed((0, 120, 1, 1)).signer_key
    );
    let grant: SignedMandate = issuer
        .sign_mandate(&words, "hf107-grant", T - 120, T + 120)
        .unwrap();
    verify_mandate_chain(&[grant]).unwrap()
}

type Default = AnchorRevocationAuthenticator;

fn default_ledger(db: &Path) -> SqliteLedger<Default> {
    SqliteLedger::open(db)
        .unwrap()
        .with_revocation_authenticator(Default::default_registry())
}

fn store(db: &Path, envelope: &SignedRevocation, signature: &str) -> RevocationId {
    let verified = verify_revocation(envelope).unwrap();
    let mut ledger = SqliteLedger::open(db).unwrap();
    ledger.record_revocation(&verified, signature).unwrap()
}

fn engine<A: RevocationAuthenticator>(
    ledger: SqliteLedger<A>,
    files: RevocationSnapshot,
) -> GateEngine<FixedClock, SqliteLedger<A>> {
    let chain = chain();
    let actor = chain[0].ast.to().key().clone();
    GateEngine::new(chain, actor, ledger, FixedClock::new(T + 30))
        .unwrap()
        .with_revocations(files)
}

fn request<A: RevocationAuthenticator>(
    engine: &GateEngine<FixedClock, SqliteLedger<A>>,
) -> ActionRequest {
    ActionRequest {
        actor_key: engine.actor_key().clone(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    }
}

/// A policy that takes grants of the fixture's issuer.
fn policy() -> TrustBinding {
    let doc = serde_json::json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": "repo",
            "resource_pattern": "*",
            "actions": ["git.pr.merge"],
            "owners": [chain()[0].ast.from().key().to_string()],
            "require": []
        }]
    });
    let policy = TrustPolicy::from_json_bytes(doc.to_string().as_bytes()).unwrap();
    policy.bind(None).unwrap()
}

/// The error of all four engine entry points, in order.
fn refusals<A: RevocationAuthenticator>(
    engine: &mut GateEngine<FixedClock, SqliteLedger<A>>,
    at: i64,
) -> [PepError; 4] {
    let request = request(engine);
    [
        engine
            .authorize_at(&request, &VerifiedFacts::new(), at)
            .unwrap_err(),
        engine
            .record_pre_gate_denial(&request, FALLBACK.to_string(), at)
            .unwrap_err(),
        engine.check_revocation_status(at).unwrap_err(),
        engine.is_chain_active(at).unwrap_err(),
    ]
}

/// The authentication error inside `err`, which must name `id` at sequence number 1.
fn authentication(err: &PepError, id: RevocationId) -> &RevocationAuthError {
    let PepError::Ledger(LedgerError::RevocationAuthentication {
        revocation_id,
        seq: 1,
        source,
    }) = err
    else {
        panic!("not an authentication error at seq 1: {err:?}");
    };
    assert_eq!(*revocation_id, id);
    source
}

/// The refusal a verifier gave, as the anchor error it returned.
fn refused(err: &PepError, id: RevocationId) -> &AnchorError {
    let RevocationAuthError::Refused(source) = authentication(err, id) else {
        panic!("not a verifier refusal: {err:?}");
    };
    source.downcast_ref().expect("an anchor error")
}

fn binding(
    envelope: &SignedRevocation,
    value: &VerifiedRevocation,
) -> Result<(), EvidenceBindingError> {
    let view = CheckedRevocationEnvelopeView::new(
        &envelope.canonical_words,
        EnvelopeProofView::from_proof(&value.proof),
        &envelope.signature_hex,
    )?;
    check_revocation_binding(&view, value)
}

/// Whether the authenticator behind `value` claimed that it verified its user.
fn claims_verified_user(value: &VerifiedRevocation) -> bool {
    match value.inspect(EvidenceRequirement::UserVerification) {
        Ok(EvidenceStatus::ClaimedOnly { .. }) => true,
        Ok(EvidenceStatus::Absent) => false,
        other => panic!("unexpected user verification status: {other:?}"),
    }
}

#[test]
fn combined_snapshot_takes_the_earlier_cutoff_and_every_engine_entry_point_agrees() {
    let dir = tempfile::tempdir().unwrap();
    let all = cases();
    // The earlier cutoff in the ledger, then in the file, then two ties that differ in evidence.
    let pairs = [0, 1, 6, 7].map(|index| &all[index]);
    let starts = pairs.map(|pair| (pair.file.0, pair.ledger.0));
    assert_eq!(starts, [(60, 0), (0, 60), (0, 0), (0, 0)]);
    for pair in pairs {
        let (file, stored) = (signed(pair.file), signed(pair.ledger));
        let ledger_wins = pair.ledger.0 <= pair.file.0;
        let (winner, loser, flags) = if ledger_wins {
            (&stored, &file, pair.ledger.2)
        } else {
            (&file, &stored, pair.file.2)
        };
        let db = dir.path().join(format!("{}.sqlite", pair.name));
        let id = store(&db, &stored, &stored.signature_hex);
        let files = verify_revocations(std::slice::from_ref(&file)).unwrap();

        let mut combined = default_ledger(&db).load_revocations().unwrap();
        combined.extend_from(&files);
        let held: Vec<_> = combined.iter().collect();
        let [(held_id, value)] = held[..] else {
            panic!("{}: one statement has one entry", pair.name);
        };
        assert_eq!(*held_id, id);
        assert_eq!(value.proof.valid_from, winner.valid_from);
        assert_eq!(binding(winner, value), Ok(()), "{}", pair.name);
        assert!(binding(loser, value).is_err(), "{}", pair.name);
        assert_eq!(claims_verified_user(value), flags & 4 != 0, "{}", pair.name);

        let mut engine = engine(default_ledger(&db), files);
        let chain = chain();
        let target = chain[0].ast.mandate_id();
        let reason = format!("hop 0: mandate {target} revoked by {id}");
        for at in [-1, 0, 30, 60] {
            let context = format!("{} at {at}", pair.name);
            let expected = if at < 0 { Ok(()) } else { Err(reason.clone()) };
            let direct = check_chain_revocations(&chain, &combined, T + at);
            assert_eq!(
                direct.map_err(|deny| deny.to_string()),
                expected,
                "{context}"
            );
            let status = engine.check_revocation_status(T + at).unwrap();
            assert_eq!(status, expected, "{context}");
            assert_eq!(engine.is_chain_active(T + at).unwrap(), at < 0, "{context}");
            let request = request(&engine);
            let decision = engine
                .authorize_at(&request, &VerifiedFacts::new(), T + at)
                .unwrap();
            let decided = match decision {
                GateDecision::Permit { .. } => Ok(()),
                GateDecision::Deny { reason, .. } => Err(reason),
            };
            assert_eq!(decided, expected, "{context}");
            let early = engine
                .record_pre_gate_denial(&request, FALLBACK.to_string(), T + at)
                .unwrap();
            let expected = expected.err().unwrap_or_else(|| FALLBACK.to_string());
            assert_eq!(early.reason, expected, "{context}");
        }
    }
}

fn altered(signature: &str) -> String {
    let last = if signature.ends_with('0') { "1" } else { "0" };
    format!("{}{last}", &signature[..signature.len() - 1])
}

/// The default registry's own result without the evidence it attaches.
struct WithoutEvidence(Default);

impl RevocationAuthenticator for WithoutEvidence {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        let value = self.0.authenticate_revocation(fields, signature_hex)?;
        assert!(value.has_evidence_attachment());
        Ok(VerifiedRevocation::legacy(value.ast, value.proof))
    }
}

/// Every version 2 receipt of one permit, one denial and one early denial over `db`.
fn receipts<A: RevocationAuthenticator>(db: &Path, authenticator: A) -> Vec<Vec<u8>> {
    let ledger = SqliteLedger::open(db)
        .unwrap()
        .with_revocation_authenticator(authenticator);
    let mut engine = engine(ledger, RevocationSnapshot::new());
    let request = request(&engine);
    for at in [T - 1, T + 30] {
        engine
            .authorize_at(&request, &VerifiedFacts::new(), at)
            .unwrap();
    }
    engine
        .record_pre_gate_denial(&request, FALLBACK.to_string(), T + 30)
        .unwrap();
    let recorded = engine.ledger().list_receipts().unwrap();
    let encode =
        |decision: &RecordedDecision| decision.receipt().as_v2().expect("a v2 receipt").encode();
    recorded.iter().map(encode).collect()
}

/// HF-110: a version 2 receipt commits to the statement, target and proof of a revocation that
/// matched. The evidence that authentication attaches to it is in memory only and changes no byte.
#[test]
fn attached_evidence_changes_no_byte_of_a_version_2_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let envelope = signed(STORED);
    let [with, without] = ["with", "without"].map(|name| dir.path().join(name));
    for db in [&with, &without] {
        store(db, &envelope, &envelope.signature_hex);
    }
    let with = receipts(&with, Default::default_registry());
    assert_eq!(with.len(), 3);
    assert_eq!(
        with,
        receipts(&without, WithoutEvidence(Default::default_registry()))
    );
}

const STORED: Input = (0, 120, 5, 2);

/// The issuer's own Ed25519 revocation of the grant. It carries no attached evidence, so the ledger
/// records it under any signature text.
fn ed25519_revocation() -> SignedRevocation {
    let issuer = Ed25519Keypair::from_secret_bytes([0x11; 32]);
    let words = format!(
        "HANDFEST REVOKE v1\nBY human \"Alice\" (key: {})\nTARGET mandate {}\nEFFECTIVE 2026-11-24T18:00:00Z\n",
        issuer.key_id(),
        chain()[0].ast.mandate_id()
    );
    issuer.sign_revocation(&words, "local", T, T + 120).unwrap()
}

#[test]
fn every_engine_entry_point_returns_the_exact_authentication_error_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ledger.sqlite");
    let mut engine = engine(default_ledger(&db), RevocationSnapshot::new());
    let request = request(&engine);
    // One of two allowed calls is spent before the bad row arrives.
    let first = engine.authorize_at(&request, &VerifiedFacts::new(), T - 1);
    assert!(matches!(first, Ok(GateDecision::Permit { .. })));
    let genuine = ed25519_revocation();
    let signature = altered(&genuine.signature_hex);
    let id = store(&db, &genuine, &signature);
    let mut bad = genuine;
    bad.signature_hex = signature;
    let direct = verify_revocation(&bad).unwrap_err();
    assert!(matches!(direct, AnchorError::InvalidSignature(_)));

    let before = fs::read(&db).unwrap();
    // Before the cutoff the revocation would not apply, but its ledger is refused all the same.
    let check = |engine: &mut GateEngine<_, _>, at| {
        for err in refusals(engine, at) {
            assert_eq!(*refused(&err, id), direct);
            assert_eq!(
                err.to_string(),
                format!("ledger error: ledger integrity error: stored revocation {id} at seq 1 failed authentication: {direct}")
            );
        }
    };
    for at in [T - 1, T + 30] {
        check(&mut engine, at);
    }
    // An installed trust policy changes nothing about it.
    let mut engine = engine.with_trust_policy(policy());
    for at in [T - 1, T + 30] {
        check(&mut engine, at);
    }
    assert!(
        before == fs::read(&db).unwrap(),
        "a refusal changed the ledger"
    );
    assert_eq!(engine.ledger().list_receipts().unwrap().len(), 1);
}

#[test]
fn authentication_invalid_target_and_structural_failures_keep_their_own_types() {
    let dir = tempfile::tempdir().unwrap();
    let genuine = ed25519_revocation();

    let bad = dir.path().join("bad.sqlite");
    let id = store(&bad, &genuine, &altered(&genuine.signature_hex));
    for err in refusals(
        &mut engine(default_ledger(&bad), RevocationSnapshot::new()),
        T,
    ) {
        assert!(matches!(
            refused(&err, id),
            AnchorError::InvalidSignature(_)
        ));
    }

    // A correctly signed statement whose target is not a mandate digest.
    let signer = Ed25519Keypair::from_secret_bytes([0x44; 32]);
    let mut target = signer
        .sign_revocation(
            &format!(
                "HANDFEST REVOKE v1\nBY human \"Eve\" (key: {0})\nTARGET key {0}\nEFFECTIVE 2026-11-24T18:00:00Z\n",
                signer.key_id()
            ),
            "local",
            T,
            T + 120,
        )
        .unwrap();
    let words = target
        .canonical_words
        .replace("TARGET key ", "TARGET mandate ");
    assert_ne!(words, target.canonical_words);
    target.canonical_words = words;
    let signature = signer.sign_payload(&revocation_signing_payload(&target));
    target.signature_hex = handfest_core::ast::encode_lower_hex(&signature.unwrap());
    assert!(matches!(
        verify_revocations(&[target]).unwrap_err(),
        PepError::Anchor(AnchorError::NonCanonicalRevocation(_))
    ));

    // The same signature byte altered in the file breaks the recorded hash instead.
    let damaged = dir.path().join("damaged.sqlite");
    store(&damaged, &genuine, &genuine.signature_hex);
    let mut bytes = fs::read(&damaged).unwrap();
    let wanted = genuine.signature_hex.as_bytes();
    let last = wanted.len() - 1;
    let found = bytes.windows(wanted.len()).position(|part| part == wanted);
    let byte = &mut bytes[found.unwrap() + last];
    *byte = if *byte == b'0' { b'1' } else { b'0' };
    fs::write(&damaged, bytes).unwrap();
    let ledger = default_ledger(&damaged);
    for err in refusals(&mut engine(ledger, RevocationSnapshot::new()), T) {
        let PepError::Ledger(LedgerError::Integrity(detail)) = err else {
            panic!("not a structural failure: {err:?}");
        };
        let start = "revocation seq 1: entry_hash mismatch (stored sha256:";
        assert!(detail.starts_with(start), "{detail}");
    }
}

/// Accepts grants as the default registry does and refuses every revocation.
struct RefusesRevocations;

const REFUSED: &str = "refused by the supplied verifier";

impl AnchorVerifier for RefusesRevocations {
    fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        handfest_anchors::verify_ed25519(signed)
    }

    fn verify_revocation(&self, _: &SignedRevocation) -> Result<VerifiedRevocation, AnchorError> {
        Err(AnchorError::InvalidSignature(REFUSED.to_string()))
    }
}

#[test]
fn supplied_verifier_alone_decides_file_and_stored_revocations() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ledger.sqlite");
    let genuine = signed(STORED);
    let id = store(&db, &genuine, &genuine.signature_hex);
    let expected = AnchorError::InvalidSignature(REFUSED.to_string());
    let files = std::slice::from_ref(&genuine);

    // The default registry accepts the same envelope from both sources.
    assert_eq!(verify_revocations(files).unwrap().len(), 1);
    assert_eq!(default_ledger(&db).load_revocations().unwrap().len(), 1);

    let from_file = verify_revocations_with(&RefusesRevocations, files).unwrap_err();
    assert!(matches!(from_file, PepError::Anchor(ref err) if *err == expected));
    let ledger = SqliteLedger::open(&db)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::new(RefusesRevocations));
    let mut engine = engine(ledger, RevocationSnapshot::new());
    for err in refusals(&mut engine, T) {
        assert_eq!(*refused(&err, id), expected);
    }
}

#[test]
fn unattached_ledger_with_a_stored_row_has_no_authenticator() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ledger.sqlite");
    let mut empty = engine(SqliteLedger::open(&db).unwrap(), RevocationSnapshot::new());
    assert!(empty.is_chain_active(T).unwrap());
    let genuine = signed(STORED);
    let id = store(&db, &genuine, &genuine.signature_hex);
    for err in refusals(&mut empty, T) {
        assert!(matches!(
            authentication(&err, id),
            RevocationAuthError::NoAuthenticator
        ));
    }
}

/// Answers every row with one prepared value, whatever the row holds.
struct Answers(VerifiedRevocation);

impl RevocationAuthenticator for Answers {
    fn authenticate_revocation(
        &self,
        _: RawEnvelopeFields<'_>,
        _: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        Ok(self.0.clone())
    }
}

#[test]
fn value_of_another_envelope_with_the_same_statement_and_proof_is_a_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let all = cases();
    let pair = all.iter().find(|pair| pair.name == "ident-fileA-ledgerB");
    let pair = pair.unwrap();
    let (other, stored) = (signed(pair.file), signed(pair.ledger));
    let own = verify_revocation(&stored).unwrap();
    let foreign = verify_revocation(&other).unwrap();
    assert_eq!((&own.ast, &own.proof), (&foreign.ast, &foreign.proof));
    assert!(own.has_evidence_attachment() && foreign.has_evidence_attachment());
    assert_eq!(binding(&stored, &own), Ok(()));
    assert_eq!(binding(&other, &foreign), Ok(()));
    assert_eq!(
        binding(&stored, &foreign),
        Err(EvidenceBindingError::WrongEnvelope)
    );

    let db = dir.path().join("ledger.sqlite");
    let id = store(&db, &stored, &stored.signature_hex);
    let open = |value| {
        let ledger = SqliteLedger::open(&db).unwrap();
        ledger.with_revocation_authenticator(Answers(value))
    };
    assert_eq!(open(own).load_revocations().unwrap().len(), 1);
    let mut engine = engine(open(foreign), RevocationSnapshot::new());
    for err in refusals(&mut engine, T) {
        assert!(matches!(
            authentication(&err, id),
            RevocationAuthError::ResultMismatch
        ));
    }
}

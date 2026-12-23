//! Continuity of unprofiled grants, frozen at HF-905 `fb754e0f003d5d3eb3245dfddefac0175f2a6125`
//! (HF-201). The expected values were captured from that revision's own binary.
//! The version 2 receipt hashes were captured from HF-110 `96cd317`, which lacks HF-201.

use handfest_anchors::{
    sign_mandate_with, sign_revocation_with, verify_revocation, AnchorRevocationAuthenticator,
    Ed25519Keypair, SignedMandate, SignedRevocation,
};
use handfest_core::ast::{parse_rfc3339_utc, ActorDecl, MandateId, Scalar};
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::gate::{
    authorize_with_revocations, ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedFacts,
    VerifiedMandate,
};
use handfest_core::receipt::VerdictV2;
use handfest_core::revocation::{
    render_canonical_revocation, RevocationAst, RevocationTarget, VerifiedRevocation,
};
use handfest_core::{ActorKind, Verdict};
use handfest_ledger::{RecordedDecision, SqliteLedger};
use handfest_pep::{verify_mandate_chain, FixedClock, GateDecision, GateEngine};

const ROOT: &str = include_str!("fixtures/hf201-legacy-root.json");
const CHILD: &str = include_str!("fixtures/hf201-legacy-child.json");
const ROOT_ID: &str = "sha256:09e81831dea7ae6c51bd05ac61997ce1cc8d44fce2713a8f0bde4ef2d2ca094e";
const CHILD_ID: &str = "sha256:178436b916b27da0a93da848e8add4b3e1e4c35db15390108515dc2c582052f0";
const START: &str = "2026-11-26T10:00:00Z";
const END: &str = "2026-11-26T20:00:00Z";
const NOON: &str = "2026-11-26T12:00:00Z";

fn ts(value: &str) -> i64 {
    parse_rfc3339_utc(value).unwrap()
}

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn envelopes() -> Vec<SignedMandate> {
    [ROOT, CHILD]
        .map(|text| serde_json::from_str(text).unwrap())
        .to_vec()
}

fn chain() -> Vec<VerifiedMandate> {
    verify_mandate_chain(&envelopes()).unwrap()
}

fn request(action: &str, id: &str) -> ActionRequest {
    ActionRequest {
        actor_key: key(0x33).key_id(),
        action: action.into(),
        resource_kind: "mailbox".into(),
        resource_id: id.into(),
    }
}

fn size(value: i64) -> VerifiedFacts {
    VerifiedFacts::new().with("message.size", Scalar::Int(value))
}

#[test]
fn frozen_grants_keep_their_bytes_ids_and_signatures() {
    let text = |line: &str| [ROOT, CHILD].map(|envelope| envelope.contains(line));
    assert_eq!(text("PROFILE"), [false, false]);
    for (((frozen, envelope), id), seed) in [ROOT, CHILD]
        .into_iter()
        .zip(envelopes())
        .zip([ROOT_ID, CHILD_ID])
        .zip([0x11, 0x22])
    {
        let words = &envelope.canonical_words;
        let ast = parse_mandate(words).unwrap();
        assert!(ast.profile().is_none());
        assert_eq!(render_canonical(&ast), *words);
        assert_eq!(ast.mandate_id().to_string(), id);
        assert_eq!(MandateId::sha256(words.as_bytes()).to_string(), id);
        let again =
            sign_mandate_with(&key(seed), words, "local-ed25519", ts(START), ts(END)).unwrap();
        assert_eq!(
            format!("{}\n", serde_json::to_string_pretty(&again).unwrap()),
            frozen
        );
    }
    let ids: Vec<_> = chain()
        .iter()
        .map(|grant| grant.ast.mandate_id().to_string())
        .collect();
    assert_eq!(ids, [ROOT_ID, CHILD_ID]);
}

#[test]
fn frozen_requests_keep_their_reasons_and_receipt_hashes() {
    let send = || request("mail.send", "mailbox/dispatch");
    let trials = [
        (send(), size(32), NOON, None, "361c998c19b41f9fa1e22ad956ce911aa299c37e7994f8f3312ecb4d09a4aff8", "c100574736c78947e8bbfb4f0e2eb56f1fa341f90b5380fc87ff963acb0348f4"),
        (request("mail.archive", "mailbox/dispatch"), size(32), NOON, Some("hop 0: action 'mail.archive' not allowed"), "00af97515def19db0e4c3438286fd5e8acb158dad73a427af6d29438537ced6f", "d97731acb76a9c78b088582f116b317fc95e2404c83bb5e232e178b550044890"),
        (request("mail.send", "mailbox/support"), size(32), NOON, Some("hop 1: resource 'mailbox \"mailbox/support\"' not matched"), "dc2915bea64db5fa60b30d83d579b722e5963f9304a86183a6964ae51e2b7e73", "5ddf32f718e72e5009d0fc9f8a53080c7ae967dcccb3c79d80a52091a5681c30"),
        (send(), size(65), NOON, Some("hop 0: predicate on 'message.size' failed for value 65"), "bf34e15d0c6607a80685a0e95be3adcead926e64b007cef86a9e0311e4dd553d", "9f53c765d315c77386c7fb64a741a36414cbf7d2ec60a19119f830f473da02d5"),
        (send(), VerifiedFacts::new(), NOON, Some("hop 0: missing required verified fact 'message.size'"), "e7654de61a22d6cb8f9d8da490b32d29dce6e4acd59baa76d87e9d139a2f0e52", "a225db6a5f0b9519828622997f9148098084a9ed3fcfe17eaafbe60cad1f1fdb"),
        (send(), size(32), END, Some("hop 0: timestamp 1795723200 outside anchor proof validity window [1795687200..1795723200)"), "74efa7ca508fe7d084a6e965fe0c97fb00b2d8e94bbbfe4f3529803f77c9095d", "e511604b88b472744431f5a8bb4710faf88b1b9b480d02a986cc556daebe696d"),
    ];
    for (request, facts, now, reason, legacy_hash, hash) in trials {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let clock = FixedClock::new(ts(now));
        let mut engine = GateEngine::new(chain(), key(0x33).key_id(), ledger, clock).unwrap();
        let (found, receipt) = match engine.authorize(&request, &facts).unwrap() {
            GateDecision::Permit { receipt } => (None, receipt),
            GateDecision::Deny { reason, receipt } => (Some(reason), receipt),
        };
        assert_eq!(found.as_deref(), reason);
        assert_eq!(receipt.receipt_hash().to_string(), format!("sha256:{hash}"));
        let stored = engine.ledger().list_receipts().unwrap();
        let [stored] = &stored[..] else {
            panic!("one record, got {stored:?}");
        };
        assert_eq!(stored.receipt().as_v2(), Some(&receipt));
        assert_eq!(stored.reason(), reason);
        // The version 1 receipt of the same decision keeps the bytes that older ledgers hold.
        let (usage, none) = (QuotaSnapshot::new(), RevocationSnapshot::new());
        let (_, legacy) =
            authorize_with_revocations(&chain(), &request, &facts, &usage, &none, ts(now), None);
        assert_eq!(
            legacy.receipt_hash.to_string(),
            format!("sha256:{legacy_hash}")
        );
    }
}

#[test]
fn the_frozen_child_quota_is_charged_once_per_permit() {
    let mut ledger = SqliteLedger::open_in_memory().unwrap();
    let request = request("mail.send", "mailbox/dispatch");
    let none = RevocationSnapshot::new();
    for call in 1..=4 {
        let (verdict, receipt) = ledger
            .evaluate_and_record_with_revocations(&chain(), &request, &size(1), &none, ts(NOON))
            .unwrap();
        if call <= 3 {
            assert_eq!(verdict, Verdict::Permit);
        } else {
            let expected = format!("hop 1 ({CHILD_ID}): call quota exhausted (3/3)");
            assert_eq!(verdict, Verdict::Deny { reason: expected });
            assert_eq!(
                receipt.receipt_hash().to_string(),
                "sha256:fe6d8cba03c8bb4f356ee82a7bfa600e76f8611041c3f6fdfaf2b3c780c1d33b"
            );
        }
    }
    assert_eq!(ledger.verify_integrity().unwrap(), 4);
}

/// The version 1 chain of the same four calls ends in the hash that older ledgers hold.
#[test]
fn the_frozen_child_quota_keeps_its_version_1_receipts() {
    let request = request("mail.send", "mailbox/dispatch");
    let (chain, none) = (chain(), RevocationSnapshot::new());
    let (mut usage, mut previous) = (QuotaSnapshot::new(), None);
    for used in 0..4 {
        for grant in &chain {
            usage.set_calls(grant.ast.mandate_id(), used);
        }
        let now = ts(NOON);
        let (verdict, receipt) =
            authorize_with_revocations(&chain, &request, &size(1), &usage, &none, now, previous);
        assert_eq!(verdict == Verdict::Permit, used < 3);
        previous = Some(receipt.receipt_hash);
    }
    assert_eq!(
        previous.unwrap().to_string(),
        "sha256:bf2f38d481d2300af3a8ce4734659810392cb3ea59d38f883d12d62d596d1236"
    );
}

type Record = (SignedRevocation, VerifiedRevocation);

/// The statement both proofs of a trial carry, effective at 11:00.
fn revoke(target: &RevocationTarget, start: &str, end: &str) -> Record {
    let key = key(0x11);
    let by = ActorDecl::new(ActorKind::Human, "Mira", key.key_id(), [].into()).unwrap();
    let ast = RevocationAst::new(by, target.clone(), ts("2026-11-26T11:00:00Z"), None).unwrap();
    let words = render_canonical_revocation(&ast);
    let signed = sign_revocation_with(&key, &words, "desk", ts(start), ts(end)).unwrap();
    let verified = verify_revocation(&signed).unwrap();
    (signed, verified)
}

/// Both SQLite decisions at `now` over one stored and one transient record. Returns the reasons.
fn decide(path: &std::path::Path, extra: &VerifiedRevocation, now: &str) -> [Option<String>; 2] {
    let mut transient = RevocationSnapshot::new();
    transient.insert(extra.clone()).unwrap();
    let request = request("mail.send", "mailbox/dispatch");
    let mut ledger = SqliteLedger::open(path)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
    let before = ledger.list_receipts().unwrap().len();
    let (verdict, _) = ledger
        .evaluate_and_record_with_revocations(&chain(), &request, &size(1), &transient, ts(now))
        .unwrap();
    let (early, _) = ledger
        .record_denial_with_revocations(
            &chain(),
            &request.actor_key,
            &request,
            &transient,
            ts(now),
            "unmapped tool".into(),
        )
        .unwrap();
    let receipts = ledger.list_receipts().unwrap();
    assert_eq!(receipts.len(), before + 2);
    let reason = |record: &RecordedDecision| {
        let permitted = record.receipt().as_v2().unwrap().verdict() == VerdictV2::Permit;
        assert_eq!(permitted, record.reason().is_none());
        record.reason().map(str::to_string)
    };
    let ordinary = reason(&receipts[before]);
    assert_eq!(verdict == Verdict::Permit, ordinary.is_none());
    assert_eq!(reason(&receipts[before + 1]), Some(early.clone()));
    [ordinary, Some(early)]
}

#[test]
fn both_sqlite_decisions_merge_transient_evidence_without_replacing_the_stored_record() {
    let targets = [
        RevocationTarget::Mandate(MandateId::parse(ROOT_ID).unwrap()),
        RevocationTarget::Key(key(0x11).key_id()),
    ];
    let (eleven, one, seven) = (
        "2026-11-26T11:00:00Z",
        "2026-11-26T13:00:00Z",
        "2026-11-26T19:00:00Z",
    );
    let six = "2026-11-26T18:00:00Z";
    // Start and end of each proof, and the moment from which their union denies.
    let pairs = [
        ([(eleven, seven), (one, seven)], eleven),
        ([(eleven, six), (eleven, seven)], eleven),
        ([(START, six), ("2026-11-26T10:30:00Z", seven)], eleven),
        ([(one, six), (one, seven)], one),
    ];
    for target in &targets {
        for (windows, onset) in pairs {
            let records = windows.map(|(start, end)| revoke(target, start, end));
            for stored in [0, 1] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("ledger.db");
                let (signed, verified) = &records[stored];
                let id = SqliteLedger::open(&path)
                    .unwrap()
                    .record_revocation(verified, &signed.signature_hex)
                    .unwrap();
                let transient = &records[1 - stored].1;
                let just_before = handfest_core::ast::format_rfc3339_utc(ts(onset) - 1);
                let fallback = Some("unmapped tool".to_string());
                assert_eq!(decide(&path, transient, &just_before), [None, fallback]);
                for now in [onset, "2026-11-26T19:30:00Z"] {
                    let [ordinary, early] = decide(&path, transient, now);
                    assert_eq!(ordinary, early);
                    let reason = ordinary.unwrap();
                    assert!(
                        reason.contains("hop 0") && reason.contains(&id.to_string()),
                        "{reason}"
                    );
                }
                // Reopening finds the original record and signature, whichever proof decided.
                let ledger = SqliteLedger::open_read_only(&path).unwrap();
                let found = ledger.list_stored_revocations().unwrap();
                assert_eq!(found.len(), 1);
                assert_eq!(found[0].verified, *verified);
                assert_eq!(
                    found[0].verified.has_evidence_attachment(),
                    verified.has_evidence_attachment()
                );
                assert_eq!(found[0].signature_hex, signed.signature_hex);
                assert_eq!(ledger.verify_integrity().unwrap(), 6);
            }
        }
    }
}

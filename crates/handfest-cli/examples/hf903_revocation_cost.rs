//! HF-903: what authenticating every stored revocation costs under the ledger lock.
//!
//! Times one whole decision transaction over genuine Ed25519 rows, then one verification for each
//! shipped key scheme. Run with
//! `cargo run --release --locked -p handfest-cli --example hf903_revocation_cost`.

use std::hint::black_box;
use std::time::{Duration, Instant};

use handfest_anchors::{
    AnchorRevocationAuthenticator, Ed25519Keypair, SignedMandate, SignedRevocation,
};
use handfest_core::ast::MandateId;
use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::{ActionRequest, VerifiedFacts};
use handfest_core::Verdict;
use handfest_ledger::{RevocationAuthenticator, SqliteLedger};

const VALID_FROM: i64 = 1_795_600_000;
const VALID_UNTIL: i64 = 1_795_700_000;
const ROW_COUNTS: [u32; 4] = [10, 100, 1_000, 10_000];
/// How long a waiting writer retries before it gives up.
const LOCK_WAIT: Duration = Duration::from_secs(5);
const VERIFICATIONS: u32 = 500;

/// Signer and signature text of one revocation per scheme, made once with disposable keys that
/// sign nothing else. The seventh scheme uses the existing `ssh-sk-p256` fixture.
const SAMPLES: [(&str, &str); 6] = [
    (
        "ed25519:0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b0",
        "d8a8d202fb566b63a4f50fff2498e39fc74a540f588855830159de6a2f8b6211b1bfaefa16cedb8a24694840e0fbe312219350545cd08a9e21025a20cd36bc0c",
    ),
    (
        "piv-ed25519:0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b0",
        "a6342e9acbe0dfa047627b037edfe4313e63b0465f5e3683bcbaf67deded6c78f9e108ed74a15b72dbf8d0cf802621a56df3b6d31cbf4ed8518dc8ba55763e01",
    ),
    (
        "openpgp-ed25519:0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b0",
        "88540400160800060502692400000000968400fb075de583fa0230d0fe42b4b5365e654e5458fbfb064b270ae4579a4b2030886f0100fcd281942e7bd476aebf5acff686a3ed8b9a3304927ac9d4e37428b42089f309",
    ),
    (
        "fido2-ed25519:0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b0",
        "01000e68616e64666573742e6c6f63616c00000025a92f5b7f09bfb5073010c90ae99a7e4f24f7f1bb88644b5e15ea0edf90ce1e200100000001e5decb117a1a6971d398b4b3c8532197eafa1585d4e9e9151bb3d0dedc973aec500713a6fa8b318a6fd7e30e58afc4199c0c24d2adc7833c12a3eb06e76a9b04",
    ),
    (
        "ssh-sk-ed25519:0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b0",
        "53534853494700000001000000520000001a736b2d7373682d65643235353139406f70656e7373682e636f6d000000200d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b00000000c7373683a68616e64666573740000001468616e64666573742d76312d656e76656c6f70650000000000000006736861353132000000670000001a736b2d7373682d65643235353139406f70656e7373682e636f6d00000040fba3b644ae4c0f13016c01478f48392ed0af528b8b13b35920110f96327d00abea9c504318c298386ef2e442aa17ae0e97f1766b75789645546e27b0c60c50060100000001",
    ),
    (
        "webauthn-p256:04f68b1de0f5ce686192f4bd0fd34163863f2e89d385f8bcfb85979533a57ac9b04f022ab6b096c8bf42804d8e67d38b3f88866980cc903f68fde9d2e143d93267",
        "01000e68616e64666573742e6c6f63616c0025a92f5b7f09bfb5073010c90ae99a7e4f24f7f1bb88644b5e15ea0edf90ce1e20050000000100877b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22377a46772d684a3059674d304e484d67624e4e64566e5447784a67346d6976583333555659516365314373222c226f726967696e223a2268747470733a2f2f68616e64666573742e6c6f63616c222c2263726f73734f726967696e223a66616c73657d004730450221009ce505a1461d5fb9dbc8157b38ee38f0bd72fc465845957add1d09df12b612f602207e6b8f73a9e0f05c96919762924ba54cd788c63270bbd676cc8d2237aead41a0",
    ),
];

fn words(signer_key: &str, target: &MandateId) -> String {
    format!(
        "HANDFEST REVOKE v1\nBY human \"Sample\" (key: {signer_key})\nTARGET mandate {target}\nEFFECTIVE 2026-11-25T00:00:00Z\n"
    )
}

fn samples() -> Vec<SignedRevocation> {
    let target = MandateId::parse(&format!("sha256:{}", "ab".repeat(32))).expect("target");
    let mut all: Vec<SignedRevocation> = SAMPLES
        .iter()
        .map(|(signer_key, signature_hex)| SignedRevocation {
            canonical_words: words(signer_key, &target),
            anchor_id: "sample".to_string(),
            assurance: if signer_key.starts_with("ed25519:") {
                "local_key".to_string()
            } else {
                "passkey".to_string()
            },
            actor_kind: "human".to_string(),
            signer_key: (*signer_key).to_string(),
            valid_from: VALID_FROM,
            valid_until: VALID_UNTIL,
            signature_hex: (*signature_hex).to_string(),
        })
        .collect();
    let fixture =
        include_str!("../../handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json");
    all.push(serde_json::from_str(fixture).expect("ssh-sk-p256 fixture"));
    all
}

fn authenticate(authenticator: &AnchorRevocationAuthenticator, signed: &SignedRevocation) {
    let fields = RawEnvelopeFields {
        anchor_id: &signed.anchor_id,
        assurance: &signed.assurance,
        actor_kind: &signed.actor_kind,
        signer_key: &signed.signer_key,
        valid_from: signed.valid_from,
        valid_until: signed.valid_until,
        canonical_words: &signed.canonical_words,
    };
    let verified = authenticator.authenticate_revocation(black_box(fields), &signed.signature_hex);
    black_box(verified.expect("the sample verifies"));
}

/// Median wall-clock time of `runs` calls.
fn median(runs: usize, mut call: impl FnMut()) -> Duration {
    let mut times: Vec<Duration> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            call();
            start.elapsed()
        })
        .collect();
    times.sort();
    times[runs / 2]
}

struct Measured {
    decision: Duration,
    structural: Duration,
}

/// Times a permitted decision and a structural read over `rows` genuine unrelated revocations.
fn measure_ledger(rows: u32) -> Measured {
    let root = Ed25519Keypair::from_secret_bytes([1; 32]);
    let agent = Ed25519Keypair::from_secret_bytes([2; 32]).key_id();
    let grant = format!(
        "HANDFEST v1\nFROM human \"Root\" (key: {})\nTO agent \"Bot\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\n",
        root.key_id()
    );
    let grant: SignedMandate = root
        .sign_mandate(&grant, "sample", VALID_FROM, VALID_UNTIL)
        .expect("sign grant");
    let chain = handfest_anchors::verify_chain(&[grant]).expect("verify grant");
    let request = ActionRequest {
        actor_key: agent,
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "org/app".to_string(),
    };

    let dir = tempfile::tempdir().expect("temporary directory");
    let mut ledger = SqliteLedger::open(dir.path().join("cost.sqlite"))
        .expect("open ledger")
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
    let signer_key = root.key_id().to_string();
    for row in 0..rows {
        let target = MandateId::sha256(&row.to_be_bytes());
        let signed = root
            .sign_revocation(
                &words(&signer_key, &target),
                "sample",
                VALID_FROM,
                VALID_UNTIL,
            )
            .expect("sign revocation");
        let verified = handfest_anchors::verify_revocation_ed25519(&signed).expect("verify");
        ledger
            .record_revocation(&verified, &signed.signature_hex)
            .expect("record revocation");
    }
    let decision = median(5, || {
        let (verdict, _) = ledger
            .evaluate_and_record(&chain, &request, &VerifiedFacts::new(), VALID_FROM)
            .expect("decide");
        assert_eq!(verdict, Verdict::Permit);
    });
    let structural = median(5, || {
        let stored = ledger.list_stored_revocations().expect("structural read");
        assert_eq!(stored.len(), usize::try_from(rows).expect("row count"));
    });
    Measured {
        decision,
        structural,
    }
}

fn millis(time: Duration) -> f64 {
    time.as_secs_f64() * 1_000.0
}

fn main() {
    if cfg!(debug_assertions) {
        println!("WARNING: not a release build; these figures are not the recorded kind");
    }
    let empty = measure_ledger(0);
    println!("whole decision transaction, ed25519 rows, median of 5");
    println!("rows  decision_ms  structural_read_ms");
    println!(
        "0  {:.2}  {:.2}",
        millis(empty.decision),
        millis(empty.structural)
    );
    let mut structural_per_row = 0.0;
    for rows in ROW_COUNTS {
        let measured = measure_ledger(rows);
        structural_per_row = millis(measured.structural) / f64::from(rows);
        println!(
            "{rows}  {:.2}  {:.2}",
            millis(measured.decision),
            millis(measured.structural)
        );
    }

    println!("\none verification, mean of {VERIFICATIONS}, and derived decision times");
    println!("scheme  verify_ms  10_rows_ms  100_rows_ms  1000_rows_ms  10000_rows_ms  rows_at_5s");
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    for signed in samples() {
        // A sample that does not verify stops the run before it is timed.
        authenticate(&authenticator, &signed);
        let start = Instant::now();
        for _ in 0..VERIFICATIONS {
            authenticate(&authenticator, &signed);
        }
        let verify = millis(start.elapsed()) / f64::from(VERIFICATIONS);
        let per_row = structural_per_row + verify;
        let fixed = millis(empty.decision);
        let scheme = signed.signer_key.split(':').next().unwrap_or_default();
        print!("{scheme}  {verify:.4}");
        for rows in ROW_COUNTS {
            print!("  {:.1}", fixed + per_row * f64::from(rows));
        }
        println!("  {:.0}", (millis(LOCK_WAIT) - fixed) / per_row);
    }
}

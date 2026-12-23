//! Reproducible release-mode microbenchmark harness for Paper 2 (*Systems & Ceremony*).
//!
//! Run via:
//! ```bash
//! cargo run --release --offline --locked -p handfest-cli --example paper2_bench
//! ```
//!
//! Emits a single JSON object containing per-benchmark latency percentiles (`min_us`, `median_us`,
//! `p95_us`, `p99_us`, `mean_us`) across:
//! 1. `handfest-core`: CNL parse/render, narrowing check, 1/3/5-hop `authorize`, revocation parse/ID
//! 2. `handfest-anchors`: pure-Rust verification across Ed25519, PIV Ed25519, FIDO2 Ed25519,
//!    OpenPGP Ed25519, SSH-SK Ed25519, and WebAuthn P-256 (Touch ID / Face ID / Windows Hello)
//! 3. `handfest-ledger`: SQLite `evaluate_and_record` (Permit, Deny, with 10 revocations, revoked
//!    Deny), `verify_integrity` over 100 and 1,000 receipts, and `LedgerCheckpoint` + `AnchoredLedger`

use std::hint::black_box;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use handfest_anchors::{
    format_fido2_ed25519_key_id, openpgp_ed25519_key_id, piv_ed25519_key_id, sign_mandate_with,
    signing_payload, verify_ed25519, verify_fido2_ed25519, verify_openpgp_ed25519,
    verify_piv_ed25519, verify_revocation_ed25519, verify_ssh_sk_ed25519, verify_webauthn_p256,
    AnchorError, AnchorRevocationAuthenticator, CommandOutput, CommandRunner, Ed25519Keypair,
    Fido2AssertionEnvelope, HostPlatform, SignedMandate, WebauthnBridge, WebauthnP256Credential,
    WebauthnP256CredentialFile, WebauthnP256Signer, DEFAULT_FIDO2_RP_ID,
    DEFAULT_MACOS_BIOMETRIC_HELPER, FIDO2_FLAG_UP, MIN_AUTH_DATA_LEN, SSHSIG_NAMESPACE,
    SSH_SK_ED25519_SCHEME, SSH_SK_ED25519_SSH_TYPE,
};
use handfest_core::ast::{parse_rfc3339_utc, Decimal, KeyId, MandateId, Scalar};
use handfest_core::base64::encode_standard;
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::gate::{
    authorize, ActionRequest, QuotaSnapshot, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::lattice::subsumes;
use handfest_core::revocation::{parse_revocation, render_canonical_revocation};
use handfest_core::Verdict;
use handfest_ledger::{
    AnchoredLedger, CheckpointWitness, LedgerCheckpoint, ReceiptLedger, SqliteLedger, WitnessError,
    WitnessPolicy, WitnessProof,
};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use tempfile::TempDir;

const WEBAUTHN_KEY_ID: &str = "webauthn-p256:040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
const WEBAUTHN_DISPATCHER_KEY_ID: &str =
    "ed25519:d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48";
const WEBAUTHN_RESPONSE: &str = r#"{"version":1,"authenticator_data_b64":"qS9bfwm/tQcwEMkK6Zp+TyT38buIZEteFeoO35DOHiAFAAAABw==","client_data_json_b64":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiMHlQTlItcGtZTTZnTHB5ZmpzaTZQR2EyNlY5V3BGaVdDMW9uc1J2R3VaayIsIm9yaWdpbiI6Imh0dHBzOi8vaGFuZGZlc3QubG9jYWwiLCJjcm9zc09yaWdpbiI6ZmFsc2V9","signature_b64":"MEQCICRkoviBPgBymbnAvu+cjW2NF0cLMrugMpwUXwz8YLaDAiBfonItLSUitq75XFH1B3uHenOI13JR8jtTRoSxg5amkw=="}"#;

#[derive(Serialize)]
struct BenchRow {
    name: &'static str,
    iters: usize,
    min_us: f64,
    median_us: f64,
    p95_us: f64,
    p99_us: f64,
    mean_us: f64,
}

#[derive(Serialize)]
struct BenchReport {
    benchmarks: Vec<BenchRow>,
}

fn ts(s: &str) -> i64 {
    parse_rfc3339_utc(s).expect("valid RFC 3339 timestamp")
}

fn measure<F: FnMut()>(name: &'static str, warmup: usize, iters: usize, mut f: F) -> BenchRow {
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed());
    }
    samples.sort_unstable();
    let to_us = |d: Duration| (d.as_nanos() as f64) / 1_000.0;
    let sum_ns: u128 = samples.iter().map(Duration::as_nanos).sum();
    let pct = |p: usize| {
        let idx = ((iters - 1) * p) / 100;
        to_us(samples[idx])
    };
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    BenchRow {
        name,
        iters,
        min_us: round2(to_us(samples[0])),
        median_us: round2(pct(50)),
        p95_us: round2(pct(95)),
        p99_us: round2(pct(99)),
        mean_us: round2((sum_ns as f64) / (iters as f64) / 1_000.0),
    }
}

fn keypair_from_seed(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn build_chain(hops: usize) -> (Vec<VerifiedMandate>, KeyId) {
    let from_ts = ts("2026-11-24T00:00:00Z");
    let until_ts = ts("2026-12-01T00:00:00Z");
    let keys: Vec<Ed25519Keypair> = (0..=hops)
        .map(|i| keypair_from_seed(10 + i as u8))
        .collect();
    let mut chain = Vec::with_capacity(hops);
    let mut parent_id: Option<MandateId> = None;

    for i in 0..hops {
        let remaining = hops - 1 - i;
        let from_kind = if i == 0 { "human" } else { "agent" };
        let parent_line = parent_id.map_or_else(String::new, |pid| format!("PARENT {pid}\n"));
        let res = if i == 0 {
            "\"acme/*\""
        } else {
            "\"acme/payments\""
        };
        let raw = format!(
            "HANDFEST v1\n\
             {parent_line}\
             FROM {from_kind} \"actor-{i}\" (key: {from_key})\n\
             TO agent \"actor-{next}\" (key: {to_key})\n\
             DELEGATION max {remaining} {hop_word}\n\
             ALLOW payments.transfer\n\
             ON account {res}\n\
             WHERE context.time >= 2026-11-24T00:00:00Z\n\
               AND context.time < 2026-12-01T00:00:00Z\n\
               AND amount <= 500.00\n\
               AND currency IN {{\"EUR\", \"USD\"}}\n\
             LIMIT 10000 calls\n\
               AND 1000000.00 USD sum(amount)\n",
            from_key = keys[i].key_id(),
            next = i + 1,
            to_key = keys[i + 1].key_id(),
            hop_word = if remaining == 1 { "hop" } else { "hops" },
        );
        let canon = render_canonical(&parse_mandate(&raw).expect("parse chain link"));
        let signed = keys[i]
            .sign_mandate(&canon, "local-ed25519", from_ts, until_ts)
            .expect("sign chain link");
        let verified = verify_ed25519(&signed).expect("verify chain link");
        parent_id = Some(verified.ast.mandate_id());
        chain.push(verified);
    }
    let actor_key = keys[hops].key_id();
    (chain, actor_key)
}

fn sample_request_and_facts(actor: &KeyId) -> (ActionRequest, VerifiedFacts, i64) {
    let mut facts = VerifiedFacts::new();
    facts.0.insert(
        "amount".to_string(),
        Scalar::Decimal(Decimal::parse("42.50").expect("valid decimal")),
    );
    facts
        .0
        .insert("currency".to_string(), Scalar::Str("USD".to_string()));
    let req = ActionRequest {
        actor_key: actor.clone(),
        action: "payments.transfer".to_string(),
        resource_kind: "account".to_string(),
        resource_id: "acme/payments".to_string(),
    };
    (req, facts, ts("2026-11-25T12:00:00Z"))
}

fn bench_core(out: &mut Vec<BenchRow>) {
    let (chain1, actor1) = build_chain(1);
    let (chain3, actor3) = build_chain(3);
    let (chain5, actor5) = build_chain(5);
    let root_text = render_canonical(&chain3[0].ast);
    let (req1, facts1, now) = sample_request_and_facts(&actor1);
    let (req3, facts3, _) = sample_request_and_facts(&actor3);
    let (req5, facts5, _) = sample_request_and_facts(&actor5);
    let quotas = QuotaSnapshot::default();

    out.push(measure(
        "core.parse_and_render_canonical",
        200,
        2_000,
        || {
            let ast = parse_mandate(black_box(&root_text)).expect("parse");
            let rendered = render_canonical(black_box(&ast));
            black_box(rendered);
        },
    ));

    out.push(measure("core.narrowing_check", 200, 2_000, || {
        let res = subsumes(black_box(&chain3[0].ast), black_box(&chain3[1].ast));
        assert!(res.is_ok());
    }));

    out.push(measure("core.authorize_1hop", 200, 2_000, || {
        let (v, r) = authorize(
            black_box(&chain1),
            black_box(&req1),
            black_box(&facts1),
            black_box(&quotas),
            now,
            None,
        );
        assert_eq!(v, Verdict::Permit);
        black_box(r);
    }));

    out.push(measure("core.authorize_3hop", 200, 2_000, || {
        let (v, r) = authorize(
            black_box(&chain3),
            black_box(&req3),
            black_box(&facts3),
            black_box(&quotas),
            now,
            None,
        );
        assert_eq!(v, Verdict::Permit);
        black_box(r);
    }));

    out.push(measure("core.authorize_5hop", 200, 2_000, || {
        let (v, r) = authorize(
            black_box(&chain5),
            black_box(&req5),
            black_box(&facts5),
            black_box(&quotas),
            now,
            None,
        );
        assert_eq!(v, Verdict::Permit);
        black_box(r);
    }));

    let rev_text = format!(
        "HANDFEST REVOKE v1\n\
         BY human \"actor-0\" (key: {})\n\
         TARGET mandate {}\n\
         EFFECTIVE 2026-11-25T11:00:00Z\n\
         REASON \"compromised delegate\"\n",
        keypair_from_seed(10).key_id(),
        chain1[0].ast.mandate_id(),
    );
    out.push(measure("core.revocation_parse_and_id", 200, 2_000, || {
        let ast = parse_revocation(black_box(&rev_text)).expect("parse revocation");
        let canon = render_canonical_revocation(&ast);
        let id = ast.revocation_id();
        black_box((canon, id));
    }));
}

fn build_piv_signed(seed: u8, from_ts: i64, until_ts: i64) -> SignedMandate {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let from_key = piv_ed25519_key_id(sk.verifying_key().as_bytes());
    let to_key = keypair_from_seed(99).key_id();
    let raw = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {from_key})\nTO agent \"Worker\" (key: {to_key})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/handfest\"\n"
    );
    let canon = render_canonical(&parse_mandate(&raw).expect("parse"));
    let mut signed = SignedMandate {
        canonical_words: canon,
        anchor_id: "piv-ed25519".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: from_key.to_string(),
        valid_from: from_ts,
        valid_until: until_ts,
        signature_hex: String::new(),
    };
    let payload = signing_payload(&signed);
    signed.signature_hex = hex::encode(sk.sign(&payload).to_bytes());
    signed
}

fn build_fido2_signed(seed: u8, from_ts: i64, until_ts: i64) -> SignedMandate {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let from_key = format_fido2_ed25519_key_id(sk.verifying_key().as_bytes()).expect("fido2 keyid");
    let to_key = keypair_from_seed(99).key_id();
    let raw = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {from_key})\nTO agent \"Worker\" (key: {to_key})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/handfest\"\n"
    );
    let canon = render_canonical(&parse_mandate(&raw).expect("parse"));
    let mut signed = SignedMandate {
        canonical_words: canon,
        anchor_id: "yubikey-fido2".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: from_key.to_string(),
        valid_from: from_ts,
        valid_until: until_ts,
        signature_hex: String::new(),
    };
    let payload = signing_payload(&signed);
    let cdh: [u8; 32] = Sha256::digest(&payload).into();
    let mut auth_data = Vec::with_capacity(MIN_AUTH_DATA_LEN);
    auth_data.extend_from_slice(&Sha256::digest(DEFAULT_FIDO2_RP_ID.as_bytes()));
    auth_data.push(FIDO2_FLAG_UP);
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    let mut signed_bytes = Vec::with_capacity(auth_data.len() + 32);
    signed_bytes.extend_from_slice(&auth_data);
    signed_bytes.extend_from_slice(&cdh);
    let sig = sk.sign(&signed_bytes);
    let env = Fido2AssertionEnvelope {
        rp_id: DEFAULT_FIDO2_RP_ID.to_string(),
        auth_data,
        signature: sig.to_bytes(),
    };
    signed.signature_hex = hex::encode(env.encode().expect("encode fido2 envelope"));
    signed
}

fn push_ssh_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("len fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn build_ssh_sk_signed(seed: u8, from_ts: i64, until_ts: i64) -> SignedMandate {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let app = "ssh:handfest";
    let pk_hex = hex::encode(sk.verifying_key().as_bytes());
    let from_key = KeyId::parse(&format!("{SSH_SK_ED25519_SCHEME}:{pk_hex}")).expect("ssh-sk key");
    let to_key = keypair_from_seed(99).key_id();
    let raw = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {from_key})\nTO agent \"Worker\" (key: {to_key})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/handfest\"\n"
    );
    let canon = render_canonical(&parse_mandate(&raw).expect("parse"));
    let mut signed = SignedMandate {
        canonical_words: canon,
        anchor_id: "yubikey-ssh-sk".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: from_key.to_string(),
        valid_from: from_ts,
        valid_until: until_ts,
        signature_hex: String::new(),
    };
    let payload = signing_payload(&signed);
    let msg_hash = Sha512::digest(&payload);
    let mut to_sign = Vec::new();
    to_sign.extend_from_slice(b"SSHSIG");
    push_ssh_bytes(&mut to_sign, SSHSIG_NAMESPACE.as_bytes());
    push_ssh_bytes(&mut to_sign, b"");
    push_ssh_bytes(&mut to_sign, b"sha512");
    push_ssh_bytes(&mut to_sign, &msg_hash);
    let mut sk_signed = Vec::new();
    sk_signed.extend_from_slice(&Sha256::digest(app.as_bytes()));
    sk_signed.push(0x01); // UP flag
    sk_signed.extend_from_slice(&1u32.to_be_bytes());
    sk_signed.extend_from_slice(&Sha256::digest(&to_sign));
    let raw_sig = sk.sign(&sk_signed);

    let mut pk_blob = Vec::new();
    push_ssh_bytes(&mut pk_blob, SSH_SK_ED25519_SSH_TYPE.as_bytes());
    push_ssh_bytes(&mut pk_blob, sk.verifying_key().as_bytes());
    push_ssh_bytes(&mut pk_blob, app.as_bytes());

    let mut sig_blob = Vec::new();
    push_ssh_bytes(&mut sig_blob, SSH_SK_ED25519_SSH_TYPE.as_bytes());
    push_ssh_bytes(&mut sig_blob, &raw_sig.to_bytes());
    sig_blob.push(0x01);
    sig_blob.extend_from_slice(&1u32.to_be_bytes());

    let mut sshsig = Vec::new();
    sshsig.extend_from_slice(b"SSHSIG");
    sshsig.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_bytes(&mut sshsig, &pk_blob);
    push_ssh_bytes(&mut sshsig, SSHSIG_NAMESPACE.as_bytes());
    push_ssh_bytes(&mut sshsig, b"");
    push_ssh_bytes(&mut sshsig, b"sha512");
    push_ssh_bytes(&mut sshsig, &sig_blob);

    signed.signature_hex = hex::encode(sshsig);
    signed
}

fn encode_mpi(raw: &[u8]) -> Vec<u8> {
    let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let trimmed = &raw[first..];
    let bits: u16 = if trimmed.is_empty() {
        0
    } else {
        let leading = u16::from(trimmed[0].leading_zeros() as u8);
        u16::try_from(trimmed.len() * 8).expect("mpi fits u16") - leading
    };
    let mut out = Vec::with_capacity(2 + trimmed.len());
    out.extend_from_slice(&bits.to_be_bytes());
    out.extend_from_slice(trimmed);
    out
}

fn build_openpgp_signed(seed: u8, from_ts: i64, until_ts: i64) -> SignedMandate {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let from_key = openpgp_ed25519_key_id(sk.verifying_key().as_bytes());
    let to_key = keypair_from_seed(99).key_id();
    let raw = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {from_key})\nTO agent \"Worker\" (key: {to_key})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/handfest\"\n"
    );
    let canon = render_canonical(&parse_mandate(&raw).expect("parse"));
    let mut signed = SignedMandate {
        canonical_words: canon,
        anchor_id: "yubikey-openpgp".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: from_key.to_string(),
        valid_from: from_ts,
        valid_until: until_ts,
        signature_hex: String::new(),
    };
    let payload = signing_payload(&signed);
    let hashed_sub = [5u8, 2u8, 0x69, 0x24, 0x00, 0x00];
    let mut header = vec![4, 0x00, 22, 8]; // v4, binary document, EdDSA, SHA-256
    header.extend_from_slice(&(hashed_sub.len() as u16).to_be_bytes());
    header.extend_from_slice(&hashed_sub);

    let mut hasher = Sha256::new();
    hasher.update(&payload);
    hasher.update(&header);
    hasher.update([4u8, 0xff]);
    hasher.update((header.len() as u32).to_be_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let sig = sk.sign(&digest).to_bytes();

    let mut body = header;
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&digest[0..2]);
    body.extend_from_slice(&encode_mpi(&sig[0..32]));
    body.extend_from_slice(&encode_mpi(&sig[32..64]));

    let mut packet = Vec::with_capacity(2 + body.len());
    packet.push(0x80 | (2 << 2));
    packet.push(u8::try_from(body.len()).expect("sig packet fits u8"));
    packet.extend_from_slice(&body);

    signed.signature_hex = hex::encode(packet);
    signed
}

struct RecordedWebauthnHelper;

impl CommandRunner for RecordedWebauthnHelper {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        _stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        assert_eq!(program, DEFAULT_MACOS_BIOMETRIC_HELPER);
        assert!(args.is_empty());
        Ok(CommandOutput {
            stdout: WEBAUTHN_RESPONSE.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }
}

fn build_webauthn_signed() -> SignedMandate {
    let file = WebauthnP256CredentialFile {
        bridge: WebauthnBridge::MacosSecureEnclave,
        rp_id: "handfest.local".to_string(),
        credential_id_b64: "aGVsbG8tY3JlZC0wMQ==".to_string(),
        key_id: WEBAUTHN_KEY_ID.to_string(),
        helper: None,
    };
    let cred = WebauthnP256Credential::from_file(&file).expect("valid webauthn credential");
    let signer = WebauthnP256Signer::new(RecordedWebauthnHelper, cred, HostPlatform::Macos)
        .expect("macos signer");
    let words = format!(
        "HANDFEST v1\n\
         FROM human \"Valentin\" (key: {WEBAUTHN_KEY_ID})\n\
         TO agent \"Dispatcher\" (key: {WEBAUTHN_DISPATCHER_KEY_ID})\n\
         DELEGATION max 1 hop\n\
         ALLOW git.pr.merge\n\
         ON repo \"feedback-loop-ai/*\"\n"
    );
    sign_mandate_with(
        &signer,
        &words,
        "biometric-webauthn",
        ts("2026-11-24T17:00:00Z"),
        ts("2026-11-25T01:00:00Z"),
    )
    .expect("sign webauthn mandate")
}

fn bench_anchors(out: &mut Vec<BenchRow>) {
    let from_ts = ts("2026-11-24T00:00:00Z");
    let until_ts = ts("2026-12-01T00:00:00Z");

    let kp = keypair_from_seed(42);
    let to_key = keypair_from_seed(99).key_id();
    let raw = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {})\nTO agent \"Worker\" (key: {to_key})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/handfest\"\n",
        kp.key_id()
    );
    let ed_signed = kp
        .sign_mandate(&raw, "local-ed25519", from_ts, until_ts)
        .expect("sign ed25519");
    let piv_signed = build_piv_signed(43, from_ts, until_ts);
    let fido2_signed = build_fido2_signed(44, from_ts, until_ts);
    let openpgp_signed = build_openpgp_signed(45, from_ts, until_ts);
    let ssh_sk_signed = build_ssh_sk_signed(46, from_ts, until_ts);
    let webauthn_signed = build_webauthn_signed();

    out.push(measure("anchor.verify_ed25519", 100, 1_000, || {
        assert!(verify_ed25519(black_box(&ed_signed)).is_ok());
    }));
    out.push(measure("anchor.verify_piv_ed25519", 100, 1_000, || {
        assert!(verify_piv_ed25519(black_box(&piv_signed)).is_ok());
    }));
    out.push(measure("anchor.verify_fido2_ed25519", 100, 1_000, || {
        assert!(verify_fido2_ed25519(black_box(&fido2_signed)).is_ok());
    }));
    out.push(measure("anchor.verify_openpgp_ed25519", 100, 1_000, || {
        assert!(verify_openpgp_ed25519(black_box(&openpgp_signed)).is_ok());
    }));
    out.push(measure("anchor.verify_ssh_sk_ed25519", 100, 1_000, || {
        assert!(verify_ssh_sk_ed25519(black_box(&ssh_sk_signed)).is_ok());
    }));
    out.push(measure("anchor.verify_webauthn_p256", 50, 300, || {
        assert!(verify_webauthn_p256(black_box(&webauthn_signed)).is_ok());
    }));
}

struct LocalSha256Witness;

impl CheckpointWitness for LocalSha256Witness {
    fn witness_kind(&self) -> &'static str {
        "local-sha256-bench"
    }

    fn anchor(&self, checkpoint: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        let digest = checkpoint.checkpoint_digest();
        let proof_bytes_b64 = encode_standard(&Sha256::digest(digest));
        Ok(WitnessProof {
            witness_kind: self.witness_kind().to_string(),
            checkpoint_digest_hex: checkpoint.checkpoint_digest_hex(),
            proof_bytes_b64,
            anchored_at: checkpoint.timestamp,
        })
    }

    fn verify(
        &self,
        checkpoint: &LedgerCheckpoint,
        proof: &WitnessProof,
    ) -> Result<(), WitnessError> {
        let expected = encode_standard(&Sha256::digest(checkpoint.checkpoint_digest()));
        if proof.proof_bytes_b64 == expected {
            Ok(())
        } else {
            Err(WitnessError::VerificationFailed(
                "digest mismatch".to_string(),
            ))
        }
    }
}

fn sign_verified_revocation(
    kp: &Ed25519Keypair,
    target: MandateId,
    from_ts: i64,
    until_ts: i64,
) -> (VerifiedRevocation, String) {
    let raw = format!(
        "HANDFEST REVOKE v1\nBY human \"actor-0\" (key: {})\nTARGET mandate {target}\nEFFECTIVE 2026-11-25T11:00:00Z\nREASON \"bench\"\n",
        kp.key_id()
    );
    let signed = kp
        .sign_revocation(&raw, "local-ed25519", from_ts, until_ts)
        .expect("sign revocation");
    let sig_hex = signed.signature_hex.clone();
    let vr = verify_revocation_ed25519(&signed).expect("verify revocation");
    (vr, sig_hex)
}

fn bench_ledger_revocations(
    dir: &TempDir,
    chain: &[VerifiedMandate],
    req_ok: &ActionRequest,
    facts: &VerifiedFacts,
    now: i64,
    out: &mut Vec<BenchRow>,
) {
    let rev_path = dir.path().join("rev.sqlite");
    let mut rev_ledger = SqliteLedger::open(&rev_path)
        .expect("open rev ledger")
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
    let root_kp = keypair_from_seed(10);
    let from_ts = ts("2026-11-24T00:00:00Z");
    let until_ts = ts("2026-12-01T00:00:00Z");
    for i in 0..10u8 {
        let fake_target = MandateId::sha256(&[i; 32]);
        let (vr, sig_hex) = sign_verified_revocation(&root_kp, fake_target, from_ts, until_ts);
        rev_ledger
            .record_revocation(&vr, &sig_hex)
            .expect("record unrelated revocation");
    }
    out.push(measure(
        "ledger.evaluate_and_record_with_10_revocations",
        10,
        100,
        || {
            let (v, r) = rev_ledger
                .evaluate_and_record(black_box(chain), black_box(req_ok), black_box(facts), now)
                .expect("eval with revocations");
            assert_eq!(v, Verdict::Permit);
            black_box(r);
        },
    ));

    let (active_vr, active_sig) =
        sign_verified_revocation(&root_kp, chain[0].ast.mandate_id(), from_ts, until_ts);
    rev_ledger
        .record_revocation(&active_vr, &active_sig)
        .expect("record active revocation");
    out.push(measure(
        "ledger.evaluate_and_record_revoked_deny",
        10,
        100,
        || {
            let (v, r) = rev_ledger
                .evaluate_and_record(black_box(chain), black_box(req_ok), black_box(facts), now)
                .expect("eval revoked");
            assert!(matches!(v, Verdict::Deny { .. }));
            black_box(r);
        },
    ));
}

fn bench_ledger(out: &mut Vec<BenchRow>) {
    let dir = TempDir::new().expect("tempdir");
    let (chain, actor) = build_chain(2);
    let (req_ok, facts, now) = sample_request_and_facts(&actor);
    let mut req_deny = req_ok.clone();
    req_deny.resource_id = "other/forbidden".to_string();

    let permit_path = dir.path().join("permit.sqlite");
    let mut ledger = SqliteLedger::open(&permit_path).expect("open permit ledger");
    out.push(measure(
        "ledger.evaluate_and_record_permit",
        10,
        100,
        || {
            let (v, r) = ledger
                .evaluate_and_record(
                    black_box(&chain),
                    black_box(&req_ok),
                    black_box(&facts),
                    now,
                )
                .expect("eval permit");
            assert_eq!(v, Verdict::Permit);
            black_box(r);
        },
    ));

    let deny_path = dir.path().join("deny.sqlite");
    let mut deny_ledger = SqliteLedger::open(&deny_path).expect("open deny ledger");
    out.push(measure("ledger.evaluate_and_record_deny", 10, 100, || {
        let (v, r) = deny_ledger
            .evaluate_and_record(
                black_box(&chain),
                black_box(&req_deny),
                black_box(&facts),
                now,
            )
            .expect("eval deny");
        assert!(matches!(v, Verdict::Deny { .. }));
        black_box(r);
    }));

    bench_ledger_revocations(&dir, &chain, &req_ok, &facts, now, out);

    let audit100_path = dir.path().join("audit100.sqlite");
    let mut audit100 = SqliteLedger::open(&audit100_path).expect("open audit100");
    for _ in 0..100 {
        let (v, _) = audit100
            .evaluate_and_record(&chain, &req_ok, &facts, now)
            .expect("seed");
        assert_eq!(v, Verdict::Permit);
    }
    drop(audit100);
    out.push(measure("ledger.audit_100_receipts", 5, 50, || {
        let ro = SqliteLedger::open_read_only(&audit100_path).expect("open ro");
        assert_eq!(ro.verify_integrity().expect("verify"), 100);
    }));

    let audit1k_path = dir.path().join("audit1k.sqlite");
    let mut audit1k = SqliteLedger::open(&audit1k_path).expect("open audit1k");
    for _ in 0..1_000 {
        let (v, _) = audit1k
            .evaluate_and_record(&chain, &req_ok, &facts, now)
            .expect("seed");
        assert_eq!(v, Verdict::Permit);
    }
    drop(audit1k);
    out.push(measure("ledger.audit_1000_receipts", 3, 20, || {
        let ro = SqliteLedger::open_read_only(&audit1k_path).expect("open ro");
        assert_eq!(ro.verify_integrity().expect("verify"), 1_000);
    }));

    let anchored_path = dir.path().join("anchored.sqlite");
    let sidecar_path = dir.path().join("anchored.checkpoints.jsonl");
    let inner = SqliteLedger::open(&anchored_path).expect("open anchored");
    let mut anchored = AnchoredLedger::with_checkpoint_file(
        inner,
        LocalSha256Witness,
        WitnessPolicy::SyncStrict,
        &sidecar_path,
    )
    .expect("create anchored ledger");
    out.push(measure(
        "ledger.anchored_permit_sync_strict",
        10,
        50,
        || {
            let (v, r) = anchored
                .evaluate_and_record(
                    black_box(&chain),
                    black_box(&req_ok),
                    black_box(&facts),
                    now,
                )
                .expect("anchored permit");
            assert_eq!(v, Verdict::Permit);
            black_box(r);
        },
    ));
    out.push(measure("ledger.verify_witness_checkpoints", 5, 30, || {
        let n = anchored
            .verify_witness_checkpoints()
            .expect("verify checkpoints");
        assert!(n >= 50);
    }));
}

fn main() {
    let mut benchmarks = Vec::new();
    bench_core(&mut benchmarks);
    bench_anchors(&mut benchmarks);
    bench_ledger(&mut benchmarks);
    let report = BenchReport { benchmarks };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("serialize bench report")
    );
}

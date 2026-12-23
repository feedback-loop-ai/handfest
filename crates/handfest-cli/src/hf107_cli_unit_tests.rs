//! Verified evidence checks on the CLI revocation loaders, clock and ledger classifiers (HF-107).

use super::*;
use std::collections::BTreeMap;

use handfest_anchors::{
    format_fido2_ed25519_key_id, revocation_signing_payload, verify_revocation, AnchorError,
    Ed25519Keypair, SignedRevocation, DEFAULT_FIDO2_RP_ID,
};
use handfest_core::ast::{ActorDecl, KeyId, MandateId};
use handfest_core::evidence::{
    check_revocation_binding, CheckedRevocationEnvelopeView, ClaimSource, EnvelopeProofView,
    EvidenceBindingError, EvidenceDecision, EvidenceRequirement, EvidenceStatus,
};
use handfest_core::gate::{ProofShapeError, RevocationProofError};
use handfest_core::revocation::{
    render_canonical_revocation, RevocationAst, RevocationId, RevocationTarget,
};
use handfest_core::{ActorKind, AssuranceLevel};
use handfest_ledger::LedgerError;

use super::shared_fixtures::build_fido2_assertion_hex;
use crate::revoke::{
    admit_revocation_files, verify_stored_revocations_signatures, EnvelopeError, RevocationError,
};

fn kp(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn make_fido_rev(
    fido: &Ed25519Keypair,
    target: MandateId,
    reason: &str,
    flags: u8,
    counter: u32,
    vf: i64,
    vu: i64,
) -> SignedRevocation {
    let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let ast = RevocationAst::new(
        ActorDecl::new(ActorKind::Human, "Alice", key.clone(), BTreeMap::new()).unwrap(),
        RevocationTarget::Mandate(target),
        1_795_543_200,
        Some(reason.into()),
    )
    .unwrap();
    let mut r = SignedRevocation {
        canonical_words: render_canonical_revocation(&ast),
        anchor_id: "fido-cli".into(),
        assurance: "passkey".into(),
        actor_kind: "human".into(),
        signer_key: key.to_string(),
        valid_from: vf,
        valid_until: vu,
        signature_hex: String::new(),
    };
    r.signature_hex = build_fido2_assertion_hex(
        fido,
        DEFAULT_FIDO2_RP_ID,
        flags,
        counter,
        &revocation_signing_payload(&r),
    );
    r
}

fn xor_last_byte(hex: &str) -> String {
    let n = hex.len();
    let last = u8::from_str_radix(&hex[n - 2..], 16).unwrap() ^ 1;
    format!("{}{:02x}", &hex[..n - 2], last)
}

fn check_r_bind(
    r: &SignedRevocation,
    vr: &handfest_core::gate::VerifiedRevocation,
) -> Result<(), EvidenceBindingError> {
    let k = KeyId::parse(&r.signer_key).unwrap();
    let v = CheckedRevocationEnvelopeView::new(
        &r.canonical_words,
        EnvelopeProofView {
            anchor_id: &r.anchor_id,
            assurance: AssuranceLevel::Passkey,
            actor_kind: ActorKind::Human,
            signer_key: &k,
            valid_from: r.valid_from,
            valid_until: r.valid_until,
        },
        &r.signature_hex,
    )?;
    check_revocation_binding(&v, vr)
}

fn stored_refusal(err: &RevocationError) -> (RevocationId, &AnchorError) {
    match err {
        RevocationError::StoredSignature { id, source } => (*id, source),
        other => panic!("expected StoredSignature refusal, got {other:?}"),
    }
}

#[test]
fn hf107_stored_signature_refusal() {
    let fido = kp(0x41);
    let r1 = make_fido_rev(
        &fido,
        MandateId::sha256(b"m1"),
        "one",
        0x01,
        1,
        1_795_540_000,
        1_795_550_000,
    );
    let r2 = make_fido_rev(
        &fido,
        MandateId::sha256(b"m2"),
        "two",
        0x05,
        2,
        1_795_540_000,
        1_795_550_000,
    );
    let mut ledger = SqliteLedger::open_in_memory().unwrap();
    let vr1 = verify_revocation(&r1).unwrap();
    let vr2 = verify_revocation(&r2).unwrap();
    let id1 = ledger.record_revocation(&vr1, &r1.signature_hex).unwrap();
    let id2 = ledger.record_revocation(&vr2, &r2.signature_hex).unwrap();
    let stored = ledger.list_stored_revocations().unwrap();
    assert_eq!(stored.len(), 2);

    // Both orders succeed and recover fresh evidence by position
    for (a, b, exp_a, exp_b) in [
        (&stored[0], &stored[1], &r1, &r2),
        (&stored[1], &stored[0], &r2, &r1),
    ] {
        let out = verify_stored_revocations_signatures(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(out[0].0, a.revocation_id);
        assert_eq!(out[1].0, b.revocation_id);
        assert_eq!(check_r_bind(exp_a, &out[0].1), Ok(()));
        assert_eq!(check_r_bind(exp_b, &out[1].1), Ok(()));
    }

    // Tamper only row 2 last signature byte by XOR 1 -> returns row 2 ID & InvalidSignature("signature error")
    let mut bad_row2 = stored[1].clone();
    bad_row2.signature_hex = xor_last_byte(&bad_row2.signature_hex);
    let err2 =
        verify_stored_revocations_signatures(&[stored[0].clone(), bad_row2.clone()]).unwrap_err();
    assert_eq!(
        stored_refusal(&err2),
        (
            id2,
            &AnchorError::InvalidSignature("signature error".into())
        )
    );
    assert_eq!(err2.to_string(), format!("stored revocation {id2} failed cryptographic verification: invalid anchor signature: signature error"));

    // Batch 2: X (bad FIDO2 sig) vs Y (unknown scheme 'hf107unknown') in BOTH orders
    let mut x = stored[0].clone();
    x.signature_hex = xor_last_byte(&x.signature_hex);
    let mut y = stored[1].clone();
    y.verified.proof.signer_key = KeyId::new("hf107unknown", "fixture").unwrap();
    let ex_single = verify_stored_revocations_signatures(std::slice::from_ref(&x)).unwrap_err();
    assert_eq!(
        stored_refusal(&ex_single),
        (
            id1,
            &AnchorError::InvalidSignature("signature error".into())
        )
    );
    let ey_single = verify_stored_revocations_signatures(std::slice::from_ref(&y)).unwrap_err();
    assert_eq!(
        stored_refusal(&ey_single),
        (
            id2,
            &AnchorError::UnsupportedKeyScheme("hf107unknown".into())
        )
    );
    assert_eq!(ey_single.to_string(), format!("stored revocation {id2} failed cryptographic verification: unsupported anchor key scheme 'hf107unknown'"));

    let err_xy = verify_stored_revocations_signatures(&[x.clone(), y.clone()]).unwrap_err();
    assert_eq!(
        stored_refusal(&err_xy),
        (
            id1,
            &AnchorError::InvalidSignature("signature error".into())
        )
    );
    let err_yx = verify_stored_revocations_signatures(&[y, x]).unwrap_err();
    assert_eq!(
        stored_refusal(&err_yx),
        (
            id2,
            &AnchorError::UnsupportedKeyScheme("hf107unknown".into())
        )
    );

    // Restore original rows -> both orders pass again
    assert_eq!(
        verify_stored_revocations_signatures(&[stored[0].clone(), stored[1].clone()])
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        verify_stored_revocations_signatures(&[stored[1].clone(), stored[0].clone()])
            .unwrap()
            .len(),
        2
    );
}

fn assert_io_file_refusal(err: &RevocationError, expected: &Path) {
    match err {
        RevocationError::Envelope(EnvelopeError::Read { path, source }) => {
            assert_eq!(path, expected);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            assert_eq!(
                err.to_string(),
                format!("failed to read '{}': {source}", expected.display())
            );
        }
        other => panic!("expected Io refusal, got {other:?}"),
    }
}

fn assert_json_file_refusal(err: &RevocationError, expected: &Path) {
    match err {
        RevocationError::Envelope(EnvelopeError::Json { path, source, .. }) => {
            assert_eq!(path, expected);
            assert_eq!(source.line(), 1);
            assert_eq!(source.column(), 2);
            assert_eq!(
                err.to_string(),
                format!(
                    "invalid SignedRevocation JSON in '{}': {source}",
                    expected.display()
                )
            );
        }
        other => panic!("expected Json refusal, got {other:?}"),
    }
}

fn assert_anchor_file_refusal(err: &RevocationError, expected: &Path) {
    match err {
        RevocationError::Signature { path, source } => {
            assert_eq!(path, expected);
            assert_eq!(
                **source,
                AnchorError::InvalidSignature("signature error".into())
            );
            assert_eq!(
                err.to_string(),
                format!(
                    "revocation signature verification failed for '{}': {source}",
                    expected.display()
                )
            );
        }
        other => panic!("expected Anchor refusal, got {other:?}"),
    }
}

fn assert_proof_file_refusal(err: &RevocationError, expected: &Path) {
    match err {
        RevocationError::Proof { path, source } => {
            assert_eq!(path, expected);
            assert_eq!(
                **source,
                RevocationProofError::ProofShape(ProofShapeError::InvertedValidityWindow {
                    valid_from: 150,
                    valid_until: 150,
                })
            );
            assert_eq!(
                err.to_string(),
                format!(
                    "invalid revocation proof in '{}': {source}",
                    expected.display()
                )
            );
        }
        other => panic!("expected Proof refusal, got {other:?}"),
    }
}

#[test]
fn hf107_file_refusals_and_ledger_classifiers() {
    let dir = tempfile::TempDir::new().unwrap();
    let alice = kp(0x11);
    let mk_ed = |reason: &str, vf: i64, vu: i64| {
        let ast = RevocationAst::new(
            ActorDecl::new(ActorKind::Human, "Alice", alice.key_id(), BTreeMap::new()).unwrap(),
            RevocationTarget::Mandate(MandateId::sha256(b"m1")),
            1_795_543_200,
            Some(reason.into()),
        )
        .unwrap();
        alice
            .sign_revocation(&render_canonical_revocation(&ast), "a-ed", vf, vu)
            .unwrap()
    };
    let valid_p = dir.path().join("valid.json");
    fs::write(
        &valid_p,
        serde_json::to_string(&mk_ed("ok", 100, 200)).unwrap(),
    )
    .unwrap();
    let missing_p = dir.path().join("missing.json");
    let bad_json_p = dir.path().join("bad.json");
    fs::write(&bad_json_p, "{not-json").unwrap();
    let bad_sig_p = dir.path().join("badsig.json");
    let mut bs = mk_ed("bs", 100, 200);
    bs.signature_hex = xor_last_byte(&bs.signature_hex);
    fs::write(&bad_sig_p, serde_json::to_string(&bs).unwrap()).unwrap();
    let eq_proof_p = dir.path().join("eqproof.json");
    fs::write(
        &eq_proof_p,
        serde_json::to_string(&mk_ed("eq", 150, 150)).unwrap(),
    )
    .unwrap();

    for paths in [
        vec![missing_p.clone()],
        vec![valid_p.clone(), missing_p.clone()],
    ] {
        let err = admit_revocation_files(&paths).unwrap_err();
        assert_io_file_refusal(&err, &missing_p);
    }
    for paths in [
        vec![bad_json_p.clone()],
        vec![valid_p.clone(), bad_json_p.clone()],
    ] {
        let err = admit_revocation_files(&paths).unwrap_err();
        assert_json_file_refusal(&err, &bad_json_p);
    }
    for paths in [
        vec![bad_sig_p.clone()],
        vec![valid_p.clone(), bad_sig_p.clone()],
    ] {
        let err = admit_revocation_files(&paths).unwrap_err();
        assert_anchor_file_refusal(&err, &bad_sig_p);
    }
    for paths in [
        vec![eq_proof_p.clone()],
        vec![valid_p.clone(), eq_proof_p.clone()],
    ] {
        let err = admit_revocation_files(&paths).unwrap_err();
        assert_proof_file_refusal(&err, &eq_proof_p);
    }
}

fn unpinned() -> handfest_pep::TrustFlags {
    handfest_pep::TrustFlags {
        unpinned: true,
        ..Default::default()
    }
}

fn assert_cmd_check_refusal_paths(
    dir: &tempfile::TempDir,
    chain_p: &std::path::Path,
    valid_actor: &str,
) {
    let direct_args = |actor_key: &str,
                       now: &str,
                       chain: Vec<std::path::PathBuf>,
                       ledger: std::path::PathBuf|
     -> crate::check::CheckArgs {
        crate::check::CheckArgs {
            ledger,
            chain,
            actor_key: actor_key.into(),
            source: crate::check::CheckSource::Direct {
                action: "git.read".into(),
                resource_kind: "repo".into(),
                resource_id: "org/app".into(),
                facts: "{}".into(),
            },
            now: now.into(),
            require_existing_ledger: false,
            revocations: Vec::new(),
            witness: crate::witness::WitnessMode::None,
            trust: unpinned(),
        }
    };
    let invalid_actor = crate::check::cmd_check(&direct_args(
        "NoColon",
        "2026-11-24T18:00:00Z",
        vec![chain_p.to_path_buf()],
        dir.path().join("unused-actor.sqlite"),
    ))
    .unwrap_err();
    assert_eq!(
        invalid_actor,
        "invalid --actor-key 'NoColon': invalid key id: expected '<scheme>:<value>'"
    );
    let invalid_now = crate::check::cmd_check(&direct_args(
        valid_actor,
        "bad",
        vec![chain_p.to_path_buf()],
        dir.path().join("unused-now.sqlite"),
    ))
    .unwrap_err();
    assert_eq!(
        invalid_now,
        "invalid --now 'bad': invalid RFC 3339 UTC timestamp: bad"
    );
    let tampered_p = dir.path().join("tampered-chain.json");
    let mut tampered: handfest_anchors::SignedMandate =
        serde_json::from_slice(&fs::read(chain_p).unwrap()).unwrap();
    tampered.signature_hex = xor_last_byte(&tampered.signature_hex);
    fs::write(&tampered_p, serde_json::to_string(&tampered).unwrap()).unwrap();
    let tampered_err = crate::check::cmd_check(&direct_args(
        valid_actor,
        "2026-11-24T18:00:00Z",
        vec![tampered_p],
        dir.path().join("unused-chain.sqlite"),
    ))
    .unwrap_err();
    assert_eq!(
        tampered_err,
        "signature verification failed: chain hop 0: invalid anchor signature: signature error"
    );
    let ledger_dir = dir.path().join("ledger-dir");
    fs::create_dir_all(&ledger_dir).unwrap();
    let open_err = crate::check::cmd_check(&direct_args(
        valid_actor,
        "2026-11-24T18:00:00Z",
        vec![chain_p.to_path_buf()],
        ledger_dir.clone(),
    ))
    .unwrap_err();
    assert_eq!(
        open_err,
        format!(
            "failed to open ledger '{p}': ledger storage error: unable to open database file: {p}",
            p = ledger_dir.display()
        )
    );
}

/// A host clock no timestamp can hold refuses verification instead of judging the supplied
/// revocation at some other time. Read as zero, the revoked chain would look valid.
#[test]
fn hf107_verify_refuses_unusable_system_clock() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let dir = tempfile::TempDir::new().unwrap();
    let signer = kp(0x11);
    let key = signer.key_id();
    let words = format!(
        "HANDFEST v1\nFROM human \"Alice\" (key: {key})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n",
        kp(0x22).key_id()
    );
    let mandate = handfest_core::cnl::parse_mandate(&words).unwrap();
    let signed = signer.sign_mandate(&words, "anchor-cli", 100, 200).unwrap();
    let revocation = format!(
        "HANDFEST REVOKE v1\nBY human \"Alice\" (key: {key})\nTARGET mandate {}\nEFFECTIVE 2001-01-01T00:00:00Z\n",
        mandate.mandate_id()
    );
    let revoked = signer
        .sign_revocation(&revocation, "anchor-cli", 100, 200)
        .unwrap();
    let (chain, file) = (dir.path().join("chain.json"), dir.path().join("rev.json"));
    fs::write(&chain, serde_json::to_string(&signed).unwrap()).unwrap();
    fs::write(&file, serde_json::to_string(&revoked).unwrap()).unwrap();
    let verify_args = |revocations: Vec<PathBuf>, now: Option<&str>| VerifyArgs {
        signed: vec![chain.clone()],
        revocations,
        ledger: None,
        now: now.map(str::to_string),
        profiles: Vec::new(),
    };
    let env = Environment::default();
    let verify = |now: Option<&str>, clock: fn() -> SystemTime| {
        let args = verify_args(vec![file.clone()], now);
        verify_with_clock(&args, &env, clock)
            .unwrap_err()
            .to_string()
    };
    let before: fn() -> SystemTime = || UNIX_EPOCH - Duration::from_secs(1);
    let after: fn() -> SystemTime = || UNIX_EPOCH + Duration::from_secs(253_402_300_800);
    assert_eq!(
        verify(None, before),
        "system clock before Unix epoch: second time provided was later than self"
    );
    assert_eq!(
        verify(None, after),
        "system clock timestamp 253402300800 outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
    );
    for refusal in [
        verify(None, SystemTime::now),
        verify(Some("2026-11-24T18:00:00Z"), before),
    ] {
        assert!(
            refusal.starts_with("mandate chain revoked: hop 0: "),
            "{refusal}"
        );
    }
    // With no revocation to judge, the clock is not needed.
    verify_with_clock(&verify_args(Vec::new(), None), &env, before).unwrap();
}

#[test]
fn hf107_cli_error_propagation() {
    let dir = tempfile::TempDir::new().unwrap();
    let signer = kp(0x11);
    let actor = kp(0x22);
    let words = format!(
        "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n",
        signer.key_id(),
        actor.key_id()
    );
    let canonical =
        handfest_core::cnl::render_canonical(&handfest_core::cnl::parse_mandate(&words).unwrap());
    let signed = signer
        .sign_mandate(&canonical, "anchor-cli", 100, 200)
        .unwrap();
    let chain_p = dir.path().join("chain.json");
    fs::write(&chain_p, serde_json::to_string(&signed).unwrap()).unwrap();
    let missing_rev = dir.path().join("missing-revocation.json");
    assert_cmd_check_refusal_paths(&dir, &chain_p, &actor.key_id().to_string());
    let args = crate::check::CheckArgs {
        ledger: dir.path().join("unused.sqlite"),
        chain: vec![chain_p],
        actor_key: actor.key_id().to_string(),
        source: crate::check::CheckSource::Direct {
            action: "git.read".into(),
            resource_kind: "repo".into(),
            resource_id: "org/app".into(),
            facts: "{}".into(),
        },
        now: "2026-11-24T18:00:00Z".into(),
        require_existing_ledger: false,
        revocations: vec![missing_rev.clone()],
        witness: crate::witness::WitnessMode::None,
        trust: unpinned(),
    };
    let check_err = crate::check::cmd_check(&args).unwrap_err();
    assert_eq!(
        check_err,
        format!(
            "failed to read '{}': No such file or directory (os error 2)",
            missing_rev.display()
        )
    );

    let db_path = dir.path().join("stored.sqlite");
    let ast = RevocationAst::new(
        ActorDecl::new(ActorKind::Human, "Alice", signer.key_id(), BTreeMap::new()).unwrap(),
        RevocationTarget::Mandate(MandateId::sha256(b"m1")),
        1_795_543_200,
        Some("stored-bad".into()),
    )
    .unwrap();
    let stored = signer
        .sign_revocation(&render_canonical_revocation(&ast), "a-ed", 100, 200)
        .unwrap();
    let verified = verify_revocation(&stored).unwrap();
    let bad_sig = xor_last_byte(&stored.signature_hex);
    let mut ledger = SqliteLedger::open(&db_path).unwrap();
    let rid = ledger.record_revocation(&verified, &bad_sig).unwrap();
    drop(ledger);
    let stored_err = collect_revocations(&[], Some(&db_path))
        .unwrap_err()
        .to_string();
    assert_eq!(
        stored_err,
        format!(
            "stored revocation {rid} failed cryptographic verification: invalid anchor signature: signature error"
        )
    );
}

#[test]
fn hf107_ledger_classifiers() {
    // All three CLI classifiers for RevocationEvidenceBindingMismatch + original controls
    let mm = LedgerError::RevocationEvidenceBindingMismatch;
    let ig = LedgerError::Integrity("corrupt".into());
    assert_eq!(
        crate::check::classify_existing_ledger_open_error(&mm),
        "invalid_ledger"
    );
    assert_eq!(
        crate::check::classify_existing_ledger_open_error(&ig),
        "invalid_ledger"
    );
    assert_eq!(
        crate::witness::classify_witness_audit_error(&mm),
        "integrity_or_rollback_mismatch"
    );
    assert_eq!(
        crate::witness::classify_witness_audit_error(&ig),
        "integrity_or_rollback_mismatch"
    );
    assert_eq!(
        crate::witness::classify_ledger_open_audit_error(&mm),
        "invalid_or_corrupt_ledger"
    );
    assert_eq!(
        crate::witness::classify_ledger_open_audit_error(&ig),
        "invalid_or_corrupt_ledger"
    );
}

fn check_cutoff_winner(
    row: &handfest_core::gate::VerifiedRevocation,
    expected: &SignedRevocation,
    other: &SignedRevocation,
    inputs: super::shared_fixtures::cutoffs::Input,
) {
    use super::shared_fixtures::cutoffs::T;
    use handfest_core::gate::VerifiedAnchorProof;
    let signer_key = KeyId::parse(
        "fido2-ed25519:db995fe25169d141cab9bbba92baa01f9f2e1ece7df4cb2ac05190f37fcc1f9d",
    )
    .unwrap();
    let proof = VerifiedAnchorProof {
        anchor_id: "hf107-cutoff".into(),
        assurance: AssuranceLevel::Passkey,
        actor_kind: ActorKind::Human,
        signer_key: signer_key.clone(),
        valid_from: T + inputs.0,
        valid_until: T + inputs.1,
    };
    assert_eq!(row.proof, proof);
    assert_eq!(check_r_bind(expected, row), Ok(()));
    let mismatch =
        if expected.valid_from == other.valid_from && expected.valid_until == other.valid_until {
            EvidenceBindingError::WrongEnvelope
        } else {
            EvidenceBindingError::InconsistentProof
        };
    assert_eq!(check_r_bind(other, row), Err(mismatch));
    assert_eq!(
        row.inspect(EvidenceRequirement::UserPresence),
        Ok(EvidenceStatus::Verified)
    );
    assert_eq!(
        row.satisfies(EvidenceRequirement::UserPresence),
        Ok(EvidenceDecision::Satisfied)
    );
    let uv = if inputs.2 == 5 {
        EvidenceStatus::ClaimedOnly {
            source: ClaimSource::SignedAuthenticatorFlag {
                signer_key,
                anchor_id: "hf107-cutoff".into(),
            },
        }
    } else {
        EvidenceStatus::Absent
    };
    assert_eq!(row.inspect(EvidenceRequirement::UserVerification), Ok(uv));
    assert_eq!(
        row.satisfies(EvidenceRequirement::UserVerification),
        Ok(EvidenceDecision::Unsatisfied)
    );
}

#[test]
fn hf107_cli_cutoffs_self_renunciation_all_sources() {
    use super::shared_fixtures::cutoffs::{cases, signed};
    let dir = tempfile::tempdir().unwrap();
    for pair in cases() {
        let file = dir.path().join(format!("{}.json", pair.name));
        let db = dir.path().join(format!("{}.sqlite", pair.name));
        let f = signed(pair.file);
        let l = signed(pair.ledger);
        let fresh = verify_revocation(&l).unwrap();
        check_cutoff_winner(&fresh, &l, &f, pair.ledger);
        fs::write(&file, serde_json::to_vec_pretty(&f).unwrap()).unwrap();
        {
            let mut ledger = SqliteLedger::open(&db).unwrap();
            ledger.record_revocation(&fresh, &l.signature_hex).unwrap();
            let list = ledger.list_stored_revocations().unwrap();
            assert_eq!(list.len(), 1);
            let decoded = &list[0].verified;
            assert_eq!(fresh.ast, decoded.ast);
            assert_eq!(fresh.proof, decoded.proof);
            for req in [
                EvidenceRequirement::UserPresence,
                EvidenceRequirement::UserVerification,
            ] {
                assert_eq!(decoded.inspect(req), Ok(EvidenceStatus::Absent));
                assert_eq!(decoded.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
            }
        }
        let paths = std::slice::from_ref(&file);
        let one = collect_revocations(paths, None).unwrap();
        assert_eq!(one.len(), 1);
        check_cutoff_winner(one.iter().next().unwrap().1, &f, &l, pair.file);
        // A strictly earlier cutoff wins. The file is loaded first, so it keeps a tie.
        let combined = if pair.ledger.0 < pair.file.0 {
            (&l, &f, pair.ledger)
        } else {
            (&f, &l, pair.file)
        };
        for (src, (own, other, inputs)) in [(&[][..], (&l, &f, pair.ledger)), (paths, combined)] {
            let result = collect_revocations(src, Some(&db)).unwrap();
            assert_eq!(result.len(), 1);
            check_cutoff_winner(result.iter().next().unwrap().1, own, other, inputs);
        }
    }
}
#[test]
fn hf107_cli_cutoffs_production_snapshot_unequal_ends_and_identical_proofs() {
    let dir = tempfile::TempDir::new().unwrap();
    let fido = kp(0x41);
    let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let target = MandateId::sha256(b"cutoffs-m");
    let t = 1_795_543_200i64;
    let uv_src = ClaimSource::SignedAuthenticatorFlag {
        signer_key: key,
        anchor_id: "fido-cli".into(),
    };

    // 1. Unequal proof ends on same ID: file has UV (0x05) ending T+100, ledger has UP-only (0x01) ending T+95 vs T+105
    for (tag, ledger_end) in [("earlier", t + 95), ("later", t + 105)] {
        let f_rev = make_fido_rev(&fido, target, "unequal", 0x05, 1, t - 60, t + 100);
        let l_rev = make_fido_rev(&fido, target, "unequal", 0x01, 2, t - 60, ledger_end);
        let f_path = dir.path().join(format!("un_{tag}.json"));
        let l_path = dir.path().join(format!("un_{tag}.sqlite"));
        fs::write(&f_path, serde_json::to_string(&f_rev).unwrap()).unwrap();
        let mut ledger = SqliteLedger::open(&l_path).unwrap();
        let vr_l = verify_revocation(&l_rev).unwrap();
        ledger
            .record_revocation(&vr_l, &l_rev.signature_hex)
            .unwrap();
        drop(ledger);

        let f_snap = collect_revocations(std::slice::from_ref(&f_path), None).unwrap();
        let f_win = f_snap.iter().next().unwrap().1;
        assert_eq!(f_win.proof.valid_until, t + 100);
        assert_eq!(check_r_bind(&f_rev, f_win), Ok(()));
        assert_eq!(
            check_r_bind(&l_rev, f_win),
            Err(EvidenceBindingError::InconsistentProof)
        );
        assert_eq!(
            f_win.inspect(EvidenceRequirement::UserPresence),
            Ok(EvidenceStatus::Verified)
        );
        assert_eq!(
            f_win.inspect(EvidenceRequirement::UserVerification),
            Ok(EvidenceStatus::ClaimedOnly {
                source: uv_src.clone()
            })
        );

        // Both start together, so the file keeps the tie whichever of them ends later.
        for (files, own, other, end, uv) in [
            (&[][..], &l_rev, &f_rev, ledger_end, EvidenceStatus::Absent),
            (
                std::slice::from_ref(&f_path),
                &f_rev,
                &l_rev,
                t + 100,
                EvidenceStatus::ClaimedOnly {
                    source: uv_src.clone(),
                },
            ),
        ] {
            let snap = collect_revocations(files, Some(&l_path)).unwrap();
            assert_eq!(snap.len(), 1);
            let win = snap.iter().next().unwrap().1;
            assert_eq!(win.proof.valid_until, end);
            assert_eq!(check_r_bind(own, win), Ok(()));
            assert_eq!(
                check_r_bind(other, win),
                Err(EvidenceBindingError::InconsistentProof)
            );
            assert_eq!(
                win.inspect(EvidenceRequirement::UserPresence),
                Ok(EvidenceStatus::Verified)
            );
            assert_eq!(win.inspect(EvidenceRequirement::UserVerification), Ok(uv));
            assert_eq!(
                win.satisfies(EvidenceRequirement::UserVerification),
                Ok(EvidenceDecision::Unsatisfied)
            );
        }
    }
}

#[test]
fn hf107_cli_cutoffs_production_snapshot_identical_proofs() {
    let dir = tempfile::TempDir::new().unwrap();
    let fido = kp(0x41);
    let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let target = MandateId::sha256(b"cutoffs-m");
    let t = 1_795_543_200i64;
    let uv_src = ClaimSource::SignedAuthenticatorFlag {
        signer_key: key,
        anchor_id: "fido-cli".into(),
    };
    // 2. Identical proof fields with competing assertions (A=UP-only 0x01, B=UP+UV 0x05) in BOTH orders!
    let rev_a = make_fido_rev(&fido, target, "ident", 0x01, 10, t - 60, t + 100);
    let rev_b = make_fido_rev(&fido, target, "ident", 0x05, 11, t - 60, t + 100);
    for (tag, f_rev, l_rev, file_has_uv) in [
        ("fA_lB", &rev_a, &rev_b, false),
        ("fB_lA", &rev_b, &rev_a, true),
    ] {
        let f_path = dir.path().join(format!("id_{tag}.json"));
        let l_path = dir.path().join(format!("id_{tag}.sqlite"));
        fs::write(&f_path, serde_json::to_string(f_rev).unwrap()).unwrap();
        let mut ledger = SqliteLedger::open(&l_path).unwrap();
        let vr_l = verify_revocation(l_rev).unwrap();
        ledger
            .record_revocation(&vr_l, &l_rev.signature_hex)
            .unwrap();
        drop(ledger);

        let comb = collect_revocations(std::slice::from_ref(&f_path), Some(&l_path)).unwrap();
        assert_eq!(comb.len(), 1);
        let win = comb.iter().next().unwrap().1;
        assert_eq!(check_r_bind(f_rev, win), Ok(()));
        assert_eq!(
            check_r_bind(l_rev, win),
            Err(EvidenceBindingError::WrongEnvelope)
        );
        assert_eq!(
            win.inspect(EvidenceRequirement::UserPresence),
            Ok(EvidenceStatus::Verified)
        );
        assert_eq!(
            win.satisfies(EvidenceRequirement::UserPresence),
            Ok(EvidenceDecision::Satisfied)
        );
        let exp_uv = if file_has_uv {
            EvidenceStatus::ClaimedOnly {
                source: uv_src.clone(),
            }
        } else {
            EvidenceStatus::Absent
        };
        assert_eq!(
            win.inspect(EvidenceRequirement::UserVerification),
            Ok(exp_uv)
        );
        assert_eq!(
            win.satisfies(EvidenceRequirement::UserVerification),
            Ok(EvidenceDecision::Unsatisfied)
        );
    }
}

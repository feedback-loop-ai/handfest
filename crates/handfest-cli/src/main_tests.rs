use super::*;
use handfest_core::cnl::{parse_mandate, try_render_canonical};

#[test]
fn classify_existing_ledger_open_error_maps_all_variants() {
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::NotFound("missing".into())),
        "missing_ledger"
    );
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::Integrity("bad".into())),
        "invalid_ledger"
    );
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::Storage("cantopen".into())),
        "storage_error"
    );
    let json_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::Json(json_err)),
        "storage_error"
    );
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::QuotaAccounting("overflow".into())),
        "storage_error"
    );
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::Witness(
            handfest_ledger::WitnessError::Backend("offline".into())
        )),
        "witness_error"
    );
}

#[test]
fn cmd_audit_with_registry_verifies_witness_and_detects_rollback() {
    use handfest_core::ast::parse_rfc3339_utc;
    use handfest_core::base64::encode_standard;
    use handfest_core::gate::VerifiedFacts;
    use handfest_ledger::{
        default_checkpoint_sidecar_path, AnchoredLedger, CheckpointWitness, LedgerCheckpoint,
        ReceiptLedger, WitnessError, WitnessPolicy, WitnessProof,
    };

    #[derive(Clone)]
    struct StubMockWitness;
    impl CheckpointWitness for StubMockWitness {
        fn witness_kind(&self) -> &str {
            "mock"
        }
        fn anchor(&self, cp: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
            Ok(WitnessProof {
                witness_kind: "mock".to_string(),
                checkpoint_digest_hex: cp.checkpoint_digest_hex(),
                proof_bytes_b64: encode_standard(&cp.checkpoint_digest()),
                anchored_at: cp.timestamp,
            })
        }
        fn verify(&self, cp: &LedgerCheckpoint, proof: &WitnessProof) -> Result<(), WitnessError> {
            let expected = encode_standard(&cp.checkpoint_digest());
            if proof.proof_bytes_b64 == expected {
                Ok(())
            } else {
                Err(WitnessError::VerificationFailed("bad proof".to_string()))
            }
        }
    }

    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("audit_witness.sqlite");
    let sidecar = default_checkpoint_sidecar_path(&db_path);

    let root_kp = Ed25519Keypair::from_secret_bytes([0x11; 32]);
    let actor_kp = Ed25519Keypair::from_secret_bytes([0x22; 32]);
    let now = parse_rfc3339_utc("2026-11-24T18:00:00Z").unwrap();
    let raw = format!(
        "HANDFEST v1\nFROM human \"alice\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\n",
        root_kp.key_id(),
        actor_kp.key_id()
    );
    let canonical = handfest_core::cnl::render_canonical(&parse_mandate(&raw).unwrap());
    let signed = root_kp
        .sign_mandate(&canonical, "local-ed25519", now - 60, now + 3600)
        .unwrap();
    let verified = handfest_anchors::verify_chain(&[signed]).unwrap();
    let req = ActionRequest {
        actor_key: actor_kp.key_id(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "org/app".to_string(),
    };

    let sql = SqliteLedger::open(&db_path).unwrap();
    let mut anchored = AnchoredLedger::with_checkpoint_file(
        sql,
        StubMockWitness,
        WitnessPolicy::SyncStrict,
        &sidecar,
    )
    .unwrap();
    let (verdict, _) = anchored
        .evaluate_and_record(&verified, &req, &VerifiedFacts::new(), now)
        .unwrap();
    assert_eq!(verdict, Verdict::Permit);
    drop(anchored);

    let sidecar_raw = fs::read_to_string(&sidecar).unwrap();
    let stored: handfest_ledger::StoredCheckpoint =
        serde_json::from_str(sidecar_raw.lines().last().unwrap()).unwrap();

    let mut reg = handfest_ledger::WitnessRegistry::new();
    reg.register(StubMockWitness).unwrap();
    assert_eq!(
        crate::witness::cmd_audit_with_registry(&db_path, None, true, None, &reg).unwrap(),
        ExitCode::SUCCESS
    );
    assert_eq!(
        crate::witness::cmd_audit_with_registry(
            &db_path,
            Some(&actor_kp.key_id().to_string()),
            true,
            Some(&stored.record_hash),
            &reg,
        )
        .unwrap(),
        ExitCode::SUCCESS
    );

    // --expected-checkpoint without --verify-witness is rejected.
    let err = crate::witness::cmd_audit_with_registry(
        &db_path,
        None,
        false,
        Some(&stored.record_hash),
        &reg,
    )
    .unwrap_err();
    assert!(err.contains("--expected-checkpoint requires --verify-witness"));

    // Wrong expected checkpoint head fails closed with structured code.
    let wrong_head = format!("sha256:{}", "0".repeat(64));
    assert_eq!(
        crate::witness::cmd_audit_with_registry(&db_path, None, true, Some(&wrong_head), &reg)
            .unwrap(),
        ExitCode::FAILURE
    );

    // Unknown witness kind in empty registry fails closed with structured code.
    let empty_reg = handfest_ledger::WitnessRegistry::new();
    let ro = SqliteLedger::open_read_only(&db_path).unwrap();
    let kind_err =
        crate::witness::audit_snapshot_with_witness(&ro, &db_path, None, &empty_reg, None)
            .unwrap_err();
    assert_eq!(kind_err.code, "unsupported_witness_kind");
    assert!(
        kind_err.message.contains("unsupported witness kind 'mock'"),
        "got: {}",
        kind_err.message
    );
    assert_eq!(
        crate::witness::cmd_audit_with_registry(&db_path, None, true, None, &empty_reg).unwrap(),
        ExitCode::FAILURE
    );

    // Missing sidecar fails closed with structured code.
    fs::remove_file(&sidecar).unwrap();
    let missing_err =
        crate::witness::audit_snapshot_with_witness(&ro, &db_path, None, &reg, None).unwrap_err();
    assert_eq!(missing_err.code, "missing_sidecar");
    assert!(
        missing_err.message.contains("not found"),
        "got: {}",
        missing_err.message
    );
    assert_eq!(
        crate::witness::cmd_audit_with_registry(&db_path, None, true, None, &reg).unwrap(),
        ExitCode::FAILURE
    );
}

#[test]
fn classify_witness_audit_error_maps_all_variants() {
    use crate::witness::classify_witness_audit_error;
    use handfest_ledger::WitnessError;

    assert_eq!(
        classify_witness_audit_error(&LedgerError::NotFound("missing".into())),
        "missing_sidecar"
    );
    assert_eq!(
        classify_witness_audit_error(&LedgerError::Integrity("rollback".into())),
        "integrity_or_rollback_mismatch"
    );
    assert_eq!(
        classify_witness_audit_error(&LedgerError::Witness(WitnessError::DigestMismatch {
            expected: "aa".into(),
            actual: "bb".into(),
        })),
        "digest_mismatch"
    );
    assert_eq!(
        classify_witness_audit_error(&LedgerError::Witness(WitnessError::UnsupportedWitnessKind(
            "custom".into()
        ))),
        "unsupported_witness_kind"
    );
    assert_eq!(
        classify_witness_audit_error(&LedgerError::Witness(WitnessError::VerificationFailed(
            "bad".into()
        ))),
        "proof_verification_failed"
    );
    assert_eq!(
        classify_witness_audit_error(&LedgerError::Witness(WitnessError::CommandFailed {
            program: "ots".into(),
            status: Some(1),
            stderr: "err".into(),
        })),
        "proof_verification_failed"
    );
    assert_eq!(
        classify_witness_audit_error(&LedgerError::Witness(WitnessError::InvalidProof(
            "truncated".into()
        ))),
        "invalid_checkpoint_or_proof"
    );
    assert_eq!(
        classify_witness_audit_error(&LedgerError::Storage("io".into())),
        "storage_error"
    );

    use crate::witness::classify_ledger_open_audit_error;
    assert_eq!(
        classify_ledger_open_audit_error(&LedgerError::NotFound("missing".into())),
        "missing_ledger"
    );
    assert_eq!(
        classify_ledger_open_audit_error(&LedgerError::Integrity("corrupt".into())),
        "invalid_or_corrupt_ledger"
    );
    assert_eq!(
        classify_ledger_open_audit_error(&LedgerError::Storage("io".into())),
        "storage_error"
    );
    assert_eq!(
        classify_ledger_open_audit_error(&LedgerError::QuotaAccounting("overflow".into())),
        "storage_error"
    );
    assert_eq!(
        classify_ledger_open_audit_error(&LedgerError::Witness(WitnessError::InvalidProof(
            "bad".into()
        ))),
        "invalid_checkpoint_or_proof"
    );
}

#[test]
fn resolve_signer_loads_ed25519_and_rejects_bad_inputs() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let kp = Ed25519Keypair::from_secret_bytes([0x5a; 32]);
    let key_path = dir.path().join("signer.key.json");
    let key_json = serde_json::to_string_pretty(&kp.to_key_file()).unwrap();
    fs::write(&key_path, &key_json).unwrap();

    let signer = resolve_signer(&SignerConfig::LocalEd25519 {
        key_path: key_path.clone(),
    })
    .expect("resolve valid Ed25519 signer");
    assert_eq!(signer.key_id(), kp.key_id());
    assert_eq!(
        signer.assurance(),
        handfest_anchors::AssuranceLevel::LocalKey
    );

    // Missing file fails cleanly.
    let missing_err = resolve_signer(&SignerConfig::LocalEd25519 {
        key_path: dir.path().join("missing.json"),
    })
    .err()
    .expect("missing key file must fail");
    assert!(missing_err.contains("failed to read"));

    // Malformed JSON fails cleanly.
    let bad_json_path = dir.path().join("bad.json");
    fs::write(&bad_json_path, "{").unwrap();
    let json_err = resolve_signer(&SignerConfig::LocalEd25519 {
        key_path: bad_json_path,
    })
    .err()
    .expect("invalid JSON must fail");
    assert!(json_err.contains("invalid key file JSON"));

    // Key ID mismatch fails cleanly.
    let mut mismatch_file = kp.to_key_file();
    mismatch_file.key_id = format!("ed25519:{}", "0".repeat(64));
    let mismatch_path = dir.path().join("mismatch.json");
    fs::write(
        &mismatch_path,
        serde_json::to_string_pretty(&mismatch_file).unwrap(),
    )
    .unwrap();
    let mismatch_err = resolve_signer(&SignerConfig::LocalEd25519 {
        key_path: mismatch_path,
    })
    .err()
    .expect("mismatched key_id must fail");
    assert!(mismatch_err.contains("failed to load Ed25519 key"));
}

#[test]
fn sign_canonical_with_signer_accepts_non_ed25519_boxed_signer() {
    struct StubHardwareSigner(KeyId);

    impl MandateSigner for StubHardwareSigner {
        fn key_id(&self) -> KeyId {
            self.0.clone()
        }

        fn assurance(&self) -> handfest_anchors::AssuranceLevel {
            handfest_anchors::AssuranceLevel::Passkey
        }

        fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, handfest_anchors::AnchorError> {
            assert!(!payload.is_empty());
            Ok(vec![0xca, 0xfe, 0xba, 0xbe])
        }
    }

    let hw_key = KeyId::new("passkey", "yk-cli-test").unwrap();
    let agent_key = KeyId::new("ed25519", "1".repeat(64)).unwrap();
    let raw = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {hw_key})\nTO agent \"Bot\" (key: {agent_key})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
    );
    let ast = parse_mandate(&raw).unwrap();
    let canonical = try_render_canonical(&ast).unwrap();

    let boxed: Box<dyn MandateSigner> = Box::new(StubHardwareSigner(hw_key.clone()));
    let signed = sign_canonical_with_signer(
        &canonical,
        boxed.as_ref(),
        "2026-11-24T17:00:00Z",
        "2026-11-25T01:00:00Z",
        "yubikey-5",
    )
    .expect("sign with boxed custom MandateSigner");

    assert_eq!(signed.signer_key, hw_key.to_string());
    assert_eq!(signed.assurance, "passkey");
    assert_eq!(signed.anchor_id, "yubikey-5");
    assert_eq!(signed.signature_hex, "cafebabe");

    // Invalid timestamp fails cleanly before signing.
    let bad_ts = sign_canonical_with_signer(
        &canonical,
        boxed.as_ref(),
        "not-a-timestamp",
        "2026-11-25T01:00:00Z",
        "yubikey-5",
    )
    .unwrap_err();
    assert!(bad_ts.to_string().contains("invalid --valid-from"));
}

#[test]
fn cli_sign_flags_enforce_mutual_exclusion_and_default_anchor_id() {
    // `--key` alone parses and defaults anchor_id to local-ed25519.
    let parsed_local = Cli::try_parse_from([
        "handfest",
        "sign",
        "--mandate",
        "m.hf",
        "--key",
        "k.json",
        "--valid-from",
        "2026-11-24T17:00:00Z",
        "--valid-until",
        "2026-11-25T01:00:00Z",
    ])
    .expect("parse sign --key");
    match parsed_local.command {
        Commands::Sign {
            key,
            ssh_key,
            anchor_id,
            ..
        } => {
            assert_eq!(key, Some(PathBuf::from("k.json")));
            assert_eq!(ssh_key, None);
            assert_eq!(anchor_id, None);
        }
        other => panic!("unexpected command: {other:?}"),
    }
    assert_eq!(
        SignerConfig::LocalEd25519 {
            key_path: PathBuf::from("k.json")
        }
        .default_anchor_id(),
        "local-ed25519"
    );

    // `--ssh-key` alone parses and defaults anchor_id to yubikey-ssh-sk.
    let parsed_sk = Cli::try_parse_from([
        "handfest",
        "sign",
        "--mandate",
        "m.hf",
        "--ssh-key",
        "id_ed25519_sk.pub",
        "--valid-from",
        "2026-11-24T17:00:00Z",
        "--valid-until",
        "2026-11-25T01:00:00Z",
    ])
    .expect("parse sign --ssh-key");
    match parsed_sk.command {
        Commands::Sign {
            key,
            ssh_key,
            anchor_id,
            ..
        } => {
            assert_eq!(key, None);
            assert_eq!(ssh_key, Some(PathBuf::from("id_ed25519_sk.pub")));
            assert_eq!(anchor_id, None);
        }
        other => panic!("unexpected command: {other:?}"),
    }
    assert_eq!(
        SignerConfig::SshSk {
            key_path: PathBuf::from("id_ed25519_sk.pub")
        }
        .default_anchor_id(),
        "yubikey-ssh-sk"
    );
}

#[test]
fn cli_sign_flags_reject_conflict_or_missing_and_parse_keyid() {
    // Passing both `--key` and `--ssh-key` fails closed.
    let conflict = Cli::try_parse_from([
        "handfest",
        "sign",
        "--mandate",
        "m.hf",
        "--key",
        "k.json",
        "--ssh-key",
        "id_ed25519_sk.pub",
        "--valid-from",
        "2026-11-24T17:00:00Z",
        "--valid-until",
        "2026-11-25T01:00:00Z",
    ])
    .expect_err("passing both --key and --ssh-key must fail");
    assert_eq!(conflict.kind(), clap::error::ErrorKind::ArgumentConflict);

    // Passing neither `--key` nor `--ssh-key` fails closed.
    let neither = Cli::try_parse_from([
        "handfest",
        "sign",
        "--mandate",
        "m.hf",
        "--valid-from",
        "2026-11-24T17:00:00Z",
        "--valid-until",
        "2026-11-25T01:00:00Z",
    ])
    .expect_err("passing neither --key nor --ssh-key must fail");
    assert_eq!(
        neither.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );

    // `keyid` parses all 5 mutually exclusive principal key flags cleanly and rejects missing/conflict.
    let parsed_keyid = Cli::try_parse_from(["handfest", "keyid", "--ssh-key", "id_ed25519_sk.pub"])
        .expect("parse keyid --ssh-key");
    match parsed_keyid.command {
        Commands::Keyid(args) => {
            assert_eq!(args.ssh_key, Some(PathBuf::from("id_ed25519_sk.pub")));
            assert_eq!(args.key, None);
            assert_eq!(args.fido2_cred, None);
            assert_eq!(args.gpg_key, None);
            assert_eq!(args.piv_pubkey, None);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let keyid_missing =
        Cli::try_parse_from(["handfest", "keyid"]).expect_err("keyid with no key flag must fail");
    assert_eq!(
        keyid_missing.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );

    let keyid_conflict = Cli::try_parse_from([
        "handfest",
        "keyid",
        "--key",
        "a.json",
        "--piv-pubkey",
        "b.pem",
    ])
    .expect_err("keyid with two key flags must fail");
    assert_eq!(
        keyid_conflict.kind(),
        clap::error::ErrorKind::ArgumentConflict
    );

    let init_conflict = Cli::try_parse_from([
        "handfest",
        "init",
        "--principal-name",
        "Valentin",
        "--ssh-key",
        "a.pub",
        "--gpg-key",
        "0123456789abcdef0123456789abcdef01234567",
    ])
    .expect_err("init with two key flags must fail");
    assert_eq!(
        init_conflict.kind(),
        clap::error::ErrorKind::ArgumentConflict
    );

    let init_missing = Cli::try_parse_from(["handfest", "init", "--principal-name", "Valentin"])
        .expect_err("init with no key flag must fail");
    assert_eq!(
        init_missing.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
}

#[test]
fn resolve_signer_loads_ssh_sk_pub_and_companion_pub_without_reading_private_key() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
    let mut blob = Vec::new();
    for field in [
        handfest_anchors::SSH_SK_ED25519_SSH_TYPE.as_bytes(),
        sk.verifying_key().as_bytes().as_slice(),
        b"ssh:",
    ] {
        blob.extend_from_slice(&(u32::try_from(field.len()).unwrap()).to_be_bytes());
        blob.extend_from_slice(field);
    }
    let pub_line = format!(
        "{} {} test@yubikey\n",
        handfest_anchors::SSH_SK_ED25519_SSH_TYPE,
        encode_test_b64(&blob)
    );

    let key_handle = dir.path().join("id_ed25519_sk");
    let pub_path = dir.path().join("id_ed25519_sk.pub");
    // Write deliberately unreadable/invalid private key placeholder so we prove it is not read.
    fs::write(
        &key_handle,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nDO-NOT-READ\n",
    )
    .unwrap();
    fs::write(&pub_path, &pub_line).unwrap();

    let expected_key_id = format!(
        "{}:{}",
        handfest_anchors::SSH_SK_ED25519_SCHEME,
        hex::encode(sk.verifying_key().as_bytes())
    );

    let from_pub = resolve_signer(&SignerConfig::SshSk {
        key_path: pub_path.clone(),
    })
    .expect("resolve from .pub");
    assert_eq!(from_pub.key_id().to_string(), expected_key_id);
    assert_eq!(
        from_pub.assurance(),
        handfest_anchors::AssuranceLevel::Passkey
    );

    let from_handle = resolve_signer(&SignerConfig::SshSk {
        key_path: key_handle,
    })
    .expect("resolve from key handle via companion .pub");
    assert_eq!(from_handle.key_id().to_string(), expected_key_id);
    assert_eq!(
        from_handle.assurance(),
        handfest_anchors::AssuranceLevel::Passkey
    );

    // Missing companion .pub fails closed without reading private key.
    let orphan = dir.path().join("orphan_key");
    fs::write(&orphan, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
    let err = resolve_signer(&SignerConfig::SshSk { key_path: orphan })
        .err()
        .expect("missing companion .pub must fail");
    assert!(err.contains("failed to load SSH security key"));
    assert!(err.contains("never reads private key"));
}

fn encode_test_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn run_sign_rejects_missing_or_both_key_sources_defensively() {
    for (key, ssh_key) in [
        (None, None),
        (Some(PathBuf::from("a.json")), Some(PathBuf::from("b.pub"))),
    ] {
        let err = run(Cli {
            command: Commands::Sign {
                mandate: PathBuf::from("m.hf"),
                key,
                ssh_key,
                fido2_cred: None,
                fido2_device: None,
                gpg_key: None,
                piv_pubkey: None,
                piv_module: None,
                piv_id: None,
                webauthn_p256: None,
                valid_from: "2026-11-24T17:00:00Z".to_string(),
                valid_until: "2026-11-25T01:00:00Z".to_string(),
                anchor_id: None,
                out: None,
                profiles: Vec::new(),
            },
        })
        .expect_err("defensive key source guard must fail closed")
        .to_string();
        assert!(err.contains("--key") && err.contains("--ssh-key"));
    }
}

#[test]
fn resolve_signer_supports_ssh_sk_p256_pub_and_companion_handle() {
    let dir = tempfile::TempDir::new().unwrap();
    let pub_line = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBGD+1LolWp0xyWHrdMY1bWjASbiSO2H6bOZpYi5g8p+2eQP+EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpkAAAAMc3NoOmhhbmRmZXN0 yubikey-p256@test\n";
    let key_handle = dir.path().join("id_ecdsa_sk");
    let pub_path = dir.path().join("id_ecdsa_sk.pub");
    fs::write(&key_handle, "dummy-handle").unwrap();
    fs::write(&pub_path, pub_line).unwrap();

    let expected_key_id = "ssh-sk-p256:0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";

    let from_pub = resolve_signer(&SignerConfig::SshSk { key_path: pub_path })
        .expect("resolve P-256 from .pub");
    assert_eq!(from_pub.key_id().to_string(), expected_key_id);
    assert_eq!(
        from_pub.assurance(),
        handfest_anchors::AssuranceLevel::Passkey
    );

    let from_handle = resolve_signer(&SignerConfig::SshSk {
        key_path: key_handle,
    })
    .expect("resolve P-256 from handle via companion .pub");
    assert_eq!(from_handle.key_id().to_string(), expected_key_id);
    assert_eq!(
        from_handle.assurance(),
        handfest_anchors::AssuranceLevel::Passkey
    );
}

#[derive(Clone)]
struct StubMockWitness;

impl handfest_ledger::CheckpointWitness for StubMockWitness {
    fn witness_kind(&self) -> &str {
        "mock"
    }
    fn anchor(
        &self,
        cp: &handfest_ledger::LedgerCheckpoint,
    ) -> Result<handfest_ledger::WitnessProof, handfest_ledger::WitnessError> {
        Ok(handfest_ledger::WitnessProof {
            witness_kind: "mock".to_string(),
            checkpoint_digest_hex: cp.checkpoint_digest_hex(),
            proof_bytes_b64: handfest_core::base64::encode_standard(&cp.checkpoint_digest()),
            anchored_at: cp.timestamp,
        })
    }
    fn verify(
        &self,
        cp: &handfest_ledger::LedgerCheckpoint,
        proof: &handfest_ledger::WitnessProof,
    ) -> Result<(), handfest_ledger::WitnessError> {
        if proof.proof_bytes_b64 == handfest_core::base64::encode_standard(&cp.checkpoint_digest())
        {
            Ok(())
        } else {
            Err(handfest_ledger::WitnessError::VerificationFailed(
                "bad proof".to_string(),
            ))
        }
    }
}

fn make_signed_test_revocation(
    root_kp: &Ed25519Keypair,
    seed: &[u8],
    reason: &str,
    now: i64,
) -> (handfest_core::gate::VerifiedRevocation, String) {
    use handfest_core::ast::{ActorDecl, MandateId};
    use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
    use handfest_core::ActorKind;

    let ast = RevocationAst::new(
        ActorDecl::new(
            ActorKind::Human,
            "alice".to_string(),
            root_kp.key_id(),
            Default::default(),
        )
        .unwrap(),
        RevocationTarget::Mandate(MandateId::sha256(seed)),
        now + 1,
        Some(reason.to_string()),
    )
    .unwrap();
    let words = render_canonical_revocation(&ast);
    let signed = root_kp
        .sign_revocation(&words, "local-ed25519", now - 100, now + 10_000)
        .unwrap();
    let verified = handfest_anchors::verify_revocation(&signed).unwrap();
    (verified, signed.signature_hex)
}

#[test]
fn cmd_audit_with_registry_rejects_malformed_expected_checkpoint_and_real_signed_revocation_substitution(
) {
    use handfest_core::gate::VerifiedFacts;
    use handfest_ledger::{
        default_checkpoint_sidecar_path, verify_ledger_witness_checkpoints, AnchoredLedger,
        ReceiptLedger, WitnessPolicy,
    };

    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("signed_rev_sub.sqlite");
    let alt_db_path = dir.path().join("signed_rev_alt.sqlite");
    let sidecar = default_checkpoint_sidecar_path(&db_path);

    let root_kp = Ed25519Keypair::from_secret_bytes([0x11; 32]);
    let actor_kp = Ed25519Keypair::from_secret_bytes([0x22; 32]);
    let now: i64 = 1_764_000_000;
    let raw = format!(
        "HANDFEST v1\nFROM human \"alice\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\n",
        root_kp.key_id(),
        actor_kp.key_id()
    );
    let canonical = handfest_core::cnl::render_canonical(&parse_mandate(&raw).unwrap());
    let signed_m = root_kp
        .sign_mandate(&canonical, "local-ed25519", now - 100, now + 10_000)
        .unwrap();
    let verified_chain = handfest_anchors::verify_chain(&[signed_m]).unwrap();
    let req = ActionRequest {
        actor_key: actor_kp.key_id(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "org/app".to_string(),
    };

    let (rev_a, sig_a) = make_signed_test_revocation(&root_kp, b"rev-a", "original rev", now);
    let (rev_b, sig_b) =
        make_signed_test_revocation(&root_kp, b"rev-b", "signed replacement rev", now);

    {
        let mut anchored = AnchoredLedger::with_checkpoint_file(
            SqliteLedger::open(&db_path).unwrap(),
            StubMockWitness,
            WitnessPolicy::SyncStrict,
            &sidecar,
        )
        .unwrap();
        anchored
            .evaluate_and_record(&verified_chain, &req, &VerifiedFacts::new(), now)
            .unwrap();
        anchored.record_revocation(&rev_a, &sig_a).unwrap();
    }
    {
        let mut alt = SqliteLedger::open(&alt_db_path).unwrap();
        alt.evaluate_and_record(&verified_chain, &req, &VerifiedFacts::new(), now)
            .unwrap();
        alt.record_revocation(&rev_b, &sig_b).unwrap();
    }

    let alt_ro = SqliteLedger::open_read_only(&alt_db_path).unwrap();
    let alt_snap = alt_ro.audit_full_snapshot(None, false).unwrap();
    assert_eq!(alt_snap.verified_receipts, 1);
    crate::revoke::verify_stored_revocations_signatures(&alt_snap.stored_revocations)
        .expect("replacement revocation must have a valid Ed25519 signature");

    let mut reg = handfest_ledger::WitnessRegistry::new();
    reg.register(StubMockWitness).unwrap();
    let err =
        verify_ledger_witness_checkpoints(&alt_ro, &sidecar, &reg, true, true, None).unwrap_err();
    assert!(
        matches!(err, LedgerError::Integrity(ref msg) if msg.contains("revocation tip hash mismatch")),
        "expected revocation tip hash mismatch, got: {err}"
    );

    let audit_err = crate::witness::execute_audit_with_registry(
        &db_path,
        None,
        true,
        Some("not-a-sha256-digest"),
        &reg,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(audit_err.code, "invalid_expected_checkpoint");
    assert_eq!(
        audit_err.to_json_value()["code"],
        "invalid_expected_checkpoint"
    );
}

#[test]
fn execute_audit_with_registry_reports_forged_revocation_sig_as_structured_error() {
    use handfest_ledger::{
        default_checkpoint_sidecar_path, AnchoredLedger, ReceiptLedger, WitnessPolicy,
    };

    let dir = tempfile::TempDir::new().unwrap();
    let mut reg = handfest_ledger::WitnessRegistry::new();
    reg.register(StubMockWitness).unwrap();

    let root_kp = Ed25519Keypair::from_secret_bytes([0x31; 32]);
    let (verified_rev, _) =
        make_signed_test_revocation(&root_kp, b"forged-unit", "forged", 1_764_000_000);
    let forged_db = dir.path().join("forged_rev_sig_unit.sqlite");
    let forged_sc = default_checkpoint_sidecar_path(&forged_db);
    {
        let mut anchored = AnchoredLedger::with_checkpoint_file(
            SqliteLedger::open(&forged_db).unwrap(),
            StubMockWitness,
            WitnessPolicy::SyncStrict,
            &forged_sc,
        )
        .unwrap();
        anchored
            .record_revocation(&verified_rev, "deadbeef")
            .unwrap();
    }

    let err = crate::witness::execute_audit_with_registry(&forged_db, None, true, None, &reg)
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, "invalid_revocation_signature");
    let payload = err.to_json_value();
    assert_eq!(payload["error"], "witness_verification_failed");
    assert_eq!(payload["code"], "invalid_revocation_signature");
}

#[test]
fn execute_audit_with_registry_reports_stationary_duplicate_checkpoint_as_structured_error() {
    use handfest_core::gate::VerifiedFacts;
    use handfest_ledger::{
        default_checkpoint_sidecar_path, AnchoredLedger, ReceiptLedger, StoredCheckpoint,
        WitnessPolicy,
    };

    let dir = tempfile::TempDir::new().unwrap();
    let mut reg = handfest_ledger::WitnessRegistry::new();
    reg.register(StubMockWitness).unwrap();

    let root_kp = Ed25519Keypair::from_secret_bytes([0x31; 32]);
    let actor_kp = Ed25519Keypair::from_secret_bytes([0x32; 32]);
    let now: i64 = 1_764_000_000;
    let raw = format!(
        "HANDFEST v1\nFROM human \"alice\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\n",
        root_kp.key_id(),
        actor_kp.key_id()
    );
    let canonical = handfest_core::cnl::render_canonical(&parse_mandate(&raw).unwrap());
    let signed_m = root_kp
        .sign_mandate(&canonical, "local-ed25519", now - 100, now + 10_000)
        .unwrap();
    let verified_chain = handfest_anchors::verify_chain(&[signed_m]).unwrap();
    let req = ActionRequest {
        actor_key: actor_kp.key_id(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "org/app".to_string(),
    };
    let dup_db = dir.path().join("dup_cp_unit.sqlite");
    let dup_sc = default_checkpoint_sidecar_path(&dup_db);
    {
        let mut anchored = AnchoredLedger::with_checkpoint_file(
            SqliteLedger::open(&dup_db).unwrap(),
            StubMockWitness,
            WitnessPolicy::SyncStrict,
            &dup_sc,
        )
        .unwrap();
        anchored
            .evaluate_and_record(&verified_chain, &req, &VerifiedFacts::new(), now)
            .unwrap();
    }
    let line1 = std::fs::read_to_string(&dup_sc).unwrap();
    let rec1: StoredCheckpoint = serde_json::from_str(line1.trim()).unwrap();
    let rec2_hash = StoredCheckpoint::compute_record_hash(
        2,
        Some(&rec1.record_hash),
        &rec1.checkpoint,
        &rec1.proof,
    );
    let rec2 = StoredCheckpoint {
        seq: 2,
        prev_record_hash: Some(rec1.record_hash.clone()),
        record_hash: rec2_hash,
        checkpoint: rec1.checkpoint.clone(),
        proof: rec1.proof.clone(),
    };
    std::fs::write(
        &dup_sc,
        format!("{}{}\n", line1, serde_json::to_string(&rec2).unwrap()),
    )
    .unwrap();

    let err = crate::witness::execute_audit_with_registry(&dup_db, None, true, None, &reg)
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, "integrity_or_rollback_mismatch");
    assert!(
        err.message.contains("zero-progress duplicate"),
        "expected zero-progress duplicate message, got: {}",
        err.message
    );
    let payload = err.to_json_value();
    assert_eq!(payload["error"], "witness_verification_failed");
    assert_eq!(payload["code"], "integrity_or_rollback_mismatch");
}

#[cfg(unix)]
#[test]
fn audit_snapshot_with_witness_reports_storage_error_on_sidecar_path_permission_loss() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreMode(std::path::PathBuf, u32);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
        }
    }

    let dir = tempfile::TempDir::new().unwrap();
    let restricted = dir.path().join("audit_access_loss");
    fs::create_dir(&restricted).unwrap();
    let db_path = restricted.join("ledger.sqlite");
    let _ = SqliteLedger::open(&db_path).unwrap();
    let ro = SqliteLedger::open_read_only(&db_path).unwrap();
    let reg = handfest_ledger::WitnessRegistry::new();

    let _restore = RestoreMode(restricted.clone(), 0o700);
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::canonicalize(&db_path).is_ok() {
        return; // Root / CAP_DAC_OVERRIDE bypasses 0o000 parent dir permissions.
    }

    let err =
        crate::witness::audit_snapshot_with_witness(&ro, &db_path, None, &reg, None).unwrap_err();
    assert_eq!(err.code, "storage_error", "got: {err:?}");
}

/// Observers on the production dispatch of profile-aware commands (HF-201).
mod profile_dispatch {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io;
    use std::rc::Rc;

    use handfest_anchors::{
        sign_mandate_with, sign_revocation_with, verify_revocation, SignedRevocation,
    };
    use handfest_core::ast::{ActorDecl, MandateId};
    use handfest_core::gate::check_chain_revocations;
    use handfest_core::profile::{ProfileDigest, ProfileRef, ProfileRegistryError};
    use handfest_core::revocation::{
        render_canonical_revocation, RevocationAst, RevocationTarget, VerifiedRevocation,
    };
    use handfest_core::ActorKind;

    use super::*;
    use crate::revoke::RevocationError;

    const MAIL: &str = include_str!("../../../docs/examples/domain-profiles/mail-v1.json");
    const TERMS: &str =
        "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"\nWHERE message.size <= 64\nLIMIT 5 calls\n";
    const BIDI: char = '\u{202E}';

    /// What one dispatch did at each observed boundary.
    #[derive(Default)]
    struct Trace {
        reads: Vec<String>,
        signers: usize,
        scans: Vec<Vec<VerifiedRevocation>>,
    }

    struct Bench {
        dir: tempfile::TempDir,
        /// Bytes that replace a path directly after its first read.
        swap: RefCell<BTreeMap<String, String>>,
    }

    fn key(seed: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_secret_bytes([seed; 32])
    }

    fn pin(id: &str, body: &str) -> ProfileRef {
        ProfileRef::new(id, ProfileDigest::sha256(body.as_bytes())).unwrap()
    }

    fn revision() -> String {
        MAIL.replace("One sending mailbox", "One outgoing mailbox")
    }

    /// Root and child words under the given pins; the root is issued by 0x11 to 0x22.
    fn words(pins: [Option<&ProfileRef>; 2]) -> [String; 2] {
        let line =
            |pin: Option<&ProfileRef>| pin.map_or(String::new(), |p| format!("PROFILE {p}\n"));
        let keys = [0x11, 0x22, 0x33].map(|seed| key(seed).key_id());
        let root = format!(
            "HANDFEST v1\n{}FROM org \"A\" (key: {})\nTO org \"B\" (key: {})\nDELEGATION max 1 hop\n{TERMS}",
            line(pins[0]), keys[0], keys[1]
        );
        let child = format!(
            "HANDFEST v1\n{}PARENT {}\nFROM org \"B\" (key: {})\nTO org \"C\" (key: {})\nDELEGATION max 0 hops\n{TERMS}",
            line(pins[1]), MandateId::sha256(root.as_bytes()), keys[1], keys[2]
        );
        [root, child]
    }

    impl Bench {
        fn new() -> Self {
            let bench = Self {
                dir: tempfile::TempDir::new().unwrap(),
                swap: RefCell::default(),
            };
            bench.put("mail.json", MAIL);
            bench.put(
                "key.json",
                &serde_json::to_string(&key(0x11).to_key_file()).unwrap(),
            );
            bench
        }

        fn path(&self, name: &str) -> String {
            format!("{}/{name}", self.dir.path().display())
        }

        fn put(&self, name: &str, text: &str) -> String {
            fs::write(self.path(name), text).unwrap();
            self.path(name)
        }

        fn operand(&self, pin: &ProfileRef, name: &str) -> String {
            format!("{}@{}={}", pin.id(), pin.digest(), self.path(name))
        }

        fn put_chain(&self, pins: [Option<&ProfileRef>; 2]) -> [String; 2] {
            let [root, child] = words(pins);
            [("root.json", root, 0x11), ("child.json", child, 0x22)].map(|(name, text, seed)| {
                let signed = sign_mandate_with(&key(seed), &text, "desk", 0, 1_000_000).unwrap();
                self.put(name, &serde_json::to_string(&signed).unwrap())
            })
        }

        /// Parses `args` with the real parser and runs the production dispatch once.
        fn run<S: AsRef<str>>(&self, args: &[S]) -> (Result<ExitCode, CommandError>, Trace) {
            let trace = Rc::new(RefCell::new(Trace::default()));
            let (reads, signers, scans) = (trace.clone(), trace.clone(), trace.clone());
            let swap = self.swap.borrow().clone();
            let env = Environment {
                read_profile: Box::new(move |path| -> io::Result<Vec<u8>> {
                    reads.borrow_mut().reads.push(path.to_string());
                    let bytes = fs::read(path);
                    if let Some(next) = swap.get(path) {
                        fs::write(path, next).unwrap();
                    }
                    bytes
                }),
                resolve_signer: Box::new(move |config| {
                    signers.borrow_mut().signers += 1;
                    resolve_signer(config)
                }),
                scan_revocations: Box::new(move |chain, revocations, now| {
                    let seen = revocations.iter().map(|(_, one)| one.clone()).collect();
                    scans.borrow_mut().scans.push(seen);
                    check_chain_revocations(chain, revocations, now)
                }),
            };
            let args = std::iter::once("handfest").chain(args.iter().map(AsRef::as_ref));
            let result = run_with(Cli::try_parse_from(args).unwrap(), &env);
            drop(env);
            (result, Rc::try_unwrap(trace).ok().unwrap().into_inner())
        }

        fn sign(&self, draft: &str, extra: &[&str]) -> (Result<ExitCode, CommandError>, Trace) {
            let (key, out) = (self.path("key.json"), self.path("out.json"));
            let mut args = vec!["sign", "--mandate", draft, "--key", &key, "--out", &out];
            for (flag, value) in [("--valid-from", "0"), ("--valid-until", "9")] {
                if !extra.contains(&flag) {
                    args.extend([flag, value]);
                }
            }
            args.extend(extra);
            self.run(&args)
        }
    }

    fn code(result: Result<ExitCode, CommandError>) -> &'static str {
        result.unwrap_err().code().unwrap_or("plain")
    }

    #[test]
    fn unprofiled_and_undecided_commands_never_open_the_catalog() {
        let bench = Bench::new();
        let mail = pin("mail.delivery.v1", MAIL);
        let option = bench.operand(&mail, "mail.json");
        let malformed = option.replace("sha256:", "sha256-");
        let [root, child] = words([None, None]);
        let drafts = [bench.put("root.hf", &root), bench.put("child.hf", &child)];
        let chain = bench.put_chain([None, None]);
        let (result, trace) = bench.run(&[
            "verify",
            &chain[0],
            &chain[1],
            "--profile",
            &option,
            "--now",
            "5",
        ]);
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        assert_eq!((trace.reads.len(), trace.scans.len()), (0, 1));
        let (result, trace) = bench.sign(&drafts[0], &["--profile", &option]);
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        assert_eq!((trace.reads.len(), trace.signers), (0, 1));

        for profile in [&option, &malformed] {
            for args in [
                vec!["verify", "absent"],
                vec![
                    "sign",
                    "--mandate",
                    "absent",
                    "--key",
                    "absent",
                    "--valid-from",
                    "0",
                    "--valid-until",
                    "9",
                ],
                vec!["profile-preflight", "absent"],
                vec!["profile-preflight", &drafts[0], &drafts[1]],
            ] {
                let mut args = args;
                args.splice(1..1, ["--profile", profile]);
                let (result, trace) = bench.run(&args);
                assert!(result.is_err());
                assert_eq!((trace.reads.len(), trace.signers), (0, 0), "{args:?}");
            }
        }
        for pins in [[Some(&mail), None], [None, Some(&mail)]] {
            let chain = bench.put_chain(pins);
            let (result, trace) =
                bench.run(&["verify", &chain[0], &chain[1], "--profile", &option]);
            assert_eq!(code(result), "profile_mismatch");
            assert_eq!((trace.reads.len(), trace.scans.len()), (0, 0));
        }
        let chain = bench.put_chain([Some(&mail), Some(&mail)]);
        let mut forged: SignedMandate =
            serde_json::from_str(&fs::read_to_string(&chain[1]).unwrap()).unwrap();
        forged.anchor_id = "desk-2".into();
        bench.put("child.json", &serde_json::to_string(&forged).unwrap());
        let (result, trace) = bench.run(&["verify", &chain[0], &chain[1], "--profile", &option]);
        assert_eq!(code(result), "signature_verification_failed");
        assert!(trace.reads.is_empty());
    }

    #[test]
    fn each_path_spelling_is_read_once_and_every_pin_checks_those_bytes() {
        let bench = Bench::new();
        let next = revision();
        let (old, new) = (
            pin("mail.delivery.v1", MAIL),
            pin("mail.delivery.v1", &next),
        );
        for (first, second, body, replacement) in [
            (&old, &new, MAIL, next.as_str()),
            (&new, &old, next.as_str(), MAIL),
        ] {
            let draft = bench.put("root.hf", &words([Some(first), None])[0]);
            let later = bench.put("later.hf", &words([Some(second), None])[0]);
            let path = bench.path("shared.json");
            let options = [
                bench.operand(first, "shared.json"),
                bench.operand(second, "shared.json"),
            ];
            let both = ["--profile", options[0].as_str(), "--profile", &options[1]];
            for swapped in [true, false] {
                bench.put("shared.json", body);
                let swap = swapped.then(|| (path.clone(), replacement.to_string()));
                *bench.swap.borrow_mut() = swap.into_iter().collect();
                let (result, trace) = bench.sign(&draft, &both);
                assert_eq!(code(result), "profile_digest_mismatch");
                assert_eq!((trace.reads, trace.signers), (vec![path.clone()], 0));
                assert!(!Path::new(&bench.path("out.json")).exists());
            }
            // A new invocation observes the file as it is now.
            bench.swap.borrow_mut().clear();
            bench.put("shared.json", replacement);
            let (result, trace) = bench.sign(&later, &["--profile", &options[1]]);
            assert_eq!(result.unwrap(), ExitCode::SUCCESS);
            assert_eq!(trace.reads, std::slice::from_ref(&path));
            fs::remove_file(bench.path("out.json")).unwrap();

            // Two spellings of one file are two inputs, whichever pin each carries.
            let alias = "./shared.json";
            let options = [
                bench.operand(first, "shared.json"),
                bench.operand(second, alias),
            ];
            bench.put("shared.json", body);
            *bench.swap.borrow_mut() = [(path.clone(), replacement.to_string())].into();
            let both = ["--profile", options[0].as_str(), "--profile", &options[1]];
            for draft in [&draft, &later] {
                bench.put("shared.json", body);
                let (result, trace) = bench.sign(draft, &both);
                assert_eq!(result.unwrap(), ExitCode::SUCCESS);
                assert_eq!(trace.reads, [path.clone(), bench.path(alias)]);
                fs::remove_file(bench.path("out.json")).unwrap();
            }
            bench.swap.borrow_mut().clear();
        }
    }

    #[test]
    fn profiled_signing_and_preflight_resolve_no_signer_until_everything_fits() {
        let bench = Bench::new();
        let mail = pin("mail.delivery.v1", MAIL);
        let option = bench.operand(&mail, "mail.json");
        let extra = ["--profile", option.as_str()];
        let [root, child] = words([Some(&mail), Some(&mail)]);
        let draft = bench.put("root.hf", &root);
        let second = bench.put("child.hf", &child);
        for predicate in [
            "message.size <= \"64\"",
            "message.size IN {64, \"64\"}",
            "message.size PREFIX \"6\"",
        ] {
            let bad = bench.put("bad.hf", &root.replace("message.size <= 64", predicate));
            let (result, trace) = bench.sign(&bad, &extra);
            assert_eq!(code(result), "profile_predicate_type", "{predicate}");
            assert_eq!((trace.reads.len(), trace.signers), (1, 0));
        }
        let hidden = format!("desk{BIDI}");
        for (flag, value, expected) in [
            ("--valid-from", "soon", "invalid_timestamp_argument"),
            ("--valid-until", "soon", "invalid_timestamp_argument"),
            (
                "--valid-until",
                "253402300800",
                "invalid_timestamp_argument",
            ),
            ("--valid-from", "10", "plain"),
            ("--anchor-id", "", "plain"),
            ("--anchor-id", "a\tb", "plain"),
            ("--anchor-id", " ", "profile_unsafe_review_text"),
            ("--anchor-id", hidden.as_str(), "profile_unsafe_review_text"),
        ] {
            let mut args = extra.to_vec();
            args.extend([flag, value]);
            let (result, trace) = bench.sign(&draft, &args);
            assert_eq!(code(result), expected, "{flag} {value:?}");
            assert_eq!((trace.reads.len(), trace.signers), (1, 0));
        }
        for (times, signers) in [(["9", "9"], 1), (["9", "8"], 0)] {
            let mut args = extra.to_vec();
            args.extend(["--valid-from", times[0], "--valid-until", times[1]]);
            let (result, trace) = bench.sign(&draft, &args);
            assert_eq!((result.is_ok(), trace.signers), (signers == 1, signers));
        }
        let duplicate = ["--profile", &option, "--profile", &option];
        let (result, trace) = bench.sign(&draft, &duplicate);
        assert_eq!(code(result), "profile_duplicate_reference");
        assert_eq!((trace.reads.len(), trace.signers), (0, 0));
        let (result, trace) = bench.run(&[
            "profile-preflight",
            "--profile",
            &option,
            "--",
            &draft,
            &second,
        ]);
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        assert_eq!((trace.reads.len(), trace.signers), (1, 0));
    }

    /// One authentic statement signed with the given proof window.
    fn statement(
        target: &RevocationTarget,
        signer: u8,
        window: (i64, i64),
    ) -> (SignedRevocation, VerifiedRevocation) {
        let key = key(signer);
        let by = ActorDecl::new(ActorKind::Org, "Desk", key.key_id(), BTreeMap::new()).unwrap();
        let ast = RevocationAst::new(by, target.clone(), 100, None).unwrap();
        let text = render_canonical_revocation(&ast);
        let signed = sign_revocation_with(&key, &text, "desk", window.0, window.1).unwrap();
        let verified = verify_revocation(&signed).unwrap();
        (signed, verified)
    }

    /// Runs both file orders and both storage assignments of one tied pair of proofs.
    fn assert_first_proof_wins(
        bench: &Bench,
        chain: &[String; 2],
        profile: &str,
        records: &[(SignedRevocation, VerifiedRevocation); 2],
    ) {
        let names = ["a.json", "b.json"].map(|name| bench.path(name));
        for (name, (signed, _)) in names.iter().zip(records) {
            fs::write(name, serde_json::to_string(signed).unwrap()).unwrap();
        }
        for first in [0, 1] {
            let second = 1 - first;
            let store = bench.path(&format!("{}.db", records[second].0.signature_hex));
            SqliteLedger::open(Path::new(&store))
                .unwrap()
                .record_revocation(&records[second].1, &records[second].0.signature_hex)
                .unwrap();
            for later in [["--revocation", &names[second]], ["--ledger", &store]] {
                let mut args = vec!["verify", &chain[0], &chain[1], "--now", "100"];
                args.extend(["--profile", profile, "--revocation", &names[first]]);
                args.extend(later);
                let (result, trace) = bench.run(&args);
                assert_eq!(result.unwrap_err().hop(), Some(0));
                assert_eq!(trace.scans, [vec![records[first].1.clone()]]);
            }
        }
    }

    #[test]
    fn the_verify_scan_sees_the_first_admitted_proof_on_equal_cutoffs() {
        let mail = pin("mail.delivery.v1", MAIL);
        // Both windows open no later than the statement's effect, so eligibility ties at 100.
        let windows = [
            [(100, 180), (100, 190)],
            [(50, 180), (80, 190)],
            [(80, 180), (50, 190)],
        ];
        for pins in [[None, None], [Some(&mail), Some(&mail)]] {
            let bench = Bench::new();
            let option = bench.operand(&mail, "mail.json");
            let chain = bench.put_chain(pins);
            let root = MandateId::sha256(words(pins)[0].as_bytes());
            for target in [
                RevocationTarget::Mandate(root),
                RevocationTarget::Key(key(0x11).key_id()),
            ] {
                for pair in windows {
                    let records = pair.map(|window| statement(&target, 0x11, window));
                    assert_first_proof_wins(&bench, &chain, &option, &records);
                }
            }
        }
    }

    #[test]
    fn the_verify_scan_sees_the_earliest_cutoff_and_nothing_after_a_failed_occurrence() {
        let bench = Bench::new();
        let chain = bench.put_chain([None, None]);
        let root = MandateId::sha256(words([None, None])[0].as_bytes());
        let target = RevocationTarget::Mandate(root);
        let (early, late) = (
            statement(&target, 0x11, (90, 180)),
            statement(&target, 0x11, (130, 190)),
        );
        let stranger = statement(&target, 0x44, (50, 180));
        let names = [
            ("early.json", &early),
            ("late.json", &late),
            ("other.json", &stranger),
        ]
        .map(|(name, one)| bench.put(name, &serde_json::to_string(&one.0).unwrap()));
        let store = |name: &str, record: &VerifiedRevocation, signature: &str| {
            let mut ledger = SqliteLedger::open(Path::new(&bench.path(name))).unwrap();
            ledger.record_revocation(record, signature).unwrap();
            bench.path(name)
        };
        let stored_early = store("early.db", &early.1, &early.0.signature_hex);
        let stored_late = store("late.db", &late.1, &late.0.signature_hex);
        let run = |sources: &[&str]| {
            let mut args = vec!["verify", chain[0].as_str(), &chain[1], "--now", "110"];
            args.extend(sources);
            bench.run(&args)
        };
        for sources in [
            ["--revocation", &names[0], "--revocation", &names[1]],
            ["--revocation", &names[1], "--revocation", &names[0]],
            ["--revocation", &names[0], "--ledger", &stored_late],
            ["--revocation", &names[1], "--ledger", &stored_early],
        ] {
            let (result, trace) = run(&sources);
            assert_eq!(code(result), "revocation_verification_failed");
            assert_eq!(trace.scans, [vec![early.1.clone()]]);
        }
        let (result, trace) = run(&["--revocation", &names[2], "--revocation", &names[1]]);
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        assert_eq!(trace.scans[0].len(), 2);
        assert!([&stranger.1, &late.1]
            .iter()
            .all(|one| trace.scans[0].contains(one)));

        // A stored duplicate is authenticated although the file already supplies the winner.
        let forged = store("forged.db", &early.1, &late.0.signature_hex);
        let (result, trace) = run(&["--revocation", &names[0], "--ledger", &forged]);
        let error = result.unwrap_err();
        let CommandError::Revocation(RevocationError::StoredSignature { source, .. }) = &error
        else {
            panic!("{error:?}");
        };
        assert!(
            matches!(**source, handfest_anchors::AnchorError::InvalidSignature(_)),
            "{source:?}"
        );
        assert!(trace.scans.is_empty());
    }

    #[test]
    fn typed_failures_choose_their_category_and_position_before_any_text() {
        use handfest_core::gate::ChainStructureError;
        use handfest_core::profile::{ProfileChainError, ProfileGrantError};

        let empty = CommandError::Structure(ChainStructureError::EmptyChain);
        assert_eq!(
            (empty.code(), empty.hop()),
            (Some("attenuation_failed"), None)
        );
        let mail = pin("mail.delivery.v1", MAIL);
        let duplicate = CommandError::Registry(ProfileRegistryError::DuplicateReference(mail));
        assert_eq!(duplicate.code(), Some("profile_duplicate_reference"));
        for hop in [0, 1, 7] {
            let grant = CommandError::ProfileChain(ProfileChainError::Grant {
                hop,
                source: ProfileGrantError::UndeclaredField(format!("m.{BIDI}")),
            });
            assert_eq!(
                grant.render(),
                format!("{{\"code\":\"profile_undeclared_field\",\"message\":\"Unsafe diagnostic suppressed\",\"hop\":{hop}}}")
            );
            let render = CommandError::DraftRender {
                source: handfest_core::ast::AstError::InvalidFieldPath(format!("m.{BIDI}")),
                hop: Some(hop),
            };
            assert_eq!(render.hop(), Some(hop));
            assert_eq!(
                render.render(),
                format!("{{\"code\":\"draft_render_failed\",\"message\":\"Unsafe diagnostic suppressed\",\"hop\":{hop}}}")
            );
        }
        let render = CommandError::DraftRender {
            source: handfest_core::ast::AstError::InvalidFieldPath("m..x".into()),
            hop: None,
        };
        assert!(render.render().starts_with("error: render error: "));
        assert_eq!(
            CommandError::Plain(format!("m{BIDI}")).render(),
            format!("error: m{BIDI}")
        );
    }
}

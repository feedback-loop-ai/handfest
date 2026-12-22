use super::*;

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
    use handfest_core::cnl::parse_mandate;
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
    assert!(bad_ts.contains("invalid --valid-from"));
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
            },
        })
        .expect_err("defensive key source guard must fail closed");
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
    use handfest_core::cnl::parse_mandate;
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
    use handfest_core::cnl::parse_mandate;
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

#[expect(
    dead_code,
    reason = "issuer statements and bounded workers run in the anchors, MCP and approver targets"
)]
#[path = "../../handfest-anchors/tests/verified_evidence/shared_fixtures.rs"]
mod shared_fixtures;

use self::shared_fixtures::cargo_artifacts::{
    collect_rlib_dirs, current_test_unit, find_profile_dir, fixture_rlib_for_test,
    write_build_fingerprint, write_build_rlib, write_fingerprint, write_synthetic_rlib, Layout,
    TestUnit,
};

mod hf107_cli_unit {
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
    use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
    use handfest_core::{ActorKind, AssuranceLevel};
    use handfest_ledger::LedgerError;

    use super::shared_fixtures::build_fido2_assertion_hex;
    use crate::revoke::{
        load_and_verify_revocations, verify_stored_revocations_signatures, RevocationFileError,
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
        let err2 = verify_stored_revocations_signatures(&[stored[0].clone(), bad_row2.clone()])
            .unwrap_err();
        assert_eq!(err2.revocation_id, id2);
        assert_eq!(
            err2.source,
            AnchorError::InvalidSignature("signature error".into())
        );
        assert_eq!(err2.to_string(), format!("stored revocation {id2} failed cryptographic verification: invalid anchor signature: signature error"));

        // Batch 2: X (bad FIDO2 sig) vs Y (unknown scheme 'hf107unknown') in BOTH orders
        let mut x = stored[0].clone();
        x.signature_hex = xor_last_byte(&x.signature_hex);
        let mut y = stored[1].clone();
        y.verified.proof.signer_key = KeyId::new("hf107unknown", "fixture").unwrap();
        let ex_single = verify_stored_revocations_signatures(std::slice::from_ref(&x)).unwrap_err();
        assert_eq!(ex_single.revocation_id, id1);
        assert_eq!(
            ex_single.source,
            AnchorError::InvalidSignature("signature error".into())
        );
        let ey_single = verify_stored_revocations_signatures(std::slice::from_ref(&y)).unwrap_err();
        assert_eq!(ey_single.revocation_id, id2);
        assert_eq!(
            ey_single.source,
            AnchorError::UnsupportedKeyScheme("hf107unknown".into())
        );
        assert_eq!(ey_single.to_string(), format!("stored revocation {id2} failed cryptographic verification: unsupported anchor key scheme 'hf107unknown'"));

        let err_xy = verify_stored_revocations_signatures(&[x.clone(), y.clone()]).unwrap_err();
        assert_eq!(err_xy.revocation_id, id1);
        assert_eq!(
            err_xy.source,
            AnchorError::InvalidSignature("signature error".into())
        );
        let err_yx = verify_stored_revocations_signatures(&[y, x]).unwrap_err();
        assert_eq!(err_yx.revocation_id, id2);
        assert_eq!(
            err_yx.source,
            AnchorError::UnsupportedKeyScheme("hf107unknown".into())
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

    fn assert_io_file_refusal(err: &RevocationFileError, expected: &Path) {
        match err {
            RevocationFileError::Io { path, source } => {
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

    fn assert_json_file_refusal(err: &RevocationFileError, expected: &Path) {
        match err {
            RevocationFileError::Json { path, source } => {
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

    fn assert_anchor_file_refusal(err: &RevocationFileError, expected: &Path) {
        match err {
            RevocationFileError::Anchor { path, source } => {
                assert_eq!(path, expected);
                assert_eq!(
                    *source,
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

    fn assert_proof_file_refusal(err: &RevocationFileError, expected: &Path) {
        match err {
            RevocationFileError::Proof { path, source } => {
                assert_eq!(path, expected);
                assert_eq!(
                    *source,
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
            let err = load_and_verify_revocations(&paths).unwrap_err();
            assert_io_file_refusal(&err, &missing_p);
        }
        for paths in [
            vec![bad_json_p.clone()],
            vec![valid_p.clone(), bad_json_p.clone()],
        ] {
            let err = load_and_verify_revocations(&paths).unwrap_err();
            assert_json_file_refusal(&err, &bad_json_p);
        }
        for paths in [
            vec![bad_sig_p.clone()],
            vec![valid_p.clone(), bad_sig_p.clone()],
        ] {
            let err = load_and_verify_revocations(&paths).unwrap_err();
            assert_anchor_file_refusal(&err, &bad_sig_p);
        }
        for paths in [
            vec![eq_proof_p.clone()],
            vec![valid_p.clone(), eq_proof_p.clone()],
        ] {
            let err = load_and_verify_revocations(&paths).unwrap_err();
            assert_proof_file_refusal(&err, &eq_proof_p);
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
         -> crate::CheckArgs {
            crate::CheckArgs {
                ledger,
                chain,
                actor_key: actor_key.into(),
                source: crate::CheckSource::Direct {
                    action: "git.read".into(),
                    resource_kind: "repo".into(),
                    resource_id: "org/app".into(),
                    facts: "{}".into(),
                },
                now: now.into(),
                require_existing_ledger: false,
                revocations: Vec::new(),
                witness: crate::witness::WitnessMode::None,
            }
        };
        let invalid_actor = crate::cmd_check(&direct_args(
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
        let invalid_now = crate::cmd_check(&direct_args(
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
        let tampered_err = crate::cmd_check(&direct_args(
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
        let open_err = crate::cmd_check(&direct_args(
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
        let verify = |now: Option<&str>, clock: fn() -> SystemTime| {
            let files = [file.clone()];
            crate::verify_with_clock(std::slice::from_ref(&chain), &files, None, now, clock)
                .unwrap_err()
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
        crate::verify_with_clock(std::slice::from_ref(&chain), &[], None, None, before).unwrap();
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
        let canonical = handfest_core::cnl::render_canonical(
            &handfest_core::cnl::parse_mandate(&words).unwrap(),
        );
        let signed = signer
            .sign_mandate(&canonical, "anchor-cli", 100, 200)
            .unwrap();
        let chain_p = dir.path().join("chain.json");
        fs::write(&chain_p, serde_json::to_string(&signed).unwrap()).unwrap();
        let missing_rev = dir.path().join("missing-revocation.json");
        assert_cmd_check_refusal_paths(&dir, &chain_p, &actor.key_id().to_string());
        let args = crate::CheckArgs {
            ledger: dir.path().join("unused.sqlite"),
            chain: vec![chain_p],
            actor_key: actor.key_id().to_string(),
            source: crate::CheckSource::Direct {
                action: "git.read".into(),
                resource_kind: "repo".into(),
                resource_id: "org/app".into(),
                facts: "{}".into(),
            },
            now: "2026-11-24T18:00:00Z".into(),
            require_existing_ledger: false,
            revocations: vec![missing_rev.clone()],
            witness: crate::witness::WitnessMode::None,
        };
        let check_err = crate::cmd_check(&args).unwrap_err();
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
        let stored_err = crate::load_verify_revocations(&[], Some(&db_path)).unwrap_err();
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
            crate::classify_existing_ledger_open_error(&mm),
            "invalid_ledger"
        );
        assert_eq!(
            crate::classify_existing_ledger_open_error(&ig),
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
        let mismatch = if expected.valid_from == other.valid_from
            && expected.valid_until == other.valid_until
        {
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
            let one = crate::load_verify_revocations(paths, None).unwrap();
            assert_eq!(one.len(), 1);
            check_cutoff_winner(one.iter().next().unwrap().1, &f, &l, pair.file);
            for src in [&[][..], paths] {
                let result = crate::load_verify_revocations(src, Some(&db)).unwrap();
                assert_eq!(result.len(), 1);
                check_cutoff_winner(result.iter().next().unwrap().1, &l, &f, pair.ledger);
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

            let f_snap =
                crate::load_verify_revocations(std::slice::from_ref(&f_path), None).unwrap();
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

            for snap in [
                crate::load_verify_revocations(&[], Some(&l_path)).unwrap(),
                crate::load_verify_revocations(std::slice::from_ref(&f_path), Some(&l_path))
                    .unwrap(),
            ] {
                let win = snap.iter().next().unwrap().1;
                assert_eq!(win.proof.valid_until, ledger_end);
                assert_eq!(check_r_bind(&l_rev, win), Ok(()));
                assert_eq!(
                    check_r_bind(&f_rev, win),
                    Err(EvidenceBindingError::InconsistentProof)
                );
                assert_eq!(
                    win.inspect(EvidenceRequirement::UserPresence),
                    Ok(EvidenceStatus::Verified)
                );
                assert_eq!(
                    win.inspect(EvidenceRequirement::UserVerification),
                    Ok(EvidenceStatus::Absent)
                );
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
        for (tag, f_rev, l_rev, ledger_has_uv) in [
            ("fA_lB", &rev_a, &rev_b, true),
            ("fB_lA", &rev_b, &rev_a, false),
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

            let comb = crate::load_verify_revocations(std::slice::from_ref(&f_path), Some(&l_path))
                .unwrap();
            assert_eq!(comb.len(), 1);
            let win = comb.iter().next().unwrap().1;
            assert_eq!(check_r_bind(l_rev, win), Ok(()));
            assert_eq!(
                check_r_bind(f_rev, win),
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
            let exp_uv = if ledger_has_uv {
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
}

fn current_ledger_rlib() -> std::path::PathBuf {
    let profile = find_profile_dir();
    let test = current_test_unit(&profile);
    fixture_rlib_for_test(&profile, &test, "handfest_ledger", &["handfest_core"])
}

#[test]
fn hf107_downstream_ledger_error_ignores_stale_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let profile = tmp.path();
    let core_hash = 0x0102_0304_0506_0708u64;
    let ledger_hash = 0x1112_1314_1516_1718u64;
    let stale_ledger_hash = 0x2122_2324_2526_2728u64;
    write_fingerprint(profile, "handfest_core", "aaaaaaaaaaaaaaaa", core_hash, &[]);
    write_fingerprint(
        profile,
        "handfest_ledger",
        "bbbbbbbbbbbbbbbb",
        ledger_hash,
        &[("handfest_core", core_hash)],
    );
    let ledger_rlib = write_synthetic_rlib(profile, "handfest_ledger", "bbbbbbbbbbbbbbbb");
    write_fingerprint(
        profile,
        "handfest_ledger",
        "cccccccccccccccc",
        stale_ledger_hash,
        &[("handfest_core", core_hash)],
    );
    let stale_rlib = write_synthetic_rlib(profile, "handfest_ledger", "cccccccccccccccc");
    std::fs::File::options()
        .write(true)
        .open(&stale_rlib)
        .unwrap()
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60))
        .unwrap();
    let test = TestUnit::synthetic(
        Layout::Legacy,
        &[
            ("handfest_core", core_hash),
            ("handfest_ledger", ledger_hash),
        ],
    );
    assert_eq!(
        fixture_rlib_for_test(profile, &test, "handfest_ledger", &["handfest_core"]),
        ledger_rlib,
        "must use the current test build, not a newer cached ledger"
    );
}

#[test]
fn hf107_downstream_ledger_error_mixed_layout_uses_active_build_unit() {
    // Mixed layout: the legacy deps directory must not suppress the active
    // build-unit search paths, and a matching stale legacy fingerprint without
    // its artifact must not win over the active build-unit artifact.
    let mixed = tempfile::tempdir().unwrap();
    let mixed_profile = mixed.path();
    let legacy_deps = mixed_profile.join("deps");
    std::fs::create_dir_all(&legacy_deps).unwrap();
    let mixed_core_hash = 0x4142_4344_4546_4748u64;
    let mixed_ledger_hash = 0x5152_5354_5556_5758u64;
    let suffix = "1111111111111111";
    let _legacy_ledger = write_fingerprint(
        mixed_profile,
        "handfest_ledger",
        suffix,
        mixed_ledger_hash,
        &[("handfest_core", mixed_core_hash)],
    );
    let _unrelated = write_synthetic_rlib(mixed_profile, "unrelated_dep", "3333333333333333");
    let _build_ledger = write_build_fingerprint(
        mixed_profile,
        "handfest_ledger",
        suffix,
        mixed_ledger_hash,
        &[("handfest_core", mixed_core_hash)],
    );
    let built_ledger_rlib = write_build_rlib(mixed_profile, "handfest_ledger", suffix);
    let mixed_test = TestUnit::synthetic(
        Layout::BuildUnit,
        &[
            ("handfest_core", mixed_core_hash),
            ("handfest_ledger", mixed_ledger_hash),
        ],
    );
    let mixed_dirs = collect_rlib_dirs(mixed_profile);
    assert!(mixed_dirs.contains(&legacy_deps));
    assert!(mixed_dirs.contains(&built_ledger_rlib.parent().unwrap().to_path_buf()));
    assert_eq!(
        fixture_rlib_for_test(
            mixed_profile,
            &mixed_test,
            "handfest_ledger",
            &["handfest_core"]
        ),
        built_ledger_rlib
    );
    let legacy_ledger_rlib = write_synthetic_rlib(mixed_profile, "handfest_ledger", suffix);
    assert_ne!(legacy_ledger_rlib, built_ledger_rlib);
    assert_eq!(
        fixture_rlib_for_test(
            mixed_profile,
            &mixed_test,
            "handfest_ledger",
            &["handfest_core"]
        ),
        built_ledger_rlib
    );
}
#[test]
fn hf107_downstream_ledger_error_example() {
    let doc = include_str!("../../../docs/reference/verified-evidence.md");
    let after = doc
        .split_once("<!-- hf107-example: ledger-error -->")
        .unwrap()
        .1;
    let body = after
        .split_once("<!-- /hf107-example: ledger-error -->")
        .unwrap()
        .0;
    let snippet = body
        .split_once("```rust\n")
        .unwrap()
        .1
        .split_once("\n```")
        .unwrap()
        .0;

    let profile = find_profile_dir();
    let dirs = collect_rlib_dirs(&profile);
    let ledger_rlib = current_ledger_rlib();
    let tmp = tempfile::tempdir().unwrap();
    let compile = |name: &str, code: &str| {
        let rs = tmp.path().join(format!("{name}.rs"));
        let out = tmp.path().join(format!("lib{name}.rlib"));
        fs::write(&rs, code).unwrap();
        let mut cmd =
            std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
        cmd.args(["--edition=2021", "--crate-type=lib", "--emit=metadata"]);
        for d in &dirs {
            cmd.arg("-L").arg(format!("dependency={}", d.display()));
        }
        cmd.arg("--extern")
            .arg(format!("handfest_ledger={}", ledger_rlib.display()))
            .arg("-o")
            .arg(&out)
            .arg(&rs)
            .output()
            .unwrap()
    };
    let ok = compile("ok_ledger", snippet);
    assert!(
        ok.status.success(),
        "verbatim ledger-error snippet must compile:\n{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let missing = snippet.replace(
        "        handfest_ledger::LedgerError::RevocationEvidenceBindingMismatch => {\n            \"revocation_evidence_binding_mismatch\"\n        }\n",
        "",
    );
    assert_ne!(missing, snippet);
    let fail = compile("missing_ledger", &missing);
    let stderr = String::from_utf8_lossy(&fail.stderr);
    assert!(!fail.status.success());
    assert!(
        stderr.contains("E0004") && stderr.contains("RevocationEvidenceBindingMismatch"),
        "got:\n{stderr}"
    );
}

#[test]
fn hf107_checked_empty_revocation_source_fails_before_verification() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("uninitialized ledger");
    let missing = load_verify_revocations(&[], Some(&path)).err().unwrap();
    assert!(missing.starts_with(&format!("failed to open ledger '{}':", path.display())));
    assert!(!path.exists());
    drop(SqliteLedger::open(&path).unwrap());
    assert!(load_verify_revocations(&[], Some(&path))
        .unwrap()
        .is_empty());

    // Use a disposable empty schema with the revocations table absent.
    // Keep every name the same length so the read-only SQLite open still succeeds.
    let mut schema = std::fs::read(&path).unwrap();
    let name = b"revocations";
    let mut replacements = 0;
    for offset in 0..=schema.len() - name.len() {
        if schema[offset..].starts_with(name) {
            schema[offset] = b'x';
            replacements += 1;
        }
    }
    assert!(replacements > 0);
    std::fs::write(&path, &schema).unwrap();
    let uninitialized = load_verify_revocations(&[], Some(&path)).err().unwrap();
    assert!(
        uninitialized.starts_with("failed to load ledger revocations:"),
        "{uninitialized}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), schema);
}

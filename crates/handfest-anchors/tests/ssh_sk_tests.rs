use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use handfest_anchors::{
    sign_mandate_with, signing_payload, verify_chain, verify_ssh_sk_ed25519, AnchorError,
    AnchorRegistry, AnchorVerifier, AssuranceLevel, CommandOutput, CommandRunner, Ed25519Keypair,
    MandateSigner, SignedMandate, SshSkEd25519Verifier, SshSkPublicKey, SshSkSigner,
    SSHSIG_NAMESPACE, SSH_SK_ED25519_SCHEME, SSH_SK_ED25519_SSH_TYPE,
};
use handfest_core::ast::{parse_rfc3339_utc, KeyId, MandateId, Scalar};
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::gate::{authorize, ActionRequest, QuotaSnapshot, VerifiedFacts};
use handfest_core::{ActorKind, Verdict};
use sha2::{Digest, Sha256, Sha512};

fn ts(s: &str) -> i64 {
    parse_rfc3339_utc(s).expect("valid RFC 3339 timestamp")
}

fn push_ssh_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("len fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn build_sk_pubkey_blob(key_type: &str, pk_bytes: &[u8], application: &str) -> Vec<u8> {
    let mut blob = Vec::new();
    push_ssh_bytes(&mut blob, key_type.as_bytes());
    push_ssh_bytes(&mut blob, pk_bytes);
    push_ssh_bytes(&mut blob, application.as_bytes());
    blob
}

fn format_openssh_pub(
    signing_key: &SigningKey,
    application: &str,
    comment: Option<&str>,
) -> String {
    let blob = build_sk_pubkey_blob(
        SSH_SK_ED25519_SSH_TYPE,
        signing_key.verifying_key().as_bytes(),
        application,
    );
    let b64 = handfest_core::base64::encode_standard(&blob);
    match comment {
        Some(c) => format!("{SSH_SK_ED25519_SSH_TYPE} {b64} {c}\n"),
        None => format!("{SSH_SK_ED25519_SSH_TYPE} {b64}\n"),
    }
}

struct SshSigSpec<'a> {
    magic: &'a [u8],
    version: u32,
    pk_blob: Vec<u8>,
    namespace: &'a str,
    reserved: &'a [u8],
    hash_alg: &'a str,
    sig_type: &'a str,
    flags: u8,
    counter: u32,
    application_for_signing: &'a str,
    sig_trailing: &'a [u8],
    top_trailing: &'a [u8],
}

impl<'a> SshSigSpec<'a> {
    fn valid(signing_key: &SigningKey, application: &'a str) -> Self {
        Self {
            magic: b"SSHSIG",
            version: 1,
            pk_blob: build_sk_pubkey_blob(
                SSH_SK_ED25519_SSH_TYPE,
                signing_key.verifying_key().as_bytes(),
                application,
            ),
            namespace: SSHSIG_NAMESPACE,
            reserved: b"",
            hash_alg: "sha512",
            sig_type: SSH_SK_ED25519_SSH_TYPE,
            flags: 0x01,
            counter: 42,
            application_for_signing: application,
            sig_trailing: b"",
            top_trailing: b"",
        }
    }
}

fn fixture_signed_data(payload: &[u8], spec: &SshSigSpec<'_>) -> [u8; 69] {
    let payload_sha512 = Sha512::digest(payload);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"SSHSIG");
    push_ssh_bytes(&mut preimage, spec.namespace.as_bytes());
    push_ssh_bytes(&mut preimage, spec.reserved);
    push_ssh_bytes(&mut preimage, spec.hash_alg.as_bytes());
    push_ssh_bytes(&mut preimage, &payload_sha512);

    let app_hash = Sha256::digest(spec.application_for_signing.as_bytes());
    let preimage_hash = Sha256::digest(&preimage);
    let mut sk_signed = [0u8; 69];
    sk_signed[0..32].copy_from_slice(&app_hash);
    sk_signed[32] = spec.flags;
    sk_signed[33..37].copy_from_slice(&spec.counter.to_be_bytes());
    sk_signed[37..69].copy_from_slice(&preimage_hash);

    sk_signed
}

fn sign_sk_sshsig(signing_key: &SigningKey, payload: &[u8], spec: &SshSigSpec<'_>) -> Vec<u8> {
    let ed_sig = signing_key.sign(&fixture_signed_data(payload, spec));

    let mut sig_blob = Vec::new();
    push_ssh_bytes(&mut sig_blob, spec.sig_type.as_bytes());
    push_ssh_bytes(&mut sig_blob, &ed_sig.to_bytes());
    sig_blob.push(spec.flags);
    sig_blob.extend_from_slice(&spec.counter.to_be_bytes());
    sig_blob.extend_from_slice(spec.sig_trailing);

    let mut sshsig = Vec::new();
    sshsig.extend_from_slice(spec.magic);
    sshsig.extend_from_slice(&spec.version.to_be_bytes());
    push_ssh_bytes(&mut sshsig, &spec.pk_blob);
    push_ssh_bytes(&mut sshsig, spec.namespace.as_bytes());
    push_ssh_bytes(&mut sshsig, spec.reserved);
    push_ssh_bytes(&mut sshsig, spec.hash_alg.as_bytes());
    push_ssh_bytes(&mut sshsig, &sig_blob);
    sshsig.extend_from_slice(spec.top_trailing);
    sshsig
}

fn wrap_sshsig_pem(raw: &[u8]) -> Vec<u8> {
    let b64 = handfest_core::base64::encode_standard(raw);
    let mut pem = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).expect("ascii b64"));
        pem.push('\n');
    }
    pem.push_str("-----END SSH SIGNATURE-----\n");
    pem.into_bytes()
}

fn root_mandate(from_key: &KeyId, to_key: &KeyId) -> String {
    let ast = parse_mandate(&format!(
        concat!(
            "HANDFEST v1\n",
            "FROM human \"valentin\" (key: {from_key})\n",
            "TO agent \"brokkr:dispatcher\" (key: {to_key})\n",
            "DELEGATION max 1 hop\n",
            "ALLOW git.pr.merge\n",
            "ON repo \"feedback-loop-ai/*\"\n",
            "WHERE context.time >= 2026-11-24T17:00:00Z\n",
            "  AND context.time < 2026-11-25T01:00:00Z\n",
            "  AND resource.author == \"valentin\"\n",
            "LIMIT 5 calls\n",
        ),
        from_key = from_key,
        to_key = to_key,
    ))
    .expect("valid root mandate");
    render_canonical(&ast)
}

fn child_mandate(parent: MandateId, from_key: &KeyId, to_key: &KeyId) -> String {
    let ast = parse_mandate(&format!(
        concat!(
            "HANDFEST v1\n",
            "PARENT {parent}\n",
            "FROM agent \"brokkr:dispatcher\" (key: {from_key})\n",
            "TO agent \"brokkr:worker\" (key: {to_key})\n",
            "DELEGATION max 0 hops\n",
            "ALLOW git.pr.merge\n",
            "ON repo \"feedback-loop-ai/handfest\"\n",
            "WHERE context.time >= 2026-11-24T18:00:00Z\n",
            "  AND context.time < 2026-11-24T19:00:00Z\n",
            "  AND resource.author == \"valentin\"\n",
            "LIMIT 2 calls\n",
        ),
        parent = parent,
        from_key = from_key,
        to_key = to_key,
    ))
    .expect("valid child mandate");
    render_canonical(&ast)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedCall {
    program: String,
    args: Vec<String>,
    stdin: Vec<u8>,
}

struct FakeSshKeygenRunner {
    signing_key: SigningKey,
    application: String,
    flags: u8,
    counter: u32,
    calls: RefCell<Vec<RecordedCall>>,
    override_result: Option<Result<CommandOutput, AnchorError>>,
}

impl FakeSshKeygenRunner {
    fn new(signing_key: SigningKey, application: &str) -> Self {
        Self {
            signing_key,
            application: application.to_string(),
            flags: 0x01,
            counter: 7,
            calls: RefCell::new(Vec::new()),
            override_result: None,
        }
    }
}

impl CommandRunner for FakeSshKeygenRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        self.calls.borrow_mut().push(RecordedCall {
            program: program.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            stdin: stdin.to_vec(),
        });
        if let Some(res) = &self.override_result {
            return res.clone();
        }
        let mut spec = SshSigSpec::valid(&self.signing_key, &self.application);
        spec.flags = self.flags;
        spec.counter = self.counter;
        let raw = sign_sk_sshsig(&self.signing_key, stdin, &spec);
        Ok(CommandOutput {
            stdout: wrap_sshsig_pem(&raw),
            stderr: b"Signing data on standard input\n".to_vec(),
        })
    }
}

#[test]
fn parse_openssh_pub_derives_key_id_and_handles_comments_and_apps() {
    let sk = SigningKey::from_bytes(&[0x11; 32]);
    let pub_line = format_openssh_pub(&sk, "ssh:handfest", Some("valentin@yubikey 5c"));
    let parsed = SshSkPublicKey::parse_openssh_pub(&pub_line).expect("parse valid .pub");

    assert_eq!(parsed.public_key_bytes(), sk.verifying_key().as_bytes());
    assert_eq!(parsed.application(), "ssh:handfest");
    assert_eq!(
        parsed.key_id().to_string(),
        format!(
            "{SSH_SK_ED25519_SCHEME}:{}",
            hex::encode(sk.verifying_key().as_bytes())
        )
    );

    // Without comment and with CRLF line ending.
    let no_comment = format!("{}\r\n", format_openssh_pub(&sk, "ssh:", None).trim_end());
    let parsed_default = SshSkPublicKey::parse_openssh_pub(&no_comment).expect("no comment");
    assert_eq!(parsed_default.application(), "ssh:");
    assert_eq!(parsed_default.key_id(), parsed.key_id());
}

#[test]
fn ssh_sk_ed25519_loads_public_file_with_opaque_comment() {
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let expected = format!(
        "{SSH_SK_ED25519_SCHEME}:{}",
        hex::encode(sk.verifying_key().as_bytes())
    );
    let line = format_openssh_pub(&sk, "ssh:", None);
    let mut bytes = line.trim_end().as_bytes().to_vec();
    bytes.extend_from_slice(b" opaque\xffcomment\n");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("opaque.pub");
    fs::write(&file, bytes).unwrap();
    let loaded = SshSkPublicKey::from_key_path(&file).unwrap();
    assert_eq!(loaded.key_id().to_string(), expected);
}

#[test]
fn parse_openssh_pub_rejects_malformed_inputs_and_trailing_bytes() {
    let sk = SigningKey::from_bytes(&[0x22; 32]);
    let valid_line = format_openssh_pub(&sk, "ssh:", None);

    // Empty / whitespace-only
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub("   \n\t\n"),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("empty")
    ));

    // NUL byte
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&format!("{valid_line}\0")),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("NUL")
    ));

    // Multiple lines
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&format!("{valid_line}{valid_line}")),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("exactly one")
    ));

    // Wrong key type (software ssh-ed25519)
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("ssh-ed25519")
    ));

    // Missing base64 blob
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(SSH_SK_ED25519_SSH_TYPE),
        Err(AnchorError::InvalidPublicKey(m)) if m == "missing base64 key blob in OpenSSH .pub file"
    ));

    // Invalid base64: bad length, bad char, mid-stream padding, non-canonical pad bits (== and =)
    for bad_b64 in [
        "ABC", "AAA!", "AA==AAAA", "AAA=AAAA", "AB==AAAA", "AB==", "AAB=",
    ] {
        let line = format!("{SSH_SK_ED25519_SSH_TYPE} {bad_b64}");
        assert!(
            matches!(
                SshSkPublicKey::parse_openssh_pub(&line),
                Err(AnchorError::InvalidPublicKey(m)) if m.contains("base64")
            ),
            "expected base64 rejection for '{bad_b64}'"
        );
    }

    assert_invalid_public_blobs(&sk);
}

fn assert_invalid_public_blobs(sk: &SigningKey) {
    // Inner key type mismatch
    let wrong_inner = build_sk_pubkey_blob("ssh-ed25519", sk.verifying_key().as_bytes(), "ssh:");
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&format!(
            "{SSH_SK_ED25519_SSH_TYPE} {}",
            handfest_core::base64::encode_standard(&wrong_inner)
        )),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("expected publickey type")
    ));

    // Wrong pubkey length (31 bytes)
    let short_pk = build_sk_pubkey_blob(SSH_SK_ED25519_SSH_TYPE, &[0x33; 31], "ssh:");
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&format!(
            "{SSH_SK_ED25519_SSH_TYPE} {}",
            handfest_core::base64::encode_standard(&short_pk)
        )),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("32-byte")
    ));

    // Invalid application (not starting with "ssh:" or containing control char)
    for bad_app in ["", "https://evil.example", "ssh:\x07bell"] {
        let bad_app_blob = build_sk_pubkey_blob(
            SSH_SK_ED25519_SSH_TYPE,
            sk.verifying_key().as_bytes(),
            bad_app,
        );
        assert!(
            matches!(
                SshSkPublicKey::parse_openssh_pub(&format!(
                    "{SSH_SK_ED25519_SSH_TYPE} {}",
                    handfest_core::base64::encode_standard(&bad_app_blob)
                )),
                Err(AnchorError::InvalidPublicKey(m)) if m.contains("application")
            ),
            "expected application rejection for '{bad_app:?}'"
        );
    }

    // Trailing garbage byte inside .pub wire blob
    let mut trailing = build_sk_pubkey_blob(
        SSH_SK_ED25519_SSH_TYPE,
        sk.verifying_key().as_bytes(),
        "ssh:",
    );
    trailing.push(0x99);
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&format!(
            "{SSH_SK_ED25519_SSH_TYPE} {}",
            handfest_core::base64::encode_standard(&trailing)
        )),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("trailing")
    ));

    // Non-UTF-8 string inside wire blob
    let mut bad_utf8 = Vec::new();
    push_ssh_bytes(&mut bad_utf8, &[0xff, 0xfe]);
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&format!(
            "{SSH_SK_ED25519_SSH_TYPE} {}",
            handfest_core::base64::encode_standard(&bad_utf8)
        )),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("UTF-8")
    ));
}

impl CommandRunner for &FakeSshKeygenRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        (*self).run(program, args, stdin)
    }
}

#[test]
fn ssh_sk_signer_uses_original_handle_for_signing() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let sk = SigningKey::from_bytes(&[0x33; 32]);
    let pub_content = format_openssh_pub(&sk, "ssh:", Some("yk5c"));

    let handle_path = dir.path().join("id_ed25519_sk");
    let pub_path = dir.path().join("id_ed25519_sk.pub");
    fs::write(&handle_path, b"\xff\xfeNOT-A-PUB-KEY-DO-NOT-READ").expect("write handle");
    fs::write(&pub_path, &pub_content).expect("write .pub");

    // 1. Direct `.pub` path
    let runner_pub = FakeSshKeygenRunner::new(sk.clone(), "ssh:");
    let signer_pub = SshSkSigner::from_key_path(&pub_path, runner_pub).expect("from .pub");
    assert_eq!(signer_pub.public_key().application(), "ssh:");
    assert_eq!(signer_pub.assurance(), AssuranceLevel::Passkey);

    // The companion supplies the public identity. Signing must retain the handle.
    let runner_handle = FakeSshKeygenRunner::new(sk.clone(), "ssh:");
    let signer_handle =
        SshSkSigner::from_key_path(&handle_path, &runner_handle).expect("from handle");
    assert_eq!(signer_handle.key_id(), signer_pub.key_id());

    let dispatcher = Ed25519Keypair::from_secret_bytes([0x44; 32]);
    let words = root_mandate(&signer_handle.key_id(), &dispatcher.key_id());
    let signed = sign_mandate_with(
        &signer_handle,
        &words,
        "yubikey-ssh-sk",
        ts("2026-11-24T17:00:00Z"),
        ts("2026-11-25T01:00:00Z"),
    )
    .expect("sign via handle path");
    assert_eq!(signed.assurance, "passkey");
    assert_eq!(signed.anchor_id, "yubikey-ssh-sk");
    assert_eq!(signed.signer_key, signer_handle.key_id().to_string());

    let calls = runner_handle.calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, "ssh-keygen");
    assert_eq!(
        calls[0].args,
        [
            "-Y",
            "sign",
            "-f",
            handle_path.to_str().unwrap(),
            "-n",
            SSHSIG_NAMESPACE
        ]
    );
    assert_ne!(calls[0].args[3], pub_path.to_str().unwrap());
    assert_eq!(calls[0].stdin, signing_payload(&signed));

    // Verify the fake runner's output through the default registry.
    let verified = verify_chain(&[signed]).expect("verify_chain via default_registry");
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].proof.assurance, AssuranceLevel::Passkey);
    assert_eq!(verified[0].proof.actor_kind, ActorKind::Human);
    assert_eq!(verified[0].proof.signer_key, signer_handle.key_id());

    // 3. Non-existent `.pub` fails cleanly.
    let missing_pub = dir.path().join("missing.pub");
    assert!(matches!(
        SshSkPublicKey::from_key_path(&missing_pub),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("failed to read")
    ));

    // 4. Selection requires a companion. The CLI unit suite measures file reads.
    let orphan = dir.path().join("orphan_sk");
    fs::write(&orphan, "-----BEGIN OPENSSH PRIVATE KEY-----\n").expect("write orphan");
    assert!(matches!(
        SshSkPublicKey::from_key_path(&orphan),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("never reads private key")
    ));
}

#[test]
fn ssh_sk_signer_invokes_exact_ssh_keygen_args_and_verifies_heterogeneous_chain_end_to_end() {
    let root_sk = SigningKey::from_bytes(&[0x51; 32]);
    let dispatcher = Ed25519Keypair::from_secret_bytes([0x52; 32]);
    let worker = Ed25519Keypair::from_secret_bytes([0x53; 32]);

    let pub_str = format_openssh_pub(&root_sk, "ssh:handfest", Some("yubikey@dev"));
    let mut runner = FakeSshKeygenRunner::new(root_sk.clone(), "ssh:handfest");
    runner.flags = 0x05; // UP (0x01) + UV (0x04)
    runner.counter = 1024;

    let key_path = PathBuf::from("/fake/home/.ssh/id_ed25519_sk.pub");
    let signer = SshSkSigner::from_pub_str(&key_path, &pub_str, runner).expect("signer");

    let root_words = root_mandate(&signer.key_id(), &dispatcher.key_id());
    let root_signed = sign_mandate_with(
        &signer,
        &root_words,
        "yubikey-ssh-sk",
        ts("2026-11-24T17:00:00Z"),
        ts("2026-11-25T01:00:00Z"),
    )
    .expect("sign root mandate with SshSkSigner");

    // Child mandate delegated by software Ed25519 dispatcher to worker.
    let root_id = parse_mandate(&root_words).expect("parse root").mandate_id();
    let child_words = child_mandate(root_id, &dispatcher.key_id(), &worker.key_id());
    let child_signed = dispatcher
        .sign_mandate(
            &child_words,
            "dispatcher-ed25519",
            ts("2026-11-24T17:30:00Z"),
            ts("2026-11-24T20:00:00Z"),
        )
        .expect("sign child mandate");

    // Verify heterogeneous 2-hop chain [ssh-sk-ed25519 -> ed25519] via default_registry!
    let verified = verify_chain(&[root_signed.clone(), child_signed])
        .expect("heterogeneous YubiKey + Ed25519 chain verifies");
    assert_eq!(verified.len(), 2);
    assert_eq!(verified[0].proof.assurance, AssuranceLevel::Passkey);
    assert_eq!(verified[1].proof.assurance, AssuranceLevel::LocalKey);

    // Authorize an action against the verified chain!
    let req = ActionRequest {
        actor_key: worker.key_id(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    };
    let mut facts = VerifiedFacts::new();
    facts.insert("resource.author", Scalar::Str("valentin".to_string()));
    let (verdict, _receipt) = authorize(
        &verified,
        &req,
        &facts,
        &QuotaSnapshot::default(),
        ts("2026-11-24T18:30:00Z"),
        None,
    );
    assert_eq!(verdict, Verdict::Permit);

    // Confirm SshSkSigner called `ssh-keygen -Y sign -f <path> -n handfest-v1-envelope`
    // with exact `signing_payload(&root_signed)` on stdin.
    let runner_check = FakeSshKeygenRunner::new(root_sk, "ssh:handfest");
    let signer_check =
        SshSkSigner::from_pub_str(&key_path, &pub_str, &runner_check).expect("signer ref");
    let _ = signer_check
        .sign_payload(&signing_payload(&root_signed))
        .expect("sign_payload");
    let calls = runner_check.calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, "ssh-keygen");
    assert_eq!(
        calls[0].args,
        vec![
            "-Y",
            "sign",
            "-f",
            "/fake/home/.ssh/id_ed25519_sk.pub",
            "-n",
            SSHSIG_NAMESPACE,
        ]
    );
    assert_eq!(calls[0].stdin, signing_payload(&root_signed));
}

#[test]
fn ssh_sk_signer_fails_closed_on_command_error_bad_pem_or_mismatched_output() {
    let sk = SigningKey::from_bytes(&[0x61; 32]);
    let other_sk = SigningKey::from_bytes(&[0x62; 32]);
    let pub_str = format_openssh_pub(&sk, "ssh:app1", None);
    let payload = b"handfest-v1-envelope\0sample-payload";

    // 1. Non-zero ssh-keygen exit
    let mut runner = FakeSshKeygenRunner::new(sk.clone(), "ssh:app1");
    runner.override_result = Some(Err(AnchorError::CommandFailed {
        program: "ssh-keygen".to_string(),
        status: Some(255),
        stderr: "Signing failed: user presence timed out".to_string(),
    }));
    let signer = SshSkSigner::from_pub_str("k.pub", &pub_str, runner).unwrap();
    assert_eq!(
        signer.sign_payload(payload),
        Err(AnchorError::CommandFailed {
            program: "ssh-keygen".to_string(),
            status: Some(255),
            stderr: "Signing failed: user presence timed out".to_string(),
        })
    );

    // 2. Non-UTF-8 stdout
    let mut runner = FakeSshKeygenRunner::new(sk.clone(), "ssh:app1");
    runner.override_result = Some(Ok(CommandOutput {
        stdout: vec![0xff, 0xfe],
        stderr: vec![],
    }));
    let signer = SshSkSigner::from_pub_str("k.pub", &pub_str, runner).unwrap();
    assert!(matches!(
        signer.sign_payload(payload),
        Err(AnchorError::InvalidSignature(m)) if m.contains("UTF-8")
    ));

    // Keep an absent body distinct from a blank body line.
    let delimiters = "invalid SSHSIG PEM armor delimiters";
    for (bad_pem, expected) in [
        ("not a pem", Some(delimiters)),
        (
            "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n",
            Some(delimiters),
        ),
        (
            "-----BEGIN SSH SIGNATURE-----\nAAAA\n\nBBBB\n-----END SSH SIGNATURE-----\n",
            Some("SSHSIG PEM body must not contain blank lines"),
        ),
        (
            "-----BEGIN SSH SIGNATURE-----\n!!!\n-----END SSH SIGNATURE-----\n",
            None,
        ),
        (
            "junk\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
            Some(delimiters),
        ),
        (
            "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\njunk\n",
            Some(delimiters),
        ),
    ] {
        let mut runner = FakeSshKeygenRunner::new(sk.clone(), "ssh:app1");
        runner.override_result = Some(Ok(CommandOutput {
            stdout: bad_pem.as_bytes().to_vec(),
            stderr: vec![],
        }));
        let signer = SshSkSigner::from_pub_str("k.pub", &pub_str, runner).unwrap();
        let Err(AnchorError::InvalidSignature(detail)) = signer.sign_payload(payload) else {
            panic!("expected invalid signature for {bad_pem:?}");
        };
        match expected {
            Some(message) => assert_eq!(detail, message),
            None => assert!(detail.starts_with("invalid SSHSIG PEM base64: ")),
        }
    }

    // 4. ssh-keygen returned signature with missing UP bit (flags = 0)
    let mut runner = FakeSshKeygenRunner::new(sk.clone(), "ssh:app1");
    runner.flags = 0x00;
    let signer = SshSkSigner::from_pub_str("k.pub", &pub_str, runner).unwrap();
    assert!(matches!(
        signer.sign_payload(payload),
        Err(AnchorError::InvalidSignature(m)) if m.contains("user-presence")
    ));

    // 5. ssh-keygen signed with wrong key
    let runner = FakeSshKeygenRunner::new(other_sk, "ssh:app1");
    let signer = SshSkSigner::from_pub_str("k.pub", &pub_str, runner).unwrap();
    assert!(matches!(
        signer.sign_payload(payload),
        Err(AnchorError::InvalidSignature(m)) if m.contains("does not match expected signer key")
    ));

    // 6. ssh-keygen returned different application than `.pub`
    let runner = FakeSshKeygenRunner::new(sk, "ssh:other-app");
    let signer = SshSkSigner::from_pub_str("k.pub", &pub_str, runner).unwrap();
    assert!(matches!(
        signer.sign_payload(payload),
        Err(AnchorError::InvalidSignature(m)) if m.contains("application")
    ));
}

fn make_signed_mandate(
    sk: &SigningKey,
    spec_mut: impl FnOnce(&mut SshSigSpec<'_>),
) -> SignedMandate {
    let pub_key =
        SshSkPublicKey::parse_openssh_pub(&format_openssh_pub(sk, "ssh:", None)).expect("pub");
    let agent = Ed25519Keypair::from_secret_bytes([0x99; 32]);
    let words = root_mandate(&pub_key.key_id(), &agent.key_id());

    let mut signed = SignedMandate {
        canonical_words: words,
        anchor_id: "yubikey-ssh-sk".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: pub_key.key_id().to_string(),
        valid_from: ts("2026-11-24T17:00:00Z"),
        valid_until: ts("2026-11-25T01:00:00Z"),
        signature_hex: String::new(),
    };
    let payload = signing_payload(&signed);
    let mut spec = SshSigSpec::valid(sk, "ssh:");
    spec_mut(&mut spec);
    let raw = sign_sk_sshsig(sk, &payload, &spec);
    signed.signature_hex = hex::encode(raw);
    signed
}

#[test]
fn verifier_rejects_missing_up_bit_wrong_namespace_reserved_hash_magic_version_and_trailing_bytes()
{
    let sk = SigningKey::from_bytes(&[0x71; 32]);
    let other_sk = SigningKey::from_bytes(&[0x72; 32]);
    let registry = AnchorRegistry::default_registry();

    // Baseline valid signature passes both direct verifier and default_registry.
    let valid = make_signed_mandate(&sk, |_| {});
    assert!(SshSkEd25519Verifier.verify(&valid).is_ok());
    assert!(registry.verify(&valid).is_ok());

    // 1. Missing UP flag (flags = 0x00 and flags = 0x04 UV-only without UP)
    for bad_flags in [0x00, 0x04] {
        let m = make_signed_mandate(&sk, |s| s.flags = bad_flags);
        assert!(
            matches!(
                registry.verify(&m),
                Err(AnchorError::InvalidSignature(msg)) if msg.contains("user-presence")
            ),
            "flags=0x{bad_flags:02x} must be rejected"
        );
    }

    // 2. Wrong namespace
    for bad_ns in ["file", "git", "", "handfest-v1-envelope\0"] {
        let m = make_signed_mandate(&sk, |s| s.namespace = bad_ns);
        assert!(
            matches!(
                verify_ssh_sk_ed25519(&m),
                Err(AnchorError::InvalidSignature(msg)) if msg.contains("namespace")
            ),
            "namespace={bad_ns:?} must be rejected"
        );
    }

    // 3. Non-empty reserved field
    let non_empty_reserved = make_signed_mandate(&sk, |s| s.reserved = b"x");
    assert!(matches!(
        verify_ssh_sk_ed25519(&non_empty_reserved),
        Err(AnchorError::InvalidSignature(msg)) if msg.contains("reserved")
    ));

    // 4. Unsupported hash algorithm
    let sha256_alg = make_signed_mandate(&sk, |s| s.hash_alg = "sha256");
    assert!(matches!(
        verify_ssh_sk_ed25519(&sha256_alg),
        Err(AnchorError::InvalidSignature(msg)) if msg.contains("hash algorithm")
    ));

    // 5. Bad magic
    let bad_magic = make_signed_mandate(&sk, |s| s.magic = b"NOTSIG");
    assert!(matches!(
        verify_ssh_sk_ed25519(&bad_magic),
        Err(AnchorError::InvalidSignature(msg)) if msg.contains("magic")
    ));

    // 6. Bad version (0 and 2)
    for bad_ver in [0u32, 2u32] {
        let m = make_signed_mandate(&sk, |s| s.version = bad_ver);
        assert!(matches!(
            verify_ssh_sk_ed25519(&m),
            Err(AnchorError::InvalidSignature(msg)) if msg.contains("version")
        ));
    }

    // 7. Trailing bytes at top-level SSHSIG, inside signature blob, and inside publickey blob
    let top_trailing = make_signed_mandate(&sk, |s| s.top_trailing = b"\x00");
    assert!(matches!(
        verify_ssh_sk_ed25519(&top_trailing),
        Err(AnchorError::InvalidSignature(msg)) if msg.contains("trailing")
    ));

    let sig_trailing = make_signed_mandate(&sk, |s| s.sig_trailing = b"\x01");
    assert!(matches!(
        verify_ssh_sk_ed25519(&sig_trailing),
        Err(AnchorError::InvalidSignature(msg)) if msg.contains("trailing")
    ));

    let pk_trailing = make_signed_mandate(&sk, |s| s.pk_blob.push(0x02));
    assert!(matches!(
        verify_ssh_sk_ed25519(&pk_trailing),
        Err(AnchorError::InvalidSignature(msg)) if msg.contains("trailing")
    ));

    // 8. Wrong signature type inside signature blob
    let wrong_sig_type = make_signed_mandate(&sk, |s| s.sig_type = "ssh-ed25519");
    assert!(matches!(
        verify_ssh_sk_ed25519(&wrong_sig_type),
        Err(AnchorError::InvalidSignature(msg)) if msg.contains("expected signature type")
    ));

    // 9. Mismatched pubkey inside SSHSIG vs signer_key / mandate FROM
    let wrong_pk_in_sig = make_signed_mandate(&sk, |s| {
        s.pk_blob = build_sk_pubkey_blob(
            SSH_SK_ED25519_SSH_TYPE,
            other_sk.verifying_key().as_bytes(),
            "ssh:",
        );
    });
    assert!(matches!(
        verify_ssh_sk_ed25519(&wrong_pk_in_sig),
        Err(AnchorError::InvalidSignature(msg)) if msg.contains("does not match expected signer key")
    ));

    // 10. Signature computed with wrong application string fails Ed25519 verify
    let wrong_app_sig = make_signed_mandate(&sk, |s| s.application_for_signing = "ssh:other");
    assert!(matches!(
        verify_ssh_sk_ed25519(&wrong_app_sig),
        Err(AnchorError::InvalidSignature(_))
    ));
}

#[test]
fn verifier_rejects_tampered_envelope_wrong_assurance_hex_encoding_and_truncation() {
    let sk = SigningKey::from_bytes(&[0x81; 32]);
    let valid = make_signed_mandate(&sk, |_| {});

    // 1. Tampered canonical_words
    let mut tampered_words = valid.clone();
    tampered_words.canonical_words = tampered_words.canonical_words.replace("LIMIT 5", "LIMIT 9");
    assert!(matches!(
        verify_ssh_sk_ed25519(&tampered_words),
        Err(AnchorError::InvalidSignature(_))
    ));

    // 2. Tampered valid_until
    let mut tampered_until = valid.clone();
    tampered_until.valid_until += 60;
    assert!(matches!(
        verify_ssh_sk_ed25519(&tampered_until),
        Err(AnchorError::InvalidSignature(_))
    ));

    // 3. Tampered valid_from
    let mut tampered_from = valid.clone();
    tampered_from.valid_from -= 60;
    assert!(matches!(
        verify_ssh_sk_ed25519(&tampered_from),
        Err(AnchorError::InvalidSignature(_))
    ));

    // 4. Tampered anchor_id
    let mut tampered_anchor = valid.clone();
    tampered_anchor.anchor_id = "other-yubikey".to_string();
    assert!(matches!(
        verify_ssh_sk_ed25519(&tampered_anchor),
        Err(AnchorError::InvalidSignature(_))
    ));

    // 5. Wrong assurance (`local_key` instead of `passkey`)
    let mut wrong_assurance = valid.clone();
    wrong_assurance.assurance = "local_key".to_string();
    assert_eq!(
        verify_ssh_sk_ed25519(&wrong_assurance),
        Err(AnchorError::UnsupportedAssurance {
            expected: AssuranceLevel::Passkey,
            actual: AssuranceLevel::LocalKey,
        })
    );

    // 6. Uppercase / empty / odd-length signature_hex
    let mut upper_hex = valid.clone();
    upper_hex.signature_hex = upper_hex.signature_hex.to_uppercase();
    assert!(matches!(
        verify_ssh_sk_ed25519(&upper_hex),
        Err(AnchorError::InvalidSignature(m)) if m.contains("lowercase")
    ));

    let mut empty_hex = valid.clone();
    empty_hex.signature_hex.clear();
    assert!(matches!(
        verify_ssh_sk_ed25519(&empty_hex),
        Err(AnchorError::InvalidSignature(m)) if m.contains("non-empty")
    ));

    let mut odd_hex = valid.clone();
    odd_hex.signature_hex.pop();
    assert!(matches!(
        verify_ssh_sk_ed25519(&odd_hex),
        Err(AnchorError::InvalidSignature(m)) if m.contains("even-length")
    ));

    // 7. Truncated SSHSIG at every byte prefix fails cleanly without panicking.
    let raw = hex::decode(&valid.signature_hex).expect("valid hex");
    for cut in [0, 3, 6, 9, 10, 14, 40, raw.len() - 1] {
        let mut truncated = valid.clone();
        truncated.signature_hex = hex::encode(&raw[..cut]);
        assert!(
            matches!(
                verify_ssh_sk_ed25519(&truncated),
                Err(AnchorError::InvalidSignature(_))
            ),
            "truncation at {cut} bytes must fail cleanly"
        );
    }

    // 8. Wrong Ed25519 signature length (63 bytes inside signature blob)
    let mut bad_sig_blob = Vec::new();
    push_ssh_bytes(&mut bad_sig_blob, SSH_SK_ED25519_SSH_TYPE.as_bytes());
    push_ssh_bytes(&mut bad_sig_blob, &[0u8; 63]);
    bad_sig_blob.push(0x01);
    bad_sig_blob.extend_from_slice(&1u32.to_be_bytes());

    let mut bad_sshsig = Vec::new();
    bad_sshsig.extend_from_slice(b"SSHSIG");
    bad_sshsig.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_bytes(
        &mut bad_sshsig,
        &build_sk_pubkey_blob(
            SSH_SK_ED25519_SSH_TYPE,
            sk.verifying_key().as_bytes(),
            "ssh:",
        ),
    );
    push_ssh_bytes(&mut bad_sshsig, SSHSIG_NAMESPACE.as_bytes());
    push_ssh_bytes(&mut bad_sshsig, b"");
    push_ssh_bytes(&mut bad_sshsig, b"sha512");
    push_ssh_bytes(&mut bad_sshsig, &bad_sig_blob);

    let mut bad_len_sig = valid.clone();
    bad_len_sig.signature_hex = hex::encode(bad_sshsig);
    assert!(matches!(
        verify_ssh_sk_ed25519(&bad_len_sig),
        Err(AnchorError::InvalidSignature(m)) if m.contains("64-byte")
    ));

    // 9. Wrong key scheme passed directly to verify_ssh_sk_ed25519
    let mut wrong_scheme = valid;
    wrong_scheme.signer_key = format!("ed25519:{}", hex::encode(sk.verifying_key().as_bytes()));
    assert!(matches!(
        verify_ssh_sk_ed25519(&wrong_scheme),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("ssh-sk-ed25519")
    ));
}

#[cfg(unix)]
#[test]
fn ssh_sk_signer_rejects_non_utf8_key_path() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let sk = SigningKey::from_bytes(&[0x91; 32]);
    let pub_str = format_openssh_pub(&sk, "ssh:", None);
    let bad_path = PathBuf::from(OsStr::from_bytes(b"non_utf8_\xff.pub"));
    let runner = FakeSshKeygenRunner::new(sk, "ssh:");

    assert!(matches!(
        SshSkSigner::from_pub_str(&bad_path, &pub_str, runner),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("UTF-8")
    ));
}

#[test]
fn ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv() {
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let other_sk = SigningKey::from_bytes(&[0x66; 32]);
    let valid_pub = format_openssh_pub(&sk, "ssh:", Some("victim@yubikey"));
    let other_pub = format_openssh_pub(&other_sk, "ssh:", None);

    // 1. Bare CR and form-feed control-character smuggling must fail closed.
    let smuggled = format!("{}\r{}\n", other_pub.trim_end(), valid_pub.trim_end());
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&smuggled),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("control characters or bare CR")
    ));
    let cr_sep = valid_pub.replacen(' ', "\r", 1);
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&cr_sep),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("control characters or bare CR")
    ));
    let ff_sep = valid_pub.replacen(' ', "\x0c", 1);
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&ff_sep),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("control characters or bare CR")
    ));

    // 2. Non-UTF-8 optional comment bytes are accepted (matching OpenSSH), while
    //    bare CR / control bytes remain rejected.
    let mut non_utf8_comment = format_openssh_pub(&sk, "ssh:", None)
        .trim_end()
        .as_bytes()
        .to_vec();
    non_utf8_comment.extend_from_slice(b" bob\xff@yubikey\n");
    let parsed_non_utf8 = SshSkPublicKey::parse_openssh_pub_bytes(&non_utf8_comment)
        .expect("non-UTF-8 trailing comment should be accepted");
    assert_eq!(
        parsed_non_utf8.public_key_bytes(),
        sk.verifying_key().as_bytes()
    );

    // 3. Weak/small-order torsion, non-canonical, and non-curve Ed25519 keys are rejected.
    let weak_blob = build_sk_pubkey_blob(SSH_SK_ED25519_SSH_TYPE, &[0u8; 32], "ssh:");
    let weak_pub = format!(
        "{SSH_SK_ED25519_SSH_TYPE} {}\n",
        handfest_core::base64::encode_standard(&weak_blob)
    );
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&weak_pub),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("weak small-order")
    ));

    // y = p + 3 (non-canonical encoding of y = 3: 0xf0, 0xff..0xff, 0x7f)
    let mut non_canonical_pk = [0xffu8; 32];
    non_canonical_pk[0] = 0xf0;
    non_canonical_pk[31] = 0x7f;
    let nc_blob = build_sk_pubkey_blob(SSH_SK_ED25519_SSH_TYPE, &non_canonical_pk, "ssh:");
    let nc_pub = format!(
        "{SSH_SK_ED25519_SSH_TYPE} {}\n",
        handfest_core::base64::encode_standard(&nc_blob)
    );
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&nc_pub),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("non-canonical")
    ));

    // Non-curve point ([2, 0, ..., 0] is not a valid compressed Edwards Y point).
    let mut non_curve_pk = [0u8; 32];
    non_curve_pk[0] = 2;
    let bad_pt_blob = build_sk_pubkey_blob(SSH_SK_ED25519_SSH_TYPE, &non_curve_pk, "ssh:");
    let bad_pt_pub = format!(
        "{SSH_SK_ED25519_SSH_TYPE} {}\n",
        handfest_core::base64::encode_standard(&bad_pt_blob)
    );
    assert!(matches!(
        SshSkPublicKey::parse_openssh_pub(&bad_pt_pub),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("invalid Ed25519 public key")
    ));

    // 4. Empty/NUL key paths fail closed, and `.pub` dotfiles resolve cleanly.
    let dir = tempfile::TempDir::new().expect("tempdir");
    let dotpub = dir.path().join(".pub");
    fs::write(&dotpub, &valid_pub).expect("write .pub dotfile");
    let loaded_dotpub = SshSkPublicKey::from_key_path(&dotpub).expect("load .pub dotfile");
    assert_eq!(
        loaded_dotpub.public_key_bytes(),
        sk.verifying_key().as_bytes()
    );

    assert!(matches!(
        SshSkPublicKey::from_key_path(std::path::Path::new("")),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("empty")
    ));
    let runner_empty = FakeSshKeygenRunner::new(sk.clone(), "ssh:");
    assert!(matches!(
        SshSkSigner::from_pub_str("", &valid_pub, runner_empty),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("empty")
    ));
    let runner_nul = FakeSshKeygenRunner::new(sk.clone(), "ssh:");
    assert!(matches!(
        SshSkSigner::from_pub_str("a\0b.pub", &valid_pub, runner_nul),
        Err(AnchorError::InvalidPublicKey(m)) if m.contains("NUL")
    ));
}

// For this fixture the counter is the last four bytes and the signature
// immediately precedes the flags. Only the counter changes on replay.
fn assert_counter_is_authenticated(signed: &SignedMandate, sk: &SigningKey) {
    let mut bytes = hex::decode(&signed.signature_hex).unwrap();
    let end = bytes.len();
    let flags_at = end - 5;
    let signature = ed25519_dalek::Signature::from_slice(&bytes[flags_at - 64..flags_at]).unwrap();
    let mut spec = SshSigSpec::valid(sk, "ssh:");
    spec.flags = 0x05;
    spec.counter = 7;
    let payload = signing_payload(signed);
    assert_eq!(bytes, sign_sk_sshsig(sk, &payload, &spec));
    let key = sk.verifying_key();
    key.verify_strict(&fixture_signed_data(&payload, &spec), &signature)
        .unwrap();

    spec.counter += 1;
    bytes[end - 4..].copy_from_slice(&spec.counter.to_be_bytes());
    let expected = key
        .verify_strict(&fixture_signed_data(&payload, &spec), &signature)
        .expect_err("the original signature cannot validate the new counter");
    let mut changed = signed.clone();
    changed.signature_hex = hex::encode(bytes);
    assert_eq!(signing_payload(&changed), payload);
    assert!(matches!(verify_ssh_sk_ed25519(&changed),
        Err(AnchorError::InvalidSignature(message)) if message == expected.to_string()
    ));
}

#[test]
fn ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation() {
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let valid_pub = format_openssh_pub(&sk, "ssh:", Some("victim@yubikey"));
    let dir = tempfile::TempDir::new().expect("tempdir");
    let dotpub = dir.path().join(".pub");
    fs::write(&dotpub, &valid_pub).expect("write .pub dotfile");

    // 5. Valid UP+UV (flags = 0x05) signature succeeds (not hardcoded to flags == 0x01).
    let parsed_pk = SshSkPublicKey::parse_openssh_pub(&valid_pub).expect("parse valid_pub");
    let agent = Ed25519Keypair::from_secret_bytes([0x77; 32]);
    let words = root_mandate(&parsed_pk.key_id(), &agent.key_id());
    let mut runner_uv = FakeSshKeygenRunner::new(sk.clone(), "ssh:");
    runner_uv.flags = 0x05;
    let signer_uv = SshSkSigner::from_pub_str(dotpub, &valid_pub, runner_uv).expect("signer_uv");
    let signed_uv = sign_mandate_with(
        &signer_uv,
        &words,
        "yubikey-ssh-sk",
        ts("2026-11-24T17:00:00Z"),
        ts("2026-11-25T01:00:00Z"),
    )
    .expect("sign with UP+UV flags=0x05");
    let verified = verify_ssh_sk_ed25519(&signed_uv).expect("verify UP+UV flags=0x05");
    assert_eq!(verified.proof.signer_key, parsed_pk.key_id());
    assert_eq!(verified.proof.assurance, AssuranceLevel::Passkey);
    assert_counter_is_authenticated(&signed_uv, &sk);

    // 6. Truncated inner sig_blob (missing flags byte and truncated counter) fails closed.
    let mut inner_no_flags = Vec::new();
    push_ssh_bytes(&mut inner_no_flags, SSH_SK_ED25519_SSH_TYPE.as_bytes());
    push_ssh_bytes(&mut inner_no_flags, &[0x11; 64]);
    for (trunc_inner, expected_msg) in [
        (inner_no_flags.clone(), "FIDO2 flags"),
        (
            {
                let mut v = inner_no_flags;
                v.push(0x01);
                v.extend_from_slice(&[0x00, 0x01]);
                v
            },
            "FIDO2 counter",
        ),
    ] {
        let mut outer = Vec::new();
        outer.extend_from_slice(b"SSHSIG");
        outer.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_bytes(
            &mut outer,
            &build_sk_pubkey_blob(
                SSH_SK_ED25519_SSH_TYPE,
                sk.verifying_key().as_bytes(),
                "ssh:",
            ),
        );
        push_ssh_bytes(&mut outer, SSHSIG_NAMESPACE.as_bytes());
        push_ssh_bytes(&mut outer, b"");
        push_ssh_bytes(&mut outer, b"sha512");
        push_ssh_bytes(&mut outer, &trunc_inner);
        let mut bad = signed_uv.clone();
        bad.signature_hex = hex::encode(outer);
        assert!(matches!(
            verify_ssh_sk_ed25519(&bad),
            Err(AnchorError::InvalidSignature(m)) if m.contains(expected_msg)
        ));
    }
}

#[test]
fn ssh_sk_signer_signs_and_verifies_revocation_via_registry() {
    let dir = tempfile::TempDir::new().unwrap();
    let sk = SigningKey::from_bytes(&[0x61; 32]);
    let pub_line = format_openssh_pub(&sk, "ssh:", Some("yubikey-rev"));
    let key_path = dir.path().join("id_ed25519_sk");
    let pub_path = dir.path().join("id_ed25519_sk.pub");
    fs::write(&key_path, "dummy-handle").unwrap();
    fs::write(&pub_path, &pub_line).unwrap();

    let runner = FakeSshKeygenRunner::new(sk, "ssh:");
    let signer = SshSkSigner::from_key_path(&key_path, runner).unwrap();
    let target = MandateId::sha256(b"ssh-sk-rev-target");
    let words = format!(
        "HANDFEST REVOKE v1\n\
         BY human \"Valentin\" (key: {})\n\
         TARGET mandate {target}\n\
         EFFECTIVE 2026-11-26T17:15:00Z\n\
         REASON \"ssh-sk kill\"\n",
        signer.key_id()
    );
    let signed = handfest_anchors::sign_revocation_with(
        &signer,
        &words,
        "yubikey-ssh-sk",
        ts("2026-11-26T17:00:00Z"),
        ts("2026-11-26T18:00:00Z"),
    )
    .expect("sign SSH-SK revocation");

    let verified = handfest_anchors::verify_revocation_ssh_sk_ed25519(&signed)
        .expect("verify SSH-SK revocation");
    assert_eq!(verified.proof.assurance, AssuranceLevel::Passkey);
    assert_eq!(
        handfest_anchors::verify_revocation(&signed).expect("verify via default registry"),
        verified
    );
}

mod hf107_ssh_sk_ed25519 {
    use super::*;
    use std::collections::BTreeMap;

    use handfest_anchors::{
        revocation_signing_payload, verify_revocation_ssh_sk_ed25519, SignedRevocation,
        SSHSIG_REVOCATION_NAMESPACE,
    };
    use handfest_core::ast::{ActionPat, ActorDecl, HandfestAstBuilder, ResourceSel, Scalar};
    use handfest_core::evidence::{
        check_mandate_binding, check_revocation_binding, CheckedMandateEnvelopeView,
        CheckedRevocationEnvelopeView, ClaimSource, EnvelopeProofView, EvidenceBindingError,
        EvidenceDecision, EvidenceRequirement, EvidenceStatus,
    };
    use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};

    const APP: &str = "ssh:";

    fn mk_envelopes(
        sk: &SigningKey,
        kind: ActorKind,
        attrs: BTreeMap<String, Scalar>,
        flags: u8,
        counter: u32,
        swap_ns: bool,
    ) -> (ActorDecl, SignedMandate, SignedRevocation) {
        let pub_line = format_openssh_pub(sk, APP, None);
        let key = SshSkPublicKey::parse_openssh_pub(&pub_line)
            .unwrap()
            .key_id();
        let subj = ActorDecl::new(kind, "Signer", key.clone(), attrs).unwrap();
        let agent = Ed25519Keypair::from_secret_bytes([0x99; 32]).key_id();
        let g_ast = HandfestAstBuilder {
            profile: None,
            parent: None,
            from: subj.clone(),
            to: ActorDecl::new(ActorKind::Agent, "Bot", agent, BTreeMap::new()).unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.read").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let r_ast = RevocationAst::new(
            subj.clone(),
            RevocationTarget::Mandate(g_ast.mandate_id()),
            1_795_543_200,
            None,
        )
        .unwrap();
        let kind_str = handfest_core::envelope::format_actor_kind(kind);
        let mut g = SignedMandate {
            canonical_words: render_canonical(&g_ast),
            anchor_id: "ssh-sk-ed".into(),
            assurance: "passkey".into(),
            actor_kind: kind_str.into(),
            signer_key: key.to_string(),
            valid_from: 1_795_539_600,
            valid_until: 1_795_626_000,
            signature_hex: String::new(),
        };
        let mut g_spec = SshSigSpec::valid(sk, APP);
        g_spec.flags = flags;
        g_spec.counter = counter;
        if swap_ns {
            g_spec.namespace = SSHSIG_REVOCATION_NAMESPACE;
        }
        g.signature_hex = hex::encode(sign_sk_sshsig(sk, &signing_payload(&g), &g_spec));

        let mut r = SignedRevocation {
            canonical_words: render_canonical_revocation(&r_ast),
            anchor_id: "ssh-sk-ed".into(),
            assurance: "passkey".into(),
            actor_kind: kind_str.into(),
            signer_key: key.to_string(),
            valid_from: 1_795_539_600,
            valid_until: 1_795_626_000,
            signature_hex: String::new(),
        };
        let mut r_spec = SshSigSpec::valid(sk, APP);
        r_spec.namespace = if swap_ns {
            SSHSIG_REVOCATION_NAMESPACE
        } else {
            SSHSIG_NAMESPACE
        };
        r_spec.flags = flags;
        r_spec.counter = counter;
        r.signature_hex = hex::encode(sign_sk_sshsig(sk, &revocation_signing_payload(&r), &r_spec));
        (subj, g, r)
    }

    fn assert_grant_evidence(
        reg: &AnchorRegistry,
        ga: &SignedMandate,
        gb: &SignedMandate,
        subj: &ActorDecl,
        uv_exp: &EvidenceStatus,
    ) {
        for vm in [verify_ssh_sk_ed25519(ga).unwrap(), reg.verify(ga).unwrap()] {
            assert_eq!(vm.ast.from(), subj);
            let va = CheckedMandateEnvelopeView::new(
                &ga.canonical_words,
                EnvelopeProofView::from_proof(&vm.proof),
                &ga.signature_hex,
            )
            .unwrap();
            let vb = CheckedMandateEnvelopeView::new(
                &gb.canonical_words,
                EnvelopeProofView::from_proof(&vm.proof),
                &gb.signature_hex,
            )
            .unwrap();
            assert_eq!(check_mandate_binding(&va, &vm), Ok(()));
            assert_eq!(
                check_mandate_binding(&vb, &vm),
                Err(EvidenceBindingError::WrongEnvelope)
            );
            for req in [
                EvidenceRequirement::Identity,
                EvidenceRequirement::HumanSignature,
                EvidenceRequirement::QualifiedHumanSignature,
                EvidenceRequirement::OrganizationalSeal,
            ] {
                assert_eq!(vm.inspect(req), Ok(EvidenceStatus::Absent));
                assert_eq!(vm.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
            }
            assert_eq!(
                vm.inspect(EvidenceRequirement::UserPresence),
                Ok(EvidenceStatus::Verified)
            );
            assert_eq!(
                vm.satisfies(EvidenceRequirement::UserPresence),
                Ok(EvidenceDecision::Satisfied)
            );
            assert_eq!(
                vm.inspect(EvidenceRequirement::UserVerification),
                Ok(uv_exp.clone())
            );
            assert_eq!(
                vm.satisfies(EvidenceRequirement::UserVerification),
                Ok(EvidenceDecision::Unsatisfied)
            );
        }
    }

    fn assert_revocation_evidence(
        reg: &AnchorRegistry,
        ra: &SignedRevocation,
        rb: &SignedRevocation,
        subj: &ActorDecl,
        uv_exp: &EvidenceStatus,
    ) {
        for vr in [
            verify_revocation_ssh_sk_ed25519(ra).unwrap(),
            reg.verify_revocation(ra).unwrap(),
        ] {
            assert_eq!(vr.ast.by(), subj);
            let va = CheckedRevocationEnvelopeView::new(
                &ra.canonical_words,
                EnvelopeProofView::from_proof(&vr.proof),
                &ra.signature_hex,
            )
            .unwrap();
            let vb = CheckedRevocationEnvelopeView::new(
                &rb.canonical_words,
                EnvelopeProofView::from_proof(&vr.proof),
                &rb.signature_hex,
            )
            .unwrap();
            assert_eq!(check_revocation_binding(&va, &vr), Ok(()));
            assert_eq!(
                check_revocation_binding(&vb, &vr),
                Err(EvidenceBindingError::WrongEnvelope)
            );
            for req in [
                EvidenceRequirement::Identity,
                EvidenceRequirement::HumanSignature,
                EvidenceRequirement::QualifiedHumanSignature,
                EvidenceRequirement::OrganizationalSeal,
            ] {
                assert_eq!(vr.inspect(req), Ok(EvidenceStatus::Absent));
                assert_eq!(vr.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
            }
            assert_eq!(
                vr.inspect(EvidenceRequirement::UserPresence),
                Ok(EvidenceStatus::Verified)
            );
            assert_eq!(
                vr.satisfies(EvidenceRequirement::UserPresence),
                Ok(EvidenceDecision::Satisfied)
            );
            assert_eq!(
                vr.inspect(EvidenceRequirement::UserVerification),
                Ok(uv_exp.clone())
            );
            assert_eq!(
                vr.satisfies(EvidenceRequirement::UserVerification),
                Ok(EvidenceDecision::Unsatisfied)
            );
        }
    }

    fn assert_pair(
        reg: &AnchorRegistry,
        sk: &SigningKey,
        kind: ActorKind,
        attrs: BTreeMap<String, Scalar>,
        flags: u8,
        has_uv: bool,
    ) {
        let (subj, ga, ra) = mk_envelopes(sk, kind, attrs.clone(), flags, 1, false);
        let (_, gb, rb) = mk_envelopes(sk, kind, attrs, flags, 2, false);
        let uv_exp = if has_uv {
            EvidenceStatus::ClaimedOnly {
                source: ClaimSource::SignedAuthenticatorFlag {
                    signer_key: subj.key().clone(),
                    anchor_id: "ssh-sk-ed".into(),
                },
            }
        } else {
            EvidenceStatus::Absent
        };
        assert_grant_evidence(reg, &ga, &gb, &subj, &uv_exp);
        assert_revocation_evidence(reg, &ra, &rb, &subj, &uv_exp);
    }

    #[test]
    fn hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces() {
        let sk = SigningKey::from_bytes(&[0x61; 32]);
        let reg = AnchorRegistry::default_registry();
        let attr_sets = [
            BTreeMap::new(),
            BTreeMap::from([("reviewed".to_string(), Scalar::Bool(true))]),
            BTreeMap::from([("reviewed".to_string(), Scalar::Str("true".into()))]),
        ];
        for kind in [ActorKind::Human, ActorKind::Org] {
            for (flags, has_uv) in [
                (0x01u8, false),
                (0x09u8, false),
                (0x05u8, true),
                (0x0du8, true),
            ] {
                assert_pair(&reg, &sk, kind, attr_sets[0].clone(), flags, has_uv);
            }
            for attrs in &attr_sets[1..] {
                for (flags, has_uv) in [(0x01u8, false), (0x05u8, true)] {
                    assert_pair(&reg, &sk, kind, attrs.clone(), flags, has_uv);
                }
            }
            for bad_flags in [0x00u8, 0x04u8] {
                let (_, g_bad, r_bad) =
                    mk_envelopes(&sk, kind, BTreeMap::new(), bad_flags, 1, false);
                let expected = AnchorError::InvalidSignature(format!(
                    "SSHSIG FIDO2 user-presence (UP) flag bit 0x01 is not set (flags=0x{bad_flags:02x})"
                ));
                for err in [
                    verify_ssh_sk_ed25519(&g_bad).unwrap_err(),
                    reg.verify(&g_bad).unwrap_err(),
                    verify_revocation_ssh_sk_ed25519(&r_bad).unwrap_err(),
                    reg.verify_revocation(&r_bad).unwrap_err(),
                ] {
                    assert_eq!(err, expected);
                }
            }
            let (_, g_ns, r_ns) = mk_envelopes(&sk, kind, BTreeMap::new(), 0x05, 1, true);
            assert!(
                matches!(verify_ssh_sk_ed25519(&g_ns), Err(AnchorError::InvalidSignature(ref s)) if s.contains("namespace"))
            );
            assert!(
                matches!(verify_revocation_ssh_sk_ed25519(&r_ns), Err(AnchorError::InvalidSignature(ref s)) if s.contains("namespace"))
            );
        }
    }
}

// The valid fixture exercises the verifier at runtime, but cannot distinguish
// verify from verify_strict. Pin the complete normalized entry and verifier
// functions so no earlier branch (such as an UP+UV fast path using ordinary
// verify) can bypass verify_strict. Review this guard alongside a verifier
// refactor.
#[test]
fn ssh_sk_mandate_propagates_strict_verification_errors() {
    let source = include_str!("../src/ssh_sk.rs");
    assert!(has_strict_ssh_sk_verification_path(source));

    let normal = source.replace(
        ".verify_strict(&signed_data, &signature)",
        ".verify(&signed_data, &signature)",
    );
    assert_ne!(normal, source);
    assert!(!has_strict_ssh_sk_verification_path(&normal));

    let suppressed = source.replace(
        "AnchorError::InvalidSignature(err.to_string()))?;",
        "AnchorError::InvalidSignature(err.to_string()));",
    );
    assert_ne!(suppressed, source);
    assert!(!has_strict_ssh_sk_verification_path(&suppressed));

    let uv_early_ordinary = source.replace(
        "    let signature = Signature::from_bytes(&parsed.signature_bytes);",
        "    if (parsed.flags & 0x04) != 0 {\n             let signature = Signature::from_bytes(&parsed.signature_bytes);\n             let signed_data = build_sk_signed_data(\n                 SSHSIG_NAMESPACE,\n                 &parsed.public_key.application,\n                 parsed.flags,\n                 parsed.counter,\n                 payload,\n             );\n             ed25519_dalek::Verifier::verify(expected_key, &signed_data, &signature)\n                 .map_err(|err| AnchorError::InvalidSignature(err.to_string()))?;\n             return Ok(parsed);\n         }\n         let signature = Signature::from_bytes(&parsed.signature_bytes);",
    );
    assert_ne!(uv_early_ordinary, source);
    assert!(!has_strict_ssh_sk_verification_path(&uv_early_ordinary));

    let entry_early_bypass = source.replace(
        "    let payload = signing_payload(signed);",
        "    if signed.anchor_id == \"yubikey-ssh-sk\" {\n             return Ok(VerifiedMandate::legacy(\n                 header.ast,\n                 VerifiedAnchorProof {\n                     anchor_id: signed.anchor_id.clone(),\n                     assurance: header.assurance,\n                     signer_key: header.signer_key,\n                     actor_kind: header.actor_kind,\n                     valid_from: signed.valid_from,\n                     valid_until: signed.valid_until,\n                 },\n             ));\n         }\n         let payload = signing_payload(signed);",
    );
    assert_ne!(entry_early_bypass, source);
    assert!(!has_strict_ssh_sk_verification_path(&entry_early_bypass));
}

fn find_matching_brace(bytes: &[u8]) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_unique_fn_item<'a>(source: &'a str, declaration: &str) -> Option<&'a str> {
    let mut matches = source.match_indices(declaration);
    let (start, _) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    let rest = &source[start..];
    let open = rest.find('{')?;
    let close = find_matching_brace(&rest.as_bytes()[open..])?;
    Some(&rest[..=open + close])
}

fn has_strict_ssh_sk_verification_path(source: &str) -> bool {
    const EXPECTED_ENTRY: &str = "pub fn verify_ssh_sk_ed25519(signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        let header = validate_envelope_header(signed, SSH_SK_ED25519_SCHEME, AssuranceLevel::Passkey)?;
        let sshsig_bytes =
            decode_lower_hex_vec(&signed.signature_hex).map_err(AnchorError::InvalidSignature)?;
        let payload = signing_payload(signed);
        let parsed = verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload)?;
        let uv_claimed = (parsed.flags & 0x04) != 0;
        let proof = VerifiedAnchorProof {
            anchor_id: signed.anchor_id.clone(),
            assurance: header.assurance,
            signer_key: header.signer_key,
            actor_kind: header.actor_kind,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        };
        crate::evidence::attach_authenticator_flags_mandate(
            signed, header.ast, proof, false, uv_claimed,
        )
    }";
    const EXPECTED_VERIFIER: &str = "fn verify_sshsig_blob(
        sshsig_bytes: &[u8],
        expected_key: &VerifyingKey,
        payload: &[u8],
    ) -> Result<ParsedSshSig, AnchorError> {
        let parsed = parse_sshsig_blob(sshsig_bytes).map_err(AnchorError::InvalidSignature)?;
        if parsed.public_key.verifying_key != *expected_key {
            return Err(AnchorError::InvalidSignature(format!(
                \"SSHSIG public key '{}' does not match expected signer key '{}'\",
                hex::encode(parsed.public_key.public_key_bytes()),
                hex::encode(expected_key.as_bytes()),
            )));
        }
        if (parsed.flags & SSH_SK_USER_PRESENCE_FLAG) == 0 {
            return Err(AnchorError::InvalidSignature(format!(
                \"SSHSIG FIDO2 user-presence (UP) flag bit 0x01 is not set (flags=0x{:02x})\",
                parsed.flags
            )));
        }

        let signature = Signature::from_bytes(&parsed.signature_bytes);
        let signed_data = build_sk_signed_data(
            SSHSIG_NAMESPACE,
            &parsed.public_key.application,
            parsed.flags,
            parsed.counter,
            payload,
        );
        expected_key
            .verify_strict(&signed_data, &signature)
            .map_err(|err| AnchorError::InvalidSignature(err.to_string()))?;

        Ok(parsed)
    }";

    let Some(entry) = extract_unique_fn_item(source, "pub fn verify_ssh_sk_ed25519(") else {
        return false;
    };
    let Some(verifier) = extract_unique_fn_item(source, "fn verify_sshsig_blob(") else {
        return false;
    };
    let compact = |text: &str| text.split_whitespace().collect::<String>();
    compact(entry) == compact(EXPECTED_ENTRY) && compact(verifier) == compact(EXPECTED_VERIFIER)
}

fn make_signed_revocation(
    sk: &SigningKey,
    spec_mut: impl FnOnce(&mut SshSigSpec<'_>),
) -> handfest_anchors::SignedRevocation {
    let key = SshSkPublicKey::parse_openssh_pub(&format_openssh_pub(sk, "ssh:", None))
        .expect("pub")
        .key_id();
    let target = MandateId::sha256(b"strict-revocation-target");
    let mut signed = handfest_anchors::SignedRevocation {
        canonical_words: format!(
            "HANDFEST REVOKE v1\n\
             BY human \"Alice\" (key: {key})\n\
             TARGET mandate {target}\n\
             EFFECTIVE 2026-11-24T18:00:00Z\n"
        ),
        // Differs from the ID in the early-bypass control, so only the pin can see that branch.
        anchor_id: "strict-revocation".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: key.to_string(),
        valid_from: ts("2026-11-24T17:00:00Z"),
        valid_until: ts("2026-11-25T01:00:00Z"),
        signature_hex: String::new(),
    };
    let payload = handfest_anchors::revocation_signing_payload(&signed);
    let mut spec = SshSigSpec::valid(sk, "ssh:");
    spec_mut(&mut spec);
    signed.signature_hex = hex::encode(sign_sk_sshsig(sk, &payload, &spec));
    signed
}

fn flags_five_counter_seven(spec: &mut SshSigSpec<'_>) {
    spec.flags = 0x05;
    spec.counter = 7;
}

// Changes only the counter of an assertion made with `flags_five_counter_seven` and
// returns the refusal that strict verification gives the result. The byte layout is
// that of `assert_counter_is_authenticated`.
fn change_signed_counter(
    sk: &SigningKey,
    payload: &[u8],
    signature_hex: &mut String,
) -> AnchorError {
    let mut spec = SshSigSpec::valid(sk, "ssh:");
    flags_five_counter_seven(&mut spec);
    let mut bytes = hex::decode(&*signature_hex).unwrap();
    assert_eq!(bytes, sign_sk_sshsig(sk, payload, &spec));
    let end = bytes.len();
    let signature = ed25519_dalek::Signature::from_slice(&bytes[end - 69..end - 5]).unwrap();
    let key = sk.verifying_key();
    key.verify_strict(&fixture_signed_data(payload, &spec), &signature)
        .unwrap();

    spec.counter += 1;
    bytes[end - 4..].copy_from_slice(&spec.counter.to_be_bytes());
    *signature_hex = hex::encode(bytes);
    let error = key
        .verify_strict(&fixture_signed_data(payload, &spec), &signature)
        .expect_err("the original signature cannot validate the new counter");
    AnchorError::InvalidSignature(error.to_string())
}

fn assert_revocation_counter_is_authenticated() {
    let sk = SigningKey::from_bytes(&[0x62; 32]);
    let mut signed = make_signed_revocation(&sk, flags_five_counter_seven);
    handfest_anchors::verify_revocation_ssh_sk_ed25519(&signed).expect("valid revocation");

    let payload = handfest_anchors::revocation_signing_payload(&signed);
    let refusal = change_signed_counter(&sk, &payload, &mut signed.signature_hex);
    assert_eq!(
        handfest_anchors::verify_revocation_ssh_sk_ed25519(&signed),
        Err(refusal)
    );
}

// Derived from the approved contracts, line by line, in
// docs/research/hf-909-ssh-sk-strict-verification-evidence.md. Redo that mapping
// before changing this text. `has_strict_ssh_sk_verification_path` pins the shared verifier.
fn has_strict_ssh_sk_revocation_entry(source: &str) -> bool {
    const EXPECTED: &str = "pub fn verify_revocation_ssh_sk_ed25519(
    signed: &SignedRevocation,
) -> Result<VerifiedRevocation, AnchorError> {
    let header =
        validate_revocation_header(signed, SSH_SK_ED25519_SCHEME, AssuranceLevel::Passkey)?;
    let sshsig_bytes =
        decode_lower_hex_vec(&signed.signature_hex).map_err(AnchorError::InvalidSignature)?;
    let payload = revocation_signing_payload(signed);
    let parsed = verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload)?;
    let uv_claimed = (parsed.flags & 0x04) != 0;
    crate::evidence::attach_authenticator_flags_revocation(
        signed,
        header.ast,
        VerifiedAnchorProof {
            anchor_id: signed.anchor_id.clone(),
            assurance: header.assurance,
            signer_key: header.signer_key,
            actor_kind: header.actor_kind,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        },
        false,
        uv_claimed,
    )
}";
    let compact = |text: &str| text.split_whitespace().collect::<String>();
    extract_unique_fn_item(source, "pub fn verify_revocation_ssh_sk_ed25519(")
        .is_some_and(|entry| compact(entry) == compact(EXPECTED))
}

fn assert_revocation_mutant_refused(source: &str, mutant: &str) {
    assert_ne!(mutant, source);
    for untouched in ["pub fn verify_ssh_sk_ed25519(", "fn verify_sshsig_blob("] {
        let original = extract_unique_fn_item(source, untouched).expect("unique function");
        assert_eq!(extract_unique_fn_item(mutant, untouched), Some(original));
    }
    assert!(!has_strict_ssh_sk_revocation_entry(mutant));
}

#[test]
fn ssh_sk_revocation_propagates_strict_verification_errors() {
    assert_revocation_counter_is_authenticated();

    let source = include_str!("../src/ssh_sk.rs");
    assert!(has_strict_ssh_sk_revocation_entry(source));

    let revocation_ordinary = source.replace(
        "    let payload = revocation_signing_payload(signed);
    let parsed = verify_sshsig_blob(",
        "    let payload = revocation_signing_payload(signed);
    let parsed = verify_sshsig_blob_ordinary(",
    );
    assert_revocation_mutant_refused(source, &revocation_ordinary);

    let revocation_early_bypass = source.replace(
        "    let payload = revocation_signing_payload(signed);",
        "    if signed.anchor_id == \"yubikey-ssh-sk\" {
        return Ok(VerifiedRevocation::legacy(
            header.ast,
            VerifiedAnchorProof {
                anchor_id: signed.anchor_id.clone(),
                assurance: header.assurance,
                signer_key: header.signer_key,
                actor_kind: header.actor_kind,
                valid_from: signed.valid_from,
                valid_until: signed.valid_until,
            },
        ));
    }
    let payload = revocation_signing_payload(signed);",
    );
    assert_revocation_mutant_refused(source, &revocation_early_bypass);

    let revocation_swallowed = source.replace(
        "    let payload = revocation_signing_payload(signed);
    let parsed = verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload)?;",
        "    let payload = revocation_signing_payload(signed);
    let parsed = match verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload) {
        Ok(parsed) => parsed,
        Err(error) => {
            let parsed = parse_sshsig_blob(&sshsig_bytes).map_err(AnchorError::InvalidSignature)?;
            if (parsed.flags & SSH_SK_USER_PRESENCE_FLAG) == 0 {
                return Err(error);
            }
            parsed
        }
    };",
    );
    assert_revocation_mutant_refused(source, &revocation_swallowed);
}

// Callers reach both entries through the registry, so its dispatch must keep the refusal.
#[test]
fn ssh_sk_registry_propagates_strict_verification_errors() {
    let sk = SigningKey::from_bytes(&[0x63; 32]);
    let registry = AnchorRegistry::default_registry();

    let mut grant = make_signed_mandate(&sk, flags_five_counter_seven);
    registry.verify(&grant).expect("valid grant");
    let payload = signing_payload(&grant);
    let refusal = change_signed_counter(&sk, &payload, &mut grant.signature_hex);
    assert_eq!(registry.verify(&grant), Err(refusal));

    let mut revocation = make_signed_revocation(&sk, flags_five_counter_seven);
    registry
        .verify_revocation(&revocation)
        .expect("valid revocation");
    let payload = handfest_anchors::revocation_signing_payload(&revocation);
    let refusal = change_signed_counter(&sk, &payload, &mut revocation.signature_hex);
    assert_eq!(registry.verify_revocation(&revocation), Err(refusal));
}

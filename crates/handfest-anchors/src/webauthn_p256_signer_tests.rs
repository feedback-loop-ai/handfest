use std::cell::RefCell;

use handfest_core::base64::encode_standard;
use handfest_core::gate::{
    authorize, authorize_with_revocations, ActionRequest, QuotaSnapshot, VerifiedFacts,
};
use handfest_core::Verdict;
use serde_json::{json, Value};

use super::*;
use crate::webauthn_p256::tests::{
    auth_data, client_data, revocation_words, scalar_complement, sign_der, sign_raw, test_key,
    test_key_id, ts, ORIGIN, OTHER_SECRET, RP_ID, SECRET, UP_UV,
};
use crate::{
    revocation_signing_payload, sign_mandate_with, sign_revocation_with, signing_payload,
    verify_chain, verify_revocations, verify_webauthn_p256, CommandOutput, Ed25519Keypair,
};

const CRED_ID_B64: &str = "c2UtY3JlZC0wMQ==";

/// What a helper writes back; `der: None` signs the other two fields with the enrolled key.
struct Assertion {
    auth_data: Vec<u8>,
    client_data_json: String,
    der: Option<Vec<u8>>,
}

impl Assertion {
    /// The assertion an honest authenticator produces for a helper request.
    fn honest(request: &Value) -> Self {
        let field = |name: &str| request[name].as_str().unwrap().to_string();
        Self {
            auth_data: auth_data(&field("rp_id"), UP_UV),
            client_data_json: client_data(
                "webauthn.get",
                &field("challenge_b64url"),
                &field("origin"),
            ),
            der: None,
        }
    }

    fn into_stdout(self) -> Vec<u8> {
        let der = self
            .der
            .unwrap_or_else(|| sign_der(&SECRET, &self.auth_data, &self.client_data_json));
        response_stdout(&self.auth_data, self.client_data_json.as_bytes(), &der)
    }
}

fn response_stdout(auth_data: &[u8], client_data_json: &[u8], der: &[u8]) -> Vec<u8> {
    json!({
        "version": 1,
        "authenticator_data_b64": encode_standard(auth_data),
        "client_data_json_b64": encode_standard(client_data_json),
        "signature_b64": encode_standard(der),
    })
    .to_string()
    .into_bytes()
}

type Respond = Box<dyn Fn(&Value) -> Result<Vec<u8>, AnchorError>>;

/// In-memory stand-in for a platform helper: records every invocation and answers from a script.
struct FakeHelper {
    respond: Respond,
    calls: RefCell<Vec<(String, Vec<String>, Value)>>,
}

impl std::fmt::Debug for FakeHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FakeHelper({} call(s))", self.calls.borrow().len())
    }
}

impl FakeHelper {
    fn new(respond: impl Fn(&Value) -> Result<Vec<u8>, AnchorError> + 'static) -> Self {
        Self {
            respond: Box::new(respond),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn honest() -> Self {
        Self::new(|request| Ok(Assertion::honest(request).into_stdout()))
    }

    fn tampering(tamper: impl Fn(&mut Assertion) + 'static) -> Self {
        Self::new(move |request| {
            let mut assertion = Assertion::honest(request);
            tamper(&mut assertion);
            Ok(assertion.into_stdout())
        })
    }

    fn failing(err: AnchorError) -> Self {
        Self::new(move |_| Err(err.clone()))
    }
}

impl CommandRunner for &FakeHelper {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        assert_eq!(stdin.last(), Some(&b'\n'));
        let request: Value = serde_json::from_slice(stdin).expect("helper request is JSON");
        let args = args.iter().map(|arg| (*arg).to_string()).collect();
        self.calls
            .borrow_mut()
            .push((program.to_string(), args, request.clone()));
        (self.respond)(&request).map(|stdout| CommandOutput {
            stdout,
            stderr: Vec::new(),
        })
    }
}

fn credential_file(bridge: WebauthnBridge, helper: Option<&str>) -> WebauthnP256CredentialFile {
    WebauthnP256CredentialFile {
        bridge,
        rp_id: RP_ID.to_string(),
        credential_id_b64: CRED_ID_B64.to_string(),
        key_id: test_key_id().to_string(),
        helper: helper.map(str::to_string),
    }
}

fn macos_signer(helper: &FakeHelper) -> WebauthnP256Signer<&FakeHelper> {
    let file = credential_file(WebauthnBridge::MacosSecureEnclave, None);
    let credential = WebauthnP256Credential::from_file(&file).unwrap();
    WebauthnP256Signer::new(helper, credential, HostPlatform::Macos).unwrap()
}

fn mandate_payload() -> Vec<u8> {
    let mut payload = crate::SIGNING_DOMAIN_PREFIX.to_vec();
    payload.extend_from_slice(b"payload");
    payload
}

fn sign_refusal(helper: &FakeHelper) -> AnchorError {
    macos_signer(helper)
        .sign_payload(&mandate_payload())
        .expect_err("the bridge must refuse")
}

fn invalid_signature(msg: impl Into<String>) -> AnchorError {
    AnchorError::InvalidSignature(msg.into())
}

#[test]
fn signs_delegates_authorizes_and_revokes_end_to_end() {
    let helper = FakeHelper::honest();
    let signer = macos_signer(&helper);
    assert_eq!(signer.key_id(), test_key_id());
    assert_eq!(signer.assurance(), AssuranceLevel::Passkey);

    let dispatcher = Ed25519Keypair::from_secret_bytes([0x44; 32]);
    let worker = Ed25519Keypair::from_secret_bytes([0x55; 32]);
    let root_words = format!(
        "HANDFEST v1\n\
         FROM human \"Valentin\" (key: {})\n\
         TO agent \"Dispatcher\" (key: {})\n\
         DELEGATION max 1 hop\n\
         ALLOW git.pr.merge\n\
         ON repo \"org/*\"\n",
        test_key_id(),
        dispatcher.key_id()
    );
    let (valid_from, valid_until) = (ts("2026-11-24T17:00:00Z"), ts("2026-11-27T01:00:00Z"));
    let root = sign_mandate_with(
        &signer,
        &root_words,
        "biometric-webauthn",
        valid_from,
        valid_until,
    )
    .expect("sign root mandate through the Touch ID bridge");
    assert_eq!(root.assurance, "passkey");
    assert_eq!(root.signer_key, test_key_id().to_string());
    let root_id = verify_webauthn_p256(&root).unwrap().ast.mandate_id();

    let child_words = format!(
        "HANDFEST v1\n\
         PARENT {root_id}\n\
         FROM agent \"Dispatcher\" (key: {})\n\
         TO agent \"Worker\" (key: {})\n\
         DELEGATION max 0 hops\n\
         ALLOW git.pr.merge\n\
         ON repo \"org/app\"\n",
        dispatcher.key_id(),
        worker.key_id()
    );
    let child = dispatcher
        .sign_mandate(&child_words, "local-ed25519", valid_from, valid_until)
        .expect("sign child mandate");
    let chain = verify_chain(&[root.clone(), child]).expect("mixed webauthn + ed25519 chain");
    assert_eq!(chain[0].proof.assurance, AssuranceLevel::Passkey);

    let request = ActionRequest {
        actor_key: worker.key_id(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "org/app".to_string(),
    };
    let (facts, usage) = (VerifiedFacts::new(), QuotaSnapshot::default());
    let now = ts("2026-11-26T18:00:00Z");
    let (verdict, _) = authorize(&chain, &request, &facts, &usage, now, None);
    assert_eq!(verdict, Verdict::Permit);

    let revocation = sign_revocation_with(
        &signer,
        &revocation_words(&test_key_id(), &root_id),
        "biometric-webauthn",
        ts("2026-11-26T17:00:00Z"),
        ts("2026-11-27T01:00:00Z"),
    )
    .expect("sign revocation through the Touch ID bridge");
    let revocations = verify_revocations(std::slice::from_ref(&revocation)).unwrap();
    let (revoked, _) =
        authorize_with_revocations(&chain, &request, &facts, &usage, &revocations, now, None);
    assert!(
        matches!(&revoked, Verdict::Deny { reason } if reason.contains("revoked")),
        "{revoked:?}"
    );

    // The helper saw exactly two requests, each bound to its own challenge domain.
    let calls = helper.calls.borrow();
    let expected_request = |challenge: String| {
        json!({
            "version": 1,
            "rp_id": RP_ID,
            "credential_id_b64": CRED_ID_B64,
            "challenge_b64url": challenge,
            "origin": ORIGIN,
            "user_verification": "required",
        })
    };
    let expected = [
        expected_request(webauthn_challenge(
            WEBAUTHN_MANDATE_CHALLENGE_PREFIX,
            &signing_payload(&root),
        )),
        expected_request(webauthn_challenge(
            WEBAUTHN_REVOCATION_CHALLENGE_PREFIX,
            &revocation_signing_payload(&revocation),
        )),
    ];
    assert_eq!(calls.len(), 2);
    for (call, request) in calls.iter().zip(expected) {
        assert_eq!(call.0, DEFAULT_MACOS_BIOMETRIC_HELPER);
        assert!(call.1.is_empty());
        assert_eq!(call.2, request);
    }
}

#[test]
fn bridges_fail_closed_on_hosts_that_cannot_run_them() {
    let helper = FakeHelper::honest();
    let macos = "the macos-secure-enclave bridge (Touch ID / Secure Enclave) requires a macOS host";
    let windows = "the windows-hello bridge requires Windows, or WSL2 with Windows interop";
    for (bridge, host, expected) in [
        (
            WebauthnBridge::MacosSecureEnclave,
            HostPlatform::Linux,
            format!("{macos}; this host is Linux"),
        ),
        (
            WebauthnBridge::MacosSecureEnclave,
            HostPlatform::Windows,
            format!("{macos}; this host is Windows"),
        ),
        (
            WebauthnBridge::MacosSecureEnclave,
            HostPlatform::Other,
            format!("{macos}; this host is an unsupported platform"),
        ),
        (
            WebauthnBridge::WindowsHello,
            HostPlatform::Macos,
            format!("{windows}; this host is macOS"),
        ),
        (
            WebauthnBridge::WindowsHello,
            HostPlatform::Other,
            format!("{windows}; this host is an unsupported platform"),
        ),
    ] {
        let file = credential_file(bridge, Some("helper.ps1"));
        let credential = WebauthnP256Credential::from_file(&file).unwrap();
        let err = WebauthnP256Signer::new(&helper, credential, host).unwrap_err();
        assert_eq!(
            err,
            AnchorError::SignerRefused {
                reason: SignerRefusal::UnsupportedHost,
                detail: expected,
            }
        );
    }
    assert!(helper.calls.borrow().is_empty());

    #[cfg(target_os = "linux")]
    assert_eq!(HostPlatform::current(), HostPlatform::Linux);
    let err = AnchorError::SignerRefused {
        reason: SignerRefusal::UnsupportedHost,
        detail: "no".to_string(),
    };
    assert_eq!(err.to_string(), "signer refused (unsupported_host): no");
}

#[test]
fn windows_hello_bridge_runs_its_helper_script_through_powershell() {
    for host in [HostPlatform::Windows, HostPlatform::Linux] {
        let helper = FakeHelper::honest();
        let script = r"C:\handfest\webauthn-helper.ps1";
        let file = credential_file(WebauthnBridge::WindowsHello, Some(script));
        let credential = WebauthnP256Credential::from_file(&file).unwrap();
        let signer = WebauthnP256Signer::new(&helper, credential, host).unwrap();

        let envelope = signer.sign_payload(&mandate_payload()).expect("sign");
        assert_eq!(
            WebauthnAssertionEnvelope::decode(&envelope)
                .unwrap()
                .rp_id(),
            RP_ID
        );
        let calls = helper.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, WINDOWS_HELLO_INTERPRETER);
        assert_eq!(
            calls[0].1,
            ["-NoProfile", "-NonInteractive", "-File", script]
        );
    }

    // The macOS bridge runs a configured helper directly, with no interpreter and no arguments.
    let helper = FakeHelper::honest();
    let custom = "/opt/handfest/touchid-helper";
    let file = credential_file(WebauthnBridge::MacosSecureEnclave, Some(custom));
    let credential = WebauthnP256Credential::from_file(&file).unwrap();
    let signer = WebauthnP256Signer::new(&helper, credential, HostPlatform::Macos).unwrap();
    signer.sign_payload(&mandate_payload()).expect("sign");
    let calls = helper.calls.borrow();
    assert_eq!(calls[0].0, custom);
    assert!(calls[0].1.is_empty());
}

#[test]
fn helper_failures_surface_as_typed_refusals() {
    let failed = |status: Option<i32>, stderr: &str| AnchorError::CommandFailed {
        program: "handfest-touchid-helper".to_string(),
        status,
        stderr: stderr.to_string(),
    };
    let refused = |reason: SignerRefusal, detail: &str| AnchorError::SignerRefused {
        reason,
        detail: detail.to_string(),
    };
    let missing = AnchorError::CommandIo {
        program: "handfest-touchid-helper".to_string(),
        detail: "No such file or directory (os error 2)".to_string(),
    };
    for (helper_error, expected) in [
        (
            missing,
            refused(
                SignerRefusal::BridgeUnavailable,
                "failed to run biometric helper 'handfest-touchid-helper': No such file or directory (os error 2)",
            ),
        ),
        (
            failed(Some(WEBAUTHN_HELPER_EXIT_USER_CANCELLED), "cancelled by user"),
            refused(
                SignerRefusal::UserCancelled,
                "the biometric prompt of 'handfest-touchid-helper' was cancelled",
            ),
        ),
        (
            failed(
                Some(WEBAUTHN_HELPER_EXIT_BIOMETRY_UNAVAILABLE),
                "no fingerprints enrolled",
            ),
            refused(
                SignerRefusal::BiometryUnavailable,
                "'handfest-touchid-helper' reported biometric verification unavailable: no fingerprints enrolled",
            ),
        ),
        (
            // Helper stderr is untrusted: a clear-screen and a forged line stay inert.
            failed(
                Some(WEBAUTHN_HELPER_EXIT_BIOMETRY_UNAVAILABLE),
                "\x1b[2Jlocked out\r\nforged",
            ),
            refused(
                SignerRefusal::BiometryUnavailable,
                r"'handfest-touchid-helper' reported biometric verification unavailable: \u{1b}[2Jlocked out\r\nforged",
            ),
        ),
        (failed(Some(1), "boom"), failed(Some(1), "boom")),
        (failed(None, ""), failed(None, "")),
    ] {
        assert_eq!(sign_refusal(&FakeHelper::failing(helper_error)), expected);
    }
    assert_eq!(
        [
            SignerRefusal::UnsupportedHost.code(),
            SignerRefusal::BridgeUnavailable.code(),
            SignerRefusal::UserCancelled.code(),
            SignerRefusal::BiometryUnavailable.code(),
        ],
        [
            "unsupported_host",
            "bridge_unavailable",
            "user_cancelled",
            "biometry_unavailable"
        ]
    );
}

#[test]
fn nothing_a_helper_returns_is_trusted() {
    let uv = "WebAuthn authenticatorData missing UV (user verification) flag: a touch without a biometric or PIN check is refused (flags=0x01)";
    for (helper, expected) in [
        (
            FakeHelper::tampering(|a| a.auth_data = auth_data(RP_ID, 0x01)),
            invalid_signature(uv),
        ),
        (
            FakeHelper::tampering(|a| a.auth_data = auth_data("evil.example", UP_UV)),
            invalid_signature("WebAuthn authenticatorData rpIdHash does not match rp_id"),
        ),
        (
            FakeHelper::tampering(|a| {
                a.der = Some(sign_der(&OTHER_SECRET, &a.auth_data, &a.client_data_json));
            }),
            invalid_signature("P-256 ECDSA signature verification failed"),
        ),
        (
            FakeHelper::tampering(|a| a.der = Some(vec![0x30, 0x00])),
            invalid_signature("ECDSA r is not an ASN.1 DER INTEGER"),
        ),
        (
            FakeHelper::tampering(|a| a.auth_data.truncate(36)),
            invalid_signature("WebAuthn authenticatorData length 36 is outside 37..=16384 bytes"),
        ),
        (
            FakeHelper::new(|_| Ok(b"not json".to_vec())),
            invalid_signature(
                "invalid biometric helper response JSON: expected ident at line 1 column 2",
            ),
        ),
        (
            FakeHelper::new(|_| {
                Ok(br#"{"version":2,"authenticator_data_b64":"","client_data_json_b64":"","signature_b64":""}"#.to_vec())
            }),
            invalid_signature("unsupported biometric helper response version 2"),
        ),
        (
            FakeHelper::new(|_| Ok(response_stdout(&auth_data(RP_ID, UP_UV), b"\xff", b"x"))),
            invalid_signature("biometric helper clientDataJSON is not valid UTF-8"),
        ),
    ] {
        assert_eq!(sign_refusal(&helper), expected);
    }

    // A helper answering for another challenge (a replayed or substituted assertion) is refused.
    let stale = FakeHelper::tampering(|a| {
        a.client_data_json = client_data("webauthn.get", "c3RhbGU", ORIGIN);
    });
    let expected_challenge =
        webauthn_challenge(WEBAUTHN_MANDATE_CHALLENGE_PREFIX, &mandate_payload());
    assert_eq!(
        sign_refusal(&stale),
        invalid_signature(format!(
            "WebAuthn clientDataJSON challenge mismatch: expected '{expected_challenge}', got 'c3RhbGU'"
        ))
    );

    let unknown_field = FakeHelper::new(|request| {
        let mut response: Value =
            serde_json::from_slice(&Assertion::honest(request).into_stdout()).unwrap();
        response["private_key"] = json!("leak");
        Ok(response.to_string().into_bytes())
    });
    let AnchorError::InvalidSignature(msg) = sign_refusal(&unknown_field) else {
        panic!("expected InvalidSignature");
    };
    assert!(msg.starts_with("invalid biometric helper response JSON: unknown field `private_key`"));

    for field in [
        "authenticator_data_b64",
        "client_data_json_b64",
        "signature_b64",
    ] {
        let bad_base64 = FakeHelper::new(move |request| {
            let mut response: Value =
                serde_json::from_slice(&Assertion::honest(request).into_stdout()).unwrap();
            response[field] = json!("@@@@");
            Ok(response.to_string().into_bytes())
        });
        let AnchorError::InvalidSignature(msg) = sign_refusal(&bad_base64) else {
            panic!("expected InvalidSignature");
        };
        assert!(
            msg.starts_with(&format!("invalid base64 {field} from biometric helper: ")),
            "{msg}"
        );
    }
}

#[test]
fn high_s_helper_signatures_are_normalized_before_release() {
    let helper = FakeHelper::tampering(|a| {
        let (r, s) = sign_raw(&SECRET, &a.auth_data, &a.client_data_json);
        let low_s = normalize_low_s(&s).unwrap();
        a.der = Some(encode_der_ecdsa_signature(&r, &scalar_complement(&low_s)));
    });
    let released = macos_signer(&helper)
        .sign_payload(&mandate_payload())
        .expect("a high-S platform signature is normalized, not refused");

    let low = FakeHelper::honest();
    let expected = macos_signer(&low).sign_payload(&mandate_payload()).unwrap();
    assert_eq!(released, expected);
    let envelope = WebauthnAssertionEnvelope::decode(&released).unwrap();
    let challenge = webauthn_challenge(WEBAUTHN_MANDATE_CHALLENGE_PREFIX, &mandate_payload());
    verify_assertion(&test_key(&SECRET), &envelope, &challenge, ORIGIN)
        .expect("the released envelope passes the verifier's low-S rule");

    // s = n is no scalar at all: refused, never "normalized".
    let out_of_range = FakeHelper::tampering(|a| {
        let n = scalar_complement(&[0u8; 32]);
        a.der = Some(encode_der_ecdsa_signature(&[0x01; 32], &n));
    });
    assert_eq!(
        sign_refusal(&out_of_range),
        invalid_signature("P-256 ECDSA signature scalar (r or s) is out of range (must be 1..n)")
    );
}

#[test]
fn refuses_payloads_outside_the_handfest_signing_domains() {
    let helper = FakeHelper::honest();
    assert_eq!(
        macos_signer(&helper).sign_payload(b"arbitrary bytes"),
        Err(invalid_signature(
            "payload does not start with a recognized handfest signing domain prefix"
        ))
    );
    assert!(helper.calls.borrow().is_empty());
}

#[test]
fn credential_files_are_validated_without_touching_any_authenticator() {
    let valid = credential_file(WebauthnBridge::MacosSecureEnclave, None);
    let credential = WebauthnP256Credential::from_file(&valid).expect("valid credential file");
    assert_eq!(credential.key_id(), test_key_id());
    assert_eq!(
        serde_json::to_value(&valid).unwrap(),
        json!({
            "bridge": "macos-secure-enclave",
            "rp_id": RP_ID,
            "credential_id_b64": CRED_ID_B64,
            "key_id": test_key_id().to_string(),
        })
    );
    let windows = credential_file(WebauthnBridge::WindowsHello, Some("helper.ps1"));
    let round_trip: WebauthnP256CredentialFile =
        serde_json::from_value(serde_json::to_value(&windows).unwrap()).unwrap();
    assert_eq!(round_trip, windows);
    assert_eq!(
        serde_json::to_value(&windows).unwrap()["bridge"],
        "windows-hello"
    );
    for rejected in [
        json!({"bridge": "linux-tpm", "rp_id": RP_ID, "credential_id_b64": CRED_ID_B64, "key_id": "k"}),
        json!({"bridge": "windows-hello", "rp_id": RP_ID, "credential_id_b64": CRED_ID_B64, "key_id": "k", "private_key": "x"}),
    ] {
        assert!(serde_json::from_value::<WebauthnP256CredentialFile>(rejected).is_err());
    }

    let credential = AnchorError::InvalidCredential;
    let public_key = AnchorError::InvalidPublicKey;
    let with = |edit: fn(&mut WebauthnP256CredentialFile)| {
        let mut file = credential_file(WebauthnBridge::MacosSecureEnclave, None);
        edit(&mut file);
        WebauthnP256Credential::from_file(&file).unwrap_err()
    };
    assert_eq!(
        with(|f| f.key_id = "no-colon".to_string()),
        public_key("invalid KeyId 'no-colon': invalid key id: expected '<scheme>:<value>'".into())
    );
    assert_eq!(
        with(|f| f.key_id = f.key_id.replace("webauthn-p256", "ssh-sk-p256")),
        public_key("expected 'webauthn-p256' key scheme, got 'ssh-sk-p256'".into())
    );
    assert_eq!(
        with(|f| f.key_id = "webauthn-p256:04".to_string()),
        public_key("expected 130 lowercase hex chars, got 2".into())
    );
    assert_eq!(
        with(|f| f.rp_id = String::new()),
        credential("FIDO2 rp_id must not be empty".into())
    );
    assert_eq!(
        with(|f| f.credential_id_b64 = String::new()),
        credential("credential_id_b64 must not be empty".into())
    );
    assert_eq!(
        with(|f| f.bridge = WebauthnBridge::WindowsHello),
        credential(
            "the windows-hello bridge requires 'helper': the WebAuthn helper script passed to 'powershell.exe -File'"
                .into()
        )
    );
    for (helper, reason) in [
        (String::new(), "must not be empty"),
        ("x".repeat(4097), "is too long"),
        ("-EncodedCommand".to_string(), "must not start with '-'"),
        ("a\nb".to_string(), "must not contain control characters"),
    ] {
        let mut file = credential_file(WebauthnBridge::WindowsHello, Some(&helper));
        file.helper = Some(helper);
        assert_eq!(
            WebauthnP256Credential::from_file(&file),
            Err(credential(format!("WebAuthn helper path {reason}")))
        );
    }
}

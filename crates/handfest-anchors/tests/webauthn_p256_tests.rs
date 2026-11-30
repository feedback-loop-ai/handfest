//! Public-API integration tests for `webauthn-p256` biometric platform authenticators: the
//! default registry, the pinned verifier, and both signer bridges driven through a recorded
//! helper replaying a fixed assertion of the P-256 test secret `0x11 * 32`.

use handfest_anchors::{
    sign_mandate_with, verify_chain, verify_webauthn_p256, AnchorError, AnchorRegistry,
    AnchorVerifier, AssuranceLevel, CommandOutput, CommandRunner, HostPlatform, SignerRefusal,
    WebauthnAssertionEnvelope, WebauthnBridge, WebauthnP256Credential, WebauthnP256CredentialFile,
    WebauthnP256Signer, WebauthnP256Verifier, WebauthnRelyingParty, DEFAULT_MACOS_BIOMETRIC_HELPER,
    WEBAUTHN_FLAG_UV, WEBAUTHN_HELPER_EXIT_BIOMETRY_UNAVAILABLE, WEBAUTHN_HELPER_PROTOCOL_VERSION,
    WEBAUTHN_P256_SCHEME,
};
use handfest_core::ast::parse_rfc3339_utc;

const KEY_ID: &str = "webauthn-p256:040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
const DISPATCHER_KEY_ID: &str =
    "ed25519:d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48";
const MANDATE_CHALLENGE: &str = "0yPNR-pkYM6gLpyfjsi6PGa26V9WpFiWC1onsRvGuZk";
const RESPONSE: &str = r#"{"version":1,"authenticator_data_b64":"qS9bfwm/tQcwEMkK6Zp+TyT38buIZEteFeoO35DOHiAFAAAABw==","client_data_json_b64":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiMHlQTlItcGtZTTZnTHB5ZmpzaTZQR2EyNlY5V3BGaVdDMW9uc1J2R3VaayIsIm9yaWdpbiI6Imh0dHBzOi8vaGFuZGZlc3QubG9jYWwiLCJjcm9zc09yaWdpbiI6ZmFsc2V9","signature_b64":"MEQCICRkoviBPgBymbnAvu+cjW2NF0cLMrugMpwUXwz8YLaDAiBfonItLSUitq75XFH1B3uHenOI13JR8jtTRoSxg5amkw=="}"#;

/// Recorded Touch ID helper: insists on the default helper program and the expected challenge.
struct RecordedHelper(Result<&'static str, AnchorError>);

impl CommandRunner for RecordedHelper {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        assert_eq!(program, DEFAULT_MACOS_BIOMETRIC_HELPER);
        assert!(args.is_empty());
        let request: serde_json::Value = serde_json::from_slice(stdin).unwrap();
        assert_eq!(request["version"], WEBAUTHN_HELPER_PROTOCOL_VERSION);
        assert_eq!(request["challenge_b64url"], MANDATE_CHALLENGE);
        self.0.clone().map(|stdout| CommandOutput {
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }
}

fn touch_id_signer(helper: RecordedHelper) -> WebauthnP256Signer<RecordedHelper> {
    let file = WebauthnP256CredentialFile {
        bridge: WebauthnBridge::MacosSecureEnclave,
        rp_id: "handfest.local".to_string(),
        credential_id_b64: "aGVsbG8tY3JlZC0wMQ==".to_string(),
        key_id: KEY_ID.to_string(),
        helper: None,
    };
    let credential = WebauthnP256Credential::from_file(&file).expect("valid credential");
    assert_eq!(credential.key_id().scheme(), WEBAUTHN_P256_SCHEME);
    WebauthnP256Signer::new(helper, credential, HostPlatform::Macos).expect("macOS host")
}

fn sign_root(helper: RecordedHelper) -> Result<handfest_anchors::SignedMandate, AnchorError> {
    let words = format!(
        "HANDFEST v1\n\
         FROM human \"Valentin\" (key: {KEY_ID})\n\
         TO agent \"Dispatcher\" (key: {DISPATCHER_KEY_ID})\n\
         DELEGATION max 1 hop\n\
         ALLOW git.pr.merge\n\
         ON repo \"feedback-loop-ai/*\"\n"
    );
    sign_mandate_with(
        &touch_id_signer(helper),
        &words,
        "biometric-webauthn",
        parse_rfc3339_utc("2026-11-24T17:00:00Z").unwrap(),
        parse_rfc3339_utc("2026-11-25T01:00:00Z").unwrap(),
    )
}

#[test]
fn touch_id_bridge_signature_verifies_through_every_public_verifier() {
    let signed = sign_root(RecordedHelper(Ok(RESPONSE))).expect("sign through the bridge");
    assert_eq!(signed.assurance, "passkey");
    assert_eq!(signed.signer_key, KEY_ID);

    let direct = verify_webauthn_p256(&signed).expect("verify_webauthn_p256");
    assert_eq!(direct.proof.assurance, AssuranceLevel::Passkey);
    let registry = AnchorRegistry::default_registry();
    assert_eq!(registry.verify(&signed), Ok(direct.clone()));
    assert_eq!(
        verify_chain(std::slice::from_ref(&signed)),
        Ok(vec![direct.clone()])
    );

    let envelope = WebauthnAssertionEnvelope::decode(&hex::decode(&signed.signature_hex).unwrap())
        .expect("signature_hex carries a canonical envelope");
    assert_eq!(envelope.rp_id(), "handfest.local");
    assert_eq!(hex::encode(envelope.encode()), signed.signature_hex);
    // Byte 1 + 2 + 14 (rp_id) + 2 + 32 (rpIdHash) is the flags byte: UP and UV are both set.
    let flags = envelope.encode()[51];
    assert_eq!(flags & WEBAUTHN_FLAG_UV, WEBAUTHN_FLAG_UV);
    assert_eq!(flags, 0x05);

    let pin = |rp_id: &str, origin: &str| {
        WebauthnP256Verifier::pinned(WebauthnRelyingParty::new(rp_id, origin).unwrap())
    };
    assert_eq!(
        pin("handfest.local", "https://handfest.local").verify(&signed),
        Ok(direct)
    );
    assert_eq!(
        pin("example.com", "https://example.com").verify(&signed),
        Err(AnchorError::InvalidSignature(
            "WebAuthn rp_id 'handfest.local' is not the pinned relying party 'example.com'"
                .to_string()
        ))
    );
    assert_eq!(
        pin("handfest.local", "https://login.handfest.local").verify(&signed),
        Err(AnchorError::InvalidSignature(
            "WebAuthn clientDataJSON origin mismatch: expected 'https://login.handfest.local', got 'https://handfest.local'"
                .to_string()
        ))
    );
}

#[test]
fn touch_id_bridge_refusals_are_typed_and_never_yield_a_mandate() {
    let unavailable = AnchorError::CommandFailed {
        program: DEFAULT_MACOS_BIOMETRIC_HELPER.to_string(),
        status: Some(WEBAUTHN_HELPER_EXIT_BIOMETRY_UNAVAILABLE),
        stderr: "biometry is locked out".to_string(),
    };
    assert_eq!(
        sign_root(RecordedHelper(Err(unavailable))),
        Err(AnchorError::SignerRefused {
            reason: SignerRefusal::BiometryUnavailable,
            detail: "'handfest-touchid-helper' reported biometric verification unavailable: biometry is locked out"
                .to_string(),
        })
    );

    // The recorded assertion is honest, but it approved a narrower validity window.
    let mut stale = sign_root(RecordedHelper(Ok(RESPONSE))).expect("sign");
    stale.valid_until += 1;
    let Err(AnchorError::InvalidSignature(msg)) = verify_webauthn_p256(&stale) else {
        panic!("a widened envelope must not verify");
    };
    assert!(
        msg.ends_with(&format!("got '{MANDATE_CHALLENGE}'")),
        "{msg}"
    );

    let file = WebauthnP256CredentialFile {
        bridge: WebauthnBridge::MacosSecureEnclave,
        rp_id: "handfest.local".to_string(),
        credential_id_b64: "aGVsbG8tY3JlZC0wMQ==".to_string(),
        key_id: KEY_ID.to_string(),
        helper: None,
    };
    let credential = WebauthnP256Credential::from_file(&file).unwrap();
    let refused = WebauthnP256Signer::new(
        RecordedHelper(Ok(RESPONSE)),
        credential,
        HostPlatform::current(),
    );
    #[cfg(not(target_os = "macos"))]
    assert!(matches!(
        refused,
        Err(AnchorError::SignerRefused {
            reason: SignerRefusal::UnsupportedHost,
            ..
        })
    ));
    #[cfg(target_os = "macos")]
    assert!(refused.is_ok());
}

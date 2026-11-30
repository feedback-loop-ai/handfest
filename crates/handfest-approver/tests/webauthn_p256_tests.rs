//! `handfest-approver` with a `webauthn-p256` biometric signer: the daemon signs only after the
//! operator approves, returns an independently verifiable mandate, and fails closed (without
//! echoing any credential material) when the platform bridge refuses.
//!
//! The helper is a recorded stand-in replaying fixed assertions of the P-256 test secret
//! `0x11 * 32`; no hardware, macOS, or Windows host is involved.

// Linux only: the daemon exists only on Unix, and of the Unix hosts `HostPlatform::current()`
// accepts the `windows-hello` bridge these tests drive on Linux (WSL2) alone; macOS refuses it.
#![cfg(target_os = "linux")]

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use handfest_anchors::{
    AnchorError, AnchorRegistry, AnchorVerifier, AssuranceLevel, CommandOutput, CommandRunner,
    MandateSigner, SignerRefusal, WEBAUTHN_HELPER_EXIT_USER_CANCELLED, WINDOWS_HELLO_INTERPRETER,
};
use handfest_approver::daemon::ApproverDaemon;
use handfest_approver::prompt::{ApprovalOutcome, ApprovalPrompt, PromptError, WysiwysPromptView};
use handfest_approver::protocol::{SignRequest, SignResponse, ERR_SIGNING_FAILED};
use handfest_approver::signer::{
    resolve_signer_with_runner, BoxedSigner, SignerConfig, SignerLoadError,
    DEFAULT_WEBAUTHN_P256_ANCHOR_ID,
};
use handfest_core::ast::parse_rfc3339_utc;

const KEY_ID: &str = "webauthn-p256:040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
const DISPATCHER_KEY_ID: &str =
    "ed25519:d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48";
const CREDENTIAL_ID_B64: &str = "aGVsbG8tY3JlZC0wMQ==";
const HELPER_SCRIPT: &str = r"C:\handfest\webauthn-helper.ps1";
const MANDATE_CHALLENGE: &str = "0yPNR-pkYM6gLpyfjsi6PGa26V9WpFiWC1onsRvGuZk";
const AUTH_DATA_UP_UV_B64: &str = "qS9bfwm/tQcwEMkK6Zp+TyT38buIZEteFeoO35DOHiAFAAAABw==";
const AUTH_DATA_UP_ONLY_B64: &str = "qS9bfwm/tQcwEMkK6Zp+TyT38buIZEteFeoO35DOHiABAAAABw==";
const CLIENT_DATA_B64: &str = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiMHlQTlItcGtZTTZnTHB5ZmpzaTZQR2EyNlY5V3BGaVdDMW9uc1J2R3VaayIsIm9yaWdpbiI6Imh0dHBzOi8vaGFuZGZlc3QubG9jYWwiLCJjcm9zc09yaWdpbiI6ZmFsc2V9";
const SIGNATURE_B64: &str = "MEQCICRkoviBPgBymbnAvu+cjW2NF0cLMrugMpwUXwz8YLaDAiBfonItLSUitq75XFH1B3uHenOI13JR8jtTRoSxg5amkw==";
// A valid signature of the same key over the touch-only (UP without UV) authenticatorData.
const UP_ONLY_SIGNATURE_B64: &str = "MEQCICRkoviBPgBymbnAvu+cjW2NF0cLMrugMpwUXwz8YLaDAiAXqeocYBsPILaI/XT9VP2Q9dSwLeNmL53qh2q72fTclg==";

fn helper_response(auth_data_b64: &str, signature_b64: &str) -> Vec<u8> {
    format!(
        r#"{{"version":1,"authenticator_data_b64":"{auth_data_b64}","client_data_json_b64":"{CLIENT_DATA_B64}","signature_b64":"{signature_b64}"}}"#
    )
    .into_bytes()
}

/// Stand-in for `powershell.exe`: counts invocations, insists on the bridge's exact argv and
/// request, and replays one canned outcome.
struct ReplayHelper {
    outcome: Result<Vec<u8>, AnchorError>,
    calls: Rc<RefCell<usize>>,
}

impl CommandRunner for ReplayHelper {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        *self.calls.borrow_mut() += 1;
        assert_eq!(program, WINDOWS_HELLO_INTERPRETER);
        assert_eq!(
            args,
            ["-NoProfile", "-NonInteractive", "-File", HELPER_SCRIPT]
        );
        let request: serde_json::Value = serde_json::from_slice(stdin).unwrap();
        assert_eq!(
            request,
            serde_json::json!({
                "version": 1,
                "rp_id": "handfest.local",
                "credential_id_b64": CREDENTIAL_ID_B64,
                "challenge_b64url": MANDATE_CHALLENGE,
                "origin": "https://handfest.local",
                "user_verification": "required",
            })
        );
        self.outcome.clone().map(|stdout| CommandOutput {
            stdout,
            stderr: Vec::new(),
        })
    }
}

struct FixedPrompt(ApprovalOutcome);

impl ApprovalPrompt for FixedPrompt {
    fn prompt(&mut self, view: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError> {
        assert!(view.canonical_mandate().contains(KEY_ID));
        Ok(self.0.clone())
    }
}

fn write_credential(dir: &Path, bridge: &str, helper: Option<&str>) -> PathBuf {
    let mut cred = serde_json::json!({
        "bridge": bridge,
        "rp_id": "handfest.local",
        "credential_id_b64": CREDENTIAL_ID_B64,
        "key_id": KEY_ID,
    });
    if let Some(helper) = helper {
        cred["helper"] = helper.into();
    }
    let path = dir.join(format!("{bridge}.json"));
    std::fs::write(&path, cred.to_string()).unwrap();
    path
}

fn sign_request() -> SignRequest {
    SignRequest {
        mandate_text: format!(
            "HANDFEST v1\n\
             FROM human \"Valentin\" (key: {KEY_ID})\n\
             TO agent \"Dispatcher\" (key: {DISPATCHER_KEY_ID})\n\
             DELEGATION max 1 hop\n\
             ALLOW git.pr.merge\n\
             ON repo \"feedback-loop-ai/*\"\n"
        ),
        valid_from: parse_rfc3339_utc("2026-11-24T17:00:00Z").unwrap(),
        valid_until: parse_rfc3339_utc("2026-11-25T01:00:00Z").unwrap(),
        anchor_id: None,
    }
}

/// Runs one request through a daemon whose biometric helper replays `outcome`, returning the
/// daemon's answer and how many times the helper ran.
fn daemon_answer(
    outcome: Result<Vec<u8>, AnchorError>,
    approval: ApprovalOutcome,
) -> (SignResponse, usize) {
    let dir = tempfile::TempDir::new().unwrap();
    let config = SignerConfig::WebauthnP256 {
        cred_path: write_credential(dir.path(), "windows-hello", Some(HELPER_SCRIPT)),
    };
    assert_eq!(config.default_anchor_id(), DEFAULT_WEBAUTHN_P256_ANCHOR_ID);
    let calls = Rc::new(RefCell::new(0));
    let helper = ReplayHelper {
        outcome,
        calls: Rc::clone(&calls),
    };
    let signer: BoxedSigner = resolve_signer_with_runner(&config, helper).expect("load signer");
    assert_eq!(signer.key_id().to_string(), KEY_ID);
    assert_eq!(signer.assurance(), AssuranceLevel::Passkey);

    let mut daemon = ApproverDaemon::new(
        signer,
        FixedPrompt(approval),
        config.default_anchor_id(),
        Duration::from_secs(5),
    )
    .unwrap();
    let response = daemon.handle_request(&sign_request());
    let helper_runs = *calls.borrow();
    (response, helper_runs)
}

fn signing_failed(message: &str) -> SignResponse {
    SignResponse::Error {
        code: ERR_SIGNING_FAILED.to_string(),
        message: message.to_string(),
    }
}

#[test]
fn daemon_signs_with_the_biometric_bridge_only_after_operator_approval() {
    let honest = || Ok(helper_response(AUTH_DATA_UP_UV_B64, SIGNATURE_B64));

    let (response, helper_runs) = daemon_answer(honest(), ApprovalOutcome::Approved);
    let SignResponse::Approved { signed_mandate } = response else {
        panic!("expected an approved signature, got {response:?}");
    };
    assert_eq!(helper_runs, 1);
    assert_eq!(signed_mandate.signer_key, KEY_ID);
    assert_eq!(signed_mandate.assurance, "passkey");
    assert_eq!(signed_mandate.anchor_id, "biometric-webauthn");
    let verified = AnchorRegistry::default_registry()
        .verify(&signed_mandate)
        .expect("the agent can verify the returned mandate independently");
    assert_eq!(verified.proof.assurance, AssuranceLevel::Passkey);

    // A denied request never reaches the authenticator.
    let denied = ApprovalOutcome::Denied {
        reason: "not today".to_string(),
    };
    let (response, helper_runs) = daemon_answer(honest(), denied);
    assert_eq!(
        response,
        SignResponse::Denied {
            reason: "not today".to_string()
        }
    );
    assert_eq!(helper_runs, 0);
}

#[test]
fn daemon_fails_closed_when_the_biometric_bridge_refuses_or_skips_verification() {
    let cancelled = AnchorError::CommandFailed {
        program: WINDOWS_HELLO_INTERPRETER.to_string(),
        status: Some(WEBAUTHN_HELPER_EXIT_USER_CANCELLED),
        stderr: format!("cancelled; credential {CREDENTIAL_ID_B64}"),
    };
    let missing = AnchorError::CommandIo {
        program: WINDOWS_HELLO_INTERPRETER.to_string(),
        detail: "No such file or directory (os error 2)".to_string(),
    };
    let touch_only = helper_response(AUTH_DATA_UP_ONLY_B64, UP_ONLY_SIGNATURE_B64);
    let tampered = helper_response(AUTH_DATA_UP_UV_B64, UP_ONLY_SIGNATURE_B64);

    for (outcome, expected) in [
        (
            Err(cancelled),
            "signer refused (user_cancelled): the biometric prompt of 'powershell.exe' was cancelled",
        ),
        (
            Err(missing),
            "signer refused (bridge_unavailable): failed to run biometric helper 'powershell.exe': No such file or directory (os error 2)",
        ),
        (
            Ok(touch_only),
            "invalid anchor signature: WebAuthn authenticatorData missing UV (user verification) flag: a touch without a biometric or PIN check is refused (flags=0x01)",
        ),
        (
            Ok(tampered),
            "invalid anchor signature: P-256 ECDSA signature verification failed",
        ),
    ] {
        let (response, helper_runs) = daemon_answer(outcome, ApprovalOutcome::Approved);
        assert_eq!(response, signing_failed(expected));
        assert_eq!(helper_runs, 1);
    }
}

#[test]
fn signer_resolution_fails_closed_on_bad_credentials_and_unsupported_hosts() {
    let dir = tempfile::TempDir::new().unwrap();
    let unused = || ReplayHelper {
        outcome: Ok(Vec::new()),
        calls: Rc::new(RefCell::new(0)),
    };
    let resolve = |cred_path: PathBuf| {
        resolve_signer_with_runner(&SignerConfig::WebauthnP256 { cred_path }, unused())
            .err()
            .expect("resolution must fail closed")
    };

    let missing = dir.path().join("missing.json");
    let err = resolve(missing.clone());
    assert!(matches!(&err, SignerLoadError::ReadFile { path, .. } if *path == missing));

    let leaky = dir.path().join("leaky.json");
    std::fs::write(
        &leaky,
        format!(
            r#"{{"bridge":"windows-hello","rp_id":"handfest.local","credential_id_b64":"{CREDENTIAL_ID_B64}","key_id":"{KEY_ID}","helper":"h.ps1","private_key":"x"}}"#
        ),
    )
    .unwrap();
    let err = resolve(leaky);
    assert!(matches!(
        &err,
        SignerLoadError::InvalidWebauthnCredentialJson(_)
    ));
    assert!(err
        .to_string()
        .starts_with("invalid WebAuthn P-256 credential file JSON: unknown field `private_key`"));

    let err = resolve(write_credential(dir.path(), "windows-hello", None));
    assert!(matches!(
        &err,
        SignerLoadError::Anchor {
            context: "failed to load WebAuthn P-256 credential",
            source: AnchorError::InvalidCredential(_),
        }
    ));

    let err = resolve(write_credential(dir.path(), "macos-secure-enclave", None));
    assert!(matches!(
        &err,
        SignerLoadError::Anchor {
            source: AnchorError::SignerRefused {
                reason: SignerRefusal::UnsupportedHost,
                ..
            },
            ..
        }
    ));
    assert_eq!(
        err.to_string(),
        "failed to load WebAuthn P-256 credential: signer refused (unsupported_host): the macos-secure-enclave bridge (Touch ID / Secure Enclave) requires a macOS host; this host is Linux"
    );
}

//! Out-of-process biometric signer bridges for `webauthn-p256`: macOS Touch ID / Secure Enclave
//! and Windows Hello (native or from WSL2), each driving an external helper program through the
//! audited [`CommandRunner`] seam and re-verifying everything the helper returns.
//!
//! Helper protocol (version 1): one JSON object on stdin, one on stdout.
//!
//! ```json
//! {"version":1,"rp_id":"handfest.local","credential_id_b64":"...","challenge_b64url":"...",
//!  "origin":"https://handfest.local","user_verification":"required"}
//! ```
//! ```json
//! {"version":1,"authenticator_data_b64":"...","client_data_json_b64":"...","signature_b64":"..."}
//! ```
//!
//! The helper exits `0` on success, [`WEBAUTHN_HELPER_EXIT_USER_CANCELLED`] when the user
//! dismisses the biometric prompt, [`WEBAUTHN_HELPER_EXIT_BIOMETRY_UNAVAILABLE`] when no
//! biometric is enrolled or the sensor is locked out, and any other status on failure.

use handfest_core::ast::KeyId;
use handfest_core::base64::decode_standard;
use serde::{Deserialize, Serialize};

use crate::fido2::{validate_credential_id_b64, validate_rp_id};
use crate::p256::{normalize_low_s, P256PublicKey};
use crate::revocation::REVOCATION_SIGNING_DOMAIN_PREFIX;
use crate::ssh_sk_p256::parse_p256_key_from_key_id;
use crate::webauthn_p256::{
    default_origin, encode_der_ecdsa_signature, escape_untrusted_for_diagnostic,
    parse_der_ecdsa_signature, verify_assertion, webauthn_challenge, webauthn_p256_key_id,
    WebauthnAssertionEnvelope, WEBAUTHN_MANDATE_CHALLENGE_PREFIX, WEBAUTHN_P256_SCHEME,
    WEBAUTHN_REVOCATION_CHALLENGE_PREFIX,
};
use crate::{
    AnchorError, AssuranceLevel, CommandRunner, MandateSigner, SignerRefusal, SIGNING_DOMAIN_PREFIX,
};

/// Version of the helper request/response protocol spoken by the signer bridges.
pub const WEBAUTHN_HELPER_PROTOCOL_VERSION: u8 = 1;

/// Helper exit status meaning the user cancelled or dismissed the biometric prompt.
pub const WEBAUTHN_HELPER_EXIT_USER_CANCELLED: i32 = 2;

/// Helper exit status meaning biometric verification is unavailable (none enrolled, locked out).
pub const WEBAUTHN_HELPER_EXIT_BIOMETRY_UNAVAILABLE: i32 = 3;

/// Helper program the macOS bridge runs when the credential file names none.
pub const DEFAULT_MACOS_BIOMETRIC_HELPER: &str = "handfest-touchid-helper";

/// Interpreter the Windows Hello bridge runs its helper script with (on Windows, or from WSL2
/// through Windows interop).
pub const WINDOWS_HELLO_INTERPRETER: &str = "powershell.exe";

const WINDOWS_HELLO_INTERPRETER_ARGS: [&str; 3] = ["-NoProfile", "-NonInteractive", "-File"];
const MAX_HELPER_PATH_LEN: usize = 4_096;

/// Closed set of platform bridges that can produce a `webauthn-p256` assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebauthnBridge {
    /// macOS Touch ID / Secure Enclave helper (`Security.framework`), macOS hosts only.
    #[serde(rename = "macos-secure-enclave")]
    MacosSecureEnclave,
    /// Windows Hello WebAuthn helper script run by `powershell.exe`, on Windows or WSL2.
    #[serde(rename = "windows-hello")]
    WindowsHello,
}

/// Host operating system a signer bridge is asked to run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPlatform {
    Macos,
    Windows,
    Linux,
    Other,
}

impl HostPlatform {
    /// Returns the platform this binary was compiled for.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else {
            Self::Other
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Macos => "macOS",
            Self::Windows => "Windows",
            Self::Linux => "Linux",
            Self::Other => "an unsupported platform",
        }
    }
}

/// JSON metadata describing an enrolled WebAuthn P-256 platform credential. Public data only.
///
/// Closed schema (`#[serde(deny_unknown_fields)]`):
/// ```json
/// {
///   "bridge": "macos-secure-enclave",
///   "rp_id": "handfest.local",
///   "credential_id_b64": "<standard-RFC4648-base64-credential-id>",
///   "key_id": "webauthn-p256:<130-lowercase-hex-uncompressed-sec1-point>",
///   "helper": "/usr/local/bin/handfest-touchid-helper"
/// }
/// ```
/// `helper` is optional for `macos-secure-enclave` (default
/// [`DEFAULT_MACOS_BIOMETRIC_HELPER`]) and required for `windows-hello`, where it is the helper
/// script handed to `powershell.exe -File`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebauthnP256CredentialFile {
    pub bridge: WebauthnBridge,
    pub rp_id: String,
    pub credential_id_b64: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper: Option<String>,
}

/// Validated [`WebauthnP256CredentialFile`]: canonical on-curve key, bounded relying party and
/// credential ID, and a helper path that cannot be mistaken for an option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebauthnP256Credential {
    bridge: WebauthnBridge,
    rp_id: String,
    credential_id_b64: String,
    public_key: P256PublicKey,
    helper: Option<String>,
}

impl WebauthnP256Credential {
    /// Validates a credential file without touching any authenticator or helper.
    pub fn from_file(file: &WebauthnP256CredentialFile) -> Result<Self, AnchorError> {
        let key_id = KeyId::parse(&file.key_id).map_err(|err| {
            AnchorError::InvalidPublicKey(format!("invalid KeyId '{}': {err}", file.key_id))
        })?;
        if key_id.scheme() != WEBAUTHN_P256_SCHEME {
            return Err(AnchorError::InvalidPublicKey(format!(
                "expected '{WEBAUTHN_P256_SCHEME}' key scheme, got '{}'",
                key_id.scheme()
            )));
        }
        let public_key = parse_p256_key_from_key_id(&key_id)?;
        validate_rp_id(&file.rp_id).map_err(AnchorError::InvalidCredential)?;
        validate_credential_id_b64(&file.credential_id_b64)?;
        if let Some(helper) = &file.helper {
            validate_helper_path(helper)?;
        }
        if file.bridge == WebauthnBridge::WindowsHello && file.helper.is_none() {
            return Err(AnchorError::InvalidCredential(
                "the windows-hello bridge requires 'helper': the WebAuthn helper script passed to 'powershell.exe -File'"
                    .to_string(),
            ));
        }
        Ok(Self {
            bridge: file.bridge,
            rp_id: file.rp_id.clone(),
            credential_id_b64: file.credential_id_b64.clone(),
            public_key,
            helper: file.helper.clone(),
        })
    }

    /// Returns the canonical `KeyId` (`webauthn-p256:<130-lowercase-hex>`).
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        webauthn_p256_key_id(&self.public_key)
    }
}

fn validate_helper_path(helper: &str) -> Result<(), AnchorError> {
    let reason = if helper.is_empty() {
        "must not be empty"
    } else if helper.len() > MAX_HELPER_PATH_LEN {
        "is too long"
    } else if helper.starts_with('-') {
        "must not start with '-'"
    } else if helper.chars().any(char::is_control) {
        "must not contain control characters"
    } else {
        return Ok(());
    };
    Err(AnchorError::InvalidCredential(format!(
        "WebAuthn helper path {reason}"
    )))
}

/// Biometric [`MandateSigner`] that asks a platform helper for a WebAuthn P-256 assertion with
/// user verification required, then re-verifies it against the enrolled public key.
#[derive(Debug, Clone)]
pub struct WebauthnP256Signer<R> {
    runner: R,
    credential: WebauthnP256Credential,
}

impl<R: CommandRunner> WebauthnP256Signer<R> {
    /// Binds `credential` to `runner`, failing closed when its bridge cannot run on `host`.
    pub fn new(
        runner: R,
        credential: WebauthnP256Credential,
        host: HostPlatform,
    ) -> Result<Self, AnchorError> {
        let supported = match credential.bridge {
            WebauthnBridge::MacosSecureEnclave => host == HostPlatform::Macos,
            WebauthnBridge::WindowsHello => {
                matches!(host, HostPlatform::Windows | HostPlatform::Linux)
            }
        };
        if !supported {
            let requirement = match credential.bridge {
                WebauthnBridge::MacosSecureEnclave => {
                    "the macos-secure-enclave bridge (Touch ID / Secure Enclave) requires a macOS host"
                }
                WebauthnBridge::WindowsHello => {
                    "the windows-hello bridge requires Windows, or WSL2 with Windows interop"
                }
            };
            return Err(AnchorError::SignerRefused {
                reason: SignerRefusal::UnsupportedHost,
                detail: format!("{requirement}; this host is {}", host.label()),
            });
        }
        Ok(Self { runner, credential })
    }

    fn run_helper(&self, stdin: &[u8]) -> Result<Vec<u8>, AnchorError> {
        let helper = self.credential.helper.as_deref();
        let (program, args) = match self.credential.bridge {
            WebauthnBridge::MacosSecureEnclave => {
                (helper.unwrap_or(DEFAULT_MACOS_BIOMETRIC_HELPER), Vec::new())
            }
            WebauthnBridge::WindowsHello => {
                let mut args = WINDOWS_HELLO_INTERPRETER_ARGS.to_vec();
                args.extend(helper);
                (WINDOWS_HELLO_INTERPRETER, args)
            }
        };
        self.runner
            .run(program, &args, stdin)
            .map(|output| output.stdout)
            .map_err(classify_helper_error)
    }
}

/// Turns the runner's generic failures into the typed refusals of the helper protocol.
fn classify_helper_error(err: AnchorError) -> AnchorError {
    let (reason, detail) = match err {
        AnchorError::CommandIo { program, detail } => (
            SignerRefusal::BridgeUnavailable,
            format!("failed to run biometric helper '{program}': {detail}"),
        ),
        AnchorError::CommandFailed {
            program,
            status: Some(WEBAUTHN_HELPER_EXIT_USER_CANCELLED),
            ..
        } => (
            SignerRefusal::UserCancelled,
            format!("the biometric prompt of '{program}' was cancelled"),
        ),
        AnchorError::CommandFailed {
            program,
            status: Some(WEBAUTHN_HELPER_EXIT_BIOMETRY_UNAVAILABLE),
            stderr,
        } => (
            SignerRefusal::BiometryUnavailable,
            format!(
                "'{program}' reported biometric verification unavailable: {}",
                escape_untrusted_for_diagnostic(&stderr)
            ),
        ),
        AnchorError::CommandFailed {
            program,
            status,
            stderr,
        } => {
            return AnchorError::CommandFailed {
                program,
                status,
                stderr: escape_untrusted_for_diagnostic(&stderr),
            };
        }
        other => return other,
    };
    AnchorError::SignerRefused { reason, detail }
}

impl<R: CommandRunner> MandateSigner for WebauthnP256Signer<R> {
    fn key_id(&self) -> KeyId {
        self.credential.key_id()
    }

    fn assurance(&self) -> AssuranceLevel {
        AssuranceLevel::Passkey
    }

    fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, AnchorError> {
        let challenge = webauthn_challenge(select_challenge_prefix(payload)?, payload);
        let origin = default_origin(&self.credential.rp_id);
        let mut stdin = serde_json::to_vec(&HelperRequest {
            version: WEBAUTHN_HELPER_PROTOCOL_VERSION,
            rp_id: &self.credential.rp_id,
            credential_id_b64: &self.credential.credential_id_b64,
            challenge_b64url: &challenge,
            origin: &origin,
            user_verification: "required",
        })
        .expect("a struct of strings and integers always serializes to JSON");
        stdin.push(b'\n');

        let response = parse_helper_response(&self.run_helper(&stdin)?)?;
        // Platform authenticators emit either of the two equivalent `s` values; the envelope
        // carries only the canonical low-S one, re-encoded as minimal DER.
        let (r, s) = parse_der_ecdsa_signature(&response.signature)
            .map_err(AnchorError::InvalidSignature)?;
        let s =
            normalize_low_s(&s).map_err(|err| AnchorError::InvalidSignature(err.to_string()))?;
        let envelope = WebauthnAssertionEnvelope::new(
            self.credential.rp_id.clone(),
            response.authenticator_data,
            response.client_data_json,
            encode_der_ecdsa_signature(&r, &s),
        )?;
        verify_assertion(&self.credential.public_key, &envelope, &challenge, &origin)?;
        Ok(envelope.encode())
    }
}

fn select_challenge_prefix(payload: &[u8]) -> Result<&'static [u8], AnchorError> {
    if payload.starts_with(SIGNING_DOMAIN_PREFIX) {
        Ok(WEBAUTHN_MANDATE_CHALLENGE_PREFIX)
    } else if payload.starts_with(REVOCATION_SIGNING_DOMAIN_PREFIX) {
        Ok(WEBAUTHN_REVOCATION_CHALLENGE_PREFIX)
    } else {
        Err(AnchorError::InvalidSignature(
            "payload does not start with a recognized handfest signing domain prefix".to_string(),
        ))
    }
}

#[derive(Serialize)]
struct HelperRequest<'a> {
    version: u8,
    rp_id: &'a str,
    credential_id_b64: &'a str,
    challenge_b64url: &'a str,
    origin: &'a str,
    user_verification: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HelperResponseWire {
    version: u8,
    authenticator_data_b64: String,
    client_data_json_b64: String,
    signature_b64: String,
}

struct HelperResponse {
    authenticator_data: Vec<u8>,
    client_data_json: String,
    signature: Vec<u8>,
}

fn parse_helper_response(stdout: &[u8]) -> Result<HelperResponse, AnchorError> {
    let wire: HelperResponseWire = serde_json::from_slice(stdout).map_err(|err| {
        AnchorError::InvalidSignature(format!(
            "invalid biometric helper response JSON: {}",
            escape_untrusted_for_diagnostic(&err.to_string())
        ))
    })?;
    if wire.version != WEBAUTHN_HELPER_PROTOCOL_VERSION {
        return Err(AnchorError::InvalidSignature(format!(
            "unsupported biometric helper response version {}",
            wire.version
        )));
    }
    let decode = |field: &str, value: &str| {
        decode_standard(value).map_err(|err| {
            AnchorError::InvalidSignature(format!(
                "invalid base64 {field} from biometric helper: {err}"
            ))
        })
    };
    let client_data_json =
        String::from_utf8(decode("client_data_json_b64", &wire.client_data_json_b64)?).map_err(
            |_| {
                AnchorError::InvalidSignature(
                    "biometric helper clientDataJSON is not valid UTF-8".to_string(),
                )
            },
        )?;
    Ok(HelperResponse {
        authenticator_data: decode("authenticator_data_b64", &wire.authenticator_data_b64)?,
        client_data_json,
        signature: decode("signature_b64", &wire.signature_b64)?,
    })
}

#[cfg(test)]
#[path = "webauthn_p256_signer_tests.rs"]
mod tests;

//! End-to-end offline CLI integration tests for biometric platform authenticators
//! (`webauthn-p256:`): `keyid`, `init`, `sign`, `verify`, `check`, `revoke`, and `audit`, driven
//! through a fake `powershell.exe` helper that replays fixed assertions of a test key.
//!
//! The fixtures were produced by the in-crate test signer of `handfest-anchors` for the P-256
//! secret `0x11 * 32`; no hardware, macOS, or Windows host is involved.
//!
//! Everything that drives the `windows-hello` bridge is gated to Linux: the fake `powershell.exe`
//! is a POSIX `sh` script, and of the Unix hosts `HostPlatform::current()` accepts that bridge on
//! Linux (WSL2) alone, so macOS would refuse it as an unsupported host.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

#[cfg(target_os = "linux")]
use program::write_program;

#[cfg(target_os = "linux")]
#[path = "../../handfest-approver/tests/support/program.rs"]
mod program;

const KEY_ID: &str = "webauthn-p256:040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
// Ed25519 agent keys for the seeds `0x44 * 32` (dispatcher) and `0x55 * 32` (worker).
#[cfg(target_os = "linux")]
const DISPATCHER_KEY_ID: &str =
    "ed25519:d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48";
#[cfg(target_os = "linux")]
const WORKER_KEY_ID: &str =
    "ed25519:c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242";
const HELPER_SCRIPT: &str = r"C:\handfest\webauthn-helper.ps1";

#[cfg(target_os = "linux")]
const MANDATE_CHALLENGE: &str = "0yPNR-pkYM6gLpyfjsi6PGa26V9WpFiWC1onsRvGuZk";
#[cfg(target_os = "linux")]
const REVOCATION_CHALLENGE: &str = "WUg3jDi5H0hn-wgITZZ8QmND4_5Wjed-KdtqOmWL1ik";
#[cfg(target_os = "linux")]
const AUTH_DATA_UP_UV_B64: &str = "qS9bfwm/tQcwEMkK6Zp+TyT38buIZEteFeoO35DOHiAFAAAABw==";
#[cfg(target_os = "linux")]
const AUTH_DATA_UP_ONLY_B64: &str = "qS9bfwm/tQcwEMkK6Zp+TyT38buIZEteFeoO35DOHiABAAAABw==";
#[cfg(target_os = "linux")]
const MANDATE_CLIENT_DATA_B64: &str = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiMHlQTlItcGtZTTZnTHB5ZmpzaTZQR2EyNlY5V3BGaVdDMW9uc1J2R3VaayIsIm9yaWdpbiI6Imh0dHBzOi8vaGFuZGZlc3QubG9jYWwiLCJjcm9zc09yaWdpbiI6ZmFsc2V9";
#[cfg(target_os = "linux")]
const REVOCATION_CLIENT_DATA_B64: &str = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiV1VnM2pEaTVIMGhuLXdnSVRaWjhRbU5ENF81V2plZC1LZHRxT21XTDFpayIsIm9yaWdpbiI6Imh0dHBzOi8vaGFuZGZlc3QubG9jYWwiLCJjcm9zc09yaWdpbiI6ZmFsc2V9";
#[cfg(target_os = "linux")]
const MANDATE_SIGNATURE_B64: &str = "MEQCICRkoviBPgBymbnAvu+cjW2NF0cLMrugMpwUXwz8YLaDAiBfonItLSUitq75XFH1B3uHenOI13JR8jtTRoSxg5amkw==";
#[cfg(target_os = "linux")]
const REVOCATION_SIGNATURE_B64: &str = "MEQCICRkoviBPgBymbnAvu+cjW2NF0cLMrugMpwUXwz8YLaDAiBm0gBKtwo4OvaP6MCjQTfEKoPSWkwCP85IRNeb+EE2Bw==";
// A valid signature of the same key over the touch-only (UP without UV) authenticatorData.
#[cfg(target_os = "linux")]
const MANDATE_UP_ONLY_SIGNATURE_B64: &str = "MEQCICRkoviBPgBymbnAvu+cjW2NF0cLMrugMpwUXwz8YLaDAiAXqeocYBsPILaI/XT9VP2Q9dSwLeNmL53qh2q72fTclg==";
// The envelope `handfest sign` would have produced had it accepted that touch-only assertion.
#[cfg(target_os = "linux")]
const MANDATE_UP_ONLY_ENVELOPE_HEX: &str = "01000e68616e64666573742e6c6f63616c0025a92f5b7f09bfb5073010c90ae99a7e4f24f7f1bb88644b5e15ea0edf90ce1e20010000000700877b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a223079504e522d706b594d36674c7079666a73693650476132365639577046695743316f6e73527647755a6b222c226f726967696e223a2268747470733a2f2f68616e64666573742e6c6f63616c222c2263726f73734f726967696e223a66616c73657d0046304402202464a2f8813e007299b9c0beef9c8d6d8d17470b32bba0329c145f0cfc60b683022017a9ea1c601b0f20b688fd74fd54fd90f5d4b02de3662f9dea876abbd9f4dc96";

#[cfg(target_os = "linux")]
const UV_REFUSAL: &str = "WebAuthn authenticatorData missing UV (user verification) flag: a touch without a biometric or PIN check is refused (flags=0x01)";

#[cfg(target_os = "linux")]
fn helper_response(auth_data_b64: &str, client_data_b64: &str, signature_b64: &str) -> String {
    format!(
        r#"{{"version":1,"authenticator_data_b64":"{auth_data_b64}","client_data_json_b64":"{client_data_b64}","signature_b64":"{signature_b64}"}}"#
    )
}

fn handfest(args: &[&str], path_env: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_handfest"));
    cmd.args(args);
    if let Some(path) = path_env {
        cmd.env("PATH", path);
    }
    cmd.output().unwrap()
}

fn handfest_ok(args: &[&str], path_env: Option<&str>) -> String {
    let out = handfest(args, path_env);
    assert!(
        out.status.success(),
        "handfest {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn handfest_err(args: &[&str], path_env: Option<&str>) -> String {
    let out = handfest(args, path_env);
    assert!(!out.status.success(), "handfest {args:?} must fail closed");
    assert!(out.stdout.is_empty(), "a refusal prints nothing to stdout");
    String::from_utf8(out.stderr).unwrap()
}

fn write_credential(dir: &Path, name: &str, bridge: &str, helper: Option<&str>) -> String {
    let mut cred = serde_json::json!({
        "bridge": bridge,
        "rp_id": "handfest.local",
        "credential_id_b64": "aGVsbG8tY3JlZC0wMQ==",
        "key_id": KEY_ID,
    });
    if let Some(helper) = helper {
        cred["helper"] = helper.into();
    }
    let path = dir.join(name);
    fs::write(&path, cred.to_string()).unwrap();
    path.to_str().unwrap().to_string()
}

#[cfg(target_os = "linux")]
fn write_root_mandate(dir: &Path) -> String {
    let path = dir.join("root.hf");
    fs::write(
        &path,
        format!(
            "HANDFEST v1\n\
             FROM human \"Valentin\" (key: {KEY_ID})\n\
             TO agent \"Dispatcher\" (key: {DISPATCHER_KEY_ID})\n\
             DELEGATION max 1 hop\n\
             ALLOW git.pr.merge\n\
             ON repo \"feedback-loop-ai/*\"\n"
        ),
    )
    .unwrap();
    path.to_str().unwrap().to_string()
}

/// Installs a fake `powershell.exe` that insists on the exact bridge argv and answers each
/// expected challenge with `body`, returning a `PATH` that resolves it first.
#[cfg(target_os = "linux")]
fn install_fake_powershell(dir: &Path, body: &str) -> String {
    let bin_dir = dir.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         if [ \"$#\" -ne 4 ] || [ \"$1\" != '-NoProfile' ] || [ \"$2\" != '-NonInteractive' ] || [ \"$3\" != '-File' ] || [ \"$4\" != '{HELPER_SCRIPT}' ]; then\n\
           echo \"unexpected args: $*\" >&2\n\
           exit 42\n\
         fi\n\
         req=$(cat)\n\
         case \"$req\" in\n\
           *'\"user_verification\":\"required\"'*) ;;\n\
           *) echo \"request does not require user verification: $req\" >&2; exit 44 ;;\n\
         esac\n\
         {body}\n"
    );
    let fake = bin_dir.join("powershell.exe");
    write_program(&fake, &script);
    format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

/// Shell `case` that replays the canned assertion matching the requested challenge.
#[cfg(target_os = "linux")]
fn replay_by_challenge(mandate_response: &str) -> String {
    let revocation_response = helper_response(
        AUTH_DATA_UP_UV_B64,
        REVOCATION_CLIENT_DATA_B64,
        REVOCATION_SIGNATURE_B64,
    );
    format!(
        "case \"$req\" in\n\
           *'\"challenge_b64url\":\"{MANDATE_CHALLENGE}\"'*) printf '%s' '{mandate_response}' ;;\n\
           *'\"challenge_b64url\":\"{REVOCATION_CHALLENGE}\"'*) printf '%s' '{revocation_response}' ;;\n\
           *) echo \"unexpected request: $req\" >&2; exit 43 ;;\n\
         esac"
    )
}

#[cfg(target_os = "linux")]
fn sign_root_args<'a>(mandate: &'a str, cred: &'a str, out: &'a str) -> [&'a str; 11] {
    [
        "sign",
        "--mandate",
        mandate,
        "--webauthn-p256",
        cred,
        "--valid-from",
        "2026-11-24T17:00:00Z",
        "--valid-until",
        "2026-11-25T01:00:00Z",
        "--out",
        out,
    ]
}

#[test]
fn cli_keyid_and_init_support_webauthn_p256_and_the_biometric_key_alias() {
    let dir = TempDir::new().unwrap();
    let windows = write_credential(
        dir.path(),
        "hello.json",
        "windows-hello",
        Some(HELPER_SCRIPT),
    );
    // Public metadata only: a Touch ID credential resolves on any host.
    let macos = write_credential(dir.path(), "touchid.json", "macos-secure-enclave", None);

    for args in [
        ["keyid", "--webauthn-p256", windows.as_str()],
        ["keyid", "--biometric-key", windows.as_str()],
        ["keyid", "--webauthn-p256", macos.as_str()],
    ] {
        assert_eq!(handfest_ok(&args, None).trim(), KEY_ID);
    }

    let home = dir.path().join("handfest-home");
    let init_stdout = handfest_ok(
        &[
            "init",
            "--dir",
            home.to_str().unwrap(),
            "--principal-name",
            "Valentin",
            "--biometric-key",
            &macos,
        ],
        None,
    );
    let init: serde_json::Value = serde_json::from_str(&init_stdout).unwrap();
    assert_eq!(init["status"], "initialized");
    assert_eq!(init["signer_kind"], "webauthn-p256");
    assert_eq!(init["signer_hint"], macos.as_str());
    assert_eq!(init["principal_key_id"], KEY_ID);
    let next_step = init["next_step_sign_command"].as_str().unwrap();
    assert!(
        next_step.contains(&format!("--webauthn-p256 {macos}")),
        "{next_step}"
    );
    let profile: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home.join("profile.json")).unwrap()).unwrap();
    assert_eq!(profile["signer_kind"], "webauthn-p256");
    assert_eq!(profile["principal_key_id"], KEY_ID);

    // The credential file is a closed, public-only schema with a canonical on-curve key.
    let leaky = dir.path().join("leaky.json");
    fs::write(
        &leaky,
        format!(
            r#"{{"bridge":"macos-secure-enclave","rp_id":"handfest.local","credential_id_b64":"aGVsbG8=","key_id":"{KEY_ID}","private_key":"x"}}"#
        ),
    )
    .unwrap();
    let err = handfest_err(&["keyid", "--webauthn-p256", leaky.to_str().unwrap()], None);
    assert!(
        err.contains("invalid WebAuthn P-256 credential file JSON: unknown field `private_key`"),
        "{err}"
    );

    let off_curve = dir.path().join("off-curve.json");
    let mut bad_key = KEY_ID.to_string();
    bad_key.pop();
    bad_key.push('5');
    fs::write(
        &off_curve,
        format!(
            r#"{{"bridge":"macos-secure-enclave","rp_id":"handfest.local","credential_id_b64":"aGVsbG8=","key_id":"{bad_key}"}}"#
        ),
    )
    .unwrap();
    let err = handfest_err(
        &["keyid", "--webauthn-p256", off_curve.to_str().unwrap()],
        None,
    );
    assert!(
        err.contains("failed to load WebAuthn P-256 credential: invalid anchor public key: P-256 public key point is not on curve secp256r1"),
        "{err}"
    );

    let conflict = handfest(
        &[
            "keyid",
            "--webauthn-p256",
            &windows,
            "--biometric-key",
            &macos,
        ],
        None,
    );
    assert!(!conflict.status.success());
}

#[cfg(target_os = "linux")]
fn check(ledger: &str, chain: [&str; 2], now: &str) -> (bool, serde_json::Value) {
    let out = handfest(
        &[
            "check",
            "--unpinned",
            "--ledger",
            ledger,
            "--chain",
            chain[0],
            chain[1],
            "--actor-key",
            WORKER_KEY_ID,
            "--action",
            "git.pr.merge",
            "--resource-kind",
            "repo",
            "--resource-id",
            "feedback-loop-ai/handfest",
            "--now",
            now,
        ],
        None,
    );
    let verdict = serde_json::from_slice(&out.stdout).expect("check prints a JSON verdict");
    (out.status.success(), verdict)
}

/// The biometric root mandate, the agent's child mandate, and what `handfest sign` wrote.
#[cfg(target_os = "linux")]
struct SignedChain {
    root: String,
    child: String,
    root_id: String,
    signed_root: serde_json::Value,
}

/// Signs the root mandate through the biometric bridge and delegates a child with a local key.
#[cfg(target_os = "linux")]
fn sign_delegation_chain(dir: &Path, cred: &str, path_env: &str) -> SignedChain {
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let root_hf = write_root_mandate(dir);

    // 1. The human signs the root mandate with a UP+UV biometric assertion.
    let root = path("root.signed.json");
    handfest_ok(&sign_root_args(&root_hf, cred, &root), Some(path_env));
    let signed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&root).unwrap()).unwrap();
    assert_eq!(signed["anchor_id"], "biometric-webauthn");
    assert_eq!(signed["assurance"], "passkey");
    assert_eq!(signed["signer_key"], KEY_ID);

    let verified: serde_json::Value =
        serde_json::from_str(&handfest_ok(&["verify", &root], None)).unwrap();
    assert_eq!(verified["status"], "verified");
    let root_id = verified["chain_ids"][0].as_str().unwrap().to_string();

    // 2. The agent delegates a narrower child mandate with its own local key.
    let dispatcher_key = path("dispatcher.key.json");
    fs::write(
        &dispatcher_key,
        format!(
            r#"{{"key_id":"{DISPATCHER_KEY_ID}","secret_key_hex":"{}"}}"#,
            "44".repeat(32)
        ),
    )
    .unwrap();
    let child_hf = path("child.hf");
    fs::write(
        &child_hf,
        format!(
            "HANDFEST v1\n\
             PARENT {root_id}\n\
             FROM agent \"Dispatcher\" (key: {DISPATCHER_KEY_ID})\n\
             TO agent \"Worker\" (key: {WORKER_KEY_ID})\n\
             DELEGATION max 0 hops\n\
             ALLOW git.pr.merge\n\
             ON repo \"feedback-loop-ai/handfest\"\n"
        ),
    )
    .unwrap();
    let child = path("child.signed.json");
    handfest_ok(
        &[
            "sign",
            "--mandate",
            &child_hf,
            "--key",
            &dispatcher_key,
            "--valid-from",
            "2026-11-24T17:00:00Z",
            "--valid-until",
            "2026-11-25T01:00:00Z",
            "--out",
            &child,
        ],
        None,
    );
    let chain: serde_json::Value =
        serde_json::from_str(&handfest_ok(&["verify", &root, &child], None)).unwrap();
    assert_eq!(chain["hops"], 2);

    SignedChain {
        root,
        child,
        root_id,
        signed_root: signed,
    }
}

/// Revokes the root mandate through the biometric bridge, recording it in `ledger`.
#[cfg(target_os = "linux")]
fn revoke_root(root: &str, cred: &str, ledger: &str, revocation: &str, path_env: &str) {
    let revoked: serde_json::Value = serde_json::from_str(&handfest_ok(
        &[
            "revoke",
            "--mandate",
            root,
            "--effective",
            "2026-11-24T18:00:00Z",
            "--reason",
            "Task finished early",
            "--valid-until",
            "2026-11-25T01:00:00Z",
            "--biometric-key",
            cred,
            "--ledger",
            ledger,
            "--out",
            revocation,
        ],
        Some(path_env),
    ))
    .unwrap();
    assert_eq!(revoked["status"], "revoked");
    assert_eq!(revoked["recorded_in_ledger"], true);
}

#[cfg(target_os = "linux")]
#[test]
fn cli_webauthn_p256_end_to_end_sign_delegate_check_revoke_and_audit() {
    let dir = TempDir::new().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let cred = write_credential(
        dir.path(),
        "hello.json",
        "windows-hello",
        Some(HELPER_SCRIPT),
    );
    let mandate_response = helper_response(
        AUTH_DATA_UP_UV_B64,
        MANDATE_CLIENT_DATA_B64,
        MANDATE_SIGNATURE_B64,
    );
    let path_env = install_fake_powershell(dir.path(), &replay_by_challenge(&mandate_response));

    // 1-2. Biometric root mandate, then a narrower child delegated by the agent.
    let SignedChain {
        root,
        child,
        root_id,
        signed_root: signed,
    } = sign_delegation_chain(dir.path(), &cred, &path_env);

    // 3. The worker is authorized through the biometric root until the human revokes it.
    let ledger = path("ledger.sqlite");
    let (permitted, before) = check(&ledger, [&root, &child], "2026-11-24T17:30:00Z");
    assert!(permitted, "{before}");
    assert_eq!(before["verdict"], "permit");

    let revocation = path("revoke.signed.json");
    revoke_root(&root, &cred, &ledger, &revocation, &path_env);
    let signed_revocation: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&revocation).unwrap()).unwrap();
    assert_eq!(signed_revocation["signer_key"], KEY_ID);
    assert_eq!(signed_revocation["assurance"], "passkey");

    let stderr = handfest_err(
        &[
            "verify",
            &root,
            "--revocation",
            &revocation,
            "--now",
            "2026-11-24T18:30:00Z",
        ],
        None,
    );
    assert!(
        stderr.contains(&format!(
            "mandate chain revoked: hop 0: mandate {root_id} revoked by sha256:"
        )),
        "{stderr}"
    );
    let (permitted, after) = check(&ledger, [&root, &child], "2026-11-24T18:30:00Z");
    assert!(!permitted, "{after}");
    assert_eq!(after["verdict"], "deny");
    assert!(
        after["reason"]
            .as_str()
            .unwrap()
            .contains("revoked by sha256:"),
        "{after}"
    );

    let audit: serde_json::Value = serde_json::from_str(&handfest_ok(
        &["audit", "--ledger", &ledger, "--actor-key", WORKER_KEY_ID],
        None,
    ))
    .unwrap();
    assert_eq!(audit["status"], "ok");
    assert_eq!(audit["track_record"]["permits"], 1);
    assert_eq!(audit["track_record"]["denies"], 1);

    // 4. The mandate assertion replayed as a revocation (and vice versa) binds nothing.
    let mut confused = signed_revocation.clone();
    confused["signature_hex"] = signed["signature_hex"].clone();
    let confused_path = path("confused.signed.json");
    fs::write(&confused_path, confused.to_string()).unwrap();
    let stderr = handfest_err(&["verify", &root, "--revocation", &confused_path], None);
    assert!(
        stderr.contains(&format!(
            "WebAuthn clientDataJSON challenge mismatch: expected '{REVOCATION_CHALLENGE}', got '{MANDATE_CHALLENGE}'"
        )),
        "{stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn cli_refuses_touch_only_assertions_replays_and_helper_failures() {
    let dir = TempDir::new().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let cred = write_credential(
        dir.path(),
        "hello.json",
        "windows-hello",
        Some(HELPER_SCRIPT),
    );
    let root_hf = write_root_mandate(dir.path());
    let out = path("root.signed.json");
    let sign = sign_root_args(&root_hf, &cred, &out);

    // A validly signed touch without a biometric check never becomes a mandate.
    let touch_only = helper_response(
        AUTH_DATA_UP_ONLY_B64,
        MANDATE_CLIENT_DATA_B64,
        MANDATE_UP_ONLY_SIGNATURE_B64,
    );
    let touch_dir = dir.path().join("touch");
    let touch_path = install_fake_powershell(&touch_dir, &replay_by_challenge(&touch_only));
    let stderr = handfest_err(&sign, Some(&touch_path));
    assert!(stderr.contains(UV_REFUSAL), "{stderr}");

    for (name, body, expected) in [
        (
            "cancel",
            "echo 'cancelled by user' >&2; exit 2",
            "error: failed to sign mandate: signer refused (user_cancelled): the biometric prompt of 'powershell.exe' was cancelled\n",
        ),
        (
            "locked",
            "echo 'Windows Hello is not set up' >&2; exit 3",
            "error: failed to sign mandate: signer refused (biometry_unavailable): 'powershell.exe' reported biometric verification unavailable: Windows Hello is not set up\n",
        ),
        (
            "crash",
            "echo 'boom' >&2; exit 1",
            "error: failed to sign mandate: 'powershell.exe' exited with status 1: boom\n",
        ),
    ] {
        let failing = install_fake_powershell(&dir.path().join(name), body);
        assert_eq!(handfest_err(&sign, Some(&failing)), expected);
    }

    // No `powershell.exe` on PATH: the bridge is unavailable, with a diagnostic naming it.
    let empty = dir.path().join("empty-path");
    fs::create_dir(&empty).unwrap();
    let stderr = handfest_err(&sign, Some(empty.to_str().unwrap()));
    assert!(
        stderr.starts_with("error: failed to sign mandate: signer refused (bridge_unavailable): failed to run biometric helper 'powershell.exe': "),
        "{stderr}"
    );
    assert!(
        !Path::new(&out).exists(),
        "no refusal may leave a signed mandate behind"
    );

    // `handfest verify` holds the same line against envelopes it did not produce.
    let honest = helper_response(
        AUTH_DATA_UP_UV_B64,
        MANDATE_CLIENT_DATA_B64,
        MANDATE_SIGNATURE_B64,
    );
    let honest_path =
        install_fake_powershell(&dir.path().join("ok"), &replay_by_challenge(&honest));
    handfest_ok(&sign, Some(&honest_path));
    let signed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();

    let mut touch_envelope = signed.clone();
    touch_envelope["signature_hex"] = MANDATE_UP_ONLY_ENVELOPE_HEX.into();
    let mut widened = signed.clone();
    widened["valid_until"] = (signed["valid_until"].as_i64().unwrap() + 3600).into();
    for (name, forged, expected) in [
        ("touch.json", touch_envelope, UV_REFUSAL.to_string()),
        (
            "widened.json",
            widened,
            format!("got '{MANDATE_CHALLENGE}'"),
        ),
    ] {
        let forged_path = path(name);
        fs::write(&forged_path, forged.to_string()).unwrap();
        let stderr = handfest_err(&["verify", &forged_path], None);
        assert!(
            stderr.starts_with(
                "error: signature verification failed: chain hop 0: invalid anchor signature: "
            ) && stderr.contains(&expected),
            "{stderr}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn cli_touch_id_bridge_fails_closed_off_macos_before_running_any_helper() {
    let dir = TempDir::new().unwrap();
    let cred = write_credential(dir.path(), "touchid.json", "macos-secure-enclave", None);
    let root_hf = write_root_mandate(dir.path());
    let out = dir.path().join("root.signed.json");
    let refusal = "signer refused (unsupported_host): the macos-secure-enclave bridge (Touch ID / Secure Enclave) requires a macOS host; this host is Linux\n";

    let stderr = handfest_err(
        &sign_root_args(&root_hf, &cred, out.to_str().unwrap()),
        None,
    );
    assert_eq!(
        stderr,
        format!("error: failed to load WebAuthn P-256 credential: {refusal}")
    );
    let stderr = handfest_err(
        &[
            "revoke",
            "--target-key",
            DISPATCHER_KEY_ID,
            "--effective",
            "2026-11-24T18:00:00Z",
            "--webauthn-p256",
            &cred,
        ],
        None,
    );
    assert_eq!(
        stderr,
        format!("error: failed to load WebAuthn P-256 credential: {refusal}")
    );
    assert!(!out.exists());
}

//! The HTTP proxy on a v1 ledger: it listens nowhere, contacts no upstream and loads no credential.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_anchors::Ed25519Keypair;
use handfest_ledger::{LedgerError, SqliteLedger};
use serde_json::{json, Value};

/// The second name would break a message that did not quote it over two lines.
const LEDGER_NAMES: [&str; 2] = ["ledger.sqlite", "two\nlines.sqlite"];

/// The two layouts that a writer refuses.
const FIXTURES: [&str; 2] = ["v1_calls.sqlite", "calls.sqlite"];

fn old_ledger(dir: &Path, fixture: &str, name: &str) -> PathBuf {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../handfest-ledger/tests/fixtures/hf110")
        .join(fixture);
    let ledger = dir.join(name);
    fs::copy(fixture, &ledger).unwrap();
    ledger
}

/// Writes a signed root mandate and returns it with the key of its agent.
fn signed_chain(dir: &Path) -> (PathBuf, String) {
    let issuer = Ed25519Keypair::from_secret_bytes([0x61; 32]);
    let agent = Ed25519Keypair::from_secret_bytes([0x62; 32])
        .key_id()
        .to_string();
    let words = format!(
        "HANDFEST v1\nFROM human \"Root\" (key: {})\nTO agent \"Agent\" (key: {agent})\nDELEGATION max 0 hops\nALLOW ops.run\nON target \"staging\"\nLIMIT 5 calls\n",
        issuer.key_id()
    );
    let signed = issuer
        .sign_mandate(&words, "local-ed25519", 1_760_000_000, 1_760_086_400)
        .unwrap();
    let path = dir.join("root.signed.json");
    fs::write(&path, serde_json::to_string(&signed).unwrap()).unwrap();
    (path, agent)
}

/// Writes a policy whose one owner is the issuer of [`signed_chain`] and returns its option.
fn trust_policy(dir: &Path) -> String {
    let issuer = Ed25519Keypair::from_secret_bytes([0x61; 32]).key_id();
    let rule = json!({
        "resource_kind": "item", "resource_pattern": "*", "actions": ["api.read"],
        "owners": [issuer.to_string()], "require": []
    });
    let policy =
        json!({"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [rule]});
    let path = dir.join("trust.json");
    fs::write(&path, policy.to_string()).unwrap();
    format!("--trust-policy={}", path.display())
}

/// Requires HF-108's refusal of a missing or doubled choice.
#[track_caller]
fn assert_choice_refused(output: &Output, code: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stderr).unwrap();
    let found = report["error"]["code"].as_str().or(report["code"].as_str());
    assert_eq!(found, Some(code), "{report}");
}

/// Requires the typed startup refusal of the layout of `fixture` and nothing on stdout.
#[track_caller]
fn assert_refused(output: &Output, ledger: &Path, fixture: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(
        report["error"]["code"].as_str().or(report["code"].as_str()),
        Some("ledger_open"),
        "{report}"
    );
    let Err(refusal) = SqliteLedger::open(ledger) else {
        panic!("the ledger opened");
    };
    if fixture == "v1_calls.sqlite" {
        assert!(
            matches!(refusal, LedgerError::TransitionRequired(_)),
            "{refusal:?}"
        );
        assert!(
            report
                .to_string()
                .contains("handfest transition-ledger --ledger"),
            "{report}"
        );
    } else {
        assert!(
            matches!(refusal, LedgerError::PreRevocation(_)),
            "{refusal:?}"
        );
    }
    let message = report["message"]
        .as_str()
        .or(report["error"]["message"].as_str())
        .unwrap();
    assert_eq!(message, refusal.to_string());
    assert_eq!(message.lines().count(), 1, "{message}");
}

#[test]
fn v1_ledger_stops_the_proxy_before_it_listens() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, agent) = signed_chain(dir.path());
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    // The address is taken, so a proxy that got as far as listening would report `bind_failed`.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let policy = dir.path().join("policy.json");
    let routes = json!({
        "upstream_base_url": format!("http://{}", upstream.local_addr().unwrap()),
        "routes": [{
            "method": "GET",
            "path_template": "/v1/items/{id}",
            "action": "api.read",
            "resource_kind": "item",
            "resource_id": {"path_param": "id"},
        }],
    });
    fs::write(&policy, routes.to_string()).unwrap();
    let run = |ledger: &Path, trust: &[String]| {
        Command::new(env!("CARGO_BIN_EXE_handfest-http"))
            .args(trust)
            .args([
                "--actor-key",
                &agent,
                "--now",
                "2025-10-09T09:01:40Z",
                "--bind",
            ])
            .arg(taken.local_addr().unwrap().to_string())
            .arg("--chain")
            .arg(&chain)
            .arg("--ledger")
            .arg(ledger)
            .arg("--policy-map")
            .arg(&policy)
            .output()
            .unwrap()
    };
    let unpinned = || "--unpinned".to_string();
    let pinned = trust_policy(dir.path());
    for fixture in FIXTURES {
        for name in LEDGER_NAMES {
            let ledger = old_ledger(dir.path(), fixture, name);
            let before = fs::read(&ledger).unwrap();
            for trust in [unpinned(), pinned.clone()] {
                assert_refused(&run(&ledger, &[trust]), &ledger, fixture);
                assert_eq!(fs::read(&ledger).unwrap(), before);
            }
            // The choice comes before the ledger is opened.
            for (trust, code) in [
                (vec![], "trust_choice_missing"),
                (vec![unpinned(), pinned.clone()], "trust_choice_conflict"),
            ] {
                assert_choice_refused(&run(&ledger, &trust), code);
                assert_eq!(fs::read(&ledger).unwrap(), before);
            }
        }
    }
    let contacted = upstream.accept().map(|_| ()).unwrap_err();
    assert_eq!(contacted.kind(), std::io::ErrorKind::WouldBlock);

    // The control gets as far as listening.
    let output = run(&dir.path().join("new.sqlite"), &[unpinned()]);
    let report = String::from_utf8(output.stderr).unwrap();
    assert!(report.contains("bind_failed"), "{report}");
}

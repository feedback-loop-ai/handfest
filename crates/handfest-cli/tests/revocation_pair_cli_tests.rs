//! Two signed envelopes of one revocation, authenticated and decided through the command line:
//! neither their order nor which of them the ledger holds changes a decision or its record.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_ledger::SqliteLedger;
use serde_json::Value;

fn handfest(args: &[&str], paths: &[(&str, &Path)]) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.args(args);
    for (name, path) in paths {
        command.arg(name).arg(path);
    }
    let output = command.output().expect("run handfest");
    let text = String::from_utf8(output.stdout).expect("UTF-8 output");
    let failed = String::from_utf8_lossy(&output.stderr);
    assert!(failed.is_empty(), "{args:?}: {failed}");
    (output.status.success(), text)
}

fn done(args: &[&str], paths: &[(&str, &Path)]) -> String {
    let (success, text) = handfest(args, paths);
    assert!(success, "{args:?}: {text}");
    text.trim().to_string()
}

/// One proof window: its start and its end, on the day of the story.
type Window = [&'static str; 2];

const EARLY: Window = ["2026-11-26T10:05:00Z", "2026-11-26T10:12:00Z"];
const LATE: Window = ["2026-11-26T10:15:00Z", "2026-11-26T12:00:00Z"];
const EARLY_BUT_LONG: Window = ["2026-11-26T10:05:00Z", "2026-11-26T12:00:00Z"];

struct Story {
    dir: tempfile::TempDir,
    key: PathBuf,
    key_id: String,
    chain: PathBuf,
}

impl Story {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let [key, words, chain] =
            ["key", "root.hf", "root.signed"].map(|name| dir.path().join(name));
        let key_id = done(&["keygen"], &[("--out", &key)]);
        fs::write(
            &words,
            format!(
                "HANDFEST v1\nFROM human \"alice\" (key: {key_id})\nTO agent \"bot\" (key: {key_id})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\nLIMIT 5 calls\n"
            ),
        )
        .unwrap();
        let window = [
            "--valid-from",
            "2026-11-26T00:00:00Z",
            "--valid-until",
            "2026-11-27T00:00:00Z",
        ];
        done(
            &[&["sign"], &window[..]].concat(),
            &[("--mandate", &words), ("--key", &key), ("--out", &chain)],
        );
        Self {
            dir,
            key,
            key_id,
            chain,
        }
    }

    /// Signs the revocation with one window, into a file or into a ledger.
    fn revoke(&self, by_key: bool, window: Window, target: (&str, &Path)) {
        let mut args = vec!["revoke", "--effective", "2026-11-26T10:00:00Z"];
        args.extend(["--valid-from", window[0], "--valid-until", window[1]]);
        let mut paths = vec![("--key", self.key.as_path()), target];
        if by_key {
            args.extend(["--by-kind", "human", "--by-name", "alice"]);
            args.extend(["--target-key", &self.key_id]);
        } else {
            paths.push(("--mandate", &self.chain));
        }
        done(&args, &paths);
    }

    /// Decides one request and returns the verdict with the stored frame.
    fn decide(&self, ledger: &Path, revocations: &[&Path], now: &str) -> (Value, Vec<u8>) {
        let args = [
            "check",
            "--actor-key",
            &self.key_id,
            "--action",
            "git.pr.merge",
            "--resource-kind",
            "repo",
            "--resource-id",
            "org/app",
            "--now",
            now,
        ];
        let mut paths = vec![("--ledger", ledger), ("--chain", self.chain.as_path())];
        paths.extend(revocations.iter().map(|path| ("--revocation", *path)));
        let verdict: Value = serde_json::from_str(&handfest(&args, &paths).1).unwrap();
        let stored = SqliteLedger::open_read_only(ledger).unwrap();
        let listed = stored.list_receipts().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].reason(), verdict["reason"].as_str());
        let receipt = listed[0].receipt().as_v2().unwrap();
        let charged = usize::from(receipt.verdict() == VerdictV2::Permit);
        assert_eq!(receipt.charges().len(), charged);
        let calls = stored
            .audit_full_snapshot(None, false)
            .unwrap()
            .coverage
            .calls;
        assert_eq!(calls.len(), charged);
        let mut verdict = verdict;
        verdict["code"] = Value::from(format!("{:?}", receipt.verdict()));
        (verdict, receipt.encode())
    }
}

#[test]
fn signed_pairs_decide_alike_in_every_order_and_assignment() {
    let story = Story::new();
    let mut case = 0;
    for by_key in [false, true] {
        for windows in [[EARLY, LATE], [EARLY, EARLY_BUT_LONG]] {
            let files = windows.map(|window| {
                case += 1;
                let path = story.dir.path().join(format!("{case}.json"));
                story.revoke(by_key, window, ("--out", &path));
                path
            });
            let [first, second] = [files[0].as_path(), files[1].as_path()];
            assert_ne!(fs::read(first).unwrap(), fs::read(second).unwrap());
            for (now, denied) in [
                ("2026-11-26T10:04:59Z", false),
                ("2026-11-26T10:10:00Z", true),
                ("2026-11-26T10:15:00Z", true),
            ] {
                let decisions = [
                    (None, vec![first, second]),
                    (None, vec![second, first]),
                    (Some(windows[0]), vec![second]),
                    (Some(windows[1]), vec![first]),
                ]
                .map(|(recorded, supplied)| {
                    let dir = tempfile::tempdir().unwrap();
                    let ledger = dir.path().join("ledger.sqlite");
                    if let Some(window) = recorded {
                        story.revoke(by_key, window, ("--ledger", &ledger));
                    }
                    story.decide(&ledger, &supplied, now)
                });
                let code = if by_key {
                    RefusalCode::RevokedKey
                } else {
                    RefusalCode::RevokedMandate
                };
                let expected = if denied {
                    VerdictV2::Deny(code)
                } else {
                    VerdictV2::Permit
                };
                assert_eq!(decisions[0].0["code"], format!("{expected:?}"), "{now}");
                for other in &decisions[1..] {
                    assert_eq!(other, &decisions[0], "{now}");
                }
            }
        }
    }
}

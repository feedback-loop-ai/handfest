//! `handfest transition-ledger` and the refusals that name it, on copies of frozen v1 ledgers.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_ledger::{checkpoint_staged_paths, default_checkpoint_sidecar_path, SqliteLedger};
use serde_json::{json, Value};

const UPGRADE: &str = "handfest transition-ledger --ledger";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../handfest-ledger/tests/fixtures/hf110")
        .join(name)
}

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

fn handfest(args: &[OsString]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_handfest"))
        .args(args)
        .output()
        .expect("run handfest")
}

fn with_ledger(command: &[&str], ledger: &Path, rest: &[OsString]) -> Output {
    let mut args = os(command);
    args.extend([OsString::from("--ledger"), ledger.into()]);
    args.extend_from_slice(rest);
    handfest(&args)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8 output")
}

#[track_caller]
fn success(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("one JSON object")
}

/// The one line that a refused command printed on stderr, with nothing on stdout.
#[track_caller]
fn refusal(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let line = text(&output.stderr);
    assert_eq!(line.lines().count(), 1, "{line:?}");
    line
}

/// The report of a failed transition.
#[track_caller]
fn failure(output: &Output) -> (String, String) {
    let report: Value = serde_json::from_str(&refusal(output)).expect("one JSON object");
    assert_eq!(report["error"], "ledger_transition_failed");
    let part = |name: &str| report[name].as_str().expect(name).to_string();
    (part("code"), part("message"))
}

/// A copy of one frozen ledger, a signing key and a signed mandate for that key.
struct Site {
    dir: tempfile::TempDir,
    ledger: PathBuf,
    key: PathBuf,
    key_id: String,
    chain: PathBuf,
}

impl Site {
    fn new(ledger_fixture: &str) -> Self {
        Self::named(ledger_fixture, OsStr::new("ledger.sqlite"))
    }

    fn named(ledger_fixture: &str, name: &OsStr) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let [key, words, chain] =
            ["key", "root.hf", "root.signed"].map(|name| dir.path().join(name));
        let mut args = os(&["keygen", "--out"]);
        args.push(key.clone().into());
        let key_id = text(&handfest(&args).stdout).trim().to_string();
        fs::write(
            &words,
            format!(
                "HANDFEST v1\nFROM human \"alice\" (key: {key_id})\nTO agent \"bot\" (key: {key_id})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\nLIMIT 5 calls\n"
            ),
        )
        .unwrap();
        let mut args = os(&["sign", "--valid-from", "2026-11-24T00:00:00Z"]);
        args.extend(os(&["--valid-until", "2026-11-26T00:00:00Z", "--mandate"]));
        args.extend([words.into(), "--key".into(), key.clone().into()]);
        args.extend(["--out".into(), chain.clone().into()]);
        assert!(handfest(&args).status.success());
        let ledger = dir.path().join(name);
        fs::copy(fixture(ledger_fixture), &ledger).unwrap();
        Self {
            dir,
            ledger,
            key,
            key_id,
            chain,
        }
    }

    fn log(&self) -> PathBuf {
        default_checkpoint_sidecar_path(&self.ledger)
    }

    fn transition(&self) -> Output {
        with_ledger(&["transition-ledger"], &self.ledger, &[])
    }

    fn check(&self, existing: bool) -> Output {
        self.check_with(&os(&["--unpinned"]), existing)
    }

    /// `check` with these trust options.
    fn check_with(&self, trust: &[OsString], existing: bool) -> Output {
        let mut rest = os(&["--actor-key", &self.key_id, "--action", "git.pr.merge"]);
        rest.extend(os(&["--resource-kind", "repo", "--resource-id", "org/app"]));
        rest.extend(os(&["--now", "2026-11-24T18:00:00Z", "--chain"]));
        rest.push(self.chain.clone().into());
        if existing {
            rest.push("--require-existing-ledger".into());
        }
        rest.extend_from_slice(trust);
        with_ledger(&["check"], &self.ledger, &rest)
    }

    /// The option that names a policy whose one owner is the key of the chain.
    fn policy(&self) -> OsString {
        let path = self.dir.path().join("trust.json");
        let rule = json!({
            "resource_kind": "repo", "resource_pattern": "org/*", "actions": ["git.pr.merge"],
            "owners": [self.key_id], "require": []
        });
        let policy =
            json!({"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [rule]});
        fs::write(&path, policy.to_string()).unwrap();
        let mut option = OsString::from("--trust-policy=");
        option.push(path);
        option
    }

    fn revoke_args(&self, key: &Path, out: Option<&Path>) -> Vec<OsString> {
        let mut rest = os(&["--effective", "2026-11-24T18:00:00Z", "--mandate"]);
        rest.extend([self.chain.clone().into(), "--key".into(), key.into()]);
        if let Some(out) = out {
            rest.extend(["--out".into(), out.into()]);
        }
        rest
    }

    fn revoke(&self) -> Output {
        with_ledger(
            &["revoke"],
            &self.ledger,
            &self.revoke_args(&self.key, None),
        )
    }

    /// The name and the bytes of every file.
    fn state(&self) -> BTreeMap<OsString, Vec<u8>> {
        fs::read_dir(self.dir.path())
            .unwrap()
            .map(Result::unwrap)
            .map(|entry| (entry.file_name(), fs::read(entry.path()).unwrap()))
            .collect()
    }

    /// Runs a printed command as a plain shell reads it.
    fn run_printed(&self, command: &str) -> Output {
        let program = Path::new(env!("CARGO_BIN_EXE_handfest"));
        let programs = program.parent().unwrap().display();
        Command::new("dash")
            .env("PATH", format!("{programs}:/usr/bin:/bin"))
            .args(["-c", command])
            .current_dir(self.dir.path())
            .output()
            .unwrap()
    }
}

/// The message of the library for a writer.
fn library_refusal(ledger: &Path) -> String {
    match SqliteLedger::open(ledger) {
        Ok(_) => panic!("the ledger opened"),
        Err(refusal) => refusal.to_string(),
    }
}

/// The command at the end of a refusal, with what it needs before it.
fn printed(line: &str) -> &str {
    line.split_once("run: ").expect("a command").1.trim_end()
}

#[test]
fn every_writer_refuses_a_v1_ledger_with_a_command_that_runs() {
    for name in [
        &b"ledger.sqlite"[..],
        b"it's a ledger.sqlite",
        b"control \x07 % \\ here.sqlite",
        b"not \xff utf8.sqlite",
        b"newlines.sqlite\n\n",
    ] {
        let site = Site::named("v1_calls.sqlite", OsStr::from_bytes(name));
        let before = site.state();
        let library = library_refusal(&site.ledger);
        assert_eq!(library.lines().count(), 1, "{library:?}");
        assert!(library.contains(UPGRADE), "{library}");
        let lines = [site.check(false), site.revoke()].map(|output| refusal(&output));
        for line in &lines {
            assert!(line.contains(printed(&library)), "{line}");
        }
        let existing: Value = serde_json::from_str(&refusal(&site.check(true))).unwrap();
        assert_eq!(existing["message"], library);
        assert_eq!(site.state(), before);

        let transitioned = success(&site.run_printed(printed(&lines[0])));
        assert_eq!(transitioned["status"], "transitioned");
        assert_eq!(success(&site.check(false))["verdict"], "permit");
        assert!(site.revoke().status.success());
    }
}

#[test]
fn init_refuses_a_v1_ledger_and_writes_no_profile() {
    for folder in ["it's a folder", "control \u{7} here", "two\nlines"] {
        let site = Site::new("v1_empty.sqlite");
        let home = site.dir.path().join(folder);
        let ledger = home.join("state/handfest-ledger.sqlite");
        fs::create_dir_all(home.join("state")).unwrap();
        fs::copy(&site.ledger, &ledger).unwrap();
        let mut args = os(&["init", "--principal-name", "alice", "--allow-in-repo"]);
        args.extend(["--key".into(), site.key.clone().into()]);
        args.extend(["--dir".into(), home.clone().into()]);
        let output = handfest(&args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let library = library_refusal(&ledger);
        let stderr = text(&output.stderr);
        let refusals: Vec<&str> = stderr
            .lines()
            .filter(|line| line.contains(&library))
            .collect();
        assert_eq!(refusals, [format!("error: {library}")], "{output:?}");
        assert!(!stderr.contains("failed to verify"));
        assert_eq!(library.lines().count(), 1);
        assert_eq!(fs::read(&ledger).unwrap(), fs::read(&site.ledger).unwrap());
        assert!(!home.join("profile.json").exists());
    }
}

/// The two layouts that a writer refuses, at a path that would break an unquoted message.
const REFUSED: [&str; 2] = ["v1_calls.sqlite", "calls.sqlite"];
const TWO_LINES: &str = "two\nlines.sqlite";

/// Requires a message of one line that holds the library's refusal and no unquoted path. A JSON
/// report must be decoded first, since its escapes would hide a line break.
#[track_caller]
fn assert_one_line(message: &str, prefix: &str, site: &Site, library: &str) {
    assert_eq!(message, format!("{prefix}{library}"));
    assert_eq!(message.lines().count(), 1, "{message:?}");
    assert!(!message.contains(site.ledger.to_str().unwrap()));
}

#[test]
fn layout_refusals_are_one_line_in_every_command() {
    for fixture in REFUSED {
        let site = Site::named(fixture, OsStr::new(TWO_LINES));
        let policy = site.policy();
        let home = site.dir.path().join("two\nhomes");
        let home_ledger = home.join("state/handfest-ledger.sqlite");
        fs::create_dir_all(home.join("state")).unwrap();
        fs::copy(&site.ledger, &home_ledger).unwrap();
        let state = || {
            let mut files = BTreeMap::new();
            for entry in fs::read_dir(site.dir.path()).unwrap() {
                let path = entry.unwrap().path();
                files.insert(path.clone(), fs::read(&path).ok());
            }
            files
        };
        let before = state();
        let library = library_refusal(&site.ledger);
        assert_eq!(library.lines().count(), 1, "{library:?}");

        for trust in [OsString::from("--unpinned"), policy] {
            let trust = [trust];
            let line = refusal(&site.check_with(&trust, false));
            assert_one_line(line.trim_end(), "error: ", &site, &library);
            let report: Value =
                serde_json::from_str(&refusal(&site.check_with(&trust, true))).unwrap();
            assert_one_line(report["message"].as_str().unwrap(), "", &site, &library);
        }
        let line = refusal(&site.revoke());
        assert_one_line(line.trim_end(), "error: ", &site, &library);

        let mut args = os(&["init", "--principal-name", "alice", "--allow-in-repo"]);
        args.extend(["--key".into(), site.key.clone().into()]);
        args.extend(["--dir".into(), home.clone().into()]);
        let output = handfest(&args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = text(&output.stderr);
        let expected = format!("error: {}", library_refusal(&home_ledger));
        assert!(stderr.lines().any(|line| line == expected), "{stderr}");
        assert!(!stderr.contains(home.to_str().unwrap()), "{stderr}");
        assert_eq!(
            fs::read(&home_ledger).unwrap(),
            fs::read(&site.ledger).unwrap()
        );

        let audit = with_ledger(&["audit"], &site.ledger, &[]);
        let witnessed = with_ledger(&["audit", "--verify-witness"], &site.ledger, &[]);
        let mut rest = os(&["--now", "2026-11-24T18:00:00Z"]);
        rest.push(site.chain.clone().into());
        let verify = with_ledger(&["verify"], &site.ledger, &rest);
        if fixture == "v1_calls.sqlite" {
            // Reading needs no transition. The witnessed audit lacks only its log.
            success(&audit);
            assert_eq!(success(&verify)["status"], "verified");
            let report: Value = serde_json::from_str(&refusal(&witnessed)).unwrap();
            assert_eq!(report["code"], "missing_sidecar");
        } else {
            let line = refusal(&audit);
            let prefix = "error: audit integrity check failed: ";
            assert_one_line(line.trim_end(), prefix, &site, &library);
            let report: Value = serde_json::from_str(&refusal(&witnessed)).unwrap();
            let prefix = "audit witness checkpoint verification failed: ";
            assert_one_line(report["message"].as_str().unwrap(), prefix, &site, &library);
            let line = refusal(&verify);
            let prefix = "error: failed to load ledger revocations: ";
            assert_one_line(line.trim_end(), prefix, &site, &library);
            for command in ["transition-ledger", "repair-checkpoint"] {
                let line = refusal(&with_ledger(&[command], &site.ledger, &[]));
                let report: Value = serde_json::from_str(&line).unwrap();
                assert_one_line(report["message"].as_str().unwrap(), "", &site, &library);
            }
        }
        assert_eq!(state(), before);
    }
}

#[test]
fn trust_choice_comes_before_the_layout_refusal() {
    for fixture in REFUSED {
        let site = Site::named(fixture, OsStr::new(TWO_LINES));
        let both = [OsString::from("--unpinned"), site.policy()];
        let before = site.state();
        for (trust, code) in [
            (&[][..], "trust_choice_missing"),
            (&both[..], "trust_choice_conflict"),
        ] {
            for existing in [false, true] {
                let line = refusal(&site.check_with(trust, existing));
                let report: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(report["error"], "trust_config_failed");
                assert_eq!(report["code"], code);
                assert_eq!(site.state(), before);
            }
        }
    }
}

#[test]
fn audit_and_verify_still_read_a_v1_ledger() {
    let site = Site::new("v1_sum.sqlite");
    let before = site.state();
    let audit = |rest: &[&str]| with_ledger(&["audit"], &site.ledger, &os(rest));
    // The fixture's signatures are real, so audit checks them too.
    let report = success(&audit(&[]));
    let coverage = &report["coverage"];
    assert_eq!(
        (&coverage["format"], &coverage["history"]),
        (&json!("v1"), &json!("partial"))
    );
    assert_eq!(coverage["boundary"], Value::Null);
    assert_eq!(coverage["sums"][0]["committed_status"], "not_recorded");
    assert_eq!(site.state(), before);

    let transitioned = success(&site.transition());
    let after = success(&audit(&[]));
    assert_eq!(after["coverage"], transitioned["coverage"]);
    let coverage = &after["coverage"];
    assert_eq!(coverage["format"], "v2");
    assert_eq!(coverage["boundary"]["last_v1_seq"], 3);
    for sum in coverage["sums"].as_array().unwrap() {
        assert_eq!(sum["history"], "carried_not_reconstructed");
        assert_eq!(sum["carried"], sum["stored"]);
        assert_eq!(
            (&sum["committed"], &sum["committed_status"]),
            (&json!("0.0"), &json!("exact"))
        );
    }
    for call in coverage["calls"].as_array().unwrap() {
        assert_eq!(
            (&call["carried"], &call["committed"], &call["stored"]),
            (&json!(2), &json!(0), &json!(2))
        );
    }
}

/// Requires a failed transition with this code that changes no file, and returns its message.
#[track_caller]
fn assert_fails(site: &Site, expected: &str) -> String {
    let before = site.state();
    let (code, message) = failure(&site.transition());
    assert_eq!(code, expected, "{message}");
    assert_eq!(site.state(), before);
    message
}

fn change(ledger: &Path, at: &[u8], to: &[u8]) {
    assert_eq!(at.len(), to.len());
    let mut bytes = fs::read(ledger).unwrap();
    let mut found = 0;
    for start in 0..bytes.len() - at.len() {
        if bytes[start..].starts_with(at) {
            bytes[start..start + at.len()].copy_from_slice(to);
            found += 1;
        }
    }
    assert!(found > 0);
    fs::write(ledger, bytes).unwrap();
}

/// Changes the signature of the last revocation and renews its entry hash, so that every local check
/// passes and only the signature check can refuse the ledger.
fn forge_signature(ledger: &Path) {
    let good = fs::read(ledger).unwrap();
    let audit = || {
        SqliteLedger::open_read_only(ledger)
            .unwrap()
            .audit_full_snapshot(None, false)
    };
    let signature = audit().unwrap().stored_revocations[1].signature_hex.clone();
    // A changed hash can fall out of its index order, so more than one change may be needed.
    for digit in "0123456789abcdef".chars() {
        let forged = format!("{digit}{}", &signature[1..]);
        if forged == signature {
            continue;
        }
        change(ledger, signature.as_bytes(), forged.as_bytes());
        let mismatch = audit().unwrap_err().to_string();
        let hash = |after: &str| mismatch.split_once(after).unwrap().1[..71].to_string();
        let (stored, computed) = (hash("stored "), hash("computed "));
        change(ledger, stored.as_bytes(), computed.as_bytes());
        if audit().is_ok() {
            return;
        }
        fs::write(ledger, &good).unwrap();
    }
    panic!("no forged signature keeps the index in order");
}

/// How every refusal names the second stored revocation once its signature fails.
fn bad_second_row(ledger: &Path) -> String {
    let stored = SqliteLedger::open_read_only(ledger)
        .unwrap()
        .list_stored_revocations()
        .unwrap();
    let id = stored[1].revocation_id;
    format!("stored revocation {id} at seq 2 failed authentication: ")
}

/// The upgrade accepts genuine signatures, and accepting them once does not exempt a row: the
/// first decision after a change to the upgraded ledger names it, with and without a trust policy.
#[test]
fn check_authenticates_the_stored_revocations_of_an_upgraded_ledger() {
    let site = Site::new("v1_revoked.sqlite");
    success(&site.transition());
    let policy = site.policy();
    for trust in [&policy, &OsString::from("--unpinned")] {
        let trust = std::slice::from_ref(trust);
        assert_eq!(success(&site.check_with(trust, false))["verdict"], "permit");
    }
    forge_signature(&site.ledger);
    let named = bad_second_row(&site.ledger);
    let before = site.state();
    for trust in [&policy, &OsString::from("--unpinned")] {
        for existing in [false, true] {
            let line = refusal(&site.check_with(std::slice::from_ref(trust), existing));
            assert!(line.contains(&named), "{line}");
            assert_eq!(site.state(), before);
        }
    }
}

#[test]
fn every_transition_failure_has_its_code() {
    let site = Site::new("v1_calls.sqlite");
    fs::remove_file(&site.ledger).unwrap();
    assert_fails(&site, "missing_ledger");

    let site = Site::new("both.sqlite");
    let message = assert_fails(&site, "pre_revocation_ledger");
    assert!(message.contains("quota usage starts at zero"), "{message}");

    let site = Site::new("v1_calls.sqlite");
    change(&site.ledger, b"ops-other", b"ops-order");
    assert_fails(&site, "invalid_ledger");

    let site = Site::new("v1_revoked.sqlite");
    forge_signature(&site.ledger);
    let message = assert_fails(&site, "revocation_rejected");
    assert!(message.contains(&bad_second_row(&site.ledger)), "{message}");
    let advice = "; a v1 ledger that holds such a revocation cannot be transitioned and no command repairs it; keep it unchanged as evidence and restore a copy that verifies, or start a new ledger, which resets every quota counter and loses every revocation that is not recorded again";
    assert!(message.ends_with(advice), "{message}");

    let site = Site::new("v1_revoked.sqlite");
    let mock_log = fixture("v1_revoked.sqlite.checkpoints.jsonl");
    fs::copy(mock_log, site.log()).unwrap();
    let message = assert_fails(&site, "witness_error");
    assert!(message.contains("mock"), "{message}");

    // An empty log needs no verifier.
    fs::write(site.log(), b"").unwrap();
    let message = assert_fails(&site, "uncovered_checkpoint_tail");
    assert!(
        message.contains("must use its library call with its own policy"),
        "{message}"
    );
    assert!(
        message.contains("covers receipt 0 and revocation 0"),
        "{message}"
    );
    assert!(message.contains("a revocation at 2"), "{message}");

    let site = Site::new("v1_calls.sqlite");
    let staged = checkpoint_staged_paths(&site.log());
    fs::write(&staged.pending, b"{\"half").unwrap();
    let message = assert_fails(&site, "unpublished_checkpoint");
    let repaired = success(&site.run_printed(printed(&message)));
    assert_eq!(repaired["status"], "set_aside");
    assert_eq!(success(&site.transition())["status"], "transitioned");
    assert_fails(&site, "already_transitioned");

    let site = Site::new("v1_calls.sqlite");
    let mut copy = checkpoint_staged_paths(&site.log())
        .published_prefix
        .into_os_string();
    copy.push("0");
    fs::write(copy, b"").unwrap();
    assert_fails(&site, "published_record_lost");

    let site = Site::new("v1_calls.sqlite");
    fs::write(&site.ledger, b"").unwrap();
    let (code, message) = failure(&site.transition());
    assert!(
        ["invalid_ledger", "storage_error"].contains(&code.as_str()),
        "{code}: {message}"
    );
}

#[test]
fn a_ledger_in_use_is_a_storage_error() {
    use std::io::{BufRead, BufReader, Write};

    // The lock is that of another process, which another transition would hold.
    let site = Site::new("v1_calls.sqlite");
    let mut child = Command::new("python3")
        .args(["-I", "-c", "import sqlite3, sys\nc = sqlite3.connect(sys.argv[1])\nc.execute('BEGIN EXCLUSIVE')\nprint('held', flush=True)\nsys.stdin.readline()"])
        .arg(&site.ledger)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "held\n");
    let (code, message) = failure(&site.transition());
    assert_eq!(code, "storage_error", "{message}");
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    child.wait().unwrap();
    success(&site.transition());
}

#[test]
fn revoke_refuses_before_loading_signer() {
    for name in ["v1_calls.sqlite", "calls.sqlite"] {
        let site = Site::new(name);
        let before = site.state();
        let absent = site.dir.path().join("absent.key");
        let out = site.dir.path().join("out.json");
        let rest = site.revoke_args(&absent, Some(&out));
        let line = refusal(&with_ledger(&["revoke"], &site.ledger, &rest));
        assert!(line.contains(&library_refusal(&site.ledger)), "{line}");
        assert!(!line.contains("absent.key"), "{line}");
        assert_eq!(site.state(), before);
    }
    let site = Site::new("v1_calls.sqlite");
    success(&site.transition());
    let absent = site.dir.path().join("absent.key");
    let rest = site.revoke_args(&absent, None);
    let line = refusal(&with_ledger(&["revoke"], &site.ledger, &rest));
    assert!(line.contains("absent.key"), "{line}");
    // Only a ledger that is not there may wait. One whose path cannot be read is refused first.
    let under_a_file = site.ledger.join("ledger.sqlite");
    let line = refusal(&with_ledger(&["revoke"], &under_a_file, &rest));
    assert!(line.contains("failed to open ledger"), "{line}");
    assert!(!line.contains("absent.key"), "{line}");
    // A missing ledger is not created for a signer that cannot be loaded.
    fs::remove_file(&site.ledger).unwrap();
    refusal(&with_ledger(&["revoke"], &site.ledger, &rest));
    assert!(!site.ledger.exists());
}

#[test]
fn revocation_signed_before_the_transition_is_recorded_after_it() {
    let site = Site::new("v1_calls.sqlite");
    let out = site.dir.path().join("signed.json");
    let mut args = os(&["revoke"]);
    args.extend(site.revoke_args(&site.key, Some(&out)));
    assert!(handfest(&args).status.success());
    let signed = fs::read(&out).unwrap();
    success(&site.transition());
    assert_eq!(success(&site.check(false))["verdict"], "permit");
    assert!(site.revoke().status.success());
    let denied: Value = serde_json::from_slice(&site.check(false).stdout).unwrap();
    assert_eq!(denied["verdict"], "deny");
    let stored = SqliteLedger::open_read_only(&site.ledger).unwrap();
    let stored = handfest_ledger::ReceiptLedger::list_stored_revocations(&stored).unwrap();
    let signed: Value = serde_json::from_slice(&signed).unwrap();
    assert_eq!(stored.len(), 1);
    assert!(
        signed.to_string().contains(&stored[0].signature_hex),
        "{signed}"
    );
}

fn page(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(name);
    fs::read_to_string(path).unwrap_or_else(|err| panic!("{name}: {err}"))
}

/// Each page that gives a build or install step warns above the first one.
#[test]
fn upgrade_warning_precedes_install_step() {
    let warning = "Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`.";
    for name in [
        "README.md",
        "docs/guides/quickstart.md",
        "docs/guides/folder.md",
        "plugins/README.md",
        "plugins/codex/README.md",
        "plugins/dsh/README.md",
        "packaging/README.md",
    ] {
        let text = page(name);
        let steps = ["cargo build", "cargo install", "README.md#install"];
        let step = text
            .lines()
            .position(|line| steps.iter().any(|step| line.contains(step)))
            .unwrap_or_else(|| panic!("{name} has no install step"));
        let warned = text.lines().position(|line| line.contains(warning));
        assert!(warned.is_some_and(|line| line < step), "{name}: {warned:?}");
    }
    let html = warning
        .replacen('`', "<code>", 1)
        .replacen('`', "</code>", 1);
    let name = "packaging/pages/index.html";
    assert!(page(name).contains(&html), "{name}");
    let name = "packaging/pages/index-apt-dnf.html";
    let text = page(name);
    let step = text.find("<h2>Debian / Ubuntu (APT)</h2>").expect(name);
    assert!(text.find(&html).is_some_and(|at| at < step), "{name}");
}

#[test]
fn documentation_states_open_limits() {
    let reference = page("docs/reference/cli.md");
    let limit = "Other failures to open a ledger print the path as given, so a path with a line break splits that message.";
    assert!(reference.contains(limit));
    let model = page("docs/security-model.md");
    for part in [
        "at most 64 file descriptors",
        "`deferred raw-open fd cap (64) reached while ledger handles are active`",
    ] {
        assert!(model.contains(part), "{part}");
    }
}

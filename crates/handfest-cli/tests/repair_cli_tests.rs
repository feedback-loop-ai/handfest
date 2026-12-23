//! `handfest repair-checkpoint`, the refusals that name it and the reports of `handfest audit`.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_anchors::{verify_revocation, AnchorRevocationAuthenticator, Ed25519Keypair};
use handfest_core::ast::{ActorDecl, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::{
    checkpoint_staged_paths, default_checkpoint_sidecar_path, AnchoredLedger,
    CheckpointStagedPaths, CheckpointWitness, LedgerCheckpoint, ReceiptLedger, SqliteLedger,
    WitnessError, WitnessPolicy, WitnessProof,
};
use serde_json::{json, Value};

/// A witness for disposable files. The repair command verifies no proof.
#[derive(Debug, Clone)]
struct MockWitness;

impl CheckpointWitness for MockWitness {
    fn witness_kind(&self) -> &str {
        "mock"
    }

    fn anchor(&self, checkpoint: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        Ok(WitnessProof {
            witness_kind: "mock".to_string(),
            checkpoint_digest_hex: checkpoint.checkpoint_digest_hex(),
            proof_bytes_b64: "bW9jaw==".to_string(),
            anchored_at: checkpoint.timestamp,
        })
    }

    fn verify(&self, _: &LedgerCheckpoint, _: &WitnessProof) -> Result<(), WitnessError> {
        Ok(())
    }
}

const NOW: i64 = 1_764_000_000;

fn proof(actor: &ActorDecl) -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "test-anchor".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: actor.key().clone(),
        actor_kind: actor.kind(),
        valid_from: NOW - 1_000,
        valid_until: NOW + 100_000,
    }
}

type Writer = AnchoredLedger<SqliteLedger<AnchorRevocationAuthenticator>, MockWitness>;

fn permit(ledger: &mut impl ReceiptLedger) {
    let (root, worker) = ("a".repeat(64), "b".repeat(64));
    let ast = parse_mandate(&format!(
        "HANDFEST v1\nFROM org \"acme\" (key: ed25519:{root})\nTO agent \"worker\" (key: ed25519:{worker})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\nLIMIT 9 calls\n"
    ))
    .expect("mandate");
    let request = ActionRequest {
        actor_key: ast.to().key().clone(),
        action: "pay.transfer".to_string(),
        resource_kind: "account".to_string(),
        resource_id: "ops-main".to_string(),
    };
    let proof = proof(ast.from());
    let chain = [VerifiedMandate::legacy(ast, proof)];
    let decided = ledger.evaluate_and_record(&chain, &request, &VerifiedFacts::new(), NOW);
    assert_eq!(decided.expect("a decision").0, Verdict::Permit);
}

/// Records a revocation whose signature the audit can check.
fn revoke(ledger: &mut impl ReceiptLedger, seed: &str) {
    let key = Ed25519Keypair::from_secret_bytes([0x51; 32]);
    let issuer = ActorDecl::new(ActorKind::Org, "acme", key.key_id(), BTreeMap::new());
    let target = RevocationTarget::Mandate(MandateId::sha256(seed.as_bytes()));
    let ast = RevocationAst::new(issuer.expect("actor"), target, NOW, None).expect("revocation");
    let words = render_canonical_revocation(&ast);
    let signed = key
        .sign_revocation(&words, "local-ed25519", NOW, NOW + 100_000)
        .expect("sign");
    let checked = verify_revocation(&signed).expect("verify");
    ledger
        .record_revocation(&checked, &signed.signature_hex)
        .expect("record revocation");
}

struct Site {
    dir: tempfile::TempDir,
    ledger: PathBuf,
    log: PathBuf,
}

impl Site {
    fn named(name: &OsStr) -> Self {
        let dir = tempfile::tempdir().expect("directory");
        let ledger = dir.path().join(name);
        Self {
            log: default_checkpoint_sidecar_path(&ledger),
            ledger,
            dir,
        }
    }

    fn with_permit() -> Self {
        let site = Self::named(OsStr::new("ledger.sqlite"));
        permit(&mut site.witnessed(WitnessPolicy::SyncStrict));
        site
    }

    fn witnessed(&self, policy: WitnessPolicy) -> Writer {
        AnchoredLedger::with_checkpoint_file(self.plain(), MockWitness, policy, &self.log)
            .expect("witnessed ledger")
    }

    fn strict(&self) -> Writer {
        self.witnessed(WitnessPolicy::SyncStrict)
    }

    fn plain(&self) -> SqliteLedger<AnchorRevocationAuthenticator> {
        SqliteLedger::open(&self.ledger)
            .expect("open ledger")
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
    }

    fn staged(&self) -> CheckpointStagedPaths {
        checkpoint_staged_paths(&self.log)
    }

    fn log_lines(&self) -> Vec<Vec<u8>> {
        let bytes = fs::read(&self.log).expect("read log");
        let lines = bytes.split_inclusive(|byte| *byte == b'\n');
        lines.map(<[u8]>::to_vec).collect()
    }

    /// Removes the last line of the log and returns it.
    fn drop_last_line(&self) -> Vec<u8> {
        let mut lines = self.log_lines();
        let last = lines.pop().expect("a record");
        fs::write(&self.log, lines.concat()).expect("write log");
        last
    }

    /// The retained copies beside the log.
    fn copies(&self) -> Vec<PathBuf> {
        let names = fs::read_dir(self.dir.path()).expect("list directory");
        names
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.to_string_lossy().contains(".published-"))
            .collect()
    }

    /// Leaves the last record as a writer does that is killed before it publishes.
    fn unpublish_last(&self, marked: bool) -> Vec<u8> {
        let line = self.drop_last_line();
        for copy in self.copies() {
            if fs::read(&copy).expect("read copy") == line {
                fs::remove_file(copy).expect("remove copy");
            }
        }
        let staged = self.staged();
        let path = if marked {
            staged.committed
        } else {
            staged.pending
        };
        fs::write(path, &line).expect("write staged file");
        line
    }

    /// The name and the bytes of every file.
    fn state(&self) -> BTreeMap<OsString, Vec<u8>> {
        let names = fs::read_dir(self.dir.path()).expect("list directory");
        names
            .map(|entry| entry.expect("entry"))
            .map(|entry| {
                (
                    entry.file_name(),
                    fs::read(entry.path()).expect("read file"),
                )
            })
            .collect()
    }
}

fn handfest(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_handfest"))
        .args(args)
        .output()
        .expect("run handfest")
}

fn repair(ledger: &Path, set_aside: bool) -> Output {
    let mut args = vec![
        OsStr::new("repair-checkpoint"),
        OsStr::new("--ledger"),
        ledger.as_os_str(),
    ];
    if set_aside {
        args.push(OsStr::new("--set-aside-unconfirmed"));
    }
    handfest(&args)
}

#[track_caller]
fn success(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("one JSON object")
}

/// The code of a refused command, whose report is one JSON object on stderr.
#[track_caller]
fn failure(output: &Output, error: &str) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stderr).expect("one JSON object");
    assert_eq!(report["error"], error);
    assert!(!report["message"].as_str().expect("a message").is_empty());
    report["code"].as_str().expect("a code").to_string()
}

#[track_caller]
fn assert_refused(site: &Site, code: &str) {
    let before = site.state();
    for set_aside in [false, true] {
        let output = repair(&site.ledger, set_aside);
        assert_eq!(failure(&output, "checkpoint_repair_failed"), code);
    }
    assert_eq!(site.state(), before);
}

#[test]
fn every_repair_status_is_reported() {
    let site = Site::with_permit();
    let nothing = success(&repair(&site.ledger, false));
    assert_eq!(
        nothing,
        json!({
            "status": "nothing_to_repair",
            "record_hash": null,
            "retained_file": null,
            "through_seq": 1,
            "through_revocation_seq": 0,
            "uncovered_tail": false,
        })
    );

    revoke(&mut site.strict(), "first");
    let line = site.unpublish_last(true);
    let record: Value = serde_json::from_slice(&line).unwrap();
    permit(&mut site.plain());
    let published = success(&repair(&site.ledger, false));
    let copy = site.copies().remove(0);
    assert_eq!(
        published,
        json!({
            "status": "published",
            "record_hash": record["record_hash"],
            "retained_file": copy.to_str().unwrap(),
            "through_seq": 1,
            "through_revocation_seq": 1,
            "uncovered_tail": true,
        })
    );

    fs::write(site.staged().committed, &line).unwrap();
    let again = success(&repair(&site.ledger, false));
    assert_eq!(again["status"], "already_published");

    fs::write(site.staged().pending, b"").unwrap();
    let aside = success(&repair(&site.ledger, false));
    assert_eq!(
        (&aside["status"], &aside["record_hash"]),
        (&json!("set_aside"), &Value::Null)
    );
    assert_eq!(
        fs::read(aside["retained_file"].as_str().unwrap()).unwrap(),
        b""
    );
}

#[test]
fn every_repair_refusal_has_its_code() {
    let missing = Site::named(OsStr::new("ledger.sqlite"));
    let output = repair(&missing.ledger, false);
    assert_eq!(
        failure(&output, "checkpoint_repair_failed"),
        "missing_ledger"
    );
    assert!(!missing.ledger.exists());

    let site = Site::with_permit();
    fs::write(&site.ledger, b"no database at all, only text of a length").unwrap();
    let output = repair(&site.ledger, false);
    let code = failure(&output, "checkpoint_repair_failed");
    assert!(
        ["invalid_ledger", "storage_error"].contains(&code.as_str()),
        "{code}"
    );

    let site = Site::with_permit();
    let torn = [fs::read(&site.log).unwrap(), b"{\"torn".to_vec()].concat();
    fs::write(&site.log, torn).unwrap();
    assert_refused(&site, "invalid_log");

    let site = Site::with_permit();
    fs::write(site.staged().pending, b"no record\n").unwrap();
    assert_refused(&site, "invalid_staged_record");

    let site = Site::with_permit();
    let older = fs::read(&site.ledger).unwrap();
    permit(&mut site.strict());
    site.unpublish_last(true);
    fs::write(&site.ledger, &older).unwrap();
    assert_refused(&site, "committed_record_not_in_ledger");

    // The unmarked record of a write that the ledger lacks: only the option moves it.
    fs::rename(site.staged().committed, site.staged().pending).unwrap();
    let output = repair(&site.ledger, false);
    let code = failure(&output, "checkpoint_repair_failed");
    assert_eq!(code, "unconfirmed_record_not_in_ledger");
    assert_eq!(success(&repair(&site.ledger, true))["status"], "set_aside");

    let site = Site::with_permit();
    let older = fs::read(&site.ledger).unwrap();
    permit(&mut site.plain());
    permit(&mut site.witnessed(WitnessPolicy::BatchEvery {
        every_n_receipts: 2,
        sync_revocations: true,
    }));
    site.unpublish_last(false);
    fs::write(&site.ledger, &older).unwrap();
    assert_refused(&site, "ledger_restored_or_altered");

    let site = Site::with_permit();
    revoke(&mut site.strict(), "first");
    fs::write(&site.log, site.log_lines().remove(0)).unwrap();
    assert_refused(&site, "published_record_lost");

    let site = Site::named(OsStr::new(&"l".repeat(163)));
    drop(site.plain());
    fs::write(site.staged().pending, b"").unwrap();
    assert_refused(&site, "checkpoint_name_unavailable");
}

#[test]
fn usage_errors_exit_with_two() {
    for args in [
        vec!["repair-checkpoint"],
        vec!["repair-checkpoint", "--ledger", "x", "--delete"],
        vec!["transition-ledger"],
    ] {
        let args: Vec<_> = args.into_iter().map(OsStr::new).collect();
        assert_eq!(handfest(&args).status.code(), Some(2), "{args:?}");
    }
}

fn audit(site: &Site, witnessed: bool) -> Output {
    let mut args = vec![
        OsStr::new("audit"),
        OsStr::new("--ledger"),
        site.ledger.as_os_str(),
    ];
    if witnessed {
        args.push(OsStr::new("--verify-witness"));
    }
    handfest(&args)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8 output")
}

#[test]
fn audit_reports_unpublished_and_lost_checkpoints() {
    let site = Site::with_permit();
    let clean = success(&audit(&site, false));
    assert_eq!(clean["unpublished_checkpoint"], Value::Null);
    assert_eq!(clean["lost_checkpoints"], json!([]));
    assert_eq!(clean["coverage"]["format"], "v2");

    revoke(&mut site.strict(), "first");
    let line = site.unpublish_last(true);
    let expected = json!({"staged": "committed", "in_ledger": true});
    let report = success(&audit(&site, false));
    assert_eq!(report["unpublished_checkpoint"], expected);
    let witnessed = audit(&site, true);
    assert_eq!(witnessed.status.code(), Some(1));
    let output = text(&witnessed.stdout) + &text(&witnessed.stderr);
    assert!(output.contains("\"unpublished_checkpoint\""), "{output}");

    repair(&site.ledger, false);
    let mut lines = site.log_lines();
    assert_eq!(lines.pop(), Some(line));
    fs::write(&site.log, lines.concat()).unwrap();
    let copy = site.copies().remove(0);
    let suffix = copy.to_str().unwrap().rsplit_once(".published-").unwrap().1;
    let report = success(&audit(&site, false));
    assert_eq!(
        report["lost_checkpoints"],
        json!([{"copy": suffix, "fault": "not_in_log"}])
    );
    let witnessed = audit(&site, true);
    assert_eq!(witnessed.status.code(), Some(1));
    let output = text(&witnessed.stdout) + &text(&witnessed.stderr);
    assert!(output.contains("Lost saved checkpoint record"), "{output}");
}

/// Reads one shell word of a report as `shell` reads it, with no variable set.
fn read_word(shell: &str, word: &str) -> OsString {
    let output = Command::new(shell)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-uc", &format!("printf '%s.' {word}")])
        .output()
        .expect("run shell");
    assert!(output.status.success(), "{shell}: {output:?}");
    let mut bytes = output.stdout;
    assert_eq!(bytes.pop(), Some(b'.'));
    OsString::from_vec(bytes)
}

const SHELLS: [&str; 2] = ["dash", "bash"];

#[test]
fn json_names_that_are_not_utf8_are_marked() {
    for (name, encoded) in [
        (&b"plain.sqlite"[..], false),
        (b"with 'quote\nand newline.sqlite", false),
        (b"not \xff utf8.sqlite", true),
        (b"-not \xff utf8%\\", true),
    ] {
        let site = Site::named(OsStr::from_bytes(name));
        permit(&mut site.strict());
        fs::write(site.staged().pending, b"").unwrap();
        let report = success(&repair(&site.ledger, false));
        let kept = report["retained_file"].as_str().unwrap();
        assert_eq!(
            report.get("encoding"),
            encoded.then(|| json!("shell")).as_ref()
        );
        if encoded {
            for shell in SHELLS {
                let path = PathBuf::from(read_word(shell, kept));
                assert_eq!(fs::read(path).unwrap(), b"", "{shell}");
            }
        } else {
            assert_eq!(fs::read(kept).unwrap(), b"");
        }
    }

    for suffix in [
        &b"plain"[..],
        b"-hyphen \xff",
        b"\xfe newline\n",
        b"q'uote\n",
    ] {
        let site = Site::with_permit();
        let mut copy = site.staged().published_prefix.into_os_string();
        copy.push(OsStr::from_bytes(suffix));
        fs::write(&copy, b"").unwrap();
        let report = success(&audit(&site, false));
        let entry = &report["lost_checkpoints"][0];
        assert_eq!(entry["fault"], "malformed");
        let name = entry["copy"].as_str().unwrap();
        if std::str::from_utf8(suffix).is_ok() {
            assert_eq!(name.as_bytes(), suffix);
            assert_eq!(entry.get("encoding"), None);
        } else {
            assert_eq!(entry["encoding"], "shell");
            for shell in SHELLS {
                assert_eq!(read_word(shell, name).as_bytes(), suffix, "{shell}");
            }
        }
    }
}

/// A key file, a signed root mandate for it and the arguments of a witnessed check and revoke.
#[cfg(feature = "witness-ots")]
fn witnessed_commands(site: &Site) -> [Vec<OsString>; 2] {
    let path = |name: &str| site.dir.path().join(name).into_os_string();
    let run = |args: &[&OsStr]| {
        let output = handfest(args);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };
    let word = OsStr::new;
    let (key, words, signed) = (path("root.key"), path("root.hf"), path("root.signed"));
    let id = run(&[word("keygen"), word("--out"), &key]);
    fs::write(
        &words,
        format!(
            "HANDFEST v1\nFROM human \"alice\" (key: {id})\nTO agent \"bot\" (key: {id})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\nLIMIT 5 calls\n"
        ),
    )
    .unwrap();
    run(&[
        word("sign"),
        word("--mandate"),
        &words,
        word("--key"),
        &key,
        word("--valid-from"),
        word("2026-11-24T00:00:00Z"),
        word("--valid-until"),
        word("2026-11-26T00:00:00Z"),
        word("--out"),
        &signed,
    ]);
    let owned = |args: &[&OsStr]| args.iter().map(OsString::from).collect::<Vec<_>>();
    [
        owned(&[
            word("check"),
            word("--unpinned"),
            word("--ledger"),
            site.ledger.as_os_str(),
            word("--chain"),
            &signed,
            word("--actor-key"),
            word(&id),
            word("--action"),
            word("git.pr.merge"),
            word("--resource-kind"),
            word("repo"),
            word("--resource-id"),
            word("org/app"),
            word("--now"),
            word("2026-11-24T18:00:00Z"),
            word("--witness"),
            word("ots"),
        ]),
        owned(&[
            word("revoke"),
            word("--ledger"),
            site.ledger.as_os_str(),
            word("--target-mandate"),
            word("sha256:9aa4b5c9bfa1338b01daa61c1db42b18c9309e781b7779fb6bf67aaaaaaaaaaa"),
            word("--by-name"),
            word("alice"),
            word("--by-kind"),
            word("human"),
            word("--effective"),
            word("2026-11-24T18:00:00Z"),
            word("--key"),
            &key,
            word("--witness"),
            word("ots"),
        ]),
    ]
}

/// The refusal needs no `ots` program: it comes before any call of it.
#[cfg(feature = "witness-ots")]
#[test]
fn witnessed_check_and_revoke_name_a_repair_that_runs() {
    for name in [
        "ledger.sqlite",
        "with 'quote and space.sqlite",
        "newline.sqlite\n",
    ] {
        let site = Site::named(OsStr::new(name));
        permit(&mut site.strict());
        let commands = witnessed_commands(&site);
        fs::write(site.staged().pending, b"").unwrap();
        let before = site.state();
        let mut printed = String::new();
        for command in &commands {
            let args: Vec<_> = command.iter().map(OsString::as_os_str).collect();
            let output = handfest(&args);
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            printed = text(&output.stderr);
            assert_eq!(printed.lines().count(), 1, "{printed}");
            let refusal = "has an unpublished checkpoint; witnessed writes are refused until it is repaired; run: ";
            assert!(printed.contains(refusal), "{printed}");
            assert!(
                printed.contains("handfest repair-checkpoint --ledger "),
                "{printed}"
            );
        }
        assert_eq!(site.state(), before);

        // The printed command repairs the ledger under a plain shell.
        let command = printed.split_once("; run: ").unwrap().1.trim_end();
        let program = Path::new(env!("CARGO_BIN_EXE_handfest"));
        let output = Command::new("dash")
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", program.parent().unwrap().display()),
            )
            .args(["-c", command])
            .output()
            .unwrap();
        assert_eq!(success(&output)["status"], "set_aside");
    }
}

/// A name that leaves no room for a copy is refused before any commit and before any `ots` call.
#[cfg(feature = "witness-ots")]
#[test]
fn witnessed_check_and_revoke_refuse_a_ledger_name_that_is_too_long() {
    let site = Site::named(OsStr::new(&"l".repeat(163)));
    drop(site.plain());
    let commands = witnessed_commands(&site);
    let before = site.state();
    for (command, prefix) in commands.iter().zip([
        "error: ledger evaluation failed: checkpoint file ",
        "error: failed to record revocation in ledger: checkpoint file ",
    ]) {
        let args: Vec<_> = command.iter().map(OsString::as_os_str).collect();
        let output = handfest(&args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let line = text(&output.stderr);
        assert_eq!(line.lines().count(), 1, "{line}");
        assert!(line.starts_with(prefix), "{line}");
        assert!(line.contains("\"Checkpoint file name limit\" in docs/reference/cli.md"));
    }
    assert_eq!(site.state(), before);
}

/// Repair waits for no lock that another program keeps, and changes nothing.
#[test]
fn a_locked_ledger_is_a_storage_error() {
    let site = Site::with_permit();
    fs::write(site.staged().pending, b"").unwrap();
    let before = site.state();
    let mut child = Command::new("python3")
        .args(["-Ic", "import sqlite3, sys\nc = sqlite3.connect(sys.argv[1], isolation_level=None)\nc.execute('BEGIN EXCLUSIVE')\nprint('held', flush=True)\nsys.stdin.read()"])
        .arg(&site.ledger)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut held = String::new();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap());
    std::io::BufRead::read_line(&mut lines, &mut held).unwrap();
    assert_eq!(held, "held\n");
    let refused = repair(&site.ledger, false);
    drop(child.stdin.take());
    child.wait().unwrap();
    assert_eq!(
        failure(&refused, "checkpoint_repair_failed"),
        "storage_error"
    );
    assert_eq!(site.state(), before);
}

fn page(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(name);
    fs::read_to_string(path).unwrap_or_else(|err| panic!("{name}: {err}"))
}

/// The text under one heading, up to the next one.
#[track_caller]
fn section<'a>(page: &'a str, title: &str) -> &'a str {
    let heading = format!("\n#### {title}\n");
    let (_, text) = page.split_once(&heading).expect(title);
    text.split("\n#").next().expect("a section")
}

/// Requires every part, each after the one before it.
#[track_caller]
fn assert_in_order(text: &str, parts: &[&str]) {
    let mut rest = text;
    for part in parts {
        let (_, after) = rest.split_once(part).unwrap_or_else(|| panic!("{part}"));
        rest = after;
    }
}

/// The procedures that the refusals name exist under those headings, with every step.
#[test]
fn documentation_describes_lost_checkpoint() {
    let reference = page("docs/reference/cli.md");

    let lost = Site::with_permit();
    let mut copy = lost.staged().published_prefix.into_os_string();
    copy.push("0");
    fs::write(copy, b"").unwrap();
    let refused = failure(&repair(&lost.ledger, false), "checkpoint_repair_failed");
    assert_eq!(refused, "published_record_lost");
    let unreadable = Site::with_permit();
    fs::write(unreadable.staged().pending, b"no record\n").unwrap();
    let long = Site::named(OsStr::new(&"l".repeat(163)));
    drop(long.plain());
    fs::write(long.staged().pending, b"").unwrap();
    let [lost, unreadable, limit] = [&lost, &unreadable, &long].map(|site| {
        let output = repair(&site.ledger, false);
        let report: Value = serde_json::from_slice(&output.stderr).unwrap();
        let message = report["message"].as_str().unwrap().to_string();
        let title = message.split('"').nth(1).expect("a named heading");
        section(&reference, title)
    });

    let permission = "correct the mode and owner of any file that cannot be read for want of them, giving no wider access than the log's";
    assert_in_order(
        lost,
        &[
            "1. Stop every program",
            "Delete nothing.",
            permission,
            "2. Find out why the record is gone",
            "3. Put the record back where possible.",
            "append the copy's bytes to the log",
            "4. Only where the record cannot be put back",
            "Move the faulty copy, unchanged",
            "still in the v1 format, run `handfest transition-ledger` now",
            "record again every lost revocation",
            "5. Confirm with `audit --verify-witness`",
            "Run witnessed writes, `repair-checkpoint` and `transition-ledger` as the account that owns the log",
            "It is owner-only, whatever the log's mode, where the log or the new file has an access list",
        ],
    );
    assert_in_order(
        unreadable,
        &[
            "1. Stop every program",
            "correct its mode and owner first, giving no wider access than the log's",
            "2. Confirm that `repair-checkpoint` refuses with `invalid_staged_record`.",
            "3. Move the file, unchanged, into a new folder",
            "4. Run `repair-checkpoint` again.",
            "record again every revocation that the ledger lacks",
            "5. Confirm with `audit --verify-witness`",
        ],
    );
    assert_in_order(
        limit,
        &[
            "162 bytes for the file name of a witnessed ledger",
            "180 bytes for the log file name of a host with its own path",
            "163 to 237 bytes",
            "181 to 255 bytes",
            "In the same directory rename the ledger file",
            "each keeping what follows the old name",
        ],
    );
    let security = page("docs/security-model.md");
    assert!(security.contains("Deleting or renaming the copies removes the protection"));
}

#[track_caller]
fn assert_message(site: &Site, set_aside: bool, expected: &str) {
    let before = site.state();
    let output = repair(&site.ledger, set_aside);
    failure(&output, "checkpoint_repair_failed");
    let report: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(report["message"], expected);
    assert_eq!(site.state(), before);
}

/// The word that messages use for a path that ends in one newline.
fn shell_word(path: &Path) -> String {
    let text = path.to_str().expect("UTF-8 path");
    match text.strip_suffix('\n') {
        Some(body) => format!("\"$(printf '{body}')${{nl%_}}\""),
        None if text.contains('\n') => {
            format!("\"$(printf '{}')\"", text.replace('\n', "\\012"))
        }
        None => format!("'{text}'"),
    }
}

/// Every message is exact and one line, also for a ledger whose path ends in a newline.
#[test]
fn refusal_messages_are_exact() {
    for name in ["ledger.sqlite", "ledger.sqlite\n"] {
        let site = || {
            let site = Site::named(OsStr::new(name));
            permit(&mut site.strict());
            site
        };
        let canonical = |path: &Path| shell_word(&fs::canonicalize(path).unwrap());
        let keep = "nothing was changed; keep every file and follow \"Unreadable unpublished checkpoint\" in docs/reference/cli.md";

        let damaged = site();
        let staged = damaged.staged();
        fs::write(&staged.pending, b"no record\n").unwrap();
        let pending = canonical(&staged.pending);
        let text = format!("unpublished checkpoint {pending} cannot be read as one record; {keep}");
        assert_message(&damaged, false, &text);
        fs::write(&staged.committed, b"no record\n").unwrap();
        let committed = canonical(&staged.committed);
        assert_message(
            &damaged,
            false,
            &format!("{pending} and {committed} both exist; {keep}"),
        );

        let taken = site();
        fs::write(taken.staged().pending, b"").unwrap();
        let mut target = taken.staged().set_aside_prefix.into_os_string();
        target.push("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        fs::write(&target, b"other").unwrap();
        let target = canonical(Path::new(&target));
        assert_message(&taken, false, &format!("{target} already holds other bytes than the record to be set aside; nothing was changed; move that file aside, keeping it, and run the repair again"));

        let restored = site();
        let ledger = canonical(&restored.ledger);
        let older = fs::read(&restored.ledger).unwrap();
        permit(&mut restored.strict());
        restored.unpublish_last(true);
        fs::write(&restored.ledger, &older).unwrap();
        assert_message(&restored, true, &format!("ledger {ledger} does not hold a write that its unpublished checkpoint records as committed; it may have been restored from an older copy; nothing was changed"));
        let staged = restored.staged();
        fs::rename(staged.committed, staged.pending).unwrap();
        let line = if name.ends_with('\n') {
            "nl=$(printf '\\012_'); "
        } else {
            ""
        };
        assert_message(&restored, false, &format!("ledger {ledger} does not hold the write of its unpublished checkpoint; either the write never committed or the ledger was restored from an older copy; nothing was changed; only after establishing that it was not restored, run: {line}handfest repair-checkpoint --ledger {ledger} --set-aside-unconfirmed"));

        let altered = site();
        let ledger = canonical(&altered.ledger);
        let older = fs::read(&altered.ledger).unwrap();
        permit(&mut altered.plain());
        permit(&mut altered.witnessed(WitnessPolicy::BatchEvery {
            every_n_receipts: 2,
            sync_revocations: true,
        }));
        altered.unpublish_last(false);
        fs::write(&altered.ledger, &older).unwrap();
        assert_message(&altered, true, &format!("ledger {ledger} lacks more than the write of its unpublished checkpoint; it was restored from an older copy or altered; nothing was changed"));
    }
}

#[test]
fn audit_names_every_staged_state() {
    let site = Site::with_permit();
    let staged = site.staged();
    let line = site.log_lines().remove(0);
    let states: [(&[u8], &str, Value); 3] = [
        (&line, "pending", json!(true)),
        (&line[..9], "partial", Value::Null),
        (b"no record\n", "unreadable", Value::Null),
    ];
    let require = |state: &str, in_ledger: &Value| {
        let expected = json!({"staged": state, "in_ledger": in_ledger});
        let report = success(&audit(&site, false));
        assert_eq!(report["unpublished_checkpoint"], expected);
        let witnessed = audit(&site, true);
        assert_eq!(witnessed.status.code(), Some(1));
        let report: Value = serde_json::from_slice(&witnessed.stderr).unwrap();
        assert_eq!(report["unpublished_checkpoint"], expected);
    };
    for (bytes, state, in_ledger) in &states {
        fs::write(&staged.pending, bytes).unwrap();
        require(state, in_ledger);
    }
    fs::write(&staged.committed, &line).unwrap();
    require("both", &Value::Null);
}

#[cfg(feature = "witness-ots")]
#[test]
fn witnessed_check_and_revoke_name_a_lost_record() {
    for folder in ["folder", "a\nfolder"] {
        let mut site = Site::with_permit();
        let inner = site.dir.path().join(folder);
        fs::create_dir(&inner).unwrap();
        site.ledger = inner.join("ledger.sqlite");
        site.log = default_checkpoint_sidecar_path(&site.ledger);
        permit(&mut site.strict());
        revoke(&mut site.strict(), "first");
        let line = site.drop_last_line();
        let names = fs::read_dir(&inner).unwrap();
        let copy = names
            .map(|entry| entry.unwrap().path())
            .find(|path| fs::read(path).unwrap() == line)
            .expect("a retained copy");
        let word = shell_word(&fs::canonicalize(&copy).unwrap());
        let expected = format!("error: checkpoint copy {word} fails its check (not_in_log): a saved checkpoint record must be in its log; witnessed writes and witnessed audit are refused; keep every file and follow \"Lost saved checkpoint record\" in docs/reference/cli.md\n");
        let before = fs::read(&site.ledger).unwrap();
        for command in &witnessed_commands(&site) {
            let args: Vec<_> = command.iter().map(OsString::as_os_str).collect();
            let output = handfest(&args);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert_eq!(text(&output.stderr), expected);
        }
        assert_eq!(fs::read(&site.ledger).unwrap(), before);
    }
}

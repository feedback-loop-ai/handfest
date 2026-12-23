//! Local migration walkthrough: review, issue and release of a chain under a pinned domain
//! profile (HF-201).
//!
//! Every trial calls the example's own module with the Cargo-built CLI behind a wrapper owned by
//! the test. The wrapper records each call and can change what the walkthrough gets back.
#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use handfest_anchors::{sign_mandate_with, verify_chain, Ed25519Keypair, SignedMandate};
use handfest_core::ast::{format_rfc3339_utc, parse_rfc3339_utc, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::profile::ProfileDigest;
use serde_json::{json, Value};
use walkthrough::{Outcome, Refusal};

#[path = "../../examples/domain_profile_migration/walkthrough.rs"]
mod walkthrough;

mod capture;
mod release;
mod review;

/// Local vocabulary of the trials. The definition is the issuer's, not one of the two examples.
const DEFINITION: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "review.local.v1",
  "actions": {
    "review.write": {"meaning": "Merge one reviewed change", "resource_kinds": ["repository", "archive"]},
    "review.read": {"meaning": "Read one reviewed change", "resource_kinds": ["repository"]},
    "other.read": {"meaning": "Unrelated reading", "resource_kinds": ["repository", "archive"]}
  },
  "resources": {
    "repository": {"meaning": "One hosted repository", "id_scope": "feedback-loop-ai/*"},
    "archive": {"meaning": "One archived repository", "id_scope": "sample,*"}
  },
  "facts": {
    "billing.total": {"meaning": "Measured item total", "type": "decimal", "unit": "USD", "producers": ["billing.primary", "billing.audit"]},
    "change.region": {"meaning": "Region of the change", "type": "str", "unit": null, "producers": ["review.host"]}
  }
}"#;

const START: &str = "2026-11-26T10:00:00Z";
const END: &str = "2026-11-26T20:00:00Z";
const BIDI: char = '\u{202E}';

fn ts(value: &str) -> i64 {
    parse_rfc3339_utc(value).unwrap()
}

/// Disposable principal by number. Its key file is `key-<number>.json`.
fn actor(index: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([index + 1; 32])
}

fn pin(definition: &str) -> String {
    let digest = ProfileDigest::sha256(definition.as_bytes());
    format!("review.local.v1 {digest}")
}

/// Source and target coordinates with the issuer's meaning.
type Entry = ([usize; 4], String);

/// What one hop grants, before and after migration.
#[derive(Clone)]
struct Hop {
    from: u8,
    to: u8,
    kind: &'static str,
    budget: usize,
    anchor: String,
    start: i64,
    end: i64,
    source: String,
    draft: String,
    mapping: Vec<Entry>,
}

/// A chain of `len` narrowing grants. Hop `n` starts a minute later and ends a minute earlier than
/// its parent, and every hop after the root adds the same restrictive predicate.
fn chain(len: usize) -> Vec<Hop> {
    let hop = |n: usize| {
        let calls = len + 2 - n;
        let extra = |field: &str| match n {
            0 => String::new(),
            _ => format!("\n  AND {field} == \"eu\""),
        };
        let number = u8::try_from(n).unwrap();
        let minutes = 60 * i64::try_from(n).unwrap();
        let mut meanings = vec!["same depth", "merge a change", "same repositories"];
        meanings.push("Carry the approved item limit");
        if n > 0 {
            meanings.push("only European changes");
        }
        meanings.push("same number of calls");
        Hop {
            from: number,
            to: number + 1,
            kind: if n == 0 { "human" } else { "agent" },
            budget: len - 1 - n,
            anchor: format!("anchor-{n}"),
            start: ts(START) + minutes,
            end: ts(END) - minutes,
            source: format!(
                "ALLOW git.pr.merge\nON repo \"feedback-loop-ai/*\"\nWHERE amount.usd <= 100.0{}\nLIMIT {calls} calls\n",
                extra("region")
            ),
            draft: format!(
                "ALLOW review.write\nON repository \"feedback-loop-ai/*\"\nWHERE billing.total <= 100.0{}\nLIMIT {calls} calls\n",
                extra("change.region")
            ),
            mapping: straight(&meanings),
        }
    };
    (0..len).map(hop).collect()
}

/// Maps every occurrence to the one at its own position.
fn straight(meanings: &[&str]) -> Vec<Entry> {
    let entries = meanings.iter().enumerate();
    entries
        .map(|(i, meaning)| ([i, 0, i, 0], meaning.to_string()))
        .collect()
}

/// Canonical words of every hop, with each PARENT taken from the hop before.
fn words(hops: &[Hop], profile: Option<&str>, terms: impl Fn(&Hop) -> &str) -> Vec<String> {
    let mut parent = String::new();
    let mut out = Vec::new();
    for hop in hops {
        let profile = profile.map_or(String::new(), |pin| format!("PROFILE {pin}\n"));
        let unit = if hop.budget == 1 { "hop" } else { "hops" };
        let (issuer, holder) = (actor(hop.from).key_id(), actor(hop.to).key_id());
        let text = format!(
            "HANDFEST v1\n{profile}{parent}FROM {} \"P{}\" (key: {issuer})\nTO agent \"P{}\" (key: {holder})\nDELEGATION max {} {unit}\n{}",
            hop.kind, hop.from, hop.to, hop.budget, terms(hop)
        );
        parent = format!("PARENT {}\n", id(&text));
        out.push(text);
    }
    out
}

fn id(words: &str) -> MandateId {
    parse_mandate(words).unwrap().mandate_id()
}

fn sign(hop: &Hop, words: &str) -> SignedMandate {
    sign_mandate_with(&actor(hop.from), words, &hop.anchor, hop.start, hop.end).unwrap()
}

fn records(mapping: &[Entry]) -> Value {
    let entries = mapping
        .iter()
        .map(|([source, member, target, to], meaning)| {
            json!({
                "source_occurrence": source, "source_member": member,
                "target_occurrence": target, "target_member": to, "meaning": meaning
            })
        });
    entries.collect()
}

/// One accepted migration in private directories, ready to be changed by a trial.
struct Bench {
    dir: tempfile::TempDir,
    hops: Vec<Hop>,
    sources: Vec<String>,
    drafts: Vec<String>,
    plan: Value,
    approved: Value,
    /// Shell run by the wrapper before and after the real command.
    before: String,
    after: String,
    /// Shell that prepares a separate process for the walkthrough itself, or empty for this one.
    process: String,
}

impl Bench {
    fn new(hops: Vec<Hop>) -> Self {
        Self::with(hops, DEFINITION)
    }

    fn with(hops: Vec<Hop>, definition: &str) -> Self {
        let mut bench = Self {
            dir: tempfile::TempDir::new().unwrap(),
            sources: words(&hops, None, |hop| &hop.source),
            drafts: words(&hops, Some(&pin(definition)), |hop| &hop.draft),
            hops,
            plan: Value::Null,
            approved: Value::Null,
            before: String::new(),
            after: String::new(),
            process: String::new(),
        };
        for name in ["temp", "private", "log", "side"] {
            fs::create_dir(bench.path(name)).unwrap();
            chmod(&bench.path(name), 0o700);
        }
        fs::write(bench.path("definition.json"), definition).unwrap();
        for (n, hop) in bench.hops.iter().enumerate() {
            // Every hop uses the same base names, so none of them can name an output.
            fs::create_dir(bench.path(&format!("in-{n}"))).unwrap();
            let key = serde_json::to_string(&actor(hop.from).to_key_file()).unwrap();
            fs::write(bench.key_path(n), key).unwrap();
        }
        bench.write_inputs();
        bench.record(definition);
        bench
    }

    /// Signs and writes every source, and writes every draft.
    fn write_inputs(&self) {
        for (n, hop) in self.hops.iter().enumerate() {
            self.put_source(n, &sign(hop, &self.sources[n]));
            fs::write(self.draft_path(n), &self.drafts[n]).unwrap();
        }
    }

    /// Fills both records from the fixture's own values.
    fn record(&mut self, definition: &str) {
        let digest = ProfileDigest::sha256(definition.as_bytes()).to_string();
        let operand = format!("review.local.v1@{digest}={}", self.text("definition.json"));
        let (mut plans, mut approvals) = (Vec::new(), Vec::new());
        for (n, hop) in self.hops.iter().enumerate() {
            let (start, end) = (format_rfc3339_utc(hop.start), format_rfc3339_utc(hop.end));
            plans.push(json!({
                "source": self.source_path(n), "draft": self.draft_path(n),
                "key": self.key_path(n), "anchor_id": hop.anchor,
                "valid_from": start, "valid_until": end, "proposed_mapping": records(&hop.mapping)
            }));
            let parent = n.checked_sub(1).map(|n| id(&self.drafts[n]).to_string());
            approvals.push(json!({
                "source_words": self.sources[n], "source_id": id(&self.sources[n]).to_string(),
                "draft_words": self.drafts[n], "draft_id": id(&self.drafts[n]).to_string(),
                "parent": parent, "signer": actor(hop.from).key_id().to_string(),
                "actor_kind": hop.kind, "assurance": "local_key", "anchor_id": hop.anchor,
                "valid_from": start, "valid_until": end, "approved_mapping": records(&hop.mapping)
            }));
        }
        self.plan = json!({ "profile": operand, "hops": plans });
        self.approved = json!({
            "profile": { "id": "review.local.v1", "digest": digest }, "hops": approvals
        });
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn text(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().to_string()
    }

    fn source_path(&self, hop: usize) -> PathBuf {
        self.path(&format!("in-{hop}/source.json"))
    }

    fn draft_path(&self, hop: usize) -> PathBuf {
        self.path(&format!("in-{hop}/draft.handfest"))
    }

    /// Key file of a hop's issuer. A recurring issuer has one file for all its hops.
    fn key_path(&self, hop: usize) -> PathBuf {
        self.path(&format!("key-{}.json", self.hops[hop].from))
    }

    fn out(&self) -> PathBuf {
        self.path("private/released")
    }

    fn put_source(&self, hop: usize, signed: &SignedMandate) {
        fs::write(
            self.source_path(hop),
            serde_json::to_string(signed).unwrap(),
        )
        .unwrap();
    }

    /// Replaces the draft of one hop without telling the issuer's record.
    fn redraft(&mut self, hop: usize, words: &str) {
        self.drafts[hop] = words.to_string();
        fs::write(self.draft_path(hop), words).unwrap();
    }

    /// ID that the present draft of one hop names as its parent.
    fn draft_parent(&self, hop: usize) -> String {
        let draft = parse_mandate(&self.drafts[hop]).unwrap();
        draft.parent().unwrap().to_string()
    }

    /// Approves the present draft of one hop.
    fn approve_draft(&mut self, hop: usize) {
        self.approved["hops"][hop]["draft_words"] = json!(self.drafts[hop]);
        self.approved["hops"][hop]["draft_id"] = json!(id(&self.drafts[hop]).to_string());
    }

    /// Signs, writes and records the present sources and drafts.
    fn renew(&mut self) {
        self.write_inputs();
        self.record(DEFINITION);
    }

    /// Typed cause of a refused issue, which the public line does not tell.
    fn cause(&self) -> Refusal {
        self.write_records();
        let handfest = self.write_wrapper();
        let (plan, reviewed) = (self.path("working.json"), self.path("approved.json"));
        let paths = [&*handfest, &plan, &reviewed, &self.out()];
        walkthrough::issue(paths, &self.path("temp")).unwrap_err()
    }

    /// Forgets the recorded calls and writes the wrapper from a child process. A test thread that forks while this process has
    /// the script open for writing would make it briefly impossible to execute.
    fn write_wrapper(&self) -> PathBuf {
        for name in names(&self.path("log")) {
            fs::remove_file(self.path("log").join(name)).unwrap();
        }
        let path = self.path("handfest");
        let script = WRAPPER
            .replace("@ROOT@", self.dir.path().to_str().unwrap())
            .replace("@REAL@", env!("CARGO_BIN_EXE_handfest"))
            .replace("@BEFORE@", &self.before)
            .replace("@AFTER@", &self.after);
        let mut child = Command::new("sh")
            .args(["-c", "umask 077; cat > \"$0\" && chmod 700 \"$0\""])
            .arg(&path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(script.as_bytes()).unwrap();
        drop(input);
        assert!(child.wait().unwrap().success());
        path
    }

    fn write_records(&self) {
        fs::write(self.path("working.json"), self.plan.to_string()).unwrap();
        fs::write(self.path("approved.json"), self.approved.to_string()).unwrap();
    }

    fn review(&self) -> Outcome {
        self.write_records();
        self.review_records(&self.path("temp"))
    }

    /// Reviews with whatever the working record file holds now.
    fn review_records(&self, temp: &Path) -> Outcome {
        self.call(&["review"], temp)
    }

    fn issue(&self) -> Outcome {
        self.write_records();
        self.issue_records(&self.out(), &self.path("temp"))
    }

    /// Issues with whatever the two record files hold now.
    fn issue_records(&self, out: &Path, temp: &Path) -> Outcome {
        let (reviewed, out) = (self.text("approved.json"), out.to_str().unwrap());
        self.call(&["issue", "--reviewed", &reviewed, "--out", out], temp)
    }

    fn call(&self, args: &[&str], temp: &Path) -> Outcome {
        let handfest = self.write_wrapper();
        let plan = self.text("working.json");
        let mut line = vec!["domain_profile_migration"];
        line.extend(args);
        line.extend(["--handfest", handfest.to_str().unwrap(), "--plan", &plan]);
        if self.process.is_empty() {
            return walkthrough::run(line, temp);
        }
        self.outcome(
            Command::new("sh")
                .args(["-c", &format!("{}\nexec \"$0\" \"$@\"", self.process)])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "walkthrough_in_its_own_process"])
                .env("HF201_LINE", json!(line).to_string()),
            temp,
        )
    }

    /// Runs a process that has to end in `walkthrough_in_its_own_process`.
    fn outcome(&self, command: &mut Command, temp: &Path) -> Outcome {
        let result = self.path("side/outcome");
        let status = command
            .env("HF201_TEMP", temp)
            .env("HF201_OUTCOME", &result)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let record = fs::read(&result).expect("the walkthrough was called");
        fs::remove_file(result).unwrap();
        let (status, stdout, stderr) = serde_json::from_slice(&record).unwrap();
        Outcome {
            status,
            stdout,
            stderr,
        }
    }

    /// Runs a shell block of the guide in the directory of the records.
    fn guided(&self, block: &str) -> Outcome {
        self.write_records();
        let handfest = self.write_wrapper();
        self.outcome(
            Command::new("sh")
                .args(["-euc", &format!("{MIGRATE}{block}")])
                .arg(std::env::current_exe().unwrap())
                .current_dir(self.dir.path())
                .env("migrate", "migrate")
                .env("handfest", handfest)
                .env("private", self.path("private")),
            &self.path("temp"),
        )
    }

    /// Every child call in order, as `<command> <index>`.
    fn trace(&self) -> Vec<String> {
        let trace = fs::read_to_string(self.path("log/trace")).unwrap_or_default();
        trace.lines().map(str::to_string).collect()
    }

    fn count(&self, command: &str) -> usize {
        let calls = self.trace();
        calls
            .iter()
            .filter(|call| call.starts_with(command))
            .count()
    }

    /// Value of `flag` in one recorded call.
    fn arg(&self, call: &str, flag: &str) -> String {
        let args = fs::read_to_string(self.path(&format!("log/{call}.args"))).unwrap();
        let mut args = args.lines().skip_while(|arg| *arg != flag);
        args.nth(1).unwrap().to_string()
    }

    /// Requires that no private item is left and nothing was published.
    #[track_caller]
    fn is_clean(&self) {
        for name in ["temp", "private"] {
            let left = names(&self.path(name));
            assert_eq!(left, Vec::<String>::new(), "left in {name}");
        }
    }

    /// Requires `line` as the whole refusal, with every private item gone.
    #[track_caller]
    fn refused(&self, outcome: &Outcome, line: &str) {
        only(outcome, line);
        self.is_clean();
    }

    #[track_caller]
    fn review_refused(&self, line: &str) {
        self.refused(&self.review(), line);
        assert_eq!(self.trace(), Vec::<String>::new(), "review {line}");
    }

    /// Requires a refusal of issue before any signer is looked up.
    #[track_caller]
    fn issue_refused(&self, line: &str) {
        self.refused(&self.issue(), line);
        assert_eq!(self.trace(), Vec::<String>::new(), "issue {line}");
    }

    #[track_caller]
    fn both_refused(&self, line: &str) {
        self.review_refused(line);
        self.issue_refused(line);
    }

    /// Requires a complete review and then a complete release, which is removed again.
    #[track_caller]
    fn accepted(&self) -> String {
        let review = self.review();
        assert_eq!((review.status, review.stderr.as_str()), (0, ""), "review");
        assert_eq!(self.trace(), ["profile-preflight 0"]);
        self.is_clean();
        self.issued();
        review.stdout
    }

    #[track_caller]
    fn issued(&self) {
        let outcome = self.issue();
        self.released(&outcome);
        fs::remove_dir_all(self.out()).unwrap();
    }

    /// Requires the complete approved chain under its exact names and nothing else.
    #[track_caller]
    fn released(&self, outcome: &Outcome) {
        let len = self.drafts.len();
        let mut stdout = String::new();
        for (n, draft) in self.drafts.iter().enumerate() {
            let _ = writeln!(stdout, "hop-{n}.json {}", id(draft));
        }
        let expected = Outcome {
            status: 0,
            stdout,
            stderr: String::new(),
        };
        assert_eq!(outcome, &expected);
        let mut calls: Vec<_> = (0..len).map(|n| format!("keyid {n}")).collect();
        calls.push("profile-preflight 0".into());
        calls.extend((0..len).map(|n| format!("sign {n}")));
        assert_eq!(self.trace(), calls);

        assert_eq!(names(&self.path("temp")), Vec::<String>::new());
        assert_eq!(names(&self.path("private")), ["released"]);
        let mut files: Vec<_> = (0..len).map(|n| format!("hop-{n}.json")).collect();
        files.sort();
        assert_eq!(names(&self.out()), files);
        for (n, hop) in self.hops.iter().enumerate() {
            let bytes = fs::read(self.out().join(format!("hop-{n}.json"))).unwrap();
            let signed: SignedMandate = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(signed, sign(hop, &self.drafts[n]), "released hop {n}");
            let grant = verify_chain(&[signed]).unwrap().remove(0);
            assert!(!grant.has_evidence_attachment(), "evidence at hop {n}");
        }
    }
}

/// Body of the separate process that a bench starts. It does nothing in an ordinary run.
#[test]
fn walkthrough_in_its_own_process() {
    let Ok(line) = std::env::var("HF201_LINE") else {
        return;
    };
    let line: Vec<String> = serde_json::from_str(&line).unwrap();
    let path = |name| PathBuf::from(std::env::var_os(name).unwrap());
    let outcome = walkthrough::run(line, &path("HF201_TEMP"));
    let record = json!([outcome.status, outcome.stdout, outcome.stderr]);
    fs::write(path("HF201_OUTCOME"), record.to_string()).unwrap();
}

/// Requires exactly `line` on stderr, nothing on stdout and status 1.
#[track_caller]
fn only(outcome: &Outcome, line: &str) {
    let expected = Outcome {
        status: 1,
        stdout: String::new(),
        stderr: format!("{line}\n"),
    };
    assert_eq!(outcome, &expected);
}

fn names(dir: &Path) -> Vec<String> {
    let entries = fs::read_dir(dir).unwrap();
    let mut names: Vec<_> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Replaces one member that `record` already has.
#[track_caller]
fn put(record: &mut Value, pointer: &str, value: impl Into<Value>) {
    *record.pointer_mut(pointer).expect(pointer) = value.into();
}

/// Text with exactly one occurrence of `from` replaced.
#[track_caller]
fn edit(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "one occurrence of {from}");
    text.replacen(from, to, 1)
}

/// Hook text that runs only at one recorded call.
fn at(call: &str, action: &str) -> String {
    format!("if [ \"$call\" = '{call}' ]; then\n{action}\nfi\n")
}

/// Stands in for the example's executable, which Cargo does not build for a single test target.
const MIGRATE: &str = r#"migrate() {
    line=$(printf ',"%s"' domain_profile_migration "$@")
    HF201_LINE="[${line#,}]" "$0" --exact walkthrough_in_its_own_process
}
"#;

/// Runs the real command between two hooks. A hook sees `$call`, the operand paths `$key`, `$out`
/// and `$stage`, and may change the recorded `$log.out`, `$log.err` and `$status`.
const WRAPPER: &str = r#"#!/bin/sh
root='@ROOT@'
n=$(grep -c "^$1 " "$root/log/trace" 2>/dev/null)
call="$1 ${n:-0}"
echo "$call" >> "$root/log/trace"
log="$root/log/$call"
printf '%s\n' "$@" > "$log.args"
key= out= last=
for arg; do
    case "$last" in --key) key=$arg ;; --out) out=$arg ;; esac
    last=$arg
done
stage=${out%/*}
real='@REAL@'
@BEFORE@
"$real" "$@" > "$log.out" 2> "$log.err"
status=$?
@AFTER@
cat "$log.out"
cat "$log.err" >&2
exit $status
"#;

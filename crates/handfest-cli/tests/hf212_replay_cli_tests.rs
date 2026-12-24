//! Replay through `handfest replay` (HF-212) of what `handfest check --capture` recorded. Keys,
//! grants and policies are synthetic.
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_anchors::{
    sign_revocation_with, verify_chain, AnchorRegistry, Ed25519Keypair, SignedMandate,
};
use handfest_core::ast::{ActorDecl, Decimal, MandateId, Scalar};
use handfest_core::gate::{
    authorize, authorize_profiled_v2, authorize_v2_with_reason, ActionRequest, ProfiledInputs,
    QuotaSnapshot, RevocationSnapshot, VerifiedFacts,
};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileDigest, ProfileFacts, ProfileRef, ProfileRegistry,
};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::trust::TrustPolicy;
use handfest_core::window::{WindowTally, WindowUsage};
use handfest_core::{ActorKind, Verdict};
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    profiled_record, verify_profiled_mandate_chain, DecisionRecord, FixedClock, GateEngine,
    GrantInputs, ProfiledDecisionSources, RecordedInputs, RecordedTrust, Redactable,
};
use serde_json::{json, Value};
use tempfile::TempDir;

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

/// A root grant and its child, by the disposable keys 1 and 2 to the actor with key 3.
fn grants(profile: &str) -> Vec<SignedMandate> {
    grants_under(profile, "9 calls\n  AND 100.0 USD sum(resource.amount)")
}

/// [`grants`] with these limits in both.
fn grants_under(profile: &str, limits: &str) -> Vec<SignedMandate> {
    let mut link = String::new();
    let mut signed = Vec::new();
    for seed in [1, 2] {
        let text = format!(
            "HANDFEST v1\n{profile}{link}FROM org \"A\" (key: {})\nTO org \"B\" (key: {})\nDELEGATION max {} hops\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT {limits}\n",
            key(seed).key_id(),
            key(seed + 1).key_id(),
            5 - seed,
        );
        link = format!("PARENT {}\n", MandateId::sha256(text.as_bytes()));
        let grant = key(seed).sign_mandate(&text, "local-ed25519", 1_000, 9_000);
        signed.push(grant.unwrap());
    }
    signed
}

/// A policy under which key `owner` owns every account, for each tenant or as a single one.
fn policy(owner: u8, tenants: &[&str]) -> String {
    let rule = |tenant: String| {
        format!(
            r#"{{{tenant}"resource_kind":"account","resource_pattern":"*","actions":["pay.transfer"],"owners":["{}"],"require":[]}}"#,
            key(owner).key_id()
        )
    };
    let rules: Vec<_> = tenants
        .iter()
        .map(|name| rule(format!(r#""tenant":"{name}","#)))
        .collect();
    let (tenancy, rules) = if rules.is_empty() {
        ("single", rule(String::new()))
    } else {
        ("multi", rules.join(","))
    };
    format!(r#"{{"schema":"handfest.trust-policy/v1","tenancy":"{tenancy}","rules":[{rules}]}}"#)
}

fn identity(policy: &str) -> String {
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    policy.id().to_string()
}

fn run_handfest(args: &[String]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.args(args).output().unwrap()
}

/// A ledger with the records of its decisions.
struct Site {
    dir: TempDir,
    ledger: PathBuf,
    records: PathBuf,
}

impl Site {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let records = dir.path().join("records");
        fs::create_dir(&records).unwrap();
        fs::set_permissions(&records, fs::Permissions::from_mode(0o700)).unwrap();
        let site = Self {
            ledger: dir.path().join("ledger.sqlite"),
            records,
            dir,
        };
        site.write_grants("");
        site
    }

    fn write_grants(&self, profile: &str) {
        self.write_chain(&grants(profile));
    }

    fn write_chain(&self, grants: &[SignedMandate]) {
        for (hop, grant) in grants.iter().enumerate() {
            let text = serde_json::to_string(grant).unwrap();
            self.write(&format!("grant-{hop}.json"), text);
        }
    }

    fn write(&self, name: &str, text: impl AsRef<[u8]>) -> String {
        let path = self.dir.path().join(name);
        fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    }

    /// One captured decision. Returns its receipt hash.
    fn check(&self, amount: &str, options: &[&str]) -> String {
        self.decide("ops-main", amount, options)
    }

    fn decide(&self, resource: &str, amount: &str, options: &[&str]) -> String {
        let path = |name: &str| self.dir.path().join(name).display().to_string();
        let mut args = vec![
            "check".into(),
            format!("--ledger={}", self.ledger.display()),
            format!("--capture={}", self.records.display()),
            format!("--chain={}", path("grant-0.json")),
            format!("--chain={}", path("grant-1.json")),
            format!("--actor-key={}", key(3).key_id()),
            "--action=pay.transfer".into(),
            "--resource-kind=account".into(),
            format!("--resource-id={resource}"),
            format!(r#"--facts={{"resource.amount":{amount}}}"#),
        ];
        if !options.iter().any(|option| option.starts_with("--now=")) {
            args.push("--now=1970-01-01T01:23:20Z".into());
        }
        args.extend(options.iter().map(ToString::to_string));
        let output = run_handfest(&args);
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        let decision: Value = serde_json::from_slice(&output.stdout).unwrap();
        decision["receipt_hash"].as_str().unwrap().to_string()
    }

    fn output(&self, options: &[&str]) -> Output {
        let mut args = vec![
            "replay".into(),
            format!("--ledger={}", self.ledger.display()),
            format!("--records={}", self.records.display()),
        ];
        args.extend(options.iter().map(ToString::to_string));
        run_handfest(&args)
    }

    /// The exit status and the report of one replay, which must agree with each other.
    fn replay(&self, options: &[&str]) -> (i32, Value) {
        let output = self.output(options);
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let status = output.status.code().unwrap();
        let expected = match report["result"].as_str().unwrap() {
            "reproduced" => 0,
            "mismatch" => 10,
            "incomplete" => 11,
            "insufficient_commitments" => 12,
            "unsupported_version" => 13,
            "unreadable" => 14,
            other => panic!("unknown result {other}"),
        };
        assert_eq!(status, expected, "{report}");
        let entries = report["entries"].as_array().unwrap();
        let all = entries.iter().all(|entry| entry["result"] == "reproduced");
        assert_eq!(status == 0, all && !entries.is_empty(), "{report}");
        (status, report)
    }

    /// The causes of all entries, or that of the run.
    fn causes(&self, options: &[&str]) -> Vec<String> {
        let (_, report) = self.replay(options);
        let entries = report["entries"].as_array().unwrap();
        if let Some(cause) = report.get("cause") {
            assert_eq!(entries.len(), 0);
            return vec![cause.as_str().unwrap().to_string()];
        }
        let cause = |entry: &Value| entry["cause"].as_str().unwrap().to_string();
        entries.iter().map(cause).collect()
    }

    fn record_path(&self, receipt_hash: &str) -> PathBuf {
        let hex = receipt_hash.strip_prefix("sha256:").unwrap();
        self.records.join(format!("{hex}.json"))
    }

    /// Changes one record in place.
    fn change(&self, receipt_hash: &str, change: impl FnOnce(&mut DecisionRecord)) {
        let path = self.record_path(receipt_hash);
        let mut record = DecisionRecord::decode(&fs::read(&path).unwrap()).unwrap();
        change(&mut record);
        fs::write(path, record.encode().unwrap()).unwrap();
    }

    /// Runs `script` over the ledger, as an editor with write access to the file could.
    fn edit(&self, script: &str) {
        let program = format!(
            "import sqlite3, sys\nc = sqlite3.connect(sys.argv[1])\n{script}\nc.commit()\nc.close()"
        );
        let mut command = Command::new("python3");
        command.args(["-I", "-c", &program]).arg(&self.ledger);
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    /// Every file with its content.
    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        for dir in [self.dir.path(), &self.records] {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() {
                    files.insert(path.clone(), fs::read(path).unwrap());
                }
            }
        }
        files
    }
}

fn grant_of(record: &mut DecisionRecord) -> &mut GrantInputs {
    match &mut record.inputs {
        RecordedInputs::Grant(grant) => grant,
        RecordedInputs::Profiled(_) => panic!("the record is a grant record"),
    }
}

fn under(policy: &str, tenant: Option<&str>) -> RecordedTrust {
    RecordedTrust::Policy {
        policy: Redactable::Value(policy.to_string()),
        tenant: tenant.map(str::to_string),
    }
}

/// The signed revocation of the root grant from 4000, as a file.
fn revocation_file(site: &Site) -> String {
    let issuer = key(1);
    let by = ActorDecl::new(ActorKind::Org, "A", issuer.key_id(), BTreeMap::new()).unwrap();
    let root = MandateId::sha256(grants("")[0].canonical_words.as_bytes());
    let words = RevocationAst::new(by, RevocationTarget::Mandate(root), 4_000, None).unwrap();
    let words = render_canonical_revocation(&words);
    let signed = sign_revocation_with(&issuer, &words, "local-ed25519", 1_500, 9_000).unwrap();
    site.write("revocation.json", serde_json::to_string(&signed).unwrap())
}

#[test]
fn hf212_a_recorded_history_replays_as_reproduced() {
    let site = Site::new();
    let single = policy(1, &[]);
    let multi = policy(1, &["acme"]);
    let foreign = policy(9, &[]);
    let paths = [
        ("single", &single),
        ("multi", &multi),
        ("foreign", &foreign),
    ]
    .map(|(name, text)| site.write(name, text));
    let trust = paths
        .each_ref()
        .map(|path| format!("--trust-policy={path}"));
    let supplied = format!("--revocation={}", revocation_file(&site));
    let mut hashes = vec![
        site.check("2.50", &["--unpinned"]),
        site.check("0.125", &[&trust[0]]),
        site.check("1", &[&trust[1], "--tenant=acme"]),
        site.check("1.0", &[&trust[2]]),
        site.check("1.0", &["--unpinned", &supplied]),
    ];
    // The ordinary evaluator refuses a profiled chain.
    let digest = MandateId::sha256(b"definition");
    site.write_grants(&format!("PROFILE ops.v1 {digest}\n"));
    hashes.push(site.check("1.0", &["--unpinned"]));

    let accept = paths.map(|path| format!("--accept-trust-policy={path}"));
    let mut accepted = vec!["--tenant=acme", "--accept-unpinned"];
    accepted.extend(accept.iter().map(String::as_str));
    let before = site.files();
    let (status, report) = site.replay(&accepted);
    assert_eq!(site.files(), before, "replay changes no file");
    let policies = [
        None,
        Some(&single),
        Some(&multi),
        Some(&foreign),
        None,
        None,
    ];
    let entries: Vec<Value> = (1..)
        .zip(hashes.iter().zip(policies))
        .map(|(position, (hash, policy))| {
            let trust = policy.map_or("unpinned".to_string(), |policy| identity(policy));
            let mut entry = json!({
                "position": position, "receipt_hash": hash, "result": "reproduced",
                "cause": "reproduced", "trust": trust,
            });
            if policy == Some(&multi) {
                entry["tenant"] = json!("acme");
            }
            entry
        })
        .collect();
    let checks = json!({
        "order": "verified", "charges": "verified", "totals": "verified",
        "checkpoint": "not_checked",
    });
    let expected = json!({
        "result": "reproduced", "scope": "ledger", "checks": checks, "entries": entries,
        "carried_unreconstructed_sums": 0, "other_files": 0,
    });
    assert_eq!((status, &report), (0, &expected));

    // One decision replays beside others that cannot.
    fs::remove_file(site.record_path(&hashes[0])).unwrap();
    let (status, report) = site.replay(&accepted);
    assert_eq!((status, &report["result"]), (11, &json!("incomplete")));
    assert_eq!(report["checks"]["order"], "verified");
    assert_eq!(report["checks"]["charges"], "not_verified");
    assert_eq!(report["checks"]["totals"], "not_verified");
    let mut without_first = ["reproduced"; 6];
    without_first[0] = "no_record";
    assert_eq!(site.causes(&accepted), without_first);
    let receipt = format!("--receipt={}", hashes[3]);
    accepted.push(&receipt);
    let (status, report) = site.replay(&accepted);
    assert_eq!((status, &report["scope"]), (0, &json!("entry")));
    assert_eq!(report["checks"], checks);
    assert_eq!(report["entries"], json!([entries[3]]));
}

type Change<'a> = &'a dyn Fn(&mut DecisionRecord);

#[test]
fn hf212_each_changed_input_is_a_mismatch_with_its_cause() {
    let site = Site::new();
    site.check("2.5", &["--unpinned"]);
    let hash = site.check("1.5", &["--unpinned"]);
    let original = fs::read(site.record_path(&hash)).unwrap();
    let root = MandateId::sha256(grants("")[0].canonical_words.as_bytes());
    let sum = ("USD".to_string(), "resource.amount".to_string());
    let cases: [(&str, Change<'_>); 9] = [
        ("name_differs", &|r| r.receipt_hash = root),
        ("signature_invalid", &|r| {
            let mut signed = r.chain[0].value().unwrap().clone();
            signed.signature_hex = "ab".repeat(64);
            r.chain[0] = Redactable::Value(signed);
        }),
        ("trust_not_accepted", &|r| {
            grant_of(r).trust = under(&policy(1, &[]), None)
        }),
        ("predecessor_differs", &|r| r.previous_receipt_hash = None),
        ("prior_usage_differs", &|r| r.usage.set_calls(root, 2)),
        ("prior_usage_differs", &|r| {
            let row = r.usage.per_mandate.get_mut(&root).unwrap();
            row.sums.remove(&sum).unwrap();
        }),
        ("receipt_differs", &|r| {
            r.request.resource_id = "ops-2".into()
        }),
        ("receipt_differs", &|r| r.decided_at += 1),
        ("receipt_differs", &|r| {
            let amount = Scalar::Decimal(Decimal::parse("1.51").unwrap());
            let facts = &mut grant_of(r).facts;
            facts.insert("resource.amount".into(), Redactable::Value(amount));
        }),
    ];
    for (cause, change) in cases {
        site.change(&hash, change);
        let expected = ["reproduced", cause];
        assert_eq!(site.causes(&["--accept-unpinned"]), expected);
        fs::write(site.record_path(&hash), &original).unwrap();
    }
    assert_eq!(site.replay(&["--accept-unpinned"]).0, 0);
}

#[test]
fn hf212_a_moved_trust_choice_shows_in_the_report() {
    let site = Site::new();
    let (first, second) = (policy(1, &[]), policy(1, &["acme", "globex"]));
    let (refusing, other) = (policy(9, &["acme", "globex"]), policy(8, &[]));
    let files = [
        ("a", &first),
        ("b", &second),
        ("c", &refusing),
        ("d", &other),
    ]
    .map(|(name, text)| format!("--accept-trust-policy={}", site.write(name, text)));
    let mut accepted = vec!["--tenant=acme", "--tenant=globex"];
    accepted.extend(files.iter().map(String::as_str));
    let at = |name: &str| format!("--trust-policy={}", site.dir.path().join(name).display());
    let permit = site.check("1.0", &[&at("a")]);
    let refusal = site.check("1.0", &[&at("c"), "--tenant=acme"]);
    assert_eq!(site.replay(&accepted).0, 0);
    let move_to = |hash: &str, policy: &str, tenant: Option<&str>| {
        site.change(hash, |record| {
            grant_of(record).trust = under(policy, tenant)
        });
        let (_, report) = site.replay(&accepted);
        report["entries"][usize::from(hash == refusal)].clone()
    };

    // Every choice that admits the permit gives the same receipt, and the report names it.
    for tenant in ["acme", "globex"] {
        let entry = move_to(&permit, &second, Some(tenant));
        let shown = (&entry["cause"], &entry["trust"], &entry["tenant"]);
        let expected = (
            &json!("reproduced"),
            &json!(identity(&second)),
            &json!(tenant),
        );
        assert_eq!(shown, expected);
    }
    let entry = move_to(&permit, &first, None);
    assert_eq!(entry["trust"], identity(&first));
    assert_eq!(entry.get("tenant"), None);

    for (policy, tenant, cause) in [
        (&first, None, "receipt_differs"),
        (&second, Some("acme"), "receipt_differs"),
        (&other, None, "reason_differs"),
        (&refusing, Some("globex"), "reason_differs"),
        (&refusing, Some("initech"), "trust_not_accepted"),
        (&refusing, None, "trust_not_accepted"),
        (&refusing, Some("acme"), "reproduced"),
    ] {
        let entry = move_to(&refusal, policy, tenant);
        assert_eq!(entry["cause"], cause, "{tenant:?}");
        assert_eq!(entry.get("trust").is_some(), cause == "reproduced");
    }
}

type Row = (MandateId, Vec<u8>, Option<String>);

/// Changes the receipts of the ledger and seals every entry again, as an editor could.
fn reseal(site: &Site, change: impl FnOnce(&mut Vec<Row>)) {
    let ledger = SqliteLedger::open_read_only(&site.ledger).unwrap();
    let entries = ledger.list_receipts().unwrap();
    drop(ledger);
    let row = |entry: &handfest_ledger::RecordedDecision| {
        let receipt = entry.receipt().as_v2().unwrap();
        let reason = entry.reason().map(str::to_string);
        (receipt.receipt_hash(), receipt.encode(), reason)
    };
    let mut rows: Vec<Row> = entries.iter().map(row).collect();
    change(&mut rows);
    let rows: Vec<_> = rows
        .iter()
        .map(|(hash, frame, reason)| (hash.to_string(), hex::encode(frame), reason))
        .collect();
    let rows = site.write("rows.txt", json!(rows).to_string());
    site.edit(&format!(
        r#"import hashlib, json
raw = lambda text: bytes.fromhex(text.split(":")[1])
rows = json.load(open({rows:?}))
c.execute("DELETE FROM receipts_v2")
link = raw(c.execute("SELECT boundary_hash FROM coverage_boundary").fetchone()[0])
for seq, (receipt, frame, reason) in enumerate(rows, 1):
    text = b"\0" if reason is None else b"\1" + len(reason.encode()).to_bytes(8, "big") + reason.encode()
    link = hashlib.sha256(b"HANDFEST-LEDGER-ENTRY-v1\0" + link + raw(receipt) + text).digest()
    c.execute("INSERT INTO receipts_v2 VALUES (?, ?, ?, ?)", (seq, bytes.fromhex(frame), reason, "sha256:" + link.hex()))
c.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'receipts_v2'", (len(rows),))"#
    ));
}

#[test]
fn hf212_an_edited_ledger_is_a_mismatch() {
    let accepted = ["--accept-unpinned"];
    let site = Site::new();
    let permit = site.check("2.5", &["--unpinned"]);
    let denial = site.decide("other", "2.5", &["--unpinned"]);
    let original = fs::read(&site.ledger).unwrap();
    let restore = || fs::write(&site.ledger, &original).unwrap();
    reseal(&site, |_| {});
    assert_eq!(site.replay(&accepted).0, 0, "resealing changes nothing");

    site.edit(r#"c.execute("UPDATE quota_calls SET calls = calls + 1")"#);
    assert_eq!(site.causes(&accepted), ["ledger_audit_failed"]);
    let (status, report) = site.replay(&accepted);
    assert_eq!((status, &report["entries"]), (10, &json!([])));
    let checks = json!({
        "order": "not_verified", "charges": "not_verified", "totals": "not_verified",
        "checkpoint": "not_checked",
    });
    assert_eq!(report["checks"], checks);
    assert_eq!(report["carried_unreconstructed_sums"], 0);
    restore();

    // A reason that the audit accepts, since the entry was sealed again.
    reseal(&site, |rows| rows[1].2 = Some("another reason".into()));
    assert_eq!(site.causes(&accepted), ["reproduced", "reason_differs"]);
    restore();

    // A last entry that was cut off leaves its record behind.
    reseal(&site, |rows| {
        assert_eq!(rows.pop().unwrap().0.to_string(), denial)
    });
    let left_over = site.replay(&accepted);
    let entry = json!({
        "receipt_hash": denial, "result": "mismatch", "cause": "record_without_entry",
    });
    assert_eq!((left_over.0, &left_over.1["entries"][1]), (10, &entry));
    let named = |hash: &str| site.replay(&["--accept-unpinned", &format!("--receipt={hash}")]);
    assert_eq!(named(&denial).1["entries"], json!([entry]));
    assert_eq!(named(&permit).0, 0);
    let (status, report) = named(&MandateId::sha256(b"no decision").to_string());
    assert_eq!((status, &report["cause"]), (11, &json!("nothing_replayed")));
    restore();

    // Another decision in place of the last one, under a name that its record also states.
    let twin = Site::new();
    twin.check("2.5", &["--unpinned"]);
    let replaced = twin.decide("elsewhere", "2.5", &["--unpinned"]);
    let mut entries = Vec::new();
    reseal(&twin, |rows| entries.clone_from(rows));
    reseal(&site, |rows| *rows = entries);
    let hash = MandateId::parse(&replaced).unwrap();
    site.change(&denial, |record| record.receipt_hash = hash);
    fs::rename(site.record_path(&denial), site.record_path(&replaced)).unwrap();
    assert_eq!(site.causes(&accepted), ["reproduced", "receipt_differs"]);
}

#[test]
fn hf212_a_stored_revocation_that_does_not_authenticate_fails_the_audit() {
    let site = Site::new();
    let root_key = key(1).to_key_file();
    let key_path = site.write("key.json", serde_json::to_string(&root_key).unwrap());
    let grant = site.dir.path().join("grant-0.json");
    let output = run_handfest(&[
        "revoke".into(),
        format!("--mandate={}", grant.display()),
        format!("--key={key_path}"),
        format!("--ledger={}", site.ledger.display()),
        "--effective=1970-01-01T01:06:40Z".into(),
    ]);
    assert!(output.status.success(), "{output:?}");
    site.check("1.0", &["--unpinned"]);
    assert_eq!(site.causes(&["--accept-unpinned"]), ["reproduced"]);
    site.edit(r#"c.execute("UPDATE revocation_log SET signature_hex = ?", ("ab" * 64,))"#);
    assert_eq!(site.causes(&["--accept-unpinned"]), ["ledger_audit_failed"]);
}

type Refusal = (Vec<String>, &'static str, Option<String>);

/// Each trust refusal: the options, the code and the file that is at fault.
fn trust_refusals(site: &Site) -> Vec<Refusal> {
    let accept = |path: &str| format!("--accept-trust-policy={path}");
    let single = site.write("single.json", policy(1, &[]));
    let multi = site.write("multi.json", policy(1, &["acme"]));
    let large = site.write("large.json", vec![b' '; (1 << 20) + 1]);
    let next = policy(1, &[]).replace("policy/v1", "policy/v2");
    let version = site.write("version.json", next);
    let invalid = site.write("invalid.json", r#"{"CANARY":1}"#);
    let absent = site.dir.path().join("absent.json").display().to_string();
    let directory = site.records.display().to_string();
    let tenant = || "--tenant=acme".to_string();
    let bad_tenant = vec![accept(&absent), "--tenant=ac/me".into()];
    // The policies are judged in the order given, before the rule on an unused tenant.
    let two_faults = vec![accept(&multi), accept(&invalid)];
    let late_fault = vec![accept(&single), accept(&invalid), tenant()];
    let unused = vec![accept(&single), tenant()];
    let one = |path: &String, code| (vec![accept(path)], code, Some(path.clone()));
    vec![
        (bad_tenant, "trust_tenant_invalid", None),
        one(&absent, "trust_policy_unreadable"),
        one(&directory, "trust_policy_unreadable"),
        one(&large, "trust_policy_too_large"),
        one(&version, "trust_policy_version"),
        one(&invalid, "trust_policy_invalid"),
        (two_faults, "trust_tenant_required", Some(multi)),
        (late_fault, "trust_policy_invalid", Some(invalid)),
        (unused, "trust_tenant_forbidden", None),
    ]
}

#[test]
fn hf212_trust_files_are_refused_before_the_ledger_is_read() {
    // There is no ledger, which no refusal mentions.
    let site = Site::new();
    for (options, code, path) in trust_refusals(&site) {
        let options: Vec<&str> = options.iter().map(String::as_str).collect();
        let output = site.output(&options);
        assert_eq!(output.status.code(), Some(1), "{options:?}");
        assert_eq!(output.stdout, b"", "{options:?}");
        let mut expected = json!({ "error": "replay_config_failed", "code": code });
        if let Some(path) = path {
            expected["path"] = json!(path);
        }
        let line: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(line, expected, "{options:?}");
    }
}

#[test]
fn hf212_unusable_arguments_are_usage_errors() {
    let site = Site::new();
    let policy = site.write("policy.json", policy(1, &[]));
    let accept = format!("--accept-trust-policy={policy}");
    let bare = format!("--receipt={}", "ab".repeat(32));
    for options in [
        vec![],
        vec!["--tenant=acme"],
        vec!["--accept-unpinned", "--tenant=acme"],
        vec!["--accept-unpinned", "--receipt=latest"],
        vec![&accept, &bare],
    ] {
        let output = site.output(&options);
        assert_eq!(output.status.code(), Some(2), "{options:?}");
        assert_eq!(output.stdout, b"", "{options:?}");
    }
}

#[test]
fn hf212_decisions_of_two_tenants_replay_when_both_are_named() {
    let site = Site::new();
    let path = site.write("policy.json", policy(1, &["acme", "globex"]));
    let trust = format!("--trust-policy={path}");
    site.check("1.0", &[&trust, "--tenant=acme"]);
    site.check("1.0", &[&trust, "--tenant=globex"]);
    let accept = format!("--accept-trust-policy={path}");
    let accept = accept.as_str();
    // A repeated policy or tenant counts once.
    let (acme, globex) = ("--tenant=acme", "--tenant=globex");
    let (status, report) = site.replay(&[accept, accept, acme, globex, acme]);
    assert_eq!(status, 0);
    assert_eq!(report["entries"][0]["tenant"], "acme");
    assert_eq!(report["entries"][1]["tenant"], "globex");
    let one = site.causes(&[accept, acme]);
    assert_eq!(one, ["reproduced", "trust_not_accepted"]);
}

/// Makes the record of `hash` give one cause, without a change to the ledger.
fn spoil(site: &Site, hash: &str, cause: &str) {
    let path = site.record_path(hash);
    let text = || fs::read_to_string(&path).unwrap();
    match cause {
        "receipt_differs" => site.change(hash, |r| r.decided_at += 1),
        "record_unreadable" => fs::write(&path, "{").unwrap(),
        "not_canonical" => fs::write(&path, format!("{}\n", text())).unwrap(),
        "too_large" => {
            let bytes = vec![b' '; handfest_pep::MAX_RECORD_BYTES + 1];
            fs::write(&path, bytes).unwrap();
        }
        "not_a_regular_file" => {
            let moved = site.dir.path().join("moved");
            fs::rename(&path, &moved).unwrap();
            symlink(moved, &path).unwrap();
        }
        "unsupported_version" => {
            let next = text().replace("decision-record/v1", "decision-record/v2");
            fs::write(&path, next).unwrap();
        }
        "redacted_input" => site.change(hash, |r| r.chain[0] = Redactable::Redacted),
        "no_record" => fs::remove_file(&path).unwrap(),
        "reproduced" => {}
        other => panic!("no way to make {other}"),
    }
}

#[test]
fn hf212_the_most_severe_result_of_the_entries_is_that_of_the_run() {
    let results = [
        ("receipt_differs", "mismatch", 10),
        ("record_unreadable", "unreadable", 14),
        ("unsupported_version", "unsupported_version", 13),
        ("redacted_input", "insufficient_commitments", 12),
        ("no_record", "incomplete", 11),
        ("reproduced", "reproduced", 0),
    ];
    let site = Site::new();
    let hashes = [
        site.check("1.0", &["--unpinned"]),
        site.check("2.0", &["--unpinned"]),
    ];
    let originals = hashes
        .each_ref()
        .map(|hash| fs::read(site.record_path(hash)).unwrap());
    for pair in results.windows(2) {
        for order in [[0, 1], [1, 0]] {
            let causes = order.map(|at| pair[at].0);
            for ((hash, original), cause) in hashes.iter().zip(&originals).zip(causes) {
                fs::write(site.record_path(hash), original).unwrap();
                spoil(&site, hash, cause);
            }
            assert_eq!(site.causes(&["--accept-unpinned"]), causes);
            let (status, report) = site.replay(&["--accept-unpinned"]);
            assert_eq!(report["result"], pair[0].1, "{causes:?}");
            assert_eq!(status, pair[0].2, "{causes:?}");
        }
    }
}

#[test]
fn hf212_a_file_that_is_no_usable_record_has_its_cause() {
    let site = Site::new();
    let hash = site.check("1.0", &["--unpinned"]);
    let original = fs::read(site.record_path(&hash)).unwrap();
    for cause in ["not_canonical", "too_large", "not_a_regular_file"] {
        spoil(&site, &hash, cause);
        assert_eq!(site.causes(&["--accept-unpinned"]), [cause]);
        assert_eq!(site.replay(&["--accept-unpinned"]).0, 14);
        fs::remove_file(site.record_path(&hash)).unwrap();
        fs::write(site.record_path(&hash), &original).unwrap();
    }
    // Files that do not have the name of a record are counted and not read.
    let upper = "AB".repeat(32) + ".json";
    for name in ["notes.txt", ".1-1.partial", &upper] {
        fs::write(site.records.join(name), "CANARY").unwrap();
    }
    let (status, report) = site.replay(&["--accept-unpinned"]);
    assert_eq!((status, &report["other_files"]), (0, &json!(3)));
    fs::remove_dir_all(&site.records).unwrap();
    assert_eq!(site.causes(&["--accept-unpinned"]), ["records_unreadable"]);
    assert_eq!(site.replay(&["--accept-unpinned"]).0, 14);
}

type Prepare<'a> = &'a dyn Fn(&Site);

#[test]
fn hf212_a_ledger_that_is_not_read_is_told_from_one_that_fails() {
    let unreadable = ("ledger_unreadable", 14);
    let failed = ("ledger_audit_failed", 10);
    let remove = |site: &Site| fs::remove_file(&site.ledger).unwrap();
    let cases: [(&str, (&str, i32), Prepare<'_>); 7] = [
        ("absent", unreadable, &remove),
        ("a directory", unreadable, &|site| {
            remove(site);
            fs::create_dir(&site.ledger).unwrap();
        }),
        ("not a database", unreadable, &|site| {
            fs::write(&site.ledger, "CANARY".repeat(200)).unwrap()
        }),
        ("a journal to recover", unreadable, &|site| {
            let header = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7synthetic-journal-of-a-killed-writer";
            fs::write(format!("{}-journal", site.ledger.display()), header).unwrap();
        }),
        ("a WAL header", unreadable, &|site| {
            let mut bytes = fs::read(&site.ledger).unwrap();
            bytes[18..20].copy_from_slice(&[2, 2]);
            fs::write(&site.ledger, bytes).unwrap();
        }),
        ("no tables", failed, &|site| {
            remove(site);
            site.edit(r#"c.execute("CREATE TABLE t(a)"); c.execute("DROP TABLE t")"#);
        }),
        ("another program's table", failed, &|site| {
            remove(site);
            site.edit(r#"c.execute("CREATE TABLE another(a)")"#);
        }),
    ];
    for (name, (cause, status), prepare) in cases {
        let site = Site::new();
        site.check("1.0", &["--unpinned"]);
        prepare(&site);
        let (exit, report) = site.replay(&["--accept-unpinned"]);
        assert_eq!((exit, &report["cause"]), (status, &json!(cause)), "{name}");
        assert!(!report.to_string().contains("CANARY"), "{name}");
    }
}

/// A copy of a frozen ledger of HF-110.
fn frozen(name: &str) -> Site {
    let site = Site::new();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let fixtures = crates.join("handfest-ledger/tests/fixtures/hf110");
    fs::write(&site.ledger, fs::read(fixtures.join(name)).unwrap()).unwrap();
    site
}

#[test]
fn hf212_older_histories_are_not_called_a_mismatch() {
    let accepted = ["--accept-unpinned"];
    // The layout from before revocation history had no table for revocations.
    let site = frozen("v1_sum_before_revocation.sqlite");
    site.edit(r#"c.execute("DROP TABLE revocations")"#);
    let (status, report) = site.replay(&accepted);
    assert_eq!(
        (status, &report["cause"]),
        (14, &json!("ledger_unreadable"))
    );

    let site = frozen("v1_sum.sqlite");
    assert_eq!(site.causes(&accepted), ["version_1_receipt"; 3]);
    let (status, report) = site.replay(&accepted);
    let count = &report["carried_unreconstructed_sums"];
    assert_eq!((status, count), (11, &json!(3)));

    // A record cannot vouch for an entry that was made before records existed.
    let first = report["entries"][0]["receipt_hash"].as_str().unwrap();
    fs::write(site.record_path(first), "{}").unwrap();
    let expected = [
        "record_names_v1_receipt",
        "version_1_receipt",
        "version_1_receipt",
    ];
    assert_eq!(site.causes(&accepted), expected);
    assert_eq!(site.replay(&accepted).0, 10);

    let site = frozen("v1_empty.sqlite");
    assert_eq!(site.causes(&accepted), ["nothing_replayed"]);
    assert_eq!(site.replay(&accepted).0, 11);
}

/// Replays while the records can be listed but not looked up.
fn causes_without_search(site: &Site) -> (i32, Vec<String>) {
    let set_mode = |mode| {
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(&site.records, mode).unwrap();
    };
    set_mode(0o600);
    let status = site.replay(&["--accept-unpinned"]).0;
    let causes = site.causes(&["--accept-unpinned"]);
    set_mode(0o700);
    (status, causes)
}

/// A failed look is neither an absent record nor one that names an entry.
#[test]
fn hf212_records_that_cannot_be_looked_up_are_unreadable() {
    let unreadable = |count| (14, vec!["record_unreadable".to_string(); count]);
    let site = Site::new();
    let hash = site.check("1.0", &["--unpinned"]);
    assert_eq!(causes_without_search(&site), unreadable(1));
    let closed = fs::Permissions::from_mode(0o000);
    fs::set_permissions(site.record_path(&hash), closed).unwrap();
    assert_eq!(site.causes(&["--accept-unpinned"]), ["record_unreadable"]);
    assert_eq!(site.replay(&["--accept-unpinned"]).0, 14);
    fs::remove_file(site.record_path(&hash)).unwrap();
    assert_eq!(causes_without_search(&site), unreadable(1));

    let site = site_with_pre_gate_denial().0;
    assert_eq!(causes_without_search(&site), unreadable(1));

    let site = frozen("v1_sum.sqlite");
    assert_eq!(causes_without_search(&site), unreadable(3));
    // The listing still shows a file that names such an entry.
    let (_, report) = site.replay(&["--accept-unpinned"]);
    let first = report["entries"][0]["receipt_hash"].as_str().unwrap();
    fs::write(site.record_path(first), "{}").unwrap();
    let (status, causes) = causes_without_search(&site);
    let expected = [
        "record_names_v1_receipt",
        "record_unreadable",
        "record_unreadable",
    ];
    assert_eq!((status, causes), (10, expected.map(String::from).to_vec()));
}

#[test]
fn hf212_entries_without_a_record_are_incomplete() {
    let site = Site::new();
    let foreign = site.write("foreign.json", policy(9, &[]));
    let hashes = [
        site.check("1.0", &["--unpinned"]),
        site.check("1.0", &[&format!("--trust-policy={foreign}")]),
    ];
    for hash in &hashes {
        fs::remove_file(site.record_path(hash)).unwrap();
    }
    assert_eq!(site.causes(&["--accept-unpinned"]), ["no_record"; 2]);
    assert_eq!(site.replay(&["--accept-unpinned"]).0, 11);
}

#[test]
fn hf212_a_removed_input_is_insufficient_whatever_else_was_changed() {
    let site = Site::new();
    let path = site.write("policy.json", policy(1, &[]));
    let revocation = format!("--revocation={}", revocation_file(&site));
    let hash = site.check("1.0", &[&format!("--trust-policy={path}"), &revocation]);
    let accept = format!("--accept-trust-policy={path}");
    let original = fs::read(site.record_path(&hash)).unwrap();
    let cases: [(&str, Change<'_>); 5] = [
        ("root grant", &|r| r.chain[0] = Redactable::Redacted),
        ("child grant", &|r| r.chain[1] = Redactable::Redacted),
        ("revocation", &|r| r.revocations[0] = Redactable::Redacted),
        ("fact", &|r| {
            let facts = &mut grant_of(r).facts;
            facts.insert("resource.amount".into(), Redactable::Redacted);
        }),
        ("policy", &|r| {
            grant_of(r).trust = RecordedTrust::Policy {
                policy: Redactable::Redacted,
                tenant: None,
            }
        }),
    ];
    let mut seen = BTreeSet::new();
    for (name, remove) in cases {
        for also_changed in [false, true] {
            site.change(&hash, |record| {
                remove(record);
                if also_changed {
                    record.decided_at += 1;
                    record.receipt_hash = MandateId::sha256(b"another name");
                }
            });
            assert_eq!(site.causes(&[&accept]), ["redacted_input"], "{name}");
            assert_eq!(site.replay(&[&accept]).0, 12, "{name}");
            seen.insert(fs::read(site.record_path(&hash)).unwrap());
            fs::write(site.record_path(&hash), &original).unwrap();
        }
    }
    assert_eq!(seen.len(), 10, "each removal is a record of its own");
    assert_eq!(site.replay(&[&accept]).0, 0);
}

/// Records one permit of version 1 in a frozen empty ledger, as the earlier program did, and moves
/// the ledger to the present format. Its sums are carried and no receipt states them. Without
/// `has_sums` their rows were lost before.
fn site_with_v1_permit(has_sums: bool) -> Site {
    site_with_v1_permit_under(&grants(""), has_sums)
}

fn site_with_v1_permit_under(grants: &[SignedMandate], has_sums: bool) -> Site {
    let site = frozen("v1_empty.sqlite");
    let chain = verify_chain(grants).unwrap();
    let mut usage = QuotaSnapshot::new();
    WindowTally::new(4_500, chain.iter().map(|one| &one.ast)).supply(&mut usage);
    let request = request("pay.transfer");
    let amount = Scalar::Decimal(Decimal::parse("2.5").unwrap());
    let facts = VerifiedFacts::new().with("resource.amount", amount);
    let (verdict, receipt) = authorize(&chain, &request, &facts, &usage, 4_500, None);
    assert_eq!(verdict, Verdict::Permit);
    let ids: Vec<_> = receipt.chain_ids.iter().map(ToString::to_string).collect();
    let (hash, ids, actor) = (receipt.receipt_hash, json!(ids), key(3).key_id());
    site.edit(&format!(
        r#"import json
c.execute("INSERT INTO receipts VALUES (1, NULL, ?, ?, ?, 'pay.transfer', 'account', 'ops-main', 4500, 'permit', NULL)", ('{hash}', '{ids}', '{actor}'))
for mandate in json.loads('{ids}'):
    c.execute("INSERT INTO quota_calls VALUES (?, 1)", (mandate,))
    c.execute("INSERT INTO quota_sums VALUES (?, 'USD', 'resource.amount', '2.5')", (mandate,))"#
    ));
    if !has_sums {
        site.edit(r#"c.execute("DELETE FROM quota_sums")"#);
    }
    let ledger = format!("--ledger={}", site.ledger.display());
    let moved = run_handfest(&["transition-ledger".into(), ledger]);
    assert!(moved.status.success(), "{moved:?}");
    site
}

fn request(action: &str) -> ActionRequest {
    ActionRequest {
        actor_key: key(3).key_id(),
        action: action.into(),
        resource_kind: "account".into(),
        resource_id: "ops-main".into(),
    }
}

#[test]
fn hf212_a_carried_sum_that_was_read_is_not_proven() {
    let site = site_with_v1_permit(true);
    let permit = site.check("1.0", &["--unpinned"]);
    // Refused before any total is read.
    let denial = site.decide("other", "1.0", &["--unpinned"]);
    let exceeded = site.check("99.0", &["--unpinned"]);
    // Other mandates, which the ordinary evaluator refuses.
    let digest = MandateId::sha256(b"definition");
    site.write_grants(&format!("PROFILE ops.v1 {digest}\n"));
    let profiled = site.check("1.0", &["--unpinned"]);
    let expected = [
        "version_1_receipt",
        "carried_sum_unproven",
        "reproduced",
        "carried_sum_unproven",
        "reproduced",
    ];
    assert_eq!(site.causes(&["--accept-unpinned"]), expected);
    let (status, report) = site.replay(&["--accept-unpinned"]);
    let count = |report: &Value| report["carried_unreconstructed_sums"].clone();
    assert_eq!((status, count(&report)), (11, json!(2)));
    assert_eq!(report["checks"]["totals"], "not_verified");

    let named = |hash: &str| site.replay(&["--accept-unpinned", &format!("--receipt={hash}")]);
    let (status, report) = named(&denial);
    assert_eq!((status, count(&report)), (0, json!(2)));
    assert_eq!(report["checks"]["charges"], "verified");
    assert_eq!(report["checks"]["totals"], "carried_unreconstructed");
    let (status, report) = named(&profiled);
    assert_eq!((status, count(&report)), (0, json!(0)));
    assert_eq!(report["checks"]["totals"], "verified");
    for hash in [permit, exceeded] {
        assert_eq!(named(&hash).0, 11);
    }
    // What was changed outranks what cannot be proven.
    site.change(&denial, |record| record.decided_at += 1);
    assert_eq!(site.causes(&["--accept-unpinned"])[2], "receipt_differs");
}

const PERIODS: &str = "2 calls in any 1 hour\n  AND 5.0 USD sum(resource.amount) in any 1 minute";

/// Replay counts what a limit over a period had left from the receipts, at the time of each
/// decision, and holds the record to it.
#[test]
fn hf206_decisions_under_limits_over_a_period_are_reproduced() {
    let site = Site::new();
    let chain = grants_under("", PERIODS);
    site.write_chain(&chain);
    let at = |amount: &str, time: &str| {
        let now = format!("--now=1970-01-01T{time}Z");
        site.check(amount, &["--unpinned", &now])
    };
    let hashes = [
        at("1.0", "01:23:20"),
        at("4.5", "01:23:50"), // the sum of the minute
        at("4.5", "01:24:21"),
        at("1.0", "02:23:20"), // both calls count on the edge of the hour
        at("1.0", "02:23:21"),
    ];
    let audited = SqliteLedger::open_read_only(&site.ledger).unwrap();
    let reasons: Vec<_> = audited.list_receipts().unwrap();
    let reasons = reasons
        .iter()
        .map(|decision| decision.reason().unwrap_or(""));
    let ends = ["", "in any 1 minute)", "", "(2/2 in any 1 hour)", ""];
    for (reason, end) in reasons.zip(ends) {
        assert_eq!(reason.is_empty(), end.is_empty(), "{reason}");
        assert!(reason.ends_with(end), "{reason}");
    }
    let all = ["reproduced"; 5];
    assert_eq!(site.causes(&["--accept-unpinned"]), all);

    let kept: Vec<_> = hashes
        .each_ref()
        .map(|hash| fs::read(site.record_path(hash)).unwrap())
        .into();
    let root = MandateId::sha256(chain[0].canonical_words.as_bytes());
    type Change = fn(&mut WindowUsage);
    let changes: [Change; 4] = [
        |row| row.calls.values_mut().for_each(|calls| *calls += 1),
        |row| row.calls.clear(),
        |row| {
            for sum in row.sums.values_mut() {
                *sum = sum.checked_add(&Decimal::new(1, 1).unwrap()).unwrap();
            }
        },
        |row| row.sums.clear(),
    ];
    for (at, hash) in hashes.iter().enumerate() {
        for change in changes {
            site.change(hash, |record| {
                change(record.usage.windows.get_mut(&root).unwrap());
            });
            let mut expected = all;
            expected[at] = "prior_usage_differs";
            assert_eq!(site.causes(&["--accept-unpinned"]), expected);
            fs::write(site.record_path(hash), &kept[at]).unwrap();
        }
        site.change(hash, |record| record.usage.windows.clear());
        assert_eq!(
            site.causes(&["--accept-unpinned"])[at],
            "prior_usage_differs"
        );
        fs::write(site.record_path(hash), &kept[at]).unwrap();
    }
}

/// An editor took the charge out of an earlier permit and sealed the ledger again. A refusal for
/// unknown usage is then not what this history gives.
#[test]
fn hf206_a_history_that_contradicts_its_grant_is_not_reproduced() {
    let site = Site::new();
    let signed = grants_under("", PERIODS);
    site.write_chain(&signed);
    let first = site.check("1.0", &["--unpinned"]);
    let second = site.check("1.0", &["--unpinned"]);
    let recorded = fs::read(site.record_path(&second)).unwrap();
    let mut record = DecisionRecord::decode(&recorded).unwrap();

    let text = |text: &str| [&(text.len() as u64).to_be_bytes()[..], text.as_bytes()].concat();
    let charge = [text("USD"), text("resource.amount"), text("1.0")].concat();
    let charge = hex::encode([&1_u64.to_be_bytes()[..], &charge].concat());
    let chain = verify_chain(&signed).unwrap();
    reseal(&site, |rows| {
        let body = hex::encode(&rows[0].1[..rows[0].1.len() - 32]);
        assert_eq!(
            body.matches(&charge).count(),
            2,
            "one charge for each grant"
        );
        let bare = hex::decode(body.replace(&charge, &hex::encode([0; 8]))).unwrap();
        let hash = MandateId::sha256(&bare);
        rows[0].0 = hash;
        rows[0].1 = [&bare[..], hash.as_bytes()].concat();

        record.usage = QuotaSnapshot::new();
        for grant in &chain {
            record.usage.set_calls(grant.ast.mandate_id(), 1);
        }
        let amount = Scalar::Decimal(Decimal::parse("1.0").unwrap());
        let (verdict, receipt) = authorize_v2_with_reason(
            &chain,
            &request("pay.transfer"),
            &VerifiedFacts::new().with("resource.amount", amount),
            &record.usage,
            &RevocationSnapshot::new(),
            record.decided_at,
            Some(hash),
        );
        let Verdict::Deny { reason } = verdict else {
            panic!("the usage of the period is not supplied");
        };
        assert!(reason.ends_with("call quota usage in any 1 hour unknown"));
        rows[1] = (receipt.receipt_hash(), receipt.encode(), Some(reason));
        record.previous_receipt_hash = Some(hash);
        record.receipt_hash = receipt.receipt_hash();
    });
    site.edit(
        r#"c.execute("DELETE FROM quota_sums"); c.execute("UPDATE quota_calls SET calls = 1")"#,
    );
    for hash in [first, second] {
        fs::remove_file(site.record_path(&hash)).unwrap();
    }
    let path = site.record_path(&record.receipt_hash.to_string());
    site.write("forged.json", record.encode().unwrap());
    fs::copy(site.dir.path().join("forged.json"), &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let expected = ["no_record", "prior_usage_differs"];
    assert_eq!(site.causes(&["--accept-unpinned"]), expected);
}

/// Such a decision was refused because no receipt states the earlier amounts. Its record says so,
/// and a record that states an amount differs.
#[test]
fn hf206_a_refusal_for_unknown_usage_is_reproduced() {
    let chain = grants_under("", PERIODS);
    let site = site_with_v1_permit_under(&chain, false);
    site.write_chain(&chain);
    let denied = site.check("1.0", &["--unpinned"]);
    let record = fs::read(site.record_path(&denied)).unwrap();
    assert!(DecisionRecord::decode(&record)
        .unwrap()
        .usage
        .windows
        .is_empty());
    let expected = ["version_1_receipt", "reproduced"];
    assert_eq!(site.causes(&["--accept-unpinned"]), expected);
    site.change(&denied, |record| {
        let chain = verify_chain(&chain).unwrap();
        let tally = WindowTally::new(record.decided_at, chain.iter().map(|one| &one.ast));
        tally.supply(&mut record.usage);
    });
    assert_eq!(
        site.causes(&["--accept-unpinned"])[1],
        "prior_usage_differs"
    );
}

/// A total that such a decision found absent is as unproven as one that it found.
#[test]
fn hf212_a_sum_that_was_absent_after_a_version_1_permit_is_not_proven() {
    let site = site_with_v1_permit(false);
    let permit = site.check("1.0", &["--unpinned"]);
    site.decide("other", "1.0", &["--unpinned"]);
    let record = fs::read(site.record_path(&permit)).unwrap();
    let usage = DecisionRecord::decode(&record).unwrap().usage;
    assert_eq!(usage.per_mandate.len(), 2);
    assert!(usage.per_mandate.values().all(|row| row.sums.is_empty()));
    let expected = ["version_1_receipt", "carried_sum_unproven", "reproduced"];
    assert_eq!(site.causes(&["--accept-unpinned"]), expected);
    let named = format!("--receipt={permit}");
    assert_eq!(site.replay(&["--accept-unpinned", &named]).0, 11);
}

const DEFINITION: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "ops.v1",
  "actions": { "pay.transfer": { "meaning": "Send money", "resource_kinds": ["account"] } },
  "resources": { "account": { "meaning": "One account", "id_scope": "ops-*" } },
  "facts": {
    "resource.amount": { "meaning": "Amount", "type": "decimal", "unit": "USD", "producers": ["bank"] }
  }
}
"#;

/// A profiled denial as a host's own backend would store it, its receipt hash and the record that
/// the host made.
fn site_with_profiled_denial() -> (Site, String, Vec<u8>) {
    let digest = ProfileDigest::sha256(DEFINITION.as_bytes());
    let pin = ProfileRef::new("ops.v1", digest).unwrap();
    let signed = grants(&format!("PROFILE {pin}\n"));
    let chain = verify_profiled_mandate_chain(&signed).unwrap();
    let registry = ProfileRegistry::build(&[(pin, DEFINITION.as_bytes())]).unwrap();
    let blinding = [0x5c; 32];
    let inputs = ProfiledInputs {
        request: &request("pay.transfer"),
        facts: &ProfileFacts::new(),
        usage: &QuotaSnapshot::new(),
        revocations: &RevocationSnapshot::new(),
        prev_receipt_hash: None,
        blinding: EvidenceBlinding::new(blinding),
        now: 5_000,
    };
    let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
    let decision = authorize_profiled_v2(&resolved, &inputs);
    let Verdict::Deny { reason } = decision.verdict else {
        panic!("no source stated the amount")
    };
    let receipt = decision.receipt;
    let sources = ProfiledDecisionSources {
        mandates: &signed,
        revocations: &[],
        definition: DEFINITION.as_bytes(),
        blinding,
        inputs: &inputs,
        receipt: &receipt,
    };
    let record = profiled_record(&sources, &AnchorRegistry::default_registry()).unwrap();

    let site = Site::new();
    let replaced = site.decide("other", "1.0", &["--unpinned"]);
    fs::remove_file(site.record_path(&replaced)).unwrap();
    let hash = receipt.receipt_hash();
    reseal(&site, |rows| {
        *rows = vec![(hash, receipt.encode(), Some(reason))]
    });
    (site, hash.to_string(), record)
}

#[test]
fn hf212_a_profiled_entry_has_its_own_causes_in_the_report() {
    let (site, hash, record) = site_with_profiled_denial();
    let judged = || {
        let (status, report) = site.replay(&["--accept-unpinned"]);
        let entry = &report["entries"][0];
        (status, entry["result"].clone(), entry["cause"].clone())
    };
    let is = |status, result, cause| (status, json!(result), json!(cause));
    assert_eq!(judged(), is(11, "incomplete", "no_profiled_record"));
    fs::write(site.record_path(&hash), record).unwrap();
    assert_eq!(judged(), is(0, "reproduced", "reproduced"));
    site.change(&hash, |record| {
        let RecordedInputs::Profiled(inputs) = &mut record.inputs else {
            panic!("the record is profiled")
        };
        inputs.definition = Redactable::Value(DEFINITION.replace("Amount", "Sum"));
    });
    assert_eq!(judged(), is(10, "mismatch", "profile_unresolved"));
}

/// A ledger whose only entry is a pre-gate denial, and the receipt hash of that.
fn site_with_pre_gate_denial() -> (Site, String) {
    let site = Site::new();
    let chain = verify_chain(&grants("")).unwrap();
    let ledger = SqliteLedger::open(&site.ledger).unwrap();
    let clock = FixedClock::new(5_000);
    let mut engine = GateEngine::new(chain, key(3).key_id(), ledger, clock).unwrap();
    let denial = engine
        .record_pre_gate_denial(&request("pay.unmapped"), "CANARY".into(), 5_000)
        .unwrap();
    (site, denial.receipt.receipt_hash().to_string())
}

#[test]
fn hf212_a_pre_gate_denial_has_no_record_and_none_can_vouch_for_it() {
    let (site, hash) = site_with_pre_gate_denial();
    let (status, report) = site.replay(&["--accept-unpinned"]);
    assert_eq!(status, 11);
    assert_eq!(report["entries"][0]["cause"], "pre_gate_denial");
    assert!(!report.to_string().contains("CANARY"));
    fs::write(site.record_path(&hash), "{}").unwrap();
    let expected = ["record_names_pre_gate_denial"];
    assert_eq!(site.causes(&["--accept-unpinned"]), expected);
    assert_eq!(site.replay(&["--accept-unpinned"]).0, 10);
}

/// Faults are added from the last comparison to the first. Each new one must decide.
#[test]
fn hf212_the_first_failed_comparison_names_the_cause() {
    let site = Site::new();
    site.check("2.5", &["--unpinned"]);
    let hash = site.decide("other", "2.5", &["--unpinned"]);
    let root = MandateId::sha256(grants("")[0].canonical_words.as_bytes());
    let cause = || site.causes(&["--accept-unpinned"]).pop().unwrap();
    assert_eq!(cause(), "reproduced");
    reseal(&site, |rows| rows[1].2 = Some("CANARY".into()));
    assert_eq!(cause(), "reason_differs");
    let (_, report) = site.replay(&["--accept-unpinned"]);
    assert!(!report.to_string().contains("CANARY"));
    let faults: [(&str, Change<'_>); 7] = [
        ("receipt_differs", &|r| r.decided_at += 1),
        ("prior_usage_differs", &|r| r.usage.set_calls(root, 7)),
        ("predecessor_differs", &|r| r.previous_receipt_hash = None),
        ("trust_not_accepted", &|r| {
            grant_of(r).trust = under(&policy(1, &[]), None)
        }),
        ("signature_invalid", &|r| {
            let mut signed = r.chain[1].value().unwrap().clone();
            signed.signature_hex = "ab".repeat(64);
            r.chain[1] = Redactable::Value(signed);
        }),
        ("name_differs", &|r| r.receipt_hash = root),
        ("redacted_input", &|r| r.chain[0] = Redactable::Redacted),
    ];
    for (expected, fault) in faults {
        site.change(&hash, fault);
        assert_eq!(cause(), expected);
    }
    spoil(&site, &hash, "unsupported_version");
    assert_eq!(cause(), "unsupported_version");
}

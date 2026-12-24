//! Limits over a period of time at the commands: what they normalize, sign, refuse and enforce.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use handfest_anchors::Ed25519Keypair;
use handfest_core::cnl::parse_mandate;
use serde_json::{json, Value};
use tempfile::TempDir;

const FROM: &str = "2026-11-24T00:00:00Z";
const UNTIL: &str = "2026-11-26T00:00:00Z";

/// One directory with a key file for each of the seeds 1 to 3, and one ledger.
struct Site(TempDir);

struct Ended {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Ended {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap()
    }
}

fn key(seed: u8) -> String {
    Ed25519Keypair::from_secret_bytes([seed; 32])
        .key_id()
        .to_string()
}

fn id(words: &str) -> String {
    parse_mandate(words).unwrap().mandate_id().to_string()
}

/// A grant by `name` from key 1 to key 2 with one hop left.
fn root(name: &str, limit: &str) -> String {
    format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {})\nTO agent \"lead\" (key: {})\nDELEGATION max 1 hop\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT {limit}\n",
        key(1),
        key(2)
    )
}

/// A grant below `parent` from key 2 to key 3.
fn child(parent: &str, limit: &str) -> String {
    format!(
        "HANDFEST v1\nPARENT {}\nFROM agent \"lead\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT {limit}\n",
        id(parent),
        key(2),
        key(3)
    )
}

impl Site {
    fn new() -> Self {
        let site = Self(TempDir::new().unwrap());
        for seed in 1..=3_u8 {
            let path = site.path(&format!("{seed}.key"));
            let file = json!({ "key_id": key(seed), "secret_key_hex": hex::encode([seed; 32]) });
            fs::write(&path, file.to_string()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        site
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Ended {
        let output = Command::new(env!("CARGO_BIN_EXE_handfest"))
            .current_dir(self.0.path())
            .args(args)
            .output()
            .unwrap();
        Ended {
            code: output.status.code().unwrap(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }

    /// Signs `draft` with the key of `seed` and returns the name of the signed file.
    fn sign(&self, name: &str, seed: u8, draft: &str) -> String {
        let (text, signed) = (format!("{name}.hf"), format!("{name}.json"));
        fs::write(self.path(&text), draft).unwrap();
        let key = format!("--key={seed}.key");
        let ended = self.run(&[
            "sign",
            &format!("--mandate={text}"),
            &key,
            &format!("--out={signed}"),
            &format!("--valid-from={FROM}"),
            &format!("--valid-until={UNTIL}"),
        ]);
        assert_eq!(ended.code, 0, "{}", ended.stderr);
        signed
    }

    /// `check` of the holder of key `actor` at `now`, with the grants that `grants` names.
    fn check(&self, grants: &[&str], actor: u8, now: &str) -> Ended {
        let actor = format!("--actor-key={}", key(actor));
        let now = format!("--now=2026-11-24T{now}Z");
        let mut args = vec!["check", "--ledger=ledger.sqlite"];
        args.extend(grants);
        args.extend([actor.as_str(), "--unpinned", now.as_str(), "--facts={}"]);
        args.extend(["--action=pay.transfer", "--resource-kind=account"]);
        args.push("--resource-id=ops-main");
        self.run(&args)
    }
}

/// The denial that `check` prints for `reason`, apart from the hash of its receipt.
fn assert_denied(ended: &Ended, reason: &str) {
    assert_eq!(ended.code, 1, "{}", ended.stderr);
    let mut shown = ended.json();
    let hash = shown.as_object_mut().unwrap().remove("receipt_hash");
    assert!(hash.unwrap().as_str().unwrap().starts_with("sha256:"));
    assert_eq!(shown, json!({ "verdict": "deny", "reason": reason }));
}

fn assert_permitted(ended: &Ended, chain: Option<&str>) {
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    let mut shown = ended.json();
    let hash = shown.as_object_mut().unwrap().remove("receipt_hash");
    assert!(hash.unwrap().as_str().unwrap().starts_with("sha256:"));
    let expected = match chain {
        None => json!({ "verdict": "permit" }),
        Some(id) => json!({ "verdict": "permit", "chain_ids": [id] }),
    };
    assert_eq!(shown, expected);
}

fn full(words: &str, limit: &str) -> String {
    format!("hop 0 ({}): call quota exhausted ({limit})", id(words))
}

/// `fmt` and `sign` change a length of time to its one spelling and add nothing.
fn normalizes(site: &Site) -> String {
    let draft = root("acme", "1 calls in any 60 minutes");
    let canonical = root("acme", "1 call in any 1 hour");
    fs::write(site.path("draft.hf"), &draft).unwrap();
    let formatted = site.run(&["fmt", "draft.hf"]);
    assert_eq!((formatted.code, formatted.stdout), (0, canonical.clone()));

    let signed = site.sign("acme", 1, &draft);
    let signed: Value = serde_json::from_slice(&fs::read(site.path(&signed)).unwrap()).unwrap();
    assert_eq!(signed["canonical_words"], canonical);

    fs::write(site.path("bad.hf"), root("acme", "1 call in any 367 days")).unwrap();
    let refused = site.run(&["fmt", "bad.hf"]);
    assert_eq!((refused.code, refused.stdout.as_str()), (1, ""));
    let cause = "is not between 1 second and 366 days";
    assert!(refused.stderr.contains(cause), "{}", refused.stderr);
    canonical
}

/// `verify` accepts the largest child bound, refuses one above it and reads no usage.
fn verifies_narrowing(site: &Site) {
    let parent = root("parent", "4 calls in any 1 hour");
    let signed = site.sign("parent", 1, &parent);
    let narrow = site.sign("narrow", 2, &child(&parent, "2 calls in any 30 minutes"));
    let accepted = site.run(&["verify", &signed, &narrow]);
    assert_eq!(accepted.code, 0, "{}", accepted.stderr);
    assert_eq!(accepted.json()["status"], "verified");

    let wide = site.sign("wide", 2, &child(&parent, "4 calls in any 30 minutes"));
    let refused = site.run(&["verify", &signed, &wide]);
    assert_eq!((refused.code, refused.stdout.as_str()), (1, ""));
    let cause = "attenuation check failed";
    assert!(refused.stderr.contains(cause), "{}", refused.stderr);
}

#[test]
fn hf206_fmt_sign_verify_check_audit() {
    let site = Site::new();
    let words = normalizes(&site);
    verifies_narrowing(&site);

    // One call in any hour, at chosen times: the closed edge refuses, one second later passes.
    let acme = ["--chain", "acme.json"];
    let reason = full(&words, "1/1 in any 1 hour");
    assert_permitted(&site.check(&acme, 2, "10:00:00"), None);
    assert_denied(&site.check(&acme, 2, "11:00:00"), &reason);
    assert_permitted(&site.check(&acme, 2, "11:00:01"), None);

    // Over candidates, a grant whose window is full is passed over and not charged.
    let other = root("umbrella", "9 calls");
    site.sign("umbrella", 1, &other);
    let both = ["--candidate=acme.json", "--candidate=umbrella.json"];
    assert_permitted(&site.check(&both, 2, "11:30:00"), Some(&id(&other)));

    // Two windowed grants that do not link: the denial of the gate is recorded.
    let stray = root("stray", "3 calls in any 1 day");
    site.sign("stray", 1, &stray);
    let unlinked = site.check(&["--chain", "acme.json", "stray.json"], 2, "11:40:00");
    assert_denied(
        &unlinked,
        "hop 0 -> 1: attenuation check failed: child mandate is missing PARENT digest",
    );

    let audit = site.run(&["audit", "--ledger=ledger.sqlite"]);
    assert_eq!(audit.code, 0, "{}", audit.stderr);
    let mut totals = [(id(&words), 2), (id(&other), 1)];
    totals.sort();
    let calls = totals.map(|(id, count)| {
        json!({ "mandate_id": id, "carried": 0, "committed": count, "stored": count })
    });
    let expected = json!({
        "status": "ok",
        "verified_receipts": 5,
        "coverage": {
            "boundary": null, "calls": calls, "format": "v2", "history": "complete", "sums": []
        },
        "external_coverage": {
            "includes_boundary": false,
            "through_revocation_seq": 0,
            "through_seq": 0,
            "verified": false
        },
        "lost_checkpoints": [],
        "unpublished_checkpoint": null
    });
    assert_eq!(audit.json(), expected);
}

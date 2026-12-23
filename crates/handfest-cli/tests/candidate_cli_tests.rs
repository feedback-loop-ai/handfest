//! `handfest check --candidate` (HF-205): the same record for every order of the chains, refusals
//! that leave no ledger behind, the output of each decision, and the chains that stay refused.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_anchors::{Ed25519Keypair, SignedMandate};
use handfest_core::ast::{parse_rfc3339_utc, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_ledger::SqliteLedger;
use handfest_pep::verify_revocations;
use serde_json::{json, Value};
use tempfile::TempDir;

#[cfg(all(feature = "witness-ots", unix))]
#[path = "common/fake_ots.rs"]
mod fake_ots;
#[path = "../../handfest-pep/tests/common/profiled_chains.rs"]
#[expect(dead_code, reason = "this suite needs only the pinned chains")]
mod profiled_chains;

const NOW: &str = "2026-11-24T18:00:00Z";
const FACTS: &str = r#"{"resource.owner":"lead","resource.amount":20.5}"#;
const TERMS: &str = "LIMIT 3 calls\n  AND 100.0 USD sum(resource.amount)\n";

type Chain = Vec<SignedMandate>;

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn sign(seed: u8, words: &str) -> SignedMandate {
    let window = ["2026-11-24T00:00:00Z", "2026-11-26T00:00:00Z"];
    let [from, until] = window.map(|instant| parse_rfc3339_utc(instant).unwrap());
    let signed = key(seed).sign_mandate(words, "local-ed25519", from, until);
    signed.unwrap()
}

fn root_with(signer: u8, to: u8, name: &str, terms: &str) -> SignedMandate {
    let [from, to] = [signer, to].map(|seed| key(seed).key_id());
    let words = format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {from})\nTO agent \"holder\" (key: {to})\nDELEGATION max 1 hop\nALLOW pay.transfer\nON account \"ops-*\"\n{terms}"
    );
    sign(signer, &words)
}

/// A root from key 1 to key `to`. `name` alone tells roots apart.
fn root(to: u8, name: &str) -> SignedMandate {
    root_with(1, to, name, TERMS)
}

/// A grant below `parent` from its holder, key `holder`, to the actor with key 3.
fn child_over(
    parent: &SignedMandate,
    holder: u8,
    name: &str,
    hops: u8,
    account: &str,
) -> SignedMandate {
    let [from, to] = [holder, 3].map(|seed| key(seed).key_id());
    let plural = if hops == 1 { "hop" } else { "hops" };
    let words = format!(
        "HANDFEST v1\nPARENT {}\nFROM agent \"holder\" (key: {from})\nTO agent \"{name}\" (key: {to})\nDELEGATION max {hops} {plural}\nALLOW pay.transfer\nON account \"{account}\"\n{TERMS}",
        id(parent)
    );
    sign(holder, &words)
}

fn child(parent: &SignedMandate, holder: u8, name: &str) -> SignedMandate {
    child_over(parent, holder, name, 0, "ops-*")
}

fn id(signed: &SignedMandate) -> MandateId {
    parse_mandate(&signed.canonical_words).unwrap().mandate_id()
}

/// The IDs of a chain as text. Lowercase hex of one length sorts as the bytes do.
fn ids(chain: &[SignedMandate]) -> Vec<String> {
    chain.iter().map(|hop| id(hop).to_string()).collect()
}

/// A signed revocation of `grant` by the holder of key `signer`.
fn revocation(signer: u8, grant: &SignedMandate) -> handfest_anchors::SignedRevocation {
    let [now, until] = [NOW, "2026-11-26T00:00:00Z"].map(|at| parse_rfc3339_utc(at).unwrap());
    let from = parse_mandate(&grant.canonical_words)
        .unwrap()
        .from()
        .clone();
    let ast = RevocationAst::new(from, RevocationTarget::Mandate(id(grant)), now, None).unwrap();
    let words = render_canonical_revocation(&ast);
    let signed = key(signer).sign_revocation(&words, "local-ed25519", now, until);
    signed.unwrap()
}

/// One directory with a ledger and the files of the chains that are offered to it.
struct Site {
    dir: TempDir,
    ledger: PathBuf,
}

impl Site {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let ledger = dir.path().join("ledger.sqlite");
        Self { dir, ledger }
    }

    fn copy(&self) -> Self {
        let copy = Self::new();
        if self.ledger.exists() {
            fs::copy(&self.ledger, &copy.ledger).unwrap();
        }
        copy
    }

    fn write(&self, name: &str, value: &impl serde::Serialize) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
    }

    /// Writes a chain. Each file name begins with `prefix`.
    fn files(&self, prefix: &str, chain: &[SignedMandate]) -> Vec<PathBuf> {
        let hops = chain.iter().enumerate();
        hops.map(|(hop, signed)| self.write(&format!("{prefix}-{hop}.json"), signed))
            .collect()
    }

    /// `--candidate` once for each chain, whose files are named after its position.
    fn candidates(&self, chains: &[Chain]) -> Vec<String> {
        let chains = chains.iter().enumerate();
        chains
            .flat_map(|(at, chain)| {
                operand("--candidate", &self.files(&format!("given{at}"), chain))
            })
            .collect()
    }

    /// `check` at [`NOW`] for the actor with key 3, without grants, request or trust choice.
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
        command.current_dir(self.dir.path());
        command.args(["check", "--ledger", "ledger.sqlite", "--now", NOW]);
        command.arg(format!("--actor-key={}", key(3).key_id()));
        command
    }

    fn check_with(&self, grants: &[String], facts: &str, others: &[&str]) -> Output {
        let mut command = self.command();
        command.args(grants).args(others).args([
            "--action=pay.transfer",
            "--resource-kind=account",
            "--resource-id=ops-main",
            "--facts",
            facts,
        ]);
        command.output().unwrap()
    }

    fn check(&self, grants: &[String]) -> Output {
        self.check_with(grants, FACTS, &["--unpinned"])
    }

    /// A policy file whose one rule gives every account to the holder of key `owner`.
    fn policy(&self, owner: u8) -> String {
        let policy = json!({
            "schema": "handfest.trust-policy/v1",
            "tenancy": "single",
            "rules": [{
                "resource_kind": "account",
                "resource_pattern": "*",
                "actions": ["pay.transfer"],
                "owners": [key(owner).key_id().to_string()],
                "require": []
            }]
        });
        let path = self.write(&format!("policy-{owner}.json"), &policy);
        format!("--trust-policy={}", path.display())
    }
}

fn operand(option: &str, files: &[PathBuf]) -> Vec<String> {
    let files = files.iter().map(|file| file.to_str().unwrap().to_string());
    std::iter::once(option.to_string()).chain(files).collect()
}

/// Every record with its entry hash and every counter, after a full audit of both.
#[derive(Debug, PartialEq, Eq)]
struct Recorded {
    frames: Vec<Vec<u8>>,
    reasons: Vec<Option<String>>,
    entry_hashes: Vec<[u8; 32]>,
    counters: String,
}

fn recorded(ledger: &Path) -> Recorded {
    let ledger = SqliteLedger::open_existing(ledger).unwrap();
    let entry_hashes = ledger.verified_chain_hashes().unwrap().v2.unwrap();
    let decisions = ledger.list_receipts().unwrap();
    let coverage = ledger.audit_full_snapshot(None, true).unwrap().coverage;
    let receipts = decisions.iter().map(|one| one.receipt().as_v2().unwrap());
    Recorded {
        frames: receipts.map(|receipt| receipt.encode()).collect(),
        reasons: decisions
            .iter()
            .map(|one| one.reason().map(str::to_string))
            .collect(),
        entry_hashes: entry_hashes.entry_hashes,
        counters: format!("{:?} {:?}", coverage.calls, coverage.sums),
    }
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

/// The JSON of a decision with exit status `exit`, and nothing on standard error.
fn decided(output: &Output, exit: i32) -> Value {
    let stderr = text(&output.stderr);
    assert_eq!((output.status.code(), stderr), (Some(exit), ""));
    serde_json::from_slice(&output.stdout).unwrap()
}

/// Standard error of a refusal with exit status `exit` and nothing on standard output.
fn refused(output: &Output, exit: i32) -> &str {
    let stderr = text(&output.stderr);
    let found = (output.status.code(), text(&output.stdout));
    assert_eq!(found, (Some(exit), ""), "{stderr}");
    stderr
}

fn permutations(chains: &[Chain]) -> Vec<Vec<Chain>> {
    if chains.len() < 2 {
        return vec![chains.to_vec()];
    }
    let mut orders = Vec::new();
    for at in 0..chains.len() {
        let mut others = chains.to_vec();
        let first = others.remove(at);
        for mut order in permutations(&others) {
            order.insert(0, first.clone());
            orders.push(order);
        }
    }
    orders
}

/// Three chains that differ at the root, three below one root, and a chain with two extensions.
fn sets() -> [Vec<Chain>; 3] {
    let roots = ["north", "south", "west"].map(|name| vec![root(3, name)]);
    let shared = root(2, "shared");
    let below = ["one", "two", "three"].map(|name| vec![shared.clone(), child(&shared, 2, name)]);
    let short = root(3, "short");
    let mut extended = ["left", "right"]
        .map(|name| vec![short.clone(), child(&short, 3, name)])
        .to_vec();
    extended.push(vec![short]);
    [roots.to_vec(), below.to_vec(), extended]
}

#[test]
fn hf205_every_permutation_records_the_same_bytes() {
    let earlier = Site::new();
    let used = vec![root(3, "earlier")];
    let given = operand("--chain", &earlier.files("used", &used));
    decided(&earlier.check(&given), 0);

    let map = json!({"tools": {"pay": {
        "action": "pay.transfer",
        "resource_kind": "account",
        "resource_id_arg": "account",
        "arg_facts": {"amount": {"field": "resource.amount", "type": "decimal"}}
    }}});
    for chains in sets() {
        let first = chains.iter().min_by_key(|chain| ids(chain)).unwrap();
        let mut results = Vec::new();
        let orders = permutations(&chains);
        assert_eq!(orders.len(), 6);
        for order in orders {
            // The position names the files, so each chain comes under every name.
            let site = earlier.copy();
            let grants = site.candidates(&order);
            let direct = site.check(&grants);
            assert_eq!(decided(&direct, 0)["chain_ids"], json!(ids(first)));

            let mapped = earlier.copy();
            mapped.write("map.json", &map);
            let mut command = mapped.command();
            command.args(mapped.candidates(&order)).args([
                "--unpinned",
                "--policy-map=map.json",
                "--tool-name=pay",
                r#"--tool-input={"account":"ops-main","amount":"20.5"}"#,
            ]);
            let by_map = command.output().unwrap();
            assert_eq!(decided(&by_map, 0)["chain_ids"], json!(ids(first)));
            let both = [(direct, site), (by_map, mapped)];
            results.push(both.map(|(output, site)| (output.stdout, recorded(&site.ledger))));
        }
        for result in &results {
            assert_eq!(result, &results[0]);
        }

        // The chosen chain alone leaves the same records and counters.
        let alone = earlier.copy();
        let output = alone.check(&operand("--chain", &alone.files("alone", first)));
        let output = decided(&output, 0);
        let (stdout, records) = &results[0][0];
        assert_eq!(&recorded(&alone.ledger), records);
        let stdout: Value = serde_json::from_slice(stdout).unwrap();
        let hash = &output["receipt_hash"];
        let shown = json!({"verdict": "permit", "receipt_hash": hash, "chain_ids": ids(first)});
        assert_eq!(stdout, shown);
    }
}

#[test]
fn hf205_each_candidate_option_is_one_chain() {
    let shared = root(2, "shared");
    let pair = vec![shared.clone(), child(&shared, 2, "bot")];
    let single = vec![root(3, "single")];
    let site = Site::new();
    let grants = site.candidates(&[pair.clone(), single.clone()]);
    // The amount is above every limit, so the output lists both chains.
    let facts = r#"{"resource.amount":500.0}"#;
    let denied = decided(&site.check_with(&grants, facts, &["--unpinned"]), 1);
    let listed = denied["candidates"].as_array().unwrap();
    let mut listed: Vec<Value> = listed.iter().map(|one| one["chain_ids"].clone()).collect();
    listed.sort_by_key(|ids| ids.as_array().unwrap().len());
    assert_eq!(listed, [json!(ids(&single)), json!(ids(&pair))]);

    // Repeated `--chain` still extends one chain.
    let files = site.files("pair", &pair);
    let mut chain = operand("--chain", &files[..1]);
    chain.extend(operand("--chain", &files[1..]));
    decided(&site.check(&chain), 0);

    let unused = Site::new();
    let mut both = unused.candidates(&[single]);
    both.extend(operand("--chain", &unused.files("pair", &pair)));
    for grants in [&both[..], &[]] {
        let output = unused.check(grants);
        let stderr = refused(&output, 2);
        assert!(stderr.contains("--chain <CHAIN>..."), "{stderr}");
        assert!(stderr.contains("--candidate <FILE>..."), "{stderr}");
    }
    assert!(!unused.ledger.exists());
}

/// A revocation given to the command makes the first chain ineligible, and the next one is charged.
#[test]
fn hf205_given_revocation_applies_to_candidates() {
    let mut chains = ["one", "two"].map(|name| vec![root(3, name)]);
    chains.sort_by_key(|chain| ids(chain));
    let site = Site::new();
    let grants = site.candidates(&chains);
    let before = decided(&site.check(&grants), 0);
    assert_eq!(before["chain_ids"], json!(ids(&chains[0])));
    let file = site.write("revocation.json", &revocation(1, &chains[0][0]));
    let given = format!("--revocation={}", file.display());
    let after = decided(&site.check_with(&grants, FACTS, &["--unpinned", &given]), 0);
    assert_eq!(after["chain_ids"], json!(ids(&chains[1])));
}

/// Offers `faulty` beside a sound chain in both orders. Each is refused with the line `expected`,
/// where `{at}` and `{file}` stand for the position and first file of the faulty chain, and leaves
/// no ledger.
fn assert_candidate_refused(site: &Site, faulty: &[PathBuf], expected: &str) {
    let sound = site.files("sound", &[root(3, "sound")]);
    let file = faulty[0].display().to_string();
    for at in [0, 1] {
        let mut order = [&sound[..], &sound[..]];
        order[at] = faulty;
        let grants = order.map(|files| operand("--candidate", files)).concat();
        let output = site.check(&grants);
        let expected = expected.replace("{at}", &at.to_string());
        let expected = format!("{}\n", expected.replace("{file}", &file));
        assert_eq!(refused(&output, 1), expected);
        assert!(!site.ledger.exists(), "{expected}");
    }
}

#[test]
fn hf205_cli_refusals() {
    limits_are_checked_before_a_file_is_read();
    duplicates_are_refused();
    faulty_envelopes_are_refused();
    unsound_chains_are_refused();
    other_inputs_are_refused();
}

fn limits_are_checked_before_a_file_is_read() {
    let site = Site::new();
    let missing = |lengths: &[usize]| -> Vec<String> {
        let chains = lengths.iter().enumerate();
        chains
            .flat_map(|(at, length)| {
                let files = (0..*length).map(|hop| PathBuf::from(format!("missing-{at}-{hop}")));
                operand("--candidate", &files.collect::<Vec<_>>())
            })
            .collect()
    };
    for (lengths, line) in [
        (
            vec![1; 17],
            "error: 17 candidate chains exceed the limit of 16\n",
        ),
        (
            vec![64, 1],
            "error: 65 mandates over all candidate chains exceed the limit of 64\n",
        ),
        (
            vec![1, 64],
            "error: 65 mandates over all candidate chains exceed the limit of 64\n",
        ),
    ] {
        assert_eq!(refused(&site.check(&missing(&lengths)), 1), line);
    }
    assert!(!site.ledger.exists());

    let full: Vec<Chain> = (0..16)
        .map(|at| vec![root(3, &format!("grant {at}"))])
        .collect();
    decided(&site.check(&site.candidates(&full)), 0);
}

fn duplicates_are_refused() {
    let site = Site::new();
    let words = root(3, "sound").canonical_words;
    // The same grant in an envelope with another window.
    let renewed = key(1).sign_mandate(&words, "local-ed25519", 0, 4_000_000_000);
    let renewed = site.files("renewed", &[renewed.unwrap()]);
    let sound = site.files("sound", &[root(3, "sound")]);
    for pair in [[&sound, &sound], [&sound, &renewed], [&renewed, &sound]] {
        let output = site.check(&pair.map(|files| operand("--candidate", files)).concat());
        let [first, second] = pair.map(|files| files[0].display());
        let line = format!("error: candidates 0 and 1 have the same sequence of mandate IDs (first files '{first}' and '{second}')\n");
        assert_eq!(refused(&output, 1), line);
    }
    assert!(!site.ledger.exists());
}

fn faulty_envelopes_are_refused() {
    let site = Site::new();
    let missing = [site.dir.path().join("missing.json")];
    assert_candidate_refused(
        &site,
        &missing,
        "error: candidate {at}: failed to read '{file}': No such file or directory (os error 2) (first file '{file}')",
    );
    let malformed = [site.write("malformed.json", &json!([]))];
    assert_candidate_refused(
        &site,
        &malformed,
        "error: candidate {at}: invalid SignedMandate JSON in '{file}': invalid length 0, expected struct SignedMandate with 8 elements at line 1 column 2 (first file '{file}')",
    );

    // The fault is in the second file, and the first one names the chain.
    let shared = root(2, "shared");
    let mut forged = child(&shared, 2, "bot");
    forged.signature_hex = child(&shared, 2, "other").signature_hex;
    let forged = site.files("forged", &[shared, forged]);
    assert_candidate_refused(&site, &forged, "error: candidate {at}: signature verification failed: chain hop 1: invalid anchor signature: signature error (first file '{file}')");

    let mut foreign = root(3, "foreign");
    foreign.signer_key = foreign.signer_key.replace("ed25519", "nosuch");
    let foreign = site.files("foreign", &[foreign]);
    assert_candidate_refused(&site, &foreign, "error: candidate {at}: signature verification failed: chain hop 0: unsupported anchor key scheme 'nosuch' (first file '{file}')");
}

fn unsound_chains_are_refused() {
    let shared = root(2, "shared");
    let short = root(3, "short");
    let below = child_over(&short, 3, "bot", 0, "ops-*");
    let deeper = child_over(&below, 3, "bot", 0, "ops-*");
    let pinned = profiled_chains::refused().map(|refused| refused.signed);
    let [all, first, middle, _] = pinned;
    for (chain, fault) in [
        (vec![child(&shared, 2, "bot")], "root_has_parent hop=0"),
        (
            vec![shared.clone(), child_over(&shared, 2, "bot", 0, "*")],
            "attenuation_failed hop=1",
        ),
        (
            vec![shared, child(&root(2, "elsewhere"), 2, "bot")],
            "attenuation_failed hop=1",
        ),
        (vec![short, below, deeper], "max_hops_exceeded hop=2"),
        (all, "profile_context_required hop=0"),
        (first, "profile_mismatch hop=1"),
        (middle, "profile_mismatch hop=1"),
    ] {
        let site = Site::new();
        let files = site.files("unsound", &chain);
        let line = format!("error: candidate {{at}}: {fault} (first file '{{file}}')");
        assert_candidate_refused(&site, &files, &line);
    }
}

/// A fault beside the candidates keeps the line that `--chain` prints for it.
fn other_inputs_are_refused() {
    let site = Site::new();
    let chains = [vec![root(3, "one")], vec![root(3, "two")]];
    let reversed = [chains[1].clone(), chains[0].clone()];
    let single = operand("--chain", &site.files("single", &chains[0]));
    let forged = {
        let mut signed = revocation(1, &chains[0][0]);
        signed.signature_hex = revocation(1, &chains[1][0]).signature_hex;
        site.write("forged-revocation.json", &signed)
    };
    let forged = format!("--revocation={}", forged.display());
    let mut rows = vec![
        (vec![], "trust_config_failed"),
        (vec!["--trust-policy=missing.json"], "trust_config_failed"),
        (
            vec!["--unpinned", "--revocation=missing.json"],
            "missing.json",
        ),
        (vec!["--unpinned", &forged], "signature verification failed"),
        (
            vec!["--unpinned", "--require-existing-ledger"],
            "missing_ledger",
        ),
    ];
    if cfg!(not(feature = "witness-ots")) {
        rows.push((
            vec!["--unpinned", "--witness=ots"],
            "--witness ots requires",
        ));
    }
    for (others, part) in rows {
        let alone = site.check_with(&single, FACTS, &others);
        assert!(refused(&alone, 1).contains(part), "{alone:?}");
        for order in [&chains, &reversed] {
            let output = site.check_with(&site.candidates(order), FACTS, &others);
            assert_eq!(output, alone);
        }
    }
    assert!(!site.ledger.exists());

    // A stored revocation that does not authenticate stops the whole request.
    let mut ledger = SqliteLedger::open(&site.ledger).unwrap();
    let stored = verify_revocations(&[revocation(1, &chains[0][0])]).unwrap();
    let (_, stored) = stored.iter().next().unwrap();
    ledger.record_revocation(stored, &"00".repeat(64)).unwrap();
    drop(ledger);
    let before = fs::read(&site.ledger).unwrap();
    let alone = site.check(&single);
    let line = "error: ledger evaluation failed: ";
    assert!(refused(&alone, 1).starts_with(line), "{alone:?}");
    for order in [&chains, &reversed] {
        assert_eq!(site.check(&site.candidates(order)), alone);
    }
    assert_eq!(fs::read(&site.ledger).unwrap(), before);
}

#[test]
fn hf205_no_match_lists_every_candidate() {
    let site = Site::new();
    let condition = format!("WHERE resource.owner == \"CANARY-NAMED\"\n{TERMS}");
    let failing = vec![root_with(1, 3, "failing", &condition)];
    let foreign = root_with(4, 2, "foreign", TERMS);
    let foreign = vec![foreign.clone(), child(&foreign, 2, "bot")];
    let used = vec![root_with(1, 3, "used", "LIMIT 1 call\n")];
    let policy = site.policy(1);
    let facts =
        r#"{"resource.owner":"CANARY-GIVEN","resource.amount":7.654321,"note":"CANARY-NOTE"}"#;
    let given = operand("--chain", &site.files("used", &used));
    decided(&site.check_with(&given, facts, &[&policy]), 0);

    // The single-chain reasons, on copies: one of them quotes the values that must not appear.
    let alone = [&failing, &foreign].map(|chain| {
        let copy = site.copy();
        let given = operand("--chain", &copy.files("alone", chain));
        let output = copy.check_with(&given, facts, &[&policy]);
        decided(&output, 1)["reason"].as_str().unwrap().to_string()
    });
    assert!(alone[0].contains("CANARY-"), "{}", alone[0]);

    let mut expected = [
        json!({"chain_ids": ids(&failing), "code": "PredicateFailed"}),
        json!({"chain_ids": ids(&foreign), "code": "TrustPolicy", "denial": alone[1]}),
        json!({"chain_ids": ids(&used), "code": "CallQuotaExhausted"}),
    ];
    expected.sort_by_key(|entry| entry["chain_ids"][0].as_str().unwrap().to_string());
    let before = recorded(&site.ledger);
    let mut results = Vec::new();
    for order in permutations(&[failing, foreign, used]) {
        let copy = site.copy();
        let output = copy.check_with(&copy.candidates(&order), facts, &[&policy]);
        let shown = decided(&output, 1);
        let after = recorded(&copy.ledger);
        let ledger = SqliteLedger::open_existing(&copy.ledger).unwrap();
        let last = ledger.list_receipts().unwrap().pop().unwrap();
        let receipt = last.receipt().as_v2().unwrap();
        assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::PreGate));
        assert!(receipt.chain_ids().is_empty());
        let reason = last.reason().unwrap();
        let list = reason.strip_prefix("no_eligible_grant ").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(list).unwrap(),
            json!(expected)
        );
        let whole = json!({
            "verdict": "deny",
            "reason": reason,
            "receipt_hash": receipt.receipt_hash().to_string(),
            "candidates": expected,
        });
        assert_eq!(shown, whole);
        assert_eq!(after.frames.len(), before.frames.len() + 1);
        assert_eq!(after.counters, before.counters);
        for place in [text(&output.stdout), &format!("{after:?}")] {
            for value in ["CANARY", "7.654321"] {
                assert!(!place.contains(value), "{place}");
            }
        }
        results.push((output.stdout, after));
    }
    for result in &results {
        assert_eq!(result, &results[0]);
    }
}

#[test]
fn hf205_set_of_one_prints_what_the_chain_prints() {
    let shared = root(2, "shared");
    let condition = format!("WHERE resource.owner == \"lead\"\n{TERMS}");
    let conditional = vec![root_with(1, 3, "conditional", &condition)];
    let other = r#"{"resource.owner":"mallory","resource.amount":20.5}"#;
    let pair = vec![shared.clone(), child(&shared, 2, "bot")];
    let site = Site::new();
    let policies = [1, 4].map(|owner| site.policy(owner));
    for (chain, facts, trust, exit) in [
        (&pair, FACTS, "--unpinned", 0),
        (&pair, FACTS, &policies[0], 0),
        (&conditional, other, "--unpinned", 1),
        (&pair, FACTS, &policies[1], 1),
    ] {
        let (one, single) = (site.copy(), site.copy());
        let by_chain = operand("--chain", &single.files("chain", chain));
        let by_chain = single.check_with(&by_chain, facts, &[trust]);
        let grants = one.candidates(std::slice::from_ref(chain));
        let by_set = one.check_with(&grants, facts, &[trust]);
        let mut expected = decided(&by_chain, exit);
        if exit == 0 {
            expected["chain_ids"] = json!(ids(chain));
            assert_eq!(decided(&by_set, exit), expected);
        } else {
            assert_eq!(by_set, by_chain);
        }
        assert_eq!(recorded(&one.ledger), recorded(&single.ledger));
    }
}

#[test]
fn hf205_two_roots_stay_refused() {
    let roots = [root(3, "one"), root(3, "two")];
    let site = Site::new();
    let given = operand("--chain", &site.files("roots", &roots));
    let denied = decided(&site.check(&given), 1);
    assert_eq!(denied["verdict"], "deny");
    let reason = denied["reason"].as_str().unwrap();
    assert!(reason.contains("attenuation check failed"), "{reason}");
    decided(
        &site.check(&site.candidates(&roots.map(|root| vec![root]))),
        0,
    );
    assert_eq!(recorded(&site.ledger).frames.len(), 2);
}

/// A permit reached through candidates is checkpointed as any other, a no match is not, and a
/// witness that fails lets neither run.
#[cfg(all(feature = "witness-ots", unix))]
#[test]
fn hf205_witnesses_a_permit_and_not_a_no_match() {
    let (_client, path) = fake_ots::install_fake_ots_path();
    let site = Site::new();
    let grants = site.candidates(&[vec![root(3, "one")], vec![root(3, "two")]]);
    let check = |facts: &str, fail: &str| {
        let mut command = site.command();
        command.env("PATH", &path).env("FAKE_OTS_FAIL", fail);
        command.args(&grants).args(["--unpinned", "--witness=ots"]);
        command.args(["--action=pay.transfer", "--resource-kind=account"]);
        command.args(["--resource-id=ops-main", "--facts", facts]);
        command.output().unwrap()
    };
    let checkpoints = || {
        let log = site.dir.path().join("ledger.sqlite.checkpoints.jsonl");
        fs::read_to_string(log).unwrap_or_default().lines().count()
    };
    let above = r#"{"resource.amount":500.0}"#;
    let denied = decided(&check(above, "0"), 1);
    assert_eq!(denied["candidates"].as_array().unwrap().len(), 2);
    assert_eq!(checkpoints(), 0);
    let permit = decided(&check(FACTS, "0"), 0);
    assert_eq!(permit["verdict"], "permit");
    assert_eq!(checkpoints(), 1);
    decided(&check(above, "0"), 1);
    assert_eq!(checkpoints(), 1);

    let before = recorded(&site.ledger);
    let failed = check(FACTS, "1");
    let line = "error: ledger evaluation failed: ";
    assert!(refused(&failed, 1).starts_with(line), "{failed:?}");
    assert_eq!(recorded(&site.ledger), before);
    assert_eq!(checkpoints(), 1);

    let audit = Command::new(env!("CARGO_BIN_EXE_handfest"))
        .env("PATH", &path)
        .args(["audit", "--verify-witness", "--ledger"])
        .arg(&site.ledger)
        .output()
        .unwrap();
    let audit = decided(&audit, 0);
    assert_eq!(audit["verified_checkpoints"], 1);
    assert_eq!(audit["verified_receipts"], 3);
}

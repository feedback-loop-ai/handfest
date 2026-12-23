//! End-to-end CLI tests for signed domain profiles: `fmt`, `sign`, `verify`, `profile-preflight`
//! and the context-free `check` boundary (HF-201).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use handfest_anchors::{
    sign_mandate_with, sign_revocation_with, verify_chain, verify_revocation, Ed25519Keypair,
    SignedMandate,
};
use handfest_core::ast::{parse_rfc3339_utc, ActorDecl, Decimal, MandateId, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{authorize_profiled, ActionRequest, QuotaSnapshot, RevocationSnapshot};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef,
    ProfileRegistry,
};
use handfest_core::receipt::{ReceiptV2, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, Verdict};
use handfest_ledger::{RecordedDecision, SqliteLedger};
use serde_json::{json, Value};

const MAIL: &str = include_str!("../../../docs/examples/domain-profiles/mail-v1.json");
const MAIL_GRANT: &str = include_str!("../../../docs/examples/domain-profiles/mail-v1.handfest");
const OBJECT: &str = include_str!("../../../docs/examples/domain-profiles/object-storage-v1.json");
const OBJECT_GRANT: &str =
    include_str!("../../../docs/examples/domain-profiles/object-storage-v1.handfest");

const START: &str = "2026-11-26T10:00:00Z";
const END: &str = "2026-11-26T20:00:00Z";
const NOON: &str = "2026-11-26T12:00:00Z";
const TERMS: &str = "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"\nWHERE message.size >= 0\n  AND message.size <= 64\nLIMIT 5 calls";
const ARGUMENT: &str =
    "{\"code\":\"profile_invalid_argument\",\"message\":\"Invalid profile argument\"}\n";
const BIDI: char = '\u{202E}';

fn ts(value: &str) -> i64 {
    parse_rfc3339_utc(value).unwrap()
}

/// Actors by position in a chain: issuer, agent, delegate, second delegate.
fn actor(index: usize) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([[0x11; 32], [0x33; 32], [0x22; 32], [0x44; 32]][index])
}

fn pin(id: &str, body: &str) -> ProfileRef {
    ProfileRef::new(id, ProfileDigest::sha256(body.as_bytes())).unwrap()
}

fn mail_pin() -> ProfileRef {
    pin("mail.delivery.v1", MAIL)
}

fn operand(reference: &ProfileRef, path: &str) -> String {
    format!("{}@{}={path}", reference.id(), reference.digest())
}

fn edit(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "one occurrence of {from}");
    text.replacen(from, to, 1)
}

/// One hop of a chain fixture: its pin, hop budget and everything from ALLOW onward.
#[derive(Clone)]
struct Hop(Option<ProfileRef>, u32, String);

fn mail(hops: u32, terms: &str) -> Hop {
    Hop(Some(mail_pin()), hops, terms.into())
}

fn words(hops: &[Hop]) -> Vec<String> {
    let mut parent: Option<MandateId> = None;
    let mut out = Vec::new();
    for (i, Hop(profile, budget, terms)) in hops.iter().enumerate() {
        let profile = profile
            .as_ref()
            .map_or(String::new(), |profile| format!("PROFILE {profile}\n"));
        let link = parent.map_or(String::new(), |id| format!("PARENT {id}\n"));
        let unit = if *budget == 1 { "hop" } else { "hops" };
        let text = format!(
            "HANDFEST v1\n{profile}{link}FROM org \"A{i}\" (key: {})\nTO org \"A{}\" (key: {})\nDELEGATION max {budget} {unit}\n{terms}\n",
            actor(i).key_id(), i + 1, actor(i + 1).key_id()
        );
        parent = Some(parse_mandate(&text).unwrap().mandate_id());
        out.push(text);
    }
    out
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Isolated working directory holding the disposable keys and the mail definition.
struct Bench {
    dir: tempfile::TempDir,
}

impl Bench {
    fn new() -> Self {
        let bench = Self {
            dir: tempfile::TempDir::new().unwrap(),
        };
        for index in 0..4 {
            let key = serde_json::to_string(&actor(index).to_key_file()).unwrap();
            bench.put(&format!("key{index}.json"), &key);
        }
        bench.put("mail.json", MAIL);
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn put(&self, name: &str, text: &str) {
        fs::write(self.path(name), text).unwrap();
    }

    /// Writes one signed envelope per hop, issued below the CLI's own preflight.
    fn put_chain(&self, prefix: &str, hops: &[Hop]) -> Vec<String> {
        let mut names = Vec::new();
        for (i, text) in words(hops).iter().enumerate() {
            names.push(format!("{prefix}{i}.json"));
            self.put_signed(&names[i], text, i, "local-ed25519");
        }
        names
    }

    fn put_signed(&self, name: &str, text: &str, signer: usize, anchor: &str) {
        let signed = sign_mandate_with(&actor(signer), text, anchor, ts(START), ts(END)).unwrap();
        self.put(name, &serde_json::to_string(&signed).unwrap());
    }

    fn run<S: AsRef<str>>(&self, args: &[S]) -> Run {
        let out = Command::new(env!("CARGO_BIN_EXE_handfest"))
            .args(args.iter().map(AsRef::as_ref))
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        Run {
            code: out.status.code(),
            stdout: String::from_utf8(out.stdout).unwrap(),
            stderr: String::from_utf8(out.stderr).unwrap(),
        }
    }

    fn verify(&self, chain: &[String], extra: &[&str]) -> Run {
        let mut args = vec!["verify"];
        args.extend(chain.iter().map(String::as_str));
        args.extend(["--now", NOON]);
        args.extend(extra);
        self.run(&args)
    }

    fn sign(&self, draft: &str, extra: &[&str]) -> Run {
        let mut args = vec!["sign", "--mandate", draft];
        for (flag, default) in [
            ("--key", "key0.json"),
            ("--valid-from", START),
            ("--valid-until", END),
        ] {
            if !extra.contains(&flag) {
                args.extend([flag, default]);
            }
        }
        args.extend(extra);
        self.run(&args)
    }
}

impl Run {
    /// Requires exit 1, empty stdout and exactly `stderr`.
    #[track_caller]
    fn refused(&self, stderr: &str) {
        assert_eq!(
            (self.code, self.stdout.as_str(), self.stderr.as_str()),
            (Some(1), "", stderr)
        );
    }

    /// Requires a structured refusal and returns its message.
    #[track_caller]
    fn refused_with(&self, code: &str, hop: Option<usize>) -> String {
        assert_eq!(
            (self.code, self.stdout.as_str()),
            (Some(1), ""),
            "{}",
            self.stderr
        );
        let value: Value = serde_json::from_str(&self.stderr).expect(&self.stderr);
        let message = value["message"].as_str().unwrap().to_string();
        let mut expected = json!({ "code": code, "message": message });
        if let Some(hop) = hop {
            expected["hop"] = json!(hop);
        }
        assert_eq!(value, expected);
        assert_eq!(self.stderr.matches('\n').count(), 1);
        message
    }

    #[track_caller]
    fn succeeded(&self) -> &str {
        assert_eq!(
            (self.code, self.stderr.as_str()),
            (Some(0), ""),
            "{}",
            self.stdout
        );
        &self.stdout
    }
}

fn suppressed(code: &str, hop: Option<usize>) -> String {
    let hop = hop.map_or(String::new(), |hop| format!(",\"hop\":{hop}"));
    format!("{{\"code\":\"{code}\",\"message\":\"Unsafe diagnostic suppressed\"{hop}}}\n")
}

fn verified_object(hops: &[Hop]) -> Value {
    let ids: Vec<_> = words(hops)
        .iter()
        .map(|text| MandateId::sha256(text.as_bytes()).to_string())
        .collect();
    let mut value = json!({ "status": "verified", "hops": hops.len(), "chain_ids": ids });
    if let Some(profile) = &hops[0].0 {
        value["profile"] = json!({ "id": profile.id(), "digest": profile.digest().to_string() });
    }
    value
}

#[test]
fn checked_in_examples_format_sign_and_verify_with_their_exact_pin() {
    let bench = Bench::new();
    for (id, body, grant) in [
        ("mail.delivery.v1", MAIL, MAIL_GRANT),
        ("object.storage.v1", OBJECT, OBJECT_GRANT),
    ] {
        bench.put("profile=v1.json", body);
        bench.put("grant.hf", grant);
        assert_eq!(bench.run(&["fmt", "grant.hf"]).succeeded(), grant);
        // Paths split at the first equals sign only, and the dotted ID is kept whole.
        let option = operand(&pin(id, body), "profile=v1.json");
        let mandate = MandateId::sha256(grant.as_bytes());
        let signed = bench.sign("grant.hf", &["--profile", &option, "--out", "signed.json"]);
        assert_eq!(signed.succeeded(), format!("{mandate}\n"));
        let envelope: SignedMandate =
            serde_json::from_str(&fs::read_to_string(bench.path("signed.json")).unwrap()).unwrap();
        assert_eq!(envelope.canonical_words, grant);
        let printed = bench.sign("grant.hf", &["--profile", &option]);
        assert_eq!(
            printed.succeeded(),
            fs::read_to_string(bench.path("signed.json")).unwrap()
        );
        let chain = ["signed.json".to_string()];
        let verified = bench.verify(&chain, &["--profile", &option]);
        assert_eq!(
            serde_json::from_str::<Value>(verified.succeeded()).unwrap(),
            json!({
                "status": "verified",
                "hops": 1,
                "chain_ids": [mandate.to_string()],
                "profile": { "id": id, "digest": pin(id, body).digest().to_string() },
            })
        );
        bench
            .verify(&chain, &[])
            .refused_with("profile_context_required", None);
        bench
            .sign("grant.hf", &["--out", "none.json"])
            .refused_with("profile_context_required", None);
        assert!(!bench.path("none.json").exists());
        let draft = bench.run(&["profile-preflight", "--profile", &option, "--", "grant.hf"]);
        assert_eq!(
            draft.succeeded(),
            format!("{{\"draft_ids\":[\"{mandate}\"]}}\n")
        );
    }
}

#[test]
fn malformed_profile_operands_are_refused_before_any_input_is_read() {
    let bench = Bench::new();
    let digest = mail_pin().digest().to_string();
    let hex = digest.strip_prefix("sha256:").unwrap();
    let absent = operand(&mail_pin(), "absent.json");
    let bad = [
        String::new(),
        "mail".into(),
        format!("mail@{digest}"),
        format!("mail@{digest}="),
        format!("@{digest}=mail.json"),
        format!("mail:{digest}=mail.json"),
        format!("mail@{hex}=mail.json"),
        format!("mail@sha256:{}=mail.json", hex.to_uppercase()),
        format!("mail@sha256:{}=mail.json", &hex[1..]),
        format!("mail@sha256:{hex}0=mail.json"),
        format!("mail..v1@{digest}=mail.json"),
        format!(".mail.v1@{digest}=mail.json"),
        format!("mail.v1.@{digest}=mail.json"),
        format!("mail {digest}=mail.json"),
        format!("ma{BIDI}il@{digest}=mail.json"),
    ];
    for operand in &bad {
        for order in [
            vec!["--profile", operand],
            vec!["--profile", &absent, "--profile", operand],
            vec!["--profile", operand, "--profile", &absent],
        ] {
            bench.sign("absent.hf", &order).refused(ARGUMENT);
            bench.verify(&["absent".into()], &order).refused(ARGUMENT);
            let mut preflight = vec!["profile-preflight"];
            preflight.extend(&order);
            preflight.extend(["--", "absent.hf"]);
            bench.run(&preflight).refused(ARGUMENT);
        }
    }
    for args in [
        vec!["verify", "absent", "--profile"],
        vec!["profile-preflight", "--profile"],
        vec!["profile-preflight", "--profile", &absent],
    ] {
        assert_eq!(bench.run(&args).code, Some(2), "{args:?}");
    }
    assert_eq!(bench.sign("absent.hf", &["--profile"]).code, Some(2));
}

/// Operand lists that fail as a whole, with the code each must give in either order.
fn catalog_refusals(bench: &Bench) -> Vec<(Vec<String>, &'static str)> {
    bench.put("object.json", OBJECT);
    bench.put("spaced.json", &format!("{MAIL} "));
    let invalid = edit(OBJECT, "\"unit\": \"bytes\"", "\"unit\": 7");
    bench.put("invalid.json", &invalid);
    bench.put("broken.json", "{ \"schema\"");
    fs::write(bench.path("binary.json"), b"\xff{}").unwrap();

    let good = operand(&mail_pin(), "mail.json");
    let other = operand(&pin("object.storage.v1", OBJECT), "object.json");
    let unknown = pin("mail.delivery.v2", MAIL);
    let binary = ProfileRef::new("raw", ProfileDigest::sha256(b"\xff{}")).unwrap();
    vec![
        (
            vec![good.clone(), good.clone()],
            "profile_duplicate_reference",
        ),
        (
            vec![good.clone(), operand(&mail_pin(), "absent.json")],
            "profile_duplicate_reference",
        ),
        (
            vec![operand(&mail_pin(), "absent.json"), good.clone()],
            "profile_duplicate_reference",
        ),
        (
            vec![operand(&mail_pin(), "absent.json")],
            "profile_read_failed",
        ),
        (
            vec![operand(&mail_pin(), "spaced.json")],
            "profile_digest_mismatch",
        ),
        (
            vec![
                good.clone(),
                operand(&pin("object.storage.v1", OBJECT), "mail.json"),
            ],
            "profile_digest_mismatch",
        ),
        (
            vec![
                good.clone(),
                operand(&pin("object.storage.v1", &invalid), "invalid.json"),
            ],
            "profile_invalid_definition",
        ),
        (
            vec![
                good.clone(),
                operand(&pin("x", "{ \"schema\""), "broken.json"),
            ],
            "profile_invalid_definition",
        ),
        (
            vec![good.clone(), operand(&pin("x", "other"), "broken.json")],
            "profile_digest_mismatch",
        ),
        (
            vec![good.clone(), operand(&binary, "binary.json")],
            "profile_invalid_definition",
        ),
        (
            vec![good.clone(), operand(&pin("raw", "other"), "binary.json")],
            "profile_digest_mismatch",
        ),
        (vec![other.clone()], "profile_unknown_id"),
        (
            vec![operand(&unknown, "mail.json")],
            "profile_invalid_definition",
        ),
    ]
}

#[test]
fn a_catalog_is_accepted_or_refused_as_a_whole() {
    let bench = Bench::new();
    let grant = words(&[mail(0, TERMS)]).remove(0);
    bench.put("grant.hf", &grant);
    let chain = bench.put_chain("c", &[mail(0, TERMS)]);
    let good = operand(&mail_pin(), "mail.json");
    let other = operand(&pin("object.storage.v1", OBJECT), "object.json");
    for (operands, code) in catalog_refusals(&bench) {
        let mut reversed = operands.clone();
        reversed.reverse();
        for operands in [operands, reversed] {
            let options: Vec<&str> = operands
                .iter()
                .flat_map(|operand| ["--profile", operand])
                .collect();
            let mut sign = options.clone();
            sign.extend(["--out", "none.json"]);
            bench.sign("grant.hf", &sign).refused_with(code, None);
            assert!(!bench.path("none.json").exists());
            bench.verify(&chain, &options).refused_with(code, None);
            let mut preflight = vec!["profile-preflight"];
            preflight.extend(&options);
            preflight.extend(["--", "grant.hf"]);
            bench.run(&preflight).refused_with(code, None);
        }
    }
    let revised = edit(MAIL, "One sending mailbox", "One outgoing mailbox");
    bench.put("revised.json", &revised);
    let revision = operand(&pin("mail.delivery.v1", &revised), "revised.json");
    bench
        .verify(&chain, &["--profile", &revision])
        .refused_with("profile_unknown_revision", None);
    for options in [
        vec![
            "--profile",
            &good,
            "--profile",
            &revision,
            "--profile",
            &other,
        ],
        vec![
            "--profile",
            &other,
            "--profile",
            &revision,
            "--profile",
            &good,
        ],
    ] {
        let verified = bench.verify(&chain, &options);
        let value: Value = serde_json::from_str(verified.succeeded()).unwrap();
        assert_eq!(value, verified_object(&[mail(0, TERMS)]));
        bench.sign("grant.hf", &options).succeeded();
    }
}

#[test]
fn draft_text_is_never_echoed_when_it_is_unsafe_to_review() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let grant = words(&[mail(0, TERMS)]).remove(0);
    let fmt_and_sign = |name: &str| {
        (
            bench.run(&["fmt", name]),
            bench.sign(
                name,
                &[
                    "--profile",
                    &good,
                    "--key",
                    "absent.json",
                    "--out",
                    "none.json",
                ],
            ),
        )
    };

    // Valid syntax with a forbidden scalar in the free suffix of one canonical selector.
    let hidden = edit(
        &grant,
        "mailbox/dispatch",
        &format!("mailbox/dispatch{BIDI}"),
    );
    bench.put("hidden.hf", &hidden);
    let (fmt, sign) = fmt_and_sign("hidden.hf");
    for run in [fmt, sign] {
        let message = run.refused_with("profile_unsafe_review_text", None);
        assert!(!message.contains(BIDI));
    }
    // The same scalar in unprofiled words keeps the legacy output.
    let legacy = Hop(
        None,
        0,
        TERMS.replace("dispatch", &format!("dispatch{BIDI}")),
    );
    let legacy = words(&[legacy]).remove(0);
    bench.put("legacy.hf", &legacy);
    assert_eq!(bench.run(&["fmt", "legacy.hf"]).succeeded(), legacy);
    bench
        .sign("legacy.hf", &["--out", "legacy.json"])
        .succeeded();

    // Syntax errors that would quote a payload, with and without a parsed profile.
    for bad in [
        format!("{grant}TRAILER {BIDI}\n"),
        format!("{grant}TRAILER \u{1b}[2J\n"),
        format!("HANDFEST v1{BIDI}\n"),
        "HANDFEST v2\u{7}\n".to_string(),
    ] {
        bench.put("bad.hf", &bad);
        let (fmt, sign) = fmt_and_sign("bad.hf");
        for run in [fmt, sign] {
            run.refused(&suppressed("draft_parse_failed", None));
        }
    }
    let absent = format!("absent{BIDI}.hf");
    let (fmt, sign) = fmt_and_sign(&absent);
    for run in [fmt, sign] {
        run.refused(&suppressed("input_read_failed", None));
    }
    // Safe diagnostics keep their established wording.
    bench.put("bad.hf", "HANDFEST v2\n");
    let (fmt, sign) = fmt_and_sign("bad.hf");
    fmt.refused("error: parse error: line 1: expected 'HANDFEST v1', found 'HANDFEST v2'\n");
    sign.refused("error: invalid mandate: line 1: expected 'HANDFEST v1', found 'HANDFEST v2'\n");
    assert!(!bench.path("none.json").exists());

    let visible = edit(&grant, "\"A0\"", "\"Søren 東京\"");
    bench.put("visible.hf", &visible);
    assert_eq!(bench.run(&["fmt", "visible.hf"]).succeeded(), visible);
    let signed = bench.sign("visible.hf", &["--profile", &good]);
    let envelope: SignedMandate = serde_json::from_str(signed.succeeded()).unwrap();
    assert_eq!(envelope.canonical_words, visible);
}

#[test]
fn profiled_signing_settles_vocabulary_times_and_anchor_before_the_key() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let grant = words(&[mail(0, TERMS)]).remove(0);
    bench.put("grant.hf", &grant);
    bench.put(
        "odd.hf",
        &edit(&grant, "ALLOW mail.send", "ALLOW mail.archive"),
    );
    let absent_key = fs::read_to_string(bench.path("absent.json")).unwrap_err();
    let key_error = format!("error: failed to read 'absent.json': {absent_key}\n");
    let sign = |draft: &str, extra: &[&str]| {
        let mut args = vec![
            "--profile",
            good.as_str(),
            "--key",
            "absent.json",
            "--out",
            "none.json",
        ];
        args.extend(extra);
        bench.sign(draft, &args)
    };

    // Each refusal carries every later fault too, so the order of the checks is visible.
    let later = ["--valid-from", "tomorrow", "--anchor-id", ""];
    sign("odd.hf", &later).refused_with("profile_undeclared_action", None);
    let later = [
        "--valid-from",
        "tomorrow",
        "--valid-until",
        "never",
        "--anchor-id",
        "",
    ];
    sign("grant.hf", &later).refused("error: invalid --valid-from 'tomorrow': expected RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ) or Unix seconds\n");
    sign("grant.hf", &["--valid-until", "253402300800", "--anchor-id", ""]).refused("error: --valid-until timestamp 253402300800 outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z\n");
    for flag in ["--valid-from", "--valid-until"] {
        sign("grant.hf", &[flag, &format!("2026{BIDI}")])
            .refused(&suppressed("invalid_timestamp_argument", None));
    }
    sign("grant.hf", &["--valid-from", "2", "--valid-until", "1"]).refused("error: failed to sign mandate: invalid validity window [2..1): valid_from must be less than or equal to valid_until\n");
    sign("grant.hf", &["--anchor-id", ""])
        .refused("error: failed to sign mandate: invalid anchor_id: anchor_id must not be empty\n");
    sign("grant.hf", &["--anchor-id", "a\tb"]).refused("error: failed to sign mandate: invalid anchor_id: anchor_id must not contain control characters\n");
    sign("grant.hf", &["--anchor-id", &format!("desk{BIDI}")])
        .refused_with("profile_unsafe_review_text", None);
    sign("grant.hf", &[]).refused(&key_error);
    assert!(!bench.path("none.json").exists());

    // Equal endpoints are a signable, empty window.
    let equal = bench.sign(
        "grant.hf",
        &[
            "--profile",
            &good,
            "--valid-from",
            "2",
            "--valid-until",
            "2",
            "--anchor-id",
            "büro-1",
        ],
    );
    let equal: SignedMandate = serde_json::from_str(equal.succeeded()).unwrap();
    assert_eq!((equal.valid_from, equal.valid_until), (2, 2));
    assert_eq!(
        equal,
        sign_mandate_with(&actor(0), &grant, "büro-1", 2, 2).unwrap()
    );
}

#[test]
fn authentication_and_structure_are_settled_before_the_catalog_is_opened() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let absent = operand(&mail_pin(), "absent.json");
    let object = pin("object.storage.v1", OBJECT);
    let cased = pin("Mail.delivery.v1", MAIL);
    let revised = pin("mail.delivery.v1", "another body");
    let legacy = |hops| Hop(None, hops, TERMS.into());
    let other = |profile: &ProfileRef, hops| Hop(Some(profile.clone()), hops, TERMS.into());
    let wide = "ALLOW mail.send\nON mailbox \"mailbox/*\"\nWHERE message.size >= 0\n  AND message.size <= 64\nLIMIT 5 calls";
    let mismatches: Vec<(Vec<Hop>, usize)> = vec![
        (vec![legacy(1), mail(0, TERMS)], 0),
        (vec![mail(1, TERMS), legacy(0)], 0),
        (vec![mail(1, TERMS), other(&object, 0)], 0),
        (vec![mail(1, TERMS), other(&cased, 0)], 0),
        (vec![mail(1, TERMS), other(&revised, 0)], 0),
        (vec![mail(2, TERMS), mail(1, TERMS), legacy(0)], 1),
        (
            vec![mail(2, TERMS), other(&revised, 1), other(&revised, 0)],
            0,
        ),
        // The pin is compared before the terms, so a widening child still reports the pin.
        (vec![mail(1, TERMS), Hop(None, 0, wide.into())], 0),
    ];
    for (hops, link) in &mismatches {
        let chain = bench.put_chain("m", hops);
        for extra in [vec![], vec!["--profile", &absent], vec!["--profile", &good]] {
            let message = bench
                .verify(&chain, &extra)
                .refused_with("profile_mismatch", Some(*link));
            for hop in &hops[*link..=link + 1] {
                let shown = hop
                    .0
                    .as_ref()
                    .map_or("pins no profile".into(), ToString::to_string);
                assert!(message.contains(&shown), "{message}");
            }
        }
    }

    // A hop overflow precedes the pin, and an earlier link precedes a later one.
    let overflow = bench.put_chain("o", &[mail(1, TERMS), legacy(1)]);
    bench.verify(&overflow, &["--profile", &absent]).refused("error: attenuation check failed at hop 0 -> 1: delegation hop overflow: parent allows max 1, child claims 1\n");
    let early = bench.put_chain("e", &[mail(2, TERMS), mail(1, wide), legacy(0)]);
    bench.verify(&early, &["--profile", &absent]).refused("error: attenuation check failed at hop 0 -> 1: resource 'mailbox \"mailbox/*\"' is not subsumed by parent ON list\n");
    let narrow = "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"\nWHERE message.size >= 0\n  AND message.size <= 64\nLIMIT 4 calls";
    for terms in [
        TERMS.replace("mail.send", "mail.read, mail.send"),
        TERMS.replace("<= 64", "<= 65"),
        TERMS.replace("LIMIT 5", "LIMIT 6"),
    ] {
        let chain = bench.put_chain("w", &[mail(1, TERMS), mail(0, &terms)]);
        let run = bench.verify(&chain, &["--profile", &absent]);
        assert_eq!((run.code, run.stdout.as_str()), (Some(1), ""));
        let prefix = "error: attenuation check failed at hop 0 -> 1: ";
        assert!(run.stderr.starts_with(prefix), "{}", run.stderr);
    }

    // A signature fault at the last hop precedes the missing definition.
    let hops = [mail(1, TERMS), mail(0, narrow)];
    let chain = bench.put_chain("s", &hops);
    let intact = fs::read_to_string(bench.path(&chain[1])).unwrap();
    let mut forged: SignedMandate = serde_json::from_str(&intact).unwrap();
    let flipped = if forged.signature_hex.ends_with('0') {
        "1"
    } else {
        "0"
    };
    forged.signature_hex.replace_range(127.., flipped);
    bench.put(&chain[1], &serde_json::to_string(&forged).unwrap());
    bench.verify(&chain, &["--profile", &absent]).refused("error: signature verification failed: chain hop 1: invalid anchor signature: signature error\n");
    bench.put(&chain[1], &intact);
    let message = bench
        .verify(&chain, &["--profile", &absent])
        .refused_with("profile_read_failed", None);
    assert!(message.starts_with("failed to read 'absent.json': "));
    let verified = bench.verify(&chain, &["--profile", &good]);
    assert_eq!(
        serde_json::from_str::<Value>(verified.succeeded()).unwrap(),
        verified_object(&hops)
    );
}

#[test]
fn unsafe_verify_diagnostics_keep_their_category_and_position() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let extra = ["--profile", good.as_str()];
    let hops = [mail(1, TERMS), mail(0, TERMS)];
    let chain = bench.put_chain("c", &hops);
    for hop in 0..2 {
        let intact = fs::read_to_string(bench.path(&chain[hop])).unwrap();
        for (tail, unsafe_text) in [
            (format!("TRAILER {BIDI}\n"), true),
            ("TRAILER\n".into(), false),
        ] {
            let mut envelope: SignedMandate = serde_json::from_str(&intact).unwrap();
            envelope.canonical_words.push_str(&tail);
            bench.put(&chain[hop], &serde_json::to_string(&envelope).unwrap());
            let run = bench.verify(&chain, &extra);
            if unsafe_text {
                run.refused(&suppressed("signature_verification_failed", Some(hop)));
            } else {
                let prefix = format!("error: signature verification failed: chain hop {hop}: ");
                assert!(run.stderr.starts_with(&prefix), "{}", run.stderr);
            }
        }
        bench.put(&chain[hop], &intact);
    }
    let hidden = TERMS.replace("dispatch", &format!("dispatch{BIDI}"));
    for link in 0..2 {
        let mut hops = [mail(2, TERMS), mail(1, TERMS), mail(0, TERMS)];
        hops[link + 1].2.clone_from(&hidden);
        let wide = bench.put_chain("w", &hops);
        bench
            .verify(&wide, &extra)
            .refused(&suppressed("attenuation_failed", Some(link)));
    }
    let unsafe_single = bench.put_chain("u", &[mail(1, &hidden)]);
    bench
        .verify(&unsafe_single, &extra)
        .refused_with("profile_unsafe_review_text", Some(0));

    // The anchor label is signed metadata outside the words, and is checked as well.
    let texts = words(&hops);
    bench.put_signed("label0.json", &texts[0], 0, "root-é");
    bench.put_signed("label1.json", &texts[1], 1, &format!("child-{BIDI}é"));
    let labelled = ["label0.json".to_string(), "label1.json".to_string()];
    bench
        .verify(&labelled, &extra)
        .refused_with("profile_unsafe_review_text", Some(1));
    bench.put_signed("label1.json", &texts[1], 1, "child-é");
    bench.verify(&labelled, &extra).succeeded();

    let unnamed = format!("absent{BIDI}.json");
    let read = suppressed("input_read_failed", None);
    bench
        .verify(std::slice::from_ref(&unnamed), &extra)
        .refused(&read);
    let path = operand(&mail_pin(), &unnamed);
    bench
        .verify(&chain, &["--profile", &path])
        .refused(&suppressed("profile_read_failed", None));
    bench
        .verify(&chain, &["--profile", &good, "--revocation", &unnamed])
        .refused(&read);
    bench
        .verify(&chain, &["--profile", &good, "--ledger", &unnamed])
        .refused(&suppressed("ledger_read_failed", None));
    let mut args = vec!["verify", chain[0].as_str(), chain[1].as_str()];
    args.extend(extra);
    args.extend(["--now", "2026\u{202E}"]);
    bench
        .run(&args)
        .refused(&suppressed("invalid_timestamp_argument", None));
    bench.verify(&chain, &extra).succeeded();
}

#[test]
fn every_grant_in_an_authentic_chain_must_fit_the_definition() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let odd = TERMS.replace(
        "message.size >= 0",
        "message.age >= 0\n  AND message.size >= 0",
    );
    let hops = [mail(2, TERMS), mail(1, &odd), mail(0, &odd)];
    for (hops, hop) in [(hops.to_vec(), 1), (vec![mail(1, &odd), mail(0, &odd)], 0)] {
        let chain = bench.put_chain("v", &hops);
        bench
            .verify(&chain, &["--profile", &good])
            .refused_with("profile_undeclared_field", Some(hop));
    }
    let hops = [mail(2, TERMS), mail(1, TERMS), mail(0, TERMS)];
    let chain = bench.put_chain("v", &hops);
    let run = bench.verify(&chain, &["--profile", &good]);
    let value: Value = serde_json::from_str(run.succeeded()).unwrap();
    assert_eq!(value, verified_object(&hops));
}

/// Runs `profile-preflight` over drafts written root first.
fn preflight(bench: &Bench, texts: &[String], profile: Option<&str>) -> Run {
    let mut args = vec!["profile-preflight".to_string()];
    if let Some(profile) = profile {
        args.extend(["--profile".into(), profile.into()]);
    }
    args.push("--".into());
    for (hop, text) in texts.iter().enumerate() {
        bench.put(&format!("d{hop}.hf"), text);
        args.push(format!("d{hop}.hf"));
    }
    bench.run(&args)
}

#[test]
fn preflight_checks_an_ordered_unsigned_chain_and_names_the_failing_hop() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let absent = operand(&mail_pin(), "absent.json");
    let chain = words(&[mail(2, TERMS), mail(1, TERMS), mail(0, TERMS)]);
    for count in 1..=3 {
        let ids: Vec<_> = chain[..count]
            .iter()
            .map(|text| format!("\"{}\"", MandateId::sha256(text.as_bytes())))
            .collect();
        assert_eq!(
            preflight(&bench, &chain[..count], Some(&good)).succeeded(),
            format!("{{\"draft_ids\":[{}]}}\n", ids.join(","))
        );
    }

    preflight(&bench, &chain, None).refused_with("profile_context_required", None);
    preflight(&bench, &chain, Some(&absent)).refused_with("profile_read_failed", None);
    let odd = format!("{TERMS}\n  AND 9.0 USD sum(message.cost)");
    let odd = words(&[mail(1, &odd), mail(0, &odd)]);
    preflight(&bench, &odd, Some(&good)).refused_with("profile_undeclared_field", Some(0));
    let missing = bench.run(&[
        "profile-preflight",
        "--profile",
        &good,
        "--",
        "d0.hf",
        "no.hf",
    ]);
    let missing_text = fs::read_to_string(bench.path("no.hf")).unwrap_err();
    missing.refused(&format!("error: failed to read 'no.hf': {missing_text}\n"));
}

#[test]
fn preflight_refuses_what_the_drafts_decide_before_the_catalog() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let absent = operand(&mail_pin(), "absent.json");
    let chain = words(&[mail(2, TERMS), mail(1, TERMS), mail(0, TERMS)]);
    // Everything decidable from the drafts is refused with no usable definition at hand.
    let wide = TERMS.replace("dispatch", "*");
    let hidden = TERMS.replace("dispatch", &format!("dispatch{BIDI}"));
    let legacy = |hops| Hop(None, hops, TERMS.into());
    let mut spaced = chain.clone();
    spaced[1] = edit(
        &chain[1],
        "WHERE message.size >= 0\n  AND message.size <= 64",
        "WHERE message.size <= 64\n  AND message.size >= 0",
    );
    let mut unsafe_tail = chain.clone();
    unsafe_tail[2].push_str(&format!("TRAILER {BIDI}\n"));
    let stale = vec![
        chain[0].clone(),
        words(&[mail(3, TERMS), mail(1, TERMS)]).remove(1),
    ];
    let cases: Vec<(Vec<String>, &str, Option<usize>)> = vec![
        (spaced, "draft_parse_failed", Some(1)),
        (unsafe_tail.clone(), "draft_parse_failed", Some(2)),
        (
            words(&[mail(1, TERMS), mail(0, &hidden)]),
            "profile_unsafe_review_text",
            Some(1),
        ),
        (
            words(&[mail(1, TERMS), mail(0, &wide)]),
            "attenuation_failed",
            Some(0),
        ),
        (
            words(&[mail(2, TERMS), mail(1, TERMS), mail(0, &wide)]),
            "attenuation_failed",
            Some(1),
        ),
        (
            words(&[mail(1, TERMS), legacy(0)]),
            "profile_mismatch",
            Some(0),
        ),
        (
            words(&[legacy(1), mail(0, TERMS)]),
            "profile_mismatch",
            Some(0),
        ),
        (stale, "attenuation_failed", Some(0)),
        (vec![chain[1].clone()], "attenuation_failed", Some(0)),
        (
            words(&[legacy(1), legacy(0)]),
            "profile_binding_required",
            None,
        ),
    ];
    for (texts, code, hop) in &cases {
        for profile in [None, Some(absent.as_str()), Some(good.as_str())] {
            let message = preflight(&bench, texts, profile).refused_with(code, *hop);
            assert_eq!(
                message == "Unsafe diagnostic suppressed",
                *texts == unsafe_tail
            );
        }
    }
}

/// Fields of one revocation statement; the target is chosen by the test.
struct Statement {
    signer: usize,
    effective: &'static str,
    window: (&'static str, &'static str),
    reason: &'static str,
}

impl Statement {
    fn write(&self, bench: &Bench, name: &str, target: RevocationTarget) -> SignedStatement {
        let key = actor(self.signer).key_id();
        let by = ActorDecl::new(
            ActorKind::Org,
            "Desk",
            key,
            std::collections::BTreeMap::new(),
        );
        let effective = ts(self.effective);
        let ast =
            RevocationAst::new(by.unwrap(), target, effective, Some(self.reason.into())).unwrap();
        let text = render_canonical_revocation(&ast);
        let (from, until) = (ts(self.window.0), ts(self.window.1));
        let signed = sign_revocation_with(&actor(self.signer), &text, "desk", from, until).unwrap();
        bench.put(name, &serde_json::to_string(&signed).unwrap());
        SignedStatement {
            id: ast.try_revocation_id().unwrap().to_string(),
            signed,
        }
    }
}

struct SignedStatement {
    id: String,
    signed: handfest_anchors::SignedRevocation,
}

fn store(ledger: &Path, statements: &[&SignedStatement]) {
    let mut ledger = SqliteLedger::open(ledger).unwrap();
    for statement in statements {
        let verified = verify_revocation(&statement.signed).unwrap();
        ledger
            .record_revocation(&verified, &statement.signed.signature_hex)
            .unwrap();
    }
}

#[test]
fn profiled_verify_applies_authenticated_revocations_from_files_and_ledger() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let hops = [mail(1, TERMS), mail(0, TERMS)];
    let chain = bench.put_chain("c", &hops);
    let ids: Vec<_> = words(&hops)
        .iter()
        .map(|text| MandateId::sha256(text.as_bytes()))
        .collect();
    let verify = |now: &str, extra: &[&str]| {
        let mut args = vec![
            "verify",
            &chain[0],
            &chain[1],
            "--profile",
            &good,
            "--now",
            now,
        ];
        args.extend(extra);
        bench.run(&args)
    };
    let early = Statement {
        signer: 0,
        effective: "2026-11-26T11:00:00Z",
        window: ("2026-11-26T09:00:00Z", "2026-11-26T11:30:00Z"),
        reason: "early",
    };
    let late = Statement {
        effective: "2026-11-26T11:30:00Z",
        window: ("2026-11-26T10:30:00Z", "2026-11-26T19:00:00Z"),
        reason: "late",
        ..early
    };
    let targets = [
        RevocationTarget::Mandate(ids[0]),
        RevocationTarget::Mandate(ids[1]),
        RevocationTarget::Key(actor(0).key_id()),
    ];
    for (target, hop) in targets.into_iter().zip([0, 1, 0]) {
        // Only the hop's own issuer is an authority for its mandate.
        let signer = hop;
        let early = Statement { signer, ..early }.write(&bench, "early.json", target.clone());
        let late = Statement { signer, ..late }.write(&bench, "late.json", target.clone());
        let ledgers: Vec<_> = [&early, &late]
            .iter()
            .enumerate()
            .map(|(i, statement)| {
                let name = format!("{i}-{}.db", statement.id.replace(':', "-"));
                store(&bench.path(&name), &[statement]);
                name
            })
            .collect();
        let (early_file, late_file) = (
            ["--revocation", "early.json"],
            ["--revocation", "late.json"],
        );
        for sources in [
            [early_file, late_file],
            [late_file, early_file],
            [early_file, early_file],
            [early_file, ["--ledger", &ledgers[1]]],
            [late_file, ["--ledger", &ledgers[0]]],
            [early_file, ["--ledger", &ledgers[0]]],
        ] {
            let sources = sources.concat();
            verify("2026-11-26T10:59:59Z", &sources).succeeded();
            // At onset, and after the winning statement's own proof has expired.
            for now in ["2026-11-26T11:00:00Z", "2026-11-26T19:30:00Z"] {
                let run = verify(now, &sources);
                assert_eq!((run.code, run.stdout.as_str()), (Some(1), ""));
                assert!(
                    run.stderr.starts_with("error: mandate chain revoked: "),
                    "{}",
                    run.stderr
                );
                assert!(run.stderr.contains(&early.id) && !run.stderr.contains(&late.id));
                assert!(run.stderr.contains(&format!("hop {hop}")), "{}", run.stderr);
            }
        }
        let run = verify("2026-11-26T11:30:00Z", &late_file);
        assert!(run.stderr.contains(&late.id), "{}", run.stderr);
    }
    // An authentic statement by a stranger to the chain has no authority over it.
    Statement { signer: 3, ..early }.write(
        &bench,
        "stranger.json",
        RevocationTarget::Mandate(ids[0]),
    );
    verify(NOON, &["--revocation", "stranger.json"]).succeeded();
}

#[test]
fn verify_judges_revocations_at_the_present_when_no_time_is_given() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let hops = [mail(1, TERMS), mail(0, TERMS)];
    let chain = bench.put_chain("c", &hops);
    let root = MandateId::sha256(words(&hops)[0].as_bytes());
    // The present time decides: long after one onset and long before the other.
    for (name, effective, until, revoked) in [
        (
            "past.json",
            "2001-01-01T00:00:00Z",
            "2002-01-01T00:00:00Z",
            true,
        ),
        (
            "future.json",
            "9998-01-01T00:00:00Z",
            "9999-01-01T00:00:00Z",
            false,
        ),
    ] {
        let window = ("2000-01-01T00:00:00Z", until);
        let statement = Statement {
            effective,
            window,
            signer: 0,
            reason: name,
        };
        let id = statement
            .write(&bench, name, RevocationTarget::Mandate(root))
            .id;
        let run = bench.run(&[
            "verify",
            &chain[0],
            &chain[1],
            "--profile",
            &good,
            "--revocation",
            name,
        ]);
        assert_eq!(run.code, Some(i32::from(revoked)), "{}", run.stderr);
        assert_eq!(run.stderr.contains(&id), revoked, "{}", run.stderr);
    }
}

#[test]
fn one_invalid_revocation_discards_the_whole_collection() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let chain = bench.put_chain("c", &[mail(0, TERMS)]);
    let id = MandateId::sha256(words(&[mail(0, TERMS)])[0].as_bytes());
    // Not yet effective at the evaluation time, so only authentication can refuse.
    let statement = Statement {
        signer: 0,
        effective: "2026-11-26T18:00:00Z",
        window: (START, END),
        reason: "closing",
    };
    let valid = statement.write(&bench, "valid.json", RevocationTarget::Mandate(id));
    let verify = |extra: &[&str]| {
        let mut args = vec!["--profile", good.as_str()];
        args.extend(extra);
        bench.verify(&chain, &args)
    };
    verify(&["--revocation", "valid.json"]).succeeded();

    let mut forged = valid.signed.clone();
    let flipped = if forged.signature_hex.ends_with('0') {
        "1"
    } else {
        "0"
    };
    forged.signature_hex.replace_range(127.., flipped);
    bench.put("forged.json", &serde_json::to_string(&forged).unwrap());
    let refusal = "error: revocation signature verification failed for 'forged.json': invalid anchor signature: signature error\n";
    for pair in [["valid.json", "forged.json"], ["forged.json", "valid.json"]] {
        verify(&["--revocation", pair[0], "--revocation", pair[1]]).refused(refusal);
    }
    let mut hidden = valid.signed.clone();
    hidden
        .canonical_words
        .push_str(&format!("TRAILER {BIDI}\n"));
    bench.put("hidden.json", &serde_json::to_string(&hidden).unwrap());
    verify(&["--revocation", "hidden.json"])
        .refused(&suppressed("revocation_verification_failed", None));
    bench.put("shape.json", "{}");
    let run = verify(&["--revocation", "shape.json"]);
    let prefix = "error: invalid SignedRevocation JSON in 'shape.json': ";
    assert!(run.stderr.starts_with(prefix), "{}", run.stderr);

    // The ledger stores the projection and its signature; `verify` authenticates both again.
    store(&bench.path("valid.db"), &[&valid]);
    verify(&["--ledger", "valid.db"]).succeeded();
    let verified = verify_revocation(&valid.signed).unwrap();
    SqliteLedger::open(bench.path("forged.db"))
        .unwrap()
        .record_revocation(&verified, &forged.signature_hex)
        .unwrap();
    for file in [&[][..], &["--revocation", "valid.json"]] {
        let mut args = vec!["--ledger", "forged.db"];
        args.extend(file);
        verify(&args).refused(&format!("error: stored revocation {} failed cryptographic verification: invalid anchor signature: signature error\n", valid.id));
    }
    let missing = fs::read_to_string(bench.path("absent.db")).unwrap_err();
    verify(&["--ledger", "absent.db"]).refused(&format!("error: failed to open ledger 'absent.db': ledger not found: read-only ledger 'absent.db' not found: {missing}\n"));
}

#[test]
fn verify_judges_every_stored_revocation_and_not_only_the_first() {
    let bench = Bench::new();
    let good = operand(&mail_pin(), "mail.json");
    let chain = bench.put_chain("c", &[mail(0, TERMS)]);
    let id = MandateId::sha256(words(&[mail(0, TERMS)])[0].as_bytes());
    let verify = |ledger: &str| bench.verify(&chain, &["--profile", &good, "--ledger", ledger]);
    let pending = Statement {
        signer: 0,
        effective: "2026-11-26T18:00:00Z",
        window: (START, END),
        reason: "pending",
    };
    let in_force = Statement {
        effective: "2026-11-26T11:00:00Z",
        reason: "in force",
        ..pending
    }
    .write(&bench, "in-force.json", RevocationTarget::Mandate(id));
    let pending = pending.write(&bench, "pending.json", RevocationTarget::Mandate(id));
    store(&bench.path("pending.db"), &[&pending]);
    verify("pending.db").succeeded();

    for (name, rows) in [
        ("last.db", [&pending, &in_force]),
        ("first.db", [&in_force, &pending]),
    ] {
        store(&bench.path(name), &rows);
        let run = verify(name);
        assert_eq!((run.code, run.stdout.as_str()), (Some(1), ""), "{name}");
        assert!(
            run.stderr.starts_with("error: mandate chain revoked: ")
                && run.stderr.contains(&in_force.id),
            "{name}: {}",
            run.stderr
        );
    }

    // The second row carries the signature of the first, so only authentication can refuse it.
    store(&bench.path("bad.db"), &[&pending]);
    SqliteLedger::open(bench.path("bad.db"))
        .unwrap()
        .record_revocation(
            &verify_revocation(&in_force.signed).unwrap(),
            &pending.signed.signature_hex,
        )
        .unwrap();
    verify("bad.db").refused(&format!("error: stored revocation {} failed cryptographic verification: invalid anchor signature: signature error\n", in_force.id));
}

struct Checked {
    verdict: Value,
    receipts: Vec<RecordedDecision>,
}

/// Runs the real `check` between two integrity-verified receipt listings of its ledger.
fn check(bench: &Bench, ledger: &str, chain: &[String], request: &[&str], now: &str) -> Checked {
    let path = bench.path(ledger);
    let before = SqliteLedger::open(&path).unwrap().list_receipts().unwrap();
    let agent = actor(chain.len()).key_id().to_string();
    let mut args = vec![
        "check",
        "--unpinned",
        "--ledger",
        ledger,
        "--actor-key",
        &agent,
        "--now",
        now,
    ];
    args.extend(request);
    args.push("--chain");
    args.extend(chain.iter().map(String::as_str));
    let run = bench.run(&args);
    assert_eq!(run.stderr, "");
    let verdict: Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(run.code, Some(i32::from(verdict["verdict"] != "permit")));
    // The listing audits every quota row against a persisted permit before it returns.
    let ledger = SqliteLedger::open_read_only(&path).unwrap();
    let after = ledger.list_receipts().unwrap();
    assert_eq!(after[..before.len()], before[..]);
    assert_eq!(after.len(), before.len() + 1);
    let last = after.last().unwrap().receipt().as_v2().unwrap();
    assert_eq!(
        last.prev_receipt_hash(),
        before.last().map(|record| record.receipt().receipt_hash())
    );
    assert_eq!(ReceiptV2::decode(&last.encode()).as_ref(), Ok(last));
    assert_eq!(verdict["receipt_hash"], last.receipt_hash().to_string());
    Checked {
        verdict,
        receipts: after,
    }
}

/// Verdict of the offline gate on the request used by the ledger-backed trials.
fn offline_verdict(bench: &Bench, chain: &[String], pin: ProfileRef, body: &str) -> Verdict {
    let signed: Vec<SignedMandate> = chain
        .iter()
        .map(|name| serde_json::from_str(&fs::read_to_string(bench.path(name)).unwrap()).unwrap())
        .collect();
    let verified = verify_chain(&signed).unwrap();
    let profile = pin.digest();
    let registry = ProfileRegistry::build(&[(pin, body.as_bytes())]).unwrap();
    let request = ActionRequest {
        actor_key: actor(2).key_id(),
        action: "mail.send".into(),
        resource_kind: "mailbox".into(),
        resource_id: "mailbox/dispatch".into(),
    };
    let now = ts(NOON);
    let mut facts = ProfileFacts::new();
    for (field, value, unit, producer) in [
        ("message.size", Scalar::Int(32), "bytes", "mail.gateway"),
        (
            "message.cost",
            Scalar::Decimal(Decimal::parse("7.5").unwrap()),
            "USD",
            "mail.billing",
        ),
    ] {
        let observation = ProfileObservation {
            value,
            unit: Some(unit.into()),
            producer: producer.into(),
            resource_kind: request.resource_kind.clone(),
            resource_id: request.resource_id.clone(),
            observed_at: now,
            max_age_seconds: 1,
            profile,
        };
        facts.insert_verified(field, observation).unwrap();
    }
    let decision = authorize_profiled(
        &resolve_profiled_chain(&verified, &registry).unwrap(),
        &request,
        &facts,
        &QuotaSnapshot::new(),
        &RevocationSnapshot::new(),
        now,
        None,
    );
    decision.receipt.verdict
}

#[test]
fn ledger_backed_check_denies_a_profiled_chain_without_charging_it() {
    let bench = Bench::new();
    let cost = "\"facts\": {\n    \"message.cost\": { \"meaning\": \"Price of sending\", \"type\": \"decimal\", \"unit\": \"USD\", \"producers\": [\"mail.billing\"] },";
    let body = edit(MAIL, "\"facts\": {", cost);
    let pin = pin("mail.delivery.v1", &body);
    let terms = format!("{TERMS}\n  AND 9.0 USD sum(message.cost)");
    let hops = [
        Hop(Some(pin.clone()), 1, terms.clone()),
        Hop(Some(pin.clone()), 0, terms.clone()),
    ];
    let chain = bench.put_chain("c", &hops);
    let direct = [
        "--action",
        "mail.send",
        "--resource-kind",
        "mailbox",
        "--resource-id",
        "mailbox/dispatch",
        "--facts",
        "{\"message.size\":32,\"message.cost\":{\"decimal\":\"7.5\"}}",
    ];
    bench.put(
        "map.json",
        &json!({ "tools": { "send": {
            "action": "mail.send",
            "resource_kind": "mailbox",
            "static_resource_id": "mailbox/dispatch",
            "static_facts": { "message.size": { "int": 32 }, "message.cost": { "decimal": "7.5" } },
        } } })
        .to_string(),
    );
    let mapped = ["--policy-map", "map.json", "--tool-name", "send"];
    let ids: Vec<_> = words(&hops)
        .iter()
        .map(|text| MandateId::sha256(text.as_bytes()))
        .collect();
    Statement {
        signer: 0,
        effective: "2026-11-26T11:00:00Z",
        window: (START, END),
        reason: "closed",
    }
    .write(&bench, "revoked.json", RevocationTarget::Mandate(ids[0]));
    let mut revoked = direct.to_vec();
    revoked.extend(["--revocation", "revoked.json"]);
    let context = "profile_context_required";
    let trials: [(&[&str], &str, &str); 4] = [
        (&direct, NOON, context),
        (&mapped, NOON, context),
        (&direct, END, "hop 0: timestamp 1795723200 outside anchor proof validity window [1795687200..1795723200)"),
        (&revoked, NOON, "revoked"),
    ];
    for (i, (request, now, reason)) in trials.iter().enumerate() {
        for ledger in [format!("own{i}.db"), "shared.db".into()] {
            let checked = check(&bench, &ledger, &chain, request, now);
            let shown = checked.verdict["reason"].as_str().unwrap();
            assert!(
                shown == *reason || (*reason == "revoked" && shown.contains("revoked")),
                "{shown}"
            );
            for receipt in &checked.receipts {
                let receipt = receipt.receipt().as_v2().unwrap();
                assert!(matches!(receipt.verdict(), VerdictV2::Deny(_)));
                assert_eq!(receipt.charges(), []);
                assert_eq!(receipt.chain_ids(), ids);
            }
            let last = checked.receipts.last().unwrap();
            assert_eq!(last.reason(), Some(shown));
        }
    }
    // With trusted context the very same grants and request are permitted offline.
    assert_eq!(offline_verdict(&bench, &chain, pin, &body), Verdict::Permit);
    // The same terms and request, unprofiled and in a ledger of their own, are permitted.
    let legacy = bench.put_chain("l", &[Hop(None, 1, terms.clone()), Hop(None, 0, terms)]);
    for (ledger, request) in [("direct.db", &direct[..]), ("mapped.db", &mapped[..])] {
        let checked = check(&bench, ledger, &legacy, request, NOON);
        assert_eq!(checked.verdict["verdict"], "permit", "{}", checked.verdict);
    }
}

const LEGACY_ROOT: &str = include_str!("../../handfest-pep/tests/fixtures/hf201-legacy-root.json");
const LEGACY_CHILD: &str =
    include_str!("../../handfest-pep/tests/fixtures/hf201-legacy-child.json");
const LEGACY_ROOT_ID: &str =
    "sha256:09e81831dea7ae6c51bd05ac61997ce1cc8d44fce2713a8f0bde4ef2d2ca094e";
const LEGACY_CHILD_ID: &str =
    "sha256:178436b916b27da0a93da848e8add4b3e1e4c35db15390108515dc2c582052f0";

/// Every way a catalog can accompany an unprofiled command.
fn catalogs(bench: &Bench) -> Vec<Vec<String>> {
    bench.put("altered.json", &format!("{MAIL} "));
    let mut catalogs = vec![vec![]];
    for path in ["mail.json", "altered.json", "absent.json"] {
        catalogs.push(vec!["--profile".to_string(), operand(&mail_pin(), path)]);
    }
    catalogs
}

#[test]
fn legacy_commands_reproduce_the_frozen_baseline_whatever_the_catalog() {
    let bench = Bench::new();
    let not_found = fs::read_to_string(bench.path("absent.json")).unwrap_err();
    bench.put("root.json", LEGACY_ROOT);
    bench.put("child.json", LEGACY_CHILD);
    // Baseline keys: Mira 0x11, the dispatch desk 0x22, the mail agent 0x33.
    let envelopes = [LEGACY_ROOT, LEGACY_CHILD]
        .map(|text| serde_json::from_str::<SignedMandate>(text).unwrap());
    bench.put("root.hf", &envelopes[0].canonical_words);
    bench.put("child.hf", &envelopes[1].canonical_words);
    let mut forged = envelopes[1].clone();
    let flipped = if forged.signature_hex.ends_with('0') {
        "1"
    } else {
        "0"
    };
    forged.signature_hex.replace_range(127.., flipped);
    bench.put("forged.json", &serde_json::to_string(&forged).unwrap());
    let child = &envelopes[1].canonical_words;
    let hops = edit(child, "DELEGATION max 0 hops", "DELEGATION max 1 hop");
    bench.put_signed("hops.json", &hops, 2, "local-ed25519");
    let wide = edit(child, "\"mailbox/dispatch\"", "\"mailbox/*\"");
    bench.put_signed("wide.json", &wide, 2, "local-ed25519");

    let verified = format!("{{\n  \"chain_ids\": [\n    \"{LEGACY_ROOT_ID}\",\n    \"{LEGACY_CHILD_ID}\"\n  ],\n  \"hops\": 2,\n  \"status\": \"verified\"\n}}\n");
    let attenuation = "error: attenuation check failed at hop 0 -> 1: ";
    let refusals = [
        (vec!["root.json", "forged.json"], "error: signature verification failed: chain hop 1: invalid anchor signature: signature error\n".to_string()),
        (vec!["root.json", "wide.json"], format!("{attenuation}resource 'mailbox \"mailbox/*\"' is not subsumed by parent ON list\n")),
        (vec!["root.json", "hops.json"], format!("{attenuation}delegation hop overflow: parent allows max 1, child claims 1\n")),
        (vec!["child.json"], "error: root mandate must not declare a PARENT digest\n".into()),
        (vec!["absent"], format!("error: failed to read 'absent': {not_found}\n")),
        (vec!["root.json", "child.json", "--now", "tomorrow"], "error: invalid --now 'tomorrow': expected RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ) or Unix seconds\n".into()),
    ];
    let signing = [
        (vec!["--valid-from", "2", "--valid-until", "1"], "error: failed to sign mandate: invalid validity window [2..1): valid_from must be less than or equal to valid_until\n".to_string()),
        (vec!["--anchor-id", ""], "error: failed to sign mandate: invalid anchor_id: anchor_id must not be empty\n".into()),
        (vec!["--valid-until", "tomorrow"], "error: invalid --valid-until 'tomorrow': expected RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ) or Unix seconds\n".into()),
        (vec!["--anchor-id", "a\tb"], "error: failed to sign mandate: invalid anchor_id: anchor_id must not contain control characters\n".into()),
        // Unlike a profiled draft, a legacy one meets its key before its proof shape.
        (vec!["--key", "absent-key.json", "--anchor-id", ""], format!("error: failed to read 'absent-key.json': {not_found}\n")),
    ];
    for catalog in catalogs(&bench) {
        let run = |args: &[&str]| {
            let mut args: Vec<_> = args.iter().map(ToString::to_string).collect();
            args.extend(catalog.clone());
            bench.run(&args)
        };
        assert_eq!(
            run(&["verify", "root.json", "child.json"]).succeeded(),
            verified
        );
        for (args, stderr) in &refusals {
            let mut full = vec!["verify"];
            full.extend(args);
            run(&full).refused(stderr);
        }
        let catalog: Vec<_> = catalog.iter().map(String::as_str).collect();
        for (args, stderr) in &signing {
            let mut full = args.clone();
            full.extend(&catalog);
            bench.sign("root.hf", &full).refused(stderr);
        }
        for (draft, key, envelope) in [
            ("root.hf", "key0.json", LEGACY_ROOT),
            ("child.hf", "key2.json", LEGACY_CHILD),
        ] {
            let mut full = vec!["--key", key];
            full.extend(&catalog);
            assert_eq!(bench.sign(draft, &full).succeeded(), envelope);
        }
        for (name, hop) in [("root.hf", 0), ("child.hf", 1)] {
            let formatted = bench.run(&["fmt", name]);
            assert_eq!(formatted.succeeded(), envelopes[hop].canonical_words);
        }
    }
    // The same three catalogs decide a profiled chain.
    let chain = bench.put_chain("p", &[mail(0, TERMS)]);
    let outcomes = catalogs(&bench)
        .iter()
        .map(|catalog| {
            let extra: Vec<_> = catalog.iter().map(String::as_str).collect();
            let run = bench.verify(&chain, &extra);
            serde_json::from_str::<Value>(&(run.stdout + &run.stderr)).unwrap()
        })
        .map(|value| value["code"].as_str().unwrap_or("verified").to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        outcomes,
        [
            "profile_context_required",
            "verified",
            "profile_digest_mismatch",
            "profile_read_failed"
        ]
    );
}

#[test]
fn commands_without_profile_input_keep_their_plain_refusals() {
    let bench = Bench::new();
    let missing = fs::read_to_string(bench.path("absent.json")).unwrap_err();
    let revoke = |extra: &[&str]| {
        let mut args = vec!["revoke", "--key", "key0.json", "--effective", NOON];
        args.extend(extra);
        bench.run(&args)
    };
    revoke(&["--mandate", "absent.json"])
        .refused(&format!("error: failed to read 'absent.json': {missing}\n"));
    let key = actor(0).key_id().to_string();
    revoke(&["--target-key", &key, "--valid-from", "tomorrow"]).refused("error: invalid --valid-from 'tomorrow': expected RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ) or Unix seconds\n");
    let run = bench.run(&["keygen", "--out", "absent/key.json"]);
    assert_eq!((run.code, run.stdout.as_str()), (Some(1), ""));
    assert!(
        run.stderr.starts_with("error: failed to "),
        "{}",
        run.stderr
    );
    assert!(!bench.path("absent").exists());
}

#[test]
fn legacy_checks_reproduce_the_frozen_verdicts_and_receipts() {
    let bench = Bench::new();
    bench.put("root.json", LEGACY_ROOT);
    bench.put("child.json", LEGACY_CHILD);
    let chain = ["root.json".to_string(), "child.json".to_string()];
    let request = |action, id, facts| {
        [
            "--action",
            action,
            "--resource-kind",
            "mailbox",
            "--resource-id",
            id,
            "--facts",
            facts,
        ]
    };
    let size = "{\"message.size\":32}";
    let send = request("mail.send", "mailbox/dispatch", size);
    let agent = actor(1).key_id().to_string();
    let trials = [
        (send, NOON, "", "c100574736c78947e8bbfb4f0e2eb56f1fa341f90b5380fc87ff963acb0348f4"),
        (request("mail.archive", "mailbox/dispatch", size), NOON, "hop 0: action 'mail.archive' not allowed", "d97731acb76a9c78b088582f116b317fc95e2404c83bb5e232e178b550044890"),
        (request("mail.send", "mailbox/support", size), NOON, "hop 1: resource 'mailbox \"mailbox/support\"' not matched", "5ddf32f718e72e5009d0fc9f8a53080c7ae967dcccb3c79d80a52091a5681c30"),
        (request("mail.send", "mailbox/dispatch", "{\"message.size\":65}"), NOON, "hop 0: predicate on 'message.size' failed for value 65", "9f53c765d315c77386c7fb64a741a36414cbf7d2ec60a19119f830f473da02d5"),
        (request("mail.send", "mailbox/dispatch", "{}"), NOON, "hop 0: missing required verified fact 'message.size'", "a225db6a5f0b9519828622997f9148098084a9ed3fcfe17eaafbe60cad1f1fdb"),
        (send, END, "hop 0: timestamp 1795723200 outside anchor proof validity window [1795687200..1795723200)", "e511604b88b472744431f5a8bb4710faf88b1b9b480d02a986cc556daebe696d"),
    ];
    for (i, (request, now, reason, hash)) in trials.iter().enumerate() {
        let ledger = format!("frozen{i}.db");
        let mut args = vec![
            "check",
            "--unpinned",
            "--ledger",
            &ledger,
            "--actor-key",
            &agent,
            "--now",
            now,
        ];
        args.extend(request);
        args.push("--chain");
        args.extend(chain.iter().map(String::as_str));
        let run = bench.run(&args);
        let hash = format!("sha256:{hash}");
        let expected = if reason.is_empty() {
            json!({ "verdict": "permit", "receipt_hash": hash })
        } else {
            json!({ "verdict": "deny", "reason": reason, "receipt_hash": hash })
        };
        assert_eq!(
            serde_json::from_str::<Value>(&run.stdout).unwrap(),
            expected
        );
        assert_eq!(run.code, Some(i32::from(!reason.is_empty())));
        let receipts = SqliteLedger::open_read_only(bench.path(&ledger))
            .unwrap()
            .list_receipts()
            .unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].receipt().receipt_hash().to_string(), hash);
    }
}

#[cfg(unix)]
#[test]
fn approval_requests_for_profiled_drafts_leave_no_envelope() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use handfest_approver::daemon::{ApproverDaemon, BoundSocket, SocketMode};
    use handfest_approver::prompt::{
        ApprovalOutcome, ApprovalPrompt, PromptError, WysiwysPromptView,
    };

    struct Approving(Arc<AtomicUsize>);
    impl ApprovalPrompt for Approving {
        fn prompt(&mut self, _: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ApprovalOutcome::Approved)
        }
    }

    let bench = Bench::new();
    fs::set_permissions(bench.dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let socket = fs::canonicalize(bench.dir.path())
        .unwrap()
        .join("approver.sock");
    let bound = BoundSocket::bind(&socket, SocketMode::OwnerOnly).unwrap();
    let prompts = Arc::new(AtomicUsize::new(0));
    let prompt = Approving(prompts.clone());
    let mut daemon =
        ApproverDaemon::new(actor(0), prompt, "local-ed25519", Duration::from_secs(10)).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..5 {
            daemon.serve_one(bound.listener()).unwrap();
        }
    });
    let request = |draft: &str, extra: &[&str]| {
        let mut args = vec!["request", "--socket", socket.to_str().unwrap()];
        args.extend([
            "--mandate",
            draft,
            "--valid-from",
            START,
            "--valid-until",
            END,
        ]);
        args.extend(extra);
        bench.run(&args)
    };
    // Without a PARENT, then with one.
    let drafts = words(&[mail(1, TERMS), mail(0, TERMS)]);
    for (draft, extra) in drafts
        .iter()
        .flat_map(|draft| [&["--out", "signed.json"][..], &[]].map(|extra| (draft, extra)))
    {
        bench.put("profiled.hf", draft);
        let refused = request("profiled.hf", extra);
        assert_eq!((refused.code, refused.stdout.as_str()), (Some(1), ""));
        assert!(
            refused.stderr.contains("invalid_mandate"),
            "{}",
            refused.stderr
        );
        assert!(refused.stderr.contains("profile_context_required"));
        assert!(!bench.path("signed.json").exists());
        assert_eq!(prompts.load(Ordering::SeqCst), 0);
    }
    let legacy = words(&[Hop(None, 0, TERMS.into())]).remove(0);
    bench.put("legacy.hf", &legacy);
    let approved = request("legacy.hf", &["--out", "signed.json"]);
    let id = MandateId::sha256(legacy.as_bytes());
    assert_eq!(approved.succeeded(), format!("{id}\n"));
    assert!(bench.path("signed.json").exists());
    server.join().unwrap();
    assert_eq!(prompts.load(Ordering::SeqCst), 1);
}

//! Observers on the production dispatch of profile-aware commands (HF-201).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::rc::Rc;

use handfest_anchors::{
    sign_mandate_with, sign_revocation_with, verify_revocation, SignedRevocation,
};
use handfest_core::ast::{ActorDecl, MandateId};
use handfest_core::gate::check_chain_revocations;
use handfest_core::profile::{ProfileDigest, ProfileRef, ProfileRegistryError};
use handfest_core::revocation::{
    render_canonical_revocation, RevocationAst, RevocationTarget, VerifiedRevocation,
};
use handfest_core::ActorKind;

use super::*;
use crate::revoke::RevocationError;

const MAIL: &str = include_str!("../../../docs/examples/domain-profiles/mail-v1.json");
const TERMS: &str =
    "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"\nWHERE message.size <= 64\nLIMIT 5 calls\n";
const BIDI: char = '\u{202E}';

/// What one dispatch did at each observed boundary.
#[derive(Default)]
struct Trace {
    reads: Vec<String>,
    signers: usize,
    scans: Vec<Vec<VerifiedRevocation>>,
}

struct Bench {
    dir: tempfile::TempDir,
    /// Bytes that replace a path directly after its first read.
    swap: RefCell<BTreeMap<String, String>>,
}

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn pin(id: &str, body: &str) -> ProfileRef {
    ProfileRef::new(id, ProfileDigest::sha256(body.as_bytes())).unwrap()
}

fn revision() -> String {
    MAIL.replace("One sending mailbox", "One outgoing mailbox")
}

/// Root and child words under the given pins; the root is issued by 0x11 to 0x22.
fn words(pins: [Option<&ProfileRef>; 2]) -> [String; 2] {
    let line = |pin: Option<&ProfileRef>| pin.map_or(String::new(), |p| format!("PROFILE {p}\n"));
    let keys = [0x11, 0x22, 0x33].map(|seed| key(seed).key_id());
    let root = format!(
        "HANDFEST v1\n{}FROM org \"A\" (key: {})\nTO org \"B\" (key: {})\nDELEGATION max 1 hop\n{TERMS}",
        line(pins[0]), keys[0], keys[1]
    );
    let child = format!(
        "HANDFEST v1\n{}PARENT {}\nFROM org \"B\" (key: {})\nTO org \"C\" (key: {})\nDELEGATION max 0 hops\n{TERMS}",
        line(pins[1]), MandateId::sha256(root.as_bytes()), keys[1], keys[2]
    );
    [root, child]
}

impl Bench {
    fn new() -> Self {
        let bench = Self {
            dir: tempfile::TempDir::new().unwrap(),
            swap: RefCell::default(),
        };
        bench.put("mail.json", MAIL);
        bench.put(
            "key.json",
            &serde_json::to_string(&key(0x11).to_key_file()).unwrap(),
        );
        bench
    }

    fn path(&self, name: &str) -> String {
        format!("{}/{name}", self.dir.path().display())
    }

    fn put(&self, name: &str, text: &str) -> String {
        fs::write(self.path(name), text).unwrap();
        self.path(name)
    }

    fn operand(&self, pin: &ProfileRef, name: &str) -> String {
        format!("{}@{}={}", pin.id(), pin.digest(), self.path(name))
    }

    fn put_chain(&self, pins: [Option<&ProfileRef>; 2]) -> [String; 2] {
        let [root, child] = words(pins);
        [("root.json", root, 0x11), ("child.json", child, 0x22)].map(|(name, text, seed)| {
            let signed = sign_mandate_with(&key(seed), &text, "desk", 0, 1_000_000).unwrap();
            self.put(name, &serde_json::to_string(&signed).unwrap())
        })
    }

    /// Parses `args` with the real parser and runs the production dispatch once.
    fn run<S: AsRef<str>>(&self, args: &[S]) -> (Result<ExitCode, CommandError>, Trace) {
        let trace = Rc::new(RefCell::new(Trace::default()));
        let (reads, signers, scans) = (trace.clone(), trace.clone(), trace.clone());
        let swap = self.swap.borrow().clone();
        let env = Environment {
            read_profile: Box::new(move |path| -> io::Result<Vec<u8>> {
                reads.borrow_mut().reads.push(path.to_string());
                let bytes = fs::read(path);
                if let Some(next) = swap.get(path) {
                    fs::write(path, next).unwrap();
                }
                bytes
            }),
            resolve_signer: Box::new(move |config| {
                signers.borrow_mut().signers += 1;
                resolve_signer(config)
            }),
            scan_revocations: Box::new(move |chain, revocations, now| {
                let seen = revocations.iter().map(|(_, one)| one.clone()).collect();
                scans.borrow_mut().scans.push(seen);
                check_chain_revocations(chain, revocations, now)
            }),
        };
        let args = std::iter::once("handfest").chain(args.iter().map(AsRef::as_ref));
        let result = run_with(Cli::try_parse_from(args).unwrap(), &env);
        drop(env);
        (result, Rc::try_unwrap(trace).ok().unwrap().into_inner())
    }

    fn sign(&self, draft: &str, extra: &[&str]) -> (Result<ExitCode, CommandError>, Trace) {
        let (key, out) = (self.path("key.json"), self.path("out.json"));
        let mut args = vec!["sign", "--mandate", draft, "--key", &key, "--out", &out];
        for (flag, value) in [("--valid-from", "0"), ("--valid-until", "9")] {
            if !extra.contains(&flag) {
                args.extend([flag, value]);
            }
        }
        args.extend(extra);
        self.run(&args)
    }
}

fn code(result: Result<ExitCode, CommandError>) -> &'static str {
    result.unwrap_err().code().unwrap_or("plain")
}

#[test]
fn unprofiled_and_undecided_commands_never_open_the_catalog() {
    let bench = Bench::new();
    let mail = pin("mail.delivery.v1", MAIL);
    let option = bench.operand(&mail, "mail.json");
    let malformed = option.replace("sha256:", "sha256-");
    let [root, child] = words([None, None]);
    let drafts = [bench.put("root.hf", &root), bench.put("child.hf", &child)];
    let chain = bench.put_chain([None, None]);
    let (result, trace) = bench.run(&[
        "verify",
        &chain[0],
        &chain[1],
        "--profile",
        &option,
        "--now",
        "5",
    ]);
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    assert_eq!((trace.reads.len(), trace.scans.len()), (0, 1));
    let (result, trace) = bench.sign(&drafts[0], &["--profile", &option]);
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    assert_eq!((trace.reads.len(), trace.signers), (0, 1));

    let (unread, unbound) = ("input_read_failed", "profile_binding_required");
    let invalid = "profile_invalid_argument";
    for (profile, unread, unbound) in [(&option, unread, unbound), (&malformed, invalid, invalid)] {
        for (refusal, args) in [
            (unread, vec!["verify", "absent"]),
            (
                unread,
                vec![
                    "sign",
                    "--mandate",
                    "absent",
                    "--key",
                    "absent",
                    "--valid-from",
                    "0",
                    "--valid-until",
                    "9",
                ],
            ),
            (unread, vec!["profile-preflight", "absent"]),
            (unbound, vec!["profile-preflight", &drafts[0], &drafts[1]]),
        ] {
            let mut args = args;
            args.splice(1..1, ["--profile", profile]);
            let (result, trace) = bench.run(&args);
            assert_eq!(code(result), refusal, "{args:?}");
            assert_eq!((trace.reads.len(), trace.signers), (0, 0), "{args:?}");
        }
    }
    for pins in [[Some(&mail), None], [None, Some(&mail)]] {
        let chain = bench.put_chain(pins);
        let (result, trace) = bench.run(&["verify", &chain[0], &chain[1], "--profile", &option]);
        assert_eq!(code(result), "profile_mismatch");
        assert_eq!((trace.reads.len(), trace.scans.len()), (0, 0));
    }
    let chain = bench.put_chain([Some(&mail), Some(&mail)]);
    let mut forged: SignedMandate =
        serde_json::from_str(&fs::read_to_string(&chain[1]).unwrap()).unwrap();
    forged.anchor_id = "desk-2".into();
    bench.put("child.json", &serde_json::to_string(&forged).unwrap());
    let (result, trace) = bench.run(&["verify", &chain[0], &chain[1], "--profile", &option]);
    assert_eq!(code(result), "signature_verification_failed");
    assert!(trace.reads.is_empty());
}

#[test]
fn each_path_spelling_is_read_once_and_every_pin_checks_those_bytes() {
    let bench = Bench::new();
    let next = revision();
    let (old, new) = (
        pin("mail.delivery.v1", MAIL),
        pin("mail.delivery.v1", &next),
    );
    for (first, second, body, replacement) in [
        (&old, &new, MAIL, next.as_str()),
        (&new, &old, next.as_str(), MAIL),
    ] {
        let draft = bench.put("root.hf", &words([Some(first), None])[0]);
        let later = bench.put("later.hf", &words([Some(second), None])[0]);
        let path = bench.path("shared.json");
        let options = [
            bench.operand(first, "shared.json"),
            bench.operand(second, "shared.json"),
        ];
        let both = ["--profile", options[0].as_str(), "--profile", &options[1]];
        for swapped in [true, false] {
            bench.put("shared.json", body);
            let swap = swapped.then(|| (path.clone(), replacement.to_string()));
            *bench.swap.borrow_mut() = swap.into_iter().collect();
            let (result, trace) = bench.sign(&draft, &both);
            assert_eq!(code(result), "profile_digest_mismatch");
            assert_eq!((trace.reads, trace.signers), (vec![path.clone()], 0));
            assert!(!Path::new(&bench.path("out.json")).exists());
        }
        // A new invocation observes the file as it is now.
        bench.swap.borrow_mut().clear();
        bench.put("shared.json", replacement);
        let (result, trace) = bench.sign(&later, &["--profile", &options[1]]);
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        assert_eq!(trace.reads, std::slice::from_ref(&path));
        fs::remove_file(bench.path("out.json")).unwrap();

        // Two spellings of one file are two inputs, whichever pin each carries.
        let alias = "./shared.json";
        let options = [
            bench.operand(first, "shared.json"),
            bench.operand(second, alias),
        ];
        bench.put("shared.json", body);
        *bench.swap.borrow_mut() = [(path.clone(), replacement.to_string())].into();
        let both = ["--profile", options[0].as_str(), "--profile", &options[1]];
        for draft in [&draft, &later] {
            bench.put("shared.json", body);
            let (result, trace) = bench.sign(draft, &both);
            assert_eq!(result.unwrap(), ExitCode::SUCCESS);
            assert_eq!(trace.reads, [path.clone(), bench.path(alias)]);
            fs::remove_file(bench.path("out.json")).unwrap();
        }
        bench.swap.borrow_mut().clear();
    }
}

#[test]
fn profiled_signing_and_preflight_resolve_no_signer_until_everything_fits() {
    let bench = Bench::new();
    let mail = pin("mail.delivery.v1", MAIL);
    let option = bench.operand(&mail, "mail.json");
    let extra = ["--profile", option.as_str()];
    let [root, child] = words([Some(&mail), Some(&mail)]);
    let draft = bench.put("root.hf", &root);
    let second = bench.put("child.hf", &child);
    for unknown in [&draft, &second] {
        let (result, trace) = bench.sign(unknown, &[]);
        assert_eq!(code(result), "profile_context_required");
        assert_eq!((trace.reads.len(), trace.signers), (0, 0));
        assert!(!Path::new(&bench.path("out.json")).exists());
    }
    for predicate in [
        "message.size <= \"64\"",
        "message.size IN {64, \"64\"}",
        "message.size PREFIX \"6\"",
    ] {
        let bad = bench.put("bad.hf", &root.replace("message.size <= 64", predicate));
        let (result, trace) = bench.sign(&bad, &extra);
        assert_eq!(code(result), "profile_predicate_type", "{predicate}");
        assert_eq!((trace.reads.len(), trace.signers), (1, 0));
    }
    let hidden = format!("desk{BIDI}");
    for (flag, value, expected) in [
        ("--valid-from", "soon", "invalid_timestamp_argument"),
        ("--valid-until", "soon", "invalid_timestamp_argument"),
        (
            "--valid-until",
            "253402300800",
            "invalid_timestamp_argument",
        ),
        ("--valid-from", "10", "plain"),
        ("--anchor-id", "", "plain"),
        ("--anchor-id", "a\tb", "plain"),
        ("--anchor-id", " ", "profile_unsafe_review_text"),
        ("--anchor-id", hidden.as_str(), "profile_unsafe_review_text"),
    ] {
        let mut args = extra.to_vec();
        args.extend([flag, value]);
        let (result, trace) = bench.sign(&draft, &args);
        assert_eq!(code(result), expected, "{flag} {value:?}");
        assert_eq!((trace.reads.len(), trace.signers), (1, 0));
    }
    for (times, signers) in [(["9", "9"], 1), (["9", "8"], 0)] {
        let mut args = extra.to_vec();
        args.extend(["--valid-from", times[0], "--valid-until", times[1]]);
        let (result, trace) = bench.sign(&draft, &args);
        assert_eq!((result.is_ok(), trace.signers), (signers == 1, signers));
    }
    let duplicate = ["--profile", &option, "--profile", &option];
    let (result, trace) = bench.sign(&draft, &duplicate);
    assert_eq!(code(result), "profile_duplicate_reference");
    assert_eq!((trace.reads.len(), trace.signers), (0, 0));
    let (result, trace) = bench.run(&[
        "profile-preflight",
        "--profile",
        &option,
        "--",
        &draft,
        &second,
    ]);
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    assert_eq!((trace.reads.len(), trace.signers), (1, 0));
}

/// One authentic statement signed with the given proof window.
fn statement(
    target: &RevocationTarget,
    signer: u8,
    window: (i64, i64),
) -> (SignedRevocation, VerifiedRevocation) {
    let key = key(signer);
    let by = ActorDecl::new(ActorKind::Org, "Desk", key.key_id(), BTreeMap::new()).unwrap();
    let ast = RevocationAst::new(by, target.clone(), 100, None).unwrap();
    let text = render_canonical_revocation(&ast);
    let signed = sign_revocation_with(&key, &text, "desk", window.0, window.1).unwrap();
    let verified = verify_revocation(&signed).unwrap();
    (signed, verified)
}

/// Requires one scan of exactly one record. Equality ignores the evidence attachment.
#[track_caller]
fn assert_scanned(trace: &Trace, expected: &VerifiedRevocation) {
    assert_eq!(trace.scans, [vec![expected.clone()]]);
    assert_eq!(
        trace.scans[0][0].has_evidence_attachment(),
        expected.has_evidence_attachment()
    );
}

/// Runs both file orders and both storage assignments of one tied pair of proofs.
fn assert_first_proof_wins(
    bench: &Bench,
    chain: &[String; 2],
    profile: &str,
    records: &[(SignedRevocation, VerifiedRevocation); 2],
) {
    let names = ["a.json", "b.json"].map(|name| bench.path(name));
    for (name, (signed, _)) in names.iter().zip(records) {
        fs::write(name, serde_json::to_string(signed).unwrap()).unwrap();
    }
    for first in [0, 1] {
        let second = 1 - first;
        let store = bench.path(&format!("{}.db", records[second].0.signature_hex));
        SqliteLedger::open(Path::new(&store))
            .unwrap()
            .record_revocation(&records[second].1, &records[second].0.signature_hex)
            .unwrap();
        for later in [["--revocation", &names[second]], ["--ledger", &store]] {
            let mut args = vec!["verify", &chain[0], &chain[1], "--now", "100"];
            args.extend(["--profile", profile, "--revocation", &names[first]]);
            args.extend(later);
            let (result, trace) = bench.run(&args);
            assert_eq!(result.unwrap_err().hop(), Some(0));
            assert_scanned(&trace, &records[first].1);
        }
    }
}

#[test]
fn the_verify_scan_sees_the_first_admitted_proof_on_equal_cutoffs() {
    let mail = pin("mail.delivery.v1", MAIL);
    // Both windows open no later than the statement's effect, so eligibility ties at 100.
    let windows = [
        [(100, 180), (100, 190)],
        [(50, 180), (80, 190)],
        [(80, 180), (50, 190)],
    ];
    for pins in [[None, None], [Some(&mail), Some(&mail)]] {
        let bench = Bench::new();
        let option = bench.operand(&mail, "mail.json");
        let chain = bench.put_chain(pins);
        let root = MandateId::sha256(words(pins)[0].as_bytes());
        for target in [
            RevocationTarget::Mandate(root),
            RevocationTarget::Key(key(0x11).key_id()),
        ] {
            for pair in windows {
                let records = pair.map(|window| statement(&target, 0x11, window));
                assert_first_proof_wins(&bench, &chain, &option, &records);
            }
        }
    }
}

#[test]
fn the_verify_scan_sees_the_earliest_cutoff_and_nothing_after_a_failed_occurrence() {
    let bench = Bench::new();
    let chain = bench.put_chain([None, None]);
    let root = MandateId::sha256(words([None, None])[0].as_bytes());
    let target = RevocationTarget::Mandate(root);
    let (early, late) = (
        statement(&target, 0x11, (90, 180)),
        statement(&target, 0x11, (130, 190)),
    );
    let stranger = statement(&target, 0x44, (50, 180));
    let names = [
        ("early.json", &early),
        ("late.json", &late),
        ("other.json", &stranger),
    ]
    .map(|(name, one)| bench.put(name, &serde_json::to_string(&one.0).unwrap()));
    let store = |name: &str, record: &VerifiedRevocation, signature: &str| {
        let mut ledger = SqliteLedger::open(Path::new(&bench.path(name))).unwrap();
        ledger.record_revocation(record, signature).unwrap();
        bench.path(name)
    };
    let stored_early = store("early.db", &early.1, &early.0.signature_hex);
    let stored_late = store("late.db", &late.1, &late.0.signature_hex);
    let run = |sources: &[&str]| {
        let mut args = vec!["verify", chain[0].as_str(), &chain[1], "--now", "110"];
        args.extend(sources);
        bench.run(&args)
    };
    for sources in [
        ["--revocation", &names[0], "--revocation", &names[1]],
        ["--revocation", &names[1], "--revocation", &names[0]],
        ["--revocation", &names[0], "--ledger", &stored_late],
        ["--revocation", &names[1], "--ledger", &stored_early],
    ] {
        let (result, trace) = run(&sources);
        assert_eq!(code(result), "revocation_verification_failed");
        assert_scanned(&trace, &early.1);
    }
    let (result, trace) = run(&["--revocation", &names[2], "--revocation", &names[1]]);
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    assert_eq!(trace.scans[0].len(), 2);
    for one in [&stranger.1, &late.1] {
        let seen = trace.scans[0].iter().find(|seen| *seen == one).unwrap();
        assert_eq!(
            seen.has_evidence_attachment(),
            one.has_evidence_attachment()
        );
    }

    // A stored duplicate is authenticated although the file already supplies the winner.
    let forged = store("forged.db", &early.1, &late.0.signature_hex);
    let (result, trace) = run(&["--revocation", &names[0], "--ledger", &forged]);
    let error = result.unwrap_err();
    let CommandError::Revocation(RevocationError::StoredSignature { source, .. }) = &error else {
        panic!("{error:?}");
    };
    assert!(
        matches!(**source, handfest_anchors::AnchorError::InvalidSignature(_)),
        "{source:?}"
    );
    assert!(trace.scans.is_empty());
}

#[test]
fn typed_failures_choose_their_category_and_position_before_any_text() {
    use handfest_core::gate::{ChainStructureError, RevocationProofError};
    use handfest_core::profile::{ProfileChainError, ProfileGrantError};
    use handfest_core::revocation::RevocationId;

    let empty = CommandError::Structure(ChainStructureError::EmptyChain);
    assert_eq!(
        (empty.code(), empty.hop()),
        (Some("attenuation_failed"), None)
    );
    let id = RevocationId([7; 32]);
    let source = RevocationProofError::SignerMismatch {
        proof_key: key(1).key_id(),
        by_key: key(2).key_id(),
    };
    let text = format!("invalid stored revocation {id}: {source}");
    let stored = RevocationError::StoredProof {
        id,
        source: Box::new(source),
    };
    assert_eq!(stored.to_string(), text);
    assert_eq!(stored.code(), "revocation_verification_failed");
    let mail = pin("mail.delivery.v1", MAIL);
    let duplicate = CommandError::Registry(ProfileRegistryError::DuplicateReference(mail));
    assert_eq!(duplicate.code(), Some("profile_duplicate_reference"));
    for hop in [0, 1, 7] {
        let grant = CommandError::ProfileChain(ProfileChainError::Grant {
            hop,
            source: ProfileGrantError::UndeclaredField(format!("m.{BIDI}")),
        });
        assert_eq!(
            grant.render(),
            format!("{{\"code\":\"profile_undeclared_field\",\"message\":\"Unsafe diagnostic suppressed\",\"hop\":{hop}}}")
        );
        let render = CommandError::DraftRender {
            source: handfest_core::ast::AstError::InvalidFieldPath(format!("m.{BIDI}")),
            hop: Some(hop),
        };
        assert_eq!(render.hop(), Some(hop));
        assert_eq!(
            render.render(),
            format!("{{\"code\":\"draft_render_failed\",\"message\":\"Unsafe diagnostic suppressed\",\"hop\":{hop}}}")
        );
    }
    let render = CommandError::DraftRender {
        source: handfest_core::ast::AstError::InvalidFieldPath("m..x".into()),
        hop: None,
    };
    assert!(render.render().starts_with("error: render error: "));
    assert_eq!(
        CommandError::Plain(format!("m{BIDI}")).render(),
        format!("error: m{BIDI}")
    );
}

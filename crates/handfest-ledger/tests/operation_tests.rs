//! Proofs of the HF-207 identified call: one record and one charge for an identity, its replay,
//! its conflicts and its scope, and equality with the calls that take no identity.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Barrier;
use std::thread;

use common::{
    amounts, chain, key, open_unverified, outside_request, permit, raw, request, revocation_of,
    revoke, rows, run_child, verified, Site, UnverifiedStandIn, LEAF, MIDDLE, NOW, ROOT,
};
use handfest_core::ast::{encode_lower_hex, KeyId, MandateId, Scalar};
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::RevocationTarget;
use handfest_core::select::{CandidateSet, SelectionError};
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicy, TrustRuling};
use handfest_core::Verdict;
use handfest_ledger::{
    AnchoredLedger, AtomicEvalRequest, AtomicSelectRequest, Authorization, DispatchAuthority,
    OperationCall, OperationError, OperationLedger, OperationRecord, SelectionLedger, SqliteLedger,
    TrustPolicyLedger, WitnessPolicy,
};

type Chain = Vec<VerifiedMandate>;

const SECRET: [u8; 32] = [0xc7; 32];

/// Every input of one identified call beside the clock. Each test changes one part.
#[derive(Clone)]
struct Ask {
    identity: &'static str,
    secret: [u8; 32],
    payload: Payload,
    actor: KeyId,
    chains: Vec<Chain>,
    request: ActionRequest,
    facts: VerifiedFacts,
    extra: RevocationSnapshot,
    trust: Option<TrustBinding>,
}

impl Ask {
    /// A request that one chain with five calls permits.
    fn new(identity: &'static str) -> Self {
        Self {
            identity,
            secret: SECRET,
            payload: Payload::Digest([0xe3; 32]),
            actor: key(LEAF),
            chains: vec![chain(["LIMIT 5 calls\n"; 2])],
            request: request(),
            facts: amounts("20.0", "1.0"),
            extra: RevocationSnapshot::new(),
            trust: None,
        }
    }

    fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    fn set(&self) -> CandidateSet {
        CandidateSet::new(self.actor.clone(), self.chains.clone()).unwrap()
    }

    /// Asks with a clock that stands at `now`.
    fn at(
        &self,
        ledger: &mut impl OperationLedger,
        now: i64,
    ) -> Result<Authorization, OperationError> {
        self.send(ledger, &|| now)
    }

    /// Asks where nothing may be judged.
    fn again(&self, ledger: &mut impl OperationLedger) -> Result<Authorization, OperationError> {
        self.send(ledger, &|| panic!("the clock was read without a judgment"))
    }

    fn send(
        &self,
        ledger: &mut impl OperationLedger,
        now: &dyn Fn() -> i64,
    ) -> Result<Authorization, OperationError> {
        let call = OperationCall {
            operation: &OperationId::parse(self.identity).unwrap(),
            key: &CommitmentKey::new(self.secret),
            payload: self.payload,
            candidates: &self.set(),
            request: &self.request,
            facts: &self.facts,
            extra_revocations: &self.extra,
            trust: self.trust.as_ref(),
        };
        ledger.authorize_operation(call, now)
    }

    /// The same request as a selection, which takes no identity.
    fn selected(&self, path: &Path, now: i64) -> TrustRuling {
        let select = AtomicSelectRequest {
            candidates: &self.set(),
            request: &self.request,
            facts: &self.facts,
            extra_revocations: &self.extra,
            trust: self.trust.as_ref(),
            now,
        };
        let selection = open_unverified(path).select_and_record(select).unwrap();
        selection.ruling().clone()
    }

    /// The same decision through the existing calls: the single-chain ones for one chain and the
    /// selection for several.
    fn without_identity(&self, path: &Path, now: i64) -> (Verdict, ReceiptV2) {
        let [chain] = &self.chains[..] else {
            let ruling = self.selected(path, now);
            return (ruling.verdict, ruling.receipt);
        };
        let mut ledger = open_unverified(path);
        let eval = AtomicEvalRequest {
            chain,
            request: &self.request,
            facts: &self.facts,
            extra_revocations: &self.extra,
            now,
        };
        if let Some(trust) = &self.trust {
            let ruling = ledger.evaluate_and_record_with_trust(eval, trust).unwrap();
            return (ruling.verdict, ruling.receipt);
        }
        ledger
            .evaluate_and_record_with_revocations(
                chain,
                &self.request,
                &self.facts,
                &self.extra,
                now,
            )
            .unwrap()
    }
}

/// A policy whose one rule gives the accounts to `owner`, for `tenant` where there is one.
fn policy(tenant: Option<&str>, owner: &str) -> TrustBinding {
    let (tenancy, scope) = match tenant {
        None => ("single", String::new()),
        Some(tenant) => ("multi", format!(r#""tenant":"{tenant}","#)),
    };
    let policy = format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"{tenancy}","rules":[{{{scope}"resource_kind":"account","resource_pattern":"ops-*","actions":["pay.transfer"],"owners":["{owner}"],"require":[]}}]}}"#
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    let tenant = tenant.map(|tenant| TenantId::parse(tenant).unwrap());
    policy.bind(tenant).unwrap()
}

/// A root of its own that permits the request once for each of `calls`.
fn root(name: &str, to: &str, calls: u32) -> Chain {
    vec![verified(&format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {ROOT})\nTO agent \"worker\" (key: {to})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\nLIMIT {calls} calls\n  AND 900.0 USD sum(resource.amount)\n"
    ))]
}

fn upgrade(site: &Site) {
    SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn).unwrap();
}

/// A site with an upgraded ledger that holds one earlier decision.
fn upgraded() -> Site {
    let site = Site::new();
    permit(&mut site.plain(), -10).unwrap();
    upgrade(&site);
    site
}

/// The same in shared memory where the system has it. A writer waits 5 seconds for the lock, which
/// a stalled disk can exceed.
fn upgraded_off_the_disk() -> Site {
    let mut site = Site::new();
    if let Ok(dir) = tempfile::tempdir_in("/dev/shm") {
        site.ledger = dir.path().join("ledger.sqlite");
        site.log = handfest_ledger::default_checkpoint_sidecar_path(&site.ledger);
        site.dir = dir;
    }
    permit(&mut site.plain(), -10).unwrap();
    upgrade(&site);
    site
}

fn copy_of(site: &Site) -> Site {
    let copy = Site::new();
    fs::copy(&site.ledger, &copy.ledger).unwrap();
    copy
}

#[track_caller]
fn permitted(result: Result<Authorization, OperationError>) -> DispatchAuthority {
    match result {
        Ok(Authorization::Permitted(authority)) => authority,
        other => panic!("no permit was committed: {other:?}"),
    }
}

#[track_caller]
fn denied(result: Result<Authorization, OperationError>) -> OperationRecord {
    match result {
        Ok(Authorization::Denied(record)) => record,
        other => panic!("no denial was committed: {other:?}"),
    }
}

#[track_caller]
fn replayed(result: Result<Authorization, OperationError>) -> OperationRecord {
    match result {
        Ok(Authorization::Replayed(record)) => record,
        other => panic!("nothing was replayed: {other:?}"),
    }
}

/// The rows of one table, or of both quota tables for `quota_`.
fn table(path: &Path, name: &str) -> Vec<String> {
    let rows = rows(path).into_iter();
    rows.filter(|row| row.starts_with(name)).collect()
}

fn calls_of(path: &Path, id: MandateId) -> i64 {
    let sql = "SELECT coalesce(sum(calls), 0) FROM quota_calls WHERE mandate_id = ?1";
    let conn = raw(path);
    conn.query_row(sql, [id.to_string()], |row| row.get(0))
        .unwrap()
}

/// Everything that a record tells, on one line.
fn told(record: &OperationRecord) -> String {
    let frame = encode_lower_hex(&record.receipt().encode());
    let (at, permit) = (record.position(), record.is_permit());
    format!("{at} {permit} {frame} {:?}", record.reason())
}

/// The recorded outcomes of SC-001, each with the name of its ledger file.
fn outcomes() -> [(&'static str, Ask); 5] {
    let two = vec![root("one", LEAF, 5), root("two", LEAF, 5)];
    [
        ("permit", Ask::new("order-1")),
        (
            "gate-denial",
            Ask::new("order-1").with(|ask| ask.request = outside_request()),
        ),
        (
            "trust-denial",
            Ask::new("order-1").with(|ask| ask.trust = Some(policy(None, MIDDLE))),
        ),
        (
            "no-match",
            Ask::new("order-1").with(|ask| {
                ask.chains = two;
                ask.request = outside_request();
            }),
        ),
        (
            "last-quota",
            Ask::new("order-1").with(|ask| ask.chains = vec![chain(["LIMIT 1 calls\n"; 2])]),
        ),
    ]
}

/// Runs in a child process: asks again for the outcome that the ledger file is named after.
#[test]
fn hf207_replay_child() {
    let Some(path) = std::env::var_os("HF110_CHILD_LEDGER").map(PathBuf::from) else {
        return;
    };
    let name = path.file_stem().unwrap().to_str().unwrap();
    let (_, ask) = outcomes()
        .into_iter()
        .find(|(known, _)| *known == name)
        .unwrap();
    let record = replayed(ask.again(&mut open_unverified(&path)));
    println!("record: {}", told(&record));
}

/// A process of its own gets the recorded decision again, and no row or byte of the ledger changes.
#[test]
fn hf207_new_process_replays_every_recorded_outcome() {
    for (name, ask) in outcomes() {
        let site = Site::named(&format!("{name}.sqlite"));
        permit(&mut site.plain(), -10).unwrap();
        upgrade(&site);
        let first = match ask.at(&mut site.plain(), NOW).unwrap() {
            Authorization::Permitted(authority) => {
                assert_eq!(authority.payload(), ask.payload);
                authority.record().clone()
            }
            Authorization::Denied(record) => record,
            other => panic!("{name}: {other:?}"),
        };
        let permits = matches!(name, "permit" | "last-quota");
        assert_eq!(
            (first.is_permit(), first.reason().is_some()),
            (permits, !permits)
        );
        assert_eq!(first.position(), 2);
        assert_eq!(first.receipt().timestamp(), NOW);
        assert_eq!(table(&site.ledger, "operations").len(), 1);
        for hop in ask.chains.iter().flatten() {
            let calls = calls_of(&site.ledger, hop.ast.mandate_id());
            assert_eq!(calls, i64::from(permits), "{name}");
        }

        let before = site.state();
        let child = run_child("hf207_replay_child", &site.ledger, "record: ");
        assert_eq!(child, told(&first), "{name}");
        assert_eq!(site.state(), before, "{name}");
        let receipts = site.plain().list_receipts().unwrap();
        let stored = receipts[1].receipt().as_v2().unwrap();
        assert_eq!(
            (stored, receipts[1].reason()),
            (first.receipt(), first.reason())
        );
    }
}

/// Neither later work nor what would refuse the request now hides the record of an identity.
#[test]
fn hf207_retry_long_after_still_finds_its_record() {
    let site = upgraded();
    let ask = Ask::new("order-1");
    let first = permitted(ask.at(&mut site.plain(), NOW)).record().clone();
    let mut ledger = site.plain();
    for later in 0..20 {
        permit(&mut ledger, later).unwrap();
    }
    for spent in ["order-2", "order-3", "order-4", "order-5"] {
        let _ = permitted(Ask::new(spent).at(&mut ledger, NOW + 30));
    }
    let used_up = denied(Ask::new("order-6").at(&mut ledger, NOW + 30));
    assert!(
        used_up.reason().unwrap().contains("quota"),
        "{:?}",
        used_up.reason()
    );
    let root = RevocationTarget::Mandate(ask.chains[0][0].ast.mandate_id());
    ledger
        .record_revocation(&revocation_of(root, NOW + 31), &"ab".repeat(64))
        .unwrap();
    let before = site.state();
    // The proofs of the grant end 100,000 seconds after `NOW`.
    let expired = denied(Ask::new("order-7").at(&mut copy_of(&site).plain(), NOW + 200_000));
    assert!(expired.reason().is_some());
    assert_eq!(replayed(ask.again(&mut ledger)), first);
    assert_eq!(site.state(), before);
}

/// No statement of the product changes, replaces or removes a row of the table, and one adds one.
#[test]
fn hf207_no_product_source_rewrites_an_identity() {
    fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                found.push(path);
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut found = Vec::new();
    for member in fs::read_dir(crates).unwrap() {
        sources(&member.unwrap().path().join("src"), &mut found);
    }
    let mut inserts = 0;
    for path in found {
        if path.to_string_lossy().ends_with("_tests.rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap().to_lowercase();
        let text: Vec<&str> = text.split_whitespace().collect();
        let text = text.join(" ").replace(['"', '`', '[', ']'], "");
        for forbidden in [
            "update operations",
            "update or replace operations",
            "update or ignore operations",
            "delete from operations",
            "replace into operations",
            "ignore into operations",
            "alter table operations",
            "drop table operations",
            "drop table if exists operations",
            "on operations",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {}", path.display());
        }
        inserts += text.matches("insert into operations ").count();
    }
    assert_eq!(inserts, 1);
}

/// The outcome of one attempt among several.
fn outcome(result: Result<Authorization, OperationError>) -> &'static str {
    match result {
        Ok(Authorization::Permitted(_)) => "permitted",
        Ok(Authorization::Replayed(_)) => "replayed",
        Err(OperationError::Conflict) => "conflict",
        other => panic!("unexpected outcome: {other:?}"),
    }
}

/// The request of racer `at`, which is another one for each racer where they `differ`.
fn racer(at: u8, differ: bool) -> Ask {
    let digest = [if differ { at } else { 0 }; 32];
    Ask::new("order-1").with(|ask| ask.payload = Payload::Digest(digest))
}

/// One racer decided, and every other one found its record.
#[track_caller]
fn assert_one_decision(site: &Site, mut outcomes: Vec<String>, differ: bool) {
    outcomes.sort();
    let others = if differ { "conflict" } else { "replayed" };
    let mut expected = vec![others.to_string(); outcomes.len() - 1];
    expected.push("permitted".to_string());
    expected.sort();
    assert_eq!(outcomes, expected);
    assert_eq!(table(&site.ledger, "receipts_v2").len(), 2);
    assert_eq!(table(&site.ledger, "operations").len(), 1);
    for hop in &Ask::new("order-1").chains[0] {
        assert_eq!(calls_of(&site.ledger, hop.ast.mandate_id()), 1);
    }
    assert_eq!(site.plain().verify_integrity().unwrap(), 2);
}

#[test]
fn hf207_threads_with_one_identity_make_one_decision() {
    const RACERS: u8 = 6;
    for differ in [false, true] {
        let site = upgraded_off_the_disk();
        let (path, start) = (&site.ledger, &Barrier::new(usize::from(RACERS)));
        let outcomes = thread::scope(|scope| {
            let racers: Vec<_> = (0..RACERS)
                .map(|at| {
                    scope.spawn(move || {
                        let mut ledger = open_unverified(path);
                        start.wait();
                        outcome(racer(at, differ).at(&mut ledger, NOW)).to_string()
                    })
                })
                .collect();
            racers.into_iter().map(|one| one.join().unwrap()).collect()
        });
        assert_one_decision(&site, outcomes, differ);
    }
}

/// Runs in a child process: says that it is ready and asks once its parent says so.
#[test]
fn hf207_racing_child() {
    let Some(path) = std::env::var_os("HF207_RACE_LEDGER") else {
        return;
    };
    let number = |name: &str| std::env::var(name).unwrap().parse::<u8>().unwrap();
    let ask = racer(number("HF207_RACE_AT"), number("HF207_RACE_DIFFER") == 1);
    let mut ledger = open_unverified(Path::new(&path));
    println!("\nready");
    std::io::stdin().read_line(&mut String::new()).unwrap();
    println!("\noutcome: {}", outcome(ask.at(&mut ledger, NOW)));
}

#[test]
fn hf207_processes_with_one_identity_make_one_decision() {
    for differ in [false, true] {
        let site = upgraded_off_the_disk();
        let mut children: Vec<_> = (0..4)
            .map(|at| {
                let mut child = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "hf207_racing_child", "--nocapture"])
                    .env("HF207_RACE_LEDGER", &site.ledger)
                    .env("HF207_RACE_AT", at.to_string())
                    .env("HF207_RACE_DIFFER", u8::from(differ).to_string())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
                assert!(lines.any(|line| line.unwrap() == "ready"));
                (child, lines)
            })
            .collect();
        for (child, _) in &mut children {
            child.stdin.take().unwrap().write_all(b"go\n").unwrap();
        }
        let outcomes = children.into_iter().map(|(mut child, lines)| {
            let said: Vec<String> = lines
                .map(Result::unwrap)
                .filter_map(|line| line.strip_prefix("outcome: ").map(str::to_string))
                .collect();
            assert!(child.wait().unwrap().success());
            said.concat()
        });
        assert_one_decision(&site, outcomes.collect(), differ);
    }
}

/// A request that a policy of tenant `acme` permits over either of two chains.
fn bound_ask() -> Ask {
    Ask::new("order-1").with(|ask| {
        ask.chains = vec![root("one", LEAF, 5), root("two", LEAF, 5)];
        ask.trust = Some(policy(Some("acme"), ROOT));
    })
}

/// Each bound item alone makes another request, which is refused before anything is judged.
#[test]
fn hf207_each_changed_bound_item_is_a_conflict() {
    type Change = fn(&mut Ask);
    let site = upgraded();
    let ask = bound_ask();
    let _ = permitted(ask.at(&mut site.plain(), NOW));
    let before = site.state();
    let changes: [(&str, Change); 14] = [
        ("key", |ask| ask.secret = [0xc8; 32]),
        ("payload", |ask| ask.payload = Payload::Digest([0xe4; 32])),
        ("no payload", |ask| ask.payload = Payload::Absent),
        ("action", |ask| ask.request.action.push('s')),
        ("kind", |ask| ask.request.resource_kind.push('s')),
        ("resource", |ask| ask.request = outside_request()),
        ("fact", |ask| ask.facts = amounts("20.1", "1.0")),
        ("added fact", |ask| {
            ask.facts = amounts("20.0", "1.0").with("note", Scalar::Bool(true));
        }),
        ("no fact", |ask| ask.facts = VerifiedFacts::new()),
        ("tenant", |ask| ask.trust = Some(policy(Some("b"), ROOT))),
        ("no tenant", |ask| ask.trust = None),
        ("fewer chains", |ask| ask.chains.truncate(1)),
        ("more chains", |ask| ask.chains.push(root("three", LEAF, 5))),
        ("other chain", |ask| ask.chains[1] = root("three", LEAF, 5)),
    ];
    for (item, change) in changes {
        let result = ask.clone().with(change).again(&mut site.plain());
        assert!(
            matches!(result, Err(OperationError::Conflict)),
            "{item}: {result:?}"
        );
        assert_eq!(site.state(), before, "{item}");
    }
    let _ = replayed(ask.again(&mut site.plain()));
}

/// What the commitment does not bind can change without making another request of a retry.
#[test]
fn hf207_each_changed_unbound_item_is_a_replay() {
    type Change = fn(&mut Ask);
    let site = upgraded();
    let ask = bound_ask();
    let first = permitted(ask.at(&mut site.plain(), NOW)).record().clone();
    let changes: [(&str, Change); 4] = [
        ("revocations", |ask| {
            for hop in ask.chains.iter().flatten() {
                let target = RevocationTarget::Mandate(hop.ast.mandate_id());
                ask.extra.insert(revocation_of(target, NOW - 5)).unwrap();
            }
        }),
        ("policy", |ask| {
            ask.trust = Some(policy(Some("acme"), MIDDLE))
        }),
        ("order of chains", |ask| ask.chains.reverse()),
        ("renewed envelope", |ask| {
            for hop in ask.chains.iter_mut().flatten() {
                hop.proof.valid_until = NOW - 1;
                hop.proof.anchor_id = "another-anchor".to_string();
            }
        }),
    ];
    let before = site.state();
    for (item, change) in changes {
        let changed = ask.clone().with(change);
        assert_eq!(replayed(changed.again(&mut site.plain())), first, "{item}");
        assert_eq!(site.state(), before, "{item}");
    }
    revoke(&mut site.plain(), "unrelated").unwrap();
    assert_eq!(replayed(ask.again(&mut site.plain())), first);
}

#[test]
fn hf207_two_actors_use_one_identity_apart() {
    let site = upgraded();
    let ours = Ask::new("order-1").with(|ask| ask.chains = vec![root("one", LEAF, 5)]);
    let theirs = Ask::new("order-1").with(|ask| {
        ask.actor = key(MIDDLE);
        ask.request.actor_key = key(MIDDLE);
        ask.chains = vec![root("two", MIDDLE, 5)];
    });
    let first = permitted(ours.at(&mut site.plain(), NOW)).record().clone();
    let second = permitted(theirs.at(&mut site.plain(), NOW))
        .record()
        .clone();
    assert_eq!((first.position(), second.position()), (2, 3));
    assert_eq!(replayed(ours.again(&mut site.plain())), first);
    assert_eq!(replayed(theirs.again(&mut site.plain())), second);
    assert_eq!(second.receipt().actor_key(), &key(MIDDLE));
}

/// A request of another actor than the candidates' is recorded as a selection records it and has
/// nothing to do with the identity it names.
#[test]
fn hf207_mismatched_actor_binds_and_finds_nothing() {
    let several = vec![root("one", LEAF, 5), root("two", LEAF, 5)];
    for chains in [vec![root("one", LEAF, 5)], several] {
        let site = upgraded();
        let ask = Ask::new("order-1").with(|ask| ask.chains = chains);
        let foreign = ask.clone().with(|ask| ask.request.actor_key = key(MIDDLE));
        let copy = copy_of(&site);
        for round in 0..2 {
            let mut foreign = foreign.clone();
            if round == 1 {
                // The reason that is recorded then is that of the revocation.
                let root = RevocationTarget::Mandate(ask.chains[0][0].ast.mandate_id());
                foreign.extra.insert(revocation_of(root, NOW)).unwrap();
            }
            let result = foreign.at(&mut site.plain(), NOW + round);
            let Ok(Authorization::ActorMismatch { reason, receipt }) = result else {
                panic!("not a mismatch: {result:?}");
            };
            let ruling = foreign.selected(&copy.ledger, NOW + round);
            assert_eq!(*receipt, ruling.receipt);
            assert_eq!(Verdict::Deny { reason }, ruling.verdict);
            assert_eq!(rows(&site.ledger), rows(&copy.ledger));
            assert!(table(&site.ledger, "operations").is_empty());
        }
        // The identity is free, and once it is used the mismatch still does not find it.
        let _ = permitted(ask.at(&mut site.plain(), NOW));
        let again = foreign.at(&mut site.plain(), NOW);
        assert!(
            matches!(again, Ok(Authorization::ActorMismatch { .. })),
            "{again:?}"
        );
        assert_eq!(table(&site.ledger, "operations").len(), 1);
    }
}

/// No printed form of a result or an error holds the key, the identity or a reason, and a conflict
/// tells nothing of the record.
#[test]
fn hf207_no_printed_result_tells_a_secret() {
    let site = upgraded();
    let ask = Ask::new("canary-identity");
    let refused = Ask::new("canary-refused").with(|ask| ask.request = outside_request());
    let foreign = ask.clone().with(|ask| ask.request.actor_key = key(MIDDLE));
    let mut ledger = site.plain();
    let denial = refused.at(&mut ledger, NOW);
    let printed = [
        format!("{:?}", ask.at(&mut ledger, NOW)),
        format!("{denial:?}"),
        format!("{:?}", ask.again(&mut ledger)),
        format!("{:?}", refused.again(&mut ledger)),
        format!("{:?}", foreign.at(&mut ledger, NOW)),
    ];
    let reason = denied(denial).reason().unwrap().to_string();
    let secret = encode_lower_hex(&SECRET);
    for (text, name) in printed.iter().zip([
        "Ok(Permitted(",
        "Ok(Denied(",
        "Ok(Replayed(",
        "Ok(Replayed(",
        "Ok(ActorMismatch {",
    ]) {
        assert!(text.starts_with(name), "{text}");
        for canary in [
            "199, 199",
            "canary",
            "ops-",
            "does not match",
            &secret,
            &reason,
        ] {
            assert!(!text.contains(canary), "{canary}: {text}");
        }
    }
    let conflict = ask.with(|ask| ask.secret = [1; 32]).again(&mut ledger);
    let conflict = conflict.unwrap_err();
    assert_eq!(format!("{conflict:?}"), "Conflict");
    assert_eq!(
        conflict.to_string(),
        "the operation identity is already recorded for a different request"
    );
    assert!(conflict.source().is_none());
}

/// One chain and several, with and without a policy, for a permit and a denial.
fn decisions() -> Vec<Ask> {
    let several = ["one", "two", "three"].map(|name| root(name, LEAF, 5));
    let mut found = Vec::new();
    for chains in [vec![chain(["LIMIT 5 calls\n"; 2])], several.to_vec()] {
        for trust in [None, Some(policy(None, ROOT)), Some(policy(None, MIDDLE))] {
            for request in [request(), outside_request()] {
                found.push(Ask::new("order-1").with(|ask| {
                    ask.chains.clone_from(&chains);
                    ask.trust.clone_from(&trust);
                    ask.request = request;
                }));
            }
        }
    }
    found
}

/// The identity changes neither the receipt, its reason nor a charge of what the existing calls
/// record at the same time.
#[test]
fn identified_receipt_has_the_bytes_of_an_unidentified_one() {
    let mut verdicts = Vec::new();
    for ask in decisions() {
        let site = upgraded();
        let copy = copy_of(&site);
        let result = ask.at(&mut site.plain(), NOW + 7).unwrap();
        let record = match &result {
            Authorization::Permitted(authority) => authority.record(),
            Authorization::Denied(record) => record,
            other => panic!("{other:?}"),
        };
        let (verdict, receipt) = ask.without_identity(&copy.ledger, NOW + 7);
        assert_eq!(record.receipt().encode(), receipt.encode());
        let reason = match &verdict {
            Verdict::Permit => None,
            Verdict::Deny { reason } => Some(reason.as_str()),
        };
        assert_eq!(record.reason(), reason);
        assert_eq!(table(&site.ledger, "quota_"), table(&copy.ledger, "quota_"));
        let stored = |site: &Site| site.plain().list_receipts().unwrap();
        assert_eq!(stored(&site), stored(&copy));
        verdicts.push((ask.chains.len(), record.is_permit()));
    }
    for expected in [(1, true), (1, false), (3, true), (3, false)] {
        assert!(verdicts.contains(&expected), "{expected:?}");
    }
}

/// Spent chains are passed over in the order of a selection. A chain with a pinned profile makes no
/// candidate set, so it can bind nothing.
#[test]
fn hf207_choice_is_that_of_a_selection() {
    let site = upgraded();
    let copy = copy_of(&site);
    for (at, identity) in ["order-1", "order-2", "order-3"].into_iter().enumerate() {
        let ask = Ask::new(identity).with(|ask| {
            ask.chains = ["one", "two", "three"]
                .map(|name| root(name, LEAF, 1))
                .to_vec();
        });
        let authority = permitted(ask.at(&mut site.plain(), NOW));
        let receipt = ask.selected(&copy.ledger, NOW).receipt;
        assert_eq!(authority.record().receipt(), &receipt);
        assert_eq!(receipt.chain_ids(), ask.set().candidates()[at].chain_ids());
    }

    let profiled = verified(&format!(
        "HANDFEST v1\nPROFILE ops.v1 sha256:{}\nFROM org \"p\" (key: {ROOT})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\n",
        "0a".repeat(32)
    ));
    let refused = CandidateSet::new(key(LEAF), vec![vec![profiled]]).unwrap_err();
    assert!(
        matches!(
            refused,
            SelectionError::UnsoundCandidate { candidate: 0, .. }
        ),
        "{refused:?}"
    );
}

/// A time that no receipt can hold refuses the request as a whole and leaves the identity free.
#[test]
fn hf207_whole_request_refusal_leaves_the_identity_free() {
    let site = upgraded();
    let ask = bound_ask().with(|ask| ask.request = outside_request());
    let before = site.state();
    let refused = ask.at(&mut site.plain(), i64::MAX).unwrap_err();
    assert!(
        matches!(
            refused,
            OperationError::Refused(SelectionError::TimeOutOfRange {
                timestamp: i64::MAX
            })
        ),
        "{refused:?}"
    );
    assert_eq!(refused.source().unwrap().to_string(), refused.to_string());
    assert_eq!(site.state(), before);
    let _ = denied(ask.at(&mut site.plain(), NOW));
}

#[test]
fn hf207_ledger_without_the_table_is_refused_with_the_command() {
    let site = Site::with_permit();
    let before = site.state();
    let refused = Ask::new("order-1").again(&mut site.plain()).unwrap_err();
    let path = fs::canonicalize(&site.ledger).unwrap();
    assert!(
        matches!(&refused, OperationError::NotUpgraded(at) if *at == path),
        "{refused:?}"
    );
    let path = handfest_ledger::quote_path(&path);
    assert_eq!(
        refused.to_string(),
        format!("ledger {path} does not record operation identities until it is upgraded; run: handfest upgrade-ledger --ledger {path}")
    );
    assert!(refused.source().is_none());
    assert_eq!(site.state(), before);

    // A ledger in memory has no file that the command could upgrade.
    let mut memory = SqliteLedger::open_in_memory().unwrap();
    let refused = Ask::new("order-1").again(&mut memory).unwrap_err();
    assert!(
        matches!(&refused, OperationError::NotUpgraded(at) if at.as_os_str() == ":memory:"),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        "a ledger in memory cannot record operation identities; use a ledger file after: handfest upgrade-ledger --ledger <PATH>"
    );
    assert!(memory.list_receipts().unwrap().is_empty());
}

/// Under a witness the call records and publishes what the existing calls do: a checkpoint for a
/// permit and none for a denial. A replay adds none.
#[test]
fn hf207_witnessed_call_checkpoints_a_permit_only() {
    for ask in decisions() {
        let site = Site::with_permit();
        upgrade(&site);
        let copy = copy_of(&site);
        fs::copy(&site.log, &copy.log).unwrap();
        let result = ask.at(&mut site.strict(), NOW + 7).unwrap();
        let permits = matches!(result, Authorization::Permitted(_));
        assert_eq!(site.log_lines().len(), 1 + usize::from(permits));
        let select = AtomicSelectRequest {
            candidates: &ask.set(),
            request: &ask.request,
            facts: &ask.facts,
            extra_revocations: &ask.extra,
            trust: ask.trust.as_ref(),
            now: NOW + 7,
        };
        copy.strict().select_and_record(select).unwrap();
        assert_eq!(copy.log_lines().len(), site.log_lines().len());
        assert_eq!(table(&site.ledger, "quota_"), table(&copy.ledger, "quota_"));
        let stored = |site: &Site| site.plain().list_receipts().unwrap();
        assert_eq!(stored(&site), stored(&copy));

        let before = site.state();
        let anchored = site.witness.calls();
        let _ = replayed(ask.again(&mut site.strict()));
        assert_eq!((site.state(), site.witness.calls()), (before, anchored));
        site.audit().unwrap();
        site.assert_goes_on();
    }
}

/// A checkpoint log kept in memory gets the checkpoint of each identified permit. Without it the
/// next call would find the permit uncovered.
#[test]
fn hf207_witnessed_call_keeps_its_checkpoint_in_memory() {
    let site = Site::new();
    drop(site.plain());
    upgrade(&site);
    let strict = WitnessPolicy::SyncStrict;
    let mut ledger = AnchoredLedger::new(site.plain(), site.witness.clone(), strict).unwrap();
    for (identity, checkpoints) in [("order-1", 1), ("order-2", 2)] {
        let ask = Ask::new(identity);
        let authority = permitted(ask.at(&mut ledger, NOW));
        assert_eq!(ledger.verify_witness_checkpoints().unwrap(), checkpoints);
        assert_eq!(replayed(ask.again(&mut ledger)), *authority.record());
        assert_eq!(ledger.verify_witness_checkpoints().unwrap(), checkpoints);
    }
    let outside = Ask::new("order-3").with(|ask| ask.request = outside_request());
    let _ = denied(outside.at(&mut ledger, NOW));
    assert_eq!(ledger.verify_witness_checkpoints().unwrap(), 2);
    assert_eq!((site.witness.calls(), site.log.exists()), (2, false));
}

//! The read and wait conformance suite for a mail server, run through its two local adapters
//! (HF-209).

mod adapters;
mod disclosure;
mod facts;
mod published;
#[path = "runner.rs"]
mod runner_proof;
mod waits;

#[path = "../../examples/mail_conformance/client.rs"]
mod client;
#[path = "../../examples/mail_conformance/closed.rs"]
mod closed;
#[path = "../../examples/mail_conformance/events.rs"]
mod events;
#[path = "../../examples/mail_conformance/fixtures.rs"]
mod fixtures;
#[path = "../../examples/mail_conformance/generate.rs"]
mod generate;
#[path = "../../examples/mail_conformance/identity.rs"]
mod identity;
#[path = "identity.rs"]
mod identity_proof;
#[path = "../../examples/mail_conformance/mcp.rs"]
mod mcp;
#[path = "../../examples/mail_conformance/rest.rs"]
mod rest;
#[path = "../../examples/mail_conformance/runner.rs"]
mod runner;
#[path = "../../examples/mail_conformance/server.rs"]
mod server;
#[path = "../../examples/mail_conformance/store.rs"]
mod store;
#[path = "../../examples/mail_conformance/table.rs"]
mod table;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::LazyLock;
use std::time::Duration;

use handfest_core::gate::CursorKey;
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2, VerdictV2};
use handfest_core::trust::TenantId;
use handfest_ledger::SqliteLedger;
use handfest_pep::{Caller, Clock, MonotonicClock, WaitLimits};
use tempfile::TempDir;

use client::{McpClient, RestClient};
use mcp::Mcp;
use rest::Rest;
use runner::{agree, complete, run, Receipt, Run, RunError, Suite};
use server::{Secrets, Server, Session};
use table::Case;

const SUITE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/examples/mail_conformance/suite"
);
const START: i64 = 1_795_600_000;
const REFUSED: &str = r#"{"error":"refused"}"#;

fn suite() -> &'static Suite {
    static PUBLISHED: LazyLock<Suite> = LazyLock::new(|| Suite::load(Path::new(SUITE)).unwrap());
    &PUBLISHED
}

fn case(id: &str) -> &'static Case {
    let found = suite().table.cases.iter().find(|case| case.id == id);
    found.unwrap_or_else(|| panic!("there is no case {id}"))
}

type Replays = BTreeMap<String, Result<[Run; 2], RunError>>;

/// Runs one case on both adapters, each of which must match the table and then the other one.
fn replay(suite: &Suite, case: &Case) -> Result<[Run; 2], RunError> {
    let rest = run(suite, case, "rest", (&Rest, &RestClient))?;
    let mcp = run(suite, case, "mcp", (&Mcp, &McpClient))?;
    agree(&rest, &mcp)?;
    Ok([rest, mcp])
}

/// Replays every case. They share nothing, so their order means nothing.
fn replay_all(suite: &Suite) -> Replays {
    let parts = suite.table.cases.chunks(14);
    std::thread::scope(|scope| {
        let parts = parts.map(|part| {
            let runs = part
                .iter()
                .map(|case| (case.id.clone(), replay(suite, case)));
            scope.spawn(|| runs.collect::<Vec<_>>())
        });
        let parts: Vec<_> = parts.collect();
        let runs = parts.into_iter().flat_map(|part| part.join().unwrap());
        runs.collect()
    })
}

/// The two runs of one published case, which each test that needs them shares.
fn both(id: &str) -> &'static [Run; 2] {
    static RUNS: LazyLock<Replays> = LazyLock::new(|| replay_all(suite()));
    match &RUNS[id] {
        Ok(runs) => runs,
        Err(error) => panic!("{error}"),
    }
}

/// The receipt and what is recorded beside it: the name of the code, the reason, and how many
/// grants are charged.
fn told(receipt: &Receipt) -> (ReceiptV2, Option<&'static str>, String, usize) {
    let found = ReceiptV2::decode(&receipt.bytes).unwrap();
    let code = match found.verdict() {
        VerdictV2::Permit => None,
        VerdictV2::Deny(code) => Some(code.name()),
    };
    let (reason, charged) = (receipt.reason.clone(), found.charges().len());
    (found, code, reason.unwrap_or_default(), charged)
}

/// Both clocks of a server that a test asks without the runner.
#[derive(Clone)]
struct Still(Rc<Cell<i64>>);

impl Clock for Still {
    fn now_unix(&self) -> i64 {
        self.0.get()
    }
}

impl MonotonicClock for Still {
    fn monotonic_now(&self) -> Duration {
        Duration::from_secs(self.0.get().unsigned_abs())
    }
}

/// A server with the messages of the first world.
fn direct() -> (Server<Still, Still>, TempDir) {
    let dir = TempDir::new().unwrap();
    let limits = WaitLimits::new(3, 2, 60).unwrap();
    let clock = Still(Rc::new(Cell::new(START)));
    let secrets = Secrets {
        cursor_key: CursorKey::new([1; 32]),
        blinding: Box::new(|| EvidenceBlinding::new([2; 32])),
    };
    let server = Server::new(
        &dir.path().join("ledger.sqlite"),
        &suite().fixtures,
        "first",
        (limits, Duration::from_secs(60)),
        (clock.clone(), clock),
        secrets,
    );
    (server.unwrap(), dir)
}

/// The reader with the grant for the codes of `m-alpha`.
fn code_reader() -> Session {
    let fixtures = &suite().fixtures;
    let grants = ["alpha-root", "alpha-code"];
    Session {
        caller: Caller {
            actor_key: fixtures.keys["reader"].clone(),
            tenant: Some(TenantId::parse("acme").unwrap()),
        },
        grants: grants.map(|name| fixtures.grants[name].clone()).into(),
    }
}

/// Every receipt of the ledger in `dir`, with its reason.
fn receipts(dir: &TempDir) -> Vec<Receipt> {
    let ledger = SqliteLedger::open_read_only(dir.path().join("ledger.sqlite")).unwrap();
    let decisions = ledger.list_receipts().unwrap();
    let decisions = decisions.iter().map(|decision| Receipt {
        bytes: decision.receipt().as_v2().unwrap().encode(),
        reason: decision.reason().map(str::to_string),
    });
    decisions.collect()
}

#[test]
fn every_case_runs_on_both_adapters_and_they_agree() {
    let cases = &suite().table.cases;
    let runs: Vec<_> = cases.iter().flat_map(|case| both(&case.id)).collect();
    complete(&suite().table, &["rest", "mcp"], &runs).unwrap();
    assert_eq!((cases.len(), runs.len()), (190, 380));
    let stated: usize = cases.iter().map(|case| case.steps.len()).sum();
    let ran: usize = runs.iter().map(|run| run.steps.len()).sum();
    assert_eq!(ran, stated * 2);
    // Every other case compares receipts. These decide nothing: a registration that opens,
    // lapses or ends by its clock leaves no record, and so does an event at a failing ledger.
    let silent = runs.iter().filter(|run| {
        let mut steps = run.steps.iter();
        steps.all(|step| step.receipts.is_empty())
    });
    let silent: BTreeSet<_> = silent.map(|run| run.case.as_str()).collect();
    let expected = [
        "id.directory",
        "notice.after-ledger-fault",
        "notice.clock-back",
        "notice.clock-back-late",
        "notice.lapse",
        "notice.late-lapse",
        "notice.ledger-fault",
        "notice.monotonic-back",
    ];
    assert_eq!(silent, BTreeSet::from(expected));
}

/// The denied steps of each case with their code and the start of their reason. Every other step
/// that asks for something is a control, which is permitted and charged.
const DENIALS: [(&str, &[usize], &str, &str); 13] = [
    (
        "deny.root-unowned",
        &[1, 3, 4, 5, 6],
        "TrustPolicy",
        "trust-policy sha256:",
    ),
    (
        "deny.root-other-owner",
        &[1, 3, 4, 5, 6],
        "TrustPolicy",
        "trust-policy sha256:",
    ),
    (
        "deny.actor",
        &[1, 3, 4, 5, 6],
        "ActorMismatch",
        "request actor key ",
    ),
    (
        "deny.mailbox",
        &[1, 2, 5, 6, 7, 8],
        "ResourceOutsideMandate",
        "profile_resource_not_matched",
    ),
    (
        "deny.widened-child",
        &[1, 3, 4, 5, 6],
        "PreGate",
        "attenuation_failed",
    ),
    (
        "deny.envelope",
        &[1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
        "PreGate",
        "chain_unverified",
    ),
    (
        "deny.revoked",
        &[3, 4, 5, 6, 7],
        "RevokedMandate",
        "hop 0: mandate ",
    ),
    (
        "deny.revoked-child",
        &[4, 5, 6, 7, 8],
        "RevokedMandate",
        "hop 1: mandate ",
    ),
    (
        "deny.revoked-later",
        &[6, 7, 8, 9, 10],
        "RevokedMandate",
        "hop 0: mandate ",
    ),
    (
        "deny.expired",
        &[5, 6, 7, 8, 9],
        "InvalidProof",
        "hop 1: timestamp ",
    ),
    (
        "deny.revoked-observation",
        &[3],
        "RevokedMandate",
        "hop 0: mandate ",
    ),
    (
        "deny.expired-observation",
        &[2],
        "InvalidProof",
        "hop 1: timestamp ",
    ),
    (
        "deny.calls",
        &[1, 4, 5],
        "CallQuotaExhausted",
        "profile_calls_exhausted",
    ),
];

#[test]
fn each_part_and_each_denial_has_its_record() {
    for (id, denied, code, reason) in DENIALS {
        for run in both(id) {
            let steps = run.steps.iter().enumerate();
            let asked = steps.filter(|(_, step)| step.operation.is_some());
            let (refused, controls): (Vec<_>, _) = asked.partition(|(n, _)| denied.contains(n));
            assert_eq!(refused.len(), denied.len(), "{id}");
            for (_, step) in refused {
                let (_, found, why, charged) = told(&step.receipts[0]);
                assert_eq!((found, charged), (Some(code), 0), "{id}");
                assert!(why.starts_with(reason), "{id}: {why}");
                assert_eq!(
                    (step.receipts.len(), &*step.sent[0].body),
                    (1, REFUSED),
                    "{id}"
                );
            }
            assert!(!Vec::is_empty(&controls), "{id} has no control");
            for (_, step) in controls {
                let (receipt, found, _, charged) = told(&step.receipts[0]);
                assert_eq!((found, charged), (None, receipt.chain_ids().len()), "{id}");
                assert!(step.sent[0].body.contains(r#""code":"QZ"#), "{id}");
            }
        }
    }
    // Each part under a grant for that part alone. The others are refused for their action.
    for (id, shown) in [
        ("read.code-only", &["code"][..]),
        ("read.headers-only", &["headers"]),
        ("read.body-only", &["body", "preview"]),
    ] {
        for run in both(id) {
            let parts = ["code", "headers", "body", "preview"];
            for (part, step) in parts.iter().zip(&run.steps) {
                let (_, code, reason, charged) = told(&step.receipts[0]);
                let body = &step.sent[0].body;
                if shown.contains(part) {
                    assert_eq!((code, charged), (None, 2), "{id} {part}");
                    assert!(body.contains(&format!(r#","{part}":""#)), "{id} {part}");
                } else {
                    let outside = (Some("ActionOutsideMandate"), "profile_action_not_allowed");
                    assert_eq!((code, &*reason, charged), (outside.0, outside.1, 0));
                    assert_eq!(body, REFUSED, "{id} {part}");
                }
            }
        }
    }
}

#[test]
fn a_failing_ledger_gives_one_fixed_reply_and_no_data() {
    for run in both("deny.ledger-fault") {
        let bodies: Vec<_> = run.steps.iter().map(|step| &*step.sent[0].body).collect();
        let unavailable = r#"{"error":"unavailable"}"#;
        assert_eq!(bodies[..5], [unavailable; 5]);
        assert!(run.steps[..5].iter().all(|step| step.receipts.is_empty()));
        assert_eq!(run.steps[5].receipts.len(), 1);
        // A request that is badly formed as well gives the same reply.
        assert_eq!((bodies[6], run.steps[6].receipts.len()), (unavailable, 0));
    }
}

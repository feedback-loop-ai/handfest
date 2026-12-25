//! Mandates, requests and a bounded meeting point of the cases in which several connections use one
//! ledger. The ledger suites and the read gate's own tests share them.

use std::sync::{Condvar, Mutex};
use std::time::Duration;

use handfest_core::ast::{parse_rfc3339_utc, Decimal, HandfestAst, KeyId, MandateId, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate};
use handfest_core::AssuranceLevel;
use tempfile::TempDir;

/// Ends a case whose other side never comes. Nothing is judged by it.
pub(crate) const HANG: Duration = Duration::from_secs(60);

/// A barrier that a failed thread cannot turn into a hang.
pub(crate) struct Meeting {
    size: usize,
    /// How many wait, and how many times all have met.
    state: Mutex<(usize, usize)>,
    met: Condvar,
}

impl Meeting {
    pub(crate) fn of(size: usize) -> Self {
        Self {
            size,
            state: Mutex::new((0, 0)),
            met: Condvar::new(),
        }
    }

    pub(crate) fn wait(&self) {
        let mut state = self.state.lock().expect("no other thread failed here");
        let round = state.1;
        state.0 += 1;
        if state.0 == self.size {
            *state = (0, round + 1);
            self.met.notify_all();
            return;
        }
        let (state, waited) = self
            .met
            .wait_timeout_while(state, HANG, |state| state.1 == round)
            .expect("no other thread failed here");
        drop(state);
        assert!(!waited.timed_out(), "the other threads did not come");
    }
}

/// A directory in shared memory where the system has it.
///
/// Whoever waits for the lock of a ledger gives up after 5 seconds, and one stalled sync of a disk
/// can take that long.
pub(crate) fn off_the_disk() -> TempDir {
    TempDir::new_in("/dev/shm").unwrap_or_else(|_| TempDir::new().unwrap())
}

pub(crate) fn ts(s: &str) -> i64 {
    parse_rfc3339_utc(s).expect("valid timestamp")
}

pub(crate) fn key(s: &str) -> KeyId {
    KeyId::parse(s).expect("valid key id")
}

pub(crate) fn dec(s: &str) -> Decimal {
    Decimal::parse(s).expect("valid decimal")
}

pub(crate) fn verified(ast: HandfestAst) -> VerifiedMandate {
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: ts("2026-11-24T00:00:00Z"),
        valid_until: ts("2026-11-26T00:00:00Z"),
    };
    VerifiedMandate::legacy(ast, proof)
}

pub(crate) fn root_calls_mandate(limit_calls: u64) -> VerifiedMandate {
    let ast = parse_mandate(&format!(
        concat!(
            "HANDFEST v1\n",
            "FROM human \"valentin\" (key: ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)\n",
            "TO agent \"dispatcher\" (key: ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)\n",
            "DELEGATION max 1 hop\n",
            "ALLOW git.pr.merge\n",
            "ON repo \"feedback-loop-ai/*\"\n",
            "WHERE resource.author == \"valentin\"\n",
            "LIMIT {limit_calls} calls\n",
        ),
        limit_calls = limit_calls
    ))
    .unwrap();
    verified(ast)
}

pub(crate) fn child_calls_mandate(
    parent: MandateId,
    label: &str,
    limit_calls: u64,
) -> VerifiedMandate {
    let ast = parse_mandate(&format!(
        concat!(
            "HANDFEST v1\n",
            "PARENT {parent}\n",
            "FROM agent \"dispatcher\" (key: ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)\n",
            "TO agent \"{label}\" (key: ed25519:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc)\n",
            "DELEGATION max 0 hops\n",
            "ALLOW git.pr.merge\n",
            "ON repo \"feedback-loop-ai/handfest\"\n",
            "WHERE resource.author == \"valentin\"\n",
            "LIMIT {limit_calls} calls\n",
        ),
        parent = parent,
        label = label,
        limit_calls = limit_calls
    ))
    .unwrap();
    verified(ast)
}

pub(crate) fn merge_request() -> ActionRequest {
    ActionRequest {
        actor_key: key("ed25519:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    }
}

pub(crate) fn valentin_facts() -> VerifiedFacts {
    VerifiedFacts::new().with("resource.author", Scalar::Str("valentin".to_string()))
}

pub(crate) fn sum_and_calls_mandate() -> (VerifiedMandate, ActionRequest, VerifiedFacts) {
    let vm = verified(
        parse_mandate(concat!(
            "HANDFEST v1\n",
            "FROM org \"acme\" (key: ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)\n",
            "TO agent \"bot\" (key: ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)\n",
            "DELEGATION max 0 hops\n",
            "ALLOW pay.transfer\n",
            "ON account \"ops-*\"\n",
            "LIMIT 100.0 USD sum(resource.amount)\n",
        ))
        .unwrap(),
    );
    let req = ActionRequest {
        actor_key: key("ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        action: "pay.transfer".to_string(),
        resource_kind: "account".to_string(),
        resource_id: "ops-main".to_string(),
    };
    let facts = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("25.0")));
    (vm, req, facts)
}

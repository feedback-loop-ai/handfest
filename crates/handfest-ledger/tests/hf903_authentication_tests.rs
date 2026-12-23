//! HF-903: every enforcing ledger operation authenticates the stored rows its own transaction read.
//!
//! No signature is verified here. [`Listed`] accepts an explicit list of envelope and signature
//! pairs and refuses everything else, so each refusal below differs from an accepted pair in one
//! respect. Real signatures are proven by the anchor, engine and program tests.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use handfest_core::ast::{
    ActionPat, ActorDecl, Decimal, HandfestAstBuilder, KeyId, MandateId, Quota, ResourceSel, Scalar,
};
use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::{
    check_chain_revocations, ActionRequest, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts,
    VerifiedMandate, VerifiedRevocation,
};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::{
    AnchoredLedger, AtomicEvalRequest, CheckpointWitness, LedgerCheckpoint, LedgerError,
    ReceiptLedger, RevocationAuthError, RevocationAuthenticator, SqliteLedger, TrustPolicyLedger,
    WitnessError, WitnessPolicy, WitnessProof,
};
use rusqlite::Connection;
use serde_json::json;

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

const NOW: i64 = 1_795_600_000;
const FALLBACK: &str = "unmapped tool";
const MISSING: &str = "no revocation authenticator is configured";
const MISMATCH: &str = "authenticator result does not match the stored revocation";
const KINDS: [Kind; 4] = [
    Kind::Decision,
    Kind::PinnedDecision,
    Kind::EarlyDenial,
    Kind::Load,
];

/// The operations whose result enforces. The pinned decision also applies a trust policy, one that
/// admits the fixture's grant.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Decision,
    PinnedDecision,
    EarlyDenial,
    Load,
}

/// One recordable pair: a statement with its proof, and signature text.
#[derive(Debug, Clone, PartialEq)]
struct Pair {
    verified: VerifiedRevocation,
    signature: String,
}

/// All seven envelope fields and the signature text, as the authenticator received them.
#[derive(Debug, Clone, PartialEq)]
struct Seen(String, String, String, String, i64, i64, String, String);

impl Seen {
    fn new(fields: RawEnvelopeFields<'_>, signature: &str) -> Self {
        Self(
            fields.anchor_id.to_string(),
            fields.assurance.to_string(),
            fields.actor_kind.to_string(),
            fields.signer_key.to_string(),
            fields.valid_from,
            fields.valid_until,
            fields.canonical_words.to_string(),
            signature.to_string(),
        )
    }

    /// The fields a pair is stored under; every fixture is a human with a local key.
    fn of(pair: &Pair) -> Self {
        let proof = &pair.verified.proof;
        Self(
            proof.anchor_id.clone(),
            "local_key".to_string(),
            "human".to_string(),
            proof.signer_key.to_string(),
            proof.valid_from,
            proof.valid_until,
            render_canonical_revocation(&pair.verified.ast),
            pair.signature.clone(),
        )
    }
}

#[derive(Debug, PartialEq)]
struct NotListed;

impl fmt::Display for NotListed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("pair is not listed")
    }
}

impl Error for NotListed {}

#[derive(Clone, Default)]
struct Listed {
    accepted: Vec<(Seen, VerifiedRevocation)>,
    calls: Rc<RefCell<Vec<Seen>>>,
}

impl Listed {
    fn accepting(pairs: &[&Pair]) -> Self {
        let accepted = pairs
            .iter()
            .map(|pair| (Seen::of(pair), pair.verified.clone()))
            .collect();
        Self {
            accepted,
            ..Self::default()
        }
    }
}

impl RevocationAuthenticator for Listed {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        let seen = Seen::new(fields, signature_hex);
        self.calls.borrow_mut().push(seen.clone());
        self.accepted
            .iter()
            .find(|(pair, _)| *pair == seen)
            .map(|(_, result)| result.clone())
            .ok_or_else(|| RevocationAuthError::Refused(Box::new(NotListed)))
    }
}

struct LocalWitness;

impl CheckpointWitness for LocalWitness {
    fn witness_kind(&self) -> &str {
        "local"
    }

    fn anchor(&self, checkpoint: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        Ok(WitnessProof {
            witness_kind: "local".to_string(),
            checkpoint_digest_hex: checkpoint.checkpoint_digest_hex(),
            proof_bytes_b64: "bG9jYWw=".to_string(),
            anchored_at: checkpoint.timestamp,
        })
    }

    fn verify(&self, _: &LedgerCheckpoint, _: &WitnessProof) -> Result<(), WitnessError> {
        Ok(())
    }
}

fn key(digit: char) -> KeyId {
    KeyId::new("ed25519", digit.to_string().repeat(64)).unwrap()
}

fn actor(kind: ActorKind, name: &str, digit: char) -> ActorDecl {
    ActorDecl::new(kind, name, key(digit), BTreeMap::new()).unwrap()
}

/// A policy that takes grants of `owner` on every repository.
fn policy(owner: char) -> TrustBinding {
    let doc = json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": "repo",
            "resource_pattern": "*",
            "actions": ["git.pr.merge"],
            "owners": [key(owner).to_string()],
            "require": []
        }]
    });
    let policy = TrustPolicy::from_json_bytes(doc.to_string().as_bytes()).unwrap();
    policy.bind(None).unwrap()
}

fn proof(signer: &ActorDecl, valid_from: i64, valid_until: i64) -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "anchor".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: signer.key().clone(),
        actor_kind: signer.kind(),
        valid_from,
        valid_until,
    }
}

struct Fixture {
    chain: Vec<VerifiedMandate>,
    request: ActionRequest,
    facts: VerifiedFacts,
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let root = actor(ActorKind::Human, "Root", 'a');
        let agent = actor(ActorKind::Agent, "Bot", 'b');
        let grant_proof = proof(&root, NOW - 1_000, NOW + 10_000);
        let ast = HandfestAstBuilder {
            profile: None,
            parent: None,
            from: root,
            to: agent.clone(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
            on: vec![ResourceSel::new("repo", "org/*").unwrap()],
            where_clauses: vec![],
            limits: vec![
                Quota::Calls(9),
                Quota::sum(Decimal::parse("100.0").unwrap(), "USD", "resource.amount").unwrap(),
            ],
        }
        .build()
        .unwrap();
        Self {
            chain: vec![VerifiedMandate::legacy(ast, grant_proof)],
            request: ActionRequest {
                actor_key: agent.key().clone(),
                action: "git.pr.merge".to_string(),
                resource_kind: "repo".to_string(),
                resource_id: "org/app".to_string(),
            },
            facts: VerifiedFacts::new().with(
                "resource.amount",
                Scalar::Decimal(Decimal::parse("2.5").unwrap()),
            ),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn mandate(&self) -> MandateId {
        self.chain[0].ast.mandate_id()
    }

    /// A revocation of the fixture's grant by its root, in force from `start`.
    fn matching(&self, start: i64, signature: &str) -> Pair {
        self.pair(RevocationTarget::Mandate(self.mandate()), start, signature)
    }

    /// A revocation by an unrelated principal of an unrelated grant.
    fn unrelated(&self, signature: &str) -> Pair {
        let by = actor(ActorKind::Human, "Stranger", 'c');
        let target = RevocationTarget::Mandate(MandateId::sha256(b"unrelated"));
        let ast = RevocationAst::new(by.clone(), target, NOW, None).unwrap();
        Pair {
            verified: VerifiedRevocation::legacy(ast, proof(&by, NOW, NOW + 500)),
            signature: signature.to_string(),
        }
    }

    fn pair(&self, target: RevocationTarget, start: i64, signature: &str) -> Pair {
        let by = self.chain[0].ast.from().clone();
        let ast = RevocationAst::new(by.clone(), target, NOW, None).unwrap();
        Pair {
            verified: VerifiedRevocation::legacy(ast, proof(&by, start, start + 500)),
            signature: signature.to_string(),
        }
    }

    /// The gate's text for this grant revoked by `pair`.
    fn reason(&self, pair: &Pair) -> String {
        format!(
            "hop 0: mandate {} revoked by {}",
            self.mandate(),
            pair.verified.ast.revocation_id()
        )
    }

    /// Runs one enforcing operation and returns the revocation reason it gives, if any.
    fn run<L: TrustPolicyLedger>(
        &self,
        ledger: &mut L,
        kind: Kind,
        files: &RevocationSnapshot,
        now: i64,
    ) -> Result<Option<String>, LedgerError> {
        match kind {
            Kind::Decision => {
                let (verdict, receipt) = ledger.evaluate_and_record_with_revocations(
                    &self.chain,
                    &self.request,
                    &self.facts,
                    files,
                    now,
                )?;
                common::assert_recorded(&receipt, &verdict);
                Ok(match verdict {
                    Verdict::Permit => None,
                    Verdict::Deny { reason } => Some(reason),
                })
            }
            Kind::PinnedDecision => {
                let eval = AtomicEvalRequest {
                    chain: &self.chain,
                    request: &self.request,
                    facts: &self.facts,
                    extra_revocations: files,
                    now,
                };
                let ruling = ledger.evaluate_and_record_with_trust(eval, &policy('a'))?;
                common::assert_recorded(&ruling.receipt, &ruling.verdict);
                assert_eq!(ruling.denial, None);
                Ok(match ruling.verdict {
                    Verdict::Permit => None,
                    Verdict::Deny { reason } => Some(reason),
                })
            }
            Kind::EarlyDenial => {
                let (reason, _) = ledger.record_denial_with_revocations(
                    &self.chain,
                    &self.request.actor_key,
                    &self.request,
                    files,
                    now,
                    FALLBACK.to_string(),
                )?;
                Ok((reason != FALLBACK).then_some(reason))
            }
            Kind::Load => {
                let mut snapshot = ledger.load_revocations()?;
                snapshot.extend_from(files);
                let checked = check_chain_revocations(&self.chain, &snapshot, now);
                Ok(checked.err().map(|deny| deny.to_string()))
            }
        }
    }

    fn run_stored<L: TrustPolicyLedger>(
        &self,
        ledger: &mut L,
        kind: Kind,
    ) -> Result<Option<String>, LedgerError> {
        self.run(ledger, kind, &RevocationSnapshot::new(), NOW)
    }
}

fn record<L: ReceiptLedger>(ledger: &mut L, pair: &Pair) {
    ledger
        .record_revocation(&pair.verified, &pair.signature)
        .unwrap();
}

fn attached(path: &Path, authenticator: &Listed) -> SqliteLedger<Listed> {
    SqliteLedger::open(path)
        .unwrap()
        .with_revocation_authenticator(authenticator.clone())
}

fn witnessed(
    path: &Path,
    authenticator: &Listed,
) -> AnchoredLedger<SqliteLedger<Listed>, LocalWitness> {
    AnchoredLedger::with_checkpoint_file(
        attached(path, authenticator),
        LocalWitness,
        WitnessPolicy::SyncStrict,
        path.with_extension("checkpoints"),
    )
    .unwrap()
}

/// Receipts, charged calls and charged sum, read independently of the ledger.
fn usage(path: &Path) -> (i64, i64, String) {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT (SELECT COUNT(*) FROM receipts_v2),
                    (SELECT COALESCE(SUM(calls), 0) FROM quota_calls),
                    (SELECT COALESCE(MAX(total), '0') FROM quota_sums)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

fn untouched() -> (i64, i64, String) {
    (0, 0, "0".to_string())
}

/// Requires the typed failure naming `pair` at `seq`, its exact text and its chained source, and
/// returns the authentication error.
fn failure<T: fmt::Debug>(
    result: Result<T, LedgerError>,
    pair: &Pair,
    seq: u64,
) -> RevocationAuthError {
    let err = result.unwrap_err();
    let text = err.to_string();
    let chained = err
        .source()
        .and_then(|source| source.downcast_ref::<RevocationAuthError>())
        .map(ToString::to_string);
    let LedgerError::RevocationAuthentication {
        revocation_id,
        seq: named,
        source,
    } = err
    else {
        panic!("expected an authentication failure, got {err:?}");
    };
    assert_eq!(revocation_id, pair.verified.ast.revocation_id());
    assert_eq!(named, seq);
    assert_eq!(
        text,
        format!(
            "ledger integrity error: stored revocation {revocation_id} at seq {seq} failed authentication: {source}"
        )
    );
    assert_eq!(chained, Some(source.to_string()));
    source
}

/// Runs every kind over one bad row and requires the same refusal and no effect.
fn assert_blocked<L: TrustPolicyLedger>(
    fixture: &Fixture,
    path: &Path,
    ledger: &mut L,
    bad: &Pair,
    seq: u64,
) {
    let sidecar = path.with_extension("checkpoints");
    let bytes = || (std::fs::read(path).unwrap(), std::fs::read(&sidecar).ok());
    let before = bytes();
    let charged = usage(path);
    for kind in KINDS {
        let source = failure(fixture.run_stored(ledger, kind), bad, seq);
        assert!(
            matches!(source, RevocationAuthError::Refused(_)),
            "{source:?}"
        );
        assert_eq!(source.to_string(), "pair is not listed");
        assert_eq!(source.source().unwrap().downcast_ref(), Some(&NotListed));
        assert_eq!(usage(path), charged, "{kind:?}");
        assert!(bytes() == before, "{kind:?} changed the stored bytes");
    }
}

#[test]
fn each_kind_authenticates_exactly_the_stored_rows_in_sequence() {
    let fixture = Fixture::new();
    let rows = [fixture.unrelated("aa"), fixture.matching(NOW, "bb")];
    let listed = Listed::accepting(&[&rows[0], &rows[1]]);
    let mut ledger = attached(&fixture.path("rows.sqlite"), &listed);
    for row in &rows {
        record(&mut ledger, row);
    }
    assert!(listed.calls.borrow().is_empty(), "recording must not ask");
    for kind in KINDS {
        listed.calls.borrow_mut().clear();
        let outcome = fixture.run_stored(&mut ledger, kind).unwrap();
        assert_eq!(outcome, Some(fixture.reason(&rows[1])), "{kind:?}");
        let expected = [Seen::of(&rows[0]), Seen::of(&rows[1])];
        assert_eq!(*listed.calls.borrow(), expected, "{kind:?}");
    }
}

fn assert_genuine_rulings<L: TrustPolicyLedger>(
    fixture: &Fixture,
    path: &Path,
    open: impl Fn() -> L,
    row: &Pair,
    denied: Option<&str>,
) {
    let none = RevocationSnapshot::new();
    let (mut receipts, mut calls) = (0, 0);
    let mut ledger = open();
    record(&mut ledger, row);
    for pass in ["before reopening", "after reopening"] {
        for (now, expected) in [(NOW + 99, None), (NOW + 100, denied)] {
            for kind in KINDS {
                let outcome = fixture.run(&mut ledger, kind, &none, now).unwrap();
                assert_eq!(outcome.as_deref(), expected, "{pass} {kind:?} at {now}");
                receipts += i64::from(kind != Kind::Load);
                let decides = matches!(kind, Kind::Decision | Kind::PinnedDecision);
                calls += i64::from(decides && expected.is_none());
            }
        }
        let (stored_receipts, stored_calls, total) = usage(path);
        assert_eq!((stored_receipts, stored_calls), (receipts, calls), "{pass}");
        let charged = format!("{}.{}", calls * 5 / 2, calls % 2 * 5);
        assert_eq!(
            Decimal::parse(&total).unwrap(),
            Decimal::parse(&charged).unwrap()
        );
        drop(ledger);
        ledger = open();
    }
}

#[test]
fn genuine_rows_rule_and_charge_alike_before_and_after_reopening_with_and_without_a_witness() {
    let fixture = Fixture::new();
    let matching = fixture.matching(NOW + 100, "aa");
    let unrelated = fixture.unrelated("bb");
    let reason = fixture.reason(&matching);
    for (name, row, denied) in [
        ("matching", &matching, Some(reason.as_str())),
        ("unrelated", &unrelated, None),
    ] {
        let listed = Listed::accepting(&[row]);
        let plain = fixture.path(&format!("{name}.sqlite"));
        assert_genuine_rulings(&fixture, &plain, || attached(&plain, &listed), row, denied);
        let anchored = fixture.path(&format!("{name}-anchored.sqlite"));
        let open = || witnessed(&anchored, &listed);
        assert_genuine_rulings(&fixture, &anchored, open, row, denied);
    }
}

#[test]
fn a_ledger_without_rows_never_asks_the_authenticator() {
    let fixture = Fixture::new();
    let listed = Listed::default();
    let mut empty = attached(&fixture.path("empty.sqlite"), &listed);
    let mut unattached = SqliteLedger::open(fixture.path("unattached.sqlite")).unwrap();
    for kind in KINDS {
        assert_eq!(fixture.run_stored(&mut empty, kind).unwrap(), None);
        assert_eq!(fixture.run_stored(&mut unattached, kind).unwrap(), None);
    }
    assert!(listed.calls.borrow().is_empty());
}

#[test]
fn the_earlier_cutoff_wins_in_either_source_order_and_a_tie_keeps_the_stored_copy() {
    let fixture = Fixture::new();
    let early = fixture.matching(NOW + 100, "aa");
    let late = fixture.matching(NOW + 300, "bb");
    let mut tied = early.clone();
    tied.verified.proof.valid_until += 1;
    let reason = fixture.reason(&early);
    // HF-102: a copy replaces the first only with a strictly earlier cutoff, and the ledger's copy
    // is first. The earlier cutoff is 100, so the instant 200 between the two is already denied.
    for (name, stored, file, winner) in [
        ("stored-early", &early, &late, &early),
        ("stored-late", &late, &early, &early),
        ("tie-early", &early, &tied, &early),
        ("tie-tied", &tied, &early, &tied),
    ] {
        let listed = Listed::accepting(&[stored]);
        let mut ledger = attached(&fixture.path(&format!("{name}.sqlite")), &listed);
        record(&mut ledger, stored);
        let mut files = RevocationSnapshot::new();
        files.insert(file.verified.clone()).unwrap();
        for (offset, denied) in [(99, false), (100, true), (200, true), (300, true)] {
            for kind in KINDS {
                let outcome = fixture.run(&mut ledger, kind, &files, NOW + offset);
                let expected = denied.then(|| reason.clone());
                assert_eq!(outcome.unwrap(), expected, "{name} {kind:?} at {offset}");
            }
        }
        let mut combined = ledger.load_revocations().unwrap();
        combined.extend_from(&files);
        let entries: Vec<_> = combined.iter().map(|(_, copy)| &copy.proof).collect();
        assert_eq!(entries, [&winner.verified.proof], "{name}");
    }
}

#[test]
fn one_changed_respect_refuses_every_kind_with_no_effect() {
    let mut fixture = Fixture::new();
    let genuine = fixture.matching(NOW, "aa");
    let mut signature = genuine.clone();
    signature.signature = "ab".to_string();
    let other = RevocationTarget::Mandate(MandateId::sha256(b"other"));
    let target = fixture.pair(other, NOW, "aa");
    let mut window = genuine.clone();
    window.verified.proof.valid_from += 400;
    let forged = fixture.pair(RevocationTarget::Key(key('a')), NOW, "00");
    let unrelated = fixture.unrelated("00");
    let listed = Listed::accepting(&[&genuine]);

    let mut accepted = attached(&fixture.path("genuine.sqlite"), &listed);
    record(&mut accepted, &genuine);
    for kind in KINDS {
        let outcome = fixture.run_stored(&mut accepted, kind).unwrap();
        assert_eq!(outcome, Some(fixture.reason(&genuine)), "{kind:?}");
    }

    // The second action is outside the grant, so it would be denied without any revocation.
    for action in ["git.pr.merge", "git.push"] {
        fixture.request.action = action.to_string();
        for (name, bad) in [
            ("signature", &signature),
            ("target", &target),
            ("window", &window),
            ("forged", &forged),
            ("unrelated", &unrelated),
        ] {
            let path = fixture.path(&format!("{action}-{name}.sqlite"));
            let mut plain = attached(&path, &listed);
            record(&mut plain, bad);
            assert_eq!(usage(&path), untouched());
            assert_blocked(&fixture, &path, &mut plain, bad, 1);

            let path = fixture.path(&format!("{action}-{name}-anchored.sqlite"));
            let mut anchored = witnessed(&path, &listed);
            record(&mut anchored, bad);
            assert_eq!(anchored.checkpoint_count().unwrap(), 1);
            assert_blocked(&fixture, &path, &mut anchored, bad, 1);
            assert_eq!(anchored.verify_witness_checkpoints().unwrap(), 1);
        }
    }
}

#[test]
fn the_first_bad_row_is_named_and_recording_a_genuine_one_does_not_unblock() {
    let fixture = Fixture::new();
    let genuine = fixture.matching(NOW, "aa");
    let first = fixture.unrelated("00");
    let second = fixture.pair(RevocationTarget::Key(key('a')), NOW, "00");
    let later = fixture.pair(RevocationTarget::Key(key('b')), NOW, "cc");
    let path = fixture.path("two.sqlite");
    let mut ledger = attached(&path, &Listed::accepting(&[&genuine, &later]));
    for pair in [&genuine, &first, &second] {
        record(&mut ledger, pair);
    }
    assert_blocked(&fixture, &path, &mut ledger, &first, 2);
    record(&mut ledger, &later);
    assert_eq!(ledger.list_stored_revocations().unwrap().len(), 4);
    assert_blocked(&fixture, &path, &mut ledger, &first, 2);
}

#[test]
fn a_structural_fault_in_a_later_row_is_reported_before_any_authentication() {
    let fixture = Fixture::new();
    let listed = Listed::default();
    let path = fixture.path("structural.sqlite");
    let mut ledger = attached(&path, &listed);
    record(&mut ledger, &fixture.unrelated("00"));
    record(&mut ledger, &fixture.matching(NOW, "00"));
    let edit = "UPDATE revocation_log SET assurance = 'bogus' WHERE seq = 2";
    Connection::open(&path).unwrap().execute(edit, []).unwrap();
    for kind in KINDS {
        let err = fixture.run_stored(&mut ledger, kind).unwrap_err();
        let expected = "unknown revocation assurance 'bogus'";
        assert!(
            matches!(&err, LedgerError::Integrity(msg) if msg == expected),
            "{err:?}"
        );
    }
    assert!(listed.calls.borrow().is_empty());
}

#[test]
fn a_denial_that_reads_no_stored_rows_still_appends_to_a_refused_ledger() {
    let fixture = Fixture::new();
    let bad = fixture.matching(NOW, "00");
    let path = fixture.path("denial.sqlite");
    let mut ledger = attached(&path, &Listed::default());
    record(&mut ledger, &bad);
    let reason = "no chain".to_string();
    ledger
        .record_denial(Vec::new(), &fixture.request, NOW, reason.clone())
        .unwrap();
    common::assert_denied(&ledger.list_receipts().unwrap()[0], &reason);
    assert_eq!(usage(&path), (1, 0, "0".to_string()));
    assert_blocked(&fixture, &path, &mut ledger, &bad, 1);
}

/// Structural reads and audits, which must work whatever the ledger's authenticator is.
fn assert_structural_reads<A: RevocationAuthenticator>(
    fixture: &Fixture,
    ledger: &SqliteLedger<A>,
    row: &Pair,
) {
    let actor = &fixture.request.actor_key;
    let stored = ledger.list_stored_revocations().unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].verified, row.verified);
    assert_eq!(stored[0].signature_hex, row.signature);
    assert!(!stored[0].verified.has_evidence_attachment());
    assert_eq!(ledger.verify_integrity().unwrap(), 0);
    assert_eq!(ledger.audit_snapshot(Some(actor)).unwrap().0, 0);
    assert_eq!(ledger.track_record(actor).unwrap().total_decisions, 0);
    assert!(ledger.list_receipts().unwrap().is_empty());
    let audit = ledger.audit_full_snapshot(None, true).unwrap();
    assert_eq!(audit.stored_revocations, stored);
    let hashes = ledger.verified_chain_hashes().unwrap();
    assert_eq!(hashes.revocation_hashes.len(), 1);
    assert_eq!(audit.chain_hashes, Some(hashes));
}

#[test]
fn without_an_authenticator_stored_rows_refuse_every_kind_and_structural_reads_still_work() {
    let fixture = Fixture::new();
    let row = fixture.matching(NOW, "aa");
    let path = fixture.path("unattached.sqlite");
    let mut ledger = SqliteLedger::open(&path).unwrap();
    record(&mut ledger, &row);
    for kind in KINDS {
        let source = failure(fixture.run_stored(&mut ledger, kind), &row, 1);
        assert!(matches!(source, RevocationAuthError::NoAuthenticator));
        assert_eq!(source.to_string(), MISSING);
    }
    assert_eq!(usage(&path), untouched());
    assert_structural_reads(&fixture, &ledger, &row);
}

#[test]
fn a_refusing_authenticator_stops_a_ledger_that_structural_audit_accepts() {
    let fixture = Fixture::new();
    let row = fixture.matching(NOW, "aa");
    let path = fixture.path("refusing.sqlite");
    let mut ledger = attached(&path, &Listed::default());
    record(&mut ledger, &row);
    assert_blocked(&fixture, &path, &mut ledger, &row, 1);
    assert_structural_reads(&fixture, &ledger, &row);
}

#[test]
fn a_result_that_differs_from_the_row_in_any_field_is_a_mismatch() {
    type Edit = fn(&mut VerifiedRevocation);
    let edits: [(&str, Edit); 7] = [
        ("statement", |v| {
            let target = RevocationTarget::Mandate(MandateId::sha256(b"other"));
            v.ast = RevocationAst::new(v.ast.by().clone(), target, NOW, None).unwrap();
        }),
        ("anchor_id", |v| v.proof.anchor_id = "other".to_string()),
        ("assurance", |v| v.proof.assurance = AssuranceLevel::Passkey),
        ("signer_key", |v| v.proof.signer_key = key('d')),
        ("actor_kind", |v| v.proof.actor_kind = ActorKind::Org),
        ("valid_from", |v| v.proof.valid_from += 1),
        ("valid_until", |v| v.proof.valid_until += 1),
    ];
    let fixture = Fixture::new();
    let row = fixture.matching(NOW, "aa");
    for (name, edit) in edits {
        let mut listed = Listed::accepting(&[&row]);
        edit(&mut listed.accepted[0].1);
        let path = fixture.path(&format!("{name}.sqlite"));
        let mut ledger = attached(&path, &listed);
        record(&mut ledger, &row);
        for kind in KINDS {
            let source = failure(fixture.run_stored(&mut ledger, kind), &row, 1);
            assert!(
                matches!(source, RevocationAuthError::ResultMismatch),
                "{name}: {source:?}"
            );
            assert_eq!(source.to_string(), MISMATCH);
        }
        assert_eq!(usage(&path), untouched(), "{name}");
    }
}

/// Rules on the fixture's request under a policy that does not take its owner.
fn refused_by_policy<L: TrustPolicyLedger>(
    fixture: &Fixture,
    ledger: &mut L,
) -> Result<bool, LedgerError> {
    let eval = AtomicEvalRequest {
        chain: &fixture.chain,
        request: &fixture.request,
        facts: &fixture.facts,
        extra_revocations: &RevocationSnapshot::new(),
        now: NOW,
    };
    let ruling = ledger.evaluate_and_record_with_trust(eval, &policy('d'))?;
    Ok(ruling.denial.is_some())
}

#[test]
fn a_bad_row_stops_a_policy_refusal_before_its_receipt_and_a_genuine_one_does_not() {
    let fixture = Fixture::new();
    let genuine = fixture.unrelated("aa");
    let bad = fixture.unrelated("00");
    let listed = Listed::accepting(&[&genuine]);

    let path = fixture.path("genuine.sqlite");
    let mut plain = attached(&path, &listed);
    record(&mut plain, &genuine);
    assert!(refused_by_policy(&fixture, &mut plain).unwrap());
    assert_eq!(usage(&path), (1, 0, "0".to_string()));

    let path = fixture.path("bad.sqlite");
    let mut plain = attached(&path, &listed);
    record(&mut plain, &bad);
    failure(refused_by_policy(&fixture, &mut plain), &bad, 1);
    assert_eq!(usage(&path), untouched());

    let path = fixture.path("bad-anchored.sqlite");
    let mut anchored = witnessed(&path, &listed);
    record(&mut anchored, &bad);
    failure(refused_by_policy(&fixture, &mut anchored), &bad, 1);
    assert_eq!(usage(&path), untouched());
    assert_eq!(anchored.checkpoint_count().unwrap(), 1);
}

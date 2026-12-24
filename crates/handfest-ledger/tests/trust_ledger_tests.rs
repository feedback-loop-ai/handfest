//! Ledger proofs for the HF-108 operator trust policy, on the direct and every witnessed path.
//!
//! The evidence comes from a disposable test verifier. No shipped verifier or real gesture is
//! involved.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
#[path = "support/contention.rs"]
mod contention;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::thread;

use handfest_core::ast::{
    ActionPat, ActorDecl, Decimal, HandfestAstBuilder, KeyId, Quota, ResourceSel, Scalar,
};
use handfest_core::base64::encode_standard;
use handfest_core::cnl::render_canonical;
use handfest_core::evidence::{
    attach_mandate, seal_mandate_evidence, AuthenticatedClaims, CheckedMandateEnvelopeView,
    EnvelopeProofView, EvidenceBindingError, EvidenceRequirement, VerifiedProperties,
};
use handfest_core::gate::{
    authorize_v2_with_revocations, ActionRequest, DenyReason, QuotaSnapshot, RevocationSnapshot,
    VerifiedAnchorProof, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::trust::{TenantId, TrustBinding, TrustCause, TrustPolicy, TrustRuling};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::{
    AnchoredLedger, AtomicEvalRequest, CheckpointWitness, LedgerCheckpoint, LedgerError,
    ReceiptLedger, SqliteLedger, TrustPolicyLedger, WitnessError, WitnessPolicy, WitnessProof,
};
use rusqlite::{types::Value as SqlValue, Connection};
use serde_json::{json, Value};
use tempfile::TempDir;

use common::UnverifiedStandIn;
use contention::{off_the_disk, Meeting};

const ALICE: u8 = 0xa1;
const BOB: u8 = 0xb2;
const AGENT: u8 = 0xdd;
const NOW: i64 = 1_764_000_000;
const BATCH: WitnessPolicy = WitnessPolicy::BatchEvery {
    every_n_receipts: 2,
    sync_revocations: true,
};
const WITNESSED: [WitnessPolicy; 3] = [WitnessPolicy::Disabled, WitnessPolicy::SyncStrict, BATCH];
/// `None` is a [`SqliteLedger`] with no decorator.
const EVERY_ROUTE: [Option<WitnessPolicy>; 4] = [
    None,
    Some(WitnessPolicy::Disabled),
    Some(WitnessPolicy::SyncStrict),
    Some(BATCH),
];

fn key(byte: u8) -> KeyId {
    KeyId::new("ed25519", format!("{byte:02x}").repeat(32)).unwrap()
}

fn actor(kind: ActorKind, byte: u8) -> ActorDecl {
    ActorDecl::new(
        kind,
        format!("actor-{byte:02x}"),
        key(byte),
        BTreeMap::new(),
    )
    .unwrap()
}

/// One grant from `signer` to `to`, limited to `calls` calls and 100 EUR of `cost.eur`.
fn grant(
    parent: Option<&VerifiedMandate>,
    signer: u8,
    to: ActorDecl,
    calls: u64,
    pattern: &str,
) -> VerifiedMandate {
    let max = Decimal::parse("100.0").unwrap();
    let ast = HandfestAstBuilder {
        profile: None,
        parent: parent.map(|parent| parent.ast.mandate_id()),
        from: actor(ActorKind::Human, signer),
        to,
        max_hops: u32::from(parent.is_none()),
        allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
        on: vec![ResourceSel::new("repo", pattern).unwrap()],
        where_clauses: vec![],
        limits: vec![
            Quota::Calls(calls),
            Quota::sum(max, "EUR", "cost.eur").unwrap(),
        ],
    }
    .build()
    .unwrap();
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".into(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: key(signer),
        actor_kind: ActorKind::Human,
        valid_from: NOW - 100,
        valid_until: NOW + 100,
    };
    VerifiedMandate::legacy(ast, proof)
}

/// Alice to Bob to the agent, each grant limited to `calls` calls.
fn chain(calls: u64) -> Vec<VerifiedMandate> {
    let root = grant(None, ALICE, actor(ActorKind::Human, BOB), calls, "acme/*");
    let to = actor(ActorKind::Agent, AGENT);
    let leaf = grant(Some(&root), BOB, to, calls, "acme/*");
    vec![root, leaf]
}

/// Disposable test verifier: attaches verified user presence to `grant`.
fn with_presence(grant: &VerifiedMandate) -> VerifiedMandate {
    let words = render_canonical(&grant.ast);
    let view =
        CheckedMandateEnvelopeView::new(&words, EnvelopeProofView::from_proof(&grant.proof), "aa")
            .unwrap();
    let verified = VerifiedProperties {
        user_presence: Some(grant.ast.from().clone()),
        ..VerifiedProperties::default()
    };
    let claims = AuthenticatedClaims::default();
    let token = seal_mandate_evidence(&view, grant.clone(), verified, claims).unwrap();
    attach_mandate(&view, token).unwrap()
}

fn bind(pattern: &str, owner: u8, require: &Value) -> TrustBinding {
    let doc = json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": "repo",
            "resource_pattern": pattern,
            "actions": ["git.pr.merge"],
            "owners": [key(owner).to_string()],
            "require": require
        }]
    });
    TrustPolicy::from_json_bytes(doc.to_string().as_bytes())
        .unwrap()
        .bind(None)
        .unwrap()
}

/// One policy for the tenants `acme` and `beta`, neither of which owns the chain, applied for
/// `tenant`.
fn refusing_tenant(tenant: &str) -> TrustBinding {
    let rule = |tenant: &str| {
        json!({
            "tenant": tenant,
            "resource_kind": "repo",
            "resource_pattern": "*",
            "actions": ["git.pr.merge"],
            "owners": [key(BOB).to_string()],
            "require": []
        })
    };
    let doc = json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "multi",
        "rules": [rule("acme"), rule("beta")]
    });
    TrustPolicy::from_json_bytes(doc.to_string().as_bytes())
        .unwrap()
        .bind(Some(TenantId::parse(tenant).unwrap()))
        .unwrap()
}

fn admitting() -> TrustBinding {
    bind("*", ALICE, &json!([]))
}

fn refusing() -> TrustBinding {
    bind("*", BOB, &json!([]))
}

fn presence_at_leaf() -> TrustBinding {
    let require = json!([{ "evidence": "user_presence", "hop": "leaf" }]);
    bind("*", ALICE, &require)
}

fn request() -> ActionRequest {
    ActionRequest {
        actor_key: key(AGENT),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "acme/app".into(),
    }
}

fn facts() -> VerifiedFacts {
    let cost = Scalar::Decimal(Decimal::parse("2.5").unwrap());
    VerifiedFacts(BTreeMap::from([("cost.eur".into(), cost)]))
}

/// Disposable witness that counts the checkpoints it anchors.
struct RecordingWitness(Rc<Cell<usize>>);

impl CheckpointWitness for RecordingWitness {
    fn witness_kind(&self) -> &str {
        "mock"
    }

    fn anchor(&self, cp: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        self.0.set(self.0.get() + 1);
        Ok(WitnessProof {
            witness_kind: "mock".into(),
            checkpoint_digest_hex: cp.checkpoint_digest_hex(),
            proof_bytes_b64: encode_standard(&cp.checkpoint_digest()),
            anchored_at: cp.timestamp,
        })
    }

    fn verify(&self, cp: &LedgerCheckpoint, proof: &WitnessProof) -> Result<(), WitnessError> {
        assert_eq!(
            proof.proof_bytes_b64,
            encode_standard(&cp.checkpoint_digest())
        );
        Ok(())
    }
}

/// Everything a refused write must leave alone, read without the ledger's own code.
#[derive(Debug, Clone, PartialEq)]
struct Stored {
    receipts: Vec<Vec<SqlValue>>,
    quotas: Vec<Vec<SqlValue>>,
    sidecar: Option<Vec<u8>>,
    anchored: usize,
}

/// One ledger file that is always evaluated through the same route.
struct Rig {
    _dir: TempDir,
    db: PathBuf,
    sidecar: PathBuf,
    route: Option<WitnessPolicy>,
    anchored: Rc<Cell<usize>>,
}

impl Rig {
    fn new(route: Option<WitnessPolicy>) -> Self {
        Self::within(TempDir::new().unwrap(), route)
    }

    fn within(dir: TempDir, route: Option<WitnessPolicy>) -> Self {
        let db = dir.path().join("ledger.db");
        SqliteLedger::open(&db).unwrap();
        Self {
            sidecar: dir.path().join("ledger.checkpoints"),
            _dir: dir,
            db,
            route,
            anchored: Rc::default(),
        }
    }

    /// A second ledger with the bytes of this one and of its checkpoint log.
    fn copy(&self) -> Self {
        let copy = Self::new(self.route);
        fs::copy(&self.db, &copy.db).unwrap();
        if self.sidecar.exists() {
            fs::copy(&self.sidecar, &copy.sidecar).unwrap();
        }
        copy
    }

    /// The stored revocations of this file carry placeholder signatures, which no test here is about.
    fn plain(&self) -> SqliteLedger<UnverifiedStandIn> {
        SqliteLedger::open(&self.db)
            .unwrap()
            .with_revocation_authenticator(UnverifiedStandIn)
    }

    fn witnessed(
        &self,
        policy: WitnessPolicy,
    ) -> AnchoredLedger<SqliteLedger<UnverifiedStandIn>, RecordingWitness> {
        let witness = RecordingWitness(Rc::clone(&self.anchored));
        AnchoredLedger::with_checkpoint_file(self.plain(), witness, policy, &self.sidecar).unwrap()
    }

    fn rule_with(
        &self,
        chain: &[VerifiedMandate],
        extra_revocations: &RevocationSnapshot,
        binding: &TrustBinding,
    ) -> Result<TrustRuling, LedgerError> {
        let (request, facts) = (request(), facts());
        let eval = AtomicEvalRequest {
            chain,
            request: &request,
            facts: &facts,
            extra_revocations,
            now: NOW,
        };
        match self.route {
            None => self.plain().evaluate_and_record_with_trust(eval, binding),
            Some(policy) => self
                .witnessed(policy)
                .evaluate_and_record_with_trust(eval, binding),
        }
    }

    fn rule(
        &self,
        chain: &[VerifiedMandate],
        binding: &TrustBinding,
    ) -> Result<TrustRuling, LedgerError> {
        self.rule_with(chain, &RevocationSnapshot::new(), binding)
    }

    fn permit(&self, chain: &[VerifiedMandate], binding: &TrustBinding) {
        let ruling = self.rule(chain, binding).unwrap();
        assert_eq!((ruling.verdict, ruling.denial), (Verdict::Permit, None));
    }

    fn rule_unpinned(&self, chain: &[VerifiedMandate]) -> TrustRuling {
        let (request, facts) = (request(), facts());
        let (verdict, receipt) = match self.route {
            None => self
                .plain()
                .evaluate_and_record(chain, &request, &facts, NOW),
            Some(policy) => self
                .witnessed(policy)
                .evaluate_and_record(chain, &request, &facts, NOW),
        }
        .unwrap();
        TrustRuling {
            verdict,
            receipt,
            denial: None,
        }
    }

    fn record(&self, revocation: &VerifiedRevocation) {
        match self.route {
            None => self.plain().record_revocation(revocation, "aa"),
            Some(policy) => self.witnessed(policy).record_revocation(revocation, "aa"),
        }
        .unwrap();
    }

    fn stored(&self) -> Stored {
        let conn = Connection::open(&self.db).unwrap();
        let rows = |sql: &str| -> Vec<Vec<SqlValue>> {
            let mut statement = conn.prepare(sql).unwrap();
            let width = statement.column_count();
            statement
                .query_map([], |row| (0..width).map(|i| row.get(i)).collect())
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let mut quotas = rows("SELECT mandate_id, calls FROM quota_calls ORDER BY 1");
        quotas.extend(rows("SELECT * FROM quota_sums ORDER BY 1, 2, 3"));
        Stored {
            receipts: rows("SELECT seq, frame, detail, entry_hash FROM receipts_v2 ORDER BY seq"),
            quotas,
            sidecar: fs::read(&self.sidecar).ok(),
            anchored: self.anchored.get(),
        }
    }

    fn sidecar_lines(&self) -> usize {
        fs::read_to_string(&self.sidecar).map_or(0, |text| text.lines().count())
    }

    /// Requires one more receipt, unchanged counters, no checkpoint and a passing audit.
    fn assert_one_uncharged_receipt(&self, before: &Stored) {
        let after = self.stored();
        let (last, earlier) = after.receipts.split_last().unwrap();
        assert_eq!(earlier, before.receipts);
        let [_, SqlValue::Blob(frame), SqlValue::Text(_), _] = &last[..] else {
            panic!("a receipt frame with its reason, got {last:?}");
        };
        let receipt = ReceiptV2::decode(frame).unwrap();
        assert!(matches!(receipt.verdict(), VerdictV2::Deny(_)));
        assert_eq!(receipt.charges(), []);
        assert_eq!(after.quotas, before.quotas);
        assert_eq!(after.sidecar, before.sidecar);
        assert_eq!(after.anchored, before.anchored);
        assert_eq!(
            self.plain().verify_integrity().unwrap(),
            after.receipts.len()
        );
        if let Some(policy) = self.route {
            self.witnessed(policy).verify_witness_checkpoints().unwrap();
        }
    }
}

/// Each cause with the policy and chain that give it. Every chain has the IDs of [`chain`].
fn refusals() -> Vec<(TrustBinding, Vec<VerifiedMandate>, TrustCause)> {
    let plain = chain(9);
    let mut altered: Vec<_> = plain.iter().map(with_presence).collect();
    altered[1].proof.anchor_id = "another-anchor".into();
    let unmet = TrustCause::UnmetEvidence {
        hop: 1,
        requirement: EvidenceRequirement::UserPresence,
    };
    let unbound = TrustCause::EvidenceBinding {
        hop: 1,
        source: EvidenceBindingError::InconsistentProof,
    };
    let elsewhere = bind("other/*", ALICE, &json!([]));
    vec![
        (elsewhere, plain.clone(), TrustCause::NoApplicableRule),
        (refusing(), plain.clone(), TrustCause::UntrustedOwnerRoot),
        (presence_at_leaf(), plain, unmet),
        (admitting(), altered, unbound),
    ]
}

/// One charged permit, then every cause: each leaves one receipt and nothing else.
fn assert_refusals_uncharged(route: Option<WitnessPolicy>) {
    let rig = Rig::new(route);
    rig.permit(&chain(9), &admitting());
    let charged = rig.stored();
    assert_eq!(charged.quotas.len(), 4, "calls and sums of both hops");
    for (binding, chain, cause) in refusals() {
        let before = rig.stored();
        let ruling = rig.rule(&chain, &binding).unwrap();
        let denial = ruling.denial.expect("the policy refuses");
        assert_eq!(denial.cause, cause);
        let reason = denial.to_string();
        assert_eq!(ruling.verdict, Verdict::Deny { reason });
        rig.assert_one_uncharged_receipt(&before);
    }
    assert_eq!(rig.stored().quotas, charged.quotas);
}

/// The policy's refusal is a v2 record with its own code, no charges, the evidence of the gate's
/// permit and the denial text, and it reads back unchanged from the frame, the row, the ledger that
/// wrote it and a new read-only handle.
#[test]
fn policy_refusal_round_trips_as_a_v2_record() {
    for route in EVERY_ROUTE {
        let rig = Rig::new(route);
        rig.permit(&chain(9), &admitting());
        for (count, (binding, chain, _)) in (2..).zip(refusals()) {
            let ruling = rig.rule(&chain, &binding).unwrap();
            let receipt = &ruling.receipt;
            let reason = ruling.denial.expect("the policy refuses").to_string();
            assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::TrustPolicy));
            assert_eq!(receipt.charges(), []);
            // The usage that the one permit left: one call and one cost on both hops.
            let mut usage = QuotaSnapshot::new();
            for grant in &chain {
                let id = grant.ast.mandate_id();
                usage.set_calls(id, 1);
                usage.set_sum(id, "EUR", "cost.eur", Decimal::parse("2.5").unwrap());
            }
            let (request, facts, none) = (request(), facts(), RevocationSnapshot::new());
            let permitted =
                authorize_v2_with_revocations(&chain, &request, &facts, &usage, &none, NOW, None);
            assert_eq!(permitted.verdict(), VerdictV2::Permit);
            assert_eq!(receipt.evidence(), permitted.evidence());
            assert_eq!(ReceiptV2::decode(&receipt.encode()).as_ref(), Ok(receipt));

            let stored = rig.stored();
            assert_eq!(stored.receipts.len(), count);
            let row = stored.receipts.last().unwrap();
            assert_eq!(row[1], SqlValue::Blob(receipt.encode()));
            assert_eq!(row[2], SqlValue::Text(reason.clone()));
            let read_only = SqliteLedger::open_read_only(&rig.db)
                .unwrap()
                .with_revocation_authenticator(UnverifiedStandIn);
            for ledger in [rig.plain(), read_only] {
                let decisions = ledger.list_receipts().unwrap();
                let last = decisions.last().unwrap();
                assert_eq!(last.receipt().as_v2(), Some(receipt));
                assert_eq!(last.reason(), Some(reason.as_str()));
                assert_eq!(ledger.audit_snapshot(None).unwrap().0, count);
            }
        }
        let conn = Connection::open(&rig.db).unwrap();
        let v1: i64 = conn
            .query_row("SELECT count(*) FROM receipts_v1", [], |row| row.get(0))
            .unwrap();
        assert_eq!(v1, 0, "no v1 receipt is written");
    }
}

/// Receipts alone do not tell two refusing policies, or two tenants of one, apart. The recorded
/// reasons do.
#[test]
fn two_policies_give_one_receipt_and_two_reasons() {
    for route in EVERY_ROUTE {
        let rig = Rig::new(route);
        rig.permit(&chain(9), &admitting());
        let permitted = rig.copy().rule_unpinned(&chain(9));
        assert_eq!(permitted.verdict, Verdict::Permit);
        for (pair, tenants) in [
            ([refusing(), bind("acme/*", BOB, &json!([]))], [None, None]),
            (
                ["acme", "beta"].map(refusing_tenant),
                [Some("acme"), Some("beta")],
            ),
        ] {
            let [first, second] = [0, 1].map(|at| {
                let copy = rig.copy();
                let ruling = copy.rule(&chain(9), &pair[at]).unwrap();
                let denial = ruling.denial.expect("the policy refuses");
                let decisions = copy.plain().list_receipts().unwrap();
                let stored = decisions.last().unwrap();
                let reason = stored.reason().unwrap().to_string();
                assert_eq!(reason, denial.to_string());
                assert!(reason.contains(&denial.policy.to_string()), "{reason}");
                assert_eq!(
                    tenants[at].map(|tenant| reason.contains(&format!("tenant=\"{tenant}\""))),
                    tenants[at].map(|_| true),
                    "{reason}"
                );
                let receipt = stored.receipt().as_v2().unwrap().clone();
                assert_eq!(receipt, ruling.receipt);
                assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::TrustPolicy));
                assert_eq!(receipt.evidence(), permitted.receipt.evidence());
                (receipt.encode(), reason)
            });
            assert_eq!(first.0, second.0, "one receipt");
            assert_ne!(first.1, second.1, "two reasons");
        }
    }
}

/// Someone who can write the file can name another policy and renew every local hash. Only a
/// checkpoint kept from after the record refuses that.
#[test]
fn changed_policy_reason_fails_audit() {
    let rig = Rig::new(Some(WitnessPolicy::SyncStrict));
    let chain = chain(9);
    rig.permit(&chain, &admitting());
    let ruling = rig.rule(&chain, &refusing()).unwrap();
    let denial = ruling.denial.expect("the policy refuses");
    rig.permit(&chain, &admitting());
    assert_eq!(rig.sidecar_lines(), 2, "the refusal writes no checkpoint");
    let witnessed = || {
        rig.witnessed(WitnessPolicy::SyncStrict)
            .verify_witness_checkpoints()
    };
    assert_eq!(witnessed().unwrap(), 2);

    let other = refusing_tenant("acme");
    let other = rig.copy().rule(&chain, &other).unwrap().denial.unwrap();
    assert_ne!(other.policy, denial.policy);
    let conn = Connection::open(&rig.db).unwrap();
    let changed = conn.execute(
        "UPDATE receipts_v2 SET detail = ?1 WHERE seq = 2 AND detail = ?2",
        [other.to_string(), denial.to_string()],
    );
    assert_eq!(changed.unwrap(), 1);
    let before = fs::read(&rig.db).unwrap();
    let audit = || {
        SqliteLedger::open_read_only(&rig.db)
            .unwrap()
            .verify_integrity()
    };
    let Err(LedgerError::Integrity(message)) = audit() else {
        panic!("the changed reason passed");
    };
    assert!(message.contains("entry"), "{message}");
    assert_eq!(fs::read(&rig.db).unwrap(), before);

    common::rehash_entries(&conn);
    drop(conn);
    assert_eq!(audit().unwrap(), 3, "every local hash fits again");
    let Err(LedgerError::Integrity(message)) = witnessed() else {
        panic!("the checkpoint accepted the changed reason");
    };
    assert!(message.contains("ledger tip hash"), "{message}");
}

/// Gives an open ledger file the objects of a frozen ledger of an earlier layout.
fn replace_layout(ledger: &Path, fixture: &str) {
    let read = |path: &Path| -> Vec<(String, String, Option<String>)> {
        let conn = Connection::open(path).unwrap();
        let mut statement = conn
            .prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
            .unwrap();
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)));
        rows.unwrap().collect::<Result<_, _>>().unwrap()
    };
    let conn = Connection::open(ledger).unwrap();
    for (kind, name, _) in read(ledger) {
        conn.execute_batch(&format!("DROP {kind} IF EXISTS {name}"))
            .unwrap();
    }
    for (_, _, sql) in read(&common::fixture(fixture)) {
        conn.execute_batch(&sql.unwrap()).unwrap();
    }
}

/// Requires the calls under an admitting and a refusing policy to get the refusal of the call
/// without one, and every file to stay as it is.
#[track_caller]
fn assert_one_refusal<L: ReceiptLedger + TrustPolicyLedger>(
    site: &common::Site,
    ledger: &mut L,
    expected: impl Fn(&LedgerError) -> bool,
) {
    let before = site.state();
    let unpinned = common::permit(ledger, 60).unwrap_err();
    assert!(expected(&unpinned), "{unpinned:?}");
    for owner in [common::ROOT, common::MIDDLE] {
        let refused = common::rule_for_owner(ledger, 60, owner).unwrap_err();
        assert_eq!(format!("{refused:?}"), format!("{unpinned:?}"));
        assert_eq!(refused.to_string(), unpinned.to_string());
    }
    assert_eq!(site.state(), before);
}

#[test]
fn policy_bound_call_gets_the_unpinned_refusal() {
    type Layout = fn(&LedgerError) -> bool;
    let layouts: [(&str, Layout); 2] = [
        ("v1_empty.sqlite", |err| {
            matches!(err, LedgerError::TransitionRequired(_))
        }),
        ("calls.sqlite", |err| {
            matches!(err, LedgerError::PreRevocation(_))
        }),
    ];
    for (fixture, expected) in layouts {
        // At opening, before any policy could be given.
        let site = common::Site::new();
        common::copy_fixture(fixture, site.ledger.clone());
        let before = site.state();
        let refused = SqliteLedger::open(&site.ledger).map(|_| ()).unwrap_err();
        assert!(expected(&refused), "{refused:?}");
        assert_eq!(site.state(), before);

        // In the transaction of a handle that was open before.
        let site = common::Site::new();
        let mut plain = site.plain();
        replace_layout(&site.ledger, fixture);
        assert_one_refusal(&site, &mut plain, expected);
        for policy in WITNESSED {
            let site = common::Site::new();
            let mut writer = site.writer(policy);
            replace_layout(&site.ledger, fixture);
            assert_one_refusal(&site, &mut writer, expected);
        }
    }

    for policy in [WitnessPolicy::SyncStrict, common::every_second(true)] {
        let site = common::Site::with_permit();
        fs::rename(&site.log, site.staged().pending).unwrap();
        assert_one_refusal(&site, &mut site.writer(policy), |err| {
            matches!(err, LedgerError::RepairRequired { .. })
        });

        let site = common::Site::with_permit();
        let mut copy = site.staged().published_prefix.into_os_string();
        copy.push("0");
        fs::write(copy, "").unwrap();
        assert_one_refusal(&site, &mut site.writer(policy), |err| {
            matches!(err, LedgerError::PublishedRecordLost { .. })
        });
    }
}

#[test]
fn hf108_refusal_uncharged_atomic() {
    assert_refusals_uncharged(None);
}

#[test]
fn hf108_witnessed_refusal() {
    for policy in [WitnessPolicy::SyncStrict, BATCH] {
        assert_refusals_uncharged(Some(policy));
    }
}

#[test]
fn hf108_disabled_witness_refusal() {
    assert_refusals_uncharged(Some(WitnessPolicy::Disabled));
}

/// Revokes the root grant of `chain`, active before the evaluation time.
fn root_revocation(chain: &[VerifiedMandate]) -> (VerifiedRevocation, RevocationSnapshot, Verdict) {
    let root = &chain[0];
    let mandate_id = root.ast.mandate_id();
    let target = RevocationTarget::Mandate(mandate_id);
    let ast = RevocationAst::new(root.ast.from().clone(), target, NOW - 10, None).unwrap();
    let revocation = VerifiedRevocation::legacy(ast, root.proof.clone());
    let mut snapshot = RevocationSnapshot::new();
    let revocation_id = snapshot.insert(revocation.clone()).unwrap();
    let reason = DenyReason::MandateRevoked {
        hop: 0,
        mandate_id,
        revocation_id,
    }
    .to_string();
    (revocation, snapshot, Verdict::Deny { reason })
}

/// The `revoked_static` case: the revocation is only in the supplied set.
fn assert_static_revocation_refused(route: Option<WitnessPolicy>) {
    let rig = Rig::new(route);
    let chain = chain(9);
    rig.permit(&chain, &admitting());
    let (_, supplied, revoked) = root_revocation(&chain);
    assert_eq!(rig.plain().list_stored_revocations().unwrap(), []);
    let before = rig.stored();
    let ruling = rig.rule_with(&chain, &supplied, &admitting()).unwrap();
    assert_eq!((ruling.verdict, ruling.denial), (revoked, None));
    rig.assert_one_uncharged_receipt(&before);
}

#[test]
fn hf108_witness_forwards_revocations() {
    for policy in WITNESSED {
        assert_static_revocation_refused(Some(policy));
    }
}

#[test]
fn hf108_ledger_static_revocation_refused() {
    for route in EVERY_ROUTE {
        assert_static_revocation_refused(route);
    }
}

#[test]
fn hf108_ledger_revocation_refused() {
    for route in EVERY_ROUTE {
        let rig = Rig::new(route);
        let chain = chain(9);
        rig.permit(&chain, &admitting());
        let (revocation, _, revoked) = root_revocation(&chain);
        rig.record(&revocation);
        let before = rig.stored();
        let ruling = rig.rule(&chain, &admitting()).unwrap();
        assert_eq!((ruling.verdict, ruling.denial), (revoked, None));
        rig.assert_one_uncharged_receipt(&before);
    }
}

fn attempt_at(
    start: &Meeting,
    db: &Path,
    chain: &[VerifiedMandate],
    binding: &TrustBinding,
) -> TrustRuling {
    let mut ledger = SqliteLedger::open(db).unwrap();
    let (request, facts) = (request(), facts());
    let eval = AtomicEvalRequest {
        chain,
        request: &request,
        facts: &facts,
        extra_revocations: &RevocationSnapshot::new(),
        now: NOW,
    };
    start.wait();
    let ruling = ledger.evaluate_and_record_with_trust(eval, binding);
    ruling.expect("every attempt gets a decision")
}

#[test]
fn hf108_concurrent_mixed_chains_charge_one_permit() {
    const WAVES: usize = 2;
    const THREADS_PER_LEAF: usize = 2;
    const ATTEMPTS: usize = WAVES * 2 * THREADS_PER_LEAF;
    let root = grant(None, ALICE, actor(ActorKind::Human, BOB), 1, "acme/*");
    let to = || actor(ActorKind::Agent, AGENT);
    let meeting = with_presence(&grant(Some(&root), BOB, to(), 1, "acme/*"));
    let lacking = grant(Some(&root), BOB, to(), 1, "acme/app");
    let root_id = root.ast.mandate_id();
    let meeting_id = meeting.ast.mandate_id();
    let chains = [vec![root.clone(), meeting], vec![root, lacking]];
    let exhausted = format!("hop 0 ({root_id}): call quota exhausted (1/1)");
    let unmet = TrustCause::UnmetEvidence {
        hop: 1,
        requirement: EvidenceRequirement::UserPresence,
    };

    for _ in 0..5 {
        let rig = Rig::within(off_the_disk(), None);
        let (db, binding) = (&rig.db, &presence_at_leaf());
        let start = &Meeting::of(2 * THREADS_PER_LEAF);
        // A call waits behind the three others of its wave at most.
        let wave = |_| {
            thread::scope(|scope| {
                let attempts: Vec<_> = (0..2 * THREADS_PER_LEAF)
                    .map(|n| {
                        let chain = &chains[n % 2];
                        scope.spawn(move || (n % 2 == 0, attempt_at(start, db, chain, binding)))
                    })
                    .collect();
                let rulings = attempts.into_iter().map(|a| a.join().unwrap());
                rulings.collect::<Vec<_>>()
            })
        };
        let rulings: Vec<(bool, TrustRuling)> = (0..WAVES).flat_map(wave).collect();

        let permits: Vec<bool> = rulings
            .iter()
            .filter(|(_, ruling)| ruling.verdict == Verdict::Permit)
            .map(|(meets, _)| *meets)
            .collect();
        assert_eq!(permits, [true], "one permit, from the meeting leaf");
        for (meets, ruling) in &rulings {
            let Verdict::Deny { reason } = &ruling.verdict else {
                continue;
            };
            match &ruling.denial {
                None => assert_eq!(reason, &exhausted),
                Some(denial) => assert_eq!((*meets, &denial.cause), (false, &unmet)),
            }
        }
        let mut charged: Vec<_> = [root_id, meeting_id]
            .map(|id| vec![SqlValue::Text(id.to_string()), SqlValue::Integer(1)])
            .into();
        charged.sort_by_key(|row| format!("{:?}", row[0]));
        let stored = rig.stored();
        assert_eq!(stored.quotas[..2], charged);
        assert_eq!(stored.quotas.len(), 4, "two call rows and two sum rows");
        assert_eq!(stored.receipts.len(), ATTEMPTS);
        assert_eq!(rig.plain().verify_integrity().unwrap(), ATTEMPTS);
    }
}

/// Requires `result` to be the pre-write check's refusal, and that it wrote nothing.
fn assert_write_refused(
    rig: &Rig,
    before: &Stored,
    result: Result<TrustRuling, LedgerError>,
    text: &str,
) {
    let Err(LedgerError::Integrity(message)) = result else {
        panic!("expected an integrity refusal, got {result:?}");
    };
    assert!(message.contains(text), "{message}");
    assert_eq!(&rig.stored(), before);
}

/// Spends a grant to its call limit, puts the ledger back to before the last charge, keeps the
/// sidecar and repeats the request under an admitting and a refusing policy.
fn rolled_back(policy: WitnessPolicy, calls: u64) -> (Rig, Vec<VerifiedMandate>, Vec<u8>) {
    let rig = Rig::new(Some(policy));
    let chain = chain(calls);
    for _ in 1..calls {
        rig.permit(&chain, &admitting());
    }
    assert_eq!(rig.sidecar_lines(), 0);
    let uncharged = fs::read(&rig.db).unwrap();
    rig.permit(&chain, &admitting());
    assert_eq!(rig.sidecar_lines(), 1, "the last permit is anchored");

    fs::write(&rig.db, &uncharged).unwrap();
    let before = rig.stored();
    for binding in [admitting(), refusing()] {
        let result = rig.rule(&chain, &binding);
        assert_write_refused(&rig, &before, result, "rollback or truncation detected");
    }
    (rig, chain, uncharged)
}

#[test]
fn hf108_strict_rollback_refused() {
    let (rig, chain, uncharged) = rolled_back(WitnessPolicy::SyncStrict, 1);
    fs::write(&rig.db, uncharged).unwrap();
    let ids = chain.iter().map(|grant| grant.ast.mandate_id()).collect();
    rig.plain()
        .record_denial(ids, &request(), NOW, "added after the rollback".into())
        .unwrap();
    let before = rig.stored();
    let result = rig.rule(&chain, &admitting());
    assert_write_refused(&rig, &before, result, "receipt hash mismatch");
}

#[test]
fn hf108_batch_rollback_refused() {
    rolled_back(BATCH, 2);
}

/// Permits under a three-call grant until a checkpoint is required, then takes the sidecar away.
fn assert_sidecar_required(policy: WitnessPolicy, permits: usize) {
    let rig = Rig::new(Some(policy));
    let chain = chain(3);
    for _ in 0..permits {
        rig.permit(&chain, &admitting());
    }
    assert_eq!(rig.sidecar_lines(), 1);
    fs::remove_file(&rig.sidecar).unwrap();
    let before = rig.stored();
    assert_eq!(before.sidecar, None);
    assert_write_refused(
        &rig,
        &before,
        rig.rule(&chain, &admitting()),
        "missing or empty",
    );

    fs::write(&rig.sidecar, "").unwrap();
    let before = rig.stored();
    assert_eq!(before.sidecar, Some(vec![]));
    assert_write_refused(
        &rig,
        &before,
        rig.rule(&chain, &admitting()),
        "missing or empty",
    );
}

#[test]
fn hf108_strict_sidecar_required() {
    assert_sidecar_required(WitnessPolicy::SyncStrict, 1);
}

#[test]
fn hf108_batch_sidecar_required() {
    assert_sidecar_required(BATCH, 2);
}

fn assert_checkpoints_due(policy: WitnessPolicy, lines_after_each_permit: [usize; 2]) {
    let rig = Rig::new(Some(policy));
    for lines in lines_after_each_permit {
        rig.permit(&chain(3), &admitting());
        assert_eq!(rig.sidecar_lines(), lines);
        assert_eq!(rig.anchored.get(), lines);
    }
}

#[test]
fn hf108_strict_checkpoint_due() {
    assert_checkpoints_due(WitnessPolicy::SyncStrict, [1, 2]);
}

#[test]
fn hf108_batch_checkpoint_due() {
    assert_checkpoints_due(BATCH, [0, 1]);
}

/// Without a log file the ledger itself keeps the checkpoint of an admitted permit. The next write
/// and the audit need it.
#[test]
fn in_memory_checkpoint_of_an_admitted_permit_is_kept() {
    let witness = common::MockWitness::default();
    let mut ledger = AnchoredLedger::new(
        SqliteLedger::open_in_memory().unwrap(),
        witness.clone(),
        WitnessPolicy::SyncStrict,
    )
    .unwrap();
    for count in 1..=2 {
        let ruling = common::rule_for_owner(&mut ledger, 60, common::ROOT).unwrap();
        assert_eq!((ruling.verdict, ruling.denial), (Verdict::Permit, None));
        assert_eq!(witness.calls(), count);
        assert_eq!(ledger.checkpoint_count().unwrap(), count);
        assert_eq!(ledger.verify_witness_checkpoints().unwrap(), count);
    }
}

#[test]
fn hf108_admitted_request_is_recorded_as_without_a_policy() {
    for route in EVERY_ROUTE {
        let [pinned, unpinned] = [Rig::new(route), Rig::new(route)];
        let chain = chain(3);
        for rig in [&pinned, &unpinned] {
            assert_eq!(rig.rule_unpinned(&chain).verdict, Verdict::Permit);
        }
        assert_eq!(pinned.stored(), unpinned.stored(), "identical histories");
        // Two more permits and then the grant's own limit.
        for _ in 0..3 {
            let ruling = pinned.rule(&chain, &admitting()).unwrap();
            assert_eq!(ruling, unpinned.rule_unpinned(&chain));
            assert_eq!(pinned.stored(), unpinned.stored());
        }
        assert_eq!(pinned.stored().receipts.len(), 4);
    }
}

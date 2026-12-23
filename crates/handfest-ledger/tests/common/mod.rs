//! Shared fixtures, builders and file observations of the ledger suites.

pub(crate) mod resource;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use handfest_core::ast::{encode_lower_hex, ActorDecl, Decimal, KeyId, MandateId, Quota, Scalar};
use handfest_core::base64::encode_standard;
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    authorize, ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedAnchorProof,
    VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::{ReceiptV2, VerdictV2};
use handfest_core::revocation::{RevocationAst, RevocationId, RevocationTarget};
use handfest_core::trust::{TrustPolicy, TrustRuling};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::{
    audit_snapshot_with_checkpoint_path, checkpoint_staged_paths, default_checkpoint_sidecar_path,
    repair_checkpoint, verify_audit_snapshot_with_witness, verify_ledger_witness_checkpoints,
    AnchoredLedger, AtomicEvalRequest, AuditSnapshot, CheckpointFilesReport, CheckpointStagedPaths,
    CheckpointWitness, LedgerCheckpoint, LedgerCoverage, LedgerError, ReceiptLedger,
    RecordedDecision, RepairOutcome, RepairRefusal, SqliteLedger, TransitionRequest,
    TrustPolicyLedger, WitnessAuditFailure, WitnessCoverage, WitnessError, WitnessPolicy,
    WitnessProof, WitnessRegistry,
};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

#[path = "../support/unverified_stand_in.rs"]
mod unverified_stand_in;
pub(crate) use unverified_stand_in::UnverifiedStandIn;

/// The clock of the frozen fixtures.
pub(crate) const NOW: i64 = 1_764_000_000;
pub(crate) const ROOT: &str =
    "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(crate) const MIDDLE: &str =
    "ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub(crate) const LEAF: &str =
    "ed25519:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// The limits of the chain that wrote the `v1_calls` fixture, root first.
pub(crate) const CALL_LIMITS: [&str; 2] = ["LIMIT 10 calls\n", "LIMIT 5 calls\n"];
/// The limits of the chain that wrote the `v1_sum` fixtures, root first.
pub(crate) const SUM_LIMITS: [&str; 2] = [
    "LIMIT 100.0 USD sum(resource.amount)\n",
    "LIMIT 50.0 USD sum(resource.amount)\n  AND 20.0 EUR sum(resource.fee)\n",
];

pub(crate) fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/hf110")
        .join(name)
}

/// Copies one frozen fixture to `target` and returns `target`.
pub(crate) fn copy_fixture(name: &str, target: PathBuf) -> PathBuf {
    fs::copy(fixture(name), &target).expect("copy fixture");
    target
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    encode_lower_hex(&digest)
}

pub(crate) fn file_digest(path: &Path) -> String {
    sha256_hex(&fs::read(path).expect("read file"))
}

/// The name and content of every entry of `dir`, without following a link.
pub(crate) fn listing(dir: &Path) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("list directory") {
        let entry = entry.expect("directory entry");
        let kind = entry.file_type().expect("entry type");
        let content = if kind.is_file() {
            match fs::read(entry.path()) {
                Ok(bytes) => sha256_hex(&bytes),
                Err(err) => err.kind().to_string(),
            }
        } else if kind.is_symlink() {
            format!("link {:?}", fs::read_link(entry.path()).expect("link"))
        } else {
            "directory".to_string()
        };
        entries.insert(format!("{:?}", entry.file_name()), content);
    }
    entries
}

pub(crate) fn key(raw: &str) -> KeyId {
    KeyId::parse(raw).expect("fixture key")
}

pub(crate) fn dec(raw: &str) -> Decimal {
    Decimal::parse(raw).expect("fixture decimal")
}

pub(crate) fn verified(raw: &str) -> VerifiedMandate {
    let ast = parse_mandate(raw).expect("fixture mandate");
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: NOW - 1_000,
        valid_until: NOW + 100_000,
    };
    VerifiedMandate::legacy(ast, proof)
}

/// The two-hop chain of the fixture generator, with the given limits.
pub(crate) fn chain(limits: [&str; 2]) -> Vec<VerifiedMandate> {
    let [root_limits, child_limits] = limits;
    let root = verified(&format!(
        "HANDFEST v1\nFROM org \"acme\" (key: {ROOT})\nTO agent \"treasury\" (key: {MIDDLE})\nDELEGATION max 1 hop\nALLOW pay.transfer\nON account \"ops-*\"\n{root_limits}"
    ));
    let child = verified(&format!(
        "HANDFEST v1\nPARENT {}\nFROM agent \"treasury\" (key: {MIDDLE})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\n{child_limits}",
        root.ast.mandate_id()
    ));
    vec![root, child]
}

pub(crate) fn request() -> ActionRequest {
    ActionRequest {
        actor_key: key(LEAF),
        action: "pay.transfer".to_string(),
        resource_kind: "account".to_string(),
        resource_id: "ops-main".to_string(),
    }
}

/// A request that every fixture chain denies.
pub(crate) fn outside_request() -> ActionRequest {
    ActionRequest {
        resource_id: "ops-other".to_string(),
        ..request()
    }
}

pub(crate) fn amounts(usd: &str, eur: &str) -> VerifiedFacts {
    VerifiedFacts::new()
        .with("resource.amount", Scalar::Decimal(dec(usd)))
        .with("resource.fee", Scalar::Decimal(dec(eur)))
}

/// A revocation of an unrelated mandate named by `seed`, issued by the root key.
pub(crate) fn revocation(seed: &str, effective_at: i64) -> VerifiedRevocation {
    revocation_of(
        RevocationTarget::Mandate(MandateId::sha256(seed.as_bytes())),
        effective_at,
    )
}

pub(crate) fn revocation_of(target: RevocationTarget, effective_at: i64) -> VerifiedRevocation {
    let issuer = ActorDecl::new(ActorKind::Org, "acme", key(ROOT), BTreeMap::new());
    let ast = RevocationAst::new(issuer.expect("actor"), target, effective_at, None);
    VerifiedRevocation::legacy(
        ast.expect("revocation"),
        VerifiedAnchorProof {
            anchor_id: "test-anchor".to_string(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: key(ROOT),
            actor_kind: ActorKind::Org,
            valid_from: NOW - 1_000,
            valid_until: NOW + 100_000,
        },
    )
}

/// A witness whose proofs match those of the fixture logs. It counts its calls and can be told to
/// refuse.
#[derive(Debug, Clone, Default)]
pub(crate) struct MockWitness {
    pub(crate) anchored: Rc<RefCell<Vec<LedgerCheckpoint>>>,
    pub(crate) refuse: Rc<Cell<bool>>,
}

impl MockWitness {
    pub(crate) fn calls(&self) -> usize {
        self.anchored.borrow().len()
    }
}

impl CheckpointWitness for MockWitness {
    fn witness_kind(&self) -> &str {
        "mock"
    }

    fn anchor(&self, cp: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        self.anchored.borrow_mut().push(cp.clone());
        if self.refuse.get() {
            return Err(WitnessError::Backend("mock witness refuses".to_string()));
        }
        Ok(WitnessProof {
            witness_kind: "mock".to_string(),
            checkpoint_digest_hex: cp.checkpoint_digest_hex(),
            proof_bytes_b64: mock_proof(cp),
            anchored_at: cp.timestamp,
        })
    }

    fn verify(&self, cp: &LedgerCheckpoint, proof: &WitnessProof) -> Result<(), WitnessError> {
        if proof.proof_bytes_b64 == mock_proof(cp) {
            Ok(())
        } else {
            Err(WitnessError::VerificationFailed("mock proof".to_string()))
        }
    }
}

fn mock_proof(cp: &LedgerCheckpoint) -> String {
    let mut proof = b"mock-proof:".to_vec();
    proof.extend_from_slice(&cp.checkpoint_digest());
    encode_standard(&proof)
}

/// Asserts that a returned receipt is a complete canonical v2 record.
#[track_caller]
pub(crate) fn assert_intact(receipt: &ReceiptV2) {
    assert_eq!(ReceiptV2::decode(&receipt.encode()).as_ref(), Ok(receipt));
}

/// Asserts that a recorded decision is a v2 denial with this reason.
#[track_caller]
pub(crate) fn assert_denied(decision: &RecordedDecision, reason: &str) {
    let receipt = decision.receipt().as_v2().expect("a v2 record");
    assert!(matches!(receipt.verdict(), VerdictV2::Deny(_)));
    assert_eq!(decision.reason(), Some(reason));
    assert_intact(receipt);
}

/// A checkpoint of a v1 ledger with one decision.
pub(crate) fn v1_checkpoint() -> LedgerCheckpoint {
    LedgerCheckpoint {
        receipt_seq: 1,
        receipt_hash: [0x11; 32],
        ledger_tip_hash: None,
        revocation_seq: 0,
        revocation_tip_hash: None,
        timestamp: NOW,
    }
}

/// Opens a ledger file behind the ledger's back.
pub(crate) fn raw(path: &Path) -> Connection {
    Connection::open(path).expect("open database")
}

/// The stored frame of one v2 record.
pub(crate) fn frame(raw: &Connection, seq: i64) -> Vec<u8> {
    raw.query_row("SELECT frame FROM receipts_v2 WHERE seq = ?1", [seq], |r| {
        r.get(0)
    })
    .expect("stored frame")
}

/// Stores `frame` as record `seq` and renews every entry hash, so that nothing but the content of
/// the record can be refused.
pub(crate) fn forge_record(raw: &Connection, seq: i64, frame: &[u8]) {
    let changed = raw.execute(
        "UPDATE receipts_v2 SET frame = ?1 WHERE seq = ?2",
        params![frame, seq],
    );
    assert_eq!(changed.expect("store frame"), 1);
    rehash_entries(raw);
}

/// Replaces one part of a frame and renews its receipt hash.
pub(crate) fn edit_frame(frame: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let body = &frame[..frame.len() - 32];
    let at = body
        .windows(old.len())
        .position(|part| part == old)
        .expect("part of the frame");
    let mut edited = [&body[..at], new, &body[at + old.len()..]].concat();
    let hash = Sha256::digest(&edited);
    edited.extend_from_slice(&hash);
    edited
}

/// Recomputes the entry hash of every v2 record from the stored boundary hash, frames and reasons.
/// Written from the contract, without the ledger's own functions.
pub(crate) fn rehash_entries(raw: &Connection) {
    let boundary: String = raw
        .query_row("SELECT boundary_hash FROM coverage_boundary", [], |r| {
            r.get(0)
        })
        .expect("boundary hash");
    let mut previous = *MandateId::parse(&boundary).expect("hash").as_bytes();
    let mut stmt = raw
        .prepare("SELECT seq, frame, detail FROM receipts_v2 ORDER BY seq")
        .expect("read records");
    let rows: Vec<(i64, Vec<u8>, Option<String>)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .and_then(Iterator::collect)
        .expect("records");
    for (seq, frame, detail) in rows {
        previous = entry_hash(&previous, &frame[frame.len() - 32..], detail.as_deref());
        raw.execute(
            "UPDATE receipts_v2 SET entry_hash = ?1 WHERE seq = ?2",
            params![format!("sha256:{}", encode_lower_hex(&previous)), seq],
        )
        .expect("store entry hash");
    }
}

pub(crate) fn entry_hash(previous: &[u8], receipt_hash: &[u8], detail: Option<&str>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"HANDFEST-LEDGER-ENTRY-v1\0");
    hasher.update(previous);
    hasher.update(receipt_hash);
    match detail {
        None => hasher.update([0]),
        Some(text) => {
            hasher.update([1]);
            hasher.update(u64::try_from(text.len()).expect("length").to_be_bytes());
            hasher.update(text);
        }
    }
    hasher.finalize().into()
}

/// Asserts that a returned receipt is intact and carries the class of the returned verdict.
#[track_caller]
pub(crate) fn assert_recorded(receipt: &ReceiptV2, verdict: &Verdict) {
    let denied = matches!(receipt.verdict(), VerdictV2::Deny(_));
    assert_eq!(denied, matches!(verdict, Verdict::Deny { .. }));
    assert_intact(receipt);
}

/// Opens a ledger whose stored revocations carry placeholder signatures.
pub(crate) fn open_unverified(path: &Path) -> SqliteLedger<UnverifiedStandIn> {
    SqliteLedger::open(path)
        .expect("open ledger")
        .with_revocation_authenticator(UnverifiedStandIn)
}

/// Upgrades a v1 ledger that has no checkpoint log.
pub(crate) fn upgrade(path: &Path) -> LedgerCoverage {
    SqliteLedger::transition(
        &TransitionRequest {
            ledger: path,
            log: &default_checkpoint_sidecar_path(path),
            registry: &WitnessRegistry::new(),
            policy: WitnessPolicy::SyncStrict,
        },
        &UnverifiedStandIn,
    )
    .expect("upgrade")
}

/// The retained copies of saved checkpoint records in `dir`, with their content.
pub(crate) fn published_copies(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut copies: Vec<(PathBuf, Vec<u8>)> = fs::read_dir(dir)
        .expect("list directory")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.to_string_lossy().contains(".published-"))
        .map(|path| (path.clone(), fs::read(path).expect("read copy")))
        .collect();
    copies.sort();
    copies
}

/// Requires that `read` refuses a lost checkpoint record first. It then deletes the retained
/// copies, as someone who removes the protection would, and returns the refusal left after that.
#[track_caller]
pub(crate) fn unprotected_refusal<T: Debug>(
    dir: &Path,
    read: impl Fn() -> Result<T, LedgerError>,
) -> LedgerError {
    let first = read().unwrap_err();
    assert!(
        matches!(first, LedgerError::PublishedRecordLost { .. }),
        "{first:?}"
    );
    let copies = published_copies(dir);
    assert!(!copies.is_empty());
    for (path, _) in copies {
        fs::remove_file(path).expect("delete copy");
    }
    read().unwrap_err()
}

/// Every row of every table of a database, read from a connection of its own.
pub(crate) fn rows(path: &Path) -> Vec<String> {
    let conn = raw(path);
    let mut names = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .expect("read schema");
    let tables: Vec<String> = names
        .query_map([], |row| row.get(0))
        .and_then(Iterator::collect)
        .expect("tables");
    let mut found = Vec::new();
    for table in tables {
        let mut stmt = conn
            .prepare(&format!("SELECT rowid, * FROM {table} ORDER BY rowid"))
            .expect("read table");
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).expect("read rows");
        while let Some(row) = rows.next().expect("row") {
            let cells: Vec<_> = (0..columns).map(|at| row.get_ref(at)).collect();
            found.push(format!("{table}: {cells:?}"));
        }
    }
    found
}

/// A witnessed ledger in a directory of its own, with the default log.
pub(crate) struct Site {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) ledger: PathBuf,
    pub(crate) log: PathBuf,
    pub(crate) witness: MockWitness,
}

impl Site {
    pub(crate) fn new() -> Self {
        Self::named("ledger.sqlite")
    }

    pub(crate) fn named(ledger: &str) -> Self {
        let dir = tempfile::tempdir().expect("directory");
        let ledger = dir.path().join(ledger);
        Self {
            log: default_checkpoint_sidecar_path(&ledger),
            ledger,
            dir,
            witness: MockWitness::default(),
        }
    }

    /// A site whose log already holds the record of one permit.
    pub(crate) fn with_permit() -> Self {
        let site = Self::new();
        permit(&mut site.strict(), 0).expect("first permit");
        site
    }

    pub(crate) fn writer(&self, policy: WitnessPolicy) -> Writer {
        let ledger = self.plain();
        AnchoredLedger::with_checkpoint_file(ledger, self.witness.clone(), policy, &self.log)
            .expect("witnessed ledger")
    }

    pub(crate) fn strict(&self) -> Writer {
        self.writer(WitnessPolicy::SyncStrict)
    }

    /// A writer that does not witness.
    pub(crate) fn plain(&self) -> SqliteLedger<UnverifiedStandIn> {
        open_unverified(&self.ledger)
    }

    pub(crate) fn staged(&self) -> CheckpointStagedPaths {
        checkpoint_staged_paths(&self.log)
    }

    pub(crate) fn registry(&self) -> WitnessRegistry {
        let mut registry = WitnessRegistry::new();
        registry.register(self.witness.clone()).expect("register");
        registry
    }

    /// The witnessed audit under the strict tail rule.
    pub(crate) fn audit(&self) -> Result<(AuditSnapshot, WitnessCoverage), WitnessAuditFailure> {
        let ledger = SqliteLedger::open_read_only(&self.ledger).expect("open ledger");
        let registry = self.registry();
        verify_audit_snapshot_with_witness(&ledger, None, &self.log, &registry, true, None)
    }

    pub(crate) fn repair(&self, set_aside: bool) -> Result<RepairOutcome, LedgerError> {
        repair_checkpoint(&self.ledger, &self.log, set_aside)
    }

    #[track_caller]
    pub(crate) fn refusal(&self, set_aside: bool) -> RepairRefusal {
        match self.repair(set_aside) {
            Err(LedgerError::RepairRefused(refusal)) => refusal,
            other => panic!("repair did not refuse: {other:?}"),
        }
    }

    pub(crate) fn log_lines(&self) -> Vec<Vec<u8>> {
        let bytes = fs::read(&self.log).unwrap_or_default();
        let lines = bytes.split_inclusive(|byte| *byte == b'\n');
        lines.map(<[u8]>::to_vec).collect()
    }

    /// Every file and every row, for a comparison before and after a refusal.
    pub(crate) fn state(&self) -> (BTreeMap<String, String>, Vec<String>) {
        (listing(self.dir.path()), rows(&self.ledger))
    }
}

pub(crate) type Writer = AnchoredLedger<SqliteLedger<UnverifiedStandIn>, MockWitness>;

/// Records one permit, or whatever the ledger answers, at `NOW + offset`.
pub(crate) fn permit(
    ledger: &mut impl ReceiptLedger,
    offset: i64,
) -> Result<(Verdict, ReceiptV2), LedgerError> {
    let chain = chain(["LIMIT 1000 calls\n"; 2]);
    ledger.evaluate_and_record(&chain, &request(), &VerifiedFacts::new(), NOW + offset)
}

/// The request of [`permit`] under a trust policy whose one rule gives every account to `owner`.
/// [`ROOT`] owns the chain, so any other owner makes the policy refuse it.
pub(crate) fn rule_for_owner(
    ledger: &mut impl TrustPolicyLedger,
    offset: i64,
    owner: &str,
) -> Result<TrustRuling, LedgerError> {
    let policy = format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"account","resource_pattern":"*","actions":["pay.transfer"],"owners":["{owner}"],"require":[]}}]}}"#
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).expect("trust policy");
    let eval = AtomicEvalRequest {
        chain: &chain(["LIMIT 1000 calls\n"; 2]),
        request: &request(),
        facts: &VerifiedFacts::new(),
        extra_revocations: &RevocationSnapshot::new(),
        now: NOW + offset,
    };
    ledger.evaluate_and_record_with_trust(eval, &policy.bind(None).expect("binding"))
}

pub(crate) fn revoke(
    ledger: &mut impl ReceiptLedger,
    seed: &str,
) -> Result<RevocationId, LedgerError> {
    ledger.record_revocation(&revocation(seed, NOW), &"ab".repeat(64))
}

/// The first step at which a fault must stop the child, and what it does, or none in the parent.
pub(crate) fn fault_child_environment() -> Option<(PathBuf, String, String)> {
    let dir = std::env::var_os("HF110_FAULT_DIR")?;
    let step = std::env::var("HF110_FAULT_STEP").expect("step");
    let action = std::env::var("HF110_FAULT_ACTION").expect("action");
    Some((PathBuf::from(dir), step, action))
}

/// Runs the calling in-crate test alone in a process of its own and returns `true` once it has
/// passed there; in that process returns `false`, so that the test goes on.
///
/// The registry of open ledger files is process-wide and defers at most 64 descriptors while any
/// handle is open, which many tests that open one ledger twice reach together.
#[cfg(test)]
pub(crate) fn passed_in_own_process(module: &str, test: &str) -> bool {
    const ALONE: &str = "HF110_OWN_PROCESS";
    if std::env::var_os(ALONE).is_some() {
        return false;
    }
    let (_, module) = module.split_once("::").expect("a module path");
    let name = format!("{module}::{test}");
    let output = std::process::Command::new(std::env::current_exe().expect("test program"))
        .args(["--exact", &name, "--nocapture"])
        .env(ALONE, "1")
        .output()
        .expect("run the test alone");
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && printed.contains("1 passed"),
        "{name}: {printed}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

/// Runs the test `child` of this binary in a process of its own and requires that it aborts.
#[cfg(unix)]
pub(crate) fn run_fault_child(child: &str, dir: &Path, step: &str, action: &str) {
    use std::os::unix::process::ExitStatusExt;

    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", child, "--nocapture"])
        .env("HF110_FAULT_DIR", dir)
        .env("HF110_FAULT_STEP", step)
        .env("HF110_FAULT_ACTION", action)
        .output()
        .expect("run child");
    assert_eq!(
        output.status.signal(),
        Some(6),
        "{step} {action}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

impl Site {
    /// Takes the last record back out of the log, as the unpublished file of a writer that was
    /// killed after its commit. `marked` says whether that was after its mark.
    pub(crate) fn unpublish_last(&self, marked: bool) -> Vec<u8> {
        let mut lines = self.log_lines();
        let last = lines.pop().expect("a record");
        fs::write(&self.log, lines.concat()).expect("write log");
        for (path, bytes) in published_copies(self.dir.path()) {
            if bytes == last {
                fs::remove_file(path).expect("remove copy");
            }
        }
        let staged = self.staged();
        let path = if marked {
            staged.committed
        } else {
            staged.pending
        };
        fs::write(path, &last).expect("write staged file");
        last
    }

    pub(crate) fn save_ledger(&self) -> Vec<u8> {
        fs::read(&self.ledger).expect("read ledger")
    }

    pub(crate) fn restore_ledger(&self, bytes: &[u8]) {
        fs::write(&self.ledger, bytes).expect("restore ledger");
    }
}

/// `BatchEvery(2)`, with or without anchoring of revocations.
pub(crate) const fn every_second(sync_revocations: bool) -> WitnessPolicy {
    WitnessPolicy::BatchEvery {
        every_n_receipts: 2,
        sync_revocations,
    }
}

/// The five kinds of write and the two rulings of a trust policy, each through the same witnessed
/// ledger.
pub(crate) fn each_write(writer: &mut Writer, known: &str) -> Vec<Result<(), LedgerError>> {
    let chain = chain(["LIMIT 1000 calls\n"; 2]);
    let none = RevocationSnapshot::new();
    let actor = key(LEAF);
    vec![
        permit(writer, 60).map(|_| ()),
        writer
            .record_denial(vec![], &request(), NOW + 61, "denied".to_string())
            .map(|_| ()),
        writer
            .record_denial_with_revocations(
                &chain,
                &actor,
                &request(),
                &none,
                NOW + 62,
                "denied".to_string(),
            )
            .map(|_| ()),
        revoke(writer, "a new one").map(|_| ()),
        revoke(writer, known).map(|_| ()),
        rule_for_owner(writer, 63, ROOT).map(|_| ()),
        rule_for_owner(writer, 64, MIDDLE).map(|_| ()),
    ]
}

impl Site {
    /// The count and each of the three witnessed verifiers, under `policy` where they take one.
    pub(crate) fn verifiers(&self, policy: WitnessPolicy) -> Vec<Result<usize, LedgerError>> {
        let writer = self.writer(policy);
        let read = SqliteLedger::open_read_only(&self.ledger).expect("open ledger");
        let registry = self.registry();
        let audit =
            verify_audit_snapshot_with_witness(&read, None, &self.log, &registry, false, None);
        vec![
            writer.checkpoint_count(),
            writer.verify_witness_checkpoints(),
            verify_ledger_witness_checkpoints(&read, &self.log, &registry, false, false, None),
            audit
                .map(|(_, coverage)| coverage.checkpoints)
                .map_err(|failure| failure.error),
        ]
    }

    /// What audit without witness verification reports about the files beside the log.
    pub(crate) fn report(&self) -> CheckpointFilesReport {
        let ledger = SqliteLedger::open_read_only(&self.ledger).expect("open ledger");
        audit_snapshot_with_checkpoint_path(&ledger, None, &self.log)
            .expect("plain audit")
            .1
    }

    /// Requires that writes, verifiers and the witnessed audit all accept the files.
    #[track_caller]
    pub(crate) fn assert_goes_on(&self) {
        permit(&mut self.strict(), 80).expect("witnessed write");
        self.audit().expect("witnessed audit");
        for result in self.verifiers(WitnessPolicy::SyncStrict) {
            result.expect("verifier");
        }
    }
}

/// Appends bytes to a file as an operator would with `cat >>`.
pub(crate) fn append(path: &Path, bytes: &[u8]) {
    let mut all = fs::read(path).unwrap_or_default();
    all.extend_from_slice(bytes);
    fs::write(path, all).expect("append");
}

/// Everything that audit reads from a ledger, in a read-only connection of its own.
pub(crate) fn audited(path: &Path) -> Result<AuditSnapshot, LedgerError> {
    SqliteLedger::open_read_only(path)?.audit_full_snapshot(None, true)
}

fn push_text(hasher: &mut Sha256, text: &str) {
    hasher.update(u64::try_from(text.len()).expect("length").to_be_bytes());
    hasher.update(text);
}

/// Recomputes the boundary hash from the stored boundary rows, and then every entry hash. Written
/// from the contract, without the ledger's own functions.
pub(crate) fn rehash_boundary(raw: &Connection) {
    let bytes = |id: &str| *MandateId::parse(id).expect("hash").as_bytes();
    let (count, tip): (i64, Option<String>) = raw
        .query_row(
            "SELECT v1_count, v1_tip_hash FROM coverage_boundary",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("boundary");
    let mut hasher = Sha256::new();
    hasher.update(b"HANDFEST-LEDGER-BOUNDARY-v1\0");
    hasher.update(count.to_be_bytes());
    match tip {
        None => hasher.update([0]),
        Some(tip) => {
            hasher.update([1]);
            hasher.update(bytes(&tip));
        }
    }
    let mut stmt = raw
        .prepare("SELECT mandate_id, calls FROM carried_calls ORDER BY mandate_id")
        .expect("carried calls");
    let calls: Vec<(String, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .and_then(Iterator::collect)
        .expect("carried calls");
    hasher.update(u64::try_from(calls.len()).expect("length").to_be_bytes());
    for (mandate_id, calls) in calls {
        hasher.update(bytes(&mandate_id));
        hasher.update(calls.to_be_bytes());
    }
    let mut stmt = raw
        .prepare("SELECT mandate_id, unit, field, total FROM carried_sums ORDER BY 1, 2, 3")
        .expect("carried sums");
    let sums: Vec<[String; 4]> = stmt
        .query_map([], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))
        .and_then(Iterator::collect)
        .expect("carried sums");
    hasher.update(u64::try_from(sums.len()).expect("length").to_be_bytes());
    for [mandate_id, unit, field, total] in sums {
        hasher.update(bytes(&mandate_id));
        push_text(&mut hasher, &unit);
        push_text(&mut hasher, &field);
        push_text(&mut hasher, &total);
    }
    let hash: [u8; 32] = hasher.finalize().into();
    raw.execute(
        "UPDATE coverage_boundary SET boundary_hash = ?1",
        [format!("sha256:{}", encode_lower_hex(&hash))],
    )
    .expect("store boundary hash");
    rehash_entries(raw);
}

/// Runs the test `child` of this binary in a process of its own and returns what it printed after
/// `marker`.
pub(crate) fn run_child(child: &str, path: &Path, marker: &str) -> String {
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", child, "--nocapture"])
        .env("HF110_CHILD_LEDGER", path)
        .output()
        .expect("run child");
    let text = String::from_utf8(output.stdout).expect("child output");
    assert!(output.status.success(), "{text}");
    let start = text.find(marker).expect("marker") + marker.len();
    text[start..].lines().next().expect("line").to_string()
}

/// Puts a copy of a ledger in write-ahead-log mode at `target`, with frames that a killed writer
/// left beside it. The rows are those of `source`.
pub(crate) fn copy_with_frames(source: &Path, target: &Path) {
    let dir = tempfile::tempdir().expect("directory");
    let work = dir.path().join("work.sqlite");
    fs::copy(source, &work).expect("copy ledger");
    let conn = raw(&work);
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .expect("journal mode");
    assert_eq!(mode, "wal");
    conn.execute_batch("BEGIN; CREATE TABLE left_over (x); DROP TABLE left_over; COMMIT;")
        .expect("write frames");
    let wal = |path: &Path| PathBuf::from(format!("{}-wal", path.display()));
    assert!(fs::metadata(wal(&work)).expect("frames").len() > 0);
    fs::copy(&work, target).expect("copy ledger");
    fs::copy(wal(&work), wal(target)).expect("copy frames");
}

/// Records one decision with the statements of the programs before HF-110: it reads and writes the
/// old table names and keeps no charge.
pub(crate) fn old_write(
    conn: &mut Connection,
    chain: &[VerifiedMandate],
    facts: &VerifiedFacts,
    now: i64,
) -> Result<Verdict, rusqlite::Error> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let previous: Option<String> = tx
        .query_row(
            "SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let previous = previous.map(|hash| MandateId::parse(&hash).expect("v1 hash"));
    let mut usage = QuotaSnapshot::new();
    let id = |text: String| MandateId::parse(&text).expect("mandate ID");
    let mut stmt = tx.prepare("SELECT mandate_id, calls FROM quota_calls")?;
    for row in stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)?)))? {
        let (mandate_id, calls) = row?;
        usage.set_calls(id(mandate_id), u64::try_from(calls).expect("calls"));
    }
    drop(stmt);
    let mut stmt = tx.prepare("SELECT mandate_id, unit, field, total FROM quota_sums")?;
    let sums: Vec<[String; 4]> = stmt
        .query_map([], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))?
        .collect::<Result<_, _>>()?;
    drop(stmt);
    for [mandate_id, unit, field, total] in sums {
        usage.set_sum(id(mandate_id), unit, field, dec(&total));
    }
    let request = request();
    let (verdict, receipt) = authorize(chain, &request, facts, &usage, now, previous);
    let ids: Vec<String> = receipt.chain_ids.iter().map(ToString::to_string).collect();
    let reason = match &verdict {
        Verdict::Permit => None,
        Verdict::Deny { reason } => Some(reason.clone()),
    };
    tx.execute(
        "INSERT INTO receipts (prev_receipt_hash, receipt_hash, chain_ids_json, actor_key, action,
             resource_kind, resource_id, timestamp, verdict, deny_reason)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            previous.map(|hash| hash.to_string()),
            receipt.receipt_hash.to_string(),
            serde_json::to_string(&ids).expect("IDs"),
            request.actor_key.to_string(),
            request.action,
            request.resource_kind,
            request.resource_id,
            now,
            if reason.is_none() { "permit" } else { "deny" },
            reason,
        ],
    )?;
    if verdict == Verdict::Permit {
        for hop in chain {
            let mandate_id = hop.ast.mandate_id();
            tx.execute(
                "INSERT INTO quota_calls VALUES (?1, 1)
                 ON CONFLICT(mandate_id) DO UPDATE SET calls = calls + 1",
                [mandate_id.to_string()],
            )?;
            for limit in hop.ast.limits() {
                let Quota::Sum { unit, field, .. } = limit else {
                    continue;
                };
                let Some(Scalar::Decimal(amount)) = facts.get(field) else {
                    panic!("a permit without the fact {field}");
                };
                let prior = usage.sum_for(&mandate_id, unit, field);
                let total = prior.checked_add(amount).expect("v1 total");
                tx.execute(
                    "INSERT OR REPLACE INTO quota_sums VALUES (?1, ?2, ?3, ?4)",
                    params![mandate_id.to_string(), unit, field, total.to_string()],
                )?;
            }
        }
    }
    tx.commit()?;
    Ok(verdict)
}

//! Shared fixtures, builders and file observations of the ledger suites.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use handfest_core::ast::{encode_lower_hex, ActorDecl, Decimal, KeyId, MandateId, Scalar};
use handfest_core::base64::encode_standard;
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::{ReceiptV2, VerdictV2};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::{
    default_checkpoint_sidecar_path, CheckpointWitness, LedgerCheckpoint, LedgerCoverage,
    LedgerError, RecordedDecision, SqliteLedger, TransitionRequest, WitnessError, WitnessPolicy,
    WitnessProof, WitnessRegistry,
};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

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

/// Upgrades a v1 ledger that has no checkpoint log.
pub(crate) fn upgrade(path: &Path) -> LedgerCoverage {
    SqliteLedger::transition(
        &TransitionRequest {
            ledger: path,
            log: &default_checkpoint_sidecar_path(path),
            registry: &WitnessRegistry::new(),
            policy: WitnessPolicy::SyncStrict,
        },
        |_| Ok(()),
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

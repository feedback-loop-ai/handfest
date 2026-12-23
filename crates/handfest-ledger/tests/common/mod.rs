//! Shared fixtures, builders and file observations of the ledger suites.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use handfest_core::ast::{encode_lower_hex, ActorDecl, Decimal, KeyId, MandateId, Scalar};
use handfest_core::base64::encode_standard;
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel};
use handfest_ledger::{CheckpointWitness, LedgerCheckpoint, WitnessError, WitnessProof};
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
    encode_lower_hex(&Sha256::digest(bytes).into())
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

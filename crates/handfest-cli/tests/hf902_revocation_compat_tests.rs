//! HF-902 cross-revision driver: the public signed revocation of HF-107, written and read back.
//!
//! This file uses only functions that also exist at `f49a673`, before HF-107, so the same source
//! runs there. It signs nothing: the one record comes from the public fixture.
//!
//! `HF902_WRITE_DB` names a database to create and `HF902_READ_DB` one to read. With neither set,
//! the test writes and reads a database of its own. `HF902_FIXTURE` names the fixture on a tree
//! that does not have it.

use std::fs;
use std::path::{Path, PathBuf};

use handfest_anchors::{
    format_actor_kind, format_assurance, revocation_signing_payload, verify_revocation_ed25519,
    SignedRevocation,
};
use handfest_core::revocation::{render_canonical_revocation, VerifiedRevocation};
use handfest_core::{ActorKind, AssuranceLevel};
use handfest_ledger::{LedgerError, SqliteLedger, StoredRevocation};
use sha2::{Digest, Sha256};

const REVOCATION_ID: &str =
    "sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7";
const ENTRY_HASH: &str = "c86b5d08377fef7ae391e80344c8cfbbe8c164872e58aeddab71b3753a8c3cb0";
const SIGNING_INPUT_BYTES: usize = 455;
const SIGNING_INPUT_SHA256: &str =
    "3a9d4e47f9b8cee3cfb8943a1de2ab20274834cf73ddf90fdbf82af15fb5d85f";
const SIGNER_KEY: &str = "ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc";

/// The public record, read when the test runs so that a tree without the fixture can be given one.
fn fixture() -> SignedRevocation {
    let path = std::env::var_os("HF902_FIXTURE").map_or_else(
        || {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../handfest-anchors/tests/fixtures/hf107-v1-revocation.json")
        },
        PathBuf::from,
    );
    let signed: SignedRevocation = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(signed.anchor_id, "hf107-anchor-\u{e9}\u{1f332}");
    assert_eq!(signed.assurance, "local_key");
    assert_eq!(signed.actor_kind, "human");
    assert_eq!(signed.signer_key, SIGNER_KEY);
    assert_eq!(
        (signed.valid_from, signed.valid_until),
        (1_795_543_200, 1_795_568_400)
    );
    assert_signing_input(&signed);
    signed
}

/// The signing input covers every field but the signature text, which the entry hash covers.
fn assert_signing_input(signed: &SignedRevocation) {
    let input = revocation_signing_payload(signed);
    assert_eq!(input.len(), SIGNING_INPUT_BYTES);
    assert_eq!(hex::encode(Sha256::digest(&input)), SIGNING_INPUT_SHA256);
}

fn verified(signed: &SignedRevocation) -> VerifiedRevocation {
    verify_revocation_ed25519(signed).unwrap()
}

/// The envelope a stored record stands for, with its labels written by the product.
fn envelope(record: &StoredRevocation) -> SignedRevocation {
    let proof = &record.verified.proof;
    SignedRevocation {
        canonical_words: render_canonical_revocation(&record.verified.ast),
        anchor_id: proof.anchor_id.clone(),
        assurance: format_assurance(proof.assurance).to_string(),
        actor_kind: format_actor_kind(proof.actor_kind).to_string(),
        signer_key: proof.signer_key.to_string(),
        valid_from: proof.valid_from,
        valid_until: proof.valid_until,
        signature_hex: record.signature_hex.clone(),
    }
}

/// Requires the one stored row to carry every expected value and the chain to verify.
fn assert_row(ledger: &SqliteLedger, signed: &SignedRevocation) {
    assert_eq!(ledger.verify_integrity().unwrap(), 0);
    let hashes = ledger.verified_chain_hashes().unwrap().revocation_hashes;
    let hashes: Vec<String> = hashes.iter().map(hex::encode).collect();
    assert_eq!(hashes, [ENTRY_HASH]);

    let records = ledger.list_stored_revocations().unwrap();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.revocation_id.to_string(), REVOCATION_ID);
    assert_eq!(record.verified.ast.revocation_id(), record.revocation_id);
    assert_eq!(record.verified.proof.actor_kind, ActorKind::Human);
    assert_eq!(record.verified.proof.assurance, AssuranceLevel::LocalKey);
    let by = record.verified.ast.by();
    assert_eq!(by.kind(), ActorKind::Human);
    assert_eq!(by.name(), "\u{c9}lodie\u{1f332}");
    assert_eq!(by.key().to_string(), SIGNER_KEY);

    // All eight signed fields, the signing input they make, and the signature over it.
    let stored = envelope(record);
    assert_eq!(&stored, signed);
    assert_signing_input(&stored);
    assert_eq!(verified(&stored).ast, record.verified.ast);
}

fn write(path: &Path, signed: &SignedRevocation) {
    let mut ledger = SqliteLedger::open(path).unwrap();
    let id = ledger
        .record_revocation(&verified(signed), &signed.signature_hex)
        .unwrap();
    assert_eq!(id.to_string(), REVOCATION_ID);
}

fn read(path: &Path, signed: &SignedRevocation) {
    let bytes = fs::read(path).unwrap();
    let ledger = SqliteLedger::open_read_only(path).unwrap();
    assert_row(&ledger, signed);
    drop(ledger);
    let unchanged = || bytes == fs::read(path).unwrap();
    assert!(unchanged(), "a read changed the ledger");

    // Writes go to a copy: a duplicate and a conflict, neither of which adds a row.
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.sqlite");
    fs::copy(path, &copy).unwrap();
    let mut ledger = SqliteLedger::open_existing(&copy).unwrap();
    let id = ledger
        .record_revocation(&verified(signed), &signed.signature_hex)
        .unwrap();
    assert_eq!(id.to_string(), REVOCATION_ID);
    assert_row(&ledger, signed);
    match ledger.record_revocation(&verified(signed), &"ab".repeat(64)) {
        Err(LedgerError::Integrity(message)) => assert_eq!(
            message,
            format!(
                "revocation {REVOCATION_ID} already recorded with conflicting envelope metadata"
            )
        ),
        other => panic!("expected a conflict, got {other:?}"),
    }
    drop(ledger);
    assert_row(&SqliteLedger::open_existing(&copy).unwrap(), signed);
    assert!(unchanged(), "a write to the copy changed the ledger");
}

#[test]
fn hf902_public_record_round_trip() {
    let given = |name| std::env::var_os(name).map(PathBuf::from);
    let signed = fixture();
    match (given("HF902_WRITE_DB"), given("HF902_READ_DB")) {
        (Some(path), None) => {
            println!("HF902_ROLE record write {}", path.display());
            assert!(!path.exists(), "the database to write already exists");
            write(&path, &signed);
            read(&path, &signed);
        }
        (None, Some(path)) => {
            println!("HF902_ROLE record read {}", path.display());
            assert!(path.exists(), "the database to read is absent");
            read(&path, &signed);
        }
        (None, None) => {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("record.sqlite");
            println!("HF902_ROLE record write and read {}", path.display());
            write(&path, &signed);
            read(&path, &signed);
        }
        (Some(_), Some(_)) => panic!("set one of the write and read databases, not both"),
    }
}

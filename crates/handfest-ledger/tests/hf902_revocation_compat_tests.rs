//! HF-902 cross-revision driver: 20 stored actor-kind and assurance pairs.
//!
//! Signature texts are placeholders, so these rows are evidence of encoding alone. The pinned IDs
//! and entry hashes were captured on the prepared revision and never from a candidate.
//!
//! `HF902_PAIRS_WRITE_DB` names a database to create and `HF902_PAIRS_READ_DB` one to read. With
//! neither set, the test writes and reads a database of its own.

use std::fs;
use std::path::{Path, PathBuf};

use handfest_core::ast::{encode_lower_hex, KeyId};
use handfest_core::gate::{VerifiedAnchorProof, VerifiedRevocation};
use handfest_core::revocation::parse_canonical_revocation;
use handfest_core::{ActorKind, AssuranceLevel};
use handfest_ledger::SqliteLedger;
use rusqlite::{Connection, OpenFlags};

const KINDS: [(ActorKind, &str); 4] = [
    (ActorKind::Human, "human"),
    (ActorKind::Org, "org"),
    (ActorKind::Agent, "agent"),
    (ActorKind::Service, "service"),
];

const LEVELS: [(AssuranceLevel, &str); 5] = [
    (AssuranceLevel::LocalKey, "local_key"),
    (AssuranceLevel::CryptoWallet, "crypto_wallet"),
    (AssuranceLevel::Passkey, "passkey"),
    (AssuranceLevel::SubstantialEidas, "substantial_eidas"),
    (AssuranceLevel::QualifiedQes, "qualified_qes"),
];

/// Revocation ID and entry hash of each pair, in the order of `pairs`.
const PINS: [(&str, &str); 20] = [
    (
        "sha256:acaf69b6b2de610cbd894cefdaa2a2ebc43f7d5f84006f2f7aa9d4e02987c3e0",
        "sha256:157ffd756f0877c968776c6e337feef674963a4695234f4f1ddce1841359db4a",
    ),
    (
        "sha256:309269537b13c017559dbedea4c1a92f45af0c064ef05126ca5f322a705bad0a",
        "sha256:7c47408769239a5b768d5420b24b723f7963c607988218e289bfd7f0e97020ff",
    ),
    (
        "sha256:bc4dae598689e54c5c674f6720a32e54248719e0c8e9ba50021a691196525a8f",
        "sha256:dca0b85509cb50981b58af424c542adc264ce24e42fd512751d972c39c48511a",
    ),
    (
        "sha256:f67d2c11299cbee288aee75ccf42446672ad1a42134948173d36841a75c4d9ff",
        "sha256:2f0cc2a86f43179c58f1223e7956198cb5e47415d77f5e28d929e9f948f4a99b",
    ),
    (
        "sha256:4d03173fa14c075d77628af0a9ce74d3eefd56818b3e7660d69736a161dbab65",
        "sha256:03c87682d90e1ddae21878702b103626ce3d704b0b0a842802e6ff4cda7dfc60",
    ),
    (
        "sha256:dcb26cf2043987a6b24007944682032f342acf88641e5fabef99d81184488d21",
        "sha256:7930cecf588c457f4076d0eaa067c7a56fda38a7a9df94de09017a3d78c44017",
    ),
    (
        "sha256:cd164d9ad35b8520f2318b9b5646ccccc856033d05bfafeb77e7b754152a5cec",
        "sha256:fb9761b346bfd1354a22a3ecc5274216375e5a883e87f0ce0a9a8ecc8d22d775",
    ),
    (
        "sha256:9105bc50bb480aaa11851435246ee655ccba6d4a148268c8a64e925c8e3344da",
        "sha256:fde8180cf1de17a300166720bf57cb3cdd19e2afceb621ee6abecfb9fba37d59",
    ),
    (
        "sha256:a3e102e25ede5685f4ca6456926e5911c48d3f78e472b306896bd3318348182d",
        "sha256:7e0185035b966166171c138b8736355095e396dc1cb6472fa2f85b8ed3f6408b",
    ),
    (
        "sha256:9b4b84f5dc5997ff880983fdcc59613d7c9b61073b18df445fb1b21aa768fc01",
        "sha256:4ecd823eac524158c92a627e569138cc9fa6185ce55ffe8f9ee65c54a8d036ea",
    ),
    (
        "sha256:182c153cddc34fdaef9c8077a7cbbfc7ef13a554d5fb9db6cc8984621cd29290",
        "sha256:4364a5b973455d4e9714a0e6b11e8ae5586a74adaff749714c9b9e07f28661c7",
    ),
    (
        "sha256:8fbe40c6e67428996ec62996352d5c4c540bfe395e6c473056621d2e5001ab46",
        "sha256:7d65048258cf6b645eaab679a4837b3d7a6ac7cb9453c05ccee0a70913d84748",
    ),
    (
        "sha256:596061e85e5c16fae86dbf752b5be57efdf71be8acebb8d8e13684dbdb91a0d8",
        "sha256:22761f2687c5bc7a3adcc33c16cf1fba94f768fade14049774cb310347b0e0a2",
    ),
    (
        "sha256:32db1c31adb45b1ade4d9e737b638eb6fb2c6496445fcdf40db8b27f3fd0aba6",
        "sha256:a42fa2d97cf808da0d066dad317a5bcf732be229968961428c3acaa9d2ff05fd",
    ),
    (
        "sha256:dc910fc597006cf7760b4c4bdcec4d57bd6bc0fa9dc82cc13973c0ea2ef5bc10",
        "sha256:db72953785e62f1155bb326826bf692dfdfa11ade9ee748680528b4179c98d0c",
    ),
    (
        "sha256:215e1c3a5640fc4b63c160d801bf1ce7793539e39eb926fe2202a5bcb17e523d",
        "sha256:8da77501094b5abee8278e0c3033afae1ce57437beee15e8a278f03604bfe28f",
    ),
    (
        "sha256:7f70732ef1c3b4e30989af2cf76a2cb2a2acd0aeaa04017b6ede5be5a66a329c",
        "sha256:90546ca3f7fa82bd438170f9fefb0e20f78fd8405b99a8ad20fa01a0e8aa8585",
    ),
    (
        "sha256:19e31ff86fae2ae2a8e5ea3fce63b2e08f4f199ced67be93b7c310d1e567be1a",
        "sha256:3905b7907a56878fa9a8d3223bba81fb586c488d14751b37b2b82735eb3aa8b6",
    ),
    (
        "sha256:cc89593a65894399ee444c2c5318d016a06b4fb18df5ce9b37da42f24f1dd977",
        "sha256:f073a06e89c132c76854e628fb81e51a85aa3292b17a8495d67c9bf569802d52",
    ),
    (
        "sha256:ca221b9e21066911221bb8e97aeb5d511879d44aa4b4a4a59a8b917d3d0181c7",
        "sha256:874c72be31970bf726af8b185a48e95d39ffd0cc9b2359944f6a2a9d58efeb9c",
    ),
];

struct Pair {
    kind: ActorKind,
    kind_text: &'static str,
    level: AssuranceLevel,
    level_text: &'static str,
    key: String,
    words: String,
    anchor_id: String,
    valid_from: i64,
    signature: String,
}

/// All 20 pairs, each with its own words, key, anchor, window and placeholder signature.
fn pairs() -> Vec<Pair> {
    let mut all = Vec::new();
    for (kind, kind_text) in KINDS {
        for (level, level_text) in LEVELS {
            let index = all.len();
            let key = format!("ed25519:{}", format!("{:02x}", index + 1).repeat(32));
            let target = format!("sha256:{}", format!("{:02x}", index + 0x41).repeat(32));
            all.push(Pair {
                kind,
                kind_text,
                level,
                level_text,
                words: format!(
                    "HANDFEST REVOKE v1\nBY {kind_text} \"Pair {index}\" (key: {key})\nTARGET mandate {target}\nEFFECTIVE 2026-11-26T12:00:00Z\nREASON \"hf902 {level_text}\"\n"
                ),
                key,
                anchor_id: format!("hf902-{index}"),
                valid_from: 1_795_600_000 + i64::try_from(index).unwrap(),
                signature: format!("{:02x}", index + 0xa0).repeat(64),
            });
        }
    }
    all
}

impl Pair {
    fn proof(&self) -> VerifiedAnchorProof {
        VerifiedAnchorProof {
            anchor_id: self.anchor_id.clone(),
            assurance: self.level,
            signer_key: KeyId::parse(&self.key).unwrap(),
            actor_kind: self.kind,
            valid_from: self.valid_from,
            valid_until: 1_795_700_000,
        }
    }
}

fn write(path: &Path) {
    let mut ledger = SqliteLedger::open(path).unwrap();
    for pair in pairs() {
        let ast = parse_canonical_revocation(&pair.words).unwrap();
        let verified = VerifiedRevocation::legacy(ast, pair.proof());
        ledger
            .record_revocation(&verified, &pair.signature)
            .unwrap();
    }
}

/// `actor_kind`, `assurance`, `canonical_words` and `signature_hex` of every row as stored.
fn stored_text(path: &Path) -> Vec<[String; 4]> {
    let sql = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    // The table's name in the layout of either revision; the columns are the same.
    let table: String = sql
        .query_row(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name IN ('revocations', 'revocation_log')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let mut query = sql
        .prepare(&format!(
            "SELECT actor_kind, assurance, canonical_words, signature_hex FROM {table} ORDER BY seq"
        ))
        .unwrap();
    let rows = query
        .query_map([], |row| {
            Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
        })
        .unwrap();
    rows.map(Result::unwrap).collect()
}

fn check(path: &Path) {
    let bytes = fs::read(path).unwrap();
    let ledger = SqliteLedger::open_read_only(path).unwrap();
    let records = ledger.list_stored_revocations().unwrap();
    let hashes = ledger.verified_chain_hashes().unwrap().revocation_hashes;
    let observed: Vec<(String, String)> = records
        .iter()
        .zip(&hashes)
        .map(|(record, hash)| {
            let id = record.revocation_id.to_string();
            (id, format!("sha256:{}", encode_lower_hex(hash)))
        })
        .collect();
    // All values are printed before the first comparison: the pins are captured from this output.
    for (index, (id, hash)) in observed.iter().enumerate() {
        println!("HF902_PAIR {index} {id} {hash}");
    }

    let text = stored_text(path);
    assert_eq!((records.len(), hashes.len(), text.len()), (20, 20, 20));
    for (index, pair) in pairs().into_iter().enumerate() {
        let record = &records[index];
        assert_eq!(
            text[index],
            [
                pair.kind_text,
                pair.level_text,
                pair.words.as_str(),
                pair.signature.as_str()
            ],
            "{index}"
        );
        assert_eq!(record.verified.proof, pair.proof(), "{index}");
        assert_eq!(record.verified.ast.by().kind(), pair.kind, "{index}");
        assert_eq!(record.signature_hex, pair.signature, "{index}");
        let (id, hash) = &observed[index];
        assert_eq!((id.as_str(), hash.as_str()), PINS[index], "{index}");
    }
    drop(ledger);
    assert!(
        bytes == fs::read(path).unwrap(),
        "a read changed the ledger"
    );
}

#[test]
fn hf902_pairs_round_trip() {
    let given = |name| std::env::var_os(name).map(PathBuf::from);
    match (given("HF902_PAIRS_WRITE_DB"), given("HF902_PAIRS_READ_DB")) {
        (Some(path), None) => {
            println!("HF902_ROLE pairs write {}", path.display());
            assert!(!path.exists(), "the database to write already exists");
            write(&path);
            check(&path);
        }
        (None, Some(path)) => {
            println!("HF902_ROLE pairs read {}", path.display());
            assert!(path.exists(), "the database to read is absent");
            check(&path);
        }
        (None, None) => {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("pairs.sqlite");
            println!("HF902_ROLE pairs write and read {}", path.display());
            write(&path);
            check(&path);
        }
        (Some(_), Some(_)) => panic!("set one of the write and read databases, not both"),
    }
}

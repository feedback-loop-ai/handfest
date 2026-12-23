//! HF-902: label and signature text in stored revocation rows, written and read by the ledger.
//!
//! Every expectation is a literal written by hand. Signature texts are placeholders: the ledger
//! checks their syntax alone.

use std::collections::BTreeMap;
use std::path::PathBuf;

use handfest_core::ast::{encode_lower_hex, ActorDecl, KeyId, MandateId};
use handfest_core::gate::{ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedRevocation};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel};
use handfest_ledger::{
    AnchoredLedger, CheckpointWitness, LedgerCheckpoint, LedgerError, ReceiptLedger, SqliteLedger,
    WitnessError, WitnessPolicy, WitnessProof,
};
use rusqlite::Connection;

#[path = "support/unverified_stand_in.rs"]
mod unverified_stand_in;
use unverified_stand_in::UnverifiedStandIn;

const ACTOR_KINDS: [(ActorKind, &str); 4] = [
    (ActorKind::Human, "human"),
    (ActorKind::Org, "org"),
    (ActorKind::Agent, "agent"),
    (ActorKind::Service, "service"),
];

const ASSURANCES: [(AssuranceLevel, &str); 5] = [
    (AssuranceLevel::LocalKey, "local_key"),
    (AssuranceLevel::CryptoWallet, "crypto_wallet"),
    (AssuranceLevel::Passkey, "passkey"),
    (AssuranceLevel::SubstantialEidas, "substantial_eidas"),
    (AssuranceLevel::QualifiedQes, "qualified_qes"),
];

const BAD_ACTOR_KINDS: [&str; 11] = [
    "",
    "Human",
    "HUMAN",
    " human",
    "human ",
    "human\0",
    "human\n",
    "hu-man",
    "huma",
    "hum\u{0430}n",
    "local_key",
];

const BAD_ASSURANCES: [&str; 11] = [
    "",
    "LOCAL_KEY",
    "Local_Key",
    " local_key",
    "local_key ",
    "local_key\0",
    "local_key\n",
    "local-key",
    "local_ke",
    "loc\u{0430}l_key",
    "human",
];

/// Empty, odd, uppercase, non-hex, surrounding whitespace, multibyte text and a NUL. The last four
/// rows would be accepted if the whitespace were trimmed or the NUL dropped.
const BAD_SIGNATURES: [&str; 16] = [
    "", "0", "000", "0A", "AB", "0g", "0G", " 0a0", "0a0 ", "0a0\n", "0\u{e9}0", "\u{e9}0", " 00 ",
    "  00", "00\n\n", "00\0",
];

const SIGNATURE_REFUSAL: &str =
    "invalid revocation signature_hex: expected non-empty even lowercase hex";
const SIGNER_REFUSAL: &str =
    "revocation seq 1: invalid signer_key: invalid key id: expected '<scheme>:<value>'";

/// A revocation of `target` built from typed values, so that its words carry the product's own
/// spelling of the actor kind.
fn revocation(kind: ActorKind, assurance: AssuranceLevel, target: &str) -> VerifiedRevocation {
    let key = KeyId::new("ed25519", "a".repeat(64)).unwrap();
    let by = ActorDecl::new(kind, "Signer", key.clone(), BTreeMap::new()).unwrap();
    let target = RevocationTarget::Mandate(MandateId::sha256(target.as_bytes()));
    VerifiedRevocation::legacy(
        RevocationAst::new(by, target, 100, None).unwrap(),
        VerifiedAnchorProof {
            anchor_id: "hf902".to_string(),
            assurance,
            signer_key: key,
            actor_kind: kind,
            valid_from: 100,
            valid_until: 200,
        },
    )
}

fn integrity_message<T>(result: Result<T, LedgerError>) -> String {
    match result {
        Err(LedgerError::Integrity(message)) => message,
        Err(other) => panic!("expected an integrity refusal, got {other:?}"),
        Ok(_) => panic!("expected an integrity refusal, got a result"),
    }
}

/// A witness that no refused write may reach.
struct UnreachedWitness;

impl CheckpointWitness for UnreachedWitness {
    fn witness_kind(&self) -> &str {
        "unreached"
    }

    fn anchor(&self, _: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        panic!("a refused write was anchored")
    }

    fn verify(&self, _: &LedgerCheckpoint, _: &WitnessProof) -> Result<(), WitnessError> {
        panic!("a refused write has no proof to verify")
    }
}

/// An on-disk ledger and a second connection that reads and edits its stored text.
struct Rows {
    ledger: SqliteLedger<UnverifiedStandIn>,
    sql: Connection,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

impl Rows {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rows.sqlite");
        Self {
            ledger: SqliteLedger::open(&path)
                .unwrap()
                .with_revocation_authenticator(UnverifiedStandIn),
            sql: Connection::open(&path).unwrap(),
            path,
            _dir: dir,
        }
    }

    /// A ledger holding one `human` and `local_key` revocation.
    fn with_one_row() -> Self {
        let mut rows = Self::new();
        rows.record("first", &"ab".repeat(64)).unwrap();
        rows
    }

    fn record(&mut self, target: &str, signature: &str) -> Result<(), LedgerError> {
        let verified = revocation(ActorKind::Human, AssuranceLevel::LocalKey, target);
        self.ledger
            .record_revocation(&verified, signature)
            .map(|_| ())
    }

    fn text(&self, column: &str, seq: i64) -> String {
        let query = format!("SELECT {column} FROM revocation_log WHERE seq = ?1");
        self.sql.query_row(&query, [seq], |row| row.get(0)).unwrap()
    }

    fn set(&self, column: &str, value: &str) {
        let update = format!("UPDATE revocation_log SET {column} = ?1 WHERE seq = 1");
        assert_eq!(self.sql.execute(&update, [value]).unwrap(), 1);
    }

    /// Entry hash of every row, oldest first: the row count and the chain tip.
    fn chain(&self) -> Vec<String> {
        let mut query = self
            .sql
            .prepare("SELECT entry_hash FROM revocation_log ORDER BY seq")
            .unwrap();
        let hashes = query.query_map([], |row| row.get(0)).unwrap();
        hashes.map(Result::unwrap).collect()
    }

    /// Stores `edits` in the first row and returns the one refusal every reader gives. The row is
    /// left as set by those reads and restored afterwards.
    fn refusal(&mut self, edits: &[(&str, &str)]) -> String {
        let original: Vec<String> = edits.iter().map(|(name, _)| self.text(name, 1)).collect();
        for (column, value) in edits {
            self.set(column, value);
        }
        let message = integrity_message(self.ledger.list_stored_revocations());
        assert_eq!(integrity_message(self.ledger.load_revocations()), message);
        assert_eq!(integrity_message(self.ledger.verify_integrity()), message);
        assert_eq!(integrity_message(self.evaluate()), message);
        assert_eq!(self.receipts(), 0, "{edits:?}");
        for ((column, value), original) in edits.iter().zip(&original) {
            assert_eq!(self.text(column, 1), *value);
            self.set(column, original);
        }
        assert_eq!(self.ledger.list_stored_revocations().unwrap().len(), 1);
        message
    }

    fn receipts(&self) -> i64 {
        self.sql
            .query_row("SELECT COUNT(*) FROM receipts_v2", [], |row| row.get(0))
            .unwrap()
    }

    /// An evaluation, which reads the stored revocations before it decides anything.
    fn evaluate(&mut self) -> Result<(), LedgerError> {
        let request = ActionRequest {
            actor_key: KeyId::new("ed25519", "b".repeat(64)).unwrap(),
            action: "git.read".to_string(),
            resource_kind: "repo".to_string(),
            resource_id: "org/app".to_string(),
        };
        self.ledger
            .evaluate_and_record(&[], &request, &VerifiedFacts::new(), 150)
            .map(|_| ())
    }
}

#[test]
fn hf902_row_labels_written_and_read() {
    let mut rows = Rows::new();
    let mut expected = Vec::new();
    for (kind, kind_text) in ACTOR_KINDS {
        for (level, level_text) in ASSURANCES {
            let verified = revocation(kind, level, &format!("{kind_text} {level_text}"));
            rows.ledger.record_revocation(&verified, "00").unwrap();
            expected.push((kind, kind_text, level, level_text));
        }
    }
    let stored = rows.ledger.list_stored_revocations().unwrap();
    assert_eq!((stored.len(), expected.len()), (20, 20));
    for (seq, (record, (kind, kind_text, level, level_text))) in
        (1..).zip(stored.iter().zip(expected))
    {
        assert_eq!(rows.text("actor_kind", seq), kind_text);
        assert_eq!(rows.text("assurance", seq), level_text);
        assert_eq!(record.verified.proof.actor_kind, kind);
        assert_eq!(record.verified.proof.assurance, level);
    }
}

#[test]
fn hf902_rows_refuse_noncanonical_labels() {
    let mut rows = Rows::with_one_row();
    for raw in BAD_ACTOR_KINDS {
        assert_eq!(
            rows.refusal(&[("actor_kind", raw)]),
            format!("unknown revocation actor_kind '{raw}'")
        );
    }
    for raw in BAD_ASSURANCES {
        assert_eq!(
            rows.refusal(&[("assurance", raw)]),
            format!("unknown revocation assurance '{raw}'")
        );
    }
}

#[test]
fn hf902_row_writes_refuse_signature_text() {
    let mut rows = Rows::with_one_row();
    let before = rows.chain();
    assert_eq!(before.len(), 1);
    for raw in BAD_SIGNATURES {
        let message = integrity_message(rows.record("second", raw));
        assert_eq!(message, SIGNATURE_REFUSAL, "{raw:?}");
        assert_eq!(rows.chain(), before, "{raw:?}");
    }
    // The trait and the witness decorator, without and with a policy, refuse the same text. They
    // start from an empty ledger, because a policy asks for a checkpoint of any existing row.
    let empty = Rows::new();
    let second = revocation(ActorKind::Human, AssuranceLevel::LocalKey, "second");
    let open = || SqliteLedger::open(&empty.path).unwrap();
    let anchored = |policy| AnchoredLedger::new(open(), UnreachedWitness, policy).unwrap();
    let writers: [Box<dyn ReceiptLedger>; 3] = [
        Box::new(open()),
        Box::new(anchored(WitnessPolicy::Disabled)),
        Box::new(anchored(WitnessPolicy::SyncStrict)),
    ];
    for (index, mut writer) in writers.into_iter().enumerate() {
        for raw in BAD_SIGNATURES {
            let message = integrity_message(writer.record_revocation(&second, raw));
            assert_eq!(message, SIGNATURE_REFUSAL, "writer {index} {raw:?}");
            assert!(empty.chain().is_empty(), "writer {index} {raw:?}");
        }
    }
    // Two bytes are enough for the ledger, although no scheme's verifier accepts them.
    rows.record("second", "00").unwrap();
    assert_eq!(rows.chain().len(), 2);
    let stored = rows.ledger.list_stored_revocations().unwrap();
    assert_eq!(stored[1].signature_hex, "00");
    assert_eq!(rows.text("signature_hex", 2), "00");
}

#[test]
fn hf902_row_reloads_refuse_signature_text() {
    let mut rows = Rows::with_one_row();
    for raw in BAD_SIGNATURES {
        assert_eq!(
            rows.refusal(&[("signature_hex", raw)]),
            SIGNATURE_REFUSAL,
            "{raw:?}"
        );
    }
    // The same evaluation over the restored row does leave a receipt.
    rows.evaluate().unwrap();
    assert_eq!(rows.receipts(), 1);
}

/// Recording a stored revocation again compares the stored text as it stands: text that only
/// resembles the canonical spelling is a conflict, never the same record.
#[test]
fn hf902_repeated_write_refuses_noncanonical_stored_text() {
    let mut rows = Rows::with_one_row();
    let before = rows.chain();
    let signature = "ab".repeat(64);
    let id = rows.text("revocation_id", 1);
    let conflict = format!("revocation {id} already recorded with conflicting envelope metadata");
    let edits = [
        ("assurance", " local_key".to_string()),
        ("assurance", "local_key\n".to_string()),
        ("assurance", "LOCAL_KEY".to_string()),
        ("actor_kind", "human ".to_string()),
        ("actor_kind", "Human".to_string()),
        ("signature_hex", format!(" {signature}")),
        ("signature_hex", format!("{signature}\n")),
        ("signature_hex", signature.to_uppercase()),
    ];
    for (column, value) in edits {
        let original = rows.text(column, 1);
        rows.set(column, &value);
        let message = integrity_message(rows.record("first", &signature));
        assert_eq!(message, conflict, "{column} {value:?}");
        assert_eq!(rows.text(column, 1), value);
        assert_eq!(rows.chain(), before, "{column} {value:?}");
        rows.set(column, &original);
    }
    // The restored row is the same record again, and nothing is added.
    rows.record("first", &signature).unwrap();
    assert_eq!(rows.chain(), before);
}

/// Load order: assurance, actor kind, signer key, signature text, entry hash. Each pair holds two
/// faults and reports the first; the second fault alone reports its own refusal.
#[test]
fn hf902_row_check_order() {
    let mut rows = Rows::with_one_row();
    let assurance = ("assurance", "LOCAL_KEY");
    let actor_kind = ("actor_kind", "robot");
    let signer_key = ("signer_key", "bad");
    let signature = ("signature_hex", "0G");
    let assurance_refusal = "unknown revocation assurance 'LOCAL_KEY'";
    let actor_kind_refusal = "unknown revocation actor_kind 'robot'";

    assert_eq!(rows.refusal(&[assurance, actor_kind]), assurance_refusal);
    assert_eq!(rows.refusal(&[actor_kind]), actor_kind_refusal);
    assert_eq!(rows.refusal(&[actor_kind, signer_key]), actor_kind_refusal);
    assert_eq!(rows.refusal(&[signer_key]), SIGNER_REFUSAL);
    assert_eq!(rows.refusal(&[signer_key, signature]), SIGNER_REFUSAL);

    // Any edit leaves the entry hash stale, so malformed signature text is a second fault too.
    assert_eq!(rows.refusal(&[signature]), SIGNATURE_REFUSAL);
    // Well-formed other text leaves the stale hash alone. A twin ledger supplies the hash that
    // the edited row would need.
    let other = "cd".repeat(64);
    let mut twin = SqliteLedger::open_in_memory().unwrap();
    let verified = revocation(ActorKind::Human, AssuranceLevel::LocalKey, "first");
    twin.record_revocation(&verified, &other).unwrap();
    let computed = twin.verified_chain_hashes().unwrap().revocation_hashes[0];
    assert_eq!(
        rows.refusal(&[("signature_hex", &other)]),
        format!(
            "revocation seq 1: entry_hash mismatch (stored {}, computed sha256:{})",
            rows.text("entry_hash", 1),
            encode_lower_hex(&computed)
        )
    );
}

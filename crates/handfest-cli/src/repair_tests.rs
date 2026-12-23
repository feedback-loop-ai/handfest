//! The lines that `check` and `revoke` print for each outcome of a witnessed write.

use std::fs;
use std::path::{Path, PathBuf};

use handfest_core::ast::{Decimal, MandateId};
use handfest_core::revocation::RevocationId;
use handfest_ledger::{
    default_checkpoint_sidecar_path, CheckpointWitness, CommittedSum, HistoryState,
    LedgerCheckpoint, LedgerCoverage, LedgerError, LedgerFormat, LostRecord, RetainedCopyFault,
    SumCoverage, UnpublishedState, WitnessError, WitnessProof, WitnessRegistry,
};

use super::{revoke_failure_message, with_repair_command};
use crate::check::{check_failure_message, classify_existing_ledger_open_error};
use crate::transition::{coverage_json, execute_transition};
use crate::witness::classify_witness_audit_error;

const STATES: [UnpublishedState; 4] = [
    UnpublishedState::Committed,
    UnpublishedState::CommittedWithError,
    UnpublishedState::CommittedUnmarked,
    UnpublishedState::Unknown,
];
const COMMAND: &str = "handfest repair-checkpoint --ledger '/nowhere/ledger.sqlite'";

fn unpublished(state: UnpublishedState) -> LedgerError {
    LedgerError::CheckpointUnpublished {
        state,
        log: PathBuf::from("/nowhere/ledger.sqlite.checkpoints.jsonl"),
    }
}

/// The rendered line, which must be one line that ends in the repair command.
#[track_caller]
fn one_line(line: String) -> String {
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(line.ends_with(&format!("; run: {COMMAND}")), "{line}");
    line
}

#[test]
fn revoke_says_when_a_new_revoke_is_needed() {
    let ledger = Path::new("/nowhere/ledger.sqlite");
    let id = RevocationId::sha256(b"revocation");
    for state in STATES {
        let error = unpublished(state);
        let line = one_line(revoke_failure_message(ledger, id, 1_764_000_000, &error));
        assert!(line.contains(&id.to_string()), "{line}");
        let not_needed = line.contains("it needs no new revoke unless");
        let again = line.contains("revoke it again");
        let expected = match state {
            UnpublishedState::Committed => (true, false),
            UnpublishedState::CommittedWithError => (false, false),
            UnpublishedState::CommittedUnmarked | UnpublishedState::Unknown => (false, true),
        };
        assert_eq!((not_needed, again), expected, "{line}");
        let confirmed = line.contains("is stored and applies from");
        assert_eq!(confirmed, state == UnpublishedState::Committed, "{line}");
    }
}

#[test]
fn check_says_whether_the_decision_is_recorded() {
    let ledger = Path::new("/nowhere/ledger.sqlite");
    let lines = STATES.map(|state| one_line(check_failure_message(ledger, &unpublished(state))));
    for (at, line) in lines.iter().enumerate() {
        assert!(!lines[..at].contains(line), "{line}");
        assert!(!line.contains("revoke"), "{line}");
    }
    assert!(lines[3].contains("may or may not"), "{}", lines[3]);
}

#[test]
fn repair_refusal_replaces_the_library_text() {
    let ledger = Path::new("/nowhere/ledger.sqlite");
    let error = LedgerError::RepairRequired {
        log: PathBuf::from("/nowhere/ledger.sqlite.checkpoints.jsonl"),
    };
    let id = RevocationId::sha256(b"revocation");
    let line = one_line(revoke_failure_message(ledger, id, 0, &error));
    assert!(line.starts_with("ledger '/nowhere/ledger.sqlite' has an unpublished checkpoint"));
    assert_eq!(line, check_failure_message(ledger, &error));
}

#[test]
fn repair_command_quotes_the_ledger_path() {
    let line = with_repair_command("refused", Path::new("/nowhere/it's\nhere"));
    assert_eq!(line.lines().count(), 1, "{line}");
}

#[test]
fn a_lost_record_is_named_without_a_failure_prefix() {
    let ledger = Path::new("/nowhere/a\nfolder/ledger.sqlite");
    let error = LedgerError::PublishedRecordLost {
        records: vec![LostRecord {
            path: PathBuf::from("/nowhere/a\nfolder/ledger.sqlite.checkpoints.jsonl.published-0"),
            suffix: "0".into(),
            fault: RetainedCopyFault::NotInLog,
        }],
    };
    let id = RevocationId::sha256(b"revocation");
    let line = check_failure_message(ledger, &error);
    assert_eq!(revoke_failure_message(ledger, id, 0, &error), line);
    assert!(line.starts_with("checkpoint copy "), "{line}");
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(line.contains("\"Lost saved checkpoint record\" in docs/reference/cli.md"));
}

/// Accepts the proofs of the mock logs beside the v1 fixtures.
struct MockWitness;

impl CheckpointWitness for MockWitness {
    fn witness_kind(&self) -> &'static str {
        "mock"
    }

    fn anchor(&self, _: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        panic!("the transition anchors nothing");
    }

    fn verify(&self, _: &LedgerCheckpoint, _: &WitnessProof) -> Result<(), WitnessError> {
        Ok(())
    }
}

/// The copy of a record that covers a revocation needs a name that a long ledger name leaves no
/// room for.
#[test]
fn transition_needs_room_for_the_name_of_a_copy() {
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../handfest-ledger/tests/fixtures/hf110");
    let mut registry = WitnessRegistry::new();
    registry.register(MockWitness).unwrap();
    for (length, code) in [(162, None), (163, Some("checkpoint_name_unavailable"))] {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("l".repeat(length));
        let log = default_checkpoint_sidecar_path(&ledger);
        for (name, target) in [
            ("v1_revoked.sqlite", &ledger),
            ("v1_revoked.sqlite.checkpoints.jsonl", &log),
        ] {
            fs::copy(fixtures.join(name), target).unwrap();
        }
        let before = [&ledger, &log].map(|path| fs::read(path).unwrap());
        let failed = execute_transition(&ledger, &registry).err();
        assert_eq!(failed.as_ref().map(|failure| failure.code), code);
        if code.is_some() {
            assert_eq!([&ledger, &log].map(|path| fs::read(path).unwrap()), before);
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        }
    }
}

#[test]
fn ledger_refusals_have_their_report_codes() {
    let path = PathBuf::from("/nowhere/ledger.sqlite");
    let pre_revocation = LedgerError::PreRevocation(path.clone());
    let code = classify_existing_ledger_open_error(&pre_revocation);
    assert_eq!(code, "pre_revocation_ledger");
    let staged = LedgerError::RepairRequired { log: path };
    let code = classify_witness_audit_error(&staged);
    assert_eq!(code, "unpublished_checkpoint");
}

#[test]
fn an_amount_that_no_decimal_holds_is_reported_as_such() {
    let largest = format!("{}.0", i128::MAX);
    let amount = |raw| Decimal::parse(raw).unwrap();
    let coverage = LedgerCoverage {
        format: LedgerFormat::V2,
        history: HistoryState::Partial,
        boundary: None,
        calls: Vec::new(),
        sums: vec![SumCoverage {
            mandate_id: MandateId::sha256(b"mandate"),
            unit: "USD".to_string(),
            field: "resource.amount".to_string(),
            history: HistoryState::Partial,
            carried: Some(amount("0.1")),
            committed: CommittedSum::NotRepresentable,
            stored: amount(&largest),
        }],
    };
    let report = coverage_json(&coverage);
    let sum = &report["sums"][0];
    assert!(sum["committed"].is_null());
    assert_eq!(sum["committed_status"], "not_representable");
    assert_eq!(sum["stored"], largest);
}

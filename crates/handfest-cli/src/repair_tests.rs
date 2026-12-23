//! The lines that `check` and `revoke` print for each outcome of a witnessed write.

use std::path::{Path, PathBuf};

use handfest_core::revocation::RevocationId;
use handfest_ledger::{LedgerError, UnpublishedState};

use super::{revoke_failure_message, with_repair_command};
use crate::check::check_failure_message;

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

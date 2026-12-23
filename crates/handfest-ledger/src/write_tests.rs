//! Failures and process deaths between the first read of a witnessed write and the end of its
//! publication, injected at each step.

use std::fs;

use handfest_core::ast::MandateId;

use crate::log_files::faults::{self, Step};
use crate::repair::{RepairRefusal, RepairStatus};
use crate::test_common::{
    fault_child_environment, passed_in_own_process, permit, published_copies, request, revocation,
    revoke, rows, rule_for_owner, run_fault_child, Site, UnverifiedStandIn, MIDDLE, NOW, ROOT,
};
use crate::{
    LedgerError, ReceiptLedger, SqliteLedger, UnpublishedState, WitnessError, WitnessPolicy,
};

/// The operating system's "permission denied".
const EACCES: i32 = 13;

const STEPS_BEFORE_COMMIT: [Step; 8] = [
    Step::RevocationsRead,
    Step::EntryInserted,
    Step::CountersApplied,
    Step::SetMode,
    Step::StageWrite,
    Step::StageSync,
    Step::StageDirectorySync,
    Step::Commit,
];

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Permit,
    /// A permit of the grant chain that a trust policy admits.
    PolicyPermit,
    Revocation,
}

impl Kind {
    fn run(self, site: &Site) -> Result<(), LedgerError> {
        self.with_faults(site, &[])
    }

    fn with_faults(self, site: &Site, steps: &[Step]) -> Result<(), LedgerError> {
        let mut writer = site.strict();
        faults::fail_at(steps);
        let result = match self {
            Self::Permit => permit(&mut writer, 10).map(|_| ()),
            Self::PolicyPermit => rule_for_owner(&mut writer, 10, ROOT).map(|_| ()),
            Self::Revocation => revoke(&mut writer, "write-tests").map(|_| ()),
        };
        faults::clear();
        result
    }
}

fn new_site(existing_log: bool) -> Site {
    if existing_log {
        return Site::with_permit();
    }
    let site = Site::new();
    drop(site.plain());
    site
}

fn each_case(mut check: impl FnMut(&Site, Kind)) {
    for existing_log in [false, true] {
        for kind in [Kind::Permit, Kind::PolicyPermit, Kind::Revocation] {
            check(&new_site(existing_log), kind);
        }
    }
}

fn injected(step: Step) -> String {
    format!("injected at {step:?}")
}

#[track_caller]
fn assert_storage(result: Result<(), LedgerError>, text: &str) {
    match result {
        Err(LedgerError::Storage(message)) => assert!(message.contains(text), "{message}"),
        other => panic!("expected a storage error, got {other:?}"),
    }
}

#[track_caller]
fn assert_unpublished(result: Result<(), LedgerError>, site: &Site, expected: UnpublishedState) {
    match result {
        Err(LedgerError::CheckpointUnpublished { state, log }) => {
            assert_eq!((state, &log), (expected, &site.log));
        }
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}

/// Every kind of witnessed write is refused, with every file and row as before.
#[track_caller]
fn assert_writes_refused(site: &Site) {
    let before = site.state();
    let mut writer = site.strict();
    let denial = writer.record_denial(vec![], &request(), NOW, "denied".into());
    for result in [
        permit(&mut writer, 50).map(|_| ()),
        rule_for_owner(&mut writer, 51, ROOT).map(|_| ()),
        rule_for_owner(&mut writer, 52, MIDDLE).map(|_| ()),
        revoke(&mut writer, "refused").map(|_| ()),
        denial.map(|_| ()),
    ] {
        assert!(
            matches!(result, Err(LedgerError::RepairRequired { ref log }) if *log == site.log),
            "{result:?}"
        );
    }
    drop(writer);
    assert_eq!(site.state(), before);
}

/// Nothing is staged and the next write adds exactly one record.
#[track_caller]
fn assert_resumes(site: &Site) {
    let staged = site.staged();
    assert!(!staged.pending.exists() && !staged.committed.exists());
    let records = site.log_lines().len();
    permit(&mut site.strict(), 90).unwrap();
    assert_eq!(site.log_lines().len(), records + 1);
    site.audit().unwrap();
}

/// Runs in a child process, which dies at the step that its environment names.
#[test]
fn fault_child() {
    let Some((directory, step, kind)) = fault_child_environment() else {
        return;
    };
    let site = Site {
        ledger: directory.join("ledger.sqlite"),
        log: directory.join("ledger.sqlite.checkpoints.jsonl"),
        ..Site::new()
    };
    let mut writer = site.strict();
    let steps = [
        Step::Commit,
        Step::MarkRename,
        Step::Append,
        Step::LogSync,
        Step::RetainRename,
        Step::Remove,
    ];
    let step = steps.into_iter().find(|at| format!("{at:?}") == step);
    faults::abort_at(step.expect("a known step"));
    let result = match kind.as_str() {
        "Permit" => permit(&mut writer, 10).map(|_| ()),
        "PolicyPermit" => rule_for_owner(&mut writer, 10, ROOT).map(|_| ()),
        _ => revoke(&mut writer, "write-tests").map(|_| ()),
    };
    panic!("the child outlived its step: {result:?}");
}

fn kill_at(site: &Site, step: Step, kind: Kind) {
    let child = "write::tests::fault_child";
    let (step, kind) = (format!("{step:?}"), format!("{kind:?}"));
    run_fault_child(child, site.dir.path(), &step, &kind);
}

#[test]
fn failure_before_commit_leaves_the_prior_state() {
    if passed_in_own_process(
        module_path!(),
        "failure_before_commit_leaves_the_prior_state",
    ) {
        return;
    }
    for step in STEPS_BEFORE_COMMIT {
        each_case(|site, kind| {
            let permits_only = matches!(step, Step::RevocationsRead | Step::CountersApplied);
            // Without a log there is no mode to take over.
            let has_step = (kind != Kind::Revocation || !permits_only)
                && (site.log.exists() || step != Step::SetMode);
            if !has_step {
                return;
            }
            let before = site.state();
            assert_storage(kind.with_faults(site, &[step]), &injected(step));
            assert_eq!(site.state(), before, "{step:?} {kind:?}");
            assert_resumes(site);
        });
    }
    each_case(|site, kind| {
        let before = site.state();
        site.witness.refuse.set(true);
        let refused = kind.run(site);
        assert!(
            matches!(refused, Err(LedgerError::Witness(WitnessError::Backend(_)))),
            "{refused:?}"
        );
        assert_eq!(site.state(), before);
    });
}

#[test]
fn abort_after_staging_needs_explicit_set_aside() {
    if passed_in_own_process(
        module_path!(),
        "abort_after_staging_needs_explicit_set_aside",
    ) {
        return;
    }
    each_case(|site, kind| {
        let before = (rows(&site.ledger), site.log_lines());
        kill_at(site, Step::Commit, kind);
        assert_eq!((rows(&site.ledger), site.log_lines()), before);
        assert_unconfirmed_needs_option(site, &mut site.strict());
    });
    // A permit whose record would be the first to cover a revocation that the ledger holds.
    let site = Site::with_permit();
    let policy = WitnessPolicy::BatchEvery {
        every_n_receipts: 1,
        sync_revocations: false,
    };
    revoke(&mut site.writer(policy), "held by the ledger").unwrap();
    let mut writer = site.writer(policy);
    faults::fail_at(&[Step::Commit, Step::Remove]);
    let result = permit(&mut writer, 10).map(|_| ());
    faults::clear();
    drop(writer);
    assert_storage(result, &injected(Step::Commit));
    assert_unconfirmed_needs_option(&site, &mut site.writer(policy));
}

#[track_caller]
fn assert_unconfirmed_needs_option(site: &Site, writer: &mut crate::test_common::Writer) {
    let staged = fs::read(site.staged().pending).unwrap();
    let log = site.log_lines();
    let hashes = writer.verified_chain_hashes().unwrap();
    let tip = hashes.receipt_hashes.last().copied().map(MandateId);
    assert_writes_refused(site);
    assert!(matches!(
        site.refusal(false),
        RepairRefusal::UnconfirmedRecordNotInLedger(path) if path == site.ledger
    ));
    let outcome = site.repair(true).unwrap();
    assert_eq!(outcome.status, RepairStatus::SetAside);
    let kept = outcome.retained_file.unwrap();
    assert!(kept.to_string_lossy().contains(".set-aside-"), "{kept:?}");
    assert_eq!(fs::read(kept).unwrap(), staged);
    assert_eq!(site.log_lines(), log);
    let (_, next) = permit(writer, 20).unwrap();
    assert_eq!(next.prev_receipt_hash(), tip);
}

#[test]
fn abort_after_commit_before_mark() {
    if passed_in_own_process(module_path!(), "abort_after_commit_before_mark") {
        return;
    }
    assert_repair_publishes_after(Step::MarkRename, false);
}

#[test]
fn abort_after_mark_before_append() {
    if passed_in_own_process(module_path!(), "abort_after_mark_before_append") {
        return;
    }
    assert_repair_publishes_after(Step::Append, true);
}

#[track_caller]
fn assert_repair_publishes_after(step: Step, marked: bool) {
    each_case(|site, kind| {
        let before = (rows(&site.ledger).len(), site.log_lines());
        kill_at(site, step, kind);
        assert!(rows(&site.ledger).len() > before.0);
        assert_eq!(site.log_lines(), before.1);
        assert_eq!(site.staged().committed.exists(), marked);
        assert_writes_refused(site);
        assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
        assert_eq!(site.log_lines().len(), before.1.len() + 1);
        assert_resumes(site);
    });
}

#[test]
fn abort_during_append_is_completed_by_repair() {
    if passed_in_own_process(module_path!(), "abort_during_append_is_completed_by_repair") {
        return;
    }
    each_case(|site, kind| {
        let before = site.log_lines().concat().len();
        kill_at(site, Step::LogSync, kind);
        let whole = fs::read(&site.log).unwrap();
        // A kill inside the append leaves a part of the line.
        let part = before + (whole.len() - before) / 2;
        fs::write(&site.log, &whole[..part]).unwrap();
        assert_writes_refused(site);
        assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
        assert_eq!(fs::read(&site.log).unwrap(), whole);
        assert_resumes(site);
    });
}

#[test]
fn abort_before_staged_removal_publishes_once() {
    if passed_in_own_process(module_path!(), "abort_before_staged_removal_publishes_once") {
        return;
    }
    for (kind, step) in [
        (Kind::Permit, Step::Remove),
        (Kind::Revocation, Step::RetainRename),
    ] {
        for existing_log in [false, true] {
            let site = new_site(existing_log);
            let before = site.log_lines().len();
            kill_at(&site, step, kind);
            let log = site.log_lines();
            assert_eq!(log.len(), before + 1);
            assert_writes_refused(&site);
            let outcome = site.repair(false).unwrap();
            assert_eq!(outcome.status, RepairStatus::AlreadyPublished);
            assert_eq!(site.log_lines(), log);
            assert_resumes(&site);
        }
    }
}

/// The charges and the entry of the write are in the ledger and one repair publishes its record.
#[track_caller]
fn assert_kept_and_repairable(site: &Site, before: usize, status: RepairStatus) {
    let recorded = rows(&site.ledger);
    assert!(recorded.len() > before || recorded.iter().any(|row| row.contains("Integer(2)")));
    assert_writes_refused(site);
    assert_eq!(site.repair(false).unwrap().status, status);
    assert_eq!(rows(&site.ledger), recorded);
    assert_resumes(site);
}

#[test]
fn failed_publication_returns_checkpoint_unpublished() {
    if passed_in_own_process(
        module_path!(),
        "failed_publication_returns_checkpoint_unpublished",
    ) {
        return;
    }
    for step in [Step::Append, Step::LogSync, Step::LogDirectorySync] {
        each_case(|site, kind| {
            if step == Step::LogDirectorySync && site.log.exists() {
                return;
            }
            let before = rows(&site.ledger).len();
            let result = kind.with_faults(site, &[step]);
            assert_unpublished(result, site, UnpublishedState::Committed);
            assert!(site.staged().committed.exists());
            let status = if step == Step::Append {
                RepairStatus::Published
            } else {
                RepairStatus::AlreadyPublished
            };
            assert_kept_and_repairable(site, before, status);
        });
    }
}

#[test]
fn failed_mark_and_append_returns_unmarked() {
    if passed_in_own_process(module_path!(), "failed_mark_and_append_returns_unmarked") {
        return;
    }
    for (mark, renamed) in [(Step::MarkRename, false), (Step::MarkDirectorySync, true)] {
        each_case(|site, kind| {
            let before = rows(&site.ledger).len();
            let result = kind.with_faults(site, &[mark, Step::Append]);
            assert_unpublished(result, site, UnpublishedState::CommittedUnmarked);
            assert_eq!(site.staged().committed.exists(), renamed);
            assert_kept_and_repairable(site, before, RepairStatus::Published);
        });
    }
}

#[test]
fn failed_mark_and_retention_is_not_plain_success() {
    if passed_in_own_process(
        module_path!(),
        "failed_mark_and_retention_is_not_plain_success",
    ) {
        return;
    }
    for (retention, staged) in [
        (Step::RetainRename, true),
        (Step::RetainDirectorySync, false),
    ] {
        let site = Site::with_permit();
        let result = Kind::Revocation.with_faults(&site, &[Step::MarkRename, retention]);
        assert_unpublished(result, &site, UnpublishedState::CommittedUnmarked);
        assert_eq!(site.log_lines().len(), 2);
        assert_eq!(site.staged().pending.exists(), staged);
        if staged {
            assert_writes_refused(&site);
            let status = site.repair(false).unwrap().status;
            assert_eq!(status, RepairStatus::AlreadyPublished);
        }
        assert_resumes(&site);
    }
    // A permit that covers no new revocation keeps its success without a mark.
    let site = Site::with_permit();
    Kind::Permit
        .with_faults(&site, &[Step::MarkRename, Step::Remove])
        .unwrap();
    assert_writes_refused(&site);
}

#[test]
fn first_covering_record_is_retained() {
    if passed_in_own_process(module_path!(), "first_covering_record_is_retained") {
        return;
    }
    let site = Site::with_permit();
    assert!(published_copies(site.dir.path()).is_empty());
    revoke(&mut site.strict(), "first").unwrap();
    permit(&mut site.strict(), 1).unwrap();
    let copies = published_copies(site.dir.path());
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].1, site.log_lines()[1]);

    let batched = WitnessPolicy::BatchEvery {
        every_n_receipts: 2,
        sync_revocations: false,
    };
    let site = Site::new();
    let mut writer = site.writer(batched);
    for offset in 0..2 {
        permit(&mut writer, offset).unwrap();
    }
    assert!(published_copies(site.dir.path()).is_empty());
    revoke(&mut writer, "batched").unwrap();
    assert_eq!(
        site.log_lines().len(),
        1,
        "no record of the revocation alone"
    );
    for offset in 2..6 {
        permit(&mut writer, offset).unwrap();
    }
    let lines = site.log_lines();
    let copies = published_copies(site.dir.path());
    assert_eq!((lines.len(), copies.len()), (3, 1));
    assert_eq!(copies[0].1, lines[1]);
}

#[test]
fn commit_error_after_persist_keeps_record() {
    if passed_in_own_process(module_path!(), "commit_error_after_persist_keeps_record") {
        return;
    }
    each_case(|site, kind| {
        let before = rows(&site.ledger).len();
        let result = kind.with_faults(site, &[Step::CommitReport]);
        assert_unpublished(result, site, UnpublishedState::CommittedWithError);
        assert!(site.staged().committed.exists());
        assert_kept_and_repairable(site, before, RepairStatus::Published);
    });
}

#[test]
fn commit_error_without_persist_leaves_prior_state() {
    if passed_in_own_process(
        module_path!(),
        "commit_error_without_persist_leaves_prior_state",
    ) {
        return;
    }
    each_case(|site, kind| {
        let before = site.state();
        assert_storage(
            kind.with_faults(site, &[Step::Commit]),
            &injected(Step::Commit),
        );
        assert_eq!(site.state(), before, "{kind:?}");
        // The same write goes on at once, without a repair.
        let records = site.log_lines().len();
        kind.run(site).unwrap();
        assert_eq!(site.log_lines().len(), records + 1);
        assert_resumes(site);
    });
}

#[test]
fn commit_error_after_persist_is_reported_without_files() {
    if passed_in_own_process(
        module_path!(),
        "commit_error_after_persist_is_reported_without_files",
    ) {
        return;
    }
    let mut writer = crate::AnchoredLedger::new(
        SqliteLedger::open_in_memory().unwrap(),
        crate::test_common::MockWitness::default(),
        WitnessPolicy::SyncStrict,
    )
    .unwrap();
    permit(&mut writer, 0).unwrap();
    faults::fail_at(&[Step::CommitReport]);
    let result = permit(&mut writer, 1);
    faults::clear();
    assert!(
        matches!(
            result,
            Err(LedgerError::CheckpointUnpublished {
                state: UnpublishedState::CommittedWithError,
                ref log,
            }) if log.as_os_str() == ":memory:"
        ),
        "{result:?}"
    );
    // The record lives in memory, so it is kept and nothing needs a repair.
    assert_eq!(writer.checkpoint_count().unwrap(), 2);
    permit(&mut writer, 2).unwrap();
    assert_eq!(writer.verify_witness_checkpoints().unwrap(), 3);
}

#[test]
fn commit_error_unreadable_keeps_record() {
    if passed_in_own_process(module_path!(), "commit_error_unreadable_keeps_record") {
        return;
    }
    each_case(|site, kind| {
        let result = kind.with_faults(site, &[Step::CommitReport, Step::ReadBack]);
        assert_unpublished(result, site, UnpublishedState::Unknown);
        assert!(site.staged().pending.exists());
        assert_writes_refused(site);
        assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
        assert_resumes(site);
    });
}

#[test]
fn failed_cleanup_leaves_the_staged_file_for_repair() {
    if passed_in_own_process(
        module_path!(),
        "failed_cleanup_leaves_the_staged_file_for_repair",
    ) {
        return;
    }
    for step in [Step::StageSync, Step::Commit] {
        each_case(|site, kind| {
            let before = (rows(&site.ledger), site.log_lines());
            let result = kind.with_faults(site, &[step, Step::Remove]);
            assert_storage(result, &injected(step));
            assert_eq!((rows(&site.ledger), site.log_lines()), before);
            assert_unconfirmed_needs_option(site, &mut site.strict());
        });
    }
}

#[test]
fn failed_removal_after_publication_keeps_the_success() {
    if passed_in_own_process(
        module_path!(),
        "failed_removal_after_publication_keeps_the_success",
    ) {
        return;
    }
    let site = Site::with_permit();
    Kind::Permit.with_faults(&site, &[Step::Remove]).unwrap();
    assert_eq!(site.log_lines().len(), 2);
    assert_writes_refused(&site);
    let status = site.repair(false).unwrap().status;
    assert_eq!(status, RepairStatus::AlreadyPublished);
    assert_resumes(&site);
}

#[test]
fn failed_lock_release_closes_the_handle() {
    if passed_in_own_process(module_path!(), "failed_lock_release_closes_the_handle") {
        return;
    }
    let site = Site::with_permit();
    let mut writer = site.strict();
    faults::fail_at(&[Step::Release]);
    permit(&mut writer, 1).unwrap();
    faults::clear();
    let closed = permit(&mut writer, 2);
    assert!(
        matches!(
            closed,
            Err(LedgerError::Storage(ref text))
                if text == "ledger handle is closed; open the ledger again"
        ),
        "{closed:?}"
    );
    // The first handle still exists. Its lock must not.
    permit(&mut site.strict(), 3).unwrap();
    assert_eq!(site.log_lines().len(), 3);
}

#[test]
fn unwritable_log_refuses_before_commit() {
    if passed_in_own_process(module_path!(), "unwritable_log_refuses_before_commit") {
        return;
    }
    let site = Site::with_permit();
    let log = fs::read(&site.log).unwrap();
    let mut mode = fs::metadata(&site.log).unwrap().permissions();
    mode.set_readonly(true);
    fs::set_permissions(&site.log, mode).unwrap();
    assert!(
        fs::OpenOptions::new().append(true).open(&site.log).is_err(),
        "run this as a user that the mode binds"
    );
    for kind in [Kind::Permit, Kind::Revocation] {
        let before = site.state();
        let refused = kind.run(&site);
        let expected = format!(
            "failed to open for append checkpoint sidecar '{}': {}",
            site.log.display(),
            std::io::Error::from_raw_os_error(EACCES)
        );
        assert!(
            matches!(refused, Err(LedgerError::Storage(ref text)) if *text == expected),
            "{refused:?}"
        );
        assert_eq!(site.state(), before);
    }
    assert_eq!(fs::read(&site.log).unwrap(), log);
}

#[test]
fn reader_never_observes_commit_without_record() {
    if passed_in_own_process(
        module_path!(),
        "reader_never_observes_commit_without_record",
    ) {
        return;
    }
    let site = Site::with_permit();
    let mut writer = site.plain();
    let (ledger, log) = (site.ledger.clone(), site.log.clone());
    let observe = move || {
        let count = SqliteLedger::open_read_only(&ledger)
            .and_then(|reader| reader.verified_chain_hashes())
            .map(|hashes| hashes.receipt_hashes.len());
        (count, fs::read_to_string(&log).unwrap().lines().count())
    };
    let chain = crate::test_common::chain(["LIMIT 1000 calls\n"; 2]);
    let request = request();
    let facts = handfest_core::gate::VerifiedFacts::new();
    let revocations = handfest_core::gate::RevocationSnapshot::new();
    let eval = crate::AtomicEvalRequest {
        chain: &chain,
        request: &request,
        facts: &facts,
        extra_revocations: &revocations,
        now: NOW + 1,
    };
    let mut reader = None;
    writer
        .evaluate_and_record_atomic(
            eval,
            |_| Ok(()),
            |(), _, _, _, _| Ok(Some(())),
            |(), outcome| {
                assert_eq!(outcome, crate::CommitOutcome::Committed);
                let started = std::thread::spawn(observe);
                std::thread::sleep(std::time::Duration::from_millis(200));
                assert!(!started.is_finished(), "the reader must wait");
                // Stands for the publication, which runs under the same lock.
                let line = fs::read(&site.log).unwrap();
                fs::write(&site.log, [&line[..], &line[..]].concat()).unwrap();
                reader = Some(started);
                Ok(())
            },
        )
        .unwrap();
    let (count, lines) = reader.unwrap().join().unwrap();
    assert_eq!((count.unwrap(), lines), (2, 2));
}

#[test]
fn log_ahead_of_ledger_is_refused_and_not_truncated() {
    if passed_in_own_process(
        module_path!(),
        "log_ahead_of_ledger_is_refused_and_not_truncated",
    ) {
        return;
    }
    let site = Site::with_permit();
    let older = fs::read(&site.ledger).unwrap();
    permit(&mut site.strict(), 1).unwrap();
    fs::write(&site.ledger, older).unwrap();
    let before = site.state();
    for kind in [Kind::Permit, Kind::Revocation] {
        let refused = kind.run(&site);
        assert!(
            matches!(refused, Err(LedgerError::Integrity(ref text)) if text.contains("rollback or truncation")),
            "{refused:?}"
        );
        assert_eq!(site.state(), before);
    }
}

#[test]
fn torn_log_without_matching_staged_record_is_refused() {
    if passed_in_own_process(
        module_path!(),
        "torn_log_without_matching_staged_record_is_refused",
    ) {
        return;
    }
    let site = Site::with_permit();
    let mut torn = fs::read(&site.log).unwrap();
    torn.extend_from_slice(&torn.clone()[..40]);
    fs::write(&site.log, &torn).unwrap();
    let before = site.state();
    for kind in [Kind::Permit, Kind::Revocation] {
        let refused = kind.run(&site);
        assert!(
            matches!(refused, Err(LedgerError::Integrity(_))),
            "{refused:?}"
        );
        assert_eq!(site.state(), before);
    }
    assert!(matches!(site.refusal(true), RepairRefusal::InvalidLog(_)));
    assert_eq!(site.state(), before);
}

#[test]
fn staged_file_replaced_after_a_failed_commit_is_left_alone() {
    if passed_in_own_process(
        module_path!(),
        "staged_file_replaced_after_a_failed_commit_is_left_alone",
    ) {
        return;
    }
    let site = Site::with_permit();
    let mut writer = site.strict();
    let staged = site.staged().pending;
    let foreign = b"another writer's record".to_vec();
    // The commit fails with the lock given up. Another process then takes the staged name.
    for (outcome, keeps) in [
        (crate::CommitOutcome::Absent, true),
        (crate::CommitOutcome::Persisted, true),
    ] {
        let line = site.log_lines()[0].clone();
        let record = serde_json::from_slice(&line).unwrap();
        let own = crate::staged::StagedRecord::create(
            &site.log,
            &record,
            crate::staged::AnchoredWrite::Permit,
            false,
        )
        .unwrap();
        fs::write(&staged, &foreign).unwrap();
        assert_eq!(
            own.settle(outcome).is_ok(),
            outcome == crate::CommitOutcome::Absent
        );
        assert_eq!(fs::read(&staged).is_ok_and(|bytes| bytes == foreign), keeps);
        fs::remove_file(&staged).unwrap();
    }
    permit(&mut writer, 1).unwrap();
}

#[test]
fn retry_after_unpublished_revocation() {
    if passed_in_own_process(module_path!(), "retry_after_unpublished_revocation") {
        return;
    }
    let retries: [(i64, &str, usize); 3] = [(0, "ab", 1), (5, "ab", 2), (0, "cd", 0)];
    for (later, signature, expected) in retries {
        let site = Site::with_permit();
        let result = Kind::Revocation.with_faults(&site, &[Step::Append]);
        assert_unpublished(result, &site, UnpublishedState::Committed);
        let retry = revocation("write-tests", NOW + later);
        let signature = signature.repeat(64);
        let before = site.state();
        assert!(matches!(
            site.strict().record_revocation(&retry, &signature),
            Err(LedgerError::RepairRequired { .. })
        ));
        assert_eq!(site.state(), before);
        site.repair(false).unwrap();
        let result = site.strict().record_revocation(&retry, &signature);
        if expected == 0 {
            assert!(
                matches!(result, Err(LedgerError::Integrity(_))),
                "{result:?}"
            );
        } else {
            assert_eq!(result.unwrap(), retry.ast.revocation_id());
        }
        let stored = site.plain().list_stored_revocations().unwrap().len();
        assert_eq!(stored, expected.max(1));
        assert_resumes(&site);
    }
}

/// A call counter that would overflow fails the whole write.
#[test]
fn counter_overflow_leaves_the_prior_state() {
    if passed_in_own_process(module_path!(), "counter_overflow_leaves_the_prior_state") {
        return;
    }
    let site = Site::new();
    let chain = crate::test_common::chain([""; 2]);
    let facts = handfest_core::gate::VerifiedFacts::new();
    let mut ledger = site.plain();
    let decide = |ledger: &mut SqliteLedger<UnverifiedStandIn>, offset| {
        ledger.evaluate_and_record(&chain, &request(), &facts, NOW + offset)
    };
    decide(&mut ledger, 0).expect("a permit");
    let set_calls = |calls: i64| {
        rusqlite::Connection::open(&site.ledger)
            .and_then(|raw| raw.execute("UPDATE quota_calls SET calls = ?1", [calls]))
            .expect("set the counter");
    };
    set_calls(i64::MAX);
    let before = site.state();
    let refused = decide(&mut ledger, 1);
    assert!(
        matches!(&refused, Err(LedgerError::QuotaAccounting(message)) if message.contains("call quota overflow")),
        "{refused:?}"
    );
    assert_eq!(site.state(), before);
    set_calls(1);
    decide(&mut ledger, 2).expect("the next permit");
    assert_eq!(ledger.verify_integrity().expect("an audit"), 2);
}

#[test]
fn a_commit_error_without_files_follows_what_the_ledger_shows() {
    if passed_in_own_process(
        module_path!(),
        "a_commit_error_without_files_follows_what_the_ledger_shows",
    ) {
        return;
    }
    let after_first_permit = |steps: &[Step]| {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let witness = crate::test_common::MockWitness::default();
        let mut writer =
            crate::AnchoredLedger::new(ledger, witness, WitnessPolicy::SyncStrict).unwrap();
        permit(&mut writer, 0).unwrap();
        faults::fail_at(steps);
        let result = permit(&mut writer, 1).map(|_| ());
        faults::clear();
        (writer, result)
    };
    // Nothing was recorded, so the next write follows the first one.
    let (mut writer, absent) = after_first_permit(&[Step::Commit]);
    assert_storage(absent, &injected(Step::Commit));
    permit(&mut writer, 2).unwrap();
    assert_eq!(writer.verify_witness_checkpoints().unwrap(), 2);

    let (_, unknown) = after_first_permit(&[Step::CommitReport, Step::ReadBack]);
    assert!(
        matches!(
            unknown,
            Err(LedgerError::CheckpointUnpublished {
                state: UnpublishedState::Unknown,
                ..
            })
        ),
        "{unknown:?}"
    );
}

#[test]
fn a_kept_copy_makes_up_for_a_failed_mark() {
    if passed_in_own_process(module_path!(), "a_kept_copy_makes_up_for_a_failed_mark") {
        return;
    }
    let site = Site::with_permit();
    Kind::Revocation
        .with_faults(&site, &[Step::MarkRename])
        .unwrap();
    let published = site.log_lines().pop().unwrap();
    let copies = published_copies(site.dir.path());
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].1, published);
    assert_resumes(&site);
}

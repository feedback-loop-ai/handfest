//! Retained copies of saved checkpoint records: a log that no longer holds one of them refuses
//! witnessed writes and witnessed audit until a person has looked.
#![cfg(unix)]

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use handfest_core::ast::MandateId;
use handfest_ledger::{
    AnchoredLedger, LedgerError, ReceiptLedger, RepairRefusal, RepairStatus, RetainedCopyFault,
    SqliteLedger, StagedRecordFault, TransitionRequest, WitnessPolicy,
};

use common::{
    append, copy_fixture, each_write, every_second, file_digest, permit, published_copies,
    revocation, revoke, upgrade, Site, UnverifiedStandIn, NOW,
};

/// The faults of a refusal by their paths.
#[track_caller]
fn lost<T: std::fmt::Debug>(result: Result<T, LedgerError>) -> Vec<(PathBuf, RetainedCopyFault)> {
    match result {
        Err(LedgerError::PublishedRecordLost { records }) => records
            .into_iter()
            .map(|record| (record.path, record.fault))
            .collect(),
        other => panic!("expected a lost record, got {other:?}"),
    }
}

/// Every write, the count and every verifier refuse for exactly these copies, and no file changes.
#[track_caller]
fn assert_all_refuse(site: &Site, policy: WitnessPolicy, copies: &[(PathBuf, RetainedCopyFault)]) {
    let before = site.state();
    for result in each_write(&mut site.writer(policy), "first") {
        assert_eq!(lost(result), copies);
    }
    assert_verifiers_refuse(site, policy, copies);
    assert_eq!(site.state(), before);
}

#[track_caller]
fn assert_verifiers_refuse(
    site: &Site,
    policy: WitnessPolicy,
    copies: &[(PathBuf, RetainedCopyFault)],
) {
    for result in site.verifiers(policy) {
        assert_eq!(lost(result), copies);
    }
    assert_eq!(lost(site.audit().map_err(|failure| failure.error)), copies);
}

fn not_in_log(copy: &Path) -> Vec<(PathBuf, RetainedCopyFault)> {
    vec![(copy.to_path_buf(), RetainedCopyFault::NotInLog)]
}

fn copy_of(site: &Site, line: &[u8]) -> PathBuf {
    published_copies(site.log.parent().unwrap())
        .into_iter()
        .find_map(|(path, bytes)| (bytes == line).then_some(path))
        .expect("a retained copy")
}

/// The retained copy of the last record of the log.
fn last_copy(site: &Site) -> PathBuf {
    copy_of(site, &site.log_lines().pop().unwrap())
}

/// Removes the last line of the log and returns it with its retained copy.
fn remove_last_line(site: &Site) -> (Vec<u8>, PathBuf) {
    let copy = last_copy(site);
    let mut lines = site.log_lines();
    let line = lines.pop().unwrap();
    fs::write(&site.log, lines.concat()).unwrap();
    (line, copy)
}

/// A ledger and log from before a revocation that was published and then lost from both.
fn restored_site() -> (Site, Vec<u8>, PathBuf) {
    let site = with_first_revocation();
    let older = site.save_ledger();
    revoke(&mut site.strict(), "second").unwrap();
    let (line, copy) = remove_last_line(&site);
    site.restore_ledger(&older);
    (site, line, copy)
}

fn with_first_revocation() -> Site {
    let site = Site::with_permit();
    revoke(&mut site.strict(), "first").unwrap();
    site
}

#[test]
fn lost_published_revocation_refuses_writes_and_witnessed_audit() {
    let site = with_first_revocation();
    let older = site.save_ledger();
    revoke(&mut site.strict(), "second").unwrap();
    site.unpublish_last(true);
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
    // Neither a denial nor an audit adds a record.
    let lines = site.log_lines();
    site.strict()
        .record_denial(vec![], &common::request(), NOW, "denied".to_string())
        .unwrap();
    site.audit().unwrap();
    assert_eq!(site.log_lines(), lines);

    let (_, copy) = remove_last_line(&site);
    site.restore_ledger(&older);
    assert_all_refuse(&site, WitnessPolicy::SyncStrict, &not_in_log(&copy));
}

#[test]
fn current_ledger_with_a_removed_line_refuses() {
    for policy in [WitnessPolicy::SyncStrict, every_second(false)] {
        let site = with_first_revocation();
        let (_, copy) = remove_last_line(&site);
        assert_all_refuse(&site, policy, &not_in_log(&copy));
        assert_verifiers_refuse(&site, WitnessPolicy::Disabled, &not_in_log(&copy));
        permit(&mut site.writer(WitnessPolicy::Disabled), 5).unwrap();
    }
}

#[test]
fn older_log_with_older_ledger_refuses() {
    for by_repair in [true, false] {
        let site = Site::with_permit();
        let older = site.save_ledger();
        revoke(&mut site.strict(), "first").unwrap();
        if by_repair {
            site.unpublish_last(false);
            site.repair(false).unwrap();
        }
        let (_, copy) = remove_last_line(&site);
        site.restore_ledger(&older);
        assert_all_refuse(&site, WitnessPolicy::SyncStrict, &not_in_log(&copy));
    }
}

#[test]
fn missing_or_empty_log_refuses() {
    for empty_ledger in [false, true] {
        let site = with_first_revocation();
        let copy = last_copy(&site);
        if empty_ledger {
            fs::remove_file(&site.ledger).unwrap();
            drop(site.plain());
        }
        fs::remove_file(&site.log).unwrap();
        assert_all_refuse(&site, WitnessPolicy::SyncStrict, &not_in_log(&copy));
        fs::write(&site.log, b"").unwrap();
        assert_all_refuse(&site, WitnessPolicy::SyncStrict, &not_in_log(&copy));
    }
}

fn transition(site: &Site) -> Result<(), LedgerError> {
    let request = TransitionRequest {
        ledger: &site.ledger,
        log: &site.log,
        registry: &site.registry(),
        policy: WitnessPolicy::SyncStrict,
    };
    SqliteLedger::transition(&request, &UnverifiedStandIn).map(|_| ())
}

#[track_caller]
fn assert_refuses_writers(site: &Site) {
    let opened = SqliteLedger::open(&site.ledger);
    assert!(
        matches!(opened, Err(LedgerError::TransitionRequired(ref path)) if *path == site.ledger)
    );
}

#[test]
fn restored_v1_copy_refuses_audit_and_transition() {
    let site = Site::new();
    copy_fixture("v1_sum.sqlite", site.ledger.clone());
    copy_fixture("v1_sum.sqlite.checkpoints.jsonl", site.log.clone());
    let v1 = site.save_ledger();
    transition(&site).unwrap();
    revoke(&mut site.strict(), "after the upgrade").unwrap();
    let (_, copy) = remove_last_line(&site);
    site.restore_ledger(&v1);

    let before = site.state();
    let audit = site.audit().map_err(|failure| failure.error);
    assert_eq!(lost(audit), not_in_log(&copy));
    assert_eq!(lost(transition(&site)), not_in_log(&copy));
    assert_refuses_writers(&site);
    assert_eq!(site.state(), before);
}

#[test]
fn batched_permit_record_that_first_covers_a_revocation_is_kept() {
    let policy = every_second(false);
    let site = Site::new();
    permit(&mut site.writer(policy), 0).unwrap();
    permit(&mut site.writer(policy), 1).unwrap();
    let older = site.save_ledger();
    let mut writer = site.writer(policy);
    revoke(&mut writer, "first").unwrap();
    assert!(published_copies(site.dir.path()).is_empty());
    permit(&mut writer, 2).unwrap();
    permit(&mut writer, 3).unwrap();
    drop(writer);
    let (_, copy) = remove_last_line(&site);
    site.restore_ledger(&older);
    assert_all_refuse(&site, policy, &not_in_log(&copy));
}

#[test]
fn revocation_published_before_transition_is_held() {
    for own_path in [false, true] {
        let mut site = Site::new();
        let logs = tempfile::tempdir().unwrap();
        if own_path {
            site.log = logs.path().join("host.jsonl");
        }
        copy_fixture("v1_sum.sqlite", site.ledger.clone());
        copy_fixture("v1_sum.sqlite.checkpoints.jsonl", site.log.clone());
        transition(&site).unwrap();
        let copies = published_copies(site.log.parent().unwrap());
        assert_eq!(copies.len(), 1);
        fs::write(&site.log, &site.log_lines()[0]).unwrap();
        fs::remove_file(&site.ledger).unwrap();
        copy_fixture("v1_sum_before_revocation.sqlite", site.ledger.clone());
        let audit = site.audit().map_err(|failure| failure.error);
        assert_eq!(lost(audit), not_in_log(&copies[0].0));
        assert_eq!(lost(transition(&site)), not_in_log(&copies[0].0));
    }
}

type Damage = fn(&Path, &[u8]);

fn changed_byte(copy: &Path, line: &[u8]) {
    let mut line = line.to_vec();
    line[20] ^= 1;
    fs::write(copy, line).unwrap();
}

fn symlinked(copy: &Path, line: &[u8]) {
    let target = copy.with_file_name("elsewhere");
    fs::write(&target, line).unwrap();
    fs::remove_file(copy).unwrap();
    std::os::unix::fs::symlink(target, copy).unwrap();
}

fn directory(copy: &Path, _: &[u8]) {
    fs::remove_file(copy).unwrap();
    fs::create_dir(copy).unwrap();
}

#[test]
fn damaged_copy_refuses() {
    use RetainedCopyFault::{Malformed, NotRegularFile, Unreadable};

    let cases: [(Damage, RetainedCopyFault); 7] = [
        (changed_byte, Malformed),
        (
            |copy, line| fs::write(copy, &line[..line.len() - 1]).unwrap(),
            Malformed,
        ),
        (|copy, _| fs::write(copy, b"").unwrap(), Malformed),
        (
            |copy, line| fs::write(copy, [line, line].concat()).unwrap(),
            Malformed,
        ),
        (
            |copy, _| fs::set_permissions(copy, fs::Permissions::from_mode(0o000)).unwrap(),
            Unreadable,
        ),
        (symlinked, NotRegularFile),
        (directory, NotRegularFile),
    ];
    for (damage, fault) in cases {
        for in_log in [true, false] {
            let site = with_first_revocation();
            let line = site.log_lines().pop().unwrap();
            let copy = copy_of(&site, &line);
            if !in_log {
                remove_last_line(&site);
            }
            damage(&copy, &line);
            if fault == Unreadable {
                assert!(fs::read(&copy).is_err(), "run as a user the mode binds");
            }
            let expected = [(copy, fault)];
            for result in each_write(&mut site.strict(), "first") {
                assert_eq!(lost(result), expected);
            }
            assert_verifiers_refuse(&site, WitnessPolicy::SyncStrict, &expected);
        }
    }

    // The bytes of a line of the log under another name.
    let site = with_first_revocation();
    let copy = last_copy(&site);
    let renamed = PathBuf::from(format!("{}0", copy.display()));
    fs::rename(copy, &renamed).unwrap();
    assert_all_refuse(&site, WitnessPolicy::SyncStrict, &[(renamed, Malformed)]);
}

#[test]
fn lost_record_comes_before_unpublished_record() {
    let (site, line, copy) = restored_site();
    fs::write(site.staged().committed, &line).unwrap();
    assert_all_refuse(&site, WitnessPolicy::SyncStrict, &not_in_log(&copy));
    let before = site.state();
    for set_aside in [false, true] {
        assert_eq!(lost(site.repair(set_aside)), not_in_log(&copy));
    }
    assert_eq!(site.state(), before);
}

#[test]
fn set_aside_record_is_not_required() {
    let site = Site::with_permit();
    let line = site.log_lines().remove(0);
    fs::write(site.staged().pending, &line[..line.len() / 2]).unwrap();
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::SetAside);
    site.assert_goes_on();

    let older = site.save_ledger();
    revoke(&mut site.strict(), "never reported").unwrap();
    site.unpublish_last(false);
    site.restore_ledger(&older);
    assert_eq!(site.repair(true).unwrap().status, RepairStatus::SetAside);
    site.assert_goes_on();
    assert_eq!(site.report().lost, Some(Vec::new()));
}

#[test]
fn repair_never_restores_a_lost_line() {
    let site = with_first_revocation();
    let (_, copy) = remove_last_line(&site);
    let before = site.state();
    for set_aside in [false, true] {
        assert_eq!(lost(site.repair(set_aside)), not_in_log(&copy));
    }
    assert_eq!(site.state(), before);
}

#[test]
fn unwitnessed_write_and_plain_audit_do_not_refuse() {
    let (site, _, copy) = restored_site();
    permit(&mut site.plain(), 5).unwrap();
    let before = site.state();
    let report = site.report();
    let records = report.lost.unwrap();
    assert_eq!(
        lost::<()>(Err(LedgerError::PublishedRecordLost { records })),
        not_in_log(&copy)
    );
    assert_eq!(report.unpublished, None);
    assert_eq!(site.state(), before);
    assert_verifiers_refuse(&site, WitnessPolicy::SyncStrict, &not_in_log(&copy));
}

#[track_caller]
fn assert_enforced(site: &Site, seed: &str) {
    let id = revocation(seed, NOW).ast.revocation_id();
    let stored = site.plain().list_stored_revocations().unwrap();
    assert!(stored.iter().any(|entry| entry.revocation_id == id));
}

#[test]
fn appending_the_copy_restores_the_record() {
    for part in [false, true] {
        let site = with_first_revocation();
        let (line, copy) = remove_last_line(&site);
        let bytes = file_digest(&copy);
        let kept = fs::read(&site.log).unwrap();
        if part {
            append(&site.log, &line[..line.len() / 3]);
            assert_all_refuse(&site, WitnessPolicy::SyncStrict, &not_in_log(&copy));
            // The documented way out first cuts the log back to its last complete line.
            fs::write(&site.log, &kept).unwrap();
        }
        append(&site.log, &fs::read(&copy).unwrap());
        site.assert_goes_on();
        assert_enforced(&site, "first");
        assert_eq!(file_digest(&copy), bytes);
    }
}

/// Moves a file into a new folder, as the documented procedures do, and checks its bytes.
fn move_away(site: &Site, path: &Path) -> PathBuf {
    let folder = site.dir.path().join("kept");
    fs::create_dir_all(&folder).unwrap();
    let target = folder.join(path.file_name().unwrap());
    let bytes = file_digest(path);
    fs::rename(path, &target).unwrap();
    assert_eq!(file_digest(&target), bytes);
    target
}

#[test]
fn moving_the_copy_gives_the_record_up() {
    let (site, line, copy) = restored_site();
    let moved = move_away(&site, &copy);
    site.assert_goes_on();
    revoke(&mut site.strict(), "second").unwrap();
    assert_enforced(&site, "second");
    last_copy(&site);
    assert_eq!(fs::read(moved).unwrap(), line);
    site.assert_goes_on();
}

#[test]
fn moving_the_copy_gives_the_record_up_on_v1() {
    let site = Site::new();
    copy_fixture("v1_empty.sqlite", site.ledger.clone());
    let v1 = site.save_ledger();
    upgrade(&site.ledger);
    revoke(&mut site.strict(), "second").unwrap();
    let copy = last_copy(&site);
    site.restore_ledger(&v1);
    fs::remove_file(&site.log).unwrap();

    let before = site.state();
    assert_refuses_writers(&site);
    assert_eq!(site.state(), before);
    move_away(&site, &copy);
    transition(&site).unwrap();
    revoke(&mut site.strict(), "second").unwrap();
    assert_enforced(&site, "second");
    site.assert_goes_on();
}

#[test]
fn log_moved_with_its_copies_leaves_no_refusal() {
    let site = with_first_revocation();
    let copy = last_copy(&site);
    let away = tempfile::tempdir_in(site.dir.path()).unwrap();
    let moved = |path: &Path| away.path().join(path.file_name().unwrap());
    for path in [&site.log, &copy] {
        fs::rename(path, moved(path)).unwrap();
    }
    for result in site.verifiers(WitnessPolicy::SyncStrict) {
        assert!(
            !matches!(result, Err(LedgerError::PublishedRecordLost { .. })),
            "{result:?}"
        );
    }
    let there = AnchoredLedger::with_checkpoint_file(
        site.plain(),
        site.witness.clone(),
        WitnessPolicy::SyncStrict,
        moved(&site.log),
    )
    .unwrap();
    assert_eq!(there.verify_witness_checkpoints().unwrap(), 2);
    for path in [&site.log, &copy] {
        fs::rename(moved(path), path).unwrap();
    }
    site.assert_goes_on();
}

#[test]
fn many_copies_are_all_checked() {
    let site = Site::with_permit();
    let mut writer = site.strict();
    for number in 0..64 {
        revoke(&mut writer, &format!("revocation {number}")).unwrap();
    }
    assert_eq!(published_copies(site.dir.path()).len(), 64);
    assert_eq!(writer.checkpoint_count().unwrap(), 65);
    drop(writer);
    let lines = site.log_lines();
    for number in 1..lines.len() {
        let mut rest = lines.clone();
        let removed = rest.remove(number);
        fs::write(&site.log, rest.concat()).unwrap();
        let copy = copy_of(&site, &removed);
        assert_eq!(lost(permit(&mut site.strict(), 5)), not_in_log(&copy));
    }
}

#[track_caller]
fn assert_refused_then_move(site: &Site, path: &Path) {
    let before = site.state();
    for result in each_write(&mut site.strict(), "first") {
        assert!(matches!(result, Err(LedgerError::RepairRequired { .. })));
    }
    for set_aside in [false, true] {
        assert!(matches!(
            site.refusal(set_aside),
            RepairRefusal::InvalidStagedRecord(StagedRecordFault::Unreadable(ref named))
                if named == path
        ));
    }
    assert_eq!(site.state(), before);
    move_away(site, path);
}

#[test]
fn moving_an_unreadable_unpublished_file_resumes_writes() {
    let site = Site::with_permit();
    let staged = site.staged();
    fs::write(&staged.pending, b"not a record\n").unwrap();
    assert_refused_then_move(&site, &staged.pending);
    site.assert_goes_on();
    let record = site.log_lines().pop().unwrap();
    fs::write(&staged.committed, &record[..record.len() / 2]).unwrap();
    assert_refused_then_move(&site, &staged.committed);
    site.assert_goes_on();

    // The file was the only record of a revocation that the ledger holds.
    let site = Site::with_permit();
    revoke(&mut site.strict(), "only there").unwrap();
    let record = site.unpublish_last(true);
    let staged = site.staged();
    fs::write(&staged.committed, &record[..record.len() / 2]).unwrap();
    assert_refused_then_move(&site, &staged.committed);
    let write = permit(&mut site.strict(), 5).unwrap_err();
    let audit = site.audit().unwrap_err().error;
    for error in [write, audit] {
        assert!(
            matches!(error, LedgerError::Integrity(ref text) if text.contains("tail-truncation")),
            "{error:?}"
        );
    }
    assert_enforced(&site, "only there");
}

#[test]
fn a_copy_under_its_own_hash_that_is_no_record_is_malformed() {
    let site = with_first_revocation();
    let bytes = b"no record\n";
    let hash = MandateId::sha256(bytes).to_string();
    let hash = hash.strip_prefix("sha256:").unwrap();
    let name = PathBuf::from(format!("{}.published-{hash}", site.log.display()));
    fs::write(&name, bytes).unwrap();
    let expected = [(name, RetainedCopyFault::Malformed)];
    assert_all_refuse(&site, WitnessPolicy::SyncStrict, &expected);
}

/// Copies that cannot be listed might hold a lost record, and a log that cannot be reached might
/// lack one, so nothing goes on without either.
#[test]
fn a_log_directory_without_access_refuses() {
    // Without the right to list the directory, and then without the right to reach what it lists.
    for (mode, expected) in [(0o300, "failed to list"), (0o400, "host.jsonl")] {
        let logs = tempfile::tempdir().unwrap();
        let mut site = Site::new();
        site.log = logs.path().join("host.jsonl");
        permit(&mut site.strict(), 0).unwrap();
        let set_mode = |mode| {
            fs::set_permissions(logs.path(), fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(mode);
        let bound = fs::read_dir(logs.path()).is_err() || fs::metadata(&site.log).is_err();
        assert!(bound, "run as a user the mode binds");
        let mut results = each_write(&mut site.strict(), "first");
        let verified = site.verifiers(WitnessPolicy::SyncStrict).into_iter();
        results.extend(verified.map(|result| result.map(|_| ())));
        results.push(site.repair(false).map(|_| ()));
        set_mode(0o700);
        for result in results {
            assert!(
                matches!(result, Err(LedgerError::Storage(ref text)) if text.contains(expected)),
                "{mode:o}: {result:?}"
            );
        }
        site.audit().unwrap();
    }
}

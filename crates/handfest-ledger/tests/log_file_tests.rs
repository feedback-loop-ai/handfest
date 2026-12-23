//! The names and the access of the files beside a checkpoint log.
#![cfg(unix)]

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::fs::{self, Permissions};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use handfest_ledger::{
    LedgerError, RepairStatus, SqliteLedger, StagedKind, TransitionRequest, UnpublishedCheckpoint,
    WitnessPolicy,
};

use common::{
    copy_fixture, each_write, every_second, file_digest, permit, published_copies, revoke,
    rule_for_owner, Site, UnverifiedStandIn, ROOT,
};

/// Requires a filesystem on which the limits of these cases are the real ones.
fn require_255_byte_names(dir: &Path) {
    let name = |length| dir.join("n".repeat(length));
    fs::write(name(255), b"").expect("a file name of 255 bytes");
    fs::remove_file(name(255)).unwrap();
    let refused = fs::write(name(256), b"").unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidFilename);
}

fn site_named(length: usize) -> Site {
    let site = Site::named(&"l".repeat(length));
    require_255_byte_names(site.dir.path());
    site
}

/// A site whose log has a name of its own of `length` bytes.
fn site_with_log_named(length: usize) -> Site {
    let mut site = Site::new();
    require_255_byte_names(site.dir.path());
    site.log = site.dir.path().join("h".repeat(length));
    site
}

#[test]
fn longest_ledger_name_completes_every_step() {
    let site = site_named(162);
    permit(&mut site.strict(), 0).unwrap();
    revoke(&mut site.strict(), "first").unwrap();
    site.unpublish_last(true);
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
    fs::write(site.staged().pending, b"").unwrap();
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::SetAside);
    site.assert_goes_on();

    let site = site_with_log_named(180);
    permit(&mut site.strict(), 0).unwrap();
    revoke(&mut site.strict(), "first").unwrap();
    site.assert_goes_on();
}

#[test]
fn one_byte_longer_refuses_before_commit() {
    for make in [|| site_named(163), || site_with_log_named(181)] {
        for policy in [WitnessPolicy::SyncStrict, every_second(true)] {
            let site = make();
            drop(site.plain());
            if policy != WitnessPolicy::SyncStrict {
                // The first permit of a batch of two publishes nothing.
                permit(&mut site.writer(policy), 0).unwrap();
            }
            let before = site.state();
            for result in [
                permit(&mut site.writer(policy), 1).map(|_| ()),
                rule_for_owner(&mut site.writer(policy), 1, ROOT).map(|_| ()),
                revoke(&mut site.writer(policy), "first").map(|_| ()),
            ] {
                assert!(
                    matches!(result, Err(LedgerError::CheckpointNameUnavailable { .. })),
                    "{result:?}"
                );
            }
            assert_eq!(site.state(), before);
            assert_eq!(site.witness.calls(), 0);
            permit(&mut site.plain(), 2).unwrap();
            revoke(&mut site.plain(), "first").unwrap();
        }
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

/// The documented rename: the ledger, its log and everything whose name starts with the log's.
fn rename(site: &mut Site, name: &str) {
    let old = site.log.file_name().unwrap().to_str().unwrap().to_string();
    let ledger = site.dir.path().join(name);
    let log = handfest_ledger::default_checkpoint_sidecar_path(&ledger);
    let new = log.file_name().unwrap().to_str().unwrap().to_string();
    fs::rename(&site.ledger, &ledger).unwrap();
    for entry in fs::read_dir(site.dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let file = path.file_name().unwrap().to_str().unwrap();
        if let Some(rest) = file.strip_prefix(&old) {
            fs::rename(&path, path.with_file_name(format!("{new}{rest}"))).unwrap();
        }
    }
    (site.ledger, site.log) = (ledger, log);
}

#[track_caller]
fn assert_name_unavailable(site: &Site, run: impl Fn(&Site) -> Result<(), LedgerError>) {
    let before = site.state();
    let refusal = run(site).unwrap_err();
    assert!(
        matches!(refusal, LedgerError::CheckpointNameUnavailable { .. }),
        "{refusal:?}"
    );
    assert_eq!(site.state(), before);
}

#[test]
fn transition_and_repair_refuse_unavailable_names() {
    let mut site = site_named(163);
    copy_fixture("v1_sum.sqlite", site.ledger.clone());
    copy_fixture("v1_sum.sqlite.checkpoints.jsonl", site.log.clone());
    assert_name_unavailable(&site, transition);
    rename(&mut site, "short.sqlite");
    transition(&site).unwrap();

    let mut site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    site.unpublish_last(true);
    rename(&mut site, &"l".repeat(163));
    assert_name_unavailable(&site, |site| site.repair(false).map(|_| ()));
    rename(&mut site, "short.sqlite");
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
}

#[test]
fn documented_rename_moves_every_file() {
    let mut site = Site::named("old-name.sqlite");
    permit(&mut site.strict(), 0).unwrap();
    revoke(&mut site.strict(), "first").unwrap();
    fs::write(site.staged().pending, b"").unwrap();
    site.repair(false).unwrap();
    permit(&mut site.strict(), 1).unwrap();
    site.unpublish_last(true);
    let files = common::listing(site.dir.path()).len();
    assert_eq!(
        files, 5,
        "ledger, log, copy, set-aside and unpublished record"
    );
    rename(&mut site, "new-name.sqlite");
    let names = common::listing(site.dir.path());
    assert_eq!(names.len(), files);
    assert!(names.keys().all(|name| name.contains("new-name.sqlite")));
    for result in each_write(&mut site.strict(), "first") {
        assert!(matches!(result, Err(LedgerError::RepairRequired { .. })));
    }
    site.repair(false).unwrap();
    site.assert_goes_on();
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// The mode that a file beside a log of this mode takes: where no list can be ruled out, only the
/// owner bits.
const fn expected_mode(log_mode: u32) -> u32 {
    if cfg!(target_os = "linux") {
        log_mode
    } else {
        log_mode & 0o700
    }
}

/// Requires that the filesystem says of the log that it has no access list.
#[cfg(target_os = "linux")]
fn require_no_list(log: &Path) {
    let absent = |name: &str| rustix::fs::getxattr(log, name, &mut [0_u8; 0][..]).unwrap_err();
    assert_eq!(absent("system.posix_acl_access"), rustix::io::Errno::NODATA);
    assert!(matches!(
        absent("system.nfs4_acl"),
        rustix::io::Errno::NODATA | rustix::io::Errno::OPNOTSUPP
    ));
}

#[cfg(not(target_os = "linux"))]
fn require_no_list(_log: &Path) {}

fn only_copy(site: &Site) -> PathBuf {
    let mut copies = published_copies(site.dir.path());
    assert_eq!(copies.len(), 1);
    copies.remove(0).0
}

/// Repairs an unpublished revocation beside a log of `repaired_mode`, whose staged file was made
/// at `log_mode`, and returns the mode of the file that holds the record then.
fn mode_after_repair(log_mode: u32, repaired_mode: u32, set_aside: bool) -> u32 {
    let site = Site::with_permit();
    let older = site.save_ledger();
    revoke(&mut site.strict(), "first").unwrap();
    site.unpublish_last(!set_aside);
    if set_aside {
        site.restore_ledger(&older);
    }
    let staged = site.staged();
    let path = if set_aside {
        staged.pending
    } else {
        staged.committed
    };
    set_mode(&path, log_mode);
    set_mode(&site.log, repaired_mode);
    mode(&site.repair(set_aside).unwrap().retained_file.unwrap())
}

#[test]
fn beside_files_take_the_logs_mode() {
    for log_mode in [0o600, 0o644] {
        // The writer's retained copy is its unpublished record under another name.
        let site = Site::with_permit();
        require_no_list(&site.log);
        set_mode(&site.log, log_mode);
        revoke(&mut site.strict(), "first").unwrap();
        assert_eq!(mode(&only_copy(&site)), expected_mode(log_mode));

        // Repair's copy and set-aside record, also after the log was narrowed.
        for repaired_mode in [log_mode, 0o600] {
            for set_aside in [false, true] {
                let kept = mode_after_repair(log_mode, repaired_mode, set_aside);
                assert_eq!(kept, expected_mode(repaired_mode));
            }
        }

        // The copy of the transition.
        let site = Site::new();
        copy_fixture("v1_sum.sqlite", site.ledger.clone());
        copy_fixture("v1_sum.sqlite.checkpoints.jsonl", site.log.clone());
        set_mode(&site.log, log_mode);
        transition(&site).unwrap();
        assert_eq!(mode(&only_copy(&site)), expected_mode(log_mode));
    }
}

#[test]
fn first_revocation_without_a_log_keeps_an_owner_only_copy() {
    let site = Site::new();
    revoke(&mut site.strict(), "first").unwrap();
    assert_eq!(mode(&only_copy(&site)) & 0o077, 0);
}

/// A POSIX access list whose group entry denies everything while its mask allows it.
#[cfg(target_os = "linux")]
fn posix_list(user: u32) -> Vec<u8> {
    const UNNAMED: u32 = u32::MAX;
    let entries: [(u16, u16, u32); 5] = [
        (0x01, 6, UNNAMED),
        (0x02, 4, user),
        (0x04, 0, UNNAMED),
        (0x10, 6, UNNAMED),
        (0x20, 0, UNNAMED),
    ];
    let mut list = 2_u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in entries {
        list.extend(tag.to_le_bytes());
        list.extend(permissions.to_le_bytes());
        list.extend(id.to_le_bytes());
    }
    list
}

#[cfg(target_os = "linux")]
#[test]
fn access_list_keeps_new_files_owner_only() {
    let set = |path: &Path, name: &str| {
        // An entry for this user, since a container may not know another.
        let user = fs::metadata(path).unwrap().uid();
        let flags = rustix::fs::XattrFlags::empty();
        rustix::fs::setxattr(path, name, &posix_list(user), flags)
            .expect("a filesystem that takes access lists");
    };
    // The group bits of the log's mode show the mask of its list.
    let site = Site::with_permit();
    set(&site.log, "system.posix_acl_access");
    assert_eq!(mode(&site.log) & 0o070, 0o060);
    revoke(&mut site.strict(), "first").unwrap();
    assert_eq!(mode(&only_copy(&site)) & 0o077, 0);

    // A default list of the directory, which a new file takes and the log does not have.
    let site = Site::with_permit();
    set_mode(&site.log, 0o644);
    set(site.dir.path(), "system.posix_acl_default");
    require_no_list(&site.log);
    revoke(&mut site.strict(), "first").unwrap();
    assert_eq!(mode(&only_copy(&site)) & 0o077, 0);
}

#[test]
fn unreadable_copy_and_staged_file_refuse_until_mode_restored() {
    let site = Site::with_permit();
    revoke(&mut site.strict(), "first").unwrap();
    let copy = only_copy(&site);
    let digest = file_digest(&copy);
    set_mode(&copy, 0);
    fs::read(&copy).expect_err("run as a user that the mode binds");
    let before = site.state();
    for result in each_write(&mut site.strict(), "first") {
        assert!(matches!(
            result,
            Err(LedgerError::PublishedRecordLost { .. })
        ));
    }
    site.audit().unwrap_err();
    assert_eq!(site.state(), before);
    set_mode(&copy, 0o600);
    assert_eq!(file_digest(&copy), digest);
    site.assert_goes_on();

    let site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    site.unpublish_last(true);
    let staged = site.staged().committed;
    set_mode(&staged, 0);
    let before = site.state();
    for result in each_write(&mut site.strict(), "first") {
        assert!(matches!(result, Err(LedgerError::RepairRequired { .. })));
    }
    site.repair(false).unwrap_err();
    let unreadable = UnpublishedCheckpoint {
        staged: StagedKind::Unreadable,
        in_ledger: None,
    };
    assert_eq!(site.report().unpublished, Some(unreadable));
    assert_eq!(site.state(), before);
    set_mode(&staged, 0o600);
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
    site.assert_goes_on();
}

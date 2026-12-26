use std::sync::OnceLock;
#[cfg(unix)]
use std::time::Duration;

use tempfile::TempDir;

use super::*;

fn write_valid_header_file(path: &Path) -> PathBuf {
    let mut fake_sqlite = [0u8; SQLITE_HEADER_LEN];
    fake_sqlite[..SQLITE_HEADER_MAGIC.len()].copy_from_slice(SQLITE_HEADER_MAGIC);
    fake_sqlite[18] = 1;
    fake_sqlite[19] = 1;
    fs::write(path, fake_sqlite).unwrap();
    fs::canonicalize(path).unwrap()
}

fn hot_stamp(len: u64, start: &[u8]) -> JournalProbe {
    let mut header = [0u8; ROLLBACK_JOURNAL_HDR_LEN];
    header[..start.len()].copy_from_slice(start);
    JournalProbe::Hot(JournalStamp { len, header })
}

#[test]
fn read_only_header_and_sidecar_helpers_fail_closed_on_invalid_inputs() {
    let dir = TempDir::new().unwrap();
    let empty_reg = Mutex::new(ActiveHandleRegistry::default());
    let missing = dir.path().join("missing.sqlite");
    assert!(matches!(
        open_read_only_guarded(&missing, |_| Ok(())),
        Err(LedgerError::Integrity(_))
    ));
    assert!(matches!(
        open_read_only_guarded(dir.path(), |_| Ok(())),
        Err(LedgerError::Integrity(_))
    ));
    assert!(matches!(
        inspect_sqlite_header(&empty_reg, &missing),
        Err(LedgerError::Integrity(_))
    ));

    let short = dir.path().join("short.sqlite");
    fs::write(&short, b"short").unwrap();
    assert!(matches!(
        inspect_sqlite_header(&empty_reg, &short),
        Err(LedgerError::Integrity(_))
    ));

    let bad_magic = dir.path().join("bad_magic.sqlite");
    fs::write(&bad_magic, [0u8; 128]).unwrap();
    assert!(matches!(
        inspect_sqlite_header(&empty_reg, &bad_magic),
        Err(LedgerError::Integrity(_))
    ));

    let dir_sidecar = dir.path().join("dir-journal");
    fs::create_dir(&dir_sidecar).unwrap();
    assert!(matches!(
        check_wal_sidecar(&dir_sidecar),
        Err(LedgerError::Integrity(_))
    ));
    assert!(matches!(
        probe_rollback_journal(&dir_sidecar, ReadCaller::Open),
        Err(LedgerError::Integrity(_))
    ));

    let empty_journal = dir.path().join("empty-journal");
    fs::write(&empty_journal, b"").unwrap();
    assert_eq!(
        probe_rollback_journal(&empty_journal, ReadCaller::Open).unwrap(),
        JournalProbe::Clean
    );

    let short_journal = dir.path().join("short-journal");
    fs::write(&short_journal, [0u8; 10]).unwrap();
    assert_eq!(
        probe_rollback_journal(&short_journal, ReadCaller::Open).unwrap(),
        hot_stamp(10, &[0; 10])
    );

    let impossible = short_journal.join("child");
    assert!(matches!(
        check_wal_sidecar(&impossible),
        Err(LedgerError::Integrity(_))
    ));
    assert!(matches!(
        probe_rollback_journal(&impossible, ReadCaller::Open),
        Err(LedgerError::Integrity(_))
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let target = dir.path().join("sidecar_target");
        fs::write(&target, b"").unwrap();
        let sym_wal = dir.path().join("sym.sqlite-wal");
        let sym_jrnl = dir.path().join("sym.sqlite-journal");
        symlink(&target, &sym_wal).unwrap();
        symlink(&target, &sym_jrnl).unwrap();
        assert!(matches!(
            check_wal_sidecar(&sym_wal),
            Err(LedgerError::Integrity(ref m)) if m.contains("symlink")
        ));
        assert!(matches!(
            probe_rollback_journal(&sym_jrnl, ReadCaller::Open),
            Err(LedgerError::Integrity(ref m)) if m.contains("symlink")
        ));

        let unreadable = dir.path().join("unreadable-journal");
        fs::write(&unreadable, [0u8; 32]).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&unreadable).is_ok() {
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
            return;
        }
        let res = probe_rollback_journal(&unreadable, ReadCaller::Open);
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
        assert!(matches!(res, Err(LedgerError::Integrity(_))));
    }
}

#[test]
fn active_handle_guard_refcounts_by_inode_across_hard_links_and_clears_on_drop() {
    let dir = TempDir::new().unwrap();
    let canonical = write_valid_header_file(&dir.path().join("guard.sqlite"));
    assert_eq!(active_handle_count(&canonical), 0);
    let ((), g1) = open_writable_guarded(&canonical, || Ok(())).unwrap();
    assert_eq!(active_handle_count(&canonical), 1);

    #[cfg(unix)]
    {
        let alias = dir.path().join("guard_hardlink.sqlite");
        fs::hard_link(&canonical, &alias).unwrap();
        let canonical_alias = fs::canonicalize(&alias).unwrap();
        assert_ne!(canonical, canonical_alias);
        assert_eq!(active_handle_count(&canonical_alias), 1);

        let ((), g2) = open_read_only_guarded(&canonical_alias, |_| Ok(())).unwrap();
        assert_eq!(active_handle_count(&canonical), 2);
        drop(g1);
        assert_eq!(active_handle_count(&canonical), 1);
        drop(g2);
        assert_eq!(active_handle_count(&canonical), 0);
    }

    #[cfg(not(unix))]
    {
        let ((), g2) = open_read_only_guarded(&canonical, |_| Ok(())).unwrap();
        assert_eq!(active_handle_count(&canonical), 2);
        drop(g1);
        assert_eq!(active_handle_count(&canonical), 1);
        drop(g2);
        assert_eq!(active_handle_count(&canonical), 0);
    }
}

#[cfg(unix)]
#[test]
fn deferred_fds_deduplicate_by_inode_read_live_contents_and_clear_only_when_all_drop() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let orig = dir.path().join("orig.sqlite");
    let moved = dir.path().join("moved.sqlite");
    write_valid_header_file(&orig);

    let ((), writer_guard) = open_writable_guarded_in(reg, &orig, || {
        fs::rename(&orig, &moved).unwrap();
        write_valid_header_file(&orig);
        Ok(())
    })
    .unwrap();
    assert!(reg.lock().unwrap().deferred_fds.is_empty());

    // Repeated raw inspections of the same inode deduplicate to 1 deferred fd.
    let canonical_moved = fs::canonicalize(&moved).unwrap();
    let ((), ro1) = open_read_only_guarded_in(reg, &canonical_moved, |_| Ok(())).unwrap();
    assert_eq!(reg.lock().unwrap().deferred_fds.len(), 1);
    drop(ro1);

    let ((), ro2) = open_read_only_guarded_in(reg, &canonical_moved, |_| Ok(())).unwrap();
    assert_eq!(reg.lock().unwrap().deferred_fds.len(), 1);

    // Distinct regular-file inode with bad magic adds a second deferred fd, and rewinding it reads
    // live in-place updates on the same inode.
    let mutating = dir.path().join("mutating_deferred.sqlite");
    fs::write(&mutating, [0u8; SQLITE_HEADER_LEN]).unwrap();
    let canonical_mut = fs::canonicalize(&mutating).unwrap();
    assert!(matches!(
        open_read_only_guarded_in(reg, &canonical_mut, |_| Ok(())),
        Err(LedgerError::Integrity(_))
    ));
    assert_eq!(reg.lock().unwrap().deferred_fds.len(), 2);

    write_valid_header_file(&canonical_mut);
    let ((), ro_mut) = open_read_only_guarded_in(reg, &canonical_mut, |_| Ok(())).unwrap();
    assert_eq!(reg.lock().unwrap().deferred_fds.len(), 2);
    drop(ro_mut);

    let mut wal_hdr = [0u8; SQLITE_HEADER_LEN];
    wal_hdr[..SQLITE_HEADER_MAGIC.len()].copy_from_slice(SQLITE_HEADER_MAGIC);
    wal_hdr[18] = 2;
    wal_hdr[19] = 2;
    fs::write(&canonical_mut, wal_hdr).unwrap();
    assert!(matches!(
        open_read_only_guarded_in(reg, &canonical_mut, |_| Ok(())),
        Err(LedgerError::Integrity(ref m)) if m.contains("WAL")
    ));
    assert_eq!(reg.lock().unwrap().deferred_fds.len(), 2);

    // Dropping the last writer while ro2 is STILL active must NOT sweep uncounted deferred fds
    // (canonical_mut) retained while the writer was active, and must retain ro2's active inode
    // (canonical_moved) so neither POSIX lock is dropped before all handles close.
    drop(writer_guard);
    {
        use std::os::unix::fs::MetadataExt;
        let moved_meta = fs::metadata(&canonical_moved).unwrap();
        let mut_meta = fs::metadata(&canonical_mut).unwrap();
        let state = reg.lock().unwrap();
        assert_eq!(state.active_writers, 0);
        assert_eq!(state.counts.len(), 1);
        assert_eq!(state.deferred_fds.len(), 2);
        assert!(state
            .deferred_fds
            .contains_key(&(moved_meta.dev(), moved_meta.ino())));
        assert!(state
            .deferred_fds
            .contains_key(&(mut_meta.dev(), mut_meta.ino())));
    }

    // Only dropping the very last handle (ro2) clears deferred_fds.
    drop(ro2);
    {
        let state = reg.lock().unwrap();
        assert_eq!(state.active_writers, 0);
        assert!(state.counts.is_empty());
        assert!(state.deferred_fds.is_empty());
    }
}

#[test]
fn open_writable_guarded_error_and_deferred_fd_cap_fail_closed() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let writer_path = write_valid_header_file(&dir.path().join("writer.sqlite"));
    let missing_path = dir.path().join("does_not_exist.sqlite");

    let err: Result<((), ActiveHandleGuard), LedgerError> =
        open_writable_guarded_in(reg, &writer_path, || {
            Err(LedgerError::Storage("simulated open failure".into()))
        });
    assert!(matches!(err, Err(LedgerError::Storage(_))));
    assert_eq!(reg.lock().unwrap().active_writers, 0);

    let err = open_writable_guarded_in(reg, &missing_path, || Ok(()));
    assert!(matches!(err, Err(LedgerError::Storage(_))));
    assert_eq!(reg.lock().unwrap().active_writers, 0);

    #[cfg(unix)]
    {
        let ((), writer_guard) = open_writable_guarded_in(reg, &writer_path, || Ok(())).unwrap();
        let mut first_target = None;
        for i in 0..MAX_DEFERRED_FDS {
            let target = write_valid_header_file(&dir.path().join(format!("ro_target_{i}.sqlite")));
            if first_target.is_none() {
                first_target = Some(target.clone());
            }
            let ((), ro) = open_read_only_guarded_in(reg, &target, |_| Ok(())).unwrap();
            drop(ro);
        }
        assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);

        // Already-cached inode reuses its deferred fd even at the total-fd cap.
        let ((), ro_cached) =
            open_read_only_guarded_in(reg, first_target.as_ref().unwrap(), |_| Ok(())).unwrap();
        drop(ro_cached);
        assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);

        // Next distinct inode and uncached non-empty -journal both fail closed BEFORE opening.
        let overflow = write_valid_header_file(&dir.path().join("ro_target_overflow.sqlite"));
        let uncached_journal = dir.path().join("uncached_cap.sqlite-journal");
        fs::write(&uncached_journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
        let calls_before = raw_open_calls();
        assert!(matches!(
            open_read_only_guarded_in(reg, &overflow, |_| Ok(())),
            Err(LedgerError::Storage(_))
        ));
        assert_eq!(
            raw_open_calls(),
            calls_before,
            "header inspection cap check must reject before calling open_no_follow_read_only"
        );
        assert!(matches!(
            probe_rollback_journal_once(reg, &uncached_journal, ReadCaller::Open),
            Err(LedgerError::Storage(_))
        ));
        assert_eq!(
            raw_open_calls(),
            calls_before,
            "journal cap check must reject before calling open_no_follow_read_only"
        );
        assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);

        drop(writer_guard);
        assert!(reg.lock().unwrap().deferred_fds.is_empty());
        let calls_before_clean = raw_open_calls();
        assert_eq!(
            probe_rollback_journal_once(reg, &uncached_journal, ReadCaller::Open).unwrap(),
            JournalProbe::Clean
        );
        assert_eq!(
            raw_open_calls(),
            calls_before_clean + 1,
            "positive control: uncached clean journal probe must record one raw open"
        );
        let ((), ro_after) = open_read_only_guarded_in(reg, &overflow, |_| Ok(())).unwrap();
        drop(ro_after);
        assert!(reg.lock().unwrap().deferred_fds.is_empty());

        assert_duplicate_inode_cap_and_journal_guard(
            reg,
            &writer_path,
            first_target.as_ref().unwrap(),
            &overflow,
            &uncached_journal,
        );
    }
}

#[cfg(unix)]
fn assert_duplicate_inode_cap_and_journal_guard(
    reg: &'static Mutex<ActiveHandleRegistry>,
    writer_path: &Path,
    dup_source: &Path,
    overflow: &Path,
    uncached_journal: &Path,
) {
    use std::os::unix::fs::MetadataExt;

    let ((), writer_guard) = open_writable_guarded_in(reg, writer_path, || Ok(())).unwrap();
    let meta = fs::metadata(dup_source).unwrap();
    let key = (meta.dev(), meta.ino());
    {
        for _ in 0..(MAX_DEFERRED_FDS - 1) {
            defer_fd_in(reg, key, File::open(dup_source).unwrap()).unwrap();
        }
        // Pushing a duplicate on an occupied key below the cap retains it rather than dropping.
        defer_fd_in(reg, key, File::open(dup_source).unwrap()).unwrap();
        let state = reg.lock().unwrap();
        assert_eq!(state.deferred_fds.len(), 1);
        assert_eq!(state.deferred_fds[&key], MAX_DEFERRED_FDS);
        assert_eq!(state.total_deferred_fds(), MAX_DEFERRED_FDS);
    }
    let calls_before = raw_open_calls();
    assert!(matches!(
        open_read_only_guarded_in(reg, overflow, |_| Ok(())),
        Err(LedgerError::Storage(_))
    ));
    assert_eq!(
        raw_open_calls(),
        calls_before,
        "header inspection cap check on duplicate-inode pool must reject before opening"
    );
    assert!(matches!(
        probe_rollback_journal_once(reg, uncached_journal, ReadCaller::Open),
        Err(LedgerError::Storage(_))
    ));
    assert_eq!(
        raw_open_calls(),
        calls_before,
        "journal cap check on duplicate-inode pool must reject before opening"
    );
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);

    // Attempting to retain a protected inode past MAX_DEFERRED_FDS retains the fd first (never
    // closing it and dropping POSIX fcntl locks) and still returns the cap Storage error.
    {
        assert!(matches!(
            defer_fd_in(reg, key, File::open(dup_source).unwrap()),
            Err(LedgerError::Storage(ref m)) if m.contains("deferred raw-open fd cap (64)")
        ));
        let state = reg.lock().unwrap();
        assert_eq!(state.deferred_fds[&key], MAX_DEFERRED_FDS + 1);
        assert_eq!(state.total_deferred_fds(), MAX_DEFERRED_FDS + 1);
    }
    drop(writer_guard);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
}
#[cfg(unix)]
fn assert_supported_unix_open_flag(flag: Option<i32>, name: &str) -> bool {
    if cfg!(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "m68k",
                target_arch = "mips",
                target_arch = "mips32r6",
                target_arch = "mips64",
                target_arch = "mips64r6",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )) {
        assert!(
            flag.is_some(),
            "{name} must be defined on all supported Unix targets"
        );
        true
    } else {
        false
    }
}

#[cfg(unix)]
#[test]
fn open_no_follow_read_only_rejects_symlinks_atomically() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let target = dir.path().join("target.journal");
    fs::write(&target, b"rollback-payload").unwrap();

    // Positive control: regular file opens cleanly.
    let mut ok_file = open_no_follow_read_only(&target).unwrap();
    let mut buf = Vec::new();
    ok_file.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"rollback-payload");

    if !assert_supported_unix_open_flag(UNIX_O_NOFOLLOW, "UNIX_O_NOFOLLOW") {
        return;
    }

    // Derive the platform-native ELOOP io::Error (`ErrorKind::FilesystemLoop` is unstable behind
    // `io_error_more`) only on targets where O_NOFOLLOW returns ELOOP. FreeBSD/DragonFlyBSD return
    // EMLINK and NetBSD returns EFTYPE, so those targets assert only `err.kind() != NotFound`.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "openbsd"
    ))]
    let expected_eloop = {
        let loop_a = dir.path().join("eloop_a.journal");
        let loop_b = dir.path().join("eloop_b.journal");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        let eloop = fs::metadata(&loop_a).unwrap_err();
        assert!(eloop.raw_os_error().is_some());
        eloop
    };

    // Direct call on symlink to existing target (without symlink_metadata) fails atomically via
    // O_NOFOLLOW (never follows to Ok(File) or NotFound).
    let live_sym = dir.path().join("live_sym.journal");
    symlink(&target, &live_sym).unwrap();
    let err = open_no_follow_read_only(&live_sym).unwrap_err();
    assert_ne!(
        err.kind(),
        io::ErrorKind::NotFound,
        "symlink open must not be misclassified as NotFound: {err:?}"
    );
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "openbsd"
    ))]
    {
        assert_eq!(
            err.kind(),
            expected_eloop.kind(),
            "expected ELOOP ErrorKind from O_NOFOLLOW, got: {err:?}"
        );
        assert_eq!(
            err.raw_os_error(),
            expected_eloop.raw_os_error(),
            "expected OS ELOOP errno from O_NOFOLLOW, got: {err:?}"
        );
    }

    // Direct call on dangling symlink also fails atomically via O_NOFOLLOW (never NotFound / Clean).
    let dangling_sym = dir.path().join("dangling_sym.journal");
    symlink(dir.path().join("missing_target.journal"), &dangling_sym).unwrap();
    let dangling_err = open_no_follow_read_only(&dangling_sym).unwrap_err();
    assert_ne!(
        dangling_err.kind(),
        io::ErrorKind::NotFound,
        "dangling symlink must fail via O_NOFOLLOW, not NotFound: {dangling_err:?}"
    );
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "openbsd"
    ))]
    {
        assert_eq!(
            dangling_err.kind(),
            expected_eloop.kind(),
            "expected ELOOP ErrorKind on dangling symlink, got: {dangling_err:?}"
        );
        assert_eq!(
            dangling_err.raw_os_error(),
            expected_eloop.raw_os_error(),
            "expected OS ELOOP errno on dangling symlink, got: {dangling_err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn reader_only_deferred_fds_retain_until_final_reader_drop() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db_a = write_valid_header_file(&dir.path().join("ro_only_a.sqlite"));
    let db_b = write_valid_header_file(&dir.path().join("ro_only_b.sqlite"));
    let bad_c = dir.path().join("ro_only_bad_c.sqlite");
    fs::write(&bad_c, [0u8; SQLITE_HEADER_LEN]).unwrap();
    let bad_c = fs::canonicalize(&bad_c).unwrap();

    let ((), ro_a) = open_read_only_guarded_in(reg, &db_a, |_| Ok(())).unwrap();
    {
        let state = reg.lock().unwrap();
        assert_eq!(state.active_writers, 0);
        assert_eq!(state.counts.len(), 1);
        assert!(state.deferred_fds.is_empty());
    }

    // With active_writers == 0, opening an unrelated db_b, probing bad_c, or probing 70 distinct
    // failed headers and rollback journals must NOT accumulate uncounted entries in deferred_fds.
    let ((), ro_b1) = open_read_only_guarded_in(reg, &db_b, |_| Ok(())).unwrap();
    let ((), ro_b2) = open_read_only_guarded_in(reg, &db_b, |_| Ok(())).unwrap();
    assert!(reg.lock().unwrap().deferred_fds.is_empty());

    // Hard-linked journal probe on tracked inode db_b MUST defer db_b's fd while db_b is active,
    // and retain it even after ro_b1 and ro_b2 drop while ro_a remains active (never removing an
    // individual inode while any handle remains open).
    let db_b_hl_journal = dir.path().join("hl_db_b.sqlite-journal");
    fs::hard_link(&db_b, &db_b_hl_journal).unwrap();
    assert!(matches!(
        probe_rollback_journal_once(reg, &db_b_hl_journal, ReadCaller::Open),
        Err(LedgerError::Integrity(_))
    ));
    fs::remove_file(&db_b_hl_journal).unwrap();
    assert_eq!(reg.lock().unwrap().deferred_fds.len(), 1);
    drop(ro_b1);
    assert_eq!(reg.lock().unwrap().deferred_fds.len(), 1);
    drop(ro_b2);
    {
        let state = reg.lock().unwrap();
        assert_eq!(state.active_writers, 0);
        assert_eq!(state.counts.len(), 1);
        assert_eq!(state.deferred_fds.len(), 1);
    }

    // 70 distinct failed header probes + 70 distinct journal probes while ro_a is active must NOT
    // retain uncounted fds or exhaust MAX_DEFERRED_FDS (64), leaving subsequent valid audits green.
    assert!(matches!(
        open_read_only_guarded_in(reg, &bad_c, |_| Ok(())),
        Err(LedgerError::Integrity(_))
    ));
    for i in 0..70 {
        let bad_i = dir.path().join(format!("bad_hdr_{i}.sqlite"));
        fs::write(&bad_i, [0u8; SQLITE_HEADER_LEN]).unwrap();
        let bad_i = fs::canonicalize(&bad_i).unwrap();
        assert!(matches!(
            open_read_only_guarded_in(reg, &bad_i, |_| Ok(())),
            Err(LedgerError::Integrity(_))
        ));

        let jrnl_i = dir.path().join(format!("probe_{i}.sqlite-journal"));
        fs::write(&jrnl_i, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
        assert_eq!(
            probe_rollback_journal_once(reg, &jrnl_i, ReadCaller::Open).unwrap(),
            JournalProbe::Clean
        );
    }
    assert_eq!(reg.lock().unwrap().deferred_fds.len(), 1);
    let ((), ro_after) = open_read_only_guarded_in(reg, &db_b, |_| Ok(())).unwrap();
    drop(ro_after);

    drop(ro_a);
    {
        let state = reg.lock().unwrap();
        assert_eq!(state.active_writers, 0);
        assert!(state.counts.is_empty());
        assert!(state.deferred_fds.is_empty());
    }
}

#[cfg(unix)]
#[test]
fn saturated_deferred_fds_after_writer_drop_allows_uncounted_and_caps_tracked_probes() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db_a = write_valid_header_file(&dir.path().join("cap_a.sqlite"));
    let db_b = write_valid_header_file(&dir.path().join("cap_b.sqlite"));
    let db_new = write_valid_header_file(&dir.path().join("cap_new.sqlite"));
    let db_new_journal = dir.path().join("cap_new.sqlite-journal");
    fs::write(&db_new_journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();

    let ((), ro_a) = open_read_only_guarded_in(reg, &db_a, |_| Ok(())).unwrap();
    let ((), w_b) = open_writable_guarded_in(reg, &db_b, || Ok(())).unwrap();

    for i in 0..MAX_DEFERRED_FDS {
        let fill = write_valid_header_file(&dir.path().join(format!("cap_fill_{i}.sqlite")));
        let ((), ro_fill) = open_read_only_guarded_in(reg, &fill, |_| Ok(())).unwrap();
        drop(ro_fill);
    }
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);

    // While writer w_b is active, uncounted probes must be blocked by the cap.
    assert!(matches!(
        open_read_only_guarded_in(reg, &db_new, |_| Ok(())),
        Err(LedgerError::Storage(_))
    ));

    // After w_b drops (ro_a still active), deferred_fds stays saturated at 64, yet uncounted
    // header and journal probes do not defer and MUST succeed without growing deferred_fds.
    drop(w_b);
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);

    let ((), ro_new) = open_read_only_guarded_in(reg, &db_new, |_| Ok(())).unwrap();
    drop(ro_new);
    assert_eq!(
        probe_rollback_journal_once(reg, &db_new_journal, ReadCaller::Open).unwrap(),
        JournalProbe::Clean
    );
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);

    // A hard-linked journal pointing at tracked inode db_a (should_defer_inode == true) MUST
    // still fail closed before calling open_no_follow_read_only while saturated at 64.
    let db_a_hl_journal = dir.path().join("cap_hl_a.sqlite-journal");
    fs::hard_link(&db_a, &db_a_hl_journal).unwrap();
    let calls_before = raw_open_calls();
    assert!(matches!(
        probe_rollback_journal_once(reg, &db_a_hl_journal, ReadCaller::Open),
        Err(LedgerError::Storage(_))
    ));
    assert_eq!(
        raw_open_calls(),
        calls_before,
        "cap check for tracked inode must reject before calling open_no_follow_read_only"
    );
    fs::remove_file(&db_a_hl_journal).unwrap();

    drop(ro_a);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
}

#[cfg(unix)]
#[test]
fn unix_open_flags_combination_and_symlink_fallback_guard() {
    assert_eq!(combine_unix_open_flags(Some(0x20000), Some(0x800)), 0x20800);
    assert_eq!(combine_unix_open_flags(Some(0x8000), None), 0x8000);
    assert_eq!(combine_unix_open_flags(None, Some(0x0004)), 0x0004);
    assert_eq!(combine_unix_open_flags(None, None), 0);

    let p = Path::new("/tmp/fake.sqlite-journal");
    assert!(matches!(
        reject_symlink_without_o_nofollow(false, true, p),
        Err(LedgerError::Integrity(ref m)) if m.contains("symlink")
    ));
    reject_symlink_without_o_nofollow(true, true, p).unwrap();
    reject_symlink_without_o_nofollow(false, false, p).unwrap();
}

#[cfg(unix)]
#[test]
fn post_open_non_file_guards_and_nonblock_fifo_reject_without_blocking() {
    use std::process::Command;

    let dir = TempDir::new().unwrap();
    let reg = Mutex::new(ActiveHandleRegistry::default());
    reg.lock().unwrap().active_writers = 1;

    // 1. Direct post-open !meta.is_file() guard in read_rollback_journal_from_file on /dev/null.
    let dev_null = Path::new("/dev/null");
    let mut null_file = File::open(dev_null).unwrap();
    let null_meta = null_file.metadata().unwrap();
    let jrnl_err =
        read_rollback_journal_from_file(&mut null_file, &null_meta, dev_null).unwrap_err();
    assert!(
        matches!(&jrnl_err, LedgerError::Integrity(m) if m.contains("invalid non-file")),
        "expected invalid non-file error from read_rollback_journal_from_file, got: {jrnl_err:?}"
    );

    // 2. Direct post-open !meta.is_file() guard in inspect_sqlite_header on /dev/null.
    let hdr_null_err = inspect_sqlite_header(&reg, dev_null).unwrap_err();
    assert!(
        matches!(&hdr_null_err, LedgerError::Integrity(m) if m.contains("not a regular file")),
        "expected not a regular file error from inspect_sqlite_header(/dev/null), got: {hdr_null_err:?}"
    );
    assert!(
        reg.lock().unwrap().deferred_fds.is_empty(),
        "non-regular file must never be inserted into deferred_fds"
    );

    if !assert_supported_unix_open_flag(UNIX_O_NONBLOCK, "UNIX_O_NONBLOCK") {
        return;
    }

    // 3. Writerless FIFO: O_NONBLOCK ensures open returns immediately (no deadlock under mutex)
    //    and post-open !meta.is_file() rejects it cleanly in both header and journal helpers.
    //    Run inside a child thread with a bounded deadline so mutating UNIX_O_NONBLOCK to Some(0)
    //    or omitting it fails cleanly with a timeout panic instead of hanging forever.
    let fifo = dir.path().join("writerless.fifo");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(mkfifo_status.success(), "mkfifo must succeed");

    let fifo_for_thread = fifo.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let thread_reg = Mutex::new(ActiveHandleRegistry::default());
        thread_reg.lock().unwrap().active_writers = 1;
        let hdr_fifo_res = inspect_sqlite_header(&thread_reg, &fifo_for_thread);
        let deferred_empty = thread_reg.lock().unwrap().deferred_fds.is_empty();
        let mut fifo_file = open_no_follow_read_only(&fifo_for_thread).unwrap();
        let fifo_meta = fifo_file.metadata().unwrap();
        let jrnl_fifo_res =
            read_rollback_journal_from_file(&mut fifo_file, &fifo_meta, &fifo_for_thread);
        let _ = tx.send((hdr_fifo_res, deferred_empty, jrnl_fifo_res));
    });

    let (hdr_fifo_res, deferred_empty, jrnl_fifo_res) = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("writerless FIFO probe timed out after 2s (missing O_NONBLOCK?)");
    handle.join().unwrap();

    let hdr_fifo_err = hdr_fifo_res.unwrap_err();
    assert!(
        matches!(&hdr_fifo_err, LedgerError::Integrity(m) if m.contains("not a regular file")),
        "expected not a regular file error on writerless FIFO, got: {hdr_fifo_err:?}"
    );
    assert!(deferred_empty);

    let jrnl_fifo_err = jrnl_fifo_res.unwrap_err();
    assert!(
        matches!(&jrnl_fifo_err, LedgerError::Integrity(m) if m.contains("invalid non-file")),
        "expected invalid non-file error on writerless FIFO journal, got: {jrnl_fifo_err:?}"
    );
}

#[cfg(unix)]
#[test]
fn probe_rollback_journal_once_and_header_inspect_reject_symlinks_via_o_nofollow() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let reg: &'static Mutex<ActiveHandleRegistry> = Box::leak(Box::default());

    // Target is a 32-byte all-zero regular file (which read_rollback_journal_from_file would treat
    // as JournalProbe::Clean if followed!). Calling probe_rollback_journal_once directly on a
    // symlink to it proves production probing uses open_no_follow_read_only (O_NOFOLLOW).
    let zero_target = dir.path().join("zero_target.journal");
    fs::write(&zero_target, [0u8; 32]).unwrap();
    let sym_journal = dir.path().join("sym.sqlite-journal");
    symlink(&zero_target, &sym_journal).unwrap();

    let sym_err = probe_rollback_journal_once(reg, &sym_journal, ReadCaller::Open).unwrap_err();
    assert!(
        matches!(&sym_err, LedgerError::Integrity(m) if m.contains("symlink")),
        "expected symlink Integrity error from probe_rollback_journal_once, got: {sym_err:?}"
    );

    // Dangling symlink must also fail with Integrity (never Clean/NotFound).
    let dangling = dir.path().join("dangling.sqlite-journal");
    symlink(dir.path().join("missing_target.journal"), &dangling).unwrap();
    let dangling_err = probe_rollback_journal_once(reg, &dangling, ReadCaller::Open).unwrap_err();
    assert!(
        matches!(&dangling_err, LedgerError::Integrity(m) if m.contains("symlink")),
        "expected symlink Integrity error on dangling journal symlink, got: {dangling_err:?}"
    );

    // Replacing canonical with a symlink is rejected both by stat_read_only_regular_file
    // (fs::symlink_metadata) and atomically by inspect_sqlite_header (O_NOFOLLOW).
    let valid_db = write_valid_header_file(&dir.path().join("valid_target.sqlite"));
    let sym_db = dir.path().join("sym_canonical.sqlite");
    symlink(&valid_db, &sym_db).unwrap();

    let stat_err = stat_read_only_regular_file(&sym_db).unwrap_err();
    assert!(
        matches!(&stat_err, LedgerError::Integrity(m) if m.contains("not a regular file")),
        "expected not a regular file error from stat_read_only_regular_file on symlink, got: {stat_err:?}"
    );

    if assert_supported_unix_open_flag(UNIX_O_NOFOLLOW, "UNIX_O_NOFOLLOW") {
        let hdr_err = inspect_sqlite_header(reg, &sym_db).unwrap_err();
        assert!(
            matches!(hdr_err, LedgerError::Integrity(_)),
            "expected Integrity error from inspect_sqlite_header on symlink, got: {hdr_err:?}"
        );
    }
}

fn assert_concurrent_open_rejected<F>(canonical: &Path, mutate: F)
where
    F: FnOnce(&Path),
{
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    struct ConnDropProbe(Arc<AtomicBool>);
    impl Drop for ConnDropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let orig_id = FileIdentity::from_path(canonical).unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let err = open_read_only_guarded(canonical, |path| {
        mutate(path);
        Ok(ConnDropProbe(Arc::clone(&dropped)))
    })
    .err()
    .expect("concurrent path mutation during open_conn must fail closed");
    assert!(
        matches!(&err, LedgerError::Integrity(m) if m == "read-only ledger path changed concurrently during open"),
        "unexpected error on concurrent open mutation: {err:?}"
    );
    assert!(
        dropped.load(Ordering::SeqCst),
        "conn must be dropped immediately"
    );
    let registry = lock_registry(active_handles());
    assert_eq!(registry.active_count_by_id(&orig_id), 0);
}

#[test]
fn open_read_only_guarded_rejects_concurrent_path_replacement_and_drops_conn() {
    let dir = TempDir::new().unwrap();

    // Unix verifies immutable `(st_dev, st_ino)` identity as well as symlink substitution.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let other_db = write_valid_header_file(&dir.path().join("other.sqlite"));
        let swap_inode = write_valid_header_file(&dir.path().join("swap_inode.sqlite"));
        assert_concurrent_open_rejected(&swap_inode, |path| {
            let replacement = dir.path().join("replacement_inode.sqlite");
            write_valid_header_file(&replacement);
            fs::rename(&replacement, path).unwrap();
        });

        let swap_sym = write_valid_header_file(&dir.path().join("swap_symlink.sqlite"));
        assert_concurrent_open_rejected(&swap_sym, |path| {
            fs::remove_file(path).unwrap();
            symlink(&other_db, path).unwrap();
        });
    }

    // Windows post-open check rejects symlink substitution when symlink privileges are enabled
    // (without claiming Unix inode-level identity on non-Unix platforms).
    #[cfg(windows)]
    {
        use std::os::windows::fs::symlink_file;

        let other_db = write_valid_header_file(&dir.path().join("other_win.sqlite"));
        let probe_sym = dir.path().join("probe_win_symlink.sqlite");
        if symlink_file(&other_db, &probe_sym).is_ok() {
            let _ = fs::remove_file(&probe_sym);
            let swap_sym = write_valid_header_file(&dir.path().join("swap_win_symlink.sqlite"));
            assert_concurrent_open_rejected(&swap_sym, |path| {
                fs::remove_file(path).unwrap();
                symlink_file(&other_db, path).unwrap();
            });
        }
    }

    // Portable post-open checks (Unix and non-Unix): concurrent unlink and directory substitution.
    let unlink_db = write_valid_header_file(&dir.path().join("unlink_during_open.sqlite"));
    assert_concurrent_open_rejected(&unlink_db, |path| {
        fs::remove_file(path).unwrap();
    });

    let dir_db = write_valid_header_file(&dir.path().join("dir_during_open.sqlite"));
    assert_concurrent_open_rejected(&dir_db, |path| {
        fs::remove_file(path).unwrap();
        fs::create_dir(path).unwrap();
    });
}

#[test]
fn file_identity_and_post_open_check_tolerate_in_place_file_growth() {
    use std::io::Write;

    let dir = TempDir::new().unwrap();
    let growing_db = write_valid_header_file(&dir.path().join("growing.sqlite"));
    let id_before = FileIdentity::from_path(&growing_db).unwrap();

    // Growing the same file during open (e.g. concurrent page write / schema init) must never
    // mutate `FileIdentity` or trigger a spurious post-open Integrity error or refcount leak.
    let ((), guard) = open_read_only_guarded(&growing_db, |path| {
        let mut f = fs::OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(&[0u8; 4096]).unwrap();
        Ok(())
    })
    .unwrap();
    let id_after = FileIdentity::from_path(&growing_db).unwrap();
    assert_eq!(id_before, id_after);
    assert_eq!(active_handle_count(&growing_db), 1);
    drop(guard);
    assert_eq!(active_handle_count(&growing_db), 0);
}

#[cfg(unix)]
#[test]
fn cached_rollback_journal_fd_rewinds_to_start_on_repeated_clean_probes() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db = write_valid_header_file(&dir.path().join("rewind_db.sqlite"));
    let journal = dir.path().join("rewind_db.sqlite-journal");
    fs::write(&journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();

    let ((), writer_guard) = open_writable_guarded_in(reg, &db, || Ok(())).unwrap();

    let first = probe_rollback_journal_once(reg, &journal, ReadCaller::Open).unwrap();
    assert_eq!(first, JournalProbe::Clean);
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), 1);

    // Second probe hits deferred_fds cache and MUST rewind via seek(SeekFrom::Start(0));
    // without rewind, read_exact hits EOF and misclassifies the clean journal as Hot.
    let second = probe_rollback_journal_once(reg, &journal, ReadCaller::Open).unwrap();
    assert_eq!(second, JournalProbe::Clean);
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), 1);

    // In-place update to non-zero hot bytes is observed via the rewound cached fd.
    fs::write(&journal, [0xd9u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
    let third = probe_rollback_journal_once(reg, &journal, ReadCaller::Open).unwrap();
    assert_eq!(third, hot_stamp(28, &[0xd9; ROLLBACK_JOURNAL_HDR_LEN]));
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), 1);

    drop(writer_guard);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
}

#[cfg(unix)]
#[test]
fn journal_generations_beside_a_writable_handle_never_exhaust_the_fd_cap() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db = write_valid_header_file(&dir.path().join("generations.sqlite"));
    let journal = dir.path().join("generations.sqlite-journal");
    let ((), writer_guard) = open_writable_guarded_in(reg, &db, || Ok(())).unwrap();

    for generation in 0..=MAX_DEFERRED_FDS + 5 {
        fs::write(&journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
        let probe = probe_rollback_journal_once(reg, &journal, ReadCaller::Open);
        assert!(
            matches!(probe, Ok(JournalProbe::Clean)),
            "journal generation {generation} must be probed without a cap error, got: {probe:?}"
        );
        fs::remove_file(&journal).unwrap();
    }

    drop(writer_guard);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
}

#[cfg(unix)]
#[test]
fn reader_journal_at_the_full_cap_is_retained_while_linked_and_released_once_unlinked() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db = write_valid_header_file(&dir.path().join("reader_cap.sqlite"));
    let journal = dir.path().join("reader_cap.sqlite-journal");
    let other_journal = dir.path().join("other.sqlite-journal");
    let probe = |path: &Path, caller| probe_rollback_journal_once(reg, path, caller);
    let retained = || {
        let state = reg.lock().unwrap();
        (state.total_deferred_fds(), state.reader_journal_fds.len())
    };

    let ((), writer_guard) = open_writable_guarded_in(reg, &db, || Ok(())).unwrap();
    for i in 0..MAX_DEFERRED_FDS {
        let fill = write_valid_header_file(&dir.path().join(format!("reader_cap_fill_{i}.sqlite")));
        drop(open_read_only_guarded_in(reg, &fill, |_| Ok(())).unwrap());
    }
    assert_eq!(retained(), (MAX_DEFERRED_FDS, 0));

    // At the full cap a new open is refused, while an open reader probes and retains the journal.
    fs::write(&journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
    fs::write(&other_journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
    assert_deferred_fd_cap_err(probe(&journal, ReadCaller::Open));
    let calls_before = raw_open_calls();
    for _ in 0..2 {
        let clean = probe(&journal, ReadCaller::Reader).unwrap();
        assert_eq!(clean, JournalProbe::Clean);
    }
    assert_eq!(
        raw_open_calls(),
        calls_before + 1,
        "the retained fd is reused"
    );
    assert_eq!(retained(), (MAX_DEFERRED_FDS, 1));
    assert_deferred_fd_cap_err(probe(&other_journal, ReadCaller::Open));

    // The linked journal stays retained by later probes, and is released once unlinked.
    probe(&other_journal, ReadCaller::Reader).unwrap();
    assert_eq!(retained(), (MAX_DEFERRED_FDS, 2));
    fs::remove_file(&journal).unwrap();
    probe(&other_journal, ReadCaller::Reader).unwrap();
    assert_eq!(retained(), (MAX_DEFERRED_FDS, 1));

    drop(writer_guard);
    assert_eq!(retained(), (0, 0));
}

#[cfg(unix)]
#[test]
fn journal_retained_by_an_open_reader_is_reused_and_never_closed_early() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db = write_valid_header_file(&dir.path().join("kept.sqlite"));
    let journal = dir.path().join("kept.sqlite-journal");
    let retained = || {
        let state = reg.lock().unwrap();
        let journals = state.reader_journal_fds.values().sum::<usize>();
        (state.total_deferred_fds(), journals)
    };

    let ((), writer_guard) = open_writable_guarded_in(reg, &db, || Ok(())).unwrap();
    let ((), ro) = open_read_only_guarded_in(reg, &db, |_| Ok(())).unwrap();
    fs::write(&journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
    probe_rollback_journal_once(reg, &journal, ReadCaller::Reader).unwrap();
    assert_eq!(retained(), (0, 1));
    drop(writer_guard);
    assert_eq!(retained(), (0, 1), "another handle is still open");

    let calls_before = raw_open_calls();
    probe_rollback_journal_once(reg, &journal, ReadCaller::Open).unwrap();
    assert_eq!(raw_open_calls(), calls_before);

    // A path swapped to the retained journal between lookup and open yields a second descriptor of
    // that inode. No writer is active, so only the reader set keeps it from being closed.
    for (caller, journals) in [(ReadCaller::Open, 2), (ReadCaller::Reader, 3)] {
        let swapped = dir.path().join("swapped.sqlite-journal");
        fs::write(&swapped, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
        probe_rollback_journal_open_with_opener(reg, &swapped, false, caller, |path| {
            fs::remove_file(path)?;
            fs::hard_link(&journal, path)?;
            open_no_follow_read_only(path)
        })
        .unwrap();
        fs::remove_file(&swapped).unwrap();
        assert_eq!(retained(), (0, journals), "{caller:?}");
    }

    // A file that an open handle counts is kept even when no path reaches it any more.
    let alias = dir.path().join("alias.sqlite-journal");
    fs::hard_link(&db, &alias).unwrap();
    assert!(matches!(
        probe_rollback_journal_once(reg, &alias, ReadCaller::Reader),
        Err(LedgerError::Integrity(_))
    ));
    assert_eq!(retained(), (0, 4));
    fs::remove_file(&alias).unwrap();
    fs::remove_file(&db).unwrap();
    probe_rollback_journal_once(reg, &journal, ReadCaller::Reader).unwrap();
    assert_eq!(retained(), (0, 4));

    drop(ro);
    assert_eq!(retained(), (0, 0));
}

#[cfg(unix)]
#[test]
fn cached_rollback_journal_probe_succeeds_at_deferred_fd_ceiling() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db_a = write_valid_header_file(&dir.path().join("db_a.sqlite"));
    let db_b = write_valid_header_file(&dir.path().join("db_b.sqlite"));
    let db_new = write_valid_header_file(&dir.path().join("db_new.sqlite"));
    let journal = dir.path().join("cached_db.sqlite-journal");
    fs::write(&journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();

    let ((), ro_a) = open_read_only_guarded_in(reg, &db_a, |_| Ok(())).unwrap();
    let ((), w_b) = open_writable_guarded_in(reg, &db_b, || Ok(())).unwrap();

    // Cache the clean rollback journal fd while a writer is active (1 of 64).
    assert_eq!(
        probe_rollback_journal_once(reg, &journal, ReadCaller::Open).unwrap(),
        JournalProbe::Clean
    );
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), 1);

    // Fill the remaining 63 slots to reach MAX_DEFERRED_FDS (64), then drop the writer.
    for i in 1..MAX_DEFERRED_FDS {
        let fill = write_valid_header_file(&dir.path().join(format!("jrnl_cap_fill_{i}.sqlite")));
        let ((), ro_fill) = open_read_only_guarded_in(reg, &fill, |_| Ok(())).unwrap();
        drop(ro_fill);
    }
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);
    drop(w_b);
    assert_eq!(reg.lock().unwrap().active_writers, 0);

    // Trigger an inode-swap race to push retained descriptors to the hard ceiling (65).
    {
        let res = inspect_sqlite_header_with_opener(reg, &db_new, |path| {
            fs::remove_file(path)?;
            fs::hard_link(&db_a, path)?;
            open_no_follow_read_only(path)
        });
        assert_deferred_fd_cap_err(res);
        assert_eq!(
            reg.lock().unwrap().total_deferred_fds(),
            MAX_DEFERRED_FDS + 1
        );
    }

    // Probing the cached clean rollback journal at 65 MUST hit the cache before capacity checks,
    // returning Clean with zero additional raw opens and an unchanged descriptor count.
    let calls_before = raw_open_calls();
    let probe = probe_rollback_journal_once(reg, &journal, ReadCaller::Open).unwrap();
    assert_eq!(probe, JournalProbe::Clean);
    assert_eq!(raw_open_calls(), calls_before);
    assert_eq!(
        reg.lock().unwrap().total_deferred_fds(),
        MAX_DEFERRED_FDS + 1
    );

    drop(ro_a);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
}

#[cfg(unix)]
fn assert_deferred_fd_cap_err<T>(res: Result<T, LedgerError>) {
    assert!(matches!(
        res,
        Err(LedgerError::Storage(ref m)) if m.contains("deferred raw-open fd cap (64)")
    ));
}

#[cfg(unix)]
fn assert_cached_header_probe_at_cap(reg: &Mutex<ActiveHandleRegistry>, db_path: &Path) {
    let calls_before = raw_open_calls();
    let id = inspect_sqlite_header(reg, db_path).unwrap();
    assert_eq!(id, FileIdentity::from_path(db_path).unwrap());
    assert_eq!(raw_open_calls(), calls_before);
    assert_eq!(
        reg.lock().unwrap().total_deferred_fds(),
        MAX_DEFERRED_FDS + 1
    );
}

#[cfg(unix)]
#[test]
fn inode_change_before_open_cannot_exceed_deferred_fd_cap() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db_a = write_valid_header_file(&dir.path().join("db_a.sqlite"));
    let db_b = write_valid_header_file(&dir.path().join("db_b.sqlite"));
    let db_new = write_valid_header_file(&dir.path().join("db_new.sqlite"));
    let db_other = write_valid_header_file(&dir.path().join("db_other.sqlite"));
    let journal_new = dir.path().join("db_new.sqlite-journal");
    fs::write(&journal_new, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();

    // Saturate deferred_fds to MAX_DEFERRED_FDS (64) with active_writers == 0 while ro_a stays open.
    let ro_a = saturate_registry_for_reader_only_state(reg, dir.path(), &db_a, &db_b);

    // Positive control at 64: stable untracked paths succeed without growing deferred_fds.
    inspect_sqlite_header(reg, &db_new).unwrap();
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);
    assert_eq!(
        probe_rollback_journal_once(reg, &journal_new, ReadCaller::Open).unwrap(),
        JournalProbe::Clean
    );
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);

    // Missing pre-open inode key at 64: Integrity with active_writers == 0, Storage before open with writer.
    let missing = dir.path().join("vanished.sqlite");
    assert!(matches!(
        inspect_sqlite_header(reg, &missing),
        Err(LedgerError::Integrity(_))
    ));
    let ((), w_b2) = open_writable_guarded_in(reg, &db_b, || Ok(())).unwrap();
    {
        let calls_before = raw_open_calls();
        assert_deferred_fd_cap_err(inspect_sqlite_header(reg, &missing));
        assert_eq!(raw_open_calls(), calls_before);
    }
    drop(w_b2);

    // First raced probe at 64: pathname swaps from untracked db_new to tracked db_a before open.
    // File MUST be retained (65, preserving POSIX locks) while returning Storage cap error.
    {
        let res = inspect_sqlite_header_with_opener(reg, &db_new, |path| {
            fs::remove_file(path)?;
            fs::hard_link(&db_a, path)?;
            open_no_follow_read_only(path)
        });
        assert_deferred_fd_cap_err(res);
        assert_eq!(
            reg.lock().unwrap().total_deferred_fds(),
            MAX_DEFERRED_FDS + 1
        );
        // Probing the retained cached header for db_a at 65 succeeds with no raw open.
        assert_cached_header_probe_at_cap(reg, &db_a);
    }

    // Second raced probe at 65: hard ceiling refuses ALL uncached raw opens BEFORE calling open
    // (raw_open_calls unchanged, opener never invoked, total_deferred_fds stays capped at 65).
    let calls_before = raw_open_calls();
    let mut opener_called = false;
    let res = probe_rollback_journal_open_with_opener(
        reg,
        &journal_new,
        false,
        ReadCaller::Open,
        |path| {
            opener_called = true;
            fs::remove_file(path)?;
            fs::hard_link(&db_a, path)?;
            open_no_follow_read_only(path)
        },
    );
    assert_deferred_fd_cap_err(res);
    assert!(
        !opener_called,
        "opener must not be invoked past MAX_DEFERRED_FDS"
    );
    assert_eq!(raw_open_calls(), calls_before);
    assert_eq!(
        reg.lock().unwrap().total_deferred_fds(),
        MAX_DEFERRED_FDS + 1
    );

    // Uncached header probes (untracked or missing) also fail closed BEFORE open while at 65.
    {
        let calls_before = raw_open_calls();
        assert_deferred_fd_cap_err(inspect_sqlite_header(reg, &db_other));
        assert_deferred_fd_cap_err(inspect_sqlite_header(reg, &missing));
        assert_eq!(raw_open_calls(), calls_before);
        assert_eq!(
            reg.lock().unwrap().total_deferred_fds(),
            MAX_DEFERRED_FDS + 1
        );
    }

    drop(ro_a);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
}

#[cfg(unix)]
fn init_real_sqlite_db(path: &Path) -> PathBuf {
    let conn = rusqlite::Connection::open(path).expect("create test sqlite db");
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
        .expect("init test sqlite table");
    drop(conn);
    fs::canonicalize(path).expect("canonicalize test sqlite db")
}

#[cfg(unix)]
fn saturate_registry_for_reader_only_state(
    reg: &'static Mutex<ActiveHandleRegistry>,
    dir: &Path,
    db_a: &Path,
    db_b: &Path,
) -> ActiveHandleGuard {
    let ((), ro_a) = open_read_only_guarded_in(reg, db_a, |_| Ok(())).unwrap();
    let ((), w_b) = open_writable_guarded_in(reg, db_b, || Ok(())).unwrap();
    for i in 0..MAX_DEFERRED_FDS {
        let fill = write_valid_header_file(&dir.join(format!("sat_fill_{i}.sqlite")));
        let ((), ro_fill) = open_read_only_guarded_in(reg, &fill, |_| Ok(())).unwrap();
        drop(ro_fill);
    }
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);
    drop(w_b);
    assert_eq!(reg.lock().unwrap().active_writers, 0);
    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);
    ro_a
}

#[cfg(unix)]
fn assert_preflight_exclusive_lock(db_path: &std::path::Path, expect_locked: bool) {
    crate::lock_probe_test_util::assert_cross_process_lock(
        db_path,
        crate::lock_probe_test_util::LockProbeMode::Exclusive,
        expect_locked,
    );
}

/// The cap must not fail a read on an open handle, and a question without an answer costs reads of
/// the lock table.
#[cfg(target_os = "linux")]
#[test]
fn the_kernel_is_asked_about_a_ledger_at_the_full_descriptor_cap() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db = init_real_sqlite_db(&dir.path().join("asked.sqlite"));
    let filler = write_valid_header_file(&dir.path().join("filler.sqlite"));
    let _reader = saturate_registry_for_reader_only_state(reg, dir.path(), &db, &filler);
    let file = regular_file_inode(&fs::metadata(&db).unwrap()).unwrap();
    for _ in 0..2 {
        let answer = other_process_writes_in(reg, &db, file, open_no_follow_read_only);
        assert_eq!(answer, Ok(Some(false)));
    }
    let state = reg.lock().unwrap();
    assert_eq!(state.total_deferred_fds(), MAX_DEFERRED_FDS);
    assert_eq!(state.reader_journal_fds.values().sum::<usize>(), 1);
}

/// Closing the descriptor that a question was asked on would drop the lock of `writer`.
#[cfg(target_os = "linux")]
#[test]
fn asking_the_kernel_about_a_ledger_drops_no_lock_of_this_process_and_opens_it_once() {
    use std::os::unix::fs::MetadataExt;
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db = init_real_sqlite_db(&dir.path().join("asked.sqlite"));
    let other = init_real_sqlite_db(&dir.path().join("other.sqlite"));
    let file = |path: &Path| {
        let meta = fs::metadata(path).unwrap();
        (meta.dev(), meta.ino())
    };
    let ((), reader) = open_read_only_guarded_in(reg, &db, |_| Ok(())).unwrap();
    let writer = rusqlite::Connection::open(&db).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
    assert_preflight_exclusive_lock(&db, true);

    let calls_before = raw_open_calls();
    for _ in 0..3 {
        let answer = other_process_writes_in(reg, &db, file(&db), open_no_follow_read_only);
        assert_eq!(
            answer,
            Ok(Some(false)),
            "a lock of this process is not reported"
        );
    }
    assert_eq!(raw_open_calls(), calls_before + 1);
    assert_preflight_exclusive_lock(&db, true);

    // A path without a file says nothing. One that names another file ends the questions.
    let gone = dir.path().join("gone.sqlite");
    let unopened = |_: &Path| -> io::Result<File> { panic!("nothing to open") };
    assert_eq!(
        other_process_writes_in(reg, &gone, (0, 0), unopened),
        Ok(None)
    );
    assert_eq!(
        other_process_writes_in(reg, &other, (0, 0), unopened),
        Err(PathReplaced)
    );
    // Replaced after the check, by a file that is in use: closing it would drop the lock.
    let named = file(&other);
    let replaced = other_process_writes_in(reg, &other, named, |path| {
        fs::remove_file(path)?;
        fs::hard_link(&db, path)?;
        open_no_follow_read_only(path)
    });
    assert_eq!(replaced, Err(PathReplaced));
    assert_preflight_exclusive_lock(&db, true);

    writer.execute_batch("ROLLBACK;").unwrap();
    drop(writer);
    drop(reader);
    let state = reg.lock().unwrap();
    assert!(state.reader_journal_fds.is_empty() && state.deferred_fds.is_empty());
}

#[cfg(unix)]
#[test]
fn inode_swap_at_deferred_fd_cap_retains_fd_and_preserves_posix_lock() {
    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db_a = init_real_sqlite_db(&dir.path().join("cap_lock_a.sqlite"));
    let db_b = write_valid_header_file(&dir.path().join("cap_lock_b.sqlite"));
    let db_new = write_valid_header_file(&dir.path().join("cap_lock_new.sqlite"));
    let db_new2 = write_valid_header_file(&dir.path().join("cap_lock_new2.sqlite"));
    let journal_new = dir.path().join("cap_lock_new.sqlite-journal");
    fs::write(&journal_new, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();

    // Phase 1: header-probe inode-swap race at 64 retains fd (65) + lock; second probe refuses before open.
    let ro_a = saturate_registry_for_reader_only_state(reg, dir.path(), &db_a, &db_b);
    let lock_conn = rusqlite::Connection::open(&db_a).unwrap();
    lock_conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
    assert_preflight_exclusive_lock(&db_a, true);
    {
        let res = inspect_sqlite_header_with_opener(reg, &db_new, |path| {
            fs::remove_file(path)?;
            fs::hard_link(&db_a, path)?;
            open_no_follow_read_only(path)
        });
        assert_deferred_fd_cap_err(res);
    }
    assert_preflight_exclusive_lock(&db_a, true);
    assert_cached_header_probe_at_cap(reg, &db_a);

    let calls_before = raw_open_calls();
    let mut j_opened = false;
    let j_blocked = probe_rollback_journal_open_with_opener(
        reg,
        &journal_new,
        false,
        ReadCaller::Open,
        |path| {
            j_opened = true;
            open_no_follow_read_only(path)
        },
    );
    assert_deferred_fd_cap_err(j_blocked);
    assert!(!j_opened);
    assert_eq!(raw_open_calls(), calls_before);
    assert_preflight_exclusive_lock(&db_a, true);
    assert_eq!(
        reg.lock().unwrap().total_deferred_fds(),
        MAX_DEFERRED_FDS + 1
    );

    lock_conn.execute_batch("ROLLBACK;").unwrap();
    drop(lock_conn);
    drop(ro_a);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
    assert_preflight_exclusive_lock(&db_a, false);

    // Phase 2: journal-probe inode-swap race at 64 retains fd (65) + lock; header probe refuses before open.
    let ro_a2 = saturate_registry_for_reader_only_state(reg, dir.path(), &db_a, &db_b);
    let lock_conn2 = rusqlite::Connection::open(&db_a).unwrap();
    lock_conn2.execute_batch("BEGIN IMMEDIATE;").unwrap();
    assert_preflight_exclusive_lock(&db_a, true);
    let j_res = probe_rollback_journal_open_with_opener(
        reg,
        &journal_new,
        false,
        ReadCaller::Open,
        |path| {
            fs::remove_file(path)?;
            fs::hard_link(&db_a, path)?;
            open_no_follow_read_only(path)
        },
    );
    assert_deferred_fd_cap_err(j_res);
    assert_preflight_exclusive_lock(&db_a, true);
    {
        assert_cached_header_probe_at_cap(reg, &db_a);
        let calls_before = raw_open_calls();
        assert_deferred_fd_cap_err(inspect_sqlite_header(reg, &db_new2));
        assert_eq!(raw_open_calls(), calls_before);
        assert_eq!(
            reg.lock().unwrap().total_deferred_fds(),
            MAX_DEFERRED_FDS + 1
        );
    }
    assert_preflight_exclusive_lock(&db_a, true);

    lock_conn2.execute_batch("ROLLBACK;").unwrap();
    drop(lock_conn2);
    drop(ro_a2);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
    assert_preflight_exclusive_lock(&db_a, false);
}

#[cfg(unix)]
#[test]
fn inode_swap_to_deferred_fds_only_inode_retains_fd_and_preserves_posix_lock() {
    use std::os::unix::fs::MetadataExt;

    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db_a = write_valid_header_file(&dir.path().join("def_only_a.sqlite"));
    let db_b = write_valid_header_file(&dir.path().join("def_only_b.sqlite"));
    let db_c = init_real_sqlite_db(&dir.path().join("def_only_c.sqlite"));
    let db_new = write_valid_header_file(&dir.path().join("def_only_new.sqlite"));
    let journal_new = dir.path().join("def_only_new.sqlite-journal");
    fs::write(&journal_new, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();

    let ((), ro_a) = open_read_only_guarded_in(reg, &db_a, |_| Ok(())).unwrap();
    let ((), w_b) = open_writable_guarded_in(reg, &db_b, || Ok(())).unwrap();
    let ((), ro_c) = open_read_only_guarded_in(reg, &db_c, |_| Ok(())).unwrap();
    drop(ro_c);
    drop(w_b);

    let meta_c = fs::metadata(&db_c).unwrap();
    let key_c = (meta_c.dev(), meta_c.ino());
    {
        let state = reg.lock().unwrap();
        assert_eq!(state.active_writers, 0);
        assert!(!state.counts.contains_key(&FileIdentity {
            dev: key_c.0,
            ino: key_c.1
        }));
        assert_eq!(state.deferred_fds.get(&key_c).copied(), Some(1));
    }

    let lock_c = rusqlite::Connection::open(&db_c).unwrap();
    lock_c.execute_batch("BEGIN IMMEDIATE;").unwrap();
    assert_preflight_exclusive_lock(&db_c, true);

    {
        let id = inspect_sqlite_header_with_opener(reg, &db_new, |path| {
            fs::remove_file(path)?;
            fs::hard_link(&db_c, path)?;
            open_no_follow_read_only(path)
        })
        .unwrap();
        assert_eq!(
            id,
            FileIdentity {
                dev: key_c.0,
                ino: key_c.1
            }
        );
    }
    assert_preflight_exclusive_lock(&db_c, true);
    assert_eq!(
        reg.lock().unwrap().deferred_fds.get(&key_c).copied(),
        Some(2)
    );

    let j_err = probe_rollback_journal_open_with_opener(
        reg,
        &journal_new,
        false,
        ReadCaller::Open,
        |path| {
            fs::remove_file(path)?;
            fs::hard_link(&db_c, path)?;
            open_no_follow_read_only(path)
        },
    )
    .unwrap_err();
    assert!(matches!(j_err, LedgerError::Integrity(_)));
    assert_preflight_exclusive_lock(&db_c, true);
    assert_eq!(
        reg.lock().unwrap().deferred_fds.get(&key_c).copied(),
        Some(3)
    );

    lock_c.execute_batch("ROLLBACK;").unwrap();
    drop(lock_c);
    drop(ro_a);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
    assert_preflight_exclusive_lock(&db_c, false);
}

#[cfg(unix)]
#[test]
fn saturated_deferred_fds_after_writer_drop_classifies_symlink_and_fifo_journal_as_integrity() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let db_a = write_valid_header_file(&dir.path().join("cls_a.sqlite"));
    let db_b = write_valid_header_file(&dir.path().join("cls_b.sqlite"));
    let db_new = write_valid_header_file(&dir.path().join("cls_new.sqlite"));
    let journal_new = dir.path().join("cls_new.sqlite-journal");
    let zero_target = dir.path().join("zero_target.journal");
    fs::write(&zero_target, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();

    let ro_a = saturate_registry_for_reader_only_state(reg, dir.path(), &db_a, &db_b);

    symlink(&zero_target, &journal_new).unwrap();
    let sym_res = open_read_only_guarded_in(reg, &db_new, |_| Ok(()));
    assert!(
        matches!(&sym_res, Err(LedgerError::Integrity(m)) if m.contains("symlink")),
        "expected symlink Integrity error with saturated deferred_fds after writer drop"
    );
    let sym_probe_err =
        probe_rollback_journal_once(reg, &journal_new, ReadCaller::Open).unwrap_err();
    assert!(
        matches!(&sym_probe_err, LedgerError::Integrity(m) if m.contains("symlink")),
        "expected symlink Integrity error from probe_rollback_journal_once, got: {sym_probe_err:?}"
    );
    fs::remove_file(&journal_new).unwrap();

    if assert_supported_unix_open_flag(UNIX_O_NONBLOCK, "UNIX_O_NONBLOCK") {
        let mkfifo_status = Command::new("mkfifo").arg(&journal_new).status().unwrap();
        assert!(mkfifo_status.success(), "mkfifo must succeed");

        let fifo_guarded_res = open_read_only_guarded_in(reg, &db_new, |_| Ok(()));
        assert!(
            matches!(&fifo_guarded_res, Err(LedgerError::Integrity(m)) if m.contains("invalid non-file")),
            "expected FIFO Integrity error from open_read_only_guarded_in"
        );

        let fifo_path = journal_new.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let open_err = probe_rollback_journal_open_with_opener(
                reg,
                &fifo_path,
                false,
                ReadCaller::Open,
                open_no_follow_read_only,
            );
            let hdr_err = inspect_sqlite_header(reg, &fifo_path);
            let _ = tx.send((open_err, hdr_err));
        });
        let (open_res, hdr_res) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("FIFO probe timed out");
        handle.join().unwrap();

        assert!(
            matches!(&open_res, Err(LedgerError::Integrity(m)) if m.contains("invalid non-file")),
            "expected FIFO Integrity error from probe_rollback_journal_open_with_opener, got: {open_res:?}"
        );
        assert!(
            matches!(&hdr_res, Err(LedgerError::Integrity(m)) if m.contains("not a regular file")),
            "expected FIFO Integrity error from inspect_sqlite_header, got: {hdr_res:?}"
        );
        fs::remove_file(&journal_new).unwrap();
    }

    assert_eq!(reg.lock().unwrap().total_deferred_fds(), MAX_DEFERRED_FDS);
    drop(ro_a);
    assert!(reg.lock().unwrap().deferred_fds.is_empty());
}

#[test]
fn map_read_only_stat_error_distinguishes_permission_denied_from_other_errors() {
    let path = Path::new("/tmp/ledger.sqlite");
    let perm_err = map_read_only_stat_error(
        path,
        &io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
    );
    assert!(
        matches!(perm_err, LedgerError::Storage(ref msg) if msg.contains("permission denied stating read-only ledger")),
        "expected Storage for PermissionDenied stat error, got: {perm_err:?}"
    );
    let missing_err =
        map_read_only_stat_error(path, &io::Error::new(io::ErrorKind::NotFound, "missing"));
    assert!(
        matches!(missing_err, LedgerError::Integrity(ref msg) if msg.contains("failed to stat read-only ledger")),
        "expected Integrity for non-permission stat error, got: {missing_err:?}"
    );
}

#[cfg(unix)]
#[test]
fn stat_read_only_regular_file_maps_permission_denied_at_symlink_metadata_to_storage() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreMode(PathBuf, u32);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
        }
    }

    static REG: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();
    let reg = REG.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()));

    let dir = TempDir::new().unwrap();
    let restricted_dir = dir.path().join("stat_restricted_dir");
    fs::create_dir(&restricted_dir).unwrap();
    let db = write_valid_header_file(&restricted_dir.join("ledger.sqlite"));
    let canonical = fs::canonicalize(&db).unwrap();

    let restore = RestoreMode(restricted_dir.clone(), 0o700);
    fs::set_permissions(&restricted_dir, fs::Permissions::from_mode(0o000)).unwrap();
    match fs::symlink_metadata(&canonical) {
        Ok(_) => return, // Root / CAP_DAC_OVERRIDE bypasses 0o000 parent dir permissions.
        Err(err) => assert_eq!(err.kind(), io::ErrorKind::PermissionDenied),
    }

    let stat_err = stat_read_only_regular_file(&canonical).unwrap_err();
    assert!(
        matches!(stat_err, LedgerError::Storage(ref msg) if msg.contains("permission denied stating read-only ledger")),
        "stat_read_only_regular_file must map symlink_metadata PermissionDenied to Storage, got: {stat_err:?}"
    );

    let Err(open_err) = open_read_only_guarded_in(reg, &canonical, |_| Ok(())) else {
        panic!("open_read_only_guarded_in must fail on 0o000 parent dir");
    };
    assert!(
        matches!(open_err, LedgerError::Storage(ref msg) if msg.contains("permission denied stating read-only ledger")),
        "open_read_only_guarded_in must surface stat PermissionDenied as Storage, got: {open_err:?}"
    );

    drop(restore);
    fs::remove_file(&canonical).unwrap();
    let missing_err = stat_read_only_regular_file(&canonical).unwrap_err();
    assert!(
        matches!(missing_err, LedgerError::Integrity(ref msg) if msg.contains("failed to stat read-only ledger")),
        "missing canonical path at stat must remain Integrity, got: {missing_err:?}"
    );
}

#[cfg(unix)]
#[test]
fn descriptor_shortage_is_storage_at_every_raw_open_and_another_error_stays_integrity() {
    const ENFILE: i32 = 23;
    const EMFILE: i32 = 24;
    const EIO: i32 = 5;

    let dir = TempDir::new().unwrap();
    let reg: &'static Mutex<ActiveHandleRegistry> = Box::leak(Box::default());
    let db = write_valid_header_file(&dir.path().join("shortage.sqlite"));
    let journal = append_suffix(&db, "-journal");
    fs::write(&journal, [0u8; ROLLBACK_JOURNAL_HDR_LEN]).unwrap();
    for (raw, storage) in [(ENFILE, true), (EMFILE, true), (EIO, false)] {
        let refused = |_: &Path| Err(io::Error::from_raw_os_error(raw));
        let probe = |is_symlink, caller| {
            probe_rollback_journal_open_with_opener(reg, &journal, is_symlink, caller, refused)
                .unwrap_err()
        };
        let unread = "cannot read non-empty rollback journal";
        let symlink = if storage {
            unread
        } else {
            "symlink rollback journal"
        };
        let header = inspect_sqlite_header_with_opener(reg, &db, refused).unwrap_err();
        for (err, start) in [
            (probe(false, ReadCaller::Open), unread),
            (probe(false, ReadCaller::Reader), unread),
            (probe(true, ReadCaller::Open), symlink),
            (probe(true, ReadCaller::Reader), symlink),
            (header, "failed to open read-only ledger"),
        ] {
            let (LedgerError::Storage(text) | LedgerError::Integrity(text)) = &err else {
                panic!("raw error {raw}: unexpected category {err:?}");
            };
            assert!(text.starts_with(start), "raw error {raw}: {err:?}");
            assert!(text.contains(&format!("os error {raw}")), "{err:?}");
            assert_eq!(
                matches!(err, LedgerError::Storage(_)),
                storage,
                "raw error {raw}: {err:?}"
            );
        }
    }
}

#[test]
fn interrupted_journal_header_read_is_resumed_and_another_read_error_is_integrity() {
    let journal = Path::new("interrupted.sqlite-journal");
    let mut answers = [Ok(20), Err(io::ErrorKind::Interrupted), Ok(8)].into_iter();
    let probe = read_rollback_journal_header(28, journal, |buf| {
        let answer = answers.next().expect("the header is complete");
        buf[..answer.unwrap_or(0)].fill(0);
        answer.map_err(io::Error::from)
    });
    assert_eq!(probe.unwrap(), JournalProbe::Clean);
    assert_eq!(answers.next(), None, "every answer must have been used");

    let mut reads = 0;
    let failed = read_rollback_journal_header(28, journal, |_| {
        reads += 1;
        Err(io::Error::other("bad sector"))
    });
    let expected =
        "cannot read non-empty rollback journal 'interrupted.sqlite-journal': bad sector";
    assert!(
        matches!(&failed, Err(LedgerError::Integrity(m)) if m == expected),
        "expected Integrity '{expected}', got: {failed:?}"
    );
    assert_eq!(reads, 1);
}

#[test]
fn descriptor_check_refuses_no_answer_while_a_descriptor_is_free() {
    use crate::preflight_open::{require_free_descriptor, NULL_DEVICE};

    let dir = TempDir::new().unwrap();
    let journal = Path::new("checked.sqlite-journal");
    let absent = dir.path().join("absent");
    let under_a_file = write_valid_header_file(&dir.path().join("file")).join("child");
    for null_device in [Path::new(NULL_DEVICE), &absent, &under_a_file] {
        let checked = require_free_descriptor(journal, null_device);
        assert!(checked.is_ok(), "{}: {checked:?}", null_device.display());
    }
    assert!(File::open(NULL_DEVICE).is_ok(), "the device must exist");
}

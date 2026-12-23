//! Read-only evidence about who holds SQLite's locks on a ledger file.
//!
//! A listed `WRITE` lock always establishes a writer. A missing entry establishes that none exists
//! only on Linux, in the initial PID namespace, and when the same table lists the reader's own
//! SHARED lock on the same file. The kernel hides locks of processes that the `/proc` mount cannot
//! see, and some filesystems list another device than `stat` returns.

use std::path::PathBuf;

use crate::LedgerError;

/// What the lock table establishes about a writer of one ledger file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "only the Linux lock table can answer more than Unprovable"
    )
)]
pub(crate) enum WriterLock {
    /// A writer's lock is listed.
    Held,
    /// No writer's lock is listed, and the same read proves that one would be.
    Absent,
    /// This environment can never prove absence: no file identity, no table or namespace link, or
    /// another PID namespace.
    Unprovable,
    /// Absence could be proven here, but no read listed the SHARED lock that the caller holds. One
    /// such answer says nothing, because a read of a changing table can omit any entry.
    OwnLockMissed,
    /// Absence could be proven here, but the caller holds no SHARED lock that a read could list.
    NoReadLock,
}

/// Where lock evidence is read from. `open_read_only` uses the system paths; only tests use others.
#[derive(Debug, Clone)]
#[cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "only the Linux lookup reads the evidence paths")
)]
pub(crate) struct LockSource {
    pub(crate) pid_namespace: PathBuf,
    pub(crate) lock_table: PathBuf,
}

impl LockSource {
    pub(crate) fn system() -> Self {
        Self {
            pid_namespace: PathBuf::from("/proc/self/ns/pid"),
            lock_table: PathBuf::from("/proc/locks"),
        }
    }

    /// Looks up the writer of the file with this device and inode. `shared_held` says whether the
    /// caller holds SQLite's SHARED lock during the call, so its own entry must be listed.
    #[cfg(target_os = "linux")]
    pub(crate) fn writer_of(
        &self,
        file: Option<(u64, u64)>,
        shared_held: bool,
    ) -> Result<WriterLock, LedgerError> {
        let Some(file) = file else {
            return Ok(WriterLock::Unprovable);
        };
        table::lookup(self, file, shared_held)
    }

    /// No lock table exists on this target, so a writer is never established.
    #[cfg(not(target_os = "linux"))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature is shared with the Linux lookup, which reads files"
    )]
    pub(crate) fn writer_of(
        &self,
        _file: Option<(u64, u64)>,
        _shared_held: bool,
    ) -> Result<WriterLock, LedgerError> {
        Ok(WriterLock::Unprovable)
    }
}

#[cfg(target_os = "linux")]
mod table {
    use std::fs;
    use std::io;
    use std::ops::RangeInclusive;
    use std::path::Path;

    use super::{LockSource, WriterLock};
    use crate::LedgerError;

    /// Link value of the initial PID namespace: `PID_NS_INIT_INO` (`0xEFFFFFFC`) in
    /// `linux/nsfs.h`. Only that namespace sees the locks of every local process.
    const INITIAL_PID_NAMESPACE: &str = "pid:[4026531836]";
    /// SQLite's pending, reserved and shared lock bytes.
    const LOCK_BYTES: RangeInclusive<u64> = 0x4000_0000..=0x4000_01FF;
    const SHARED_BYTES: RangeInclusive<u64> = 0x4000_0002..=0x4000_01FF;
    /// One read returns about a page of the table, so a changing table can hide an entry.
    const MAX_READS: usize = 3;

    pub(super) fn lookup(
        source: &LockSource,
        file: (u64, u64),
        shared_held: bool,
    ) -> Result<WriterLock, LedgerError> {
        let namespace = available(&source.pid_namespace, fs::read_link(&source.pid_namespace))?;
        let sees_every_process =
            namespace.is_some_and(|link| link.as_os_str() == INITIAL_PID_NAMESPACE);
        classify_reads(file, sees_every_process, shared_held, || {
            available(&source.lock_table, fs::read_to_string(&source.lock_table))
        })
    }

    /// `None` when the evidence does not exist or may not be read. Any other error is reported.
    fn available<T>(path: &Path, read: io::Result<T>) -> Result<Option<T>, LedgerError> {
        match read {
            Ok(value) => Ok(Some(value)),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(LedgerError::Storage(format!(
                "cannot read lock evidence '{}': {err}",
                path.display()
            ))),
        }
    }

    pub(super) fn classify_reads(
        file: (u64, u64),
        sees_every_process: bool,
        shared_held: bool,
        mut read_table: impl FnMut() -> Result<Option<String>, LedgerError>,
    ) -> Result<WriterLock, LedgerError> {
        let own_pid = i64::from(std::process::id());
        for _ in 0..MAX_READS {
            let Some(table) = read_table()? else {
                return Ok(WriterLock::Unprovable);
            };
            let locks: Vec<Lock> = table
                .lines()
                .filter_map(parse_lock)
                .filter(|lock| lock.file == file)
                .collect();
            if locks
                .iter()
                .any(|lock| lock.write && lock.intersects(&LOCK_BYTES))
            {
                return Ok(WriterLock::Held);
            }
            if !sees_every_process {
                return Ok(WriterLock::Unprovable);
            }
            if locks.iter().any(|lock| {
                lock.posix_pid == Some(own_pid) && !lock.write && lock.intersects(&SHARED_BYTES)
            }) {
                return Ok(WriterLock::Absent);
            }
            if !shared_held {
                return Ok(WriterLock::NoReadLock);
            }
        }
        Ok(WriterLock::OwnLockMissed)
    }

    /// One granted byte-range lock.
    struct Lock {
        /// Owner of a `POSIX` lock. `OFDLCK` entries name no process.
        posix_pid: Option<i64>,
        write: bool,
        file: (u64, u64),
        first: u64,
        last: u64,
    }

    impl Lock {
        fn intersects(&self, bytes: &RangeInclusive<u64>) -> bool {
            self.first <= *bytes.end() && self.last >= *bytes.start()
        }
    }

    /// Parses `1: POSIX  ADVISORY  WRITE 42 fc:01:7864448 1073741825 1073741825`. Blocked waiters
    /// (`1: -> POSIX ...`), other lock types and malformed lines give `None`.
    fn parse_lock(line: &str) -> Option<Lock> {
        let mut fields = line.split_whitespace().skip(1);
        let posix = match fields.next()? {
            "POSIX" => true,
            "OFDLCK" => false,
            _ => return None,
        };
        let write = match fields.nth(1)? {
            "WRITE" => true,
            "READ" => false,
            _ => return None,
        };
        let pid: i64 = fields.next()?.parse().ok()?;
        let mut file = fields.next()?.split(':');
        let major = u64::from_str_radix(file.next()?, 16).ok()?;
        let minor = u64::from_str_radix(file.next()?, 16).ok()?;
        let inode = file.next()?.parse().ok()?;
        let first = fields.next()?.parse().ok()?;
        let last = match fields.next()? {
            "EOF" => u64::MAX,
            last => last.parse().ok()?,
        };
        Some(Lock {
            posix_pid: posix.then_some(pid),
            write,
            file: (encode_device(major, minor), inode),
            first,
            last,
        })
    }

    /// Packs the listed major and minor numbers the way `stat` reports `st_dev`.
    fn encode_device(major: u64, minor: u64) -> u64 {
        ((major & !0xfff) << 32) | ((major & 0xfff) << 8) | ((minor & !0xff) << 12) | (minor & 0xff)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::table::classify_reads;
    use super::*;

    /// `fd:103` with inode 77: major 253 and minor 259, which needs more than 8 bits.
    const FILE: (u64, u64) = (0x0010_fd03, 77);

    fn classify(sees_all: bool, tables: &[&str]) -> (WriterLock, usize) {
        let mut reads = 0;
        let answer = classify_reads(FILE, sees_all, true, || {
            let table = tables[reads.min(tables.len() - 1)];
            reads += 1;
            Ok(Some(table.to_string()))
        })
        .unwrap();
        (answer, reads)
    }

    fn own_lock() -> String {
        format!(
            "1: POSIX  ADVISORY  READ  {} fd:103:77 1073741826 1073742335\n",
            std::process::id()
        )
    }

    #[test]
    fn writers_count_whatever_their_process_and_range_within_the_lock_bytes() {
        for line in [
            "2: POSIX  ADVISORY  WRITE 999999 fd:103:77 1073741825 1073741825",
            "2: POSIX  ADVISORY  WRITE 0 fd:103:77 1073741824 1073742335",
            "2: OFDLCK ADVISORY  WRITE -1 fd:103:77 1073742335 1073742335",
            "2: POSIX  ADVISORY  WRITE 5 fd:103:77 0 EOF",
        ] {
            for sees_all in [true, false] {
                let table = format!("{}{line}\n", own_lock());
                assert_eq!(
                    classify(sees_all, &[&table]),
                    (WriterLock::Held, 1),
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn locks_that_are_not_a_writer_of_this_file_do_not_count() {
        for line in [
            "2: POSIX  ADVISORY  READ 999999 fd:103:77 1073741826 1073742335",
            "2: -> POSIX  ADVISORY  WRITE 999999 fd:103:77 1073741824 1073742335",
            "2: FLOCK  ADVISORY  WRITE 999999 fd:103:77 0 EOF",
            "2: POSIX  ADVISORY  WRITE 999999 fd:103:78 1073741824 1073742335",
            "2: POSIX  ADVISORY  WRITE 999999 fd:03:77 1073741824 1073742335",
            "2: POSIX  ADVISORY  WRITE 999999 fc:103:77 1073741824 1073742335",
            "2: POSIX  ADVISORY  WRITE 999999 fd:103:77 0 1073741823",
            "2: POSIX  ADVISORY  WRITE 999999 fd:103:77 1073742336 EOF",
            "2: POSIX  ADVISORY  WRITE",
        ] {
            let table = format!("{}{line}\n", own_lock());
            assert_eq!(classify(true, &[&table]), (WriterLock::Absent, 1), "{line}");
        }
    }

    #[test]
    fn absence_needs_the_initial_namespace_and_the_own_shared_lock() {
        let own = own_lock();
        assert_eq!(classify(true, &[&own]), (WriterLock::Absent, 1));
        assert_eq!(classify(false, &[&own]), (WriterLock::Unprovable, 1));
        assert_eq!(classify(false, &[""]), (WriterLock::Unprovable, 1));
        for (label, table) in [
            ("no entry", String::new()),
            ("another device", own.replace("fd:103:", "fd:104:")),
            ("another inode", own.replace(":77 ", ":78 ")),
            (
                "another process",
                own.replace(&std::process::id().to_string(), "999999"),
            ),
            ("a blocked waiter", own.replace("POSIX", "-> POSIX")),
            (
                "bytes outside the shared range",
                own.replace("1073741826 1073742335", "1073741824 1073741825"),
            ),
        ] {
            assert_eq!(
                classify(true, &[&table]),
                (WriterLock::OwnLockMissed, 3),
                "{label}"
            );
        }
    }

    #[test]
    fn a_table_that_missed_the_own_lock_is_read_again_only_while_shared_is_held() {
        assert_eq!(classify(true, &["", &own_lock()]), (WriterLock::Absent, 2));
        let writer = "2: POSIX  ADVISORY  WRITE 9 fd:103:77 1073741825 1073741825\n";
        assert_eq!(classify(true, &["", writer]), (WriterLock::Held, 2));

        let mut reads = 0;
        let answer = classify_reads(FILE, true, false, || {
            reads += 1;
            Ok(Some(String::new()))
        });
        assert_eq!((answer.unwrap(), reads), (WriterLock::NoReadLock, 1));
    }

    /// Evidence files in `dir`: a namespace link and a table listing the own lock.
    fn proven_source(dir: &TempDir) -> LockSource {
        let source = LockSource {
            pid_namespace: dir.path().join("pid"),
            lock_table: dir.path().join("locks"),
        };
        symlink("pid:[4026531836]", &source.pid_namespace).unwrap();
        std::fs::write(&source.lock_table, own_lock()).unwrap();
        source
    }

    #[test]
    fn missing_or_unreadable_evidence_is_unprovable_and_other_errors_are_storage() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let proven = proven_source(&dir);
        let missing = dir.path().join("missing");
        let writer_of = |source: &LockSource| source.writer_of(Some(FILE), true);
        assert_eq!(writer_of(&proven).unwrap(), WriterLock::Absent);
        assert_eq!(
            proven.writer_of(None, true).unwrap(),
            WriterLock::Unprovable
        );

        let no_table = LockSource {
            lock_table: missing.clone(),
            ..proven.clone()
        };
        assert_eq!(writer_of(&no_table).unwrap(), WriterLock::Unprovable);
        let no_link = LockSource {
            pid_namespace: missing,
            ..proven.clone()
        };
        assert_eq!(writer_of(&no_link).unwrap(), WriterLock::Unprovable);

        let other_namespace = LockSource {
            pid_namespace: dir.path().join("other"),
            ..proven.clone()
        };
        symlink("pid:[4026531837]", &other_namespace.pid_namespace).unwrap();
        assert_eq!(writer_of(&other_namespace).unwrap(), WriterLock::Unprovable);

        for source in [
            LockSource {
                lock_table: dir.path().to_path_buf(),
                ..proven.clone()
            },
            LockSource {
                pid_namespace: dir.path().to_path_buf(),
                ..proven.clone()
            },
        ] {
            let err = writer_of(&source).unwrap_err();
            let named = format!("cannot read lock evidence '{}': ", dir.path().display());
            assert!(
                matches!(&err, LedgerError::Storage(m) if m.starts_with(&named)),
                "expected Storage naming the evidence path, got: {err:?}"
            );
        }

        std::fs::set_permissions(&proven.lock_table, std::fs::Permissions::from_mode(0o000))
            .unwrap();
        if std::fs::File::open(&proven.lock_table).is_err() {
            assert_eq!(writer_of(&proven).unwrap(), WriterLock::Unprovable);
        } else {
            println!("skipped: this user can read a mode 000 file");
        }
    }
}

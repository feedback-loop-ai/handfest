//! Private files and directories of one invocation, and the child processes that use them.
//!
//! Every private item is created exclusively here, keeps the handle it was created through and is
//! removed only by identity. Nothing outside this module opens a second instance of one.

use std::collections::hash_map::RandomState;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Device and inode of a file or directory.
pub(crate) type Identity = (u64, u64);

pub(crate) fn identity(meta: &Metadata) -> Identity {
    (meta.dev(), meta.ino())
}

/// Attributes that must hold for a private file from its creation to its removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Facts {
    regular: bool,
    owner: u32,
    mode: u32,
    links: u64,
}

impl Facts {
    fn of(meta: &Metadata) -> Self {
        Self {
            regular: meta.is_file(),
            owner: meta.uid(),
            mode: meta.mode() & 0o7777,
            links: meta.nlink(),
        }
    }

    fn private(owner: u32) -> Self {
        Self {
            regular: true,
            owner,
            mode: 0o600,
            links: 1,
        }
    }
}

/// Returns `true` if an open file and its name are one file with exactly the `expected` attributes.
fn is_intact(live: &Metadata, named: &Metadata, expected: Facts) -> bool {
    identity(live) == identity(named) && Facts::of(live) == expected && Facts::of(named) == expected
}

/// Requires `opened` to be the file whose name was examined before it was opened.
fn confirm_opened(opened: &File, named: &Metadata) -> io::Result<()> {
    if identity(&opened.metadata()?) != identity(named) {
        return Err(mismatch("signer input changed"));
    }
    Ok(())
}

fn mismatch(what: &'static str) -> io::Error {
    io::Error::other(what)
}

/// One private file with the only instance this process ever opens.
#[derive(Debug)]
pub(crate) struct PrivateFile {
    path: PathBuf,
    file: File,
    owner: u32,
}

impl PrivateFile {
    fn create(path: PathBuf, owner: u32) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self { path, file, owner })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Requires the open file and its name to be the same private regular file.
    pub(crate) fn check(&self) -> io::Result<()> {
        let (live, named) = (self.file.metadata()?, fs::symlink_metadata(&self.path)?);
        if !is_intact(&live, &named, Facts::private(self.owner)) {
            return Err(mismatch("private file attributes"));
        }
        Ok(())
    }

    /// Reads the complete content through the creating handle.
    pub(crate) fn read(&mut self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.file.rewind()?;
        self.file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// Copies everything `input` yields and requires `output` to hold exactly that much.
fn fill(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    let mut bytes = Vec::new();
    input.read_to_end(&mut bytes)?;
    output.write_all(&bytes)?;
    output.flush()
}

/// One owner-only directory created by this invocation, with everything it created inside.
#[derive(Debug)]
pub(crate) struct PrivateDir {
    path: PathBuf,
    handle: File,
    owner: u32,
    files: Vec<PrivateFile>,
}

impl PrivateDir {
    /// Creates a fresh, unpredictably named directory of mode 0700 under `parent`.
    pub(crate) fn create(parent: &Path) -> io::Result<Self> {
        let random = || RandomState::new().build_hasher().finish();
        let path = parent.join(format!(".handfest-{:016x}{:016x}", random(), random()));
        DirBuilder::new().mode(0o700).create(&path)?;
        let handle = File::open(&path).inspect_err(|_| {
            let _ = fs::remove_dir(&path);
        })?;
        let meta = handle.metadata()?;
        let directory = Self {
            path,
            handle,
            owner: meta.uid(),
            files: Vec::new(),
        };
        if meta.mode() & 0o7777 != 0o700 || !directory.is_named() {
            directory.remove()?;
            return Err(mismatch("private directory attributes"));
        }
        Ok(directory)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// User that owns everything this invocation creates.
    pub(crate) const fn owner(&self) -> u32 {
        self.owner
    }

    /// Returns `true` while the directory's name still leads to the directory created here.
    pub(crate) fn is_named(&self) -> bool {
        let live = self.handle.metadata().map(|meta| identity(&meta));
        let named = fs::symlink_metadata(&self.path).map(|meta| identity(&meta));
        matches!((live, named), (Ok(live), Ok(named)) if live == named)
    }

    /// Creates one empty private file and returns its position in this directory.
    pub(crate) fn create_file(&mut self, name: &str) -> io::Result<usize> {
        let file = PrivateFile::create(self.path.join(name), self.owner)?;
        self.files.push(file);
        self.files[self.files.len() - 1].check()?;
        Ok(self.files.len() - 1)
    }

    pub(crate) fn file(&self, index: usize) -> &PrivateFile {
        &self.files[index]
    }

    pub(crate) fn file_mut(&mut self, index: usize) -> &mut PrivateFile {
        &mut self.files[index]
    }

    pub(crate) fn files(&self) -> &[PrivateFile] {
        &self.files
    }

    /// Copies one input into a new private file and returns its position and retained bytes.
    pub(crate) fn capture(&mut self, input: &Path, name: &str) -> io::Result<(usize, Vec<u8>)> {
        let mut source = File::open(input)?;
        self.copy(&mut source, name)
    }

    fn copy(&mut self, source: &mut impl Read, name: &str) -> io::Result<(usize, Vec<u8>)> {
        let index = self.create_file(name)?;
        fill(source, &mut self.files[index].file)?;
        self.files[index].check()?;
        let bytes = self.files[index].read()?;
        Ok((index, bytes))
    }

    /// Captures one signer fixture. An input reachable through a symbolic link or a second hard
    /// link could change under another name, so it is refused.
    pub(crate) fn capture_signer(&mut self, input: &Path, name: &str) -> io::Result<usize> {
        let named = fs::symlink_metadata(input)?;
        if !named.is_file() || named.nlink() != 1 {
            return Err(mismatch("aliased signer input"));
        }
        let mut source = File::open(input)?;
        confirm_opened(&source, &named)?;
        self.copy(&mut source, name).map(|(index, _)| index)
    }

    /// Runs one child to completion with both of its streams in new private files.
    ///
    /// Returns `None` if the child cannot be started. Neither stream reaches the operator.
    pub(crate) fn run(
        &mut self,
        program: &Path,
        args: &[impl AsRef<OsStr>],
    ) -> io::Result<Option<Reply>> {
        let stem = self.files.len();
        let stdout = self.create_file(&format!("child-{stem}.out"))?;
        let stderr = self.create_file(&format!("child-{stem}.err"))?;
        let status = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(self.files[stdout].file.try_clone()?)
            .stderr(self.files[stderr].file.try_clone()?)
            .status();
        let Ok(status) = status else {
            return Ok(None);
        };
        Ok(Some(Reply {
            success: status.success(),
            stdout: self.files[stdout].read()?,
            stderr: self.files[stderr].read()?,
        }))
    }

    /// Closes, removes and confirms the absence of everything created here, then of the directory.
    ///
    /// An entry this invocation did not create is left in place, with the directory that holds it.
    /// Every step is attempted, and the first failure is returned.
    pub(crate) fn remove(self) -> io::Result<()> {
        if !self.is_named() {
            // Another directory has this name now. Nothing in it is looked at.
            return Err(mismatch("private directory was replaced"));
        }
        let live = self.files.iter().filter_map(|one| one.file.metadata().ok());
        let created: Vec<_> = live.map(|meta| identity(&meta)).collect();
        // Identities are compared while the original handles still pin their inodes.
        let is_ours = |path: &PathBuf| {
            fs::symlink_metadata(path).is_ok_and(|meta| created.contains(&identity(&meta)))
        };
        let entries = fs::read_dir(&self.path).into_iter().flatten().flatten();
        let ours: Vec<_> = entries.map(|entry| entry.path()).filter(is_ours).collect();
        let names: Vec<_> = self.files.into_iter().map(|file| file.path).collect();
        drop(self.handle);

        let mut result = Ok(());
        for path in &ours {
            result = result.and(fs::remove_file(path));
        }
        for path in ours.iter().chain(&names) {
            result = result.and(confirm_absent(path));
        }
        result
            .and(fs::remove_dir(&self.path))
            .and(confirm_absent(&self.path))
    }
}

/// Exit status and complete private streams of one child.
#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) success: bool,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Requires a nonfollowing lookup to report that no entry has this name. Any other error leaves
/// the question open and is returned.
pub(crate) fn confirm_absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn private_dir() -> (tempfile::TempDir, PrivateDir) {
        let parent = tempfile::TempDir::new().unwrap();
        let dir = PrivateDir::create(parent.path()).unwrap();
        (parent, dir)
    }

    fn is_empty(dir: &tempfile::TempDir) -> bool {
        fs::read_dir(dir.path()).unwrap().next().is_none()
    }

    fn refusal<T: std::fmt::Debug>(result: io::Result<T>) -> String {
        result.unwrap_err().to_string()
    }

    /// Accepts `space` bytes and then fails like a full device.
    struct Full {
        space: usize,
    }

    impl Write for Full {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.space == 0 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            let taken = bytes.len().min(self.space);
            self.space -= taken;
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_partial_write_is_an_error() {
        let copy = |space| fill(&mut &b"four"[..], &mut Full { space }).map_err(|err| err.kind());
        assert_eq!(copy(4), Ok(()));
        assert_eq!(copy(3), Err(io::ErrorKind::StorageFull));
    }

    #[test]
    fn a_private_file_keeps_its_mode_owner_link_and_identity() {
        let (parent, mut dir) = private_dir();
        let index = dir.create_file("one").unwrap();
        let path = dir.file(index).path().to_path_buf();
        dir.file(index).check().unwrap();
        chmod(&path, 0o640);
        assert_eq!(refusal(dir.file(index).check()), "private file attributes");
        chmod(&path, 0o600);
        fs::hard_link(&path, dir.path().join("two")).unwrap();
        assert_eq!(refusal(dir.file(index).check()), "private file attributes");
        fs::remove_file(dir.path().join("two")).unwrap();
        dir.file(index).check().unwrap();
        fs::rename(&path, parent.path().join("moved")).unwrap();
        File::create(&path).unwrap();
        chmod(&path, 0o600);
        assert_eq!(refusal(dir.file(index).check()), "private file attributes");
    }

    #[test]
    fn an_open_file_and_its_name_must_be_one_file_with_the_expected_attributes() {
        let (_parent, mut dir) = private_dir();
        let [one, two] = ["one", "two"].map(|name| dir.create_file(name).unwrap());
        let [path, other] = [one, two].map(|index| dir.file(index).path().to_path_buf());
        let read = |path: &Path| fs::symlink_metadata(path).unwrap();
        let (good, stranger) = (read(&path), read(&other));
        chmod(&path, 0o640);
        let changed = read(&path);
        let expected = Facts::private(dir.owner());
        assert!(is_intact(&good, &good, expected));
        assert!(!is_intact(&good, &stranger, expected));
        assert!(!is_intact(&changed, &good, expected));
        assert!(!is_intact(&good, &changed, expected));

        let opened = File::open(&path).unwrap();
        confirm_opened(&opened, &good).unwrap();
        let changed = confirm_opened(&opened, &stranger);
        assert_eq!(refusal(changed), "signer input changed");
    }

    #[test]
    fn an_unexpected_owner_stops_a_capture_and_its_copy_is_removed() {
        let (parent, mut dir) = private_dir();
        let input = tempfile::NamedTempFile::new().unwrap();
        dir.capture_signer(input.path(), "first").unwrap();
        dir.owner += 1;
        let second = dir.capture_signer(input.path(), "second");
        assert_eq!(refusal(second), "private file attributes");
        // The stream files of a child are checked at their creation alone.
        let stream = dir.create_file("stream");
        assert_eq!(refusal(stream), "private file attributes");
        assert_eq!(dir.files.len(), 3);
        dir.remove().unwrap();
        assert!(is_empty(&parent));
    }

    #[test]
    fn an_existing_name_is_never_opened() {
        let (parent, mut dir) = private_dir();
        let path = dir.path().join("taken");
        fs::write(&path, "kept").unwrap();
        let error = dir.create_file("taken").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let error = dir.remove().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::DirectoryNotEmpty);
        assert_eq!(fs::read_to_string(&path).unwrap(), "kept");
        assert!(!is_empty(&parent));
    }

    #[test]
    fn removal_reports_what_it_could_not_remove_or_confirm() {
        let (parent, mut dir) = private_dir();
        dir.create_file("one").unwrap();
        let path = dir.path().to_path_buf();
        chmod(&path, 0o500);
        let error = dir.remove().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(path.join("one").exists());
        chmod(&path, 0o700);
        fs::remove_dir_all(&path).unwrap();
        assert!(is_empty(&parent));
    }

    #[test]
    fn a_replaced_directory_is_left_alone() {
        let (parent, mut dir) = private_dir();
        dir.create_file("one").unwrap();
        let path = dir.path().to_path_buf();
        assert!(dir.is_named());
        fs::rename(&path, parent.path().join("moved")).unwrap();
        assert!(!dir.is_named());
        fs::create_dir(&path).unwrap();
        assert!(!dir.is_named());
        fs::rename(parent.path().join("moved/one"), path.join("one")).unwrap();
        assert_eq!(refusal(dir.remove()), "private directory was replaced");
        assert!(path.join("one").exists());
    }

    #[test]
    fn only_a_missing_name_is_absent() {
        let parent = tempfile::TempDir::new().unwrap();
        let name = parent.path().join("name");
        confirm_absent(&name).unwrap();
        std::os::unix::fs::symlink(parent.path().join("nowhere"), &name).unwrap();
        let kind = |path: &Path| confirm_absent(path).unwrap_err().kind();
        assert_eq!(kind(&name), io::ErrorKind::AlreadyExists);
        chmod(parent.path(), 0o600);
        assert_eq!(kind(&name), io::ErrorKind::PermissionDenied);
        chmod(parent.path(), 0o700);
    }
}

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
        let expected = Facts::private(self.owner);
        if identity(&live) != identity(&named)
            || Facts::of(&live) != expected
            || Facts::of(&named) != expected
        {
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
        if identity(&source.metadata()?) != identity(&named) {
            return Err(mismatch("signer input changed"));
        }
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
        let live = self.files.iter().filter_map(|one| one.file.metadata().ok());
        let created: Vec<_> = live.map(|meta| identity(&meta)).collect();
        // Identities are compared while the original handles still pin their inodes.
        let is_ours = |path: &PathBuf| {
            fs::symlink_metadata(path).is_ok_and(|meta| created.contains(&identity(&meta)))
        };
        let entries = fs::read_dir(&self.path).into_iter().flatten().flatten();
        let ours: Vec<_> = entries.map(|entry| entry.path()).filter(is_ours).collect();
        let named = self.is_named();
        let names: Vec<_> = self.files.into_iter().map(|file| file.path).collect();
        drop(self.handle);

        let mut result = Ok(());
        for path in &ours {
            result = result.and(fs::remove_file(path));
        }
        for path in ours.iter().chain(&names) {
            result = result.and(confirm_absent(path));
        }
        if !named {
            return result.and(Err(mismatch("private directory was replaced")));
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

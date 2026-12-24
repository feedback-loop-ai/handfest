//! The durable intents of a host: one directory for each operation identity, whose inputs never
//! change once it is published.
//!
//! The directories and files hold drafts with their hidden recipients, so only their owner can read
//! them. A file or directory counts as written once it and the directory that names it are synced.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use handfest_anchors::SignedMandate;
use handfest_core::ast::encode_lower_hex;
use handfest_core::operation::OperationId;

use crate::codec::Parcel;
use crate::outcome::{Closed, Outcome};

const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

const DRAFT: &str = "draft";
const APPROVAL: &str = "approval.json";
const KEY_REF: &str = "key-ref";
const CLAIM: &str = "claim";
const OUTCOME: &str = "outcome";

/// What an intent holds, as it was read. Nothing of it was judged again.
pub(crate) struct Kept {
    pub(crate) canonical: Vec<u8>,
    pub(crate) contents: Vec<Vec<u8>>,
    /// The approval of the first admitted attempt.
    pub(crate) approval: SignedMandate,
    /// The file that held the commitment key when the intent was published.
    pub(crate) key_file: PathBuf,
}

pub(crate) struct Outbox {
    dir: PathBuf,
}

impl Outbox {
    pub(crate) const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Makes the directory of a new outbox. No other call makes it, because a host whose outbox is
    /// gone must not go on with an empty one.
    pub(crate) fn create(&self) -> io::Result<()> {
        DirBuilder::new().mode(DIRECTORY_MODE).create(&self.dir)?;
        sync_directory(&self.dir.join(".."))
    }

    /// Named by a digest, because `..` is a valid identity.
    fn intent(&self, operation: &OperationId) -> PathBuf {
        self.dir.join(encode_lower_hex(&operation.digest()))
    }

    /// Reads the intent of an identity. It is absent only where its directory does not exist, and
    /// every other fault is an error.
    pub(crate) fn load(&self, operation: &OperationId) -> io::Result<Option<Kept>> {
        let intent = self.intent(operation);
        if !exists(&intent)? {
            return Ok(None);
        }
        let (canonical, contents) = self.load_draft(operation)?;
        let approval = serde_json::from_slice(&fs::read(intent.join(APPROVAL))?)?;
        let key_file = OsString::from_vec(fs::read(intent.join(KEY_REF))?).into();
        Ok(Some(Kept {
            canonical,
            contents,
            approval,
            key_file,
        }))
    }

    /// Reads the canonical bytes and every content once.
    pub(crate) fn load_draft(
        &self,
        operation: &OperationId,
    ) -> io::Result<(Vec<u8>, Vec<Vec<u8>>)> {
        let intent = self.intent(operation);
        let canonical = fs::read(intent.join(DRAFT))?;
        let mut contents = Vec::new();
        while exists(&intent.join(attachment(contents.len())))? {
            contents.push(fs::read(intent.join(attachment(contents.len())))?);
        }
        Ok((canonical, contents))
    }

    /// Publishes the intent of the parcel's identity with one rename and says whether this call did.
    /// Where one exists already, nothing there changes.
    pub(crate) fn publish(
        &self,
        parcel: &Parcel,
        approval: &SignedMandate,
        key_file: &Path,
    ) -> io::Result<bool> {
        // Its name begins with a dot, so it is never that of an intent. It is removed when it is
        // dropped, and a dead host leaves it behind.
        let attempt = tempfile::Builder::new()
            .prefix(".")
            .permissions(Permissions::from_mode(DIRECTORY_MODE))
            .tempdir_in(&self.dir)?;
        let dir = attempt.path();
        write_new(&dir.join(DRAFT), parcel.canonical())?;
        for (at, content) in parcel.contents().iter().enumerate() {
            write_new(&dir.join(attachment(at)), content)?;
        }
        write_new(&dir.join(APPROVAL), &serde_json::to_vec(approval)?)?;
        write_new(&dir.join(KEY_REF), key_file.as_os_str().as_bytes())?;
        sync_directory(dir)?;
        match fs::rename(dir, self.intent(parcel.draft().operation())) {
            Ok(()) => {
                let _moved = attempt.keep();
                Ok(true)
            }
            // An intent is never empty, so no rename replaces one.
            Err(err) if is_taken(&err) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Makes a published intent durable. A host answers for no intent before this.
    pub(crate) fn sync(&self) -> io::Result<()> {
        sync_directory(&self.dir)
    }

    /// How a claimed intent ended, and nothing for one that was never claimed. A claim without a
    /// readable outcome is unknown.
    pub(crate) fn ended(&self, operation: &OperationId) -> io::Result<Option<Outcome>> {
        let intent = self.intent(operation);
        if !exists(&intent.join(CLAIM))? {
            return Ok(None);
        }
        let line = fs::read_to_string(intent.join(OUTCOME)).ok();
        let closed = line.and_then(|line| Closed::read(&line));
        Ok(Some(closed.map_or(Outcome::Unknown, Outcome::from)))
    }

    /// Takes the one right to hand the intent off and says whether this call got it. It is never
    /// given twice and nothing removes it.
    pub(crate) fn claim(&self, operation: &OperationId) -> io::Result<bool> {
        let intent = self.intent(operation);
        match write_new(&intent.join(CLAIM), b"") {
            Ok(()) => sync_directory(&intent).map(|()| true),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Keeps the outcome of a claimed intent. Only the attempt that holds the claim calls it.
    pub(crate) fn close(&self, operation: &OperationId, closed: Closed) -> io::Result<()> {
        let intent = self.intent(operation);
        // A reader sees the whole line or none.
        let part = intent.join(".outcome");
        write_new(&part, closed.line().as_bytes())?;
        fs::rename(&part, intent.join(OUTCOME))?;
        sync_directory(&intent)
    }
}

fn attachment(at: usize) -> String {
    format!("attachment-{at}")
}

/// Both errors are allowed for a directory that is renamed onto one that is not empty.
fn is_taken(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::DirectoryNotEmpty | ErrorKind::AlreadyExists
    )
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn sync_directory(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

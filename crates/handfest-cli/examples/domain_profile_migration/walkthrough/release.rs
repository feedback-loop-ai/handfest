//! Staging, membership checks and the single rename that publishes a complete chain.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::capture::{confirm_absent, identity, PrivateDir};
use super::Refusal;

fn failed(_: io::Error) -> Refusal {
    Refusal::Release
}

/// Unused name under the operator's private parent, with the parent held open.
#[derive(Debug)]
pub(crate) struct Destination {
    path: PathBuf,
    parent: PathBuf,
    handle: File,
}

impl Destination {
    /// Opens the private parent of `out` without following a link at its name.
    pub(crate) fn open(out: &Path, work: &PrivateDir) -> Result<Self, Refusal> {
        let (Some(parent), Some(name)) = (out.parent(), out.file_name()) else {
            return Err(Refusal::Release);
        };
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        // A directory check on the name itself also keeps `open` away from pipes and devices.
        if !fs::symlink_metadata(parent).map_err(failed)?.is_dir() {
            return Err(Refusal::Release);
        }
        let destination = Self {
            path: parent.join(name),
            parent: parent.to_path_buf(),
            handle: File::open(parent).map_err(failed)?,
        };
        let live = destination.handle.metadata().map_err(failed)?;
        if !is_private(live.uid(), live.mode(), work.owner())
            || !destination.is_named()
            || destination.holds(work).map_err(failed)?
        {
            return Err(Refusal::Release);
        }
        Ok(destination)
    }

    /// Returns `true` if the working directory lies in the private parent or below it.
    fn holds(&self, work: &PrivateDir) -> io::Result<bool> {
        let parent = identity(&self.handle.metadata()?);
        let path = fs::canonicalize(work.path())?;
        let above = path.ancestors().skip(1).map(fs::symlink_metadata);
        Ok(above.flatten().any(|meta| identity(&meta) == parent))
    }

    fn is_named(&self) -> bool {
        let live = self.handle.metadata().map(|meta| identity(&meta));
        let named = fs::symlink_metadata(&self.parent).map(|meta| identity(&meta));
        matches!((live, named), (Ok(live), Ok(named)) if live == named)
    }

    /// Requires that nothing has the final name yet, not even a dangling link.
    pub(crate) fn check_absent(&self) -> Result<(), Refusal> {
        confirm_absent(&self.path).map_err(|err| match err.kind() {
            io::ErrorKind::AlreadyExists => Refusal::DestinationOccupied,
            _ => Refusal::Release,
        })
    }
}

/// Provisional envelopes, each open from its exclusive creation until after publication.
#[derive(Debug)]
pub(crate) struct Stage {
    dir: PrivateDir,
    authenticated: Vec<Vec<u8>>,
}

impl Stage {
    pub(crate) fn create(destination: &Destination) -> Result<Self, Refusal> {
        Ok(Self {
            dir: PrivateDir::create(&destination.parent).map_err(failed)?,
            authenticated: Vec::new(),
        })
    }

    /// Creates the empty envelope of the next hop and returns the path its signer writes to.
    pub(crate) fn create_output(&mut self, hop: usize) -> Result<PathBuf, Refusal> {
        let index = self.dir.create_file(&output_name(hop)).map_err(failed)?;
        Ok(self.dir.file(index).path().to_path_buf())
    }

    /// Checks every envelope file before the first read, then reads each through its own handle.
    pub(crate) fn admit(&mut self) -> Result<&[Vec<u8>], Refusal> {
        self.check_files()?;
        self.authenticated = self.read_all()?;
        Ok(&self.authenticated)
    }

    fn check_files(&self) -> Result<(), Refusal> {
        let mut files = self.dir.files().iter();
        files
            .try_for_each(|file| file.check())
            .map_err(|_| Refusal::ReleaseSet)
    }

    fn read_all(&mut self) -> Result<Vec<Vec<u8>>, Refusal> {
        (0..self.dir.files().len())
            .map(|hop| self.dir.file_mut(hop).read())
            .collect::<Result<_, _>>()
            .map_err(|_| Refusal::ReleaseSet)
    }

    /// Requires exactly the authenticated set, in the directories this invocation opened.
    pub(crate) fn check_set(&mut self, destination: &Destination) -> Result<(), Refusal> {
        let entries = fs::read_dir(self.dir.path()).and_then(|entries| {
            let names = entries.map(|entry| entry.map(|entry| entry.file_name()));
            names.collect::<io::Result<BTreeSet<_>>>()
        });
        let expected = (0..self.dir.files().len()).map(|hop| output_name(hop).into());
        let complete = entries.is_ok_and(|names| names == expected.collect());
        if !complete || !self.dir.is_named() || !destination.is_named() {
            return Err(Refusal::ReleaseSet);
        }
        self.check_files()?;
        if self.read_all()? != self.authenticated {
            return Err(Refusal::ReleaseSet);
        }
        Ok(())
    }

    /// Publishes the whole directory by one rename while every checked handle is still open.
    pub(crate) fn publish(&self, destination: &Destination) -> Result<(), Refusal> {
        fs::rename(self.dir.path(), &destination.path).map_err(failed)
    }

    /// Removes the provisional set after a refusal.
    pub(crate) fn discard(self) {
        // The refusal is already chosen; an entry of someone else keeps the directory.
        let _ = self.dir.remove();
    }
}

/// Returns `true` if `user` owns a directory of this `owner` and `mode` and no one else can use it.
const fn is_private(owner: u32, mode: u32, user: u32) -> bool {
    owner == user && mode & 0o077 == 0
}

fn output_name(hop: usize) -> String {
    format!("hop-{hop}.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_private_parent_belongs_to_this_user_alone() {
        assert!(is_private(7, 0o040_700, 7));
        assert!(!is_private(8, 0o040_700, 7));
        for shared in [0o040_710, 0o040_701] {
            assert!(!is_private(7, shared, 7));
        }
    }
}

//! The file that `revoke --out` writes, which must never be the ledger or a file beside it.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use handfest_ledger::{checkpoint_staged_paths, open_no_follow_write_no_trunc};

const FORBIDDEN_LEDGER_OUT_SUFFIXES: &[&str] =
    &["", CHECKPOINT_LOG_SUFFIX, "-wal", "-shm", "-journal"];
const CHECKPOINT_LOG_SUFFIX: &str = ".checkpoints.jsonl";
const MAX_SYMLINK_HOPS: usize = 40;

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn resolve_path_without_leaf(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    Some(fs::canonicalize(parent).ok()?.join(file_name))
}

fn resolve_path_following_symlinks(path: &Path) -> Result<PathBuf, String> {
    let mut current = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        if let Some(normalized) = resolve_path_without_leaf(&current) {
            current = normalized;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&current).map_err(|err| {
                    format!("failed to read symlink '{}': {err}", current.display())
                })?;
                current = if target.is_absolute() {
                    target
                } else {
                    let parent = match current.parent() {
                        Some(dir) if !dir.as_os_str().is_empty() => dir,
                        _ => Path::new("."),
                    };
                    parent.join(target)
                };
            }
            Ok(_) => {
                return Ok(fs::canonicalize(&current).unwrap_or(current));
            }
            Err(_) => {
                return Ok(current);
            }
        }
    }
    Err(format!(
        "path '{}' exceeds maximum symlink depth ({MAX_SYMLINK_HOPS}) or contains a symlink cycle",
        path.display()
    ))
}

fn collect_path_forms(path: &Path) -> Result<Vec<PathBuf>, String> {
    let mut forms = vec![path.to_path_buf()];
    let resolved = resolve_path_following_symlinks(path)?;
    if !forms.contains(&resolved) {
        forms.push(resolved);
    }
    if let Some(no_leaf) = resolve_path_without_leaf(path) {
        if !forms.contains(&no_leaf) {
            forms.push(no_leaf);
        }
    }
    Ok(forms)
}

#[cfg(unix)]
fn file_inode_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(unix)]
fn open_file_inode_identity(file: &fs::File) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().ok().map(|m| (m.dev(), m.ino()))
}

/// Everything that `--out` must leave alone beside a ledger.
#[derive(Default)]
struct ForbiddenOutPaths {
    paths: Vec<PathBuf>,
    /// The names of retained and set-aside records start with one of these.
    prefixes: Vec<PathBuf>,
}

impl ForbiddenOutPaths {
    fn add(&mut self, candidate: PathBuf) {
        let resolved = resolve_path_following_symlinks(&candidate).ok();
        for path in [Some(candidate), resolved].into_iter().flatten() {
            if !self.paths.contains(&path) {
                self.paths.push(path);
            }
        }
    }

    /// Adds the files beside the checkpoint log. Those that exist are listed, so that a hard link to
    /// one is recognised too.
    fn add_checkpoint_files(&mut self, log: &Path) -> Result<(), String> {
        let staged = checkpoint_staged_paths(log);
        for path in [staged.pending, staged.committed, staged.copying] {
            self.add(path);
        }
        let directory = match log.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            Some(_) | None => Path::new("."),
        };
        let unlistable = |err: io::Error| {
            format!(
                "failed to list checkpoint files in '{}': {err}",
                directory.display()
            )
        };
        let prefixes = [staged.published_prefix, staged.set_aside_prefix];
        for entry in fs::read_dir(directory).map_err(unlistable)? {
            let path = log.with_file_name(entry.map_err(unlistable)?.file_name());
            if prefixes
                .iter()
                .any(|prefix| starts_with_name(&path, prefix))
            {
                self.add(path);
            }
        }
        self.prefixes.extend(prefixes);
        Ok(())
    }

    fn contains_form(&self, form: &PathBuf) -> bool {
        self.paths.contains(form)
            || self
                .prefixes
                .iter()
                .any(|prefix| starts_with_name(form, prefix))
    }
}

/// Whether `path` continues the file name that `prefix` ends in.
fn starts_with_name(path: &Path, prefix: &Path) -> bool {
    let (path, prefix) = (path.as_os_str(), prefix.as_os_str());
    path.as_encoded_bytes()
        .starts_with(prefix.as_encoded_bytes())
}

fn collect_forbidden_ledger_paths(ledger_path: &Path) -> Result<ForbiddenOutPaths, String> {
    let mut forbidden = ForbiddenOutPaths::default();
    for base in &collect_path_forms(ledger_path)? {
        for suffix in FORBIDDEN_LEDGER_OUT_SUFFIXES {
            forbidden.add(append_path_suffix(base, suffix));
        }
        forbidden.add_checkpoint_files(&append_path_suffix(base, CHECKPOINT_LOG_SUFFIX))?;
    }
    Ok(forbidden)
}

pub(crate) fn reject_ledger_or_sidecar_out_path(
    ledger_path: &Path,
    out_path: &Path,
) -> Result<(), String> {
    let out_forms = collect_path_forms(out_path)?;
    let forbidden = collect_forbidden_ledger_paths(ledger_path)?;
    if out_forms.iter().any(|form| forbidden.contains_form(form)) {
        return Err(format!(
            "--out '{}' must not point to --ledger '{}' or its sidecar files",
            out_path.display(),
            ledger_path.display()
        ));
    }
    #[cfg(unix)]
    if let Some(out_id) = file_inode_identity(out_path) {
        reject_hard_link(out_id, &forbidden, ledger_path, out_path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn reject_hard_link(
    out_id: (u64, u64),
    forbidden: &ForbiddenOutPaths,
    ledger_path: &Path,
    out_path: &Path,
) -> Result<(), String> {
    let mut identities = forbidden
        .paths
        .iter()
        .filter_map(|path| file_inode_identity(path));
    if identities.any(|identity| identity == out_id) {
        return Err(format!(
            "--out '{}' must not point to --ledger '{}' or its sidecar files (hardlink alias)",
            out_path.display(),
            ledger_path.display()
        ));
    }
    Ok(())
}

pub(crate) fn write_revocation_out_file(
    out_path: &Path,
    ledger_path: Option<&Path>,
    content: &str,
) -> Result<(), String> {
    let mut file = open_no_follow_write_no_trunc(out_path).map_err(|err| {
        if fs::symlink_metadata(out_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            format!(
                "refusing to write --out '{}' through symlink: {err}",
                out_path.display()
            )
        } else {
            format!("failed to open '{}' for writing: {err}", out_path.display())
        }
    })?;

    let meta = file
        .metadata()
        .map_err(|err| format!("failed to fstat '{}': {err}", out_path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "--out '{}' must be a regular file",
            out_path.display()
        ));
    }

    #[cfg(unix)]
    if let Some(lp) = ledger_path {
        if let Some(open_id) = open_file_inode_identity(&file) {
            reject_hard_link(open_id, &collect_forbidden_ledger_paths(lp)?, lp, out_path)?;
        }
    }
    #[cfg(not(unix))]
    let _ = ledger_path;

    file.set_len(0)
        .map_err(|err| format!("failed to truncate '{}': {err}", out_path.display()))?;
    file.write_all(content.as_bytes())
        .map_err(|err| format!("failed to write '{}': {err}", out_path.display()))?;
    file.flush()
        .map_err(|err| format!("failed to flush '{}': {err}", out_path.display()))?;
    Ok(())
}

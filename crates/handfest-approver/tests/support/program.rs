//! Writes the programs that a test runs.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// Writes `text` to `path`, which its owner can run afterwards.
///
/// The system refuses to run a file that anybody has open for writing. If this process wrote it, a
/// child that a neighbouring test starts at that moment would hold a copy of the open file until
/// its `exec`. So another process writes it, and that process has ended when this returns.
pub(crate) fn write_program(path: &Path, text: &str) {
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat > \"$0\" && chmod 700 \"$0\""])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = writer.stdin.take().unwrap();
    input.write_all(text.as_bytes()).unwrap();
    drop(input);
    assert!(writer.wait().unwrap().success(), "write {}", path.display());
}

//! One message that leaves only as its sender approved it, and at most once, with synthetic data,
//! disposable keys and a provider in memory. It sends no mail and opens no connection.
//!
//! It is an example and no product, and its draft format is no stable format. The guide is
//! `docs/guides/exact-draft-approval.md`.
//!
//! Run it with `cargo run -p handfest-pep --example draft_send`.

#[cfg(unix)]
mod approval;
#[cfg(unix)]
mod codec;
#[cfg(unix)]
mod draft;
#[cfg(unix)]
mod flow;
#[cfg(unix)]
mod host;
#[cfg(unix)]
mod outbox;
#[cfg(unix)]
mod outcome;
#[cfg(unix)]
mod proposal;
#[cfg(unix)]
mod provider;
#[cfg(unix)]
mod review;

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::fs::{File, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = tempfile::tempdir()?;
    let mut random = File::open("/dev/urandom")?;
    // A new unpredictable value from the system. Without one nothing is drafted.
    let mut entropy = || {
        let mut bytes = [0; 32];
        let read = random.read_exact(&mut bytes);
        read.expect("the system gives random bytes");
        bytes
    };
    let key_file = dir.path().join("commitment.key");
    let mut options = OpenOptions::new();
    let options = options.write(true).create_new(true).mode(0o600);
    options.open(&key_file)?.write_all(&entropy())?;
    for line in flow::flow(dir.path(), &key_file, handfest_pep::SystemClock, entropy)? {
        println!("{line}");
    }
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    println!("This example needs Unix: it syncs directories and sets file modes.");
}

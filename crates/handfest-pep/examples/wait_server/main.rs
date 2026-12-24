//! A server whose caller waits for new items while the owner revokes its grants, with synthetic
//! data and disposable keys. It opens no connection and uses no async runtime. It prints outcomes
//! and counts and no text of an item.
//!
//! Run it with `cargo run -p handfest-pep --example wait_server`.

mod server;

use std::error::Error;
use std::fs::File;
use std::io::Read;

use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::{SystemClock, SystemMonotonicClock};

fn main() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ledger.sqlite");
    let mut random = File::open("/dev/urandom")?;
    // A new unpredictable value from the system. Without one nothing is served.
    let blinding = || {
        let mut bytes = [0; 32];
        let read = random.read_exact(&mut bytes);
        read.expect("the system gives random bytes");
        EvidenceBlinding::new(bytes)
    };
    let monotonic = SystemMonotonicClock::new();
    for line in server::flow(&path, SystemClock, monotonic, blinding)? {
        println!("{line}");
    }
    Ok(())
}

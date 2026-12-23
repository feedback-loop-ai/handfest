//! Reviews and reissues an unprofiled chain under a pinned domain profile.
//!
//! See `docs/guides/domain-profiles.md` for the records and the issuer's part. For disposable
//! local test keys on Unix only; run it as:
//! ```bash
//! cargo run --offline --locked -p handfest-cli --example domain_profile_migration -- \
//!     review --handfest target/debug/handfest --plan working.json
//! ```

use std::process::ExitCode;

#[cfg(unix)]
#[path = "domain_profile_migration/walkthrough.rs"]
mod walkthrough;

#[cfg(unix)]
fn main() -> ExitCode {
    let outcome = walkthrough::run(std::env::args_os(), &std::env::temp_dir());
    print!("{}", outcome.stdout);
    eprint!("{}", outcome.stderr);
    ExitCode::from(outcome.status)
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("this walkthrough requires a Unix platform");
    ExitCode::FAILURE
}

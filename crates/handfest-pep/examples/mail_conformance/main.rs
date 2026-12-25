//! The read and wait conformance suite for a mail server, run through two local adapters.
//!
//! One synthetic mail server decides every read, list, search, wait and push with the gates of
//! Handfest. A REST-shaped and an MCP-shaped adapter turn wire text into its closed operations. The
//! cases are data, in `suite/cases.json`. Nothing here opens a connection, and no mail project has
//! agreed the profile or runs these cases.
//!
//! Run it with `cargo run -p handfest-pep --example mail_conformance`. With `-- generate <dir>` it
//! signs a new set of grants, revocations and policy with new keys.

mod client;
mod closed;
mod events;
mod fixtures;
mod generate;
mod identity;
mod mcp;
mod rest;
mod runner;
mod server;
mod store;
mod table;

use std::error::Error;
use std::fs::File;
use std::path::Path;

use client::{McpClient, RestClient};
use mcp::Mcp;
use rest::Rest;
use runner::{agree, complete, run, Suite};

const SUITE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/examples/mail_conformance/suite"
);

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    match &arguments[..] {
        [command, dir] if command == "generate" => {
            generate::generate(Path::new(dir), &mut File::open("/dev/urandom")?)
        }
        [] => replay(Path::new(SUITE)),
        _ => Err("usage: mail_conformance [generate <dir>]".into()),
    }
}

/// Runs every case on both adapters and stops at the first one that differs from the table.
fn replay(dir: &Path) -> Result<(), Box<dyn Error>> {
    let suite = Suite::load(dir)?;
    let mut runs = Vec::new();
    for case in &suite.table.cases {
        let rest = run(&suite, case, "rest", (&Rest, &RestClient))?;
        println!("{} rest: as stated", case.id);
        let mcp = run(&suite, case, "mcp", (&Mcp, &McpClient))?;
        println!("{} mcp: as stated", case.id);
        agree(&rest, &mcp)?;
        runs.extend([rest, mcp]);
    }
    complete(
        &suite.table,
        &["rest", "mcp"],
        &runs.iter().collect::<Vec<_>>(),
    )?;
    println!("{} cases, two adapters", suite.table.cases.len());
    Ok(())
}

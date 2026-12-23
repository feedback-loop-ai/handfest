//! A server that enforces a profiled grant on its own messages, with synthetic data and disposable
//! keys. It opens no connection: both adapters are called with fixed requests. It prints no message
//! and no code.
//!
//! Run it with `cargo run -p handfest-pep --example resource_server`.

mod mcp;
mod rest;
mod server;

use std::error::Error;
use std::fs::File;
use std::io::{self, Read};

use handfest_core::receipt::EvidenceBlinding;
use handfest_ledger::SqliteLedger;
use handfest_pep::SystemClock;
use serde_json::json;

use server::{mailbox, reader_session, Server, READ_BODY, READ_CODE};

/// A new unpredictable value from the system. Without one no request is served.
fn fresh_blinding() -> io::Result<EvidenceBlinding> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(EvidenceBlinding::new(bytes))
}

fn main() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ledger.sqlite");
    let mut server = Server::new(SqliteLedger::open(&path)?, SystemClock, mailbox())?;
    let session = reader_session(READ_CODE)?;

    let line = "GET /mailboxes/pilot/folders/inbox/messages/1/code";
    let (status, code) = rest::serve(&mut server, &session, line, fresh_blinding()?);
    println!("{line}: {status}, {} characters", code.len());

    let names = json!({ "mailbox": "pilot", "folder": "inbox", "message": "1" });
    for tool in [READ_CODE, READ_BODY] {
        let before = server.opened();
        let request = json!({
            "method": "tools/call",
            "params": { "name": tool, "arguments": names },
        });
        let result = mcp::serve(&mut server, &session, &request, fresh_blinding()?);
        let opened = server.opened() - before;
        println!("{tool}: failed {}, opened {opened}", result["isError"]);
    }

    println!("recorded:");
    for decision in SqliteLedger::open_read_only(&path)?.list_receipts()? {
        let action = decision.receipt().action();
        println!("  {action}: {}", decision.reason().unwrap_or("permit"));
    }
    Ok(())
}

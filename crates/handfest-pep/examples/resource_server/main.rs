//! A server that enforces a profiled grant on its own messages, with synthetic data and disposable
//! keys. It opens no connection: both adapters are called with fixed requests.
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

use server::{mailbox, reader_session, Server, READ_CODE};

/// A new unpredictable value from the system. Without one no request is served.
fn fresh_blinding() -> io::Result<EvidenceBlinding> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(EvidenceBlinding::new(bytes))
}

fn main() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let ledger = SqliteLedger::open(dir.path().join("ledger.sqlite"))?;
    let mut server = Server::new(ledger, SystemClock, mailbox())?;
    let session = reader_session(READ_CODE)?;
    for path in [
        "inbox/messages/1/code",
        "inbox/messages/1/headers",
        "inbox/messages/1/body",
        "archive/messages/1/code",
    ] {
        let line = format!("GET /mailboxes/pilot/folders/{path}");
        let (status, body) = rest::serve(&mut server, &session, &line, fresh_blinding()?);
        println!(
            "{line}\n  {status} {body} (messages opened: {})",
            server.opened()
        );
    }
    let request = json!({
        "method": "tools/call",
        "params": {
            "name": READ_CODE,
            "arguments": { "mailbox": "pilot", "folder": "inbox", "message": "1" },
        },
    });
    let result = mcp::serve(&mut server, &session, &request, fresh_blinding()?);
    println!(
        "{request}\n  {result} (messages opened: {})",
        server.opened()
    );
    Ok(())
}

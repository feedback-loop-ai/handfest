//! A server that lists its own messages under a profiled grant, with synthetic data and disposable
//! keys. It opens no connection: it is called with fixed requests. It prints how many rows a page has
//! and neither a message nor a code.
//!
//! Run it with `cargo run -p handfest-pep --example list_server`.

mod server;

use std::error::Error;
use std::fs::File;
use std::io::{self, Read};

use handfest_core::gate::CursorKey;
use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::SystemClock;

use server::{mailbox, reader_session, request, Reply, Server};

/// 32 new unpredictable bytes from the system. Without them no request is served.
fn fresh() -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn main() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ledger.sqlite");
    let cursor_key = CursorKey::new(fresh()?);
    let mut server = Server::new(&path, SystemClock, mailbox(), cursor_key)?;
    let session = reader_session(10)?;

    let mut codes = request(&["code"], 2);
    loop {
        let secret = EvidenceBlinding::new(fresh()?);
        match server.handle(&session, &codes, secret)? {
            Reply::Refused(reason) => {
                println!("codes: refused, {reason}");
                break;
            }
            Reply::Page(page) => {
                let more = page.next.is_some();
                println!("codes: {} rows, more {more}", page.rows.len());
                codes.cursor = page.next;
                if !more {
                    break;
                }
            }
        }
    }

    let before = server.opened();
    let secret = EvidenceBlinding::new(fresh()?);
    if let Reply::Refused(reason) = server.handle(&session, &request(&["body"], 2), secret)? {
        let opened = server.opened() - before;
        println!("bodies: refused, {reason}, opened {opened}");
    }

    // For the operator: why rows were left out, without an ID or a value.
    for (_, record) in &server.records {
        let causes = record.left_out.iter().map(|row| row.cause.to_string());
        println!("left out: {}", causes.collect::<Vec<_>>().join("; "));
    }
    Ok(())
}

//! A synthetic run broker that decides each operation of a worker host on a signed grant.
//!
//! **No such broker exists.** This is an example of what a proposed server could do with Handfest. The
//! store is in memory, the keys are disposable and nothing opens a connection. The demo prints
//! outcomes and recorded reasons, and nothing that a run holds.
//!
//! Run it with `cargo run -p handfest-pep --example run_broker`.

mod broker;
mod fixture;
mod mapping;
mod store;

use std::error::Error;
use std::fs::File;
use std::io::{self, Read};

use handfest_core::receipt::EvidenceBlinding;
use handfest_ledger::SqliteLedger;
use handfest_pep::SystemClock;

use broker::{revision, Broker, Reply, Request};
use fixture::{host_grants, policy, realm_ids, realms, APPEND_TERMS, CLAIM_TERMS, HOST};
use mapping::TABLE;
use store::Store;

/// A new unpredictable value from the system. Without one no request is served.
fn fresh_blinding() -> io::Result<EvidenceBlinding> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(EvidenceBlinding::new(bytes))
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("what a signer reads about each action:");
    for row in &TABLE {
        println!("  {}: {}", row.action, row.meaning());
    }

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ledger.sqlite");
    let watcher = |step| {
        println!("    store: {step:?}");
        Ok(())
    };
    let store = Store::new(realms()?, Box::new(watcher));
    let mut broker = Broker::new(&path, &policy()?, &realm_ids()?, SystemClock, store)?;

    // The host holds two grants of the operator, and presents one of them for each call.
    let host = HOST.caller("alpha")?;
    let claims = host_grants(&revision()?, CLAIM_TERMS)?;
    let appends = host_grants(&revision()?, APPEND_TERMS)?;
    for (operation, name, head, grants) in [
        ("queue.claim", "builds", None, &claims),
        ("queue.claim", "builds", None, &claims),
        ("queue.claim", "builds", None, &claims),
        ("run.append", "job-1", Some(0), &appends),
        ("run.cancel", "job-1", None, &appends),
        ("queue.enqueue", "builds", None, &claims),
    ] {
        println!("{operation} {name}");
        let request = Request {
            operation: operation.into(),
            realm: "alpha".into(),
            name: name.into(),
            head,
            line: "one synthetic line".into(),
            claims: [].into(),
        };
        let reply = broker.handle(&host, grants, &request, fresh_blinding()?)?;
        let refused = reply == Reply::Refused;
        println!("  {}", if refused { "refused" } else { "permitted" });
    }

    println!("recorded:");
    for decision in SqliteLedger::open_read_only(&path)?.list_receipts()? {
        let action = decision.receipt().action();
        println!("  {action}: {}", decision.reason().unwrap_or("permit"));
    }
    println!("views that did not open: {}", broker.log().len());
    println!("why the gate refused, for the operator alone:");
    for cause in broker.refusals() {
        println!("  {cause:?}");
    }
    Ok(())
}

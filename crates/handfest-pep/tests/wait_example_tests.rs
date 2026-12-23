//! The example of a waiting caller: every line that it prints, under clocks that stand still
//! (HF-208).

use std::time::Duration;

use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::{FixedClock, MonotonicClock};

#[path = "../examples/wait_server/server.rs"]
mod server;

struct Still;

impl MonotonicClock for Still {
    fn monotonic_now(&self) -> Duration {
        Duration::ZERO
    }
}

#[test]
fn the_example_shows_two_items_and_no_more_after_the_revocations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let mut calls = 0;
    let blinding = || {
        calls += 1;
        EvidenceBlinding::new([calls; 32])
    };
    let clock = FixedClock::new(1_795_600_000);
    let lines = server::flow(&path, clock, Still, blinding).unwrap();
    assert_eq!(
        lines,
        [
            "queue/inbox/1: shown; registration open",
            "queue/inbox/2: shown; registration open",
            "the owner revokes the reading grant",
            "queue/inbox/3: refused, code 9; registration ended",
            "check: 1 ended, 1 recorded",
            "the owner revokes the sending grant",
            "queue/outbox/1: refused, code 9; registration ended",
            "in total: 2 shown, 0 sent",
            "recorded: 2 permits, 3 denials",
        ]
    );
    // Three registrations, four offers and the two registrations that the check finds open.
    assert_eq!(calls, 9);

    let printed = lines.join("\n");
    for (id, text) in server::items() {
        assert!(!printed.contains(&text), "the text of {id} was printed");
    }
}

//! What must not be there: a second decision path, a socket, and any item of a draft outside the
//! review, the outbox and the handoff.

use std::fs;
use std::path::Path;

/// Reads every file of the example's directory, also one that is added later.
#[test]
fn the_example_names_no_gate_and_no_socket() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/draft_send");
    let mut read = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let source = fs::read_to_string(&path).unwrap();
        for name in [
            "ResourceGate",
            "WaitGate",
            "GateEngine",
            "decide_profiled",
            "authorize_candidates",
            "std::net",
            "unix::net",
            "Socket",
            "TcpStream",
            "TcpListener",
            "UnixStream",
            "UnixListener",
        ] {
            assert!(!source.contains(name), "{} names {name}", path.display());
        }
        read += 1;
    }
    assert!(read >= 8, "the example was not read");
}

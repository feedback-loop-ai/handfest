//! HF-207: what verifying the whole ledger costs an identified call, and a writer that waits for it.
//!
//! Seeds a disposable ledger with plain decisions and prints one table row for each size. It states
//! what it measured and judges nothing. Run with
//! `cargo run --release --locked -p handfest-ledger --example hf207_scan_cost [-- --sizes 1,1000]`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use handfest_core::ast::KeyId;
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    ActionRequest, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::select::CandidateSet;
use handfest_core::AssuranceLevel;
use handfest_ledger::{
    Authorization, LedgerError, NoRevocationAuthenticator, OperationCall, OperationLedger,
    OperationRecord, SqliteLedger,
};
use rusqlite::Connection;

const NOW: i64 = 1_764_000_000;
const SIZES: [usize; 4] = [1, 1_000, 10_000, 50_000];
/// Each time is the median of this many, each on a copy of its own.
const SAMPLES: usize = 5;
const OWNER: &str = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ACTOR: &str = "ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The grant and the request of every decision.
struct Subject {
    chain: Vec<VerifiedMandate>,
    candidates: CandidateSet,
    request: ActionRequest,
    facts: VerifiedFacts,
}

impl Subject {
    fn new() -> Self {
        let words = format!(
            "HANDFEST v1\nFROM org \"acme\" (key: {OWNER})\nTO agent \"bot\" (key: {ACTOR})\nDELEGATION max 0 hops\nALLOW mail.send\nON mailbox \"ops-*\"\nLIMIT 100000000 calls\n"
        );
        let ast = parse_mandate(&words).expect("canonical words");
        let proof = VerifiedAnchorProof {
            anchor_id: "local-ed25519".to_string(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: ast.from().key().clone(),
            actor_kind: ast.from().kind(),
            valid_from: NOW - 100,
            valid_until: NOW + 100,
        };
        let chain = vec![VerifiedMandate::legacy(ast, proof)];
        let actor = KeyId::parse(ACTOR).expect("a key ID");
        Self {
            candidates: CandidateSet::new(actor.clone(), vec![chain.clone()]).expect("one chain"),
            chain,
            request: ActionRequest {
                actor_key: actor,
                action: "mail.send".to_string(),
                resource_kind: "mailbox".to_string(),
                resource_id: "ops-main".to_string(),
            },
            facts: VerifiedFacts::new(),
        }
    }

    fn decide(&self, ledger: &mut SqliteLedger) -> Result<(), LedgerError> {
        ledger
            .evaluate_and_record(&self.chain, &self.request, &self.facts, NOW)
            .map(drop)
    }

    fn lend<T>(&self, run: impl FnOnce(OperationCall<'_>) -> T) -> T {
        run(OperationCall {
            operation: &OperationId::parse("measured").expect("an identity"),
            key: &CommitmentKey::new([7; 32]),
            payload: Payload::Absent,
            candidates: &self.candidates,
            request: &self.request,
            facts: &self.facts,
            extra_revocations: &RevocationSnapshot::new(),
            trust: None,
        })
    }

    fn identified(&self, ledger: &mut SqliteLedger) -> Authorization {
        self.lend(|call| ledger.authorize_operation(call, &|| NOW))
            .expect("an identified call")
    }

    fn check(&self, ledger: &mut SqliteLedger, record: &OperationRecord) {
        let authority = self.lend(|call| ledger.fresh_authority(call, record, &|| NOW));
        drop(authority.expect("fresh authority"));
    }
}

/// How the plain write ended that waited for an identified call.
struct Waited {
    time: Duration,
    ran_out: bool,
}

fn timed<T>(run: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let result = run();
    (result, start.elapsed())
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort_unstable();
    times[times.len() / 2]
}

/// Copies of the seeded ledger, so that every sample starts from exactly its entries.
struct Copies<'a> {
    seeded: &'a Path,
    copy: PathBuf,
}

impl Copies<'_> {
    fn open(&self) -> SqliteLedger {
        fs::copy(self.seeded, &self.copy).expect("copy the ledger");
        SqliteLedger::open(&self.copy).expect("open the copy")
    }
}

/// Starts a plain write once a probe has seen that an identified call holds the write lock. A call
/// that ends before the probe sees its lock is made again.
fn waiting_writer(subject: &Subject, copies: &Copies<'_>) -> Waited {
    loop {
        let mut deciding = copies.open();
        let mut waiting = SqliteLedger::open(&copies.copy).expect("open the second writer");
        let probe = Connection::open(&copies.copy).expect("open the probe");
        probe.busy_timeout(Duration::ZERO).expect("no busy wait");
        let start = Barrier::new(2);
        let waited = thread::scope(|scope| {
            let call = scope.spawn(|| {
                start.wait();
                drop(subject.identified(&mut deciding));
            });
            start.wait();
            while !call.is_finished() {
                if probe.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err() {
                    let (result, time) = timed(|| subject.decide(&mut waiting));
                    return Some(Waited {
                        time,
                        ran_out: ran_out(result),
                    });
                }
            }
            None
        });
        if let Some(waited) = waited {
            return waited;
        }
    }
}

fn ran_out(result: Result<(), LedgerError>) -> bool {
    match result {
        Ok(()) => false,
        Err(LedgerError::Storage(message)) if message.contains("locked") => true,
        Err(err) => panic!("the waiting write failed for another reason: {err}"),
    }
}

fn measure(subject: &Subject, copies: &Copies<'_>, entries: usize) {
    let mut times: [Vec<Duration>; 4] = Default::default();
    let mut record = |kind: usize, time| times[kind].push(time);
    for _ in 0..SAMPLES {
        let mut ledger = copies.open();
        let (decided, time) = timed(|| subject.decide(&mut ledger));
        decided.expect("a plain decision");
        record(0, time);

        let mut ledger = copies.open();
        let (_, time) = timed(|| subject.identified(&mut ledger));
        record(1, time);
        let (replayed, time) = timed(|| subject.identified(&mut ledger));
        record(2, time);
        let Authorization::Replayed(permit) = replayed else {
            panic!("the second call was not a replay");
        };
        record(3, timed(|| subject.check(&mut ledger, &permit)).1);
    }
    let waited = waiting_writer(subject, copies);
    let cells = times.map(|kind| format!("{:.1} ms", median(kind).as_secs_f64() * 1e3));
    println!(
        "| {entries} | {} | {:.1} ms | {} |",
        cells.join(" | "),
        waited.time.as_secs_f64() * 1e3,
        if waited.ran_out { "yes" } else { "no" }
    );
}

/// The sizes to measure, in rising order, because one ledger grows through all of them.
fn sizes() -> Result<Vec<usize>, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut sizes = match args.as_slice() {
        [] => SIZES.to_vec(),
        [option, list] if option == "--sizes" => list
            .split(',')
            .map(|size| size.parse().map_err(|err| format!("size {size:?}: {err}")))
            .collect::<Result<_, _>>()?,
        _ => return Err("usage: hf207_scan_cost [--sizes N,N,...]".to_string()),
    };
    sizes.sort_unstable();
    Ok(sizes)
}

fn main() -> Result<(), String> {
    let sizes = sizes()?;
    let memory = Path::new("/dev/shm");
    let parent = if memory.is_dir() {
        memory.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    let dir = tempfile::tempdir_in(&parent).map_err(|err| err.to_string())?;
    let seeded = dir.path().join("seeded.sqlite");
    let copies = Copies {
        seeded: &seeded,
        copy: dir.path().join("copy.sqlite"),
    };
    let mut ledger = SqliteLedger::open(&seeded).map_err(|err| err.to_string())?;
    SqliteLedger::upgrade(&seeded, &NoRevocationAuthenticator).map_err(|err| err.to_string())?;

    println!("ledger directory: {}", parent.display());
    println!("| Entries | Plain decision | Identified call | Replay | Fresh check | Waiting plain write | Busy wait ran out |");
    println!("| ---: | ---: | ---: | ---: | ---: | ---: | --- |");
    let subject = Subject::new();
    let mut entries = 0;
    for size in sizes {
        while entries < size {
            subject.decide(&mut ledger).map_err(|err| err.to_string())?;
            entries += 1;
        }
        measure(&subject, &copies, entries);
    }
    Ok(())
}

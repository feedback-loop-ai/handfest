//! Limits over a period of time in the ledger: clocks, concurrent requests, restarts, every write
//! path, carried history, ancestors, replay and selection.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::path::Path;
use std::sync::Barrier;
use std::thread;

use common::{
    amounts, audited, copy_fixture, key, old_write, raw, request, sha256_hex, upgrade, verified,
    Site, LEAF, MIDDLE, NOW, ROOT,
};
use handfest_core::ast::{encode_lower_hex, MandateId};
use handfest_core::gate::{
    authorize, authorize_v2_with_reason, QuotaSnapshot, RevocationSnapshot, VerifiedMandate,
};
use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::select::{CandidateSet, Selection};
use handfest_core::trust::TrustPolicy;
use handfest_core::window::WindowTally;
use handfest_core::Verdict;
use handfest_ledger::{
    AtomicEvalRequest, AtomicSelectRequest, LedgerError, ReceiptLedger, SelectError,
    SelectionLedger, SqliteLedger, TrustPolicyLedger,
};
use rusqlite::params;

type Chain = Vec<VerifiedMandate>;

const HOUR: i64 = 3_600;
/// 10:00:00 of the day of these tests. Every fixture grant is valid from two hours before it.
const TEN: i64 = NOW + 10_000;
const FIELD: &str = "resource.amount";

/// A root grant by `name` to the holder of `to`.
fn root(name: &str, to: &str, limits: &str) -> VerifiedMandate {
    verified(&format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {ROOT})\nTO agent \"holder\" (key: {to})\nDELEGATION max 2 hops\nALLOW pay.transfer\nON account \"ops-*\"\n{limits}"
    ))
}

/// A grant of the holder of [`MIDDLE`] below `parent` to the holder of `to`.
fn child(parent: &VerifiedMandate, name: &str, to: &str, limits: &str) -> VerifiedMandate {
    let id = parent.ast.mandate_id();
    let hops = parent.ast.max_hops() - 1;
    let unit = if hops == 1 { "hop" } else { "hops" };
    verified(&format!(
        "HANDFEST v1\nPARENT {id}\nFROM agent \"holder\" (key: {MIDDLE})\nTO agent \"{name}\" (key: {to})\nDELEGATION max {hops} {unit}\nALLOW pay.transfer\nON account \"ops-*\"\n{limits}"
    ))
}

fn alone(limits: &str) -> Chain {
    vec![root("acme", LEAF, limits)]
}

fn id(chain: &[VerifiedMandate], hop: usize) -> MandateId {
    chain[hop].ast.mandate_id()
}

fn calls_full(chain: &[VerifiedMandate], hop: usize, detail: &str) -> Verdict {
    let reason = format!(
        "hop {hop} ({}): call quota exhausted ({detail})",
        id(chain, hop)
    );
    Verdict::Deny { reason }
}

/// One request for `amount` at `now`, on a connection of its own, as a restarted program makes it.
fn ask(site: &Site, chain: &[VerifiedMandate], now: i64, amount: &str) -> Verdict {
    let facts = amounts(amount, "0.0");
    let ruled = site
        .plain()
        .evaluate_and_record(chain, &request(), &facts, now);
    ruled.unwrap().0
}

/// Asks at `now` until the first denial and returns the number of permits before it. No bound of
/// these tests reaches 20, so a limit that is not enforced ends the count too.
fn permits_at(site: &Site, chain: &[VerifiedMandate], now: i64) -> usize {
    (0..20)
        .take_while(|_| ask(site, chain, now, "0.0") == Verdict::Permit)
        .count()
}

#[test]
fn hf206_two_backwards_examples() {
    let (site, five) = (Site::new(), alone("LIMIT 5 calls in any 1 hour\n"));
    for _ in 0..4 {
        assert_eq!(ask(&site, &five, TEN, "0.0"), Verdict::Permit);
    }
    assert_eq!(permits_at(&site, &five, TEN - HOUR), 1);

    let (site, two) = (Site::new(), alone("LIMIT 2 calls in any 1 hour\n"));
    let full = calls_full(&two, 0, "2/2 in any 1 hour");
    assert_eq!(ask(&site, &two, TEN, "0.0"), Verdict::Permit);
    assert_eq!(ask(&site, &two, TEN - 2 * HOUR, "0.0"), Verdict::Permit);
    // The permit recorded at 08:00 has the counted time 10:00.
    for now in [TEN + HOUR / 2, TEN + HOUR] {
        assert_eq!(ask(&site, &two, now, "0.0"), full);
    }
    assert_eq!(permits_at(&site, &two, TEN + HOUR + 1), 2);
}

#[test]
fn hf206_clock_rows() {
    let two = alone("LIMIT 2 calls in any 1 hour\n");

    // Equal times: all of them count.
    let site = Site::new();
    assert_eq!(permits_at(&site, &two, TEN), 2);
    assert_eq!(permits_at(&site, &two, TEN), 0);

    // The clock goes back and no newer charge exists: a permit that a clock two hours behind
    // recorded stops counting when the right clock is one second past the period.
    let site = Site::new();
    assert_eq!(permits_at(&site, &two, TEN - 2 * HOUR), 2);
    assert_eq!(permits_at(&site, &two, TEN - HOUR), 0);
    assert_eq!(permits_at(&site, &two, TEN), 2);

    // The clock jumps ahead by more than the period: the whole bound is there again, once a jump.
    let site = Site::new();
    for jump in 0..4 {
        assert_eq!(permits_at(&site, &two, TEN + jump * (HOUR + 1)), 2);
        assert_eq!(permits_at(&site, &two, TEN + jump * (HOUR + 1) + HOUR), 0);
    }

    // A time chosen freely empties the window as often as it likes, and the lifetime limit holds.
    let site = Site::new();
    let both = alone("LIMIT 5 calls\n  AND 2 calls in any 1 hour\n");
    let chosen = [0, 1, 2, 3].map(|jump| permits_at(&site, &both, TEN + jump * (HOUR + 1)));
    assert_eq!(chosen, [2, 2, 1, 0]);
    let spent = calls_full(&both, 0, "5/5");
    assert_eq!(ask(&site, &both, TEN + 80_000, "0.0"), spent);

    // The validity of the envelope bounds the permits, whatever the clock says.
    let site = Site::new();
    let long = alone("LIMIT 2 calls in any 10 hours\n");
    let (from, until) = (long[0].proof.valid_from, long[0].proof.valid_until);
    let step = 10 * HOUR + 1;
    let rounds = (from..=until).step_by(usize::try_from(step).unwrap());
    let permits: usize = rounds.map(|now| permits_at(&site, &long, now)).sum();
    assert_eq!(permits, 6);
    assert_eq!(i64::try_from(permits), Ok(2 * ((until - from) / step + 1)));
}

#[test]
fn hf206_far_ahead_permit_locks_then_leaves() {
    let (site, two) = (Site::new(), alone("LIMIT 2 calls in any 1 hour\n"));
    let ahead = TEN + 50_000;
    let full = calls_full(&two, 0, "2/2 in any 1 hour");
    assert_eq!(ask(&site, &two, ahead, "0.0"), Verdict::Permit);
    // The clock is right again. The next permit takes the counted time of the one far ahead.
    assert_eq!(ask(&site, &two, TEN, "0.0"), Verdict::Permit);
    for now in [TEN, TEN + HOUR + 1, ahead - 1, ahead + HOUR] {
        assert_eq!(ask(&site, &two, now, "0.0"), full);
    }
    // Another text is another mandate with a count of its own.
    let renewed = vec![root("acme, renewed", LEAF, "LIMIT 2 calls in any 1 hour\n")];
    assert_eq!(permits_at(&site, &renewed, TEN + HOUR + 1), 2);
    assert_eq!(permits_at(&site, &two, ahead + HOUR + 1), 2);
}

/// Two writers whose clocks differ by ten minutes. One is right and the other is behind.
#[test]
fn hf206_offset_writers() {
    const BEHIND: i64 = 600;
    let (site, two) = (Site::new(), alone("LIMIT 2 calls in any 1 hour\n"));
    let full = calls_full(&two, 0, "2/2 in any 1 hour");
    assert_eq!(permits_at(&site, &two, TEN - BEHIND), 2);
    // True stretches up to the period less the spread hold the bound, by either clock.
    let edge = TEN + HOUR - BEHIND;
    for reading in [TEN, edge, edge - BEHIND] {
        assert_eq!(ask(&site, &two, reading, "0.0"), full);
    }
    // One second later the right clock sees the period over and gives the bound again: the stated
    // excess. The slow clock still counts the old permits beside the new one.
    assert_eq!(ask(&site, &two, edge + 1, "0.0"), Verdict::Permit);
    let over = calls_full(&two, 0, "3/2 in any 1 hour");
    assert_eq!(ask(&site, &two, edge + 1 - BEHIND, "0.0"), over);
    assert_eq!(permits_at(&site, &two, edge + 1), 1);
    assert_eq!(permits_at(&site, &two, edge + 1 + HOUR), 0);
}

/// A site in shared memory where the system has it. A writer waits 5 seconds for the lock, which a
/// stalled disk can exceed.
fn site_off_the_disk() -> Site {
    let Ok(dir) = tempfile::tempdir_in("/dev/shm") else {
        return Site::new();
    };
    let ledger = dir.path().join("ledger.sqlite");
    Site {
        log: handfest_ledger::default_checkpoint_sidecar_path(&ledger),
        ledger,
        dir,
        witness: common::MockWitness::default(),
    }
}

/// One request over each of two chains at one moment, each on a connection of its own. Returns the
/// number of permits.
fn race(site: &Site, chains: [&Chain; 2]) -> usize {
    let start = &Barrier::new(2);
    // Opened before a thread can wait for the other.
    let both = chains.map(|chain| (chain, site.plain()));
    thread::scope(|scope| {
        let attempts = both.map(|(chain, mut ledger)| {
            scope.spawn(move || {
                let (request, facts) = (request(), amounts("0.0", "0.0"));
                start.wait();
                let ruled = ledger.evaluate_and_record(chain, &request, &facts, TEN);
                ruled.unwrap().0
            })
        });
        let verdicts = attempts.map(|attempt| attempt.join().unwrap());
        verdicts
            .iter()
            .filter(|one| **one == Verdict::Permit)
            .count()
    })
}

#[test]
fn hf206_concurrent_last_slot() {
    let grant = alone("LIMIT 2 calls in any 1 hour\n");
    for _ in 0..5 {
        let site = site_off_the_disk();
        assert_eq!(ask(&site, &grant, TEN, "0.0"), Verdict::Permit);
        assert_eq!(race(&site, [&grant, &grant]), 1);
        audited(&site.ledger).unwrap();
    }
}

#[test]
fn hf206_siblings_share_one_slot() {
    let limits = "LIMIT 1 call in any 1 hour\n";
    let top = root("acme", MIDDLE, limits);
    let [left, right] =
        ["left", "right"].map(|name| vec![top.clone(), child(&top, name, LEAF, limits)]);
    for _ in 0..5 {
        let site = site_off_the_disk();
        drop(site.plain());
        assert_eq!(race(&site, [&left, &right]), 1);
        audited(&site.ledger).unwrap();
    }
}

fn select(
    ledger: &mut impl SelectionLedger,
    chains: &[Chain],
    now: i64,
    amount: &str,
) -> Result<Selection, SelectError> {
    ledger.select_and_record(AtomicSelectRequest {
        candidates: &CandidateSet::new(key(LEAF), chains.to_vec()).unwrap(),
        request: &request(),
        facts: &amounts(amount, "0.0"),
        extra_revocations: &RevocationSnapshot::new(),
        trust: None,
        now,
    })
}

fn under_policy(
    ledger: &mut impl TrustPolicyLedger,
    chain: &[VerifiedMandate],
    now: i64,
) -> Verdict {
    let policy = format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"account","resource_pattern":"*","actions":["pay.transfer"],"owners":["{ROOT}"],"require":[]}}]}}"#
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    let eval = AtomicEvalRequest {
        chain,
        request: &request(),
        facts: &amounts("0.1", "0.0"),
        extra_revocations: &RevocationSnapshot::new(),
        now,
    };
    let ruled = ledger.evaluate_and_record_with_trust(eval, &policy.bind(None).unwrap());
    ruled.unwrap().verdict
}

#[test]
fn hf206_every_write_path_agrees() {
    type Write = fn(&Site, &Chain, i64) -> Verdict;
    let writes: [Write; 6] = [
        |site, chain, now| ask(site, chain, now, "0.1"),
        |site, chain, now| under_policy(&mut site.plain(), chain, now),
        |site, chain, now| {
            let selected = select(&mut site.plain(), std::slice::from_ref(chain), now, "0.1");
            selected.unwrap().ruling().verdict.clone()
        },
        |site, chain, now| {
            let (request, facts) = (request(), amounts("0.1", "0.0"));
            let ruled = site
                .strict()
                .evaluate_and_record(chain, &request, &facts, now);
            ruled.unwrap().0
        },
        |site, chain, now| under_policy(&mut site.strict(), chain, now),
        |site, chain, now| {
            let selected = select(&mut site.strict(), std::slice::from_ref(chain), now, "0.1");
            selected.unwrap().ruling().verdict.clone()
        },
    ];
    let grant = alone(&format!(
        "LIMIT 3 calls in any 1 hour\n  AND 0.2 USD sum({FIELD}) in any 1 minute\n"
    ));
    let sum_full = Verdict::Deny {
        reason: format!(
            "hop 0 ({}): sum quota exceeded for '{FIELD}' (0.3 USD > 0.2 USD in any 1 minute)",
            id(&grant, 0)
        ),
    };
    let expected = [
        (0, Verdict::Permit),
        (0, Verdict::Permit),
        (60, sum_full),
        (61, Verdict::Permit),
        (HOUR, calls_full(&grant, 0, "3/3 in any 1 hour")),
        (HOUR + 1, Verdict::Permit),
    ];
    for write in writes {
        let site = Site::new();
        for (after, verdict) in &expected {
            assert_eq!(write(&site, &grant, TEN + after), *verdict);
        }
        audited(&site.ledger).unwrap();
    }
}

#[test]
fn hf206_reopened_ledger_refuses() {
    let (site, grant) = (Site::new(), alone("LIMIT 1 call in any 1 hour\n"));
    let mut ledger = site.plain();
    let facts = amounts("0.0", "0.0");
    let ruled = ledger.evaluate_and_record(&grant, &request(), &facts, TEN);
    assert_eq!(ruled.unwrap().0, Verdict::Permit);
    drop(ledger);
    let full = calls_full(&grant, 0, "1/1 in any 1 hour");
    for now in [TEN, TEN + HOUR] {
        assert_eq!(ask(&site, &grant, now, "0.0"), full);
    }
    assert_eq!(ask(&site, &grant, TEN + HOUR + 1, "0.0"), Verdict::Permit);
}

/// The literals were taken from a ledger that the program before this change created.
#[test]
fn hf206_layout_and_frame_unchanged() {
    let (site, grant) = (Site::new(), alone("LIMIT 1 call in any 1 hour\n"));
    assert_eq!(permits_at(&site, &grant, TEN), 1);
    let conn = raw(&site.ledger);
    let mut stmt = conn
        .prepare("SELECT type || '|' || name || '|' || coalesce(sql, '') FROM sqlite_master ORDER BY type, name")
        .unwrap();
    let objects: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .and_then(Iterator::collect)
        .unwrap();
    assert_eq!(objects.len(), 18);
    let layout = sha256_hex(objects.join("\n").as_bytes());
    assert_eq!(
        layout,
        "d1f57d11712d38104ead85977525555a1392ede5beda3fc78d6cacdb52561740"
    );

    // The frame of the permit, member by member, ends with its evidence digest and its own hash.
    let frame = common::frame(&conn, 1);
    let text = |text: &str| format!("{:016x}{}", text.len(), encode_lower_hex(text.as_bytes()));
    let mandate = encode_lower_hex(id(&grant, 0).as_bytes());
    let expected = [
        encode_lower_hex(b"HANDFEST-RECEIPT-v2\0"),
        "00".into(),
        format!("{:016x}{mandate}", 1),
        text("ed25519") + &text(&"c".repeat(64)),
        text("pay.transfer") + &text("account") + &text("ops-main"),
        format!("{TEN:016x}"),
        "00".into(),
        format!("{:016x}{mandate}{:016x}{:016x}", 1, 1, 0),
        "01".into(),
    ]
    .concat();
    let frame = encode_lower_hex(&frame);
    assert_eq!(frame.len(), expected.len() + 128);
    assert_eq!(frame[..expected.len()], expected);
}

/// Records a version 1 permit of `chain`, as no program could: those that wrote version 1 refuse
/// the text of these grants.
fn v1_permit(path: &Path, chain: &[VerifiedMandate]) {
    let (request, facts) = (request(), amounts("0.1", "0.0"));
    let mut usage = QuotaSnapshot::new();
    WindowTally::new(NOW, chain.iter().map(|one| &one.ast)).supply(&mut usage);
    let (verdict, receipt) = authorize(chain, &request, &facts, &usage, NOW, None);
    assert_eq!(verdict, Verdict::Permit);
    let ids: Vec<String> = receipt.chain_ids.iter().map(ToString::to_string).collect();
    let conn = raw(path);
    conn.execute(
        "INSERT INTO receipts (prev_receipt_hash, receipt_hash, chain_ids_json, actor_key, action,
             resource_kind, resource_id, timestamp, verdict, deny_reason)
         VALUES (NULL, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'permit', NULL)",
        params![
            receipt.receipt_hash.to_string(),
            serde_json::to_string(&ids).unwrap(),
            request.actor_key.to_string(),
            request.action,
            request.resource_kind,
            request.resource_id,
            NOW,
        ],
    )
    .unwrap();
    for id in ids {
        conn.execute("INSERT INTO quota_calls VALUES (?1, 1)", [id])
            .unwrap();
    }
}

#[test]
fn hf206_carried_mandate_is_unknown() {
    let calls = root("acme", MIDDLE, "LIMIT 9 calls in any 1 hour\n");
    let below = vec![
        calls.clone(),
        child(&calls, "worker", LEAF, "LIMIT 9 calls in any 1 hour\n"),
    ];
    let unknown = |hop: usize, chain: &[VerifiedMandate]| Verdict::Deny {
        reason: format!(
            "hop {hop} ({}): call quota usage in any 1 hour unknown",
            id(chain, hop)
        ),
    };

    // A version 1 permit makes the usage unknown for good, long after its period too.
    let site = Site::new();
    copy_fixture("v1_empty.sqlite", site.ledger.clone());
    v1_permit(&site.ledger, &below);
    upgrade(&site.ledger);
    for now in [TEN, TEN + 80_000] {
        assert_eq!(ask(&site, &below, now, "0.0"), unknown(0, &below));
    }
    let sibling = child(&calls, "sibling", LEAF, "LIMIT 9 calls in any 1 hour\n");
    let sibling = vec![calls, sibling];
    assert_eq!(ask(&site, &sibling, TEN, "0.0"), unknown(0, &sibling));
    let other = alone("LIMIT 2 calls in any 1 hour\n");
    assert_eq!(permits_at(&site, &other, TEN), 2);
    audited(&site.ledger).unwrap();

    // Only the child is carried: a lifetime limit of the root does not hide it.
    let top = root("acme", MIDDLE, "LIMIT 9 calls\n");
    let limits = format!("LIMIT 9 calls\n  AND 0.9 USD sum({FIELD}) in any 1 hour\n");
    let chain = vec![top.clone(), child(&top, "worker", LEAF, &limits)];
    let site = Site::new();
    copy_fixture("v1_empty.sqlite", site.ledger.clone());
    v1_permit(&site.ledger, &chain);
    upgrade(&site.ledger);
    let reason = format!(
        "hop 1 ({}): sum quota usage for '{FIELD}' in any 1 hour unknown",
        id(&chain, 1)
    );
    assert_eq!(ask(&site, &chain, TEN, "0.0"), Verdict::Deny { reason });

    // A version 1 denial charged nothing, so nothing is unknown.
    let site = Site::new();
    copy_fixture("v1_empty.sqlite", site.ledger.clone());
    let facts = amounts("0.0", "0.0");
    let denied = old_write(&mut raw(&site.ledger), &below, &facts, NOW).unwrap();
    assert_ne!(denied, Verdict::Permit);
    upgrade(&site.ledger);
    assert_eq!(permits_at(&site, &below, TEN), 9);
    audited(&site.ledger).unwrap();
}

#[test]
fn hf206_full_ancestor_refuses_child() {
    let wide = "LIMIT 9 calls in any 1 hour\n";
    let two = "LIMIT 2 calls in any 1 hour\n";
    // The root is the narrow one, then the mandate in the middle of the chain.
    for (narrow, limits) in [(0, [two, two, two]), (1, [wide, two, two])] {
        let top = root("acme", MIDDLE, limits[0]);
        let middle = child(&top, "lead", MIDDLE, limits[1]);
        let leaves = ["left", "right"].map(|name| {
            let leaf = child(&middle, name, LEAF, limits[2]);
            vec![top.clone(), middle.clone(), leaf]
        });
        let site = Site::new();
        for chain in &leaves {
            assert_eq!(ask(&site, chain, TEN, "0.0"), Verdict::Permit);
        }
        for chain in &leaves {
            let full = calls_full(chain, narrow, "2/2 in any 1 hour");
            assert_eq!(ask(&site, chain, TEN + HOUR, "0.0"), full);
        }
        assert_eq!(permits_at(&site, &leaves[0], TEN + HOUR + 1), 2);
    }
}

#[test]
fn hf206_replay_reproduces_every_frame() {
    let top = root(
        "acme",
        MIDDLE,
        &format!("LIMIT 7 calls\n  AND 4 calls in any 1 hour\n  AND 0.9 USD sum({FIELD}) in any 2 hours\n"),
    );
    let limits = format!(
        "LIMIT 7 calls\n  AND 2 calls in any 1 hour\n  AND 0.5 USD sum({FIELD}) in any 2 hours\n"
    );
    let chains = ["left", "right"].map(|name| vec![top.clone(), child(&top, name, LEAF, &limits)]);
    // Chain, time and amount of each request. The clock goes back twice.
    let asked = [
        (0, 0, "0.1"),
        (1, 0, "0.4"),
        (0, -HOUR, "0.2"),
        (0, 0, "0.1"),
        (1, HOUR, "0.2"),
        (1, HOUR + 1, "0.1"),
        (0, HOUR + 1, "0.3"),
        (1, 10, "0.2"),
        (0, 2 * HOUR + 2, "0.1"),
        (1, 3 * HOUR + 2, "0.5"),
    ];
    let site = Site::new();
    for (chain, after, amount) in asked {
        ask(&site, &chains[chain], TEN + after, amount);
    }

    audited(&site.ledger).unwrap();
    let reopened = SqliteLedger::open_read_only(&site.ledger).unwrap();
    let recorded: Vec<ReceiptV2> = reopened
        .list_receipts()
        .unwrap()
        .iter()
        .map(|one| one.receipt().as_v2().unwrap().clone())
        .collect();
    assert_eq!(recorded.len(), asked.len());
    let mut permits = 0;
    for (at, ((chain, after, amount), receipt)) in asked.into_iter().zip(&recorded).enumerate() {
        let (chain, now) = (&chains[chain], receipt.timestamp());
        assert_eq!(now, TEN + after);
        let mut tally = WindowTally::new(now, chain.iter().map(|one| &one.ast));
        let mut usage = QuotaSnapshot::new();
        for earlier in &recorded[..at] {
            tally.observe(earlier).unwrap();
            for group in earlier.charges() {
                let id = group.mandate_id();
                usage.set_calls(id, usage.calls_for(&id) + 1);
                for charge in group.sums() {
                    let sum = usage.sum_for(&id, charge.unit(), charge.field());
                    let sum = sum.checked_add(&charge.amount()).unwrap();
                    usage.set_sum(id, charge.unit(), charge.field(), sum);
                }
            }
        }
        // The ledger reads the counters of the request's own mandates only.
        usage
            .per_mandate
            .retain(|id, _| chain.iter().any(|one| one.ast.mandate_id() == *id));
        tally.supply(&mut usage);
        let previous = at.checked_sub(1).map(|at| recorded[at].receipt_hash());
        let (verdict, replayed) = authorize_v2_with_reason(
            chain,
            &request(),
            &amounts(amount, "0.0"),
            &usage,
            &RevocationSnapshot::new(),
            now,
            previous,
        );
        assert_eq!(replayed.encode(), receipt.encode(), "request {at}");
        assert_eq!(replayed.evidence(), receipt.evidence());
        permits += usize::from(verdict == Verdict::Permit);
    }
    assert_eq!((permits, recorded.len()), (6, 10));
}

/// Three grants with one call an hour each, in the order in which a selection tries them.
fn three_in_order() -> [Chain; 3] {
    let mut chains =
        ["one", "two", "three"].map(|name| vec![root(name, LEAF, "LIMIT 1 call in any 1 hour\n")]);
    chains.sort_by_key(|chain| id(chain, 0));
    chains
}

const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

fn offered(chains: &[Chain; 3], order: [usize; 3]) -> Vec<Chain> {
    order.map(|at| chains[at].clone()).to_vec()
}

/// The first mandate of the chain that a selection permitted.
fn chosen(selection: &Selection) -> MandateId {
    let Selection::Ruled(ruling) = selection else {
        panic!("expected a ruling on one chain: {selection:?}");
    };
    assert_eq!(ruling.verdict, Verdict::Permit);
    ruling.receipt.chain_ids()[0]
}

#[test]
fn hf206_selection_skips_full_and_unknown() {
    let chains = three_in_order();
    let mut recorded = Vec::new();
    for order in ORDERS {
        // The first grant has a version 1 permit, so its usage is unknown. The second is full.
        let site = Site::new();
        copy_fixture("v1_empty.sqlite", site.ledger.clone());
        v1_permit(&site.ledger, &chains[0]);
        upgrade(&site.ledger);
        assert_eq!(ask(&site, &chains[1], TEN, "0.0"), Verdict::Permit);

        let offer = offered(&chains, order);
        let selection = select(&mut site.plain(), &offer, TEN, "0.0").unwrap();
        assert_eq!(chosen(&selection), id(&chains[2], 0));
        let charged: Vec<_> = selection
            .ruling()
            .receipt
            .charges()
            .iter()
            .map(|group| group.mandate_id())
            .collect();
        assert_eq!(charged, [id(&chains[2], 0)]);

        let selection = select(&mut site.plain(), &offer, TEN + HOUR, "0.0").unwrap();
        let Selection::NoMatch { ruling, refused } = &selection else {
            panic!("no grant has room: {selection:?}");
        };
        let codes: Vec<_> = refused.iter().map(|one| one.code).collect();
        assert_eq!(codes, [RefusalCode::CallQuotaExhausted; 3]);
        let Verdict::Deny { reason } = &ruling.verdict else {
            panic!("a denial");
        };
        assert!(!reason.contains("1/1") && !reason.contains("in any"));
        recorded.push(common::rows(&site.ledger));
        audited(&site.ledger).unwrap();
    }
    recorded.dedup();
    assert_eq!(recorded.len(), 1, "the order of the offer has no effect");
}

/// The stored total of a sum over a period falls at no time. When it cannot take another amount, the
/// request is refused and recorded, and a selection goes on to the next chain.
#[test]
fn hf206_a_total_that_cannot_grow_is_a_recorded_refusal() {
    let limits = format!("LIMIT 1000000000.0 USD sum({FIELD}) in any 1 hour\n");
    let mut chains = ["one", "two"].map(|name| vec![root(name, LEAF, &limits)]);
    chains.sort_by_key(|chain| id(chain, 0));
    let (site, first) = (Site::new(), &chains[0]);
    // 28 places after the point leave room for a total of about 17 billion.
    let least = "0.0000000000000000000000000001";
    assert_eq!(ask(&site, first, TEN, least), Verdict::Permit);
    let at = |round: i64| TEN + round * (HOUR + 1);
    let most = "1000000000.0";
    let permits =
        (1..30).take_while(|round| ask(&site, first, at(*round), most) == Verdict::Permit);
    assert_eq!(permits.count(), 17);
    let reason = format!("hop 0 ({}): sum quota arithmetic overflow", id(first, 0));
    let denied = Verdict::Deny { reason };
    assert_eq!(ask(&site, first, at(19), most), denied);
    let recorded = site.plain().list_receipts().unwrap();
    assert_eq!(recorded.len(), 20, "both refusals are recorded");
    let last = recorded.last().unwrap().receipt().as_v2().unwrap();
    let overflow = VerdictV2::Deny(RefusalCode::SumOverflow);
    assert_eq!(last.verdict(), overflow);

    let selection = select(&mut site.plain(), &chains, at(20), most).unwrap();
    assert_eq!(chosen(&selection), id(&chains[1], 0));
    audited(&site.ledger).unwrap();
}

#[test]
fn hf206_order_ignores_usage() {
    let chains = three_in_order();
    for order in ORDERS {
        let site = Site::new();
        // The first grant has been used most, in periods that are over.
        for earlier in [TEN - 2 * (HOUR + 1), TEN - HOUR - 1] {
            assert_eq!(ask(&site, &chains[0], earlier, "0.0"), Verdict::Permit);
        }
        let pick = |now| {
            let selection = select(&mut site.plain(), &offered(&chains, order), now, "0.0");
            chosen(&selection.unwrap())
        };
        // A free slot of the first grant is taken again, however much it was used before.
        for round in 0..2 {
            for chain in &chains {
                assert_eq!(pick(TEN + round * (HOUR + 1)), id(chain, 0));
            }
        }
    }
}

#[test]
fn hf206_contradiction_refuses_the_set() {
    let chains = three_in_order();
    for order in ORDERS {
        let site = Site::new();
        let last = id(&chains[2], 0);
        assert_eq!(
            ask(&site, &chains[2], TEN - 2 * HOUR, "0.0"),
            Verdict::Permit
        );
        let contradict = format!("UPDATE quota_calls SET calls = 2 WHERE mandate_id = '{last}'");
        assert_eq!(raw(&site.ledger).execute(&contradict, []).unwrap(), 1);

        // The first grant would be chosen. The history of the last one refuses the request.
        let before = site.state();
        let offer = offered(&chains, order);
        let refused = select(&mut site.plain(), &offer, TEN, "0.0");
        assert!(
            matches!(
                refused,
                Err(SelectError::Ledger(LedgerError::QuotaAccounting(ref found)))
                    if found.contains(&last.to_string())
            ),
            "{refused:?}"
        );
        assert_eq!(site.state(), before);

        // The request of another actor reads no usage, so it is denied and recorded as before.
        let mut other = request();
        other.actor_key = key(MIDDLE);
        let selection = site.plain().select_and_record(AtomicSelectRequest {
            candidates: &CandidateSet::new(key(LEAF), offer).unwrap(),
            request: &other,
            facts: &amounts("0.0", "0.0"),
            extra_revocations: &RevocationSnapshot::new(),
            trust: None,
            now: TEN,
        });
        assert!(matches!(selection, Ok(Selection::ActorMismatch(_))));
    }
}

#[test]
fn hf206_candidates_share_an_ancestor_window() {
    let limits = "LIMIT 2 calls in any 1 hour\n";
    let top = root("acme", MIDDLE, limits);
    let mut chains =
        ["left", "right"].map(|name| vec![top.clone(), child(&top, name, LEAF, limits)]);
    chains.sort_by_key(|chain| id(chain, 1));
    let site = Site::new();
    let pick = |now| select(&mut site.plain(), &chains, now, "0.0").unwrap();
    for _ in 0..2 {
        let selection = pick(TEN);
        let taken = selection.ruling().receipt.chain_ids();
        assert_eq!(taken, [id(&chains[0], 0), id(&chains[0], 1)]);
    }
    // The second child was never used. The two slots of the root are gone.
    let selection = pick(TEN + HOUR);
    let Selection::NoMatch { refused, .. } = &selection else {
        panic!("the root is full: {selection:?}");
    };
    assert_eq!(refused.len(), 2);
    let full = calls_full(&chains[1], 0, "2/2 in any 1 hour");
    assert_eq!(ask(&site, &chains[1], TEN + HOUR, "0.0"), full);
    assert_eq!(chosen(&pick(TEN + HOUR + 1)), id(&chains[0], 0));
}

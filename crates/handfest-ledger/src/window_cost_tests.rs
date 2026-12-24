//! What a decision costs on a long ledger. It prints times and asserts none.

use std::fs;
use std::time::Instant;

use handfest_core::ast::MandateId;
use handfest_core::gate::{
    authorize_v2_with_reason, QuotaSnapshot, RevocationSnapshot, VerifiedMandate,
};
use handfest_core::window::WindowTally;
use handfest_core::Verdict;
use rusqlite::Transaction;

use super::reads::{self, Reads};
use crate::history::{self, load_tip};
use crate::quotas::{apply_quota_updates, compute_quota_updates, QuotaUpdates};
use crate::test_common::{amounts, request, verified, Site, LEAF, NOW, ROOT};
use crate::write::append_decision;

/// One receipt in this many names the grant with a limit over a period.
const SHARE: usize = 10;

fn grant(name: &str, limits: &str) -> [VerifiedMandate; 1] {
    [verified(&format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {ROOT})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\n{limits}"
    ))]
}

/// Fills the ledger with `count` permits of the core gate in one transaction. Recording them one by
/// one would take a time that grows with the square of the count.
fn fill(site: &Site, count: usize, windowed: &[VerifiedMandate], other: &[VerifiedMandate]) {
    let mut ledger = site.plain();
    let (conn, _) = ledger.connection_mut().unwrap();
    let tx = conn.transaction().unwrap();
    let tip = load_tip(&tx).unwrap();
    let (mut receipt_hash, mut entry_hash) = (tip.receipt_hash, tip.entry_hash);
    let (request, facts, none) = (request(), amounts("0.1", "0.0"), RevocationSnapshot::new());
    let mut usage = QuotaSnapshot::new();
    WindowTally::new(NOW, [&windowed[0].ast]).supply(&mut usage);
    for at in 0..count {
        let chain = if at % SHARE == 0 { windowed } else { other };
        let now = NOW + i64::try_from(at % 1_000).unwrap();
        let (verdict, receipt) =
            authorize_v2_with_reason(chain, &request, &facts, &usage, &none, now, receipt_hash);
        assert_eq!(verdict, Verdict::Permit);
        let updates = compute_quota_updates(receipt.charges(), &usage).unwrap();
        for (id, calls) in updates.calls {
            usage.set_calls(id, u64::try_from(calls).unwrap());
        }
        for (id, unit, field, total) in updates.sums {
            usage.set_sum(id, unit, field, total);
        }
        append_decision(&tx, &receipt, None, entry_hash).unwrap();
        receipt_hash = Some(receipt.receipt_hash());
        entry_hash = history::entry_hash(entry_hash, receipt.receipt_hash(), None);
    }
    store_counters(
        &tx,
        &usage,
        &[windowed, other].map(|one| one[0].ast.mandate_id()),
    );
    tx.commit().unwrap();
}

/// Writes the final counters through the function that every decision uses.
fn store_counters(tx: &Transaction<'_>, usage: &QuotaSnapshot, ids: &[MandateId]) {
    let mut updates = QuotaUpdates {
        calls: Vec::new(),
        sums: Vec::new(),
    };
    for id in ids {
        let calls = i64::try_from(usage.calls_for(id)).unwrap();
        updates.calls.push((*id, calls));
        for ((unit, field), total) in &usage.per_mandate[id].sums {
            updates
                .sums
                .push((*id, unit.clone(), field.clone(), *total));
        }
    }
    apply_quota_updates(tx, &updates).unwrap();
}

/// Run with `HF206_RECEIPTS` for another size and `--nocapture` for the numbers.
#[test]
fn hf206_decision_cost() {
    let count = std::env::var("HF206_RECEIPTS").map_or(200, |raw| raw.parse().unwrap());
    let site = Site::new();
    let windowed = grant(
        "windowed",
        "LIMIT 1000000 calls in any 1 day\n  AND 1000000.0 USD sum(resource.amount) in any 1 day\n",
    );
    let other = grant(
        "other",
        "LIMIT 1000000 calls\n  AND 1000000.0 USD sum(resource.amount)\n",
    );
    fill(&site, count, &windowed, &other);
    let size = fs::metadata(&site.ledger).unwrap().len();

    let mut ledger = site.plain();
    let facts = amounts("0.1", "0.0");
    reads::take();
    let mut timed = |chain: &[VerifiedMandate]| {
        let start = Instant::now();
        let ruled = ledger.evaluate_and_record(chain, &request(), &facts, NOW + 1_000);
        let elapsed = start.elapsed();
        assert_eq!(ruled.unwrap().0, Verdict::Permit);
        (elapsed, reads::take())
    };
    // The first decision after the fill warms the caches for both timed ones.
    timed(&other);
    let (without, nothing) = timed(&other);
    let (with, history) = timed(&windowed);
    assert_eq!(nothing, Reads::default());
    let decoded = u32::try_from(count.div_ceil(SHARE)).unwrap();
    assert_eq!(history, Reads { passes: 1, decoded });
    println!(
        "receipts {count}, naming the windowed grant {decoded}, file {size} bytes, \
         decision without a window {without:?}, with a window {with:?}"
    );
}

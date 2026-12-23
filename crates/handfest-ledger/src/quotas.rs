//! Atomic chain-wide quota snapshot loading and update helpers for [`SqliteLedger`].

use std::collections::BTreeSet;

use handfest_core::ast::{Decimal, MandateId};
use handfest_core::gate::QuotaSnapshot;
use handfest_core::receipt::MandateChargeGroup;
use rusqlite::{params, OptionalExtension, Transaction};

use crate::LedgerError;

pub(crate) struct QuotaUpdates {
    pub(crate) calls: Vec<(MandateId, i64)>,
    pub(crate) sums: Vec<(MandateId, String, String, Decimal)>,
}

pub(crate) fn load_quota_snapshot(
    tx: &Transaction<'_>,
    chain_ids: &[MandateId],
) -> Result<QuotaSnapshot, LedgerError> {
    let mut snapshot = QuotaSnapshot::new();
    let unique: BTreeSet<MandateId> = chain_ids.iter().copied().collect();

    let mut calls_stmt = tx.prepare("SELECT calls FROM quota_calls WHERE mandate_id = ?1")?;
    let mut sums_stmt =
        tx.prepare("SELECT unit, field, total FROM quota_sums WHERE mandate_id = ?1")?;

    for mid in unique {
        let mid_str = mid.to_string();
        if let Some(calls_i64) = calls_stmt
            .query_row(params![&mid_str], |row| row.get::<_, i64>(0))
            .optional()?
        {
            let calls = u64::try_from(calls_i64).map_err(|_| {
                LedgerError::QuotaAccounting(format!(
                    "negative stored call count {calls_i64} for {mid}"
                ))
            })?;
            snapshot.set_calls(mid, calls);
        }

        let mut rows = sums_stmt.query(params![&mid_str])?;
        while let Some(row) = rows.next()? {
            let unit: String = row.get(0)?;
            let field: String = row.get(1)?;
            let total_raw: String = row.get(2)?;
            let total = Decimal::parse(&total_raw).map_err(|err| {
                LedgerError::QuotaAccounting(format!(
                    "corrupt decimal total '{total_raw}' for ({mid}, {unit}, {field}): {err}"
                ))
            })?;
            if total.is_negative() {
                return Err(LedgerError::QuotaAccounting(format!(
                    "negative stored sum total '{total}' for ({mid}, {unit}, {field})"
                )));
            }
            snapshot.set_sum(mid, unit, field, total);
        }
    }

    Ok(snapshot)
}

/// Adds the charges that a permit's frame records to the snapshot it was decided on.
pub(crate) fn compute_quota_updates(
    charges: &[MandateChargeGroup],
    usage: &QuotaSnapshot,
) -> Result<QuotaUpdates, LedgerError> {
    let mut calls = Vec::with_capacity(charges.len());
    let mut sums = Vec::new();
    for group in charges {
        let mid = group.mandate_id();
        let next_calls = usage
            .calls_for(&mid)
            .checked_add(group.calls())
            .and_then(|v| i64::try_from(v).ok())
            .ok_or_else(|| {
                LedgerError::QuotaAccounting(format!("call quota overflow for {mid}"))
            })?;
        calls.push((mid, next_calls));
        for charge in group.sums() {
            let (unit, field) = (charge.unit().to_string(), charge.field().to_string());
            let next = add_non_negative_sum(usage, &mid, &unit, &field, &charge.amount())?;
            sums.push((mid, unit, field, next));
        }
    }
    Ok(QuotaUpdates { calls, sums })
}

pub(crate) fn apply_quota_updates(
    tx: &Transaction<'_>,
    updates: &QuotaUpdates,
) -> Result<(), LedgerError> {
    let mut calls_stmt = tx.prepare(
        "INSERT INTO quota_calls (mandate_id, calls) VALUES (?1, ?2)
         ON CONFLICT(mandate_id) DO UPDATE SET calls = excluded.calls",
    )?;
    for (mid, calls) in &updates.calls {
        calls_stmt.execute(params![mid.to_string(), calls])?;
    }

    let mut sums_stmt = tx.prepare(
        "INSERT INTO quota_sums (mandate_id, unit, field, total) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(mandate_id, unit, field) DO UPDATE SET total = excluded.total",
    )?;
    for (mid, unit, field, total) in &updates.sums {
        sums_stmt.execute(params![mid.to_string(), unit, field, total.to_string()])?;
    }
    Ok(())
}

fn add_non_negative_sum(
    usage: &QuotaSnapshot,
    mid: &MandateId,
    unit: &str,
    field: &str,
    delta: &Decimal,
) -> Result<Decimal, LedgerError> {
    let prior = usage.sum_for(mid, unit, field);
    if prior.is_negative() {
        return Err(LedgerError::QuotaAccounting(format!(
            "negative prior sum total for ({mid}, {unit}, {field})"
        )));
    }
    prior.checked_add(delta).ok_or_else(|| {
        LedgerError::QuotaAccounting(format!(
            "decimal overflow adding {delta} to {prior} for ({mid}, {unit}, {field})"
        ))
    })
}

#[cfg(test)]
mod tests {
    use handfest_core::ast::{parse_rfc3339_utc, KeyId, Scalar};
    use handfest_core::cnl::parse_mandate;
    use handfest_core::gate::{
        authorize_v2, ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
    };
    use handfest_core::receipt::ReceiptV2;
    use handfest_core::AssuranceLevel;
    use rusqlite::Connection;

    use super::*;

    fn sum_mandate() -> VerifiedMandate {
        let ast = parse_mandate(concat!(
            "HANDFEST v1\n",
            "FROM org \"acme\" (key: ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)\n",
            "TO agent \"bot\" (key: ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)\n",
            "DELEGATION max 0 hops\n",
            "ALLOW pay.transfer\n",
            "ON account \"ops-*\"\n",
            "LIMIT 100.0 USD sum(resource.amount)\n",
        ))
        .unwrap();
        let proof = VerifiedAnchorProof {
            anchor_id: "test".to_string(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: ast.from().key().clone(),
            actor_kind: ast.from().kind(),
            valid_from: parse_rfc3339_utc("2026-11-24T00:00:00Z").unwrap(),
            valid_until: parse_rfc3339_utc("2026-11-26T00:00:00Z").unwrap(),
        };
        VerifiedMandate::legacy(ast, proof)
    }

    #[test]
    fn load_quota_snapshot_rejects_negative_calls_and_corrupt_sum() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE quota_calls (mandate_id TEXT PRIMARY KEY, calls INTEGER NOT NULL);
             CREATE TABLE quota_sums (mandate_id TEXT NOT NULL, unit TEXT NOT NULL, field TEXT NOT NULL, total TEXT NOT NULL, PRIMARY KEY (mandate_id, unit, field));",
        )
        .unwrap();
        let mid = MandateId::sha256(b"q1");
        conn.execute(
            "INSERT INTO quota_calls (mandate_id, calls) VALUES (?1, -1)",
            params![mid.to_string()],
        )
        .unwrap();
        {
            let tx = conn.transaction().unwrap();
            assert!(matches!(
                load_quota_snapshot(&tx, &[mid]),
                Err(LedgerError::QuotaAccounting(_))
            ));
        }

        conn.execute("UPDATE quota_calls SET calls = 1", [])
            .unwrap();
        conn.execute(
            "INSERT INTO quota_sums (mandate_id, unit, field, total) VALUES (?1, 'USD', 'resource.amount', 'not-a-decimal')",
            params![mid.to_string()],
        )
        .unwrap();
        {
            let tx = conn.transaction().unwrap();
            assert!(matches!(
                load_quota_snapshot(&tx, &[mid]),
                Err(LedgerError::QuotaAccounting(_))
            ));
        }
    }

    /// A permit for 10 USD under `vm`.
    fn permit(vm: &VerifiedMandate) -> ReceiptV2 {
        let request = ActionRequest {
            actor_key: KeyId::parse(&format!("ed25519:{}", "b".repeat(64))).unwrap(),
            action: "pay.transfer".to_string(),
            resource_kind: "account".to_string(),
            resource_id: "ops-1".to_string(),
        };
        let facts = VerifiedFacts::new().with(
            "resource.amount",
            Scalar::Decimal(Decimal::parse("10.0").unwrap()),
        );
        let now = parse_rfc3339_utc("2026-11-25T00:00:00Z").unwrap();
        let chain = std::slice::from_ref(vm);
        authorize_v2(chain, &request, &facts, &QuotaSnapshot::new(), now, None)
    }

    #[test]
    fn compute_quota_updates_adds_frame_charges_and_guards_every_bound() {
        let vm = sum_mandate();
        let mid = vm.ast.mandate_id();
        let receipt = permit(&vm);
        let sum = |raw: Decimal| {
            let mut usage = QuotaSnapshot::new();
            usage.set_sum(mid, "USD", "resource.amount", raw);
            usage
        };
        let error = |usage: &QuotaSnapshot| match compute_quota_updates(receipt.charges(), usage) {
            Err(LedgerError::QuotaAccounting(message)) => message,
            _ => panic!("expected a quota accounting error"),
        };

        let mut prior = sum(Decimal::parse("2.5").unwrap());
        prior.set_calls(mid, 4);
        let updates = compute_quota_updates(receipt.charges(), &prior).unwrap();
        assert_eq!(updates.calls, [(mid, 5)]);
        let total = Decimal::parse("12.5").unwrap();
        let key = ("USD".to_string(), "resource.amount".to_string());
        assert_eq!(updates.sums, [(mid, key.0, key.1, total)]);

        // Call counter overflow past i64::MAX.
        let mut overflow_usage = QuotaSnapshot::new();
        overflow_usage.set_calls(mid, u64::try_from(i64::MAX).unwrap());
        assert_eq!(
            error(&overflow_usage),
            format!("call quota overflow for {mid}")
        );

        // Negative prior sum in QuotaSnapshot.
        assert_eq!(
            error(&sum(Decimal::parse("-1.0").unwrap())),
            format!("negative prior sum total for ({mid}, USD, resource.amount)")
        );

        // Decimal addition overflow in prior + delta.
        let max = Decimal::new(i128::MAX, 0).unwrap();
        assert_eq!(
            error(&sum(max)),
            format!("decimal overflow adding 10.0 to {max} for ({mid}, USD, resource.amount)")
        );
    }
}

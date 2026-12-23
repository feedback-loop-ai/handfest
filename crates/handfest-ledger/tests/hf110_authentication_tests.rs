//! HF-110 with HF-903 and HF-108: the v2 write path, the upgrade and the repair with stored
//! revocations that the attached verifier accepts or refuses.
//!
//! No signature is verified here. [`Only`] accepts the rows whose signature text it lists. The
//! program tests of both stories use real signatures.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::{check_chain_revocations, RevocationSnapshot, VerifiedRevocation};
use handfest_ledger::{
    AnchoredLedger, LedgerError, LedgerFormat, NoRevocationAuthenticator, RepairStatus,
    RevocationAuthError, RevocationAuthenticator, SqliteLedger, StoredRevocation,
    TransitionRefusal, TransitionRequest, TrustPolicyLedger, WitnessPolicy,
};

use common::{
    audited, chain, copy_fixture, fixture, key, permit, raw, request, revoke, rule_for_owner, Site,
    UnverifiedStandIn, LEAF, MIDDLE, NOW, ROOT,
};

/// Accepts exactly the rows whose signature text is listed, and records what it was asked.
#[derive(Clone)]
struct Only {
    accepted: BTreeSet<String>,
    asked: Rc<RefCell<Vec<String>>>,
}

impl Only {
    fn new<'a>(rows: impl IntoIterator<Item = &'a StoredRevocation>) -> Self {
        let signature = |row: &StoredRevocation| row.signature_hex.clone();
        Self {
            accepted: rows.into_iter().map(signature).collect(),
            asked: Rc::default(),
        }
    }
}

impl RevocationAuthenticator for Only {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        self.asked.borrow_mut().push(signature_hex.to_string());
        if !self.accepted.contains(signature_hex) {
            return Err(RevocationAuthError::Refused("not listed".into()));
        }
        UnverifiedStandIn.authenticate_revocation(fields, signature_hex)
    }
}

fn stored(site: &Site) -> Vec<StoredRevocation> {
    audited(&site.ledger).unwrap().stored_revocations
}

fn signatures(rows: &[StoredRevocation]) -> Vec<String> {
    rows.iter().map(|row| row.signature_hex.clone()).collect()
}

/// A copy of the frozen v1 ledger with two revocations, and of its log.
fn v1_site() -> Site {
    let site = Site::new();
    copy_fixture("v1_revoked.sqlite", site.ledger.clone());
    let log = "v1_revoked.sqlite.checkpoints.jsonl";
    assert!(fixture(log).exists());
    copy_fixture(log, site.log.clone());
    site
}

/// A ledger that was created in the v2 format, with two revocations and their checkpoints.
fn new_site() -> Site {
    let site = Site::with_permit();
    let mut writer = site.strict();
    revoke(&mut writer, "first").unwrap();
    let second = common::revocation("second", NOW);
    handfest_ledger::ReceiptLedger::record_revocation(&mut writer, &second, &"cd".repeat(64))
        .unwrap();
    site
}

fn transition<A: RevocationAuthenticator>(site: &Site, with: &A) -> Result<(), LedgerError> {
    let request = TransitionRequest {
        ledger: &site.ledger,
        log: &site.log,
        registry: &site.registry(),
        policy: WitnessPolicy::SyncStrict,
    };
    SqliteLedger::transition(&request, with).map(|_| ())
}

fn upgraded_site() -> Site {
    let site = v1_site();
    transition(&site, &UnverifiedStandIn).unwrap();
    site
}

fn attached<A: RevocationAuthenticator>(site: &Site, authenticator: A) -> SqliteLedger<A> {
    SqliteLedger::open(&site.ledger)
        .unwrap()
        .with_revocation_authenticator(authenticator)
}

/// Every operation that rules on stored revocations: a decision without a policy, under one that
/// admits the chain and under one that refuses it, an early denial and the read for discovery.
fn enforce<L: TrustPolicyLedger>(ledger: &mut L) -> [(&'static str, Result<(), LedgerError>); 5] {
    let chain = chain(["LIMIT 1000 calls\n"; 2]);
    let none = RevocationSnapshot::new();
    [
        ("unpinned", permit(ledger, 60).map(|_| ())),
        ("admitted", rule_for_owner(ledger, 61, ROOT).map(|_| ())),
        (
            "refused by policy",
            rule_for_owner(ledger, 62, MIDDLE).map(|_| ()),
        ),
        (
            "early denial",
            ledger
                .record_denial_with_revocations(
                    &chain,
                    &key(LEAF),
                    &request(),
                    &none,
                    NOW + 63,
                    "denied".to_string(),
                )
                .map(|_| ()),
        ),
        (
            "load",
            ledger.load_revocations().map(|loaded| {
                check_chain_revocations(&chain, &loaded, NOW + 64).unwrap();
            }),
        ),
    ]
}

/// Requires the typed failure that names `row` at `seq`.
#[track_caller]
fn assert_names(error: &LedgerError, row: &StoredRevocation, at: u64, context: &str) {
    let LedgerError::RevocationAuthentication {
        revocation_id, seq, ..
    } = error
    else {
        panic!("{context}: {error:?}");
    };
    assert_eq!((*revocation_id, *seq), (row.revocation_id, at), "{context}");
}

/// Version 2 receipts and charged calls.
fn usage(site: &Site) -> (i64, i64) {
    raw(&site.ledger)
        .query_row(
            "SELECT (SELECT count(*) FROM receipts_v2), (SELECT total(calls) FROM quota_calls)",
            [],
            |row| Ok((row.get(0)?, row.get::<_, f64>(1)? as i64)),
        )
        .unwrap()
}

fn assert_all_refuse<A: RevocationAuthenticator + Clone>(
    site: &Site,
    with: &A,
    row: &StoredRevocation,
    seq: u64,
    context: &str,
) {
    let before = site.state();
    let anchored = site.witness.calls();
    for (route, result) in enforce(&mut attached(site, with.clone())) {
        let context = format!("{context}, {route}");
        assert_names(&result.unwrap_err(), row, seq, &context);
        assert_eq!(site.state(), before, "{context}");
    }
    let mut witnessed = AnchoredLedger::with_checkpoint_file(
        attached(site, with.clone()),
        site.witness.clone(),
        WitnessPolicy::SyncStrict,
        &site.log,
    )
    .unwrap();
    for (route, result) in enforce(&mut witnessed) {
        let context = format!("{context}, witnessed {route}");
        assert_names(&result.unwrap_err(), row, seq, &context);
        assert_eq!(site.state(), before, "{context}");
    }
    assert_eq!(site.witness.calls(), anchored, "{context}: a checkpoint");
}

#[test]
fn v2_writes_refuse_a_bad_row_on_new_and_upgraded_ledgers() {
    for (name, site) in [("new", new_site()), ("upgraded", upgraded_site())] {
        let rows = stored(&site);
        assert_eq!(rows.len(), 2, "{name}");
        assert_ne!(rows[0].signature_hex, rows[1].signature_hex, "{name}");
        assert_all_refuse(&site, &Only::new([&rows[1]]), &rows[0], 1, name);
        assert_all_refuse(&site, &Only::new([&rows[0]]), &rows[1], 2, name);
        assert_all_refuse(&site, &NoRevocationAuthenticator, &rows[0], 1, name);

        // The same five go through once every row is accepted: four receipts, and two permits that
        // charge both mandates. Each was given both rows in order. The witnessed ones go first,
        // because a strict log must cover every earlier permit.
        let genuine = Only::new(&rows);
        let mut expected = usage(&site);
        for witnessed in [true, false] {
            let ledger = attached(&site, genuine.clone());
            let results = if witnessed {
                let policy = WitnessPolicy::SyncStrict;
                let witness = site.witness.clone();
                enforce(
                    &mut AnchoredLedger::with_checkpoint_file(ledger, witness, policy, &site.log)
                        .unwrap(),
                )
            } else {
                enforce(&mut { ledger })
            };
            for (route, result) in results {
                result.unwrap_or_else(|err| panic!("{name} {route} {witnessed}: {err}"));
            }
            let asked = genuine.asked.take();
            assert_eq!(
                asked,
                vec![signatures(&rows); 5].concat(),
                "{name} {witnessed}"
            );
            expected = (expected.0 + 4, expected.1 + 4);
            assert_eq!(usage(&site), expected, "{name} {witnessed}");
        }
        audited(&site.ledger).unwrap();
    }
}

#[test]
fn a_v1_ledger_is_refused_for_its_format_before_any_row_is_authenticated() {
    let site = v1_site();
    let rows = stored(&site);
    let before = site.state();
    let refused = SqliteLedger::open(&site.ledger).map(|_| ()).unwrap_err();
    assert!(
        matches!(refused, LedgerError::TransitionRequired(_)),
        "{refused:?}"
    );

    // A reader is not held back by the format, and authenticates.
    let read = |with: Only| {
        let ledger = SqliteLedger::open_read_only(&site.ledger).unwrap();
        ledger
            .with_revocation_authenticator(with)
            .load_revocations()
    };
    assert_eq!(read(Only::new(&rows)).unwrap().iter().count(), 2);
    let err = read(Only::new([&rows[0]])).unwrap_err();
    assert_names(&err, &rows[1], 2, "v1 read");

    // A writer that was attached to the file while it was v2 rules on the file as it now is.
    let upgraded = upgraded_site();
    let genuine = Only::new(&rows);
    let mut writer = attached(&upgraded, genuine.clone());
    std::fs::copy(&site.ledger, &upgraded.ledger).unwrap();
    for (route, result) in enforce(&mut writer).into_iter().take(4) {
        let err = result.unwrap_err();
        assert!(
            matches!(err, LedgerError::TransitionRequired(_)),
            "{route}: {err:?}"
        );
    }
    assert!(!genuine.asked.borrow().is_empty(), "only the read asked");
    assert_eq!(*genuine.asked.borrow(), signatures(&rows));
    assert_eq!(site.state(), before);
}

#[test]
fn the_upgrade_authenticates_every_row_and_refuses_without_a_change() {
    let site = v1_site();
    let rows = stored(&site);
    let before = site.state();
    let refuse = |result: Result<(), LedgerError>, at: usize| {
        let seq = u64::try_from(at + 1).unwrap();
        assert_names(&result.unwrap_err(), &rows[at], seq, "upgrade");
        assert_eq!(site.state(), before);
        assert_eq!(
            audited(&site.ledger).unwrap().coverage.format,
            LedgerFormat::V1
        );
    };
    refuse(transition(&site, &NoRevocationAuthenticator), 0);
    refuse(transition(&site, &Only::new([])), 0);
    refuse(transition(&site, &Only::new([&rows[1]])), 0);
    refuse(transition(&site, &Only::new([&rows[0]])), 1);

    let genuine = Only::new(&rows);
    transition(&site, &genuine).unwrap();
    assert_eq!(genuine.asked.take(), signatures(&rows));
    assert_eq!(stored(&site), rows);

    // What the upgrade accepted is no licence: each later decision asks its own verifier again.
    let narrower = Only::new([&rows[0]]);
    assert_all_refuse(&site, &narrower, &rows[1], 2, "after the upgrade");
}

/// A bad row is named even where the checkpoint log would refuse the upgrade as well.
#[test]
fn the_upgrade_authenticates_every_row_before_it_reads_the_log() {
    let site = v1_site();
    let rows = stored(&site);
    std::fs::write(&site.log, b"").unwrap();
    let before = site.state();
    let refused = transition(&site, &Only::new([&rows[0]])).unwrap_err();
    assert_names(&refused, &rows[1], 2, "with an empty log");
    assert_eq!(site.state(), before);

    // With every row accepted, the log alone refuses.
    let genuine = Only::new(&rows);
    let refused = transition(&site, &genuine).unwrap_err();
    assert_eq!(genuine.asked.take(), signatures(&rows));
    let uncovered = matches!(
        refused,
        LedgerError::TransitionRefused(TransitionRefusal::UncoveredCheckpointTail { .. })
    );
    assert!(uncovered, "{refused:?}");
    assert_eq!(site.state(), before);
}

#[test]
fn an_upgrade_of_a_ledger_without_revocations_needs_no_verifier() {
    let site = Site::new();
    copy_fixture("v1_calls.sqlite", site.ledger.clone());
    assert!(stored(&site).is_empty());
    transition(&site, &NoRevocationAuthenticator).unwrap();
    permit(&mut attached(&site, NoRevocationAuthenticator), 60).unwrap();
}

#[test]
fn repair_and_audit_check_structure_and_unblock_no_bad_row() {
    for marked in [false, true] {
        let site = new_site();
        let rows = stored(&site);
        site.unpublish_last(marked);
        let refusing = Only::new([&rows[0]]);

        // The row is judged on its own, whether or not a checkpoint also waits for repair.
        let mut plain = attached(&site, refusing.clone());
        assert_names(
            &permit(&mut plain, 70).unwrap_err(),
            &rows[1],
            2,
            "unpublished",
        );
        assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
        site.audit().unwrap();
        assert_eq!(stored(&site), rows);
        assert_all_refuse(&site, &refusing, &rows[1], 2, "after the repair");
    }
}

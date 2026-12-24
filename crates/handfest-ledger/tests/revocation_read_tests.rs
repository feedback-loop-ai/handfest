//! The reading of stored revocations for waiting callers, and when a decision reads its clock
//! (HF-208).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::{
    ResourceQuestion, ResourceRuling, RevocationSnapshot, VerifiedRevocation,
};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::revocation_auth::{RevocationAuthError, RevocationAuthenticator};
use handfest_ledger::{
    AnchoredLedger, LedgerError, ResourceCall, ResourceLedger, Screening, SqliteLedger,
    StoredRevocationReader, WitnessPolicy,
};

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use common::resource::MailCall;
use common::{raw, revocation, revoke, Site, UnverifiedStandIn, NOW};

/// The placeholder signature that [`common::revoke`] stores is taken as genuine and no other.
/// Every row it is asked about is logged.
struct Logging(Rc<RefCell<Vec<&'static str>>>);

impl RevocationAuthenticator for Logging {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        self.0.borrow_mut().push("authenticate");
        if signature_hex == "ab".repeat(64) {
            UnverifiedStandIn.authenticate_revocation(fields, signature_hex)
        } else {
            Err(RevocationAuthError::Refused("not genuine".into()))
        }
    }
}

fn logging(site: &Site) -> (SqliteLedger<Logging>, Rc<RefCell<Vec<&'static str>>>) {
    let log = Rc::default();
    let ledger = SqliteLedger::open(&site.ledger).unwrap();
    let ledger = ledger.with_revocation_authenticator(Logging(Rc::clone(&log)));
    (ledger, log)
}

#[test]
fn the_reader_returns_while_another_connection_holds_the_write_lock() {
    let site = Site::with_permit();
    let id = revoke(&mut site.strict(), "a grant").unwrap();
    let plain = site.plain();
    let witnessed = site.strict();
    let writer = raw(&site.ledger);
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();

    // An exclusive transaction cannot start beside it.
    let second = raw(&site.ledger);
    second.busy_timeout(Duration::ZERO).unwrap();
    let busy = second.execute_batch("BEGIN EXCLUSIVE").unwrap_err();
    let code = busy.sqlite_error_code();
    assert_eq!(code, Some(rusqlite::ErrorCode::DatabaseBusy));

    let readers: [&dyn StoredRevocationReader; 2] = [&plain, &witnessed];
    for reader in readers {
        let read = reader.stored_revocations().unwrap();
        assert_eq!(read.iter().map(|(id, _)| *id).collect::<Vec<_>>(), [id]);
    }
    writer.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn a_stored_row_that_does_not_authenticate_fails_the_whole_reading() {
    let site = Site::with_permit();
    revoke(&mut site.strict(), "a grant").unwrap();
    let (ledger, log) = logging(&site);
    assert_eq!(ledger.stored_revocations().unwrap().len(), 1);
    assert_eq!(log.take(), ["authenticate"]);

    let forged = revocation("another grant", NOW);
    let mut writer = site.plain();
    writer.record_revocation(&forged, &"cd".repeat(64)).unwrap();
    let error = ledger.stored_revocations().unwrap_err();
    assert!(
        matches!(&error, LedgerError::RevocationAuthentication { seq: 2, .. }),
        "{error:?}"
    );
}

/// Screens and decides one permitted call and returns the order of the clock and authenticator.
fn order(
    ledger: &mut impl ResourceLedger,
    log: &RefCell<Vec<&'static str>>,
) -> [Vec<&'static str>; 2] {
    let mail = MailCall::permitted();
    let call = ResourceCall {
        question: ResourceQuestion {
            chain: &mail.chain,
            registry: &mail.registry,
            policy: &mail.policy,
            caller_tenant: None,
            request: &mail.request,
            blinding: EvidenceBlinding::new([7; 32]),
        },
        extra_revocations: &RevocationSnapshot::new(),
        clock: &|| {
            log.borrow_mut().push("clock");
            NOW
        },
    };
    log.borrow_mut().clear();
    let screened = ledger.screen_resource(call).unwrap();
    assert!(matches!(screened, Screening::Clear(_)));
    let screen = log.take();
    let decided = ledger.record_resource_decision(call, &mail.facts(NOW));
    let decided = decided.unwrap().outcome;
    assert!(matches!(decided, ResourceRuling::Permit(_)));
    [screen, log.take()]
}

/// A wait gate counts the age of the stored revocations from this reading.
#[test]
fn a_screen_and_a_decision_read_the_clock_after_they_authenticated_every_row() {
    const ORDER: [&str; 3] = ["authenticate", "authenticate", "clock"];
    let site = || {
        let site = Site::with_permit();
        for seed in ["a grant", "another grant"] {
            revoke(&mut site.strict(), seed).unwrap();
        }
        site
    };
    let plain = site();
    let (mut ledger, log) = logging(&plain);
    assert_eq!(order(&mut ledger, &log), [ORDER; 2]);

    let site = site();
    let (inner, log) = logging(&site);
    let policy = WitnessPolicy::SyncStrict;
    let witness = site.witness.clone();
    let witnessed = AnchoredLedger::with_checkpoint_file(inner, witness, policy, &site.log);
    assert_eq!(order(&mut witnessed.unwrap(), &log), [ORDER; 2]);
}

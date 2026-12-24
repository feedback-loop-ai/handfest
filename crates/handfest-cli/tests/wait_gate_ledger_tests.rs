//! A ledger that deliveries, refusals and a withheld permit wrote, under the shipped audit (HF-208).

use std::process::Command;
use std::time::Duration;

use handfest_anchors::verify_revocation;
use handfest_core::receipt::{EvidenceBlinding, RefusalCode, VerdictV2};
use handfest_core::revocation::RevocationTarget;
use handfest_ledger::{
    default_checkpoint_sidecar_path, AnchoredLedger, CheckpointWitness, LedgerCheckpoint,
    ReceiptLedger, ResourceLedger, WitnessError, WitnessPolicy, WitnessProof,
};
use handfest_pep::{
    EndCause, Event, FactProvider, FactQuery, FixedClock, MonotonicClock, Operation, Outcome,
    ResourceGate, ServerRevocations, ViewUnavailable, WaitGate, WaitLimits, Withholding,
};
use serde_json::Value;

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "../../handfest-pep/tests/common/resource_gate.rs"]
mod support;

use support::{
    call, caller, delegated, operation, policy, reference, revocation, sound, Answer, Site,
    BLINDING, DEFINITION, NOW,
};

struct Still;

impl MonotonicClock for Still {
    fn monotonic_now(&self) -> Duration {
        Duration::ZERO
    }
}

/// The view of one event. `during` runs while it observes.
struct View<'a>(&'a dyn Fn());

impl FactProvider for View<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        (self.0)();
        Ok(sound(query, NOW))
    }
}

/// Serves waits on the ledger that `open` opens, each time with a handle of its own.
fn serve<L: ReceiptLedger + ResourceLedger>(open: impl Fn() -> L) {
    let clock = FixedClock::new(NOW);
    let gate = ResourceGate::new(
        policy(1, "[]"),
        reference(),
        DEFINITION.as_bytes(),
        open(),
        clock,
    );
    let limits = WaitLimits::new(8, 8, 60).unwrap();
    let mut waits = WaitGate::new(gate.unwrap(), Still, limits, ServerRevocations::StoredOnly);
    let chain = delegated();
    let blinding = EvidenceBlinding::new(BLINDING);
    let [first, second, idle] = [(); 3].map(|()| {
        let registering = waits.register(call(&chain, &caller(), &operation()));
        registering.outcome.unwrap()
    });
    let canceller = waits.canceller();
    let mut deliver = |id, opens: bool, during: &dyn Fn()| {
        let resource_id = &operation().resource_id;
        let event = Event {
            resource_id,
            blinding,
        };
        let open = |_: &Operation| opens.then_some(View(during)).ok_or(ViewUnavailable);
        let attempt = waits.deliver(id, event, open, |_, _| Ok::<(), ()>(()));
        attempt.outcome
    };
    assert!(matches!(deliver(first, true, &|| {}), Outcome::Used { .. }));
    assert!(matches!(deliver(first, false, &|| {}), Outcome::Refused(_)));
    let cancel = || assert!(canceller.cancel_by_server(first).is_some());
    let Outcome::Withheld { cause, .. } = deliver(first, true, &cancel) else {
        panic!("not withheld");
    };
    assert_eq!(cause, Withholding::Cancelled);

    let revoked = revocation(1, RevocationTarget::Mandate(chain[1].ast.mandate_id()));
    let verified = verify_revocation(&revoked).unwrap();
    let recorded = open().record_revocation(&verified, &revoked.signature_hex);
    recorded.unwrap();
    assert!(matches!(deliver(second, true, &|| {}), Outcome::Refused(_)));
    let report = waits.check(|_| blinding);
    let [ended] = &report.ended[..] else {
        panic!("{report:?}");
    };
    assert_eq!(ended.id, idle);
    assert!(matches!(ended.cause, EndCause::Refused(_)), "{ended:?}");
}

/// The shipped audit accepts the ledger of `site`, which holds what [`serve`] records.
#[track_caller]
fn assert_audited(site: &Site) {
    let deny = |byte| VerdictV2::Deny(RefusalCode::from_u8(byte).unwrap());
    let permit = VerdictV2::Permit;
    let stored = site.open().list_receipts().unwrap();
    let verdicts = stored.iter().map(|decision| {
        let receipt = decision.receipt().as_v2().unwrap();
        receipt.verdict()
    });
    let expected = [permit, deny(1), permit, deny(9), deny(9)];
    assert_eq!(verdicts.collect::<Vec<_>>(), expected);

    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.args(["audit", "--ledger"]).arg(&site.path);
    let audited = command.output().unwrap();
    assert!(audited.status.success(), "{audited:?}");
    let shown: Value = serde_json::from_slice(&audited.stdout).unwrap();
    assert_eq!(shown["verified_receipts"], 5, "{shown}");
}

#[test]
fn the_shipped_audit_accepts_a_ledger_that_waits_wrote() {
    let site = Site::new();
    serve(|| site.open());
    assert_audited(&site);
}

/// A witness whose proof is the digest of the checkpoint, which is also valid base64.
struct Stamp;

impl CheckpointWitness for Stamp {
    fn witness_kind(&self) -> &'static str {
        "stamp"
    }

    fn anchor(&self, checkpoint: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        let digest = checkpoint.checkpoint_digest_hex();
        Ok(WitnessProof {
            witness_kind: "stamp".into(),
            proof_bytes_b64: digest.clone(),
            checkpoint_digest_hex: digest,
            anchored_at: checkpoint.timestamp,
        })
    }

    fn verify(&self, seen: &LedgerCheckpoint, proof: &WitnessProof) -> Result<(), WitnessError> {
        assert_eq!(proof.proof_bytes_b64, seen.checkpoint_digest_hex());
        Ok(())
    }
}

#[test]
fn the_audit_and_the_witness_accept_a_witnessed_ledger_that_waits_wrote() {
    let site = Site::new();
    let log = default_checkpoint_sidecar_path(&site.path);
    let open = || {
        let policy = WitnessPolicy::SyncStrict;
        AnchoredLedger::with_checkpoint_file(site.open(), Stamp, policy, &log).unwrap()
    };
    serve(open);
    assert_audited(&site);
    // One for each of the two permits and one for the revocation. A denial needs none.
    assert_eq!(open().verify_witness_checkpoints().unwrap(), 3);
}

//! The server core: synthetic items behind locks, one wait gate, and one way to an item.
//!
//! Every item that is shown or sent passes [`Server::offer`]. Nothing else reaches one.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use handfest_anchors::{
    sign_revocation_with, verify_revocation, AnchorRevocationAuthenticator, Ed25519Keypair,
};
use handfest_core::ast::{ActorDecl, Scalar};
use handfest_core::gate::VerifiedMandate;
use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef};
use handfest_core::receipt::{EvidenceBlinding, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicy};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    verify_mandate_envelopes, Attempt, Caller, Clock, Event, FactProvider, FactQuery,
    FactsUnavailable, GateCall, MonotonicClock, Operation, Outcome, Permit, RegistrationId,
    ResourceGate, ServerRevocations, ViewUnavailable, WaitGate, WaitLimits,
};

type Setup<T> = Result<T, Box<dyn std::error::Error>>;
type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;

const DEFINITION: &[u8] = include_bytes!("item-queue-v1.json");
const TENANT: &str = "acme";
/// Every grant is valid in `[VALID_FROM, VALID_UNTIL)`.
const VALID_FROM: i64 = 1_700_000_000;
const VALID_UNTIL: i64 = 4_000_000_000;

const READ: &str = "item.read";
const SEND: &str = "item.send";

struct Server<C, M> {
    waits: WaitGate<Ledger, C, M>,
    clock: C,
    items: BTreeMap<&'static str, Mutex<String>>,
    /// Stands for the connection to the caller.
    shown: Vec<String>,
    /// Stands for the provider that sends an item for good.
    sent: Vec<String>,
}

/// The view: the lock on one item, held from before the decision until after the use.
struct LockedItem<'a, C> {
    text: MutexGuard<'a, String>,
    clock: &'a C,
}

impl<C: Clock> FactProvider for LockedItem<'_, C> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        let observed_at = self.clock.now_unix();
        let bytes = i64::try_from(self.text.len()).map_err(|_| FactsUnavailable)?;
        let observation = ProfileObservation {
            value: Scalar::Int(bytes),
            unit: Some("bytes".into()),
            producer: "item.store".into(),
            resource_kind: "item".into(),
            resource_id: query.request.resource_id.clone(),
            observed_at,
            max_age_seconds: 30,
            profile: query.profile.digest(),
        };
        let mut facts = ProfileFacts::new();
        facts
            .insert_verified("item.size", observation)
            .map_err(|_| FactsUnavailable)?;
        Ok(facts)
    }
}

impl<C: Clock + Clone, M: MonotonicClock> Server<C, M> {
    /// A revocation may be 60 seconds old at a use, so that a busy machine does not change what the
    /// example prints. Without a choice it is one second.
    fn new(path: &Path, clock: C, monotonic: M) -> Setup<Self> {
        let ledger = SqliteLedger::open(path)?
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
        let gate = ResourceGate::new(policy()?, definition()?, DEFINITION, ledger, clock.clone())?;
        let limits = WaitLimits::new(100, 10, 3_600)?.with_max_revocation_age(60)?;
        let items = items().into_iter();
        Ok(Self {
            waits: WaitGate::new(gate, monotonic, limits, ServerRevocations::StoredOnly),
            clock,
            items: items.map(|(id, text)| (id, Mutex::new(text))).collect(),
            shown: Vec::new(),
            sent: Vec::new(),
        })
    }

    /// Registers the agent under `chain` for `action` on what `watched` covers.
    fn register(
        &mut self,
        chain: &[VerifiedMandate],
        action: &str,
        watched: &str,
        blinding: EvidenceBlinding,
    ) -> Setup<RegistrationId> {
        let caller = Caller {
            actor_key: agent().key_id(),
            tenant: Some(TenantId::parse(TENANT)?),
        };
        let operation = Operation {
            action: action.into(),
            resource_kind: "item".into(),
            resource_id: watched.into(),
        };
        let registering = self.waits.register(GateCall {
            chain,
            caller: &caller,
            operation: &operation,
            blinding,
        });
        let refused = |cause| format!("{watched}: not registered: {cause:?}");
        Ok(registering.outcome.map_err(refused)?)
    }

    /// The one way to an item. A read is shown to the caller, and a send is attempted once.
    fn offer(&mut self, id: RegistrationId, item: &str, blinding: EvidenceBlinding) -> String {
        let (items, clock) = (&self.items, &self.clock);
        // A lock that another call holds is a refusal, so this never waits.
        let open = |operation: &Operation| {
            let stored = items.get(operation.resource_id.as_str());
            let text = stored.and_then(|item| item.try_lock().ok());
            let text = text.ok_or(ViewUnavailable)?;
            Ok(LockedItem { text, clock })
        };
        let event = Event {
            resource_id: item,
            blinding,
        };
        let sends = item.starts_with("queue/outbox/");
        let place = if sends {
            &mut self.sent
        } else {
            &mut self.shown
        };
        let using = |view: &mut LockedItem<'_, C>, _: Permit<'_>| {
            place.push(view.text.clone());
            Ok::<_, ()>(())
        };
        let Attempt { outcome, ended } = if sends {
            self.waits.handoff(id, event, open, using)
        } else {
            self.waits.deliver(id, event, open, using)
        };
        let outcome = match outcome {
            Outcome::Used { .. } if sends => "sent".into(),
            Outcome::Used { .. } => "shown".into(),
            Outcome::Refused(refused) => format!("refused, code {}", refused.refusal.code.as_u8()),
            Outcome::NotAttempted(_) | Outcome::Withheld { .. } | Outcome::LedgerUnknown(_) => {
                "neither shown nor sent".into()
            }
        };
        let registration = if ended.is_empty() { "open" } else { "ended" };
        format!("{item}: {outcome}; registration {registration}")
    }
}

/// Runs the example on a new ledger at `path` and returns the lines that it prints. They hold
/// outcomes and counts and never the text of an item. `blinding` gives a fresh value for each call.
pub(crate) fn flow<C: Clock + Clone, M: MonotonicClock>(
    path: &Path,
    clock: C,
    monotonic: M,
    mut blinding: impl FnMut() -> EvidenceBlinding,
) -> Setup<Vec<String>> {
    let mut server = Server::new(path, clock.clone(), monotonic)?;
    let reading = grant(READ, "queue/*")?;
    let sending = grant(SEND, "queue/outbox/*")?;
    let inbox = server.register(&reading, READ, "queue/inbox/", blinding())?;
    let _idle = server.register(&reading, READ, "queue/alerts/", blinding())?;
    let send = server.register(&sending, SEND, "queue/outbox/1", blinding())?;

    // Two items arrive. Each is a decision of its own.
    let mut lines = vec![
        server.offer(inbox, "queue/inbox/1", blinding()),
        server.offer(inbox, "queue/inbox/2", blinding()),
    ];

    // The owner revokes the reading grant through a handle of its own. Then a third item arrives.
    revoke(path, &reading, clock.now_unix())?;
    lines.push("the owner revokes the reading grant".into());
    lines.push(server.offer(inbox, "queue/inbox/3", blinding()));

    // Nothing arrives for the idle wait, so only a check ends it. The queued send stays open.
    let report = server.waits.check(|_| blinding());
    let (ended, records) = (report.ended.len(), report.records.len());
    lines.push(format!("check: {ended} ended, {records} recorded"));

    revoke(path, &sending, clock.now_unix())?;
    lines.push("the owner revokes the sending grant".into());
    lines.push(server.offer(send, "queue/outbox/1", blinding()));

    let (shown, sent) = (server.shown.len(), server.sent.len());
    lines.push(format!("in total: {shown} shown, {sent} sent"));
    let receipts = SqliteLedger::open_read_only(path)?.list_receipts()?;
    let permits = receipts.iter().filter(|decision| {
        let receipt = decision.receipt().as_v2();
        receipt.is_some_and(|receipt| receipt.verdict() == VerdictV2::Permit)
    });
    let permits = permits.count();
    let denials = receipts.len() - permits;
    lines.push(format!("recorded: {permits} permits, {denials} denials"));
    Ok(lines)
}

fn definition() -> Setup<ProfileRef> {
    let digest = ProfileDigest::sha256(DEFINITION);
    Ok(ProfileRef::new("item.queue.v1", digest)?)
}

/// The operator's policy: the owner's key alone may grant access to the items of its tenant.
fn policy() -> Setup<TrustBinding> {
    let text = format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{{"tenant": "{TENANT}", "resource_kind": "item", "resource_pattern": "queue/*", "actions": ["item.*"], "owners": ["{}"], "require": []}}]}}"#,
        owner().key_id()
    );
    let policy = TrustPolicy::from_json_bytes(text.as_bytes())?;
    Ok(policy.bind(Some(TenantId::parse(TENANT)?))?)
}

/// Fixed seeds. These keys protect nothing, and every run makes the same ones.
fn owner() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x61; 32])
}

fn agent() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x62; 32])
}

/// The owner lets the agent perform `action` on `items`, ten times.
fn grant(action: &str, items: &str) -> Setup<Vec<VerifiedMandate>> {
    let words = format!(
        "HANDFEST v1\nPROFILE {}\nFROM org \"acme\" (key: {})\nTO agent \"agent\" (key: {})\nDELEGATION max 0 hops\nALLOW {action}\nON item \"{items}\"\nWHERE item.size <= 4096\nLIMIT 10 calls\n",
        definition()?,
        owner().key_id(),
        agent().key_id(),
    );
    let signed = owner().sign_mandate(&words, "local-ed25519", VALID_FROM, VALID_UNTIL)?;
    Ok(verify_mandate_envelopes(&[signed])?)
}

/// Records the owner's revocation of the grant, in force from `now`.
fn revoke(path: &Path, grant: &[VerifiedMandate], now: i64) -> Setup<()> {
    let by = ActorDecl::new(ActorKind::Org, "acme", owner().key_id(), [].into())?;
    for id in grant.iter().map(|grant| grant.ast.mandate_id()) {
        let ast = RevocationAst::new(by.clone(), RevocationTarget::Mandate(id), now, None)?;
        let words = render_canonical_revocation(&ast);
        let signed =
            sign_revocation_with(&owner(), &words, "local-ed25519", VALID_FROM, VALID_UNTIL)?;
        let verified = verify_revocation(&signed)?;
        SqliteLedger::open(path)?.record_revocation(&verified, &signed.signature_hex)?;
    }
    Ok(())
}

/// The synthetic items of the example and its test.
pub(crate) fn items() -> [(&'static str, String); 4] {
    [
        ("queue/inbox/1", "Your parcel left the depot.".into()),
        ("queue/inbox/2", "Your parcel arrives today.".into()),
        ("queue/inbox/3", "Your door code is 493027.".into()),
        ("queue/outbox/1", "Please leave it at the door.".into()),
    ]
}

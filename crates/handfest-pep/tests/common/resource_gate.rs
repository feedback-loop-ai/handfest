//! A server's side of the resource gate, shared by several test programs (HF-203): the signed
//! delegated chain, definition, policy, ledger file, clock and a view that counts.
//!
//! Included by path. Keys are disposable and all data is synthetic.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use handfest_anchors::{
    sign_revocation_with, verify_revocation, AnchorRevocationAuthenticator, Ed25519Keypair,
    SignedMandate, SignedRevocation,
};
use handfest_core::ast::{ActorDecl, Decimal, MandateId, Scalar};
use handfest_core::gate::VerifiedMandate;
use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicy};
use handfest_core::ActorKind;
use handfest_ledger::{LedgerError, ResourceLedger, SqliteLedger};
use handfest_pep::{
    verify_mandate_envelopes, Caller, Clock, FactProvider, FactQuery, FactsUnavailable, GateCall,
    GateOutcome, Operation, Permit, ResourceGate, ViewUnavailable,
};

pub(crate) const DEFINITION: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "ops.v1",
  "actions": {
    "mail.archive": { "meaning": "Archive one message", "resource_kinds": ["mailbox"] },
    "mail.send": { "meaning": "Send one message", "resource_kinds": ["mailbox"] },
    "object.read": { "meaning": "Read one object", "resource_kinds": ["object"] }
  },
  "resources": {
    "mailbox": { "meaning": "One mailbox", "id_scope": "org/*" },
    "object": { "meaning": "One stored object", "id_scope": "org/*" }
  },
  "facts": {
    "m.cost": { "meaning": "Charged amount", "type": "decimal", "unit": "USD", "producers": ["bank"] },
    "m.name": { "meaning": "Recipient name", "type": "str", "unit": null, "producers": ["gateway"] },
    "m.size": { "meaning": "Encoded size", "type": "int", "unit": "bytes", "producers": ["gateway", "meter"], "max_age_seconds": 300 }
  }
}
"#;

/// The terms of the root and of its child. The child may do less than the root.
pub(crate) const TERMS: [&str; 2] = [
    "ALLOW mail.*\nON mailbox \"org/*\"\nWHERE m.name PREFIX \"ab\"\n  AND m.size <= 64\nLIMIT 10 calls\n  AND 100.0 USD sum(m.cost)",
    "ALLOW mail.send\nON mailbox \"org/a\"\nWHERE m.name PREFIX \"ab\"\n  AND m.size <= 64\nLIMIT 5 calls\n  AND 10.0 USD sum(m.cost)",
];

/// Every proof window is `[START, END)`.
pub(crate) const START: i64 = 1_700_000_000;
pub(crate) const END: i64 = 4_000_000_000;
pub(crate) const NOW: i64 = 1_795_600_000;
pub(crate) const BLINDING: [u8; 32] = [0xB1; 32];

pub(crate) type Answer = Result<ProfileFacts, FactsUnavailable>;
pub(crate) type FileLedger = SqliteLedger<AnchorRevocationAuthenticator>;

pub(crate) fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

pub(crate) fn reference() -> ProfileRef {
    ProfileRef::new("ops.v1", ProfileDigest::sha256(DEFINITION.as_bytes())).unwrap()
}

/// A root-first signed chain. Hop `n` is issued by key `root + n` to key `root + n + 1`.
pub(crate) fn grants(root: u8, terms: &[&str]) -> Vec<SignedMandate> {
    let mut link = String::new();
    let mut signed = Vec::new();
    for (seed, terms) in (root..).zip(terms) {
        let words = format!(
            "HANDFEST v1\nPROFILE {}\n{link}FROM org \"A{seed}\" (key: {})\nTO org \"A{}\" (key: {})\nDELEGATION max {} hops\n{terms}\n",
            reference(),
            key(seed).key_id(),
            seed + 1,
            key(seed + 1).key_id(),
            9 + root - seed,
        );
        link = format!("PARENT {}\n", MandateId::sha256(words.as_bytes()));
        let grant = key(seed).sign_mandate(&words, "local-ed25519", START, END);
        signed.push(grant.unwrap());
    }
    signed
}

/// The delegated chain that every test starts from. Key 3 acts under it.
pub(crate) fn delegated() -> Vec<VerifiedMandate> {
    verify_mandate_envelopes(&grants(1, &TERMS)).unwrap()
}

/// A policy with one tenant, `acme`. Key `owner` owns every mailbox, and `require` is the JSON list
/// of the evidence that a call needs.
pub(crate) fn policy_text(owner: u8, require: &str) -> String {
    format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{{"tenant": "acme", "resource_kind": "mailbox", "resource_pattern": "org/*", "actions": ["mail.*"], "owners": ["{}"], "require": {require}}}]}}"#,
        key(owner).key_id()
    )
}

pub(crate) fn policy(owner: u8, require: &str) -> TrustBinding {
    let text = policy_text(owner, require);
    let policy = TrustPolicy::from_json_bytes(text.as_bytes()).unwrap();
    policy.bind(Some(tenant("acme"))).unwrap()
}

pub(crate) fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// The genuine revocation of `target` by key `seed`, in force since [`START`].
pub(crate) fn revocation(seed: u8, target: RevocationTarget) -> SignedRevocation {
    let issuer = key(seed);
    let by = ActorDecl::new(ActorKind::Org, "A", issuer.key_id(), [].into()).unwrap();
    let ast = RevocationAst::new(by, target, START, None).unwrap();
    let words = render_canonical_revocation(&ast);
    sign_revocation_with(&issuer, &words, "local-ed25519", START, END).unwrap()
}

/// A ledger file in a directory of its own.
pub(crate) struct Site {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) path: PathBuf,
}

impl Site {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        Self { dir, path }
    }

    pub(crate) fn open(&self) -> FileLedger {
        open(&self.path)
    }

    /// Records the genuine revocation of `target` by key `seed` from a handle of its own.
    pub(crate) fn revoke(&self, seed: u8, target: RevocationTarget) {
        let signed = revocation(seed, target);
        self.store(&signed, &signed.signature_hex);
    }

    /// Records `signed` with `signature`. The recording call does not authenticate, so a ledger can
    /// hold a coherent row whose signature is not genuine.
    pub(crate) fn store(&self, signed: &SignedRevocation, signature: &str) {
        let verified = verify_revocation(signed).unwrap();
        self.open().record_revocation(&verified, signature).unwrap();
    }
}

pub(crate) fn open(path: &Path) -> FileLedger {
    SqliteLedger::open(path)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
}

/// A clock that moves only when a test moves it.
#[derive(Clone)]
pub(crate) struct Ticks(pub(crate) Rc<Cell<i64>>);

impl Ticks {
    pub(crate) fn at(now: i64) -> Self {
        Self(Rc::new(Cell::new(now)))
    }
}

impl Clock for Ticks {
    fn now_unix(&self) -> i64 {
        self.0.get()
    }
}

/// The authenticated holder of the last grant of [`delegated`].
pub(crate) fn caller() -> Caller {
    Caller {
        actor_key: key(3).key_id(),
        tenant: Some(tenant("acme")),
    }
}

pub(crate) fn operation() -> Operation {
    Operation {
        action: "mail.send".into(),
        resource_kind: "mailbox".into(),
        resource_id: "org/a".into(),
    }
}

/// A sound observation of the queried resource, read at `at`.
pub(crate) fn seen(
    query: &FactQuery<'_>,
    value: Scalar,
    unit: Option<&str>,
    producer: &str,
    at: i64,
) -> ProfileObservation {
    ProfileObservation {
        value,
        unit: unit.map(str::to_string),
        producer: producer.into(),
        resource_kind: query.request.resource_kind.clone(),
        resource_id: query.request.resource_id.clone(),
        observed_at: at,
        max_age_seconds: 600,
        profile: query.profile.digest(),
    }
}

/// Every fact the grants need, read at `at`, with a cost of 1.50 USD.
pub(crate) fn sound(query: &FactQuery<'_>, at: i64) -> ProfileFacts {
    let cost = Scalar::Decimal(Decimal::parse("1.50").unwrap());
    let mut facts = ProfileFacts::new();
    for (field, value, unit, producer) in [
        ("m.cost", cost, Some("USD"), "bank"),
        ("m.name", Scalar::Str("abel".into()), None, "gateway"),
        ("m.size", Scalar::Int(32), Some("bytes"), "gateway"),
    ] {
        let seen = seen(query, value, unit, producer, at);
        facts.insert_verified(field, seen).unwrap();
    }
    facts
}

/// How often the server's own code ran.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Counts {
    pub(crate) opened: u32,
    pub(crate) asked: u32,
    pub(crate) used: u32,
}

/// A view that answers with [`sound`] facts and counts.
struct Counting<'a> {
    counts: &'a RefCell<Counts>,
    clock: &'a Ticks,
}

impl FactProvider for Counting<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        self.counts.borrow_mut().asked += 1;
        Ok(sound(query, self.clock.now_unix()))
    }
}

/// Runs one call with a view that counts, and requires that a permit names exactly the operation.
pub(crate) fn count<L: ResourceLedger>(
    gate: &mut ResourceGate<L, Ticks>,
    clock: &Ticks,
    call: GateCall<'_>,
) -> (Result<GateOutcome<(), ()>, LedgerError>, Counts) {
    let counts = RefCell::new(Counts::default());
    let open = |_: &Operation| -> Result<Counting<'_>, ViewUnavailable> {
        counts.borrow_mut().opened += 1;
        let counts = &counts;
        Ok(Counting { counts, clock })
    };
    let outcome = gate.enforce(call, open, |view, permit: Permit<'_>| {
        view.counts.borrow_mut().used += 1;
        assert_eq!(permit.operation(), call.operation);
        Ok(())
    });
    (outcome, counts.into_inner())
}

/// A call of `chain` with the blinding value that every test uses.
pub(crate) fn call<'a>(
    chain: &'a [VerifiedMandate],
    caller: &'a Caller,
    operation: &'a Operation,
) -> GateCall<'a> {
    GateCall {
        chain,
        caller,
        operation,
        blinding: EvidenceBlinding::new(BLINDING),
    }
}

/// The view of a resource that is never opened.
pub(crate) enum Shut {}

impl FactProvider for Shut {
    fn observe(&mut self, _: &FactQuery<'_>) -> Answer {
        match *self {}
    }
}

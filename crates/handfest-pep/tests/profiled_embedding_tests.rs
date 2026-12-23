//! The embedding call: loading a signed profiled chain, asking the server's own source once, and
//! the sealed decision (HF-202). Keys are disposable, clocks scripted and all data synthetic.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use handfest_anchors::{
    sign_revocation_with, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair,
    SignedMandate, SignedRevocation,
};
use handfest_core::ast::{ActorDecl, Decimal, MandateId, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    authorize_profiled_v2, ActionRequest, ChainStructureError, ProfiledDecisionV2, ProfiledInputs,
    QuotaSnapshot, RevocationSnapshot, VerifiedMandate,
};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef,
    ProfileRefusal, ProfileRefusalCode as Code, ProfileRegistry, Supplied,
};
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, Verdict};
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    decide_profiled, verify_mandate_chain, verify_profiled_mandate_chain,
    verify_profiled_mandate_chain_with, verify_revocations, Clock, FactProvider, FactQuery,
    FactsUnavailable, FixedClock, GateEngine, HostState, PepError, ProfiledEvaluation,
};

const MAIL: &str = include_str!("../../../docs/examples/domain-profiles/mail-v1.json");
const MAIL_GRANT: &str = include_str!("../../../docs/examples/domain-profiles/mail-v1.handfest");
const STORE: &str = include_str!("../../../docs/examples/domain-profiles/object-storage-v1.json");
const STORE_GRANT: &str =
    include_str!("../../../docs/examples/domain-profiles/object-storage-v1.handfest");

const OPS: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "ops.v1",
  "actions": {
    "mail.send": { "meaning": "Send one message", "resource_kinds": ["mailbox"] },
    "object.read": { "meaning": "Read one object", "resource_kinds": ["object"] }
  },
  "resources": {
    "mailbox": { "meaning": "One mailbox", "id_scope": "org/*" },
    "object": { "meaning": "One stored object", "id_scope": "org/*" }
  },
  "facts": {
    "context.time": { "meaning": "Trusted gate time", "type": "timestamp", "unit": null, "producers": ["handfest.clock"] },
    "m.cost": { "meaning": "Charged amount", "type": "decimal", "unit": "USD", "producers": ["bank"] },
    "m.name": { "meaning": "Recipient name", "type": "str", "unit": null, "producers": ["gateway"] },
    "m.sealed": { "meaning": "Whether it is encrypted", "type": "bool", "unit": null, "producers": ["gateway"] },
    "m.sent": { "meaning": "Time of sending", "type": "timestamp", "unit": null, "producers": ["gateway"] },
    "m.size": { "meaning": "Encoded size", "type": "int", "unit": "bytes", "producers": ["gateway", "meter"], "max_age_seconds": 300 }
  }
}
"#;
const SIZED: &str =
    "ALLOW mail.send\nON mailbox \"org/a\"\nWHERE m.name PREFIX \"ab\"\n  AND m.size <= 64";
const NO_FACTS: &str = "ALLOW mail.send\nON mailbox \"org/a\"\nLIMIT 3 calls";

/// Every proof window is `[START, END)`.
const START: i64 = 1_000;
const END: i64 = 9_000;
const NOW: i64 = 5_000;
const PREV: MandateId = MandateId([7; 32]);
const BLINDING: [u8; 32] = [0xB1; 32];

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn pin(id: &str, body: &str) -> ProfileRef {
    ProfileRef::new(id, ProfileDigest::sha256(body.as_bytes())).unwrap()
}

fn sign(seed: u8, words: &str) -> SignedMandate {
    let signed = key(seed).sign_mandate(words, "local-ed25519", START, END);
    signed.unwrap()
}

/// Root-first signed chain on [`OPS`]. Hop `n` is issued by key `n + 1` to key `n + 2`.
fn grants(terms: &[&str]) -> Vec<SignedMandate> {
    let profile = pin("ops.v1", OPS);
    let mut link = String::new();
    let mut signed = Vec::new();
    for (seed, terms) in (1u8..).zip(terms) {
        let text = format!(
            "HANDFEST v1\nPROFILE {profile}\n{link}FROM org \"A\" (key: {})\nTO org \"B\" (key: {})\nDELEGATION max {} hops\n{terms}\n",
            key(seed).key_id(),
            key(seed + 1).key_id(),
            9 - seed,
        );
        link = format!("PARENT {}\n", MandateId::sha256(text.as_bytes()));
        signed.push(sign(seed, &text));
    }
    signed
}

/// The root issuer's revocation of the root grant from `effective_at`.
fn revoke(root: &SignedMandate, effective_at: i64) -> SignedRevocation {
    let issuer = key(1);
    let by = ActorDecl::new(ActorKind::Org, "A", issuer.key_id(), BTreeMap::new()).unwrap();
    let target = RevocationTarget::Mandate(MandateId::sha256(root.canonical_words.as_bytes()));
    let ast = RevocationAst::new(by, target, effective_at, None).unwrap();
    let words = render_canonical_revocation(&ast);
    sign_revocation_with(&issuer, &words, "local-ed25519", START, END).unwrap()
}

/// Shows its readings one after the other, then keeps adding one second to the last.
struct Script(RefCell<Vec<i64>>);

impl Script {
    fn new(readings: &[i64]) -> Self {
        Self(RefCell::new(readings.iter().rev().copied().collect()))
    }
}

impl Clock for Script {
    fn now_unix(&self) -> i64 {
        let mut readings = self.0.borrow_mut();
        let now = readings.pop().unwrap();
        if readings.is_empty() {
            readings.push(now + 1);
        }
        now
    }
}

/// What the source was asked: action, resource kind and ID, profile and fields.
type Asked = ([String; 3], ProfileRef, Vec<String>);
type Answer = Result<ProfileFacts, FactsUnavailable>;

/// A server's source: it records what it was asked and answers from `answer`.
struct Source<F> {
    asked: Vec<Asked>,
    answer: F,
}

fn source<F: FnMut(&FactQuery<'_>) -> Answer>(answer: F) -> Source<F> {
    let asked = Vec::new();
    Source { asked, answer }
}

impl<F: FnMut(&FactQuery<'_>) -> Answer> FactProvider for Source<F> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        let asked = query.request;
        let parts = [&asked.action, &asked.resource_kind, &asked.resource_id];
        let fields = query.fields.iter().map(|field| (*field).to_string());
        let asked = (
            parts.map(String::clone),
            query.profile.clone(),
            fields.collect(),
        );
        self.asked.push(asked);
        (self.answer)(query)
    }
}

fn request(seed: u8, [action, kind, id]: [&str; 3]) -> ActionRequest {
    ActionRequest {
        actor_key: key(seed).key_id(),
        action: action.into(),
        resource_kind: kind.into(),
        resource_id: id.into(),
    }
}

/// A sound observation for the queried resource, read at `at`.
fn seen(
    query: &FactQuery<'_>,
    value: Scalar,
    (unit, producer): (Option<&str>, &str),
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

fn text(value: &str) -> Scalar {
    Scalar::Str(value.into())
}

/// One server: its signed chain, definition and state.
struct Server {
    signed: Vec<SignedMandate>,
    profile: ProfileRef,
    registry: ProfileRegistry,
    usage: QuotaSnapshot,
    revocations: RevocationSnapshot,
}

impl Server {
    fn new(signed: Vec<SignedMandate>, id: &str, body: &str) -> Self {
        let profile = pin(id, body);
        let registry = ProfileRegistry::build(&[(profile.clone(), body.as_bytes())]).unwrap();
        Self {
            signed,
            profile,
            registry,
            usage: QuotaSnapshot::new(),
            revocations: RevocationSnapshot::new(),
        }
    }

    fn ops(terms: &[&str]) -> Self {
        Self::new(grants(terms), "ops.v1", OPS)
    }

    /// The whole way a host takes, from signed envelopes to the decision.
    fn decide(
        &self,
        request: &ActionRequest,
        source: &mut (impl FactProvider + ?Sized),
        clock: &(impl Clock + ?Sized),
    ) -> ProfiledEvaluation {
        let chain = verify_profiled_mandate_chain(&self.signed).unwrap();
        let resolved = resolve_profiled_chain(&chain, &self.registry).unwrap();
        let state = HostState {
            usage: &self.usage,
            revocations: &self.revocations,
            prev_receipt_hash: Some(PREV),
            blinding: EvidenceBlinding::new(BLINDING),
        };
        decide_profiled(&resolved, request, source, clock, state)
    }

    /// The version 2 evaluator's own answer for the same inputs.
    fn evaluate(
        &self,
        request: &ActionRequest,
        facts: &ProfileFacts,
        now: i64,
    ) -> ProfiledDecisionV2 {
        let chain = verify_profiled_mandate_chain(&self.signed).unwrap();
        let resolved = resolve_profiled_chain(&chain, &self.registry).unwrap();
        let inputs = ProfiledInputs {
            request,
            facts,
            usage: &self.usage,
            revocations: &self.revocations,
            prev_receipt_hash: Some(PREV),
            blinding: EvidenceBlinding::new(BLINDING),
            now,
        };
        authorize_profiled_v2(&resolved, &inputs)
    }
}

/// The code of a denial, or `None` for a permit. The receipt must verify and a denial charges
/// nothing.
#[track_caller]
fn outcome(decision: &ProfiledDecisionV2) -> Option<u8> {
    let receipt = &decision.receipt;
    assert_eq!(&ReceiptV2::decode(&receipt.encode()).unwrap(), receipt);
    match receipt.verdict() {
        VerdictV2::Permit => {
            assert_eq!(decision.verdict, Verdict::Permit);
            assert!(!receipt.charges().is_empty());
            None
        }
        VerdictV2::Deny(code) => {
            assert!(receipt.charges().is_empty());
            Some(code.as_u8())
        }
    }
}

fn refusal(code: Code, hop: Option<usize>, field: Option<&str>) -> ProfileRefusal {
    let field = field.map(str::to_string);
    ProfileRefusal { code, hop, field }
}

#[test]
fn both_examples_permit_and_the_source_is_asked_once_about_the_requested_resource() {
    let mail = ["mail.send", "mailbox", "mailbox/dispatch"];
    let store = ["object.read", "object", "objects/pilot/report.txt"];
    for (grant, id, body, asked, field, producer) in [
        (
            MAIL_GRANT,
            "mail.delivery.v1",
            MAIL,
            mail,
            "message.size",
            "mail.gateway",
        ),
        (
            STORE_GRANT,
            "object.storage.v1",
            STORE,
            store,
            "object.size",
            "storage.inventory",
        ),
    ] {
        let server = Server::new(vec![sign(0x11, grant)], id, body);
        let request = request(0x33, asked);
        // The source reads the same advancing clock, so its observation is younger than the first
        // reading of the call.
        let clock = Script::new(&[NOW]);
        let mut source = source(|query| {
            let at = clock.now_unix();
            let seen = seen(query, Scalar::Int(32), (Some("bytes"), producer), at);
            let mut facts = ProfileFacts::new();
            facts.insert_verified(field, seen).unwrap();
            Ok(facts)
        });
        let evaluation = server.decide(&request, &mut source, &clock);
        assert_eq!(outcome(&evaluation.decision), None, "{id}");
        assert_eq!(evaluation.decision.refusal, None);
        let receipt = &evaluation.decision.receipt;
        assert_eq!(receipt.timestamp(), NOW + 2);
        assert_eq!(receipt.prev_receipt_hash(), Some(PREV));
        let fields = vec![field.to_string()];
        let expected = (asked.map(String::from), server.profile.clone(), fields);
        assert_eq!(source.asked, [expected]);
        let items: Vec<_> = evaluation.facts.iter().collect();
        let [(name, Supplied::Observed(seen))] = items[..] else {
            panic!("the used observation is returned: {items:?}");
        };
        assert_eq!((name, &seen.value), (field, &Scalar::Int(32)));
        assert_eq!(seen.observed_at, NOW + 1);
        let direct = server.evaluate(&request, &evaluation.facts, NOW + 2);
        assert_eq!(direct, evaluation.decision);
    }
}

#[test]
fn a_source_is_asked_once_even_when_no_grant_needs_a_field() {
    let server = Server::ops(&[NO_FACTS]);
    let request = request(2, ["mail.send", "mailbox", "org/a"]);
    for answer in [Ok(ProfileFacts::new()), Err(FactsUnavailable)] {
        let mut source = source(|_| answer.clone());
        let evaluation = server.decide(&request, &mut source, &Script::new(&[NOW]));
        assert_eq!(outcome(&evaluation.decision), None);
        assert_eq!(evaluation.facts, ProfileFacts::new());
        let [(_, _, fields)] = &source.asked[..] else {
            panic!("asked {} times", source.asked.len());
        };
        assert!(fields.is_empty());
    }
}

#[test]
fn no_source_is_asked_when_a_check_before_the_observations_fails() {
    const GOOD: [&str; 3] = ["mail.send", "mailbox", "org/a"];
    let untyped = |name, actor, parts, now, byte| (name, actor, parts, now, byte, None);
    let vocabulary = |name, parts, byte, code| (name, 3, parts, NOW, byte, Some(code));
    for (name, actor, parts, now, byte, code) in [
        untyped("revoked chain", 3, GOOD, NOW, 9),
        untyped("expired chain", 3, GOOD, END, 6),
        untyped("chain not valid yet", 3, GOOD, START - 1, 6),
        untyped("another actor's key", 4, GOOD, NOW, 8),
        untyped(
            "malformed action",
            3,
            ["Mail send", "mailbox", "org/a"],
            NOW,
            11,
        ),
        untyped(
            "malformed kind",
            3,
            ["mail.send", "Mail box", "org/a"],
            NOW,
            12,
        ),
        untyped(
            "malformed ID",
            3,
            ["mail.send", "mailbox", "org/\n"],
            NOW,
            13,
        ),
        vocabulary(
            "action",
            ["mail.purge", "mailbox", "org/a"],
            31,
            Code::UndeclaredAction,
        ),
        vocabulary(
            "kind",
            ["mail.send", "printer", "org/a"],
            32,
            Code::UndeclaredResourceKind,
        ),
        vocabulary(
            "pair",
            ["mail.send", "object", "org/a"],
            33,
            Code::IncompatibleActionResource,
        ),
        vocabulary(
            "scope",
            ["mail.send", "mailbox", "other/a"],
            34,
            Code::ResourceOutOfScope,
        ),
    ] {
        let mut server = Server::ops(&[SIZED, SIZED]);
        if name == "revoked chain" {
            let revocation = revoke(&server.signed[0], NOW - 100);
            server.revocations = verify_revocations(&[revocation]).unwrap();
        }
        let request = request(actor, parts);
        let mut source = source(|_| Ok(ProfileFacts::new()));
        // The second reading would be inside every proof window.
        let evaluation = server.decide(&request, &mut source, &Script::new(&[now, NOW]));
        assert_eq!(outcome(&evaluation.decision), Some(byte), "{name}");
        let typed = code.map(|code| refusal(code, None, None));
        assert_eq!(evaluation.decision.refusal, typed, "{name}");
        assert_eq!(source.asked, [], "{name}");
        assert_eq!(evaluation.facts, ProfileFacts::new(), "{name}");
        let direct = server.evaluate(&request, &ProfileFacts::new(), now);
        assert_eq!(evaluation.decision, direct, "{name}");
        let frame = evaluation.decision.receipt.encode();
        assert_eq!(frame, direct.receipt.encode(), "{name}");
    }
}

/// Sound answers to both fields of [`SIZED`].
fn sound(query: &FactQuery<'_>, at: i64) -> ProfileFacts {
    let mut facts = ProfileFacts::new();
    let name = seen(query, text("abc"), (None, "gateway"), at);
    facts.insert_verified("m.name", name).unwrap();
    let size = seen(query, Scalar::Int(32), (Some("bytes"), "gateway"), at);
    facts.insert_verified("m.size", size).unwrap();
    facts
}

#[test]
fn what_changes_during_the_lookup_is_judged_at_the_second_reading() {
    let request = request(3, ["mail.send", "mailbox", "org/a"]);
    let mut server = Server::ops(&[SIZED, SIZED]);
    let decide = |server: &Server, readings: [i64; 2]| {
        let mut source = source(|query| Ok(sound(query, readings[0])));
        let evaluation = server.decide(&request, &mut source, &Script::new(&readings));
        assert_eq!(source.asked.len(), 1);
        assert_eq!(evaluation.decision.receipt.timestamp(), readings[1]);
        assert_eq!(evaluation.facts.iter().count(), 2);
        outcome(&evaluation.decision)
    };
    assert_eq!(decide(&server, [END - 2, END - 1]), None);
    assert_eq!(decide(&server, [END - 1, END]), Some(6));
    // The clock went back while the source answered: its observation is future-dated.
    assert_eq!(decide(&server, [NOW, NOW - 5]), Some(45));
    let revocation = revoke(&server.signed[0], NOW + 1);
    server.revocations = verify_revocations(&[revocation]).unwrap();
    assert_eq!(decide(&server, [NOW - 1, NOW]), None);
    assert_eq!(decide(&server, [NOW, NOW + 1]), Some(9));
}

#[test]
fn a_value_offered_only_as_a_tool_argument_is_missing_evidence() {
    let server = Server::ops(&[SIZED]);
    let request = request(2, ["mail.send", "mailbox", "org/a"]);
    // The caller's arguments claim what the grant asks for. The server has no such record.
    let arguments = BTreeMap::from([("m.name", text("abc")), ("m.size", Scalar::Int(1))]);
    let records: BTreeMap<&str, Scalar> = BTreeMap::new();
    let mut source = source(|query| {
        let mut facts = ProfileFacts::new();
        for field in query.fields {
            assert!(arguments.contains_key(field));
            if let Some(value) = records.get(field) {
                let seen = seen(query, value.clone(), (None, "gateway"), NOW);
                facts.insert_verified(*field, seen).unwrap();
            }
        }
        Ok(facts)
    });
    let evaluation = server.decide(&request, &mut source, &FixedClock::new(NOW));
    assert_eq!(outcome(&evaluation.decision), Some(35));
    let missing = refusal(Code::FactMissing, Some(0), Some("m.name"));
    assert_eq!(evaluation.decision.refusal, Some(missing));
}

type Items = Vec<(&'static str, Supplied)>;

/// The sound answer for `m.size`, which the first grant needs, with one change.
fn sized(query: &FactQuery<'_>, change: impl Fn(&mut ProfileObservation)) -> Supplied {
    let mut seen = seen(query, Scalar::Int(32), (Some("bytes"), "gateway"), NOW);
    change(&mut seen);
    Supplied::Observed(seen)
}

/// Every row of the failure table that a source can produce, all on `m.size`.
fn rows(query: &FactQuery<'_>) -> Vec<(Code, u8, Vec<Supplied>)> {
    let one =
        |code, byte, change: fn(&mut ProfileObservation)| (code, byte, vec![sized(query, change)]);
    let other = sized(query, |seen| {
        seen.producer = "meter".into();
        seen.value = Scalar::Int(33);
    });
    let sound = sized(query, |_| ());
    let twice = vec![sound.clone(), sound.clone()];
    vec![
        (Code::FactMissing, 35, vec![]),
        (Code::DuplicateObservation, 36, twice),
        (Code::FactUnverified, 37, vec![Supplied::Unverified]),
        (Code::FactUnknown, 38, vec![Supplied::Unknown]),
        one(Code::FactProducer, 39, |seen| {
            seen.producer = "caller".into()
        }),
        one(Code::FactProfile, 40, |seen| {
            seen.profile = ProfileDigest::sha256(b"x")
        }),
        one(Code::FactResource, 41, |seen| {
            seen.resource_kind = "object".into()
        }),
        one(Code::FactResource, 41, |seen| {
            seen.resource_id = "org/b".into()
        }),
        one(Code::FactValue, 42, |seen| seen.value = text("a\nb")),
        one(Code::FactType, 43, |seen| seen.value = text("32")),
        one(Code::FactUnit, 44, |seen| seen.unit = Some("KB".into())),
        one(Code::FactFuture, 45, |seen| seen.observed_at = NOW + 1),
        one(Code::FactStale, 46, |seen| seen.observed_at = NOW - 300),
        one(Code::FactStale, 46, |seen| seen.max_age_seconds = 0),
        (Code::FactConflict, 47, vec![other, sound]),
    ]
}

/// Supplies `items` as a source would that ignores the duplicate error.
fn supply(facts: &mut ProfileFacts, items: Items) {
    for (field, item) in items {
        let _ = match item {
            Supplied::Observed(seen) => facts.insert_verified(field, seen),
            Supplied::Unverified => facts.insert_unverified(field),
            Supplied::Unknown => facts.insert_unknown(field),
        };
    }
}

#[test]
fn every_defect_of_an_answer_has_its_reason_code_and_no_charge() {
    let server = Server::ops(&[SIZED, SIZED]);
    let request = request(3, ["mail.send", "mailbox", "org/a"]);
    let decide = |items: &dyn Fn(&FactQuery<'_>) -> Vec<Supplied>| {
        let mut source = source(|query| {
            let mut facts = ProfileFacts::new();
            let name = seen(query, text("abc"), (None, "gateway"), NOW);
            facts.insert_verified("m.name", name).unwrap();
            let items = items(query).into_iter().map(|item| ("m.size", item));
            supply(&mut facts, items.collect());
            Ok(facts)
        });
        let evaluation = server.decide(&request, &mut source, &FixedClock::new(NOW));
        assert_eq!(source.asked.len(), 1);
        evaluation.decision
    };
    let control = decide(&|query| vec![sized(query, |_| ())]);
    assert_eq!(outcome(&control), None);
    for row in 0..15 {
        let expected = RefCell::new(None);
        let decision = decide(&|query| {
            let rows = rows(query);
            assert_eq!(rows.len(), 15);
            let (code, byte, items) = rows[row].clone();
            expected.replace(Some((code, byte)));
            items
        });
        let (code, byte) = expected.take().unwrap();
        assert_eq!(outcome(&decision), Some(byte), "{code:?}");
        let typed = refusal(code, Some(0), Some("m.size"));
        assert_eq!(decision.refusal, Some(typed), "row {row}");
        let reason = code.as_str().to_string();
        assert_eq!(decision.verdict, Verdict::Deny { reason }, "row {row}");
    }
}

/// Holds a half-finished answer and the back end's message when it fails.
struct Failing {
    partial: ProfileFacts,
    message: String,
    asked: usize,
}

impl FactProvider for Failing {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        self.asked += 1;
        self.partial = sound(query, NOW);
        self.message = "backend-canary-8841 refused the connection".into();
        Err(FactsUnavailable)
    }
}

#[test]
fn a_failing_source_leaves_every_field_unknown_and_none_of_its_text() {
    let server = Server::ops(&[SIZED]);
    let request = request(2, ["mail.send", "mailbox", "org/a"]);
    let mut source = Failing {
        partial: ProfileFacts::new(),
        message: String::new(),
        asked: 0,
    };
    // A host may hold both behind a pointer.
    let provider: &mut dyn FactProvider = &mut source;
    let clock: &dyn Clock = &FixedClock::new(NOW);
    let evaluation = server.decide(&request, provider, clock);
    assert_eq!((source.asked, source.partial.iter().count()), (1, 2));
    assert_eq!(outcome(&evaluation.decision), Some(38));
    let unknown = refusal(Code::FactUnknown, Some(0), Some("m.name"));
    assert_eq!(evaluation.decision.refusal, Some(unknown));
    let items: Vec<_> = evaluation.facts.iter().collect();
    let marks = [
        ("m.name", &Supplied::Unknown),
        ("m.size", &Supplied::Unknown),
    ];
    assert_eq!(items, marks);
    assert!(source.message.contains("canary"));
    silent_about(&evaluation, &[b"canary".to_vec(), b"connection".to_vec()]);
    assert_eq!(
        FactsUnavailable.to_string(),
        "the fact source could not answer"
    );
}

#[test]
fn fields_no_grant_needs_and_context_time_are_not_read() {
    type Extra = fn(&FactQuery<'_>) -> Items;
    let timed = SIZED.replace(
        "WHERE ",
        "WHERE context.time <= 1970-01-01T02:00:00Z\n  AND ",
    );
    let server = Server::ops(&[&timed]);
    let request = request(2, ["mail.send", "mailbox", "org/a"]);
    let decide = |extra: Extra, now| {
        let mut source = source(|query| {
            assert_eq!(query.fields, ["m.name", "m.size"]);
            let mut facts = sound(query, now);
            supply(&mut facts, extra(query));
            Ok(facts)
        });
        server
            .decide(&request, &mut source, &FixedClock::new(now))
            .decision
    };
    let early: Extra = |query| {
        let seen = seen(query, Scalar::Timestamp(0), (None, "handfest.clock"), NOW);
        vec![("context.time", Supplied::Observed(seen))]
    };
    let foreign: Extra = |query| {
        let mut seen = seen(query, text("x"), (None, "stranger"), NOW + 9);
        seen.resource_id = "org/b".into();
        vec![("not.declared", Supplied::Observed(seen))]
    };
    let twice: Extra = |_| {
        vec![
            ("m.cost", Supplied::Unverified),
            ("m.cost", Supplied::Unknown),
        ]
    };
    let control = decide(|_| vec![], NOW);
    assert_eq!(outcome(&control), None);
    for extra in [early, foreign, twice, |_| {
        vec![("context.time", Supplied::Unverified)]
    }] {
        assert_eq!(decide(extra, NOW), control);
    }
    // A supplied time cannot keep the grant alive: the clock decides.
    let late = decide(early, 7_201);
    assert_eq!(outcome(&late), Some(19));
    let failed = refusal(Code::PredicateFailed, Some(0), Some("context.time"));
    assert_eq!(late.refusal, Some(failed));
}

/// Delegates to the real anchors, then edits what they return for the grant at hop `at`.
struct Rewriting<F> {
    at: usize,
    calls: Cell<usize>,
    change: F,
}

impl<F: Fn(&mut VerifiedMandate)> AnchorVerifier for Rewriting<F> {
    fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        let hop = self.calls.replace(self.calls.get() + 1);
        let mut verified = AnchorRegistry::default_registry().verify(signed)?;
        if hop == self.at {
            (self.change)(&mut verified);
        }
        Ok(verified)
    }
}

type Change = Box<dyn Fn(&mut VerifiedMandate)>;

/// The hop and cause of a refusal of one envelope.
#[track_caller]
fn at_hop(result: Result<Vec<VerifiedMandate>, PepError>) -> (usize, String) {
    let error = result.unwrap_err();
    let PepError::Anchor(AnchorError::ChainHop { hop, source }) = error else {
        panic!("{error:?}");
    };
    (hop, source.to_string())
}

#[test]
fn the_profiled_loader_checks_every_envelope_and_its_verifier() {
    let signed = grants(&[SIZED, SIZED]);
    let chain = verify_profiled_mandate_chain(&signed).unwrap();
    assert_eq!(chain.len(), 2);
    let anchors = AnchorRegistry::default_registry();
    let same = verify_profiled_mandate_chain_with(&anchors, &signed).unwrap();
    assert_eq!(same, chain);
    let empty = verify_profiled_mandate_chain(&[]).unwrap_err();
    assert!(matches!(empty, PepError::Anchor(AnchorError::EmptyChain)));
    for hop in 0..2 {
        // An envelope that its signature does not cover.
        let mut forged = signed.clone();
        forged[hop].valid_until += 1;
        let (at, cause) = at_hop(verify_profiled_mandate_chain(&forged));
        assert_eq!(at, hop);
        assert!(cause.contains("signature"), "{cause}");
        // A verifier that returns something other than what was signed.
        let clause = format!("PROFILE {}\n", pin("ops.v1", OPS));
        let words = signed[hop].canonical_words.replace(&clause, "");
        assert_ne!(words, signed[hop].canonical_words);
        let unprofiled = parse_mandate(&words).unwrap();
        let changes: [Change; 3] = [
            Box::new(move |verified| verified.ast = unprofiled.clone()),
            Box::new(|verified| verified.proof.signer_key = key(9).key_id()),
            Box::new(|verified| verified.proof.valid_until += 1),
        ];
        for change in changes {
            let calls = Cell::new(0);
            let at = hop;
            let verifier = Rewriting { at, calls, change };
            let (at, _) = at_hop(verify_profiled_mandate_chain_with(&verifier, &signed));
            assert_eq!((at, verifier.calls.get()), (hop, hop + 1));
        }
    }
}

#[test]
fn the_profiled_loader_checks_the_structure_and_the_existing_seams_still_refuse() {
    let signed = grants(&[SIZED, SIZED]);
    let structure = |result: Result<(), PepError>| {
        let error = result.unwrap_err();
        let PepError::ChainStructure(error) = error else {
            panic!("{error:?}");
        };
        error
    };
    let orphan = verify_profiled_mandate_chain(&signed[1..]).map(drop);
    assert_eq!(structure(orphan), ChainStructureError::RootHasParent);
    let repeated = [signed[0].clone(), signed[0].clone()];
    let error = structure(verify_profiled_mandate_chain(&repeated).map(drop));
    let ChainStructureError::AttenuationFailed { hop: 0, .. } = error else {
        panic!("{error:?}");
    };

    let chain = verify_profiled_mandate_chain(&signed).unwrap();
    let ledger = SqliteLedger::open_in_memory().unwrap();
    let engine = GateEngine::new(chain, key(3).key_id(), ledger, FixedClock::new(NOW));
    for result in [verify_mandate_chain(&signed).map(drop), engine.map(drop)] {
        let context = ChainStructureError::ProfileContextRequired { hop: 0 };
        assert_eq!(structure(result), context);
    }
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|part| part == needle)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Requires that no output of `evaluation` holds a canary as text, raw bytes or hex. Canaries are
/// in lower case.
#[track_caller]
fn silent_about(evaluation: &ProfiledEvaluation, canaries: &[Vec<u8>]) {
    let decision = &evaluation.decision;
    let frame = decision.receipt.encode();
    let refusal = decision.refusal.as_ref().map(ToString::to_string);
    let text = format!("{refusal:?} {evaluation:?} {evaluation:#?} {}", hex(&frame));
    let text = text.to_lowercase();
    for canary in canaries {
        assert!(!holds(&frame, canary), "raw {canary:?}");
        assert!(!holds(text.as_bytes(), canary), "text {canary:?}");
        assert!(!text.contains(&hex(canary)), "hex {canary:?}");
    }
}

#[test]
fn no_output_shows_an_observed_value_or_the_blinding_value() {
    const TERMS: &str = "ALLOW mail.send\nON mailbox \"org/a\"\nWHERE m.name PREFIX \"ab\"\n  AND m.sealed == false\n  AND m.sent <= 2026-01-01T00:00:00Z\n  AND m.size <= 7300000000\nLIMIT 9 calls\n  AND 9.0 USD sum(m.cost)";
    const SENT: i64 = 1_734_512_967;
    const SIZE: i64 = 7_123_456_789;
    let mut canaries = vec![b"canary-name-5520".to_vec(), b"2024-12-18t".to_vec()];
    canaries.extend([
        BLINDING.to_vec(),
        b"b1b1b1b1".to_vec(),
        b"177, 177".to_vec(),
    ]);
    for number in [SENT, SIZE, SIZE * 2] {
        canaries.push(number.to_string().into_bytes());
        canaries.push(number.to_be_bytes().to_vec());
    }
    let server = Server::ops(&[TERMS]);
    let request = request(2, ["mail.send", "mailbox", "org/a"]);
    let decide = |name: &str, size: i64, sealed: bool, cost: &str| {
        let mut source = source(|query| {
            let mut facts = ProfileFacts::new();
            let cost = Scalar::Decimal(Decimal::parse(cost).unwrap());
            for (field, value, source) in [
                ("m.cost", cost, (Some("USD"), "bank")),
                ("m.name", text(name), (None, "gateway")),
                ("m.sealed", Scalar::Bool(sealed), (None, "gateway")),
                ("m.sent", Scalar::Timestamp(SENT), (None, "gateway")),
                ("m.size", Scalar::Int(size), (Some("bytes"), "gateway")),
            ] {
                let seen = seen(query, value, source, NOW);
                facts.insert_verified(field, seen).unwrap();
            }
            Ok(facts)
        });
        server.decide(&request, &mut source, &FixedClock::new(NOW))
    };
    // A permit, whose only published value is the declared sum charge.
    let permit = decide("abcanary-name-5520", SIZE, false, "6.417");
    assert_eq!(outcome(&permit.decision), None);
    silent_about(&permit, &canaries);
    let [group] = permit.decision.receipt.charges() else {
        panic!("one grant");
    };
    let [charge] = group.sums() else {
        panic!("one sum");
    };
    assert_eq!(charge.amount(), Decimal::parse("6.417").unwrap());
    // Failed predicates and an exceeded sum, and a value that is not valid at all.
    canaries.extend([b"6.417".to_vec(), b"9.417".to_vec(), b"true".to_vec()]);
    for (name, size, sealed, cost, byte) in [
        ("canary-name-5520", SIZE, false, "6.417", 19),
        ("abcanary-name-5520", SIZE * 2, false, "6.417", 19),
        ("abcanary-name-5520", SIZE, true, "6.417", 19),
        ("abcanary-name-5520", SIZE, false, "9.417", 28),
        ("canary-name-5520\n", SIZE, false, "6.417", 42),
    ] {
        let refused = decide(name, size, sealed, cost);
        assert_eq!(outcome(&refused.decision), Some(byte));
        silent_about(&refused, &canaries);
    }
}

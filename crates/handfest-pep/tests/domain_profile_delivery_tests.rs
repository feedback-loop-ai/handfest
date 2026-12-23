//! Delivery proof for signed domain profiles: the checked-in examples, authentic chains and the
//! enforcement-point boundary (HF-201).

use handfest_anchors::{
    sign_mandate_with, sign_revocation_with, verify_chain, verify_chain_with, verify_revocation,
    AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair, SignedMandate,
};
use handfest_core::ast::{parse_rfc3339_utc, ActorDecl, Decimal, HandfestAst, MandateId, Scalar};
use handfest_core::cnl::{parse_mandate, ParseError};
use handfest_core::gate::{
    authorize_profiled, authorize_with_revocations, ActionRequest, ChainStructureError,
    DecisionReceipt, QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::lattice::NarrowError;
use handfest_core::profile::{
    resolve_profiled_chain, ProfileChainError, ProfileDigest, ProfileFacts, ProfileObservation,
    ProfileRef, ProfileRefusalCode, ProfileRegistry, Supplied,
};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, Verdict};
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    validate_verified_chain, verify_mandate_chain, verify_mandate_chain_with, FixedClock,
    GateDecision, GateEngine, PepError,
};

#[path = "common/profiled_chains.rs"]
mod profiled_chains;

const START: &str = "2026-11-26T10:00:00Z";
const END: &str = "2026-11-26T20:00:00Z";
const NOON: &str = "2026-11-26T12:00:00Z";
const PREV: MandateId = MandateId([7; 32]);

struct Example {
    id: &'static str,
    body: &'static str,
    digest: &'static str,
    grant: &'static str,
    grant_id: &'static str,
    request: [&'static str; 3],
    fact: [&'static str; 3],
    size: i64,
}

const EXAMPLES: [Example; 2] = [
    Example {
        id: "mail.delivery.v1",
        body: include_str!("../../../docs/examples/domain-profiles/mail-v1.json"),
        digest: "sha256:31fb6da0c5ad54c5366e906412122a831d573ca782203cb0ff8b64875586ddd2",
        grant: include_str!("../../../docs/examples/domain-profiles/mail-v1.handfest"),
        grant_id: "sha256:699df702cf2177ece02c1cbbe6b6ec879ef1cbc1d491d017dcc3a4a4dbaba22f",
        request: ["mail.send", "mailbox", "mailbox/dispatch"],
        fact: ["message.size", "bytes", "mail.gateway"],
        size: 32,
    },
    Example {
        id: "object.storage.v1",
        body: include_str!("../../../docs/examples/domain-profiles/object-storage-v1.json"),
        digest: "sha256:4464f6d1228ce980dc9dee65ab24f03dbe4a920364364b30419f35fcaab7453a",
        grant: include_str!("../../../docs/examples/domain-profiles/object-storage-v1.handfest"),
        grant_id: "sha256:b9909a26dccee9f56343812fd0f61af5a9cf383518b419b4465e2c0bad2b8875",
        request: ["object.read", "object", "objects/pilot/report.txt"],
        fact: ["object.size", "bytes", "storage.inventory"],
        size: 24,
    },
];

fn ts(value: &str) -> i64 {
    parse_rfc3339_utc(value).unwrap()
}

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn registry(entries: &[(&str, &str)]) -> ProfileRegistry {
    let entries: Vec<_> = entries
        .iter()
        .map(|(id, body)| (pin(id, body), body.as_bytes()))
        .collect();
    ProfileRegistry::build(&entries).unwrap()
}

fn pin(id: &str, body: &str) -> ProfileRef {
    ProfileRef::new(id, ProfileDigest::sha256(body.as_bytes())).unwrap()
}

fn sign(seed: u8, words: &str) -> SignedMandate {
    sign_mandate_with(&key(seed), words, "local-ed25519", ts(START), ts(END)).unwrap()
}

fn edit(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "one occurrence of {from}");
    text.replacen(from, to, 1)
}

fn request(seed: u8, parts: [&str; 3]) -> ActionRequest {
    ActionRequest {
        actor_key: key(seed).key_id(),
        action: parts[0].into(),
        resource_kind: parts[1].into(),
        resource_id: parts[2].into(),
    }
}

/// Observed values. [`Trial::decide`] binds them to its own request, definition and time.
fn facts(entries: &[([&str; 3], Scalar)]) -> ProfileFacts {
    let mut facts = ProfileFacts::new();
    for ([field, unit, producer], value) in entries {
        let observation = ProfileObservation {
            value: value.clone(),
            unit: Some((*unit).into()),
            producer: (*producer).into(),
            resource_kind: String::new(),
            resource_id: String::new(),
            observed_at: 0,
            max_age_seconds: 1,
            profile: ProfileDigest::sha256(b""),
        };
        facts.insert_verified(*field, observation).unwrap();
    }
    facts
}

/// Hash of a receipt recomputed here from the documented wire layout.
fn receipt_hash(receipt: &DecisionReceipt, reason: Option<&str>) -> MandateId {
    let mut bytes = b"HANDFEST-RECEIPT-v1\0".to_vec();
    match receipt.prev_receipt_hash {
        None => bytes.push(0),
        Some(prev) => {
            bytes.push(1);
            bytes.extend(prev.0);
        }
    }
    bytes.extend((receipt.chain_ids.len() as u64).to_be_bytes());
    for id in &receipt.chain_ids {
        bytes.extend(id.0);
    }
    for text in [
        receipt.actor_key.scheme(),
        receipt.actor_key.value(),
        &receipt.action,
        &receipt.resource,
    ] {
        bytes.extend((text.len() as u64).to_be_bytes());
        bytes.extend(text.as_bytes());
    }
    bytes.extend(receipt.timestamp.to_be_bytes());
    match reason {
        None => bytes.push(0),
        Some(reason) => {
            bytes.push(1);
            bytes.extend((reason.len() as u64).to_be_bytes());
            bytes.extend(reason.as_bytes());
        }
    }
    MandateId::sha256(&bytes)
}

/// The offline decision for one request, with everything but the outcome checked against `Trial`.
struct Trial<'a> {
    chain: &'a [VerifiedMandate],
    registry: &'a ProfileRegistry,
    request: ActionRequest,
    facts: ProfileFacts,
    usage: QuotaSnapshot,
    revocations: RevocationSnapshot,
}

type Outcome = Result<
    (),
    (
        String,
        Option<(ProfileRefusalCode, Option<usize>, Option<String>)>,
    ),
>;

impl<'a> Trial<'a> {
    fn new(
        chain: &'a [VerifiedMandate],
        registry: &'a ProfileRegistry,
        request: ActionRequest,
        facts: ProfileFacts,
    ) -> Self {
        Self {
            chain,
            registry,
            request,
            facts,
            usage: QuotaSnapshot::new(),
            revocations: RevocationSnapshot::new(),
        }
    }

    /// The supplied items, observed for the requested resource at `now`.
    fn stamped(&self, profile: ProfileDigest, now: i64) -> ProfileFacts {
        let mut facts = ProfileFacts::new();
        for (field, item) in self.facts.iter() {
            match item {
                Supplied::Observed(seen) => facts.insert_verified(
                    field,
                    ProfileObservation {
                        resource_kind: self.request.resource_kind.clone(),
                        resource_id: self.request.resource_id.clone(),
                        observed_at: now,
                        profile,
                        ..seen.clone()
                    },
                ),
                Supplied::Unverified => facts.insert_unverified(field),
                Supplied::Unknown => facts.insert_unknown(field),
            }
            .unwrap();
        }
        facts
    }

    #[track_caller]
    fn decide(&self, now: i64) -> Outcome {
        let resolved = resolve_profiled_chain(self.chain, self.registry).unwrap();
        let facts = self.stamped(resolved.reference().digest(), now);
        let decision = authorize_profiled(
            &resolved,
            &self.request,
            &facts,
            &self.usage,
            &self.revocations,
            now,
            Some(PREV),
        );
        let receipt = decision.receipt;
        let reason = match &receipt.verdict {
            Verdict::Permit => None,
            Verdict::Deny { reason } => Some(reason.clone()),
        };
        let ids: Vec<_> = self
            .chain
            .iter()
            .map(|grant| grant.ast.mandate_id())
            .collect();
        assert_eq!(receipt.chain_ids, ids);
        assert_eq!(receipt.actor_key, self.request.actor_key);
        assert_eq!(receipt.action, self.request.action);
        assert_eq!(
            (receipt.timestamp, receipt.prev_receipt_hash),
            (now, Some(PREV))
        );
        assert_eq!(
            receipt.receipt_hash,
            receipt_hash(&receipt, reason.as_deref())
        );
        match reason {
            None => {
                assert!(decision.refusal.is_none());
                Ok(())
            }
            Some(reason) => Err((
                reason,
                decision
                    .refusal
                    .map(|refusal| (refusal.code, refusal.hop, refusal.field)),
            )),
        }
    }

    /// Requires a profile refusal at hop 0 whose reason carries nothing beyond code and position.
    #[track_caller]
    fn refuses(&self, code: ProfileRefusalCode, hop: usize, field: &str) {
        let (_, refusal) = self.decide(ts(NOON)).unwrap_err();
        assert_eq!(refusal, Some((code, Some(hop), Some(field.to_string()))));
    }
}

#[test]
fn checked_in_examples_authenticate_resolve_and_decide_offline() {
    for example in &EXAMPLES {
        let signed = sign(0x11, example.grant);
        assert_eq!(signed.canonical_words, example.grant);
        let clause = format!("PROFILE {} {}\n", example.id, example.digest);
        assert_eq!(example.grant.matches(&clause).count(), 1);
        let chain = verify_chain(&[signed]).unwrap();
        assert_eq!(chain[0].ast.mandate_id().to_string(), example.grant_id);
        let registry = registry(&[(example.id, example.body)]);
        let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
        assert_eq!(
            resolved.reference().to_string(),
            clause["PROFILE ".len()..].trim_end()
        );

        let trial = |value: Scalar, producer: &'static str| {
            let [field, unit, _] = example.fact;
            Trial::new(
                &chain,
                &registry,
                request(0x33, example.request),
                facts(&[([field, unit, producer], value)]),
            )
        };
        let [field, _, producer] = example.fact;
        for size in [0, example.size, 64] {
            assert_eq!(trial(Scalar::Int(size), producer).decide(ts(NOON)), Ok(()));
        }
        for size in [-1, 65] {
            let trial = trial(Scalar::Int(size), producer);
            trial.refuses(ProfileRefusalCode::PredicateFailed, 0, field);
            let (reason, _) = trial.decide(ts(NOON)).unwrap_err();
            assert!(!reason.contains(&size.to_string()), "{reason}");
        }
        trial(Scalar::Int(example.size), "caller.claim").refuses(
            ProfileRefusalCode::FactProducer,
            0,
            field,
        );
        trial(Scalar::Str("32".into()), producer).refuses(ProfileRefusalCode::FactType, 0, field);
        let mut trial = trial(Scalar::Int(example.size), producer);
        trial.facts = ProfileFacts::new();
        trial.refuses(ProfileRefusalCode::FactMissing, 0, field);
        trial.facts.insert_unverified(field).unwrap();
        trial.refuses(ProfileRefusalCode::FactUnverified, 0, field);
    }
}

#[test]
fn an_altered_binding_fails_at_the_anchor() {
    let example = &EXAMPLES[0];
    let clause = format!("PROFILE {} {}\n", example.id, example.digest);
    let legacy = edit(example.grant, &clause, "");
    for (words, altered) in [
        (
            example.grant.to_string(),
            edit(example.grant, "mail.delivery.v1", "mail.delivery.v2"),
        ),
        (
            example.grant.to_string(),
            edit(example.grant, "sha256:31", "sha256:32"),
        ),
        (example.grant.to_string(), legacy.clone()),
        (legacy.clone(), example.grant.to_string()),
    ] {
        let mut signed = sign(0x11, &words);
        verify_chain(std::slice::from_ref(&signed)).unwrap();
        parse_mandate(&altered).unwrap();
        signed.canonical_words = altered;
        let error = verify_chain(&[signed]).unwrap_err();
        let AnchorError::ChainHop { hop: 0, source } = error else {
            panic!("{error:?}");
        };
        assert!(
            matches!(*source, AnchorError::InvalidSignature(_)),
            "{source:?}"
        );
    }
}

const SEND: &str = "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"";
const TERMS: &str =
    "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"\nWHERE message.size <= 64\nLIMIT 5 calls";
/// Start of the mail definition's facts with a price added.
const COST: &str = "\"facts\": {\n    \"message.cost\": { \"meaning\": \"Price of sending\", \"type\": \"decimal\", \"unit\": \"USD\", \"producers\": [\"mail.billing\"] },";
const SEEDS: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

/// Words of a root-first chain; hop `n` is issued by `SEEDS[n]` to `SEEDS[n + 1]`.
fn words(hops: &[(Option<&ProfileRef>, u32, &str)]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (i, (profile, budget, terms)) in hops.iter().enumerate() {
        let profile = profile.map_or(String::new(), |profile| format!("PROFILE {profile}\n"));
        let link = out.last().map_or(String::new(), |parent| {
            format!("PARENT {}\n", MandateId::sha256(parent.as_bytes()))
        });
        let unit = if *budget == 1 { "hop" } else { "hops" };
        out.push(format!(
            "HANDFEST v1\n{profile}{link}FROM org \"A{i}\" (key: {})\nTO org \"A{}\" (key: {})\nDELEGATION max {budget} {unit}\n{terms}\n",
            key(SEEDS[i]).key_id(),
            i + 1,
            key(SEEDS[i + 1]).key_id()
        ));
    }
    out
}

fn sign_chain(words: &[String]) -> Vec<SignedMandate> {
    words
        .iter()
        .zip(SEEDS)
        .map(|(words, seed)| sign(seed, words))
        .collect()
}

fn mail() -> (ProfileRef, ProfileRegistry) {
    let example = &EXAMPLES[0];
    (
        pin(example.id, example.body),
        registry(&[(example.id, example.body)]),
    )
}

/// Delegates to the real anchor, then edits the AST it returns at one hop.
struct Rewriting<'a> {
    text: &'a str,
    edited: Option<HandfestAst>,
    seen: std::cell::Cell<usize>,
}

impl AnchorVerifier for Rewriting<'_> {
    fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        self.seen.set(self.seen.get() + 1);
        let mut verified = AnchorRegistry::default_registry().verify(signed)?;
        if let (true, Some(edited)) = (signed.canonical_words == self.text, &self.edited) {
            verified.ast = edited.clone();
        }
        Ok(verified)
    }
}

#[test]
fn a_verifier_that_returns_another_binding_is_refused_at_its_hop() {
    let (pin, _) = mail();
    let texts = words(&[(Some(&pin), 1, TERMS), (Some(&pin), 0, TERMS)]);
    let signed = sign_chain(&texts);
    let digest = pin.digest().to_string();
    for (hop, text) in texts.iter().enumerate() {
        let clause = format!("PROFILE {pin}\n");
        let edits = [
            text.clone(),
            edit(text, &clause, ""),
            edit(text, pin.id(), "mail.delivery.v2"),
            edit(text, &digest, &format!("sha256:{}", "0".repeat(64))),
        ];
        for edited in &edits {
            let verifier = Rewriting {
                text,
                edited: Some(parse_mandate(edited).unwrap()),
                seen: std::cell::Cell::new(0),
            };
            let result = verify_chain_with(&verifier, &signed);
            if edited == text {
                assert_eq!((result.unwrap().len(), verifier.seen.get()), (2, 2));
                continue;
            }
            let error = result.unwrap_err();
            let AnchorError::ChainHop { hop: found, source } = error else {
                panic!("{error:?}");
            };
            assert_eq!((found, verifier.seen.get()), (hop, hop + 1));
            let AnchorError::NonCanonicalMandate(ParseError::NonCanonical { expected }) = *source
            else {
                panic!("{source:?}");
            };
            assert_eq!(expected, *edited);
        }
    }
}

#[test]
fn enforcement_points_refuse_profiled_chains_and_keep_structural_precedence() {
    let (pin, _) = mail();
    let hops = |profile| [(profile, 1, TERMS), (profile, 0, TERMS)];
    let legacy = verify_mandate_chain(&sign_chain(&words(&hops(None)))).unwrap();
    let signed = sign_chain(&words(&hops(Some(&pin))));
    let profiled = verify_chain(&signed).unwrap();
    let ledger = || SqliteLedger::open_in_memory().unwrap();
    let clock = || FixedClock::new(ts(NOON));
    let actor = key(0x33).key_id();
    let first_hop = |result: Result<(), PepError>| {
        let error = result.unwrap_err();
        let PepError::ChainStructure(ChainStructureError::ProfileContextRequired { hop }) = error
        else {
            panic!("{error:?}");
        };
        hop
    };
    assert_eq!(first_hop(verify_mandate_chain(&signed).map(drop)), 0);
    assert_eq!(first_hop(validate_verified_chain(&profiled).map(drop)), 0);
    let refused = GateEngine::new(profiled.clone(), actor.clone(), ledger(), clock());
    assert_eq!(first_hop(refused.map(drop)), 0);

    let mut engine = GateEngine::new(legacy.clone(), actor, ledger(), clock()).unwrap();
    assert_eq!(first_hop(engine.replace_verified_chain(profiled)), 0);
    assert_eq!(engine.verified_chain(), legacy);
    let facts = VerifiedFacts::new().with("message.size", Scalar::Int(32));
    let request = request(0x33, EXAMPLES[0].request);
    let decision = engine.authorize(&request, &facts).unwrap();
    assert!(matches!(decision, GateDecision::Permit { .. }));

    // A broken link is reported as such, ahead of the missing context.
    for (first, second) in [(Some(&pin), None), (None, Some(&pin))] {
        let mixed = sign_chain(&words(&[(first, 1, TERMS), (second, 0, TERMS)]));
        let error = verify_mandate_chain(&mixed).unwrap_err();
        let PepError::ChainStructure(ChainStructureError::AttenuationFailed { hop: 0, source }) =
            error
        else {
            panic!("{error:?}");
        };
        assert!(source.to_string().contains("profile mismatch"), "{source}");
    }
}

#[test]
fn every_chain_shape_with_a_profiled_hop_is_refused_by_every_enforcement_seam() {
    let anchors = AnchorRegistry::default_registry();
    let ledger = || SqliteLedger::open_in_memory().unwrap();
    let clock = || FixedClock::new(ts(profiled_chains::NOW));
    let actor = profiled_chains::key(3).key_id();
    let signed = profiled_chains::control(5);
    let control = verify_mandate_chain(&signed).unwrap();
    assert_eq!(
        verify_mandate_chain_with(&anchors, &signed).unwrap(),
        control
    );
    assert_eq!(validate_verified_chain(&control).unwrap().len(), 3);
    let mut engine = GateEngine::new(control.clone(), actor.clone(), ledger(), clock()).unwrap();
    for refused in profiled_chains::refused() {
        // Every signature is authentic, so only the clause can be the cause.
        let verified = verify_chain(&refused.signed).unwrap();
        let built = GateEngine::new(verified.clone(), actor.clone(), ledger(), clock());
        let outcomes: [Result<(), PepError>; 5] = [
            verify_mandate_chain(&refused.signed).map(drop),
            verify_mandate_chain_with(&anchors, &refused.signed).map(drop),
            validate_verified_chain(&verified).map(drop),
            built.map(drop),
            engine.replace_verified_chain(verified),
        ];
        for (seam, outcome) in outcomes.into_iter().enumerate() {
            let error = outcome.unwrap_err();
            let PepError::ChainStructure(error) = error else {
                panic!("{} at seam {seam}: {error:?}", refused.shape);
            };
            assert_eq!(error, refused.error, "{} at seam {seam}", refused.shape);
        }
        assert_eq!(engine.verified_chain(), control, "{}", refused.shape);
    }
    let [action, resource_kind, resource_id] = profiled_chains::REQUEST.map(String::from);
    let request = ActionRequest {
        actor_key: actor,
        action,
        resource_kind,
        resource_id,
    };
    let decision = engine.authorize(&request, &VerifiedFacts::new()).unwrap();
    assert!(matches!(decision, GateDecision::Permit { .. }));
}

#[test]
fn an_empty_proof_window_is_authentic_and_never_valid() {
    let (pin, registry) = mail();
    let text = words(&[(Some(&pin), 0, TERMS)]).remove(0);
    let fact = facts(&[(EXAMPLES[0].fact, Scalar::Int(32))]);
    for (until, now, expected) in [
        (200, 199, false),
        (200, 200, false),
        (200, 201, false),
        (201, 200, true),
    ] {
        let signed = sign_mandate_with(&key(0x11), &text, "local-ed25519", 200, until).unwrap();
        let chain = verify_chain(&[signed]).unwrap();
        assert_eq!(
            (chain[0].proof.valid_from, chain[0].proof.valid_until),
            (200, until)
        );
        let trial = Trial::new(
            &chain,
            &registry,
            request(0x22, EXAMPLES[0].request),
            fact.clone(),
        );
        let outcome = trial.decide(now);
        if expected {
            assert_eq!(outcome, Ok(()));
        } else {
            let reason = "hop 0: invalid anchor proof validity window [200..200)".to_string();
            assert_eq!(outcome, Err((reason, None)));
        }
    }
}

#[test]
fn every_proof_window_and_quota_in_the_chain_is_enforced() {
    let (pin, registry) = mail();
    let texts = words(&[
        (Some(&pin), 2, TERMS),
        (Some(&pin), 1, TERMS),
        (Some(&pin), 0, TERMS),
    ]);
    let (start, end) = (ts("2026-11-26T11:00:00Z"), ts("2026-11-26T13:00:00Z"));
    let mut signed = sign_chain(&texts);
    signed[1] = sign_mandate_with(&key(0x22), &texts[1], "local-ed25519", start, end).unwrap();
    let chain = verify_chain(&signed).unwrap();
    let fact = facts(&[(EXAMPLES[0].fact, Scalar::Int(32))]);
    let mut trial = Trial::new(
        &chain,
        &registry,
        request(0x44, EXAMPLES[0].request),
        fact.clone(),
    );
    for facts in [fact.clone(), ProfileFacts::new()] {
        trial.facts = facts;
        for now in [start - 1, end] {
            let reason = format!(
                "hop 1: timestamp {now} outside anchor proof validity window [{start}..{end})"
            );
            assert_eq!(trial.decide(now), Err((reason, None)));
        }
    }
    trial.facts = fact;
    for now in [start, end - 1] {
        assert_eq!(trial.decide(now), Ok(()));
    }
    for (hop, grant) in chain.iter().enumerate() {
        trial.usage = QuotaSnapshot::new();
        let id = grant.ast.mandate_id();
        trial.usage.set_calls(id, 4);
        assert_eq!(trial.decide(ts(NOON)), Ok(()));
        trial.usage.set_calls(id, 5);
        let (reason, refusal) = trial.decide(ts(NOON)).unwrap_err();
        assert_eq!(
            refusal,
            Some((ProfileRefusalCode::CallsExhausted, Some(hop), None))
        );
        assert!(!reason.contains('5'), "{reason}");
    }
}

#[test]
fn authentic_delegation_keeps_one_pin_and_narrows_every_term() {
    let example = &EXAMPLES[0];
    let body = edit(example.body, "\"facts\": {", COST);
    let body = edit(&body, "\"actions\": {", "\"actions\": {\n    \"mail.read\": { \"meaning\": \"Read one message\", \"resource_kinds\": [\"mailbox\"] },");
    let pin = pin(example.id, &body);
    let registry = registry(&[(example.id, &body)]);
    let root =
        format!("{SEND}\nWHERE message.size <= 64\nLIMIT 5 calls\n  AND 9.0 USD sum(message.cost)");
    let narrow =
        format!("{SEND}\nWHERE message.size <= 32\nLIMIT 4 calls\n  AND 8.0 USD sum(message.cost)");
    let resolve = |terms: &str| {
        let texts = words(&[(Some(&pin), 1, &root), (Some(&pin), 0, terms)]);
        let chain = verify_chain(&sign_chain(&texts)).unwrap();
        resolve_profiled_chain(&chain, &registry)
            .map(|resolved| resolved.chain_ids().len())
            .map_err(|error| error.to_string())
    };
    assert_eq!(resolve(&narrow), Ok(2));
    assert_eq!(resolve(&root), Ok(2));
    for (from, to, cause) in [
        ("mail.send", "mail.read, mail.send", "action"),
        ("mailbox/dispatch", "mailbox/*", "resource"),
        ("<= 32", "<= 65", "message.size"),
        ("LIMIT 4", "LIMIT 6", "Calls(5)"),
        ("8.0 USD", "10.0 USD", "message.cost"),
    ] {
        let error = resolve(&edit(&narrow, from, to)).unwrap_err();
        assert!(
            error.contains("hop 0 -> 1") && error.contains(cause),
            "{error}"
        );
    }

    let texts = words(&[(Some(&pin), 1, &root), (Some(&pin), 0, &narrow)]);
    let chain = verify_chain(&sign_chain(&texts)).unwrap();
    let price = |value| Scalar::Decimal(Decimal::parse(value).unwrap());
    let observed = |value| {
        facts(&[
            (example.fact, Scalar::Int(32)),
            (["message.cost", "USD", "mail.billing"], price(value)),
        ])
    };
    let mut trial = Trial::new(
        &chain,
        &registry,
        request(0x33, example.request),
        observed("8.00"),
    );
    assert_eq!(trial.decide(ts(NOON)), Ok(()));
    trial.facts = observed("8.01");
    trial.refuses(ProfileRefusalCode::SumExceeded, 1, "message.cost");
    trial.facts = observed("9.01");
    trial.refuses(ProfileRefusalCode::SumExceeded, 0, "message.cost");
}

#[test]
fn authentic_revocations_decide_the_offline_gate_from_every_source() {
    let (pin, registry) = mail();
    let texts = words(&[(Some(&pin), 1, TERMS), (Some(&pin), 0, TERMS)]);
    let chain = verify_chain(&sign_chain(&texts)).unwrap();
    let fact = facts(&[(EXAMPLES[0].fact, Scalar::Int(32))]);
    let hour = |hour: i64| ts("2026-11-26T00:00:00Z") + hour * 1800;
    let statement = |target: &RevocationTarget, seed: u8, from: i64, until: i64| {
        let key = key(seed);
        let by = ActorDecl::new(ActorKind::Org, "Desk", key.key_id(), [].into()).unwrap();
        let ast = RevocationAst::new(by, target.clone(), hour(22), None).unwrap();
        let text = render_canonical_revocation(&ast);
        verify_revocation(&sign_revocation_with(&key, &text, "desk", from, until).unwrap()).unwrap()
    };
    let targets = [
        (
            RevocationTarget::Mandate(chain[0].ast.mandate_id()),
            0x11,
            0,
        ),
        (
            RevocationTarget::Mandate(chain[1].ast.mandate_id()),
            0x22,
            1,
        ),
        (RevocationTarget::Key(key(0x11).key_id()), 0x11, 0),
        (RevocationTarget::Key(key(0x33).key_id()), 0x22, 1),
    ];
    for (target, issuer, hop) in &targets {
        let early = statement(target, *issuer, hour(22), hour(24));
        let late = statement(target, *issuer, hour(26), hour(38));
        let stranger = statement(target, 0x44, hour(20), hour(38));
        let id = early.ast.try_revocation_id().unwrap();
        assert_eq!(id, late.ast.try_revocation_id().unwrap());
        let subject = match target {
            RevocationTarget::Mandate(id) => format!("mandate {id}"),
            RevocationTarget::Key(key) => format!("key {key}"),
        };
        let refusal = Err((format!("hop {hop}: {subject} revoked by {id}"), None));
        let decide = |sources: [&[_]; 2], now| {
            let mut trial = Trial::new(
                &chain,
                &registry,
                request(0x33, EXAMPLES[0].request),
                fact.clone(),
            );
            let mut snapshots = sources.map(|source: &[_]| {
                let mut snapshot = RevocationSnapshot::new();
                for record in source {
                    snapshot.insert(Clone::clone(*record)).unwrap();
                }
                snapshot
            });
            let [first, second] = &mut snapshots;
            first.extend_from(second);
            trial.revocations = first.clone();
            trial.decide(now)
        };
        let sources: [[&[_]; 2]; 8] = [
            [&[&early], &[]],
            [&[&early, &late], &[]],
            [&[&late, &early], &[]],
            [&[&early, &early], &[]],
            [&[&early], &[&late]],
            [&[&late], &[&early]],
            [&[&stranger, &late], &[&early]],
            [&[&early], &[&stranger]],
        ];
        for source in sources {
            assert_eq!(decide(source, hour(22) - 1), Ok(()));
            // Onset is inclusive and outlives the statement's own proof window.
            for now in [hour(22), hour(24), hour(36)] {
                assert_eq!(decide(source, now), refusal);
            }
        }
        assert_eq!(decide([&[&late], &[&stranger]], hour(26) - 1), Ok(()));
        assert_eq!(decide([&[&late], &[&stranger]], hour(26)), refusal);
        assert_eq!(decide([&[&stranger], &[]], hour(36)), Ok(()));
    }
}

const PRICED: &str = "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"\nWHERE message.size <= 64\nLIMIT 5 calls\n  AND 9.0 USD sum(message.cost)";

/// An unprofiled chain, its replacement with the same terms and keys, and their definition.
fn migrated() -> ([Vec<SignedMandate>; 2], ProfileRegistry) {
    let body = edit(EXAMPLES[0].body, "\"facts\": {", COST);
    let pin = pin(EXAMPLES[0].id, &body);
    let chains = [None, Some(&pin)]
        .map(|profile| sign_chain(&words(&[(profile, 1, PRICED), (profile, 0, PRICED)])));
    (chains, registry(&[(EXAMPLES[0].id, &body)]))
}

#[test]
fn a_replacement_chain_needs_its_own_signatures_and_parent_links() {
    let ([old, new], registry) = migrated();
    let id = |signed: &SignedMandate| MandateId::sha256(signed.canonical_words.as_bytes());
    for hop in 0..2 {
        assert_ne!(id(&old[hop]), id(&new[hop]));
        assert_ne!(old[hop].signature_hex, new[hop].signature_hex);
        // The old signature does not cover the new words, nor the new one the old words.
        for (words, other) in [(&new, &old), (&old, &new)] {
            let mut reused = words.clone();
            reused[hop]
                .signature_hex
                .clone_from(&other[hop].signature_hex);
            let error = verify_chain(&reused).unwrap_err();
            let AnchorError::ChainHop { hop: found, source } = error else {
                panic!("{error:?}");
            };
            assert_eq!(found, hop);
            assert!(
                matches!(*source, AnchorError::InvalidSignature(_)),
                "{source:?}"
            );
        }
    }
    let chain = verify_chain(&new).unwrap();
    assert_eq!(chain[1].ast.parent(), Some(id(&new[0])));
    assert_eq!(
        resolve_profiled_chain(&chain, &registry)
            .unwrap()
            .chain_ids(),
        [id(&new[0]), id(&new[1])]
    );

    let (current, stale) = (id(&new[0]), id(&old[0]));
    let words = edit(
        &new[1].canonical_words,
        &current.to_string(),
        &stale.to_string(),
    );
    let chain = verify_chain(&[new[0].clone(), sign(SEEDS[1], &words)]).unwrap();
    let error = resolve_profiled_chain(&chain, &registry).unwrap_err();
    let ProfileChainError::Structure(ChainStructureError::AttenuationFailed { hop: 0, source }) =
        error
    else {
        panic!("{error:?}");
    };
    assert_eq!(
        *source,
        NarrowError::ParentDigestMismatch {
            expected: current,
            actual: stale
        }
    );
    verify_mandate_chain(&old).unwrap();
}

/// Decides one request on the unprofiled chain, with the whole receipt checked.
#[track_caller]
fn decide_legacy(
    chain: &[VerifiedMandate],
    request: &ActionRequest,
    usage: &QuotaSnapshot,
    revocations: &RevocationSnapshot,
) -> Result<(), String> {
    let price = Scalar::Decimal(Decimal::parse("1.0").unwrap());
    let facts = VerifiedFacts::new()
        .with("message.size", Scalar::Int(32))
        .with("message.cost", price);
    let now = ts(NOON);
    let (verdict, receipt) =
        authorize_with_revocations(chain, request, &facts, usage, revocations, now, Some(PREV));
    let reason = match &verdict {
        Verdict::Permit => None,
        Verdict::Deny { reason } => Some(reason.clone()),
    };
    let expected = DecisionReceipt {
        receipt_hash: receipt_hash(&receipt, reason.as_deref()),
        prev_receipt_hash: Some(PREV),
        chain_ids: chain.iter().map(|grant| grant.ast.mandate_id()).collect(),
        actor_key: request.actor_key.clone(),
        action: request.action.clone(),
        resource: "mailbox \"mailbox/dispatch\"".into(),
        timestamp: now,
        verdict,
    };
    assert_eq!(receipt, expected);
    reason.map_or(Ok(()), Err)
}

#[test]
fn old_and_new_grants_keep_separate_histories_and_share_their_keys() {
    let ([old, new], registry) = migrated();
    let (old, new) = (verify_chain(&old).unwrap(), verify_chain(&new).unwrap());
    let request = request(SEEDS[2], EXAMPLES[0].request);
    let decide = |usage: &QuotaSnapshot, revocations: &RevocationSnapshot| {
        let price = Scalar::Decimal(Decimal::parse("1.0").unwrap());
        let observed = [
            (EXAMPLES[0].fact, Scalar::Int(32)),
            (["message.cost", "USD", "mail.billing"], price),
        ];
        let mut trial = Trial::new(&new, &registry, request.clone(), facts(&observed));
        (trial.usage, trial.revocations) = (usage.clone(), revocations.clone());
        let decided = trial.decide(ts(NOON)).map_err(|(reason, _)| reason);
        (decide_legacy(&old, &request, usage, revocations), decided)
    };
    let (unused, none) = (QuotaSnapshot::new(), RevocationSnapshot::new());
    assert_eq!(decide(&unused, &none), (Ok(()), Ok(())));

    // Each history fills up alone, for calls and for the sum.
    let spent = Decimal::parse("9.0").unwrap();
    for hop in 0..2 {
        let (first, second) = (old[hop].ast.mandate_id(), new[hop].ast.mandate_id());
        let calls = |id| {
            let mut usage = QuotaSnapshot::new();
            usage.set_calls(id, 5);
            decide(&usage, &none)
        };
        let sum = |id| {
            let mut usage = QuotaSnapshot::new();
            usage.set_sum(id, "USD", "message.cost", spent);
            decide(&usage, &none)
        };
        let exhausted = format!("hop {hop} ({first}): call quota exhausted (5/5)");
        assert_eq!(calls(first), (Err(exhausted), Ok(())));
        assert_eq!(
            calls(second),
            (Ok(()), Err("profile_calls_exhausted".into()))
        );
        let exceeded = format!(
            "hop {hop} ({first}): sum quota exceeded for 'message.cost' (10.0 USD > 9.0 USD)"
        );
        assert_eq!(sum(first), (Err(exceeded), Ok(())));
        assert_eq!(sum(second), (Ok(()), Err("profile_sum_exceeded".into())));
    }

    let revoke = |target: RevocationTarget| {
        let issuer = key(SEEDS[0]);
        let by = ActorDecl::new(ActorKind::Org, "Desk", issuer.key_id(), [].into()).unwrap();
        let text =
            render_canonical_revocation(&RevocationAst::new(by, target, ts(NOON), None).unwrap());
        let signed = sign_revocation_with(&issuer, &text, "desk", ts(START), ts(END)).unwrap();
        let verified = verify_revocation(&signed).unwrap();
        let mut revocations = RevocationSnapshot::new();
        let id = revocations.insert(verified).unwrap();
        (decide(&unused, &revocations), id)
    };
    // An old grant's revocation leaves its replacement alone, and the other way round.
    let [first, second] = [&old, &new].map(|chain| chain[0].ast.mandate_id());
    let (decided, id) = revoke(RevocationTarget::Mandate(first));
    assert_eq!(
        decided,
        (
            Err(format!("hop 0: mandate {first} revoked by {id}")),
            Ok(())
        )
    );
    let (decided, id) = revoke(RevocationTarget::Mandate(second));
    assert_eq!(
        decided,
        (
            Ok(()),
            Err(format!("hop 0: mandate {second} revoked by {id}"))
        )
    );
    // Both chains stop with the issuer's key and with the grantee's.
    for seed in [SEEDS[0], SEEDS[1]] {
        let target = key(seed).key_id();
        let (decided, id) = revoke(RevocationTarget::Key(target.clone()));
        let reason = format!("hop 0: key {target} revoked by {id}");
        assert_eq!(decided, (Err(reason.clone()), Err(reason)));
    }
    assert_eq!(decide(&unused, &none), (Ok(()), Ok(())));
}

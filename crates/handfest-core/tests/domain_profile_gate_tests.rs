//! Profile-aware decision tests: requests, observations, policy, precedence and receipts (HF-201).

use std::collections::BTreeMap;

use handfest_core::ast::{
    ActorDecl, AstError, Decimal, HandfestAst, KeyId, MandateId, Quota, Scalar,
};
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::evidence::{
    attach_mandate, seal_mandate_evidence, AuthenticatedClaims, CheckedMandateEnvelopeView,
    EnvelopeProofView, EvidenceDecision, EvidenceRequirement, VerifiedProperties,
};
use handfest_core::gate::{
    authorize, authorize_profiled, authorize_v2, authorize_v2_with_revocations,
    authorize_with_revocations, ActionRequest, DecisionReceipt, QuotaSnapshot,
    RevocationProofError, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
    VerifiedRevocation,
};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef,
    ProfileRefusal, ProfileRefusalCode as Code, ProfileRegistry, Supplied,
};
use handfest_core::receipt::{EvidenceState, ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use sha2::{Digest, Sha256};

const OPS: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "ops.v1",
  "actions": {
    "mail.send": { "meaning": "Send one message", "resource_kinds": ["mailbox"] },
    "mail.archive": { "meaning": "Archive one message", "resource_kinds": ["mailbox"] },
    "object.read": { "meaning": "Read one object", "resource_kinds": ["object"] }
  },
  "resources": {
    "mailbox": { "meaning": "One mailbox", "id_scope": "org/*" },
    "object": { "meaning": "One stored object", "id_scope": "org/*" }
  },
  "facts": {
    "a.amount": { "meaning": "Charged amount", "type": "decimal", "unit": "USD", "producers": ["billing"] },
    "context.time": { "meaning": "Trusted gate time", "type": "timestamp", "unit": null, "producers": ["handfest.clock"] },
    "m.count": { "meaning": "Recipient count", "type": "int", "unit": null, "producers": ["gateway"] },
    "m.name": { "meaning": "Recipient name", "type": "str", "unit": null, "producers": ["gateway"] },
    "m.size": { "meaning": "Encoded size", "type": "int", "unit": "bytes", "producers": ["gateway", "meter"] },
    "m.when": { "meaning": "Queue time", "type": "timestamp", "unit": null, "producers": ["gateway"] },
    "z.size": { "meaning": "Other size", "type": "int", "unit": "bytes", "producers": ["storage"] }
  }
}
"#;

/// Every proof window is `[START, END)` unless a test narrows it.
const START: i64 = 1_000;
const END: i64 = 9_000;
const NOW: i64 = 5_000;
const PREV: MandateId = MandateId([7; 32]);
const SEND: &str = "ALLOW mail.send\nON mailbox \"org/a\"";

fn key(actor: usize) -> KeyId {
    KeyId::new("ed25519", actor.to_string().repeat(64)).unwrap()
}

fn proof(ast_key: &KeyId, from: i64, until: i64) -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "local-ed25519".into(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast_key.clone(),
        actor_kind: ActorKind::Org,
        valid_from: from,
        valid_until: until,
    }
}

/// Links terms root first; actor `n` signs hop `n - 1` and actor `n + 1` receives it.
fn chain(profile: Option<&ProfileRef>, terms: &[&str]) -> Vec<VerifiedMandate> {
    let hops: Vec<_> = terms.iter().map(|terms| (profile, *terms)).collect();
    pinned_chain(&hops)
}

/// As [`chain`], with a profile of its own for every hop.
fn pinned_chain(hops: &[(Option<&ProfileRef>, &str)]) -> Vec<VerifiedMandate> {
    let mut parent: Option<MandateId> = None;
    let mut out = Vec::new();
    for (i, (profile, terms)) in hops.iter().enumerate() {
        let profile = profile.map_or(String::new(), |profile| format!("PROFILE {profile}\n"));
        let parent_line = parent.map_or(String::new(), |id| format!("PARENT {id}\n"));
        let text = format!(
            "HANDFEST v1\n{profile}{parent_line}FROM org \"A\" (key: {})\nTO org \"A\" (key: {})\nDELEGATION max {} hops\n{terms}\n",
            key(i + 1), key(i + 2), 5 - i
        );
        let ast: HandfestAst = parse_mandate(&text).unwrap_or_else(|err| panic!("{err}\n{text}"));
        parent = Some(ast.mandate_id());
        let proof = proof(ast.from().key(), START, END);
        out.push(VerifiedMandate::legacy(ast, proof));
    }
    out
}

fn pin(body: &str) -> ProfileRef {
    ProfileRef::new("ops.v1", ProfileDigest::sha256(body.as_bytes())).unwrap()
}

/// The receipt hash recomputed from the documented wire layout, not from product code.
fn independent_hash(receipt: &DecisionReceipt, reason: Option<&str>) -> MandateId {
    let mut bytes = b"HANDFEST-RECEIPT-v1\0".to_vec();
    let text = |bytes: &mut Vec<u8>, value: &str| {
        bytes.extend((value.len() as u64).to_be_bytes());
        bytes.extend(value.as_bytes());
    };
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
    for value in [
        receipt.actor_key.scheme(),
        receipt.actor_key.value(),
        &receipt.action,
        &receipt.resource,
    ] {
        text(&mut bytes, value);
    }
    bytes.extend(receipt.timestamp.to_be_bytes());
    match reason {
        None => bytes.push(0),
        Some(reason) => {
            bytes.push(1);
            text(&mut bytes, reason);
        }
    }
    MandateId(Sha256::digest(&bytes).into())
}

#[derive(Clone)]
struct Case {
    body: String,
    chain: Vec<VerifiedMandate>,
    request: ActionRequest,
    facts: ProfileFacts,
    usage: QuotaSnapshot,
    revocations: RevocationSnapshot,
    now: i64,
}

impl Case {
    fn new(terms: &[&str]) -> Self {
        Self::with_definition(OPS, terms)
    }

    fn with_definition(body: &str, terms: &[&str]) -> Self {
        Self {
            body: body.into(),
            chain: chain(Some(&pin(body)), terms),
            request: request(terms.len() + 1, "mail.send", "mailbox", "org/a"),
            facts: ProfileFacts::new(),
            usage: QuotaSnapshot::new(),
            revocations: RevocationSnapshot::new(),
            now: NOW,
        }
    }

    fn fact(mut self, field: &str, value: Scalar, unit: Option<&str>, producer: &str) -> Self {
        let seen = ProfileObservation {
            resource_kind: self.request.resource_kind.clone(),
            resource_id: self.request.resource_id.clone(),
            observed_at: self.now,
            profile: pin(&self.body).digest(),
            ..observation(value, unit, producer)
        };
        self.facts.insert_verified(field, seen).unwrap();
        self
    }

    /// Moves the decision to `now`, with every observation made at that moment.
    fn at(mut self, now: i64) -> Self {
        self.now = now;
        let mut facts = ProfileFacts::new();
        for (field, item) in self.facts.iter() {
            match item {
                Supplied::Observed(seen) => facts.insert_verified(
                    field,
                    ProfileObservation {
                        observed_at: now,
                        ..seen.clone()
                    },
                ),
                Supplied::Unverified => facts.insert_unverified(field),
                Supplied::Unknown => facts.insert_unknown(field),
            }
            .unwrap();
        }
        self.facts = facts;
        self
    }

    fn id(&self, hop: usize) -> MandateId {
        self.chain[hop].ast.mandate_id()
    }

    /// Decides and checks every receipt field against independently stated values.
    fn decide(&self, resource: &str) -> (Option<String>, Option<ProfileRefusal>) {
        let registry = ProfileRegistry::build(&[(pin(&self.body), self.body.as_bytes())]).unwrap();
        let resolved = resolve_profiled_chain(&self.chain, &registry).unwrap();
        let decision = authorize_profiled(
            &resolved,
            &self.request,
            &self.facts,
            &self.usage,
            &self.revocations,
            self.now,
            Some(PREV),
        );
        let receipt = decision.receipt;
        let reason = match &receipt.verdict {
            Verdict::Permit => None,
            Verdict::Deny { reason } => Some(reason.clone()),
        };
        let ids: Vec<_> = (0..self.chain.len()).map(|hop| self.id(hop)).collect();
        assert_eq!(receipt.chain_ids, ids);
        assert_eq!(receipt.actor_key, self.request.actor_key);
        assert_eq!(receipt.resource, resource);
        assert_eq!(receipt.timestamp, self.now);
        assert_eq!(receipt.prev_receipt_hash, Some(PREV));
        assert_eq!(
            receipt.receipt_hash,
            independent_hash(&receipt, reason.as_deref())
        );
        assert!(receipt.verify_hash());
        (reason, decision.refusal)
    }

    fn resource(&self) -> String {
        format!(
            "{} \"{}\"",
            self.request.resource_kind, self.request.resource_id
        )
    }

    #[track_caller]
    fn permits(&self) {
        assert_eq!(self.decide(&self.resource()), (None, None));
    }

    /// Runtime, revocation and syntax denials keep their ordinary reason and carry no detail.
    #[track_caller]
    fn denies(&self, reason: &str) {
        assert_eq!(
            self.decide(&self.resource()),
            (Some(reason.to_string()), None)
        );
    }

    #[track_caller]
    fn refuses(
        &self,
        code: Code,
        hop: impl Into<Option<usize>>,
        field: impl Into<Option<&'static str>>,
    ) {
        let refusal = ProfileRefusal {
            code,
            hop: hop.into(),
            field: field.into().map(str::to_string),
        };
        assert_eq!(refusal.to_string(), code.as_str());
        assert_eq!(
            self.decide(&self.resource()),
            (Some(code.as_str().to_string()), Some(refusal))
        );
    }
}

fn request(actor: usize, action: &str, kind: &str, id: &str) -> ActionRequest {
    ActionRequest {
        actor_key: key(actor),
        action: action.into(),
        resource_kind: kind.into(),
        resource_id: id.into(),
    }
}

fn observation(value: Scalar, unit: Option<&str>, producer: &str) -> ProfileObservation {
    ProfileObservation {
        value,
        unit: unit.map(str::to_string),
        producer: producer.into(),
        resource_kind: "mailbox".into(),
        resource_id: "org/a".into(),
        observed_at: NOW,
        max_age_seconds: 1,
        profile: pin(OPS).digest(),
    }
}

fn size(value: i64) -> Scalar {
    Scalar::Int(value)
}

fn usd(value: &str) -> Scalar {
    Scalar::Decimal(Decimal::parse(value).unwrap())
}

fn edit(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "one occurrence of {from}");
    text.replacen(from, to, 1)
}

#[test]
fn concrete_requests_must_use_the_declared_vocabulary() {
    let terms = "ALLOW mail.*, object.read\nON mailbox \"org/*\", object \"org/*\"";
    let case = Case::new(&[terms, terms]);
    let ask = |action, kind, id| Case {
        request: request(3, action, kind, id),
        ..case.clone()
    };
    ask("mail.send", "mailbox", "org/a").permits();
    ask("object.read", "object", "org/a").permits();
    ask("mail.purge", "mailbox", "org/a").refuses(Code::UndeclaredAction, None, None);
    ask("mail.send", "printer", "org/a").refuses(Code::UndeclaredResourceKind, None, None);
    ask("mail.send", "object", "org/a").refuses(Code::IncompatibleActionResource, None, None);
    ask("object.read", "mailbox", "org/a").refuses(Code::IncompatibleActionResource, None, None);
    ask("mail.send", "mailbox", "other/a").refuses(Code::ResourceOutOfScope, None, None);
    // Combined faults report action, kind, pairing, then scope.
    ask("mail.purge", "printer", "other/a").refuses(Code::UndeclaredAction, None, None);
    ask("mail.send", "printer", "other/a").refuses(Code::UndeclaredResourceKind, None, None);
    ask("mail.send", "object", "other/a").refuses(Code::IncompatibleActionResource, None, None);
}

#[test]
fn malformed_requests_keep_their_ordinary_reason_in_action_kind_id_order() {
    let case = Case::new(&[SEND, SEND]);
    let bad = [
        ("mail.*", "bad.kind", "line\nbreak"),
        ("mail.send", "bad.kind", "line\nbreak"),
    ];
    let ask = |(action, kind, id): (&str, &str, &str)| Case {
        request: request(3, action, kind, id),
        ..case.clone()
    };
    for (request, resource, reason) in [
        (
            bad[0],
            "bad.kind \"line\\nbreak\"",
            "invalid concrete action 'mail.*'",
        ),
        (
            bad[1],
            "bad.kind \"line\\nbreak\"",
            "invalid resource kind 'bad.kind'",
        ),
        (
            ("mail.send", "mailbox", "line\nbreak"),
            "mailbox \"line\\nbreak\"",
            "invalid resource id \"line\\nbreak\"",
        ),
        (
            ("mail.send", "bad.kind", "org/a"),
            "bad.kind \"org/a\"",
            "invalid resource kind 'bad.kind'",
        ),
        (
            ("", "mailbox", "org/a"),
            "mailbox \"org/a\"",
            "invalid concrete action ''",
        ),
        (
            ("mail.*", "mailbox", "org/a"),
            "mailbox \"org/a\"",
            "invalid concrete action 'mail.*'",
        ),
    ] {
        assert_eq!(ask(request).decide(resource), (Some(reason.into()), None));
    }
    case.permits();
}

#[test]
fn required_observations_need_trust_producer_value_type_and_unit() {
    let predicate = Case::new(&[&format!("{SEND}\nWHERE m.size <= 64")]);
    predicate.refuses(Code::FactMissing, 0, "m.size");
    let mut claimed = predicate.clone();
    claimed.facts.insert_unverified("m.size").unwrap();
    claimed.refuses(Code::FactUnverified, 0, "m.size");
    let with = |value, unit, producer| predicate.clone().fact("m.size", value, unit, producer);
    let bytes = Some("bytes");
    for producer in ["gateway", "meter"] {
        with(size(32), bytes, producer).permits();
    }
    for producer in ["Gateway", "storage", ""] {
        with(size(32), bytes, producer).refuses(Code::FactProducer, 0, "m.size");
    }
    for unit in [None, Some("kbytes"), Some("Bytes")] {
        with(size(32), unit, "gateway").refuses(Code::FactUnit, 0, "m.size");
    }
    with(usd("32.0"), bytes, "gateway").refuses(Code::FactType, 0, "m.size");
    // Within one field: producer, then value, then type, then unit.
    let bad = Scalar::Str("a\nb".into());
    with(bad.clone(), None, "storage").refuses(Code::FactProducer, 0, "m.size");
    with(bad, None, "gateway").refuses(Code::FactValue, 0, "m.size");
    with(usd("32.0"), None, "gateway").refuses(Code::FactType, 0, "m.size");
    with(size(32), None, "storage").refuses(Code::FactProducer, 0, "m.size");

    let count = Case::new(&[&format!("{SEND}\nWHERE m.count == 1")]);
    count
        .clone()
        .fact("m.count", size(1), None, "gateway")
        .permits();
    count
        .fact("m.count", size(1), bytes, "gateway")
        .refuses(Code::FactUnit, 0, "m.count");

    // Producers are looked up on the required field only.
    let other = Case::new(&[&format!("{SEND}\nWHERE z.size <= 64")]);
    other
        .clone()
        .fact("z.size", size(1), bytes, "storage")
        .permits();
    for producer in ["gateway", "meter"] {
        other
            .clone()
            .fact("z.size", size(1), bytes, producer)
            .refuses(Code::FactProducer, 0, "z.size");
    }
}

#[test]
fn sum_only_fields_are_required_observations_too() {
    let case = Case::new(&[&format!(
        "{SEND}\nWHERE z.size <= 64\nLIMIT 9.00 USD sum(a.amount)"
    )])
    .fact("z.size", size(1), Some("bytes"), "storage");
    let with = |unit, producer| case.clone().fact("a.amount", usd("1.00"), unit, producer);
    with(Some("USD"), "billing").permits();
    case.refuses(Code::FactMissing, 0, "a.amount");
    with(Some("USD"), "gateway").refuses(Code::FactProducer, 0, "a.amount");
    with(Some("EUR"), "billing").refuses(Code::FactUnit, 0, "a.amount");
    with(None, "billing").refuses(Code::FactUnit, 0, "a.amount");
    let mut claimed = case.clone();
    claimed.facts.insert_unverified("a.amount").unwrap();
    claimed.refuses(Code::FactUnverified, 0, "a.amount");
}

#[test]
fn required_paths_are_visited_in_byte_order_across_the_chain_with_the_earliest_hop() {
    let limit = "LIMIT 9.00 USD sum(a.amount)";
    let z = "WHERE z.size <= 64";
    let bytes = Some("bytes");
    // One grant: the sum-only `a.amount` precedes the predicate on `z.size`.
    let one = Case::new(&[&format!("{SEND}\n{z}\n{limit}")]);
    one.refuses(Code::FactMissing, 0, "a.amount");
    let one = one.fact("a.amount", usd("1.00"), Some("USD"), "billing");
    one.refuses(Code::FactMissing, 0, "z.size");
    one.fact("z.size", size(1), bytes, "storage").permits();
    // Two grants: the child's `a.amount` still precedes the root's `z.size`.
    let two = Case::new(&[&format!("{SEND}\n{z}"), &format!("{SEND}\n{z}\n{limit}")]);
    two.refuses(Code::FactMissing, 1, "a.amount");
    let two = two.fact("a.amount", usd("1.00"), Some("USD"), "billing");
    two.refuses(Code::FactMissing, 0, "z.size");
    two.clone()
        .fact("z.size", size(1), bytes, "gateway")
        .refuses(Code::FactProducer, 0, "z.size");
    two.fact("z.size", size(1), bytes, "storage").permits();
}

#[test]
fn trusted_gate_time_is_the_only_clock() {
    let limit = "1970-01-01T01:23:20Z"; // 5_000 seconds
    let case = Case::new(&[&format!("{SEND}\nWHERE context.time < {limit}")]);
    for (now, permitted, opposite) in [(4_999, true, 5_000), (5_000, false, 4_999)] {
        let plain = case.clone().at(now);
        let mut unverified = plain.clone();
        unverified.facts.insert_unverified("context.time").unwrap();
        let claimed = plain.clone().fact(
            "context.time",
            Scalar::Timestamp(opposite),
            None,
            "handfest.clock",
        );
        for case in [plain, unverified, claimed] {
            if permitted {
                case.permits();
            } else {
                case.refuses(Code::PredicateFailed, 0, "context.time");
            }
        }
    }
}

#[test]
fn a_field_can_be_observed_only_once() {
    let add = |facts: &mut ProfileFacts, field: &str, verified: bool| {
        if verified {
            facts.insert_verified(field, observation(size(1), Some("bytes"), "gateway"))
        } else {
            facts.insert_unverified(field)
        }
    };
    for field in ["m.size", "context.time"] {
        for (first, second) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut facts = ProfileFacts::new();
            add(&mut facts, field, first).unwrap();
            let error = add(&mut facts, field, second).unwrap_err();
            assert_eq!(error.field, field);
            assert_eq!(error.code(), "profile_duplicate_observation");
            assert_eq!(error.to_string(), "profile_duplicate_observation");
        }
    }
    assert_eq!(ProfileFacts::new(), ProfileFacts::default());
}

#[test]
fn a_profile_without_facts_needs_no_observations() {
    let start = OPS.find("\"facts\"").unwrap();
    let body = format!("{}\"facts\": {{}}\n}}\n", &OPS[..start]);
    Case::with_definition(&body, &[SEND, SEND]).permits();
}

#[test]
fn a_resolved_chain_keeps_its_own_revision_when_others_are_installed() {
    let old = OPS.to_string();
    let new = edit(OPS, "[\"gateway\", \"meter\"]", "[\"meter\"]");
    let terms = format!("{SEND}\nWHERE m.size <= 64");
    for (mine, gateway_allowed) in [(&old, true), (&new, false)] {
        let chain = chain(Some(&pin(mine)), &[&terms]);
        for order in [[&old, &new], [&new, &old]] {
            let entries = order.map(|body| (pin(body), body.as_bytes()));
            let registry = ProfileRegistry::build(&entries).unwrap();
            let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
            for (producer, allowed) in [("gateway", gateway_allowed), ("meter", true)] {
                let mut facts = ProfileFacts::new();
                let seen = ProfileObservation {
                    profile: pin(mine).digest(),
                    ..observation(size(1), Some("bytes"), producer)
                };
                facts.insert_verified("m.size", seen).unwrap();
                let decision = authorize_profiled(
                    &resolved,
                    &request(2, "mail.send", "mailbox", "org/a"),
                    &facts,
                    &QuotaSnapshot::new(),
                    &RevocationSnapshot::new(),
                    NOW,
                    None,
                );
                let code = decision.refusal.map(|refusal| refusal.code);
                assert_eq!(code, (!allowed).then_some(Code::FactProducer));
                assert_eq!(decision.receipt.verdict == Verdict::Permit, allowed);
            }
        }
    }
}

#[test]
fn every_signed_restriction_refuses_at_its_own_hop_with_its_own_code() {
    let wide = "ALLOW mail.*\nON mailbox \"org/*\"";
    let bytes = Some("bytes");
    for hop in [0, 1] {
        // Hop 0 narrows both grants; hop 1 leaves the root wide.
        let narrow = |terms: &str| {
            let text = format!("{SEND}\n{terms}");
            let root = if hop == 0 { text.clone() } else { wide.into() };
            Case::new(&[root.trim_end(), text.trim_end()])
        };
        let mut case = narrow("");
        case.permits();
        case.request.action = "mail.archive".into();
        case.refuses(Code::ActionNotAllowed, hop, None);
        case.request.resource_id = "org/b".into();
        case.refuses(Code::ActionNotAllowed, hop, None);
        case.request.action = "mail.send".into();
        case.refuses(Code::ResourceNotMatched, hop, None);

        let sized = |value| {
            narrow("WHERE m.size >= 0\n  AND m.size <= 64").fact(
                "m.size",
                size(value),
                bytes,
                "gateway",
            )
        };
        for (value, allowed) in [(-1, false), (0, true), (64, true), (65, false)] {
            if allowed {
                sized(value).permits();
            } else {
                sized(value).refuses(Code::PredicateFailed, hop, "m.size");
            }
        }

        for (used, refusal) in [
            (2, None),
            (3, Some(Code::CallsExhausted)),
            (u64::MAX - 1, Some(Code::CallsExhausted)),
            (u64::MAX, Some(Code::CallsOverflow)),
        ] {
            let mut case = narrow("LIMIT 3 calls");
            let id = case.id(hop);
            case.usage.set_calls(id, used);
            match refusal {
                None => case.permits(),
                Some(code) => case.refuses(code, hop, None),
            }
        }

        let max = "170141183460469231731687303715884105.727";
        for (delta, used, limit, refusal) in [
            ("1.00", "7.99", "9.00", None),
            ("1.00", "8.00", "9.00", None),
            ("1.00", "8.01", "9.00", Some(Code::SumExceeded)),
            ("9.01", "0.00", "9.00", Some(Code::SumExceeded)),
            ("-0.01", "0.00", "9.00", Some(Code::SumNegativeDelta)),
            ("1.00", "-0.01", "9.00", Some(Code::SumNegativeUsage)),
            (max, max, max, Some(Code::SumOverflow)),
        ] {
            let mut case = narrow(&format!("LIMIT {limit} USD sum(a.amount)")).fact(
                "a.amount",
                usd(delta),
                Some("USD"),
                "billing",
            );
            let id = case.id(hop);
            case.usage
                .set_sum(id, "USD", "a.amount", Decimal::parse(used).unwrap());
            match refusal {
                None => case.permits(),
                Some(code) => case.refuses(code, hop, "a.amount"),
            }
        }
    }
    assert_eq!(
        Quota::sum(Decimal::parse("-1.00").unwrap(), "USD", "a.b"),
        Err(AstError::InvalidQuota(
            "sum quota bound must be non-negative".into()
        ))
    );
    // No signed limit reaches this code, so only its spelling can be checked.
    assert_eq!(
        Code::SumNegativeLimit.as_str(),
        "profile_sum_negative_limit"
    );
}

#[test]
fn policy_checks_run_root_first_and_in_clause_order_after_observations() {
    let bytes = Some("bytes");
    // Parent ON precedes child ALLOW.
    let mut case = Case::new(&["ALLOW mail.*\nON mailbox \"org/a\"", SEND]);
    case.request.action = "mail.archive".into();
    case.request.resource_id = "org/b".into();
    case.refuses(Code::ResourceNotMatched, 0, None);
    case.request.resource_id = "org/a".into();
    case.refuses(Code::ActionNotAllowed, 1, None);

    // WHERE precedes LIMIT, and a missing observation precedes every policy check.
    let terms = format!("{SEND}\nWHERE m.size <= 64\nLIMIT 3 calls");
    let mut case = Case::new(&[&terms]);
    let id = case.id(0);
    case.usage.set_calls(id, 3);
    case.request.action = "mail.archive".into();
    case.refuses(Code::FactMissing, 0, "m.size");
    case.request.action = "mail.send".into();
    let large = case.clone().fact("m.size", size(65), bytes, "gateway");
    large.refuses(Code::PredicateFailed, 0, "m.size");
    let mut small = case.fact("m.size", size(64), bytes, "gateway");
    small.refuses(Code::CallsExhausted, 0, None);
    small.usage.set_calls(id, 2);
    small.permits();
}

#[test]
fn refusals_never_carry_values_totals_or_producers() {
    let terms =
        format!("{SEND}\nWHERE m.when <= 1970-01-01T02:00:00Z\nLIMIT 9.00 USD sum(a.amount)");
    let case = Case::new(&[&terms]);
    let amount =
        |case: Case, value: &str| case.fact("a.amount", usd(value), Some("USD"), "billing");
    let when = |case: Case, value, producer: &str| {
        case.fact("m.when", Scalar::Timestamp(value), None, producer)
    };
    let pairs = [
        (
            when(amount(case.clone(), "1.00"), i64::MIN, "gateway"),
            when(amount(case.clone(), "1.00"), i64::MAX, "gateway"),
            Code::FactValue,
        ),
        (
            when(amount(case.clone(), "1.00"), 1, "sentinel.one"),
            when(amount(case.clone(), "1.00"), 1, "sentinel.two"),
            Code::FactProducer,
        ),
        (
            when(amount(case.clone(), "1.00"), 7_777_771, "gateway"),
            when(amount(case.clone(), "1.00"), 7_777_772, "gateway"),
            Code::PredicateFailed,
        ),
        (
            when(amount(case.clone(), "77.71"), 1, "gateway"),
            when(amount(case.clone(), "77.72"), 1, "gateway"),
            Code::SumExceeded,
        ),
    ];
    for (one, two, code) in pairs {
        let field = if code == Code::SumExceeded {
            "a.amount"
        } else {
            "m.when"
        };
        one.refuses(code, 0, field);
        two.refuses(code, 0, field);
        assert_eq!(one.decide(&one.resource()), two.decide(&two.resource()));
        let shown = format!("{:?}", one.decide(&one.resource()));
        for private in [
            "sentinel",
            "77.7",
            "777777",
            &i64::MIN.to_string(),
            "billing",
            "gateway",
        ] {
            assert!(!shown.contains(private), "{shown}");
        }
    }
    when(amount(case, "1.00"), 1, "gateway").permits();

    let name = Case::new(&[&format!("{SEND}\nWHERE m.name PREFIX \"ab\"")]);
    let named = |value: &str| {
        name.clone()
            .fact("m.name", Scalar::Str(value.into()), None, "gateway")
    };
    named("abc").permits();
    named("abc\n").refuses(Code::FactValue, 0, "m.name");
}

#[test]
fn runtime_failures_precede_every_profile_check() {
    let terms = format!("{SEND}\nWHERE m.size <= 64");
    let missing = Case::new(&[&terms, &terms, &terms]);
    let ready = missing
        .clone()
        .fact("m.size", size(1), Some("bytes"), "gateway");
    let window = |hop, now, from, until| {
        format!("hop {hop}: timestamp {now} outside anchor proof validity window [{from}..{until})")
    };
    ready.clone().at(START).permits();
    ready.clone().at(END - 1).permits();
    missing.clone().at(END).denies(&window(0, END, START, END));
    missing
        .clone()
        .at(END - 1)
        .refuses(Code::FactMissing, 0, "m.size");

    // Only the middle proof is short.
    let middle = |case: &Case, now| {
        let mut case = case.clone().at(now);
        case.chain[1].proof = proof(&key(2), 4_000, 6_000);
        case
    };
    middle(&ready, 4_000).permits();
    middle(&ready, 5_999).permits();
    middle(&ready, 3_999).denies(&window(1, 3_999, 4_000, 6_000));
    middle(&ready, 6_000).denies(&window(1, 6_000, 4_000, 6_000));
    middle(&missing, 6_000).denies(&window(1, 6_000, 4_000, 6_000));

    // Equal endpoints pass the signing shape check but never authorize.
    let mut empty = missing.clone();
    empty.chain[0].proof = proof(&key(1), NOW, NOW);
    empty.denies("hop 0: invalid anchor proof validity window [5000..5000)");

    let mut actor = missing;
    actor.request.actor_key = key(9);
    actor.denies(&format!(
        "request actor key {} does not match leaf mandate TO key {}",
        key(9),
        key(4)
    ));
}

fn revocation(
    by: usize,
    target: RevocationTarget,
    effective: i64,
    from: i64,
    until: i64,
) -> VerifiedRevocation {
    let actor = ActorDecl::new(ActorKind::Org, "A", key(by), BTreeMap::new()).unwrap();
    VerifiedRevocation::legacy(
        RevocationAst::new(actor, target, effective, None).unwrap(),
        proof(&key(by), from, until),
    )
}

fn snapshot(revocations: &[VerifiedRevocation]) -> RevocationSnapshot {
    let mut snapshot = RevocationSnapshot::new();
    for revocation in revocations {
        snapshot.insert(revocation.clone()).unwrap();
    }
    snapshot
}

#[test]
fn active_revocations_precede_observations_and_name_the_affected_hop() {
    let terms = format!("{SEND}\nWHERE m.size <= 64");
    let missing = Case::new(&[&terms, &terms]);
    let mandate = |hop: usize| RevocationTarget::Mandate(missing.id(hop));
    let on = |target: &RevocationTarget| match target {
        RevocationTarget::Mandate(id) => format!("mandate {id}"),
        RevocationTarget::Key(key) => format!("key {key}"),
    };
    // Issuer mandate revocations at both hops, the root key by itself, and the leaf key upstream.
    for (by, target, hop) in [
        (1, mandate(0), 0),
        (2, mandate(1), 1),
        (1, RevocationTarget::Key(key(1)), 0),
        (1, RevocationTarget::Key(key(2)), 0),
        (2, RevocationTarget::Key(key(3)), 1),
    ] {
        let revoked = revocation(by, target.clone(), 4_000, 4_500, 4_600);
        let id = revoked.ast.revocation_id();
        let mut case = missing.clone();
        case.revocations = snapshot(&[revoked]);
        let reason = format!("hop {hop}: {} revoked by {id}", on(&target));
        case.denies(&reason);
        // The cutoff is inclusive, and it outlives the revocation's own proof window.
        case.clone().at(4_500).denies(&reason);
        case.clone().at(END - 1).denies(&reason);
        case.clone()
            .at(4_499)
            .refuses(Code::FactMissing, 0, "m.size");
        // Proof expiry comes first.
        case.at(END).denies(&format!(
            "hop 0: timestamp {END} outside anchor proof validity window [{START}..{END})"
        ));
    }
    // A stranger's revocation has no authority over the chain, in either admission order.
    let stranger = revocation(9, mandate(0), 1_000, 1_000, 2_000);
    let issuer = revocation(1, mandate(0), 4_000, 4_500, 4_600);
    let reason = format!(
        "hop 0: {} revoked by {}",
        on(&mandate(0)),
        issuer.ast.revocation_id()
    );
    for order in [
        [stranger.clone(), issuer.clone()],
        [issuer, stranger.clone()],
    ] {
        let mut case = missing.clone();
        case.revocations = snapshot(&order);
        assert_eq!(case.revocations.len(), 2);
        case.denies(&reason);
        case.clone()
            .at(4_499)
            .refuses(Code::FactMissing, 0, "m.size");
    }
    let mut case = missing.fact("m.size", size(1), Some("bytes"), "gateway");
    case.revocations = snapshot(&[stranger]);
    case.permits();
}

/// Decides on the unprofiled gate, which has no trusted definition for any profile.
fn legacy_reason(case: &Case, facts: &VerifiedFacts) -> Option<String> {
    let (verdict, receipt) = authorize_with_revocations(
        &case.chain,
        &case.request,
        facts,
        &case.usage,
        &case.revocations,
        case.now,
        Some(PREV),
    );
    let reason = match &verdict {
        Verdict::Permit => None,
        Verdict::Deny { reason } => Some(reason.clone()),
    };
    assert_eq!(receipt.verdict, verdict);
    assert_eq!(receipt.chain_ids.len(), case.chain.len());
    assert_eq!(
        receipt.receipt_hash,
        independent_hash(&receipt, reason.as_deref())
    );
    reason
}

#[test]
fn the_unprofiled_gate_names_the_types_it_expected_and_got() {
    let text = || Scalar::Str("abc".into());
    let unlike = "type mismatch on 'm.size': expected Int, got Str";
    let unordered = "invalid ordered comparison on 'm.size': expected Int, got Str";
    let sum = "LIMIT 9.00 USD sum(a.amount)";
    for (terms, field, good, wrong, detail) in [
        ("WHERE m.size == 1", "m.size", size(1), text(), unlike),
        ("WHERE m.size > 0", "m.size", size(1), text(), unordered),
        (
            "WHERE m.name PREFIX \"a\"",
            "m.name",
            text(),
            size(1),
            "type mismatch on 'm.name': PREFIX requires Str, got Int",
        ),
        (
            "WHERE m.size IN {1, 2}",
            "m.size",
            size(1),
            text(),
            "type mismatch on 'm.size': IN set has no Str elements",
        ),
        (
            sum,
            "a.amount",
            usd("1.00"),
            size(1),
            "type mismatch for sum quota fact 'a.amount': expected Decimal, got Int",
        ),
    ] {
        let mut case = Case::new(&[SEND]);
        case.chain = chain(None, &[&format!("{SEND}\n{terms}")]);
        let quota = (terms == sum).then(|| case.id(0));
        let hop = quota.map_or("hop 0: ".to_string(), |id| format!("hop 0 ({id}): "));
        let with = |value| legacy_reason(&case, &VerifiedFacts::new().with(field, value));
        assert_eq!(with(good), None);
        assert_eq!(with(wrong), Some(format!("{hop}{detail}")));
        let absent = match quota {
            None => format!("{hop}missing required verified fact '{field}'"),
            Some(_) => format!("{hop}missing required fact '{field}' for sum quota"),
        };
        assert_eq!(legacy_reason(&case, &VerifiedFacts::new()), Some(absent));
    }
}

#[test]
fn the_unprofiled_gate_refuses_profiled_grants_before_reading_the_request() {
    let terms = format!("{SEND}\nWHERE m.size <= 64\nLIMIT 3 calls");
    let facts = VerifiedFacts::new().with("m.size", size(1));
    let mut case = Case::new(&[&terms, &terms]);
    let required = Some("profile_context_required".to_string());
    assert_eq!(legacy_reason(&case, &facts), required);
    assert_eq!(legacy_reason(&case, &VerifiedFacts::new()), required);
    let mut malformed = case.clone();
    malformed.request.action = "mail.*".into();
    assert_eq!(legacy_reason(&malformed, &facts), required);

    let expired = case.clone().at(END);
    assert_eq!(
        legacy_reason(&expired, &facts).unwrap(),
        format!("hop 0: timestamp {END} outside anchor proof validity window [{START}..{END})")
    );
    let revoked = revocation(
        1,
        RevocationTarget::Mandate(case.id(0)),
        1_000,
        1_000,
        2_000,
    );
    let reason = format!(
        "hop 0: mandate {} revoked by {}",
        case.id(0),
        revoked.ast.revocation_id()
    );
    case.revocations = snapshot(&[revoked]);
    assert_eq!(legacy_reason(&case, &facts), Some(reason));

    // The same words without the clause keep their ordinary permit.
    case.revocations = RevocationSnapshot::new();
    case.chain = chain(None, &[&terms, &terms]);
    assert_eq!(legacy_reason(&case, &facts), None);
    // A mixed chain fails its structure check, not the context check.
    let (mut root, mut child) = (
        chain(None, &[&terms]),
        chain(Some(&pin(OPS)), &[&terms, &terms]),
    );
    let mut words = child.remove(1).ast.into_builder();
    words.parent = Some(root[0].ast.mandate_id());
    let ast = words.build().unwrap();
    let signed = proof(ast.from().key(), START, END);
    root.push(VerifiedMandate::legacy(ast, signed));
    case.chain = root;
    let reason = legacy_reason(&case, &facts).unwrap();
    assert!(reason.starts_with("hop 0 -> 1: attenuation check failed: profile mismatch: parent pins no profile, child pins 'ops.v1 sha256:"), "{reason}");
}

/// The v2 receipt of the unprofiled gate, after a round trip through its wire form.
fn v2_receipt(case: &Case, facts: &VerifiedFacts) -> ReceiptV2 {
    let receipt = authorize_v2_with_revocations(
        &case.chain,
        &case.request,
        facts,
        &case.usage,
        &case.revocations,
        case.now,
        Some(PREV),
    );
    if case.revocations.is_empty() {
        let (chain, request) = (&case.chain, &case.request);
        let short = authorize_v2(chain, request, facts, &case.usage, case.now, Some(PREV));
        assert_eq!(short, receipt);
    }
    assert_eq!(ReceiptV2::decode(&receipt.encode()).unwrap(), receipt);
    receipt
}

#[test]
fn the_versioned_receipt_gate_refuses_profiled_grants_and_charges_nothing() {
    let terms = format!("{SEND}\nWHERE m.size <= 64\nLIMIT 3 calls\n  AND 9.00 USD sum(a.amount)");
    let facts = VerifiedFacts::new()
        .with("m.size", size(1))
        .with("a.amount", usd("1.00"));
    // The digest of a denial that charges nothing.
    let refused = |case: &Case, facts: &VerifiedFacts, code: RefusalCode| {
        let receipt = v2_receipt(case, facts);
        assert_eq!(receipt.verdict(), VerdictV2::Deny(code));
        assert!(receipt.charges().is_empty());
        assert_eq!(receipt.prev_receipt_hash(), Some(PREV));
        let EvidenceState::Evaluated(digest) = receipt.evidence() else {
            panic!("the gate evaluated this request");
        };
        digest
    };
    let context = RefusalCode::ProfileContextRequired;
    // Digests of the same denials at 896b7b2, where their code was `InvalidMandate`.
    let recorded = [
        "027c158cc6b56a4d5c5d6a1cb8b90223601caca9ef6371e73ea57516d1cbd20b",
        "50848042c760528602c9dbbebead59bfd851bbd1a39bf0edb0c099e976ede5f2",
        "abb489138dfb2d2724e2c10e15b82f98223be454445c930f025e3ddc94efd9b9",
    ];
    for (hops, recorded) in (1..).zip(recorded) {
        let terms = vec![terms.as_str(); hops];
        let case = Case::new(&terms);
        let digest = refused(&case, &facts, context);
        assert_eq!(digest.to_string(), format!("sha256:{recorded}"));
        // Nothing after the runtime and revocation checks was read.
        assert_eq!(refused(&case, &VerifiedFacts::new(), context), digest);
        let mut other = case.clone();
        other.request = request(hops + 1, "mail.*", "bad.kind", "line\nbreak");
        other.usage.set_calls(case.id(0), 3);
        assert_eq!(refused(&other, &facts, context), digest);
        assert_ne!(refused(&case.clone().at(NOW + 1), &facts, context), digest);

        // Runtime and revocation refusals keep their precedence.
        refused(&case.clone().at(END), &facts, RefusalCode::InvalidProof);
        let mut stranger = case.clone();
        stranger.request.actor_key = key(9);
        refused(&stranger, &facts, RefusalCode::ActorMismatch);
        for (target, code) in [
            (
                RevocationTarget::Mandate(case.id(0)),
                RefusalCode::RevokedMandate,
            ),
            (RevocationTarget::Key(key(1)), RefusalCode::RevokedKey),
        ] {
            let mut revoked = case.clone();
            revoked.revocations = snapshot(&[revocation(1, target, 1_000, 1_000, 2_000)]);
            refused(&revoked, &facts, code);
        }

        // The same words without the clause keep their permit and their charges.
        let mut legacy = case.clone();
        legacy.chain = chain(None, &terms);
        let receipt = v2_receipt(&legacy, &facts);
        assert_eq!(receipt.verdict(), VerdictV2::Permit);
        assert_eq!(receipt.charges().len(), hops);

        // A profiled child of an unprofiled parent fails its structure check instead.
        if hops > 1 {
            let mut words = case.chain[1].ast.clone().into_builder();
            words.parent = Some(legacy.id(0));
            let ast = words.build().unwrap();
            let signed = proof(ast.from().key(), START, END);
            legacy.chain.truncate(1);
            legacy.chain.push(VerifiedMandate::legacy(ast, signed));
            legacy.request.actor_key = key(3);
            refused(&legacy, &facts, RefusalCode::Attenuation);
        }
    }
}

#[test]
fn every_chain_shape_with_a_profiled_hop_is_refused_by_every_unprofiled_gate() {
    let terms = format!("{SEND}\nLIMIT 3 calls\n  AND 9.00 USD sum(a.amount)");
    let facts = VerifiedFacts::new().with("a.amount", usd("1.00"));
    let pin = pin(OPS);
    let (none, some) = ("no profile", format!("'{pin}'"));
    let broken = |hop: usize, parent: &str, child: &str| {
        let reason = format!("hop {hop} -> {}: attenuation check failed: profile mismatch: parent pins {parent}, child pins {child}", hop + 1);
        Some((reason, RefusalCode::Attenuation))
    };
    let context = Some((
        "profile_context_required".to_string(),
        RefusalCode::ProfileContextRequired,
    ));
    let mut case = Case::new(&[terms.as_str(); 3]);
    for (pinned, refusal) in [
        ([false, false, false], None),
        ([true, true, true], context),
        ([true, false, false], broken(0, &some, none)),
        ([false, true, false], broken(0, none, &some)),
        ([false, false, true], broken(1, none, &some)),
    ] {
        case.chain = pinned_chain(&pinned.map(|on| (on.then_some(&pin), terms.as_str())));
        case.usage = QuotaSnapshot::new();
        case.usage.set_calls(case.id(0), 1);
        let before = case.usage.clone();
        let reason = legacy_reason(&case, &facts);
        let (chain, request) = (&case.chain, &case.request);
        let (verdict, _) = authorize(chain, request, &facts, &case.usage, case.now, None);
        let receipt = v2_receipt(&case, &facts);
        let expected = refusal.map_or(Verdict::Permit, |(text, code)| {
            assert_eq!(receipt.verdict(), VerdictV2::Deny(code), "{pinned:?}");
            assert!(receipt.charges().is_empty(), "{pinned:?}");
            Verdict::Deny { reason: text }
        });
        if expected == Verdict::Permit {
            assert_eq!(receipt.verdict(), VerdictV2::Permit);
            assert_eq!(receipt.charges().len(), 3);
        }
        assert_eq!(verdict, expected, "{pinned:?}");
        assert_eq!(
            reason.map_or(Verdict::Permit, |reason| Verdict::Deny { reason }),
            expected
        );
        assert_eq!(case.usage, before);
    }
}

#[test]
fn verified_evidence_on_a_profiled_grant_does_not_supply_profile_context() {
    let mut case = Case::new(&[SEND]);
    let grant = case.chain.remove(0);
    let (words, proof) = (render_canonical(&grant.ast), grant.proof.clone());
    let view = CheckedMandateEnvelopeView::new(&words, EnvelopeProofView::from_proof(&proof), "aa")
        .unwrap();
    let verified = VerifiedProperties {
        user_presence: Some(grant.ast.from().clone()),
        ..VerifiedProperties::default()
    };
    let token =
        seal_mandate_evidence(&view, grant, verified, AuthenticatedClaims::default()).unwrap();
    let grant = attach_mandate(&view, token).unwrap();
    assert_eq!(
        grant.satisfies(EvidenceRequirement::UserPresence),
        Ok(EvidenceDecision::Satisfied)
    );
    case.chain.push(grant);

    let facts = VerifiedFacts::new();
    let required = "profile_context_required".to_string();
    assert_eq!(legacy_reason(&case, &facts), Some(required.clone()));
    let (verdict, _) = authorize(&case.chain, &case.request, &facts, &case.usage, NOW, None);
    assert_eq!(verdict, Verdict::Deny { reason: required });
    let receipt = v2_receipt(&case, &facts);
    assert_eq!(
        receipt.verdict(),
        VerdictV2::Deny(RefusalCode::ProfileContextRequired)
    );
    assert!(receipt.charges().is_empty());
    // With the pinned definition the same grant decides as it does without evidence.
    case.permits();
}

#[test]
fn the_same_restrictions_decide_alike_with_and_without_a_profile_and_count_separately() {
    let terms = format!("{SEND}\nWHERE m.size <= 64\nLIMIT 3 calls\n  AND 9.00 USD sum(a.amount)");
    let profiled = Case::new(&[&terms])
        .fact("m.size", size(1), Some("bytes"), "gateway")
        .fact("a.amount", usd("1.00"), Some("USD"), "billing");
    let mut legacy = profiled.clone();
    legacy.chain = chain(None, &[&terms]);
    let facts = VerifiedFacts::new()
        .with("m.size", size(1))
        .with("a.amount", usd("1.00"));
    let (old, new) = (legacy.id(0), profiled.id(0));
    assert_ne!(old, new);
    let spent = Decimal::parse("9.00").unwrap();
    let both = |usage: QuotaSnapshot| {
        let (mut legacy, mut profiled) = (legacy.clone(), profiled.clone());
        legacy.usage = usage.clone();
        profiled.usage = usage;
        (legacy, profiled)
    };
    let mut calls = QuotaSnapshot::new();
    let (l, p) = both(calls.clone());
    assert_eq!(legacy_reason(&l, &facts), None);
    p.permits();
    calls.set_calls(old, 3);
    let (l, p) = both(calls);
    assert_eq!(
        legacy_reason(&l, &facts),
        Some(format!("hop 0 ({old}): call quota exhausted (3/3)"))
    );
    p.permits();
    let mut calls = QuotaSnapshot::new();
    calls.set_calls(new, 3);
    let (l, p) = both(calls);
    assert_eq!(legacy_reason(&l, &facts), None);
    p.refuses(Code::CallsExhausted, 0, None);

    let mut sums = QuotaSnapshot::new();
    sums.set_sum(old, "USD", "a.amount", spent);
    let (l, p) = both(sums);
    assert_eq!(
        legacy_reason(&l, &facts),
        Some(format!(
            "hop 0 ({old}): sum quota exceeded for 'a.amount' (10.0 USD > 9.0 USD)"
        ))
    );
    p.permits();
    let mut sums = QuotaSnapshot::new();
    sums.set_sum(new, "USD", "a.amount", spent);
    let (l, p) = both(sums);
    assert_eq!(legacy_reason(&l, &facts), None);
    p.refuses(Code::SumExceeded, 0, "a.amount");
}

#[test]
fn profiled_decisions_use_the_earliest_admitted_revocation_from_insert_and_merge() {
    let case = Case::new(&[SEND, SEND]);
    for target in [
        RevocationTarget::Mandate(case.id(0)),
        RevocationTarget::Key(key(2)),
    ] {
        let effective = 3_000;
        let proofs = |from, until| revocation(1, target.clone(), effective, from, until);
        // (first, second, cutoff, index of the retained record when `first` is admitted first)
        for (first, second, cutoff, retained) in [
            (proofs(3_000, 8_000), proofs(4_000, 8_000), 3_000, 0),
            (proofs(4_000, 8_000), proofs(3_000, 8_000), 3_000, 1),
            (proofs(2_000, 8_000), proofs(1_000, 8_000), 3_000, 0),
            (proofs(1_000, 8_000), proofs(2_000, 8_000), 3_000, 0),
            (proofs(4_000, 7_000), proofs(4_000, 8_000), 4_000, 0),
            (proofs(4_000, 8_000), proofs(4_000, 7_000), 4_000, 0),
            (proofs(4_000, 8_000), proofs(4_000, 8_000), 4_000, 0),
        ] {
            let id = first.ast.revocation_id();
            assert_eq!(id, second.ast.revocation_id());
            let mut merged = snapshot(std::slice::from_ref(&first));
            merged.extend_from(&snapshot(std::slice::from_ref(&second)));
            let expected = [first.clone(), second.clone()][retained].clone();
            for revocations in [snapshot(&[first.clone(), second.clone()]), merged] {
                let kept: Vec<_> = revocations.iter().collect();
                assert_eq!(kept, [(&id, &expected)]);
                assert_eq!(
                    kept[0].1.has_evidence_attachment(),
                    expected.has_evidence_attachment()
                );
                let mut case = case.clone();
                case.revocations = revocations;
                case.clone().at(cutoff - 1).permits();
                let subject = match &target {
                    RevocationTarget::Mandate(id) => format!("mandate {id}"),
                    RevocationTarget::Key(key) => format!("key {key}"),
                };
                for now in [cutoff, 8_500] {
                    case.clone()
                        .at(now)
                        .denies(&format!("hop 0: {subject} revoked by {id}"));
                }
            }
        }
    }
    // An envelope that fails admission never reaches a snapshot.
    let mut forged = revocation(1, RevocationTarget::Key(key(1)), 1_000, 1_000, 2_000);
    forged.proof.signer_key = key(5);
    let mismatch = RevocationProofError::SignerMismatch {
        proof_key: key(5),
        by_key: key(1),
    };
    assert_eq!(RevocationSnapshot::new().insert(forged), Err(mismatch));
}

#[test]
fn every_kind_keeps_its_own_scope_in_grants_and_requests() {
    let body = OPS
        .replace(
            "\"resource_kinds\": [\"mailbox\"]",
            "\"resource_kinds\": [\"memo\", \"note\"]",
        )
        .replace("[\"object\"]", "[\"memo\"]")
        .replace(
            "\"mailbox\": { \"meaning\": \"One mailbox\", \"id_scope\": \"org/*\" }",
            "\"memo\": { \"meaning\": \"One memo\", \"id_scope\": \"objects/team/*\" }",
        )
        .replace(
            "\"object\": { \"meaning\": \"One stored object\", \"id_scope\": \"org/*\" }",
            "\"note\": { \"meaning\": \"One note\", \"id_scope\": \"objects/public/*\" }",
        );
    let registry = ProfileRegistry::build(&[(pin(&body), body.as_bytes())]).unwrap();
    for (kind, own, other) in [("memo", "team", "public"), ("note", "public", "team")] {
        let terms = |id: &str| format!("ALLOW mail.send\nON {kind} \"objects/{id}\"");
        for tail in ["a", "*"] {
            let crossed = terms(&format!("{other}/{tail}"));
            let chain = chain(Some(&pin(&body)), &[&crossed]);
            let error = resolve_profiled_chain(&chain, &registry).unwrap_err();
            assert_eq!(error.code(), "profile_selector_out_of_scope");
            assert!(error.to_string().starts_with("hop 0: "), "{error}");
        }
        let case = Case::with_definition(&body, &[&terms(&format!("{own}/a"))]);
        let ask = |id: String| Case {
            request: request(2, "mail.send", kind, &id),
            ..case.clone()
        };
        ask(format!("objects/{own}/a")).permits();
        ask(format!("objects/{other}/a")).refuses(Code::ResourceOutOfScope, None, None);
        // In scope, but outside the exact selector: the signed ON clause decides.
        ask(format!("objects/{own}/b")).refuses(Code::ResourceNotMatched, 0, None);
    }
}

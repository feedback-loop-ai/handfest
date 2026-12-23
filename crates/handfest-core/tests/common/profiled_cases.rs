//! Shared inputs for profiled decisions: one definition, one permitted control and the defects that
//! differ from it in one respect (HF-202).

use handfest_core::ast::{Decimal, HandfestAst, KeyId, MandateId, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    authorize_profiled, authorize_profiled_v2, refuse_before_observations, ActionRequest,
    ProfiledDecisionV2, ProfiledInputs, QuotaSnapshot, RevocationSnapshot, VerifiedAnchorProof,
    VerifiedMandate,
};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef,
    ProfileRefusal, ProfileRefusalCode as Code, ProfileRegistry, ResolvedProfiledChain, Supplied,
};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::{ActorKind, AssuranceLevel, Verdict};

pub(crate) const OPS: &str = r#"{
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
    "a.amount": { "meaning": "Charged amount", "type": "decimal", "unit": "USD", "producers": ["bank", "billing"] },
    "context.time": { "meaning": "Trusted gate time", "type": "timestamp", "unit": null, "producers": ["handfest.clock"] },
    "m.name": { "meaning": "Recipient name", "type": "str", "unit": null, "producers": ["gateway"] },
    "m.size": { "meaning": "Encoded size", "type": "int", "unit": "bytes", "producers": ["gateway", "meter", "probe"], "max_age_seconds": 300 }
  }
}
"#;

/// Every proof window is `[START, END)`.
pub(crate) const START: i64 = 1_000;
pub(crate) const END: i64 = 9_000;
pub(crate) const NOW: i64 = 5_000;
pub(crate) const PREV: MandateId = MandateId([7; 32]);

/// The root reads `m.name` and `m.size`; its child adds the quotas and narrows action and resource.
pub(crate) const ROOT: &str =
    "ALLOW mail.*\nON mailbox \"org/*\"\nWHERE m.name PREFIX \"ab\"\n  AND m.size <= 64";
pub(crate) const CHILD: &str = "ALLOW mail.send\nON mailbox \"org/a\"\nWHERE m.name PREFIX \"ab\"\n  AND m.size <= 64\nLIMIT 3 calls\n  AND 9.0 USD sum(a.amount)";

pub(crate) fn key(actor: usize) -> KeyId {
    KeyId::new("ed25519", actor.to_string().repeat(64)).unwrap()
}

pub(crate) fn proof(signer: &KeyId, from: i64, until: i64) -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "local-ed25519".into(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: signer.clone(),
        actor_kind: ActorKind::Org,
        valid_from: from,
        valid_until: until,
    }
}

pub(crate) fn pin(body: &str) -> ProfileRef {
    ProfileRef::new("ops.v1", ProfileDigest::sha256(body.as_bytes())).unwrap()
}

pub(crate) fn edit(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "one occurrence of {from}");
    text.replacen(from, to, 1)
}

/// Links terms root first; actor `n` signs hop `n - 1` and actor `n + 1` receives it.
pub(crate) fn chain(profile: Option<&ProfileRef>, terms: &[&str]) -> Vec<VerifiedMandate> {
    let mut parent: Option<MandateId> = None;
    let mut out = Vec::new();
    for (i, terms) in terms.iter().enumerate() {
        let profile = profile.map_or(String::new(), |profile| format!("PROFILE {profile}\n"));
        let link = parent.map_or(String::new(), |id| format!("PARENT {id}\n"));
        let text = format!(
            "HANDFEST v1\n{profile}{link}FROM org \"A\" (key: {})\nTO org \"A\" (key: {})\nDELEGATION max {} hops\n{terms}\n",
            key(i + 1), key(i + 2), 5 - i
        );
        let ast: HandfestAst = parse_mandate(&text).unwrap_or_else(|err| panic!("{err}\n{text}"));
        parent = Some(ast.mandate_id());
        let proof = proof(ast.from().key(), START, END);
        out.push(VerifiedMandate::legacy(ast, proof));
    }
    out
}

pub(crate) fn size(value: i64) -> Scalar {
    Scalar::Int(value)
}

pub(crate) fn usd(value: &str) -> Scalar {
    Scalar::Decimal(Decimal::parse(value).unwrap())
}

/// Everything one decision reads, as a host would record it.
#[derive(Clone)]
pub(crate) struct Case {
    pub(crate) body: String,
    pub(crate) chain: Vec<VerifiedMandate>,
    pub(crate) request: ActionRequest,
    /// Items in supply order. A duplicate is supplied even though the insertion reports it.
    pub(crate) items: Vec<(&'static str, Supplied)>,
    pub(crate) usage: QuotaSnapshot,
    pub(crate) revocations: RevocationSnapshot,
    pub(crate) prev: Option<MandateId>,
    pub(crate) blinding: [u8; 32],
    pub(crate) now: i64,
}

impl Case {
    /// A request on `terms` without any item yet.
    pub(crate) fn bare(body: &str, terms: &[&str]) -> Self {
        Self {
            body: body.into(),
            chain: chain(Some(&pin(body)), terms),
            request: ActionRequest {
                actor_key: key(terms.len() + 1),
                action: "mail.send".into(),
                resource_kind: "mailbox".into(),
                resource_id: "org/a".into(),
            },
            items: Vec::new(),
            usage: QuotaSnapshot::new(),
            revocations: RevocationSnapshot::new(),
            prev: Some(PREV),
            blinding: [0xB1; 32],
            now: NOW,
        }
    }

    /// The permitted control. Every defect below differs from it in one respect.
    pub(crate) fn control() -> Self {
        Self::bare(OPS, &[ROOT, CHILD])
            .seen("m.size", size(32), "gateway")
            .seen("m.name", Scalar::Str("abc".into()), "gateway")
            .seen("a.amount", usd("1.50"), "billing")
    }

    /// A sound observation of `value` for this request: declared unit, current, own definition.
    pub(crate) fn observation(
        &self,
        field: &str,
        value: Scalar,
        producer: &str,
    ) -> ProfileObservation {
        let unit = match field {
            "a.amount" => Some("USD"),
            "m.size" => Some("bytes"),
            _ => None,
        };
        ProfileObservation {
            value,
            unit: unit.map(str::to_string),
            producer: producer.into(),
            resource_kind: self.request.resource_kind.clone(),
            resource_id: self.request.resource_id.clone(),
            observed_at: self.now - 10,
            max_age_seconds: 600,
            profile: pin(&self.body).digest(),
        }
    }

    pub(crate) fn seen(self, field: &'static str, value: Scalar, producer: &str) -> Self {
        let item = Supplied::Observed(self.observation(field, value, producer));
        self.with(field, item)
    }

    pub(crate) fn with(mut self, field: &'static str, item: Supplied) -> Self {
        self.items.push((field, item));
        self
    }

    pub(crate) fn without(mut self, field: &str) -> Self {
        self.items.retain(|(name, _)| *name != field);
        self
    }

    /// Changes the one observation of `field`.
    pub(crate) fn alter(mut self, field: &str, change: impl Fn(&mut ProfileObservation)) -> Self {
        let mut changed = 0;
        for (name, item) in &mut self.items {
            if let (true, Supplied::Observed(seen)) = (*name == field, item) {
                change(seen);
                changed += 1;
            }
        }
        assert_eq!(changed, 1, "one observation of {field}");
        self
    }

    /// Requests something else, with every observation made for the new resource.
    pub(crate) fn asking(mut self, action: &str, kind: &str, id: &str) -> Self {
        self.request.action = action.into();
        self.request.resource_kind = kind.into();
        self.request.resource_id = id.into();
        for (_, item) in &mut self.items {
            if let Supplied::Observed(seen) = item {
                seen.resource_kind = kind.into();
                seen.resource_id = id.into();
            }
        }
        self
    }

    /// The case in every order of its items.
    pub(crate) fn orders(&self) -> Vec<Self> {
        if self.items.len() < 2 {
            return vec![self.clone()];
        }
        let mut out = Vec::new();
        for at in 0..self.items.len() {
            let mut rest = self.clone();
            let first = rest.items.remove(at);
            for mut order in rest.orders() {
                order.items.insert(0, first.clone());
                out.push(order);
            }
        }
        out
    }

    pub(crate) fn id(&self, hop: usize) -> MandateId {
        self.chain[hop].ast.mandate_id()
    }

    pub(crate) fn facts(&self) -> ProfileFacts {
        let mut facts = ProfileFacts::new();
        for (field, item) in &self.items {
            // A host that ignores the duplicate error must still be refused.
            let _ = match item {
                Supplied::Observed(seen) => facts.insert_verified(*field, seen.clone()),
                Supplied::Unverified => facts.insert_unverified(*field),
                Supplied::Unknown => facts.insert_unknown(*field),
            };
        }
        facts
    }

    pub(crate) fn resolved<T>(&self, use_it: impl FnOnce(&ResolvedProfiledChain<'_>) -> T) -> T {
        let registry = ProfileRegistry::build(&[(pin(&self.body), self.body.as_bytes())]).unwrap();
        use_it(&resolve_profiled_chain(&self.chain, &registry).unwrap())
    }

    /// The version 1 decision: its verdict and typed refusal.
    pub(crate) fn decide_v1(&self) -> (Verdict, Option<ProfileRefusal>) {
        let decision = self.resolved(|resolved| {
            authorize_profiled(
                resolved,
                &self.request,
                &self.facts(),
                &self.usage,
                &self.revocations,
                self.now,
                self.prev,
            )
        });
        assert!(decision.receipt.verify_hash());
        (decision.receipt.verdict, decision.refusal)
    }

    fn with_inputs<T>(
        &self,
        decide: impl FnOnce(&ResolvedProfiledChain<'_>, &ProfiledInputs<'_>) -> T,
    ) -> T {
        let facts = self.facts();
        let inputs = ProfiledInputs {
            request: &self.request,
            facts: &facts,
            usage: &self.usage,
            revocations: &self.revocations,
            prev_receipt_hash: self.prev,
            blinding: EvidenceBlinding::new(self.blinding),
            now: self.now,
        };
        self.resolved(|resolved| decide(resolved, &inputs))
    }

    pub(crate) fn decide_v2(&self) -> ProfiledDecisionV2 {
        self.with_inputs(authorize_profiled_v2)
    }

    /// The refusal that needs no observation, if there is one.
    pub(crate) fn refuse_early(&self) -> Option<ProfiledDecisionV2> {
        self.with_inputs(refuse_before_observations)
    }
}

/// One expected refusal: reason, version 2 byte and position.
pub(crate) struct Defect {
    pub(crate) name: &'static str,
    pub(crate) code: Code,
    pub(crate) byte: u8,
    pub(crate) hop: Option<usize>,
    pub(crate) field: Option<&'static str>,
    pub(crate) case: Case,
}

impl Defect {
    pub(crate) fn expected(&self) -> (Verdict, Option<ProfileRefusal>) {
        refused(self.code, self.hop, self.field)
    }
}

pub(crate) fn refused(
    code: Code,
    hop: Option<usize>,
    field: Option<&str>,
) -> (Verdict, Option<ProfileRefusal>) {
    let reason = code.as_str().to_string();
    let field = field.map(str::to_string);
    let refusal = ProfileRefusal { code, hop, field };
    (Verdict::Deny { reason }, Some(refusal))
}

type Row = (&'static str, Code, u8, Case);

fn placed(rows: Vec<Row>, hop: Option<usize>, field: Option<&'static str>) -> Vec<Defect> {
    rows.into_iter()
        .map(|(name, code, byte, case)| Defect {
            name,
            code,
            byte,
            hop,
            field,
            case,
        })
        .collect()
}

/// Rows of the failure table that concern the request's vocabulary.
pub(crate) fn vocabulary_defects() -> Vec<Defect> {
    let ask = |action, kind, id| Case::control().asking(action, kind, id);
    let action = ask("mail.purge", "mailbox", "org/a");
    let kind = ask("mail.send", "printer", "org/a");
    let pairing = ask("mail.send", "object", "org/a");
    let scope = ask("mail.send", "mailbox", "other/a");
    let rows = vec![
        ("undeclared action", Code::UndeclaredAction, 31, action),
        ("undeclared kind", Code::UndeclaredResourceKind, 32, kind),
        (
            "wrong pairing",
            Code::IncompatibleActionResource,
            33,
            pairing,
        ),
        ("out of scope", Code::ResourceOutOfScope, 34, scope),
    ];
    placed(rows, None, None)
}

/// Rows of the failure table that concern one required field, in refusal order.
pub(crate) fn fact_defects() -> Vec<Defect> {
    let bare = || Case::control().without("m.size");
    let sized = |value, producer| Case::control().seen("m.size", size(value), producer);
    let changed = |change: fn(&mut ProfileObservation)| Case::control().alter("m.size", change);
    let source = changed(|seen| seen.producer = "Gateway".into());
    let profile = changed(|seen| seen.profile = ProfileDigest::sha256(b"other"));
    let kind = changed(|seen| seen.resource_kind = "object".into());
    let id = changed(|seen| seen.resource_id = "org/A".into());
    let early = vec![
        ("absent", Code::FactMissing, 35, bare()),
        (
            "duplicate",
            Code::DuplicateObservation,
            36,
            sized(32, "gateway"),
        ),
        (
            "unverified",
            Code::FactUnverified,
            37,
            bare().with("m.size", Supplied::Unverified),
        ),
        (
            "unknown",
            Code::FactUnknown,
            38,
            bare().with("m.size", Supplied::Unknown),
        ),
        ("unknown source", Code::FactProducer, 39, source),
        ("other definition", Code::FactProfile, 40, profile),
        ("other resource kind", Code::FactResource, 41, kind),
        ("other resource ID", Code::FactResource, 41, id),
    ];
    let late = vec![
        (
            "wrong type",
            Code::FactType,
            43,
            changed(|seen| seen.value = usd("32.0")),
        ),
        (
            "wrong unit",
            Code::FactUnit,
            44,
            changed(|seen| seen.unit = None),
        ),
        (
            "future",
            Code::FactFuture,
            45,
            changed(|seen| seen.observed_at = NOW + 1),
        ),
        (
            "stale",
            Code::FactStale,
            46,
            changed(|seen| seen.observed_at = NOW - 300),
        ),
        ("conflict", Code::FactConflict, 47, sized(33, "meter")),
    ];
    let invalid = Case::control().alter("m.name", |seen| seen.value = Scalar::Str("abc\n".into()));
    let value = vec![("invalid value", Code::FactValue, 42, invalid)];
    let mut out = placed(early, Some(0), Some("m.size"));
    out.extend(placed(value, Some(0), Some("m.name")));
    out.extend(placed(late, Some(0), Some("m.size")));
    out
}

/// Signed-term refusals a built mandate can reach. `m.size` fails at the root, all others at the
/// child, whose checks are the two predicates, the calls and the sum.
pub(crate) fn signed_defects() -> Vec<Defect> {
    let control = Case::control;
    let calls = |used| {
        let mut case = control();
        let id = case.id(1);
        case.usage.set_calls(id, used);
        case
    };
    let sum = |delta: &str, used: Decimal| {
        let bare = control().without("a.amount");
        let mut case = bare.seen("a.amount", usd(delta), "billing");
        let id = case.id(1);
        case.usage.set_sum(id, "USD", "a.amount", used);
        case
    };
    let dec = |text: &str| Decimal::parse(text).unwrap();
    let largest = Decimal::new(i128::MAX, 3).unwrap();
    let archive = control().asking("mail.archive", "mailbox", "org/a");
    let other = control().asking("mail.send", "mailbox", "org/b");
    let narrowed = vec![
        ("action not allowed", Code::ActionNotAllowed, 14, archive),
        ("resource not matched", Code::ResourceNotMatched, 15, other),
    ];
    let large = control().alter("m.size", |seen| seen.value = size(65));
    let failed = vec![("predicate failed", Code::PredicateFailed, 19, large)];
    let counted = vec![
        ("calls overflow", Code::CallsOverflow, 20, calls(u64::MAX)),
        ("calls exhausted", Code::CallsExhausted, 21, calls(3)),
    ];
    let (delta, usage) = (sum("-0.01", Decimal::ZERO), sum("1.50", dec("-0.01")));
    let (overflow, exceeded) = (sum("1.50", largest), sum("1.50", dec("7.51")));
    let summed = vec![
        ("negative delta", Code::SumNegativeDelta, 25, delta),
        ("negative usage", Code::SumNegativeUsage, 26, usage),
        ("sum overflow", Code::SumOverflow, 27, overflow),
        ("sum exceeded", Code::SumExceeded, 28, exceeded),
    ];
    let mut out = placed(narrowed, Some(1), None);
    out.extend(placed(failed, Some(0), Some("m.size")));
    out.extend(placed(counted, Some(1), None));
    out.extend(placed(summed, Some(1), Some("a.amount")));
    out
}

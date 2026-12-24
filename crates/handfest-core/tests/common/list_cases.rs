//! Shared inputs for list calls: one definition, one permitted control over synthetic messages and
//! the ways to differ from it (HF-204).

use std::collections::BTreeMap;

use handfest_core::ast::{Decimal, KeyId, MandateId, Scalar};
use handfest_core::gate::{
    authorize_list, authorize_resource, refuse_list_source, screen_list, ActionRequest, Candidate,
    CursorKey, LeftOut, ListClear, ListDescription, ListField, ListPage, ListQuestion, ListRuling,
    ListScope, ListScreen, ListSourceFault, ListTerms, Preparation, QuotaSnapshot, RefusedList,
    ResourceQuestion, ResourceRuling, ResourceState, RevocationSnapshot, RowCause, RowValues,
    VerifiedMandate,
};
use handfest_core::profile::{
    ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef, ProfileRegistry, Supplied,
};
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::trust::{TenantId, TrustPolicy};

use super::cases::{self, key, NOW, PREV};

pub(crate) const LIST: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "box.v1",
  "actions": {
    "mail.body.read": { "meaning": "Read one body", "resource_kinds": ["message"] },
    "mail.code.read": { "meaning": "Read one code", "resource_kinds": ["message"] },
    "mail.date.read": { "meaning": "Read one date", "resource_kinds": ["message"] },
    "mail.search": { "meaning": "List one folder", "resource_kinds": ["folder"] }
  },
  "resources": {
    "folder": { "meaning": "One folder", "id_scope": "box/*" },
    "message": { "meaning": "One message", "id_scope": "box/*" }
  },
  "facts": {
    "message.cost": { "meaning": "Price", "type": "decimal", "unit": "USD", "producers": ["store"] },
    "message.count": { "meaning": "One for each message", "type": "decimal", "unit": "rows", "producers": ["index", "store"], "max_age_seconds": 300 },
    "message.label": { "meaning": "Label", "type": "str", "unit": null, "producers": ["index", "store"] },
    "message.tax": { "meaning": "Tax", "type": "decimal", "unit": "USD", "producers": ["store"] },
    "context.time": { "meaning": "Trusted gate time", "type": "timestamp", "unit": null, "producers": ["handfest.clock"] }
  }
}
"#;

pub(crate) const SEARCH: &str = "mail.search";
pub(crate) const CODE: &str = "mail.code.read";
pub(crate) const BODY: &str = "mail.body.read";
pub(crate) const DATE: &str = "mail.date.read";

/// Everything a message can be asked for, and every row and the folder.
pub(crate) const ALL: &str = "ALLOW mail.*\nON folder \"box/*\", message \"box/*\"";
pub(crate) const SIGNIN: &str = "message.label == \"signin\"";

pub(crate) fn dec(text: &str) -> Scalar {
    Scalar::Decimal(Decimal::parse(text).unwrap())
}

pub(crate) fn text(value: &str) -> Scalar {
    Scalar::Str(value.into())
}

pub(crate) fn pin() -> ProfileRef {
    ProfileRef::new("box.v1", ProfileDigest::sha256(LIST.as_bytes())).unwrap()
}

pub(crate) fn registry() -> ProfileRegistry {
    ProfileRegistry::build(&[(pin(), LIST.as_bytes())]).unwrap()
}

pub(crate) fn chain(terms: &[&str]) -> Vec<VerifiedMandate> {
    cases::chain(Some(&pin()), terms)
}

/// A sound observation of the message `id`, read ten seconds before the decision.
pub(crate) fn seen(id: &str, field: &str, value: Scalar) -> ProfileObservation {
    let unit = match field {
        "message.cost" | "message.tax" => Some("USD"),
        "message.count" => Some("rows"),
        _ => None,
    };
    ProfileObservation {
        value,
        unit: unit.map(str::to_string),
        producer: "store".into(),
        resource_kind: "message".into(),
        resource_id: id.into(),
        observed_at: NOW - 10,
        max_age_seconds: 600,
        profile: pin().digest(),
    }
}

type Answer = Vec<(&'static str, Supplied)>;

/// One message with the server's answer for each action.
#[derive(Clone)]
pub(crate) struct Mail {
    pub(crate) id: String,
    pub(crate) values: BTreeMap<&'static str, String>,
    pub(crate) answers: BTreeMap<&'static str, Answer>,
}

impl Mail {
    /// A `signin` message that answers alike for every action.
    pub(crate) fn new(name: &str, date: &str) -> Self {
        let id = format!("box/in/{name}");
        let answer: Answer = [
            ("message.label", text("signin")),
            ("message.count", dec("1.0")),
            ("message.cost", dec("1.5")),
            ("message.tax", dec("0.25")),
        ]
        .into_iter()
        .map(|(field, value)| (field, Supplied::Observed(seen(&id, field, value))))
        .collect();
        let values = [
            ("code", format!("code-{name}")),
            ("body", format!("body of {name}")),
            ("date", date.to_string()),
        ];
        Self {
            values: values.into(),
            answers: [SEARCH, CODE, BODY, DATE]
                .map(|action| (action, answer.clone()))
                .into(),
            id,
        }
    }

    /// Replaces what is said about `field` for `action`.
    pub(crate) fn says(
        mut self,
        action: &'static str,
        field: &'static str,
        items: Vec<Supplied>,
    ) -> Self {
        let answer = self.answers.get_mut(action).unwrap();
        answer.retain(|(name, _)| *name != field);
        answer.extend(items.into_iter().map(|item| (field, item)));
        self
    }

    pub(crate) fn with(self, action: &'static str, field: &'static str, value: Scalar) -> Self {
        let item = Supplied::Observed(seen(&self.id, field, value));
        self.says(action, field, vec![item])
    }

    /// The same value of `field` for every action.
    pub(crate) fn all(mut self, field: &'static str, value: &Scalar) -> Self {
        for action in [SEARCH, CODE, BODY, DATE] {
            self = self.with(action, field, value.clone());
        }
        self
    }

    /// One observation of `field` for `action` that differs from a sound one of `value` in `change`.
    pub(crate) fn odd(
        self,
        action: &'static str,
        field: &'static str,
        value: Scalar,
        change: impl FnOnce(&mut ProfileObservation),
    ) -> Self {
        let mut found = seen(&self.id, field, value);
        change(&mut found);
        self.says(action, field, vec![Supplied::Observed(found)])
    }

    pub(crate) fn facts(&self, action: &str) -> ProfileFacts {
        let mut facts = ProfileFacts::new();
        for (field, item) in &self.answers[action] {
            // A host that ignores the duplicate error must still be judged.
            let _ = match item {
                Supplied::Observed(seen) => facts.insert_verified(*field, seen.clone()),
                Supplied::Unverified => facts.insert_unverified(*field),
                Supplied::Unknown => facts.insert_unknown(*field),
            };
        }
        facts
    }

    /// What the gate hands to core for this message.
    pub(crate) fn candidate(&self, scope: &ListScope) -> Candidate {
        let known = |name: &String| Some((name.clone(), self.values.get(name.as_str())?.clone()));
        let mut fields: BTreeMap<String, String> = scope.fields.iter().filter_map(known).collect();
        let matched = scope.term.as_deref().is_none_or(|term| {
            let mut searched = fields.iter().filter(|(name, _)| *name != "date");
            searched.any(|(_, value)| value.contains(term))
        });
        let order = self.values["date"].clone();
        fields.insert("date".into(), order.clone());
        let sets = self.answers.keys();
        Candidate {
            row_id: self.id.clone(),
            facts: sets
                .map(|action| ((*action).to_string(), self.facts(action)))
                .collect(),
            prepared: Preparation::Read(RowValues {
                fields,
                order,
                matched,
            }),
        }
    }
}

pub(crate) fn terms() -> ListTerms {
    let field = |name: &str, action: &str, searchable| ListField {
        name: name.into(),
        action: action.into(),
        searchable,
    };
    ListTerms {
        list_action: SEARCH.into(),
        collection_kind: "folder".into(),
        row_kind: "message".into(),
        fields: vec![
            field("code", CODE, true),
            field("body", BODY, true),
            field("date", DATE, false),
        ],
        order_field: "date".into(),
        count_field: Some("message.count".into()),
    }
}

/// A single-tenant policy of `owner` over folders and over messages whose IDs match `rows`.
pub(crate) fn policy_text(owner: usize, rows: &str) -> String {
    let rule = |kind: &str, pattern: &str| {
        format!(
            r#"{{"resource_kind": "{kind}", "resource_pattern": "{pattern}", "actions": ["mail.*"], "owners": ["{}"], "require": []}}"#,
            key(owner)
        )
    };
    format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [{}, {}]}}"#,
        rule("folder", "box/*"),
        rule("message", rows)
    )
}

/// Everything one list call reads.
#[derive(Clone)]
pub(crate) struct Listing {
    pub(crate) chain: Vec<VerifiedMandate>,
    pub(crate) policy: String,
    pub(crate) tenant: Option<TenantId>,
    /// The tenant that the policy is bound to.
    pub(crate) bound: Option<TenantId>,
    pub(crate) actor: KeyId,
    pub(crate) terms: ListTerms,
    pub(crate) folder: String,
    pub(crate) scope: ListScope,
    pub(crate) mails: Vec<Mail>,
    /// Candidates to judge instead of those prepared from `mails`.
    pub(crate) rows: Option<Vec<Candidate>>,
    pub(crate) secret: [u8; 32],
    pub(crate) cursor_key: [u8; 32],
    pub(crate) usage: QuotaSnapshot,
    pub(crate) revocations: RevocationSnapshot,
    pub(crate) prev: Option<MandateId>,
    pub(crate) now: i64,
}

impl Listing {
    /// A list of codes under `grants`, root first, over `mails`.
    pub(crate) fn new(grants: &[&str], mails: Vec<Mail>) -> Self {
        Self {
            chain: chain(grants),
            policy: policy_text(1, "box/*"),
            tenant: None,
            bound: None,
            actor: key(grants.len() + 1),
            terms: terms(),
            folder: "box/in".into(),
            scope: ListScope {
                term: None,
                fields: vec!["code".into()],
                limit: 100,
                cursor: None,
            },
            mails,
            rows: None,
            secret: [0xB1; 32],
            cursor_key: [0xC2; 32],
            usage: QuotaSnapshot::new(),
            revocations: RevocationSnapshot::new(),
            prev: Some(PREV),
            now: NOW,
        }
    }

    pub(crate) fn asking(mut self, fields: &[&str]) -> Self {
        self.scope.fields = fields.iter().map(ToString::to_string).collect();
        self
    }

    pub(crate) fn changed(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut other = self.clone();
        change(&mut other);
        other
    }

    pub(crate) fn candidates(&self) -> Vec<Candidate> {
        let prepared = || self.mails.iter().map(|mail| mail.candidate(&self.scope));
        self.rows.clone().unwrap_or_else(|| prepared().collect())
    }

    /// The same call on candidates that `change` altered after they were prepared.
    pub(crate) fn altered(&self, change: impl FnOnce(&mut Vec<Candidate>)) -> Self {
        let mut rows = self.candidates();
        change(&mut rows);
        self.changed(|other| other.rows = Some(rows))
    }

    pub(crate) fn ask<T>(
        &self,
        judge: impl FnOnce(&ListQuestion<'_>, &ResourceState<'_>) -> T,
    ) -> T {
        let registry = registry();
        let definition = registry.resolve(&pin()).unwrap();
        let policy = TrustPolicy::from_json_bytes(self.policy.as_bytes()).unwrap();
        let question = ListQuestion {
            chain: &self.chain,
            registry: &registry,
            policy: &policy.bind(self.bound.clone()).unwrap(),
            caller_tenant: self.tenant.as_ref(),
            actor_key: &self.actor,
            description: &ListDescription::new(self.terms.clone(), definition).unwrap(),
            collection_id: &self.folder,
            scope: &self.scope,
            secret: EvidenceBlinding::new(self.secret),
            cursor_key: &CursorKey::new(self.cursor_key),
        };
        let state = ResourceState {
            usage: &self.usage,
            revocations: &self.revocations,
            prev_receipt_hash: self.prev,
            now: self.now,
        };
        judge(&question, &state)
    }

    /// The refusal of the screen, or `None` when it is clear.
    pub(crate) fn screen(&self) -> Option<RefusedList> {
        self.ask(
            |question, state| match screen_list(question, state).unwrap() {
                ListScreen::Clear(_) => None,
                ListScreen::Refused(refused) => Some(refused),
            },
        )
    }

    /// Runs `check` on the clear screen.
    #[track_caller]
    pub(crate) fn clear<T>(&self, check: impl FnOnce(&ListClear<'_>, &ListQuestion<'_>) -> T) -> T {
        self.ask(
            |question, state| match screen_list(question, state).unwrap() {
                ListScreen::Clear(clear) => check(&clear, question),
                ListScreen::Refused(refused) => panic!("{refused:?}"),
            },
        )
    }

    pub(crate) fn source(&self, fault: ListSourceFault) -> RefusedList {
        self.ask(|question, state| refuse_list_source(question, fault, state).unwrap())
    }

    pub(crate) fn rule(&self) -> ListRuling {
        let rows = self.candidates();
        self.ask(|question, state| authorize_list(question, &rows, state).unwrap())
    }

    #[track_caller]
    pub(crate) fn permit(&self) -> (ReceiptV2, ListPage, Vec<LeftOut>) {
        match self.rule() {
            ListRuling::Permit {
                receipt,
                page,
                left_out,
            } => (receipt, page, left_out),
            ListRuling::Refused { refused, .. } => panic!("{refused:?}"),
        }
    }

    #[track_caller]
    pub(crate) fn denial(&self) -> RefusedList {
        match self.rule() {
            ListRuling::Refused { refused, .. } => refused,
            ListRuling::Permit { .. } => panic!("permitted"),
        }
    }

    /// The names of the returned rows in order.
    #[track_caller]
    pub(crate) fn names(&self) -> Vec<String> {
        let (_, page, _) = self.permit();
        page.rows.iter().map(|row| name(&row.id)).collect()
    }

    /// The names of the rows left out, with their causes.
    #[track_caller]
    pub(crate) fn hidden(&self) -> Vec<(String, RowCause)> {
        let (_, _, left_out) = self.permit();
        let named = left_out
            .into_iter()
            .map(|row| (name(&row.row_id), row.cause));
        named.collect()
    }

    /// Whether the resource gate permits a single `action` on `mail` at the same facts and time.
    pub(crate) fn read(&self, mail: &Mail, action: &str) -> bool {
        self.ask(|question, state| {
            let request = ActionRequest {
                actor_key: self.actor.clone(),
                action: action.into(),
                resource_kind: "message".into(),
                resource_id: mail.id.clone(),
            };
            let single = ResourceQuestion {
                chain: question.chain,
                registry: question.registry,
                policy: question.policy,
                caller_tenant: question.caller_tenant,
                request: &request,
                blinding: question.secret,
            };
            let ruling = authorize_resource(&single, &mail.facts(action), state).unwrap();
            matches!(ruling, ResourceRuling::Permit(_))
        })
    }

    pub(crate) fn id(&self, hop: usize) -> MandateId {
        self.chain[hop].ast.mandate_id()
    }

    /// The charges of a receipt, root first: calls, then each sum as `amount unit field`.
    pub(crate) fn charges(&self, receipt: &ReceiptV2) -> Vec<(u64, Vec<String>)> {
        let hops = 0..self.chain.len();
        hops.map(|hop| {
            let mut groups = receipt.charges().iter();
            let group = groups.find(|group| group.mandate_id() == self.id(hop));
            let group = group.unwrap();
            let sums = group.sums().iter();
            let sums = sums.map(|sum| format!("{} {} {}", sum.amount(), sum.unit(), sum.field()));
            (group.calls(), sums.collect())
        })
        .collect()
    }
}

pub(crate) fn name(id: &str) -> String {
    id.rsplit('/').next().unwrap().to_string()
}

/// Requires this code byte and reason, no charge, and a receipt that decodes again.
#[track_caller]
pub(crate) fn assert_refused(what: &str, found: &RefusedList, byte: u8, reason: &str) {
    let code = RefusalCode::from_u8(byte).unwrap();
    assert_eq!(found.refusal.reason, reason, "{what}");
    assert_eq!(found.refusal.code, code, "{what}");
    assert_eq!(found.receipt.verdict(), VerdictV2::Deny(code), "{what}");
    assert!(found.receipt.charges().is_empty(), "{what}");
    let decoded = ReceiptV2::decode(&found.receipt.encode());
    assert_eq!(decoded.as_ref(), Ok(&found.receipt), "{what}");
}

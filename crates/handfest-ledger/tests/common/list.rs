//! The permitted call on a list gate: a two-hop profiled chain, its trust policy, a description and
//! two rows with the facts that the chain needs (HF-204).
//!
//! The including suite names the shared module `common`.

use std::collections::BTreeMap;

use handfest_core::ast::{Decimal, KeyId, Scalar};
use handfest_core::gate::{
    Candidate, CursorKey, ListDescription, ListField, ListQuestion, ListRuling, ListScope,
    ListTerms, Preparation, RevocationSnapshot, RowValues, VerifiedMandate,
};
use handfest_core::profile::{
    ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef, ProfileRegistry,
};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicy};
use handfest_ledger::{LedgerError, ListCall, ListLedger, Recorded};

use super::common::{key, verified, LEAF, MIDDLE, NOW, ROOT};

const BOX: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "box.v1",
  "actions": {
    "mail.code.read": { "meaning": "Read one code", "resource_kinds": ["message"] },
    "mail.date.read": { "meaning": "Read one date", "resource_kinds": ["message"] },
    "mail.search": { "meaning": "List one folder", "resource_kinds": ["folder"] }
  },
  "resources": {
    "folder": { "meaning": "One folder", "id_scope": "box/*" },
    "message": { "meaning": "One message", "id_scope": "box/*" }
  },
  "facts": {
    "context.time": { "meaning": "Trusted gate time", "type": "timestamp", "unit": null, "producers": ["handfest.clock"] },
    "message.cost": { "meaning": "Price", "type": "decimal", "unit": "USD", "producers": ["store"] },
    "message.count": { "meaning": "One for each message", "type": "decimal", "unit": "rows", "producers": ["store"] },
    "message.label": { "meaning": "Label", "type": "str", "unit": null, "producers": ["store"], "max_age_seconds": 60 }
  }
}
"#;
/// The grants end 100 seconds after [`NOW`].
const UNTIL: &str = "2025-11-24T16:01:40Z";

/// The actions that the call judges a row for.
pub(crate) const JUDGED: [&str; 3] = ["mail.code.read", "mail.date.read", "mail.search"];

pub(crate) struct Inbox {
    pub(crate) chain: Vec<VerifiedMandate>,
    pub(crate) registry: ProfileRegistry,
    pub(crate) policy: TrustBinding,
    pub(crate) tenant: Option<TenantId>,
    pub(crate) scope: ListScope,
    pub(crate) candidates: Vec<Candidate>,
    pub(crate) extra: RevocationSnapshot,
    /// Read once by each transaction.
    pub(crate) now: i64,
    description: ListDescription,
    cursor_key: CursorKey,
    actor: KeyId,
    pin: ProfileDigest,
}

impl Inbox {
    pub(crate) fn permitted() -> Self {
        let limits = |calls: u32| {
            format!(
                "{calls} calls\n  AND 9.0 rows sum(message.count)\n  AND 9.0 USD sum(message.cost)"
            )
        };
        Self::limited([&limits(10), &limits(5)])
    }

    /// The permitted call under these limits of its two grants, the root's first.
    pub(crate) fn limited(limits: [&str; 2]) -> Self {
        let digest = ProfileDigest::sha256(BOX.as_bytes());
        let pin = ProfileRef::new("box.v1", digest).unwrap();
        let terms = |limits: &str| {
            format!(
                "ALLOW mail.*\nON folder \"box/in\", message \"box/in/*\"\nWHERE message.label == \"signin\"\n  AND context.time < {UNTIL}\nLIMIT {limits}"
            )
        };
        let root = verified(&format!(
            "HANDFEST v1\nPROFILE {pin}\nFROM org \"acme\" (key: {ROOT})\nTO agent \"mail\" (key: {MIDDLE})\nDELEGATION max 1 hop\n{}\n",
            terms(limits[0])
        ));
        let child = verified(&format!(
            "HANDFEST v1\nPROFILE {pin}\nPARENT {}\nFROM agent \"mail\" (key: {MIDDLE})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\n{}\n",
            root.ast.mandate_id(), terms(limits[1])
        ));
        let rule = |kind: &str| {
            format!(
                r#"{{"resource_kind":"{kind}","resource_pattern":"box/*","actions":["mail.*"],"owners":["{ROOT}"],"require":[]}}"#
            )
        };
        let policy = format!(
            r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{},{}]}}"#,
            rule("folder"),
            rule("message")
        );
        let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
        let registry = ProfileRegistry::build(&[(pin.clone(), BOX.as_bytes())]).unwrap();
        let field = |name: &str, action: &str| ListField {
            name: name.into(),
            action: action.into(),
            searchable: true,
        };
        let description = ListTerms {
            list_action: "mail.search".into(),
            collection_kind: "folder".into(),
            row_kind: "message".into(),
            fields: vec![field("code", JUDGED[0]), field("date", JUDGED[1])],
            order_field: "date".into(),
            count_field: Some("message.count".into()),
        };
        let description = ListDescription::new(description, registry.resolve(&pin).unwrap());
        let mut inbox = Self {
            chain: vec![root, child],
            description: description.unwrap(),
            registry,
            policy: policy.bind(None).unwrap(),
            tenant: None,
            scope: ListScope {
                term: None,
                fields: vec!["code".into()],
                limit: 2,
                cursor: None,
            },
            candidates: Vec::new(),
            extra: RevocationSnapshot::new(),
            now: NOW,
            cursor_key: CursorKey::new([9; 32]),
            actor: key(LEAF),
            pin: digest,
        };
        inbox.candidates = ["a", "b"].map(|name| inbox.row(name)).into();
        inbox
    }

    pub(crate) fn with(change: impl FnOnce(&mut Self)) -> Self {
        let mut inbox = Self::permitted();
        change(&mut inbox);
        inbox
    }

    /// The caller belongs to a tenant that the policy does not serve.
    pub(crate) fn of_another_tenant() -> Self {
        Self::with(|inbox| inbox.tenant = Some(TenantId::parse("other").unwrap()))
    }

    /// A row that every action may see, with facts read at [`NOW`].
    pub(crate) fn row(&self, name: &str) -> Candidate {
        let row_id = format!("box/in/{name}");
        let facts = JUDGED.map(|action| (action.to_string(), self.facts(&row_id, NOW)));
        let values = [("code", format!("code {name}")), ("date", name.to_string())];
        let values = values.map(|(field, value)| (field.to_string(), value));
        Candidate {
            row_id,
            facts: facts.into(),
            prepared: Preparation::Read(RowValues {
                fields: BTreeMap::from(values),
                order: name.into(),
                matched: true,
            }),
        }
    }

    pub(crate) fn facts(&self, row_id: &str, observed_at: i64) -> ProfileFacts {
        let mut facts = ProfileFacts::new();
        let cost = Scalar::Decimal(Decimal::parse("1.5").unwrap());
        for (field, value, unit) in [
            ("message.label", Scalar::Str("signin".into()), None),
            ("message.cost", cost, Some("USD".to_string())),
        ] {
            let seen = ProfileObservation {
                value,
                unit,
                producer: "store".into(),
                resource_kind: "message".into(),
                resource_id: row_id.into(),
                observed_at,
                max_age_seconds: 600,
                profile: self.pin,
            };
            facts.insert_verified(field, seen).unwrap();
        }
        facts
    }

    pub(crate) fn question(&self) -> ListQuestion<'_> {
        ListQuestion {
            chain: &self.chain,
            registry: &self.registry,
            policy: &self.policy,
            caller_tenant: self.tenant.as_ref(),
            actor_key: &self.actor,
            description: &self.description,
            collection_id: "box/in",
            scope: &self.scope,
            secret: EvidenceBlinding::new([7; 32]),
            cursor_key: &self.cursor_key,
        }
    }

    pub(crate) fn ask<T>(&self, judge: impl FnOnce(ListCall<'_>) -> T) -> T {
        judge(ListCall {
            question: self.question(),
            extra_revocations: &self.extra,
            clock: &|| self.now,
        })
    }

    pub(crate) fn decide(
        &self,
        ledger: &mut impl ListLedger,
    ) -> Result<Recorded<ListRuling>, LedgerError> {
        self.ask(|call| ledger.record_list_decision(call, &self.candidates))
    }
}

//! The permitted call on a resource gate: a two-hop profiled chain, its trust policy and the fact it
//! needs.

use handfest_core::ast::Scalar;
use handfest_core::gate::{ActionRequest, VerifiedMandate};
use handfest_core::profile::{
    ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef, ProfileRegistry,
};
use handfest_core::trust::{TrustBinding, TrustPolicy};

use super::{key, verified, LEAF, MIDDLE, ROOT};

const MAIL: &str = include_str!("../../../../docs/examples/domain-profiles/mail-v1.json");
const TERMS: &str =
    "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"\nWHERE message.size <= 64\nLIMIT";

pub(crate) struct MailCall {
    pub(crate) chain: Vec<VerifiedMandate>,
    pub(crate) registry: ProfileRegistry,
    pub(crate) policy: TrustBinding,
    pub(crate) request: ActionRequest,
    digest: ProfileDigest,
}

impl MailCall {
    pub(crate) fn permitted() -> Self {
        Self::limited("10 calls")
    }

    /// The permitted call under another limit in both grants.
    pub(crate) fn limited(limit: &str) -> Self {
        let digest = ProfileDigest::sha256(MAIL.as_bytes());
        let pin = ProfileRef::new("mail.delivery.v1", digest).unwrap();
        let root = verified(&format!(
            "HANDFEST v1\nPROFILE {pin}\nFROM org \"acme\" (key: {ROOT})\nTO agent \"mail\" (key: {MIDDLE})\nDELEGATION max 1 hop\n{TERMS} {limit}\n"
        ));
        let child = verified(&format!(
            "HANDFEST v1\nPROFILE {pin}\nPARENT {}\nFROM agent \"mail\" (key: {MIDDLE})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\n{TERMS} {limit}\n",
            root.ast.mandate_id()
        ));
        let policy = format!(
            r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"mailbox","resource_pattern":"mailbox/*","actions":["mail.send"],"owners":["{ROOT}"],"require":[]}}]}}"#
        );
        let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
        Self {
            chain: vec![root, child],
            registry: ProfileRegistry::build(&[(pin, MAIL.as_bytes())]).unwrap(),
            policy: policy.bind(None).unwrap(),
            request: ActionRequest {
                actor_key: key(LEAF),
                action: "mail.send".into(),
                resource_kind: "mailbox".into(),
                resource_id: "mailbox/dispatch".into(),
            },
            digest,
        }
    }

    /// The one fact that the chain needs, observed at `now`.
    pub(crate) fn facts(&self, now: i64) -> ProfileFacts {
        let mut facts = ProfileFacts::new();
        let seen = ProfileObservation {
            value: Scalar::Int(32),
            unit: Some("bytes".into()),
            producer: "mail.gateway".into(),
            resource_kind: "mailbox".into(),
            resource_id: "mailbox/dispatch".into(),
            observed_at: now,
            max_age_seconds: 60,
            profile: self.digest,
        };
        facts.insert_verified("message.size", seen).unwrap();
        facts
    }
}

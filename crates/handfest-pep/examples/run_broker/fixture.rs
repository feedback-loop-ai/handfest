//! The synthetic world of the demo and the tests: keys, grants, policy and store.
//!
//! The keys are fixed and protect nothing. No name here is one of a real broker, host or run.

use std::fmt::Write;
use std::sync::Arc;

use handfest_anchors::{Ed25519Keypair, SignedMandate};
use handfest_core::ast::MandateId;
use handfest_core::profile::ProfileRef;
use handfest_core::trust::{TenantId, TrustPolicy};
use handfest_pep::Caller;

use crate::broker::Setup;
use crate::store::{Realm, Realms, Run};

/// Every grant is valid in `[VALID_FROM, VALID_UNTIL)`.
const VALID_FROM: i64 = 1_700_000_000;
const VALID_UNTIL: i64 = 4_000_000_000;

/// The realms of the store. The name of the last one extends that of the first.
pub(crate) const REALMS: [&str; 3] = ["alpha", "beta", "alpha-2"];

/// An actor with a disposable key.
pub(crate) struct Party {
    kind: &'static str,
    name: &'static str,
    seed: u8,
}

/// Owns every realm.
pub(crate) const OWNER: Party = Party {
    kind: "org",
    name: "owner",
    seed: 0x71,
};
/// Runs the broker's realms for the owner.
pub(crate) const OPERATOR: Party = Party {
    kind: "human",
    name: "operator",
    seed: 0x72,
};
/// The worker host that gets less than the operator has.
pub(crate) const HOST: Party = Party {
    kind: "agent",
    name: "host-one",
    seed: 0x73,
};
const OTHER_HOST: Party = Party {
    kind: "agent",
    name: "host-two",
    seed: 0x74,
};

impl Party {
    pub(crate) fn key(&self) -> Ed25519Keypair {
        Ed25519Keypair::from_secret_bytes([self.seed; 32])
    }

    /// The caller that the broker's authentication would establish for this party in `realm`.
    pub(crate) fn caller(&self, realm: &str) -> Setup<Caller> {
        Ok(Caller {
            actor_key: self.key().key_id(),
            tenant: Some(TenantId::parse(realm)?),
        })
    }
}

/// All four actions in the realms alpha and beta. Its limit bounds every host below it together.
pub(crate) const OPERATOR_TERMS: &str = r#"ALLOW broker.queue.claim, broker.run.append, broker.run.cancel, broker.run.view
ON queue "realm/alpha/queue/*", queue "realm/beta/queue/*", run "realm/alpha/run/*", run "realm/beta/run/*"
LIMIT 100 calls"#;

/// Two claims from the queues of alpha, and nothing else.
pub(crate) const CLAIM_TERMS: &str = r#"ALLOW broker.queue.claim
ON queue "realm/alpha/queue/*"
LIMIT 2 calls"#;

/// Appends to runs of alpha. It has a limit because the operator's grant has one.
pub(crate) const APPEND_TERMS: &str = r#"ALLOW broker.run.append
ON run "realm/alpha/run/*"
LIMIT 100 calls"#;

/// One signed grant from `from` to `to`, which may hand it on `hops` times.
pub(crate) fn grant(
    revision: &ProfileRef,
    parent: Option<&SignedMandate>,
    [from, to]: [&Party; 2],
    hops: u32,
    terms: &str,
) -> Setup<SignedMandate> {
    let mut words = format!("HANDFEST v1\nPROFILE {revision}\n");
    if let Some(parent) = parent {
        let id = MandateId::sha256(parent.canonical_words.as_bytes());
        writeln!(words, "PARENT {id}")?;
    }
    for (side, party) in [("FROM", from), ("TO", to)] {
        let Party { kind, name, .. } = party;
        writeln!(
            words,
            "{side} {kind} \"{name}\" (key: {})",
            party.key().key_id()
        )?;
    }
    let unit = if hops == 1 { "hop" } else { "hops" };
    write!(words, "DELEGATION max {hops} {unit}\n{terms}\n")?;
    let signed = from
        .key()
        .sign_mandate(&words, "local-ed25519", VALID_FROM, VALID_UNTIL)?;
    Ok(signed)
}

/// The owner's grant to the operator, with one further delegation.
pub(crate) fn operator_grant(revision: &ProfileRef) -> Setup<SignedMandate> {
    grant(revision, None, [&OWNER, &OPERATOR], 1, OPERATOR_TERMS)
}

/// The operator's chain with a child for the host on `terms` and no further delegation.
pub(crate) fn host_grants(revision: &ProfileRef, terms: &str) -> Setup<Vec<SignedMandate>> {
    let root = operator_grant(revision)?;
    let child = grant(revision, Some(&root), [&OPERATOR, &HOST], 0, terms)?;
    Ok(vec![root, child])
}

/// The operator's policy: in each realm one rule for runs and one for queues, which name only the
/// resources of that realm.
pub(crate) fn policy_text() -> String {
    let owner = OWNER.key().key_id();
    let mut rules = Vec::new();
    for realm in REALMS {
        for kind in ["run", "queue"] {
            rules.push(format!(
                r#"{{"tenant": "{realm}", "resource_kind": "{kind}", "resource_pattern": "realm/{realm}/*", "actions": ["broker.*"], "owners": ["{owner}"], "require": []}}"#
            ));
        }
    }
    format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{}]}}"#,
        rules.join(", ")
    )
}

pub(crate) fn policy() -> Setup<TrustPolicy> {
    Ok(TrustPolicy::from_json_bytes(policy_text().as_bytes())?)
}

pub(crate) fn realm_ids() -> Setup<Vec<TenantId>> {
    let ids: Result<_, _> = REALMS.iter().map(|realm| TenantId::parse(realm)).collect();
    Ok(ids?)
}

/// Three realms with the same names in each. Only the lines and the labels tell them apart.
pub(crate) fn realms() -> Setup<Arc<Realms>> {
    let mut realms = Realms::new();
    for id in realm_ids()? {
        let run = |assigned: Option<&Party>, platform: Option<&str>, cancelled| Run {
            assigned: assigned.map(|party| party.key().key_id()),
            platform: platform.map(str::to_string),
            cancelled,
            lines: vec![format!("started in {id}")],
        };
        let linux = Some("linux");
        let mut realm = Realm::default();
        realm.add_run("run-1", run(Some(&HOST), linux, false));
        realm.add_run("run-10", run(Some(&HOST), None, false));
        realm.add_run("run-other", run(Some(&OTHER_HOST), linux, false));
        realm.add_run("run-free", run(None, linux, false));
        realm.add_run("run-ended", run(Some(&HOST), linux, true));
        let builds = [("job-1", linux), ("job-2", linux), ("job-3", linux)];
        realm.add_queue("builds", &builds);
        realm.add_queue("deploys", &[("job-4", None)]);
        realm.add_queue("idle", &[]);
        realms.insert(id.clone(), realm);
    }
    Ok(Arc::new(realms))
}

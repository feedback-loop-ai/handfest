//! The run broker example: its table, its definition and its names (HF-211).

use std::fs;

use handfest_core::ast::ScalarKind;
use handfest_core::profile::{ProfileDefinition, ProfileDigest, ProfileRef, ProfileRegistry};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::TrustPolicy;
use handfest_pep::{verify_mandate_envelopes, GateCall, GateOutcome, Operation, ResourceGate};

#[path = "../examples/run_broker/broker.rs"]
mod broker;
#[expect(dead_code, reason = "the narrowed grants are for the other tests")]
#[path = "../examples/run_broker/fixture.rs"]
mod fixture;
#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/resource_gate.rs"]
mod gate_support;
#[path = "../examples/run_broker/mapping.rs"]
mod mapping;
#[path = "../examples/run_broker/store.rs"]
mod store;
#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/run_broker.rs"]
mod support;

use broker::{revision, BrokerError, Reply};
use fixture::{operator_grant, policy, policy_text, OPERATOR_TERMS};
use gate_support::{Shut, Site, Ticks, BLINDING, NOW};
use mapping::{map, Effect, Kind, Precondition, DEFINITION, PROFILE_ID, PROFILE_SHA256, TABLE};
use store::{Closed, Step, Store};
use support::{receipt, Ask, Stand};

/// The digest of the one revision that belongs to the version 1 table. A change of the table is a new
/// revision with a table of its own, never a new value here.
const FROZEN_SHA256: &str =
    "sha256:4975f0ee09e4f1fbf1fe2771992ed433f30dce892c9463dfaa73fc463e9191e1";

/// Names that are not of the form of a tenant name. All but the shortest hold the word canary.
fn malformed() -> Vec<String> {
    let mut names: Vec<_> = [
        "",
        "/",
        "*",
        ".canary",
        "-canary",
        "canary/x",
        "canary*",
        "canary\nx",
        "canary\0",
        "canary x",
        "canaryé",
    ]
    .map(str::to_string)
    .into();
    names.push("canary".repeat(22));
    names
}

/// Operations that the table does not hold: those of the proposal first, then invented ones.
const UNMAPPED: [&str; 8] = [
    "queue.enqueue",
    "store.reindex",
    "store.migrate",
    "run.canary",
    "broker.run.view",
    "RUN.VIEW",
    "run.*",
    "",
];

fn definition() -> ProfileDefinition {
    let digest = ProfileDigest::parse(PROFILE_SHA256).unwrap();
    let reference = ProfileRef::new(PROFILE_ID, digest).unwrap();
    let registry = ProfileRegistry::build(&[(reference.clone(), DEFINITION)]).unwrap();
    registry.resolve(&reference).unwrap().clone()
}

#[test]
fn the_definition_declares_exactly_what_the_table_maps() {
    let definition = definition();
    let declared: Vec<_> = definition
        .actions()
        .iter()
        .map(|(name, action)| {
            let kinds: Vec<_> = action.resource_kinds.iter().cloned().collect();
            (name.clone(), kinds, action.meaning.clone())
        })
        .collect();
    let mut mapped: Vec<_> = TABLE
        .iter()
        .map(|row| {
            let kinds = vec![row.kind.as_str().to_string()];
            (row.action.to_string(), kinds, row.meaning())
        })
        .collect();
    mapped.sort();
    assert_eq!(declared, mapped);

    let resources: Vec<_> = definition
        .resources()
        .iter()
        .map(|(kind, resource)| (kind.as_str(), resource.id_scope.to_string()))
        .collect();
    assert_eq!(
        resources,
        [
            ("queue", "queue \"realm/*\"".to_string()),
            ("run", "run \"realm/*\"".to_string()),
        ]
    );

    assert_eq!(definition.facts().len(), 1);
    let platform = &definition.facts()["work.platform"];
    assert_eq!(platform.kind, ScalarKind::Str);
    assert_eq!(platform.unit, None);
    assert!(platform.producers.iter().eq(["broker.store"]));
}

#[test]
fn the_table_belongs_to_one_frozen_revision() {
    assert_eq!(PROFILE_ID, "broker.runs.v1");
    assert_eq!(PROFILE_SHA256, FROZEN_SHA256);
    let actual = ProfileDigest::sha256(DEFINITION).to_string();
    assert_eq!(actual, FROZEN_SHA256);
}

#[test]
fn each_operation_maps_to_its_own_row() {
    use Precondition::{Assigned, Exists, HeadStored, NotCancelled, WaitingEntry};
    let append = [Exists, NotCancelled, Assigned, HeadStored];
    let rows: [(&str, Effect, &str, Kind, &[Precondition]); 4] = [
        (
            "run.view",
            Effect::View,
            "broker.run.view",
            Kind::Run,
            &[Exists],
        ),
        (
            "queue.claim",
            Effect::Claim,
            "broker.queue.claim",
            Kind::Queue,
            &[Exists, WaitingEntry],
        ),
        (
            "run.append",
            Effect::Append,
            "broker.run.append",
            Kind::Run,
            &append,
        ),
        (
            "run.cancel",
            Effect::Cancel,
            "broker.run.cancel",
            Kind::Run,
            &[Exists, NotCancelled],
        ),
    ];
    assert_eq!(TABLE.len(), rows.len());
    for (operation, effect, action, kind, preconditions) in rows {
        let mapped = map(operation, "alpha", "one").unwrap();
        assert_eq!(mapped.row.operation, operation);
        assert_eq!(mapped.row.effect, effect, "{operation}");
        assert_eq!(mapped.row.preconditions, preconditions, "{operation}");
        assert_eq!(mapped.realm.to_string(), "alpha");
        assert_eq!(mapped.name, "one");
        let found = mapped.operation();
        assert_eq!(found.action, action);
        assert_eq!(found.resource_kind, kind.as_str(), "{operation}");
        let id = format!("realm/alpha/{}/one", kind.as_str());
        assert_eq!(found.resource_id, id, "{operation}");
    }
}

#[test]
fn an_unknown_operation_or_a_malformed_name_maps_to_nothing() {
    for operation in UNMAPPED {
        assert!(map(operation, "alpha", "one").is_none(), "{operation}");
    }
    for row in &TABLE {
        for name in malformed() {
            let operation = row.operation;
            assert!(
                map(operation, &name, "one").is_none(),
                "{operation} {name:?}"
            );
            assert!(
                map(operation, "alpha", &name).is_none(),
                "{operation} {name:?}"
            );
        }
        let longest = "a".repeat(128);
        assert!(map(row.operation, &longest, &longest).is_some());
    }
}

#[test]
fn what_does_not_map_is_refused_before_the_gate_and_recorded_in_fixed_words() {
    let ask = |operation: &str, realm: &str, name: &str| {
        let mut ask = Ask::operator(operation, name).in_realm(realm).at_head(1);
        ask.request.line = "canary line".into();
        ask.claiming(&[("canary", "canary")])
    };
    let mut asks: Vec<_> = UNMAPPED
        .iter()
        .map(|operation| ask(operation, "alpha", "run-1"))
        .collect();
    for row in &TABLE {
        for name in malformed() {
            asks.push(ask(row.operation, "alpha", &name));
            asks.push(ask(row.operation, &name, "run-1"));
        }
    }
    // Mapping comes before the envelopes, so one that does not verify changes nothing in the record.
    asks.push(ask("queue.enqueue", "alpha", "run-1").forged());
    asks.push(ask("run.view", "alpha", "canary/x").forged());
    let mut stand = Stand::new();
    for (now, ask) in (NOW..).zip(&asks) {
        stand.clock.0.set(now);
        let found = stand.refused(ask, 1, "unmapped_operation");
        assert_eq!(found.steps, []);
        assert_eq!(found.closed, []);
        let denial = receipt(&found.recorded[0]);
        assert_eq!(denial.timestamp(), now);
        assert_eq!(denial.action(), "broker.unmapped");
        assert_eq!(denial.resource_kind(), "unmapped");
        assert_eq!(denial.resource_id(), "unmapped");
        assert_eq!(denial.actor_key(), &ask.caller.actor_key);
        assert_eq!(denial.chain_ids(), []);
    }
    // The same grant permits an operation of the table on a well-formed name, once it verifies.
    let control = Ask::operator("run.cancel", "run-1");
    stand.refused(&control.clone().forged(), 1, "chain_unverified");
    assert_eq!(stand.permitted(&control), Reply::Cancelled);

    let file = fs::read(&stand.site.path).unwrap();
    let holds = |word: &str| file.windows(word.len()).any(|part| part == word.as_bytes());
    assert!(holds("broker.unmapped"));
    for word in ["canary", "enqueue", "reindex", "migrate", "RUN.VIEW"] {
        assert!(!holds(word), "{word}");
    }
}

#[test]
fn a_grant_of_one_revision_permits_nothing_under_another() {
    let text = String::from_utf8(DEFINITION.to_vec()).unwrap();
    let second = text.replace("cancel one run for good", "cancel one run and its entry");
    assert_ne!(second, text);
    let digest = ProfileDigest::sha256(second.as_bytes());
    let second_revision = ProfileRef::new(PROFILE_ID, digest).unwrap();
    let unknown = "profile_unknown_revision";

    // The broker of version 1 and a grant of the second revision.
    let mut stand = Stand::new();
    let mut ask = Ask::operator("run.view", "run-1");
    let first_grants = ask.grants.clone();
    ask.grants = vec![operator_grant(&second_revision).unwrap()];
    let found = stand.refused(&ask, 1, unknown);
    assert_eq!(found.steps, []);
    assert_eq!(receipt(&found.recorded[0]).chain_ids(), ask.ids());

    // A gate of the second revision and a grant of version 1.
    let site = Site::new();
    let realm = ask.caller.tenant.clone();
    let mut gate = ResourceGate::new(
        policy().unwrap().bind(realm).unwrap(),
        second_revision,
        second.as_bytes(),
        site.open(),
        Ticks::at(NOW),
    )
    .unwrap();
    let operation = map("run.view", "alpha", "run-1").unwrap().operation();
    let mut decide = |grants: &[_]| {
        let call = GateCall {
            chain: &verify_mandate_envelopes(grants).unwrap(),
            caller: &ask.caller,
            operation: &operation,
            blinding: EvidenceBlinding::new(BLINDING),
        };
        let open = |_: &Operation| Err::<Shut, _>(handfest_pep::ViewUnavailable);
        let outcome = gate.enforce(call, open, |view, _| -> Result<(), ()> { match *view {} });
        let GateOutcome::Refused(refused) = outcome.unwrap() else {
            panic!("permitted");
        };
        assert_eq!(refused.record.receipt.charges(), []);
        refused.refusal.reason
    };
    assert_eq!(decide(&first_grants), unknown);
    // Its own grant gets as far as the resource, which this test does not open.
    assert_eq!(decide(&ask.grants), "resource_unavailable");
    assert_eq!(support::recorded(&site.path).len(), 2);
}

/// `ALLOW` and `ON` terms with a limit.
fn terms(allow: &str, on: &str) -> String {
    format!("ALLOW {allow}\nON {on}\nLIMIT 100 calls")
}

#[test]
fn a_pattern_without_a_star_before_its_realm_ends_covers_no_other_realm_name_or_kind() {
    let outside = |ask: &Ask| {
        let found = Stand::new().refused(ask, 15, "profile_resource_not_matched");
        assert_eq!(found.steps, []);
    };
    let one_run = terms("broker.run.*", r#"run "realm/alpha/run/run-1""#);
    let one_queue = terms("broker.*", r#"queue "realm/alpha/queue/builds""#);
    let all_queues = terms("broker.*", r#"queue "realm/alpha/*""#);
    let all_runs = terms("broker.*", r#"run "realm/alpha/*""#);
    let realm = terms("broker.*", r#"queue "realm/alpha/*", run "realm/alpha/*""#);
    let view = |terms: &str, realm: &str, name| Ask::owned(terms, realm, "run.view", name);
    let claim = |terms: &str, realm: &str, name| Ask::owned(terms, realm, "queue.claim", name);

    // Each grant permits what it names.
    for ask in [
        view(&one_run, "alpha", "run-1"),
        view(&all_runs, "alpha", "run-10"),
        view(&realm, "alpha", "run-10"),
        claim(&one_queue, "alpha", "builds"),
        claim(&all_queues, "alpha", "deploys"),
        claim(&realm, "alpha", "deploys"),
    ] {
        Stand::new().permitted(&ask);
    }
    // A longer name in the same realm.
    outside(&view(&one_run, "alpha", "run-10"));
    outside(&claim(&one_queue, "alpha", "deploys"));
    // The same names in a realm whose name is longer, and in one whose name is another.
    for other in ["alpha-2", "beta"] {
        for grant in [&one_run, &all_runs, &realm] {
            outside(&view(grant, other, "run-1"));
            outside(&view(grant, "alpha", "run-1").in_realm(other));
        }
        for grant in [&one_queue, &all_queues, &realm] {
            outside(&claim(grant, other, "builds"));
            outside(&claim(grant, "alpha", "builds").in_realm(other));
        }
    }
    // The pattern also matches the ID of the other kind, but the kind is another.
    outside(&view(&all_queues, "alpha", "run-1"));
    outside(&claim(&all_runs, "alpha", "builds"));
}

/// Grants whose star comes before the end of a realm name, each with a second realm that it covers.
fn broad() -> [(String, &'static str); 3] {
    let both = |pattern: &str| {
        let on = format!(r#"queue "{pattern}", run "{pattern}""#);
        terms("broker.*", &on)
    };
    [
        (both("realm/*"), "beta"),
        (both("realm/*"), "alpha-2"),
        (both("realm/alpha*"), "alpha-2"),
    ]
}

#[test]
fn a_broad_grant_gives_a_caller_of_one_realm_nothing_in_another() {
    // The name exists in every realm, so that only the realm can refuse.
    let calls = [
        ("run.view", "run-1"),
        ("queue.claim", "builds"),
        ("run.append", "run-1"),
        ("run.cancel", "run-1"),
    ];
    // Rules that name the resources of every realm leave the lookup of the broker alone to refuse.
    let mut wide = policy_text();
    for realm in fixture::REALMS {
        wide = wide.replace(&format!("realm/{realm}/*"), "realm/*");
    }
    let wide = TrustPolicy::from_json_bytes(wide.as_bytes()).unwrap();
    for (terms, other) in broad() {
        for (operation, name) in calls {
            let ask = |realm| Ask::owned(&terms, realm, operation, name).at_head(1);
            Stand::new().permitted(&ask("alpha"));
            Stand::new().permitted(&ask(other));
            for (caller, named) in [("alpha", other), (other, "alpha")] {
                let ask = ask(caller).in_realm(named);
                let mut stand = Stand::new();
                let policy = policy().unwrap().id();
                let reason =
                    format!("trust-policy {policy} tenant=\"{caller}\" cause=no_applicable_rule");
                let found = stand.refused(&ask, 29, &reason);
                assert_eq!(found.steps, [], "{operation}");

                let mut stand = Stand::under(&wide);
                let found = stand.refused(&ask, 1, "resource_unavailable");
                assert_eq!(found.closed, [Closed::OtherRealm], "{operation}");
                assert_eq!(found.steps, [Step::Lookup], "{operation}");
            }
        }
    }
}

#[test]
fn a_caller_without_a_realm_that_is_served_is_turned_away_unrecorded() {
    let mut stand = Stand::new();
    let mut ask = Ask::operator("run.view", "run-1");
    ask.caller.tenant = None;
    let served = [ask.clone(), {
        ask.caller = fixture::OPERATOR.caller("gamma").unwrap();
        ask.clone()
    }];
    for ask in served {
        // The realm comes first, whatever else is wrong with the call.
        let (mut unmapped, mut malformed) = (ask.clone(), ask.clone());
        unmapped.request.operation = "queue.enqueue".into();
        malformed.request.name = "../run-1".into();
        for ask in [ask.clone(), unmapped, malformed, ask.forged()] {
            let found = stand.call(&ask);
            assert!(matches!(found.reply, Err(BrokerError::UnknownRealm)));
            assert!(found.recorded.is_empty());
            assert_eq!(found.steps, []);
        }
    }

    // The store has a realm beta, but this broker has no gate for it.
    let alpha = Ask::operator("run.view", "run-1").caller.tenant.unwrap();
    let watcher = Box::new(|step| panic!("{step:?}"));
    let store = Store::new(stand.realms.clone(), watcher);
    let path = &stand.site.path;
    let policy = policy().unwrap();
    let clock = stand.clock.clone();
    let mut broker = broker::Broker::new(path, &policy, &[alpha], clock, store).unwrap();
    ask.caller = fixture::OPERATOR.caller("beta").unwrap();
    ask.request.realm = "beta".into();
    let blinding = EvidenceBlinding::new(BLINDING);
    let error = broker
        .handle(&ask.caller, &ask.grants, &ask.request, blinding)
        .unwrap_err();
    assert!(matches!(error, BrokerError::UnknownRealm), "{error:?}");
    assert_eq!(
        error.to_string(),
        "the caller has no realm that is served here"
    );
    assert!(stand.recorded().is_empty());
    // With a gate for it the same call is permitted.
    stand.permitted(&ask);
}

#[test]
fn the_operators_grant_allows_every_action_of_the_definition() {
    for action in definition().actions().keys() {
        assert!(OPERATOR_TERMS.contains(action), "{action}");
    }
    assert_eq!(
        revision().unwrap().to_string(),
        format!("{PROFILE_ID} {PROFILE_SHA256}")
    );
}

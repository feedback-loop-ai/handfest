//! The run broker example: its table, its definition and its names (HF-211).

use handfest_core::ast::ScalarKind;
use handfest_core::profile::{ProfileDefinition, ProfileDigest, ProfileRef, ProfileRegistry};

#[path = "../examples/run_broker/mapping.rs"]
mod mapping;

use mapping::{map, Effect, Kind, Precondition, DEFINITION, PROFILE_ID, PROFILE_SHA256, TABLE};

/// The digest of the one revision that belongs to the version 1 table. A change of the table is a new
/// revision with a table of its own, never a new value here.
const FROZEN_SHA256: &str =
    "sha256:4975f0ee09e4f1fbf1fe2771992ed433f30dce892c9463dfaa73fc463e9191e1";

/// Names that are not of the form of a tenant name.
fn malformed() -> Vec<String> {
    let mut names: Vec<_> = [
        "", ".hidden", "-x", "a/b", "/", "*", "a*", "a\nb", "a\0", "a b", "é",
    ]
    .map(str::to_string)
    .into();
    names.push("a".repeat(129));
    names
}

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
    for operation in [
        "queue.enqueue",
        "store.reindex",
        "store.migrate",
        "run.delete",
        "broker.run.view",
        "RUN.VIEW",
        "",
    ] {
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

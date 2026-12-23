//! What one bound observation must satisfy, and how several of one field are judged together
//! (HF-202). Every decision here is a version 1 one.

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared profiled cases"
)]
#[path = "common/profiled_cases.rs"]
mod cases;

use cases::{edit, fact_defects, pin, refused, size, vocabulary_defects, Case, NOW, OPS};
use handfest_core::ast::{Decimal, Scalar};
use handfest_core::profile::{
    DefinitionError, ProfileDigest, ProfileRef, ProfileRefusal, ProfileRefusalCode as Code,
    ProfileRegistry, ProfileRegistryError, Supplied,
};
use handfest_core::Verdict;

const PERMIT: (Verdict, Option<ProfileRefusal>) = (Verdict::Permit, None);
const LIMIT: &str = "\"max_age_seconds\": 300";

fn build(body: &str) -> Result<ProfileRegistry, ProfileRegistryError> {
    ProfileRegistry::build(&[(pin(body), body.as_bytes())])
}

#[test]
fn the_smaller_of_the_two_limits_decides_and_its_last_second_is_exclusive() {
    let aged = |field, host: u64, observed_at: i64| {
        Case::control()
            .alter(field, |seen| {
                seen.max_age_seconds = host;
                seen.observed_at = observed_at;
            })
            .decide_v1()
    };
    let size = |host, observed_at| aged("m.size", host, observed_at);
    let amount = |host, observed_at| aged("a.amount", host, observed_at);
    let stale = refused(Code::FactStale, Some(0), Some("m.size"));
    let ahead = refused(Code::FactFuture, Some(0), Some("m.size"));
    // `m.size` has a definition limit of 300 seconds; the applied limit is the third column.
    for (what, host, limit) in [
        ("host stricter", 60, 60),
        ("definition stricter", 600, 300),
        ("equal", 300, 300),
        ("largest host limit", u64::MAX, 300),
        ("smallest limit that can pass", 1, 1),
    ] {
        assert_eq!(size(host, NOW - (limit - 1)), PERMIT, "{what}");
        assert_eq!(size(host, NOW - limit), stale, "{what}");
        assert_eq!(size(host, NOW - limit - 1), stale, "{what}");
        assert_eq!(size(host, i64::MIN), stale, "{what}");
        assert_eq!(size(host, NOW + 1), ahead, "{what}");
        assert_eq!(size(host, i64::MAX), ahead, "{what}");
    }
    // Zero is stale even in the second of the observation.
    assert_eq!(size(0, NOW), stale);

    // Without a definition limit the host's own decides, over the whole range of both types.
    let stale = refused(Code::FactStale, Some(1), Some("a.amount"));
    assert_eq!(amount(900, NOW - 899), PERMIT);
    assert_eq!(amount(900, NOW - 900), stale);
    let since_start = NOW.abs_diff(i64::MIN);
    assert_eq!(amount(u64::MAX, i64::MIN), PERMIT);
    assert_eq!(amount(since_start + 1, i64::MIN), PERMIT);
    assert_eq!(amount(since_start, i64::MIN), stale);
}

#[test]
fn a_definition_limit_is_a_positive_integer_of_at_most_i64_max() {
    let on_size = |token: &str| edit(OPS, LIMIT, &format!("\"max_age_seconds\": {token}"));
    let clock = "\"producers\": [\"handfest.clock\"]";
    let on_clock = |token: &str| {
        edit(
            OPS,
            clock,
            &format!("{clock}, \"max_age_seconds\": {token}"),
        )
    };
    let refusal = |body: &str| {
        let error = build(body).unwrap_err();
        assert_eq!(error.code(), "profile_invalid_definition");
        let ProfileRegistryError::InvalidDefinition { source, .. } = error else {
            panic!("{error:?}");
        };
        source
    };
    let largest = i64::MAX.unsigned_abs();
    for (token, seconds) in [("1", 1), ("300", 300), ("9223372036854775807", largest)] {
        let body = on_size(token);
        let registry = build(&body).unwrap();
        let facts = registry.resolve(&pin(&body)).unwrap().facts();
        assert_eq!(facts["m.size"].max_age_seconds, Some(seconds));
        assert_eq!(facts["a.amount"].max_age_seconds, None);
        // The gate's own clock is never observed, so it has no age.
        assert_eq!(refusal(&on_clock(token)), DefinitionError::Clock, "{token}");
    }
    let longer = "9".repeat(60);
    for token in [
        "0",
        "-1",
        "1.5",
        "300.0",
        "3e2",
        "\"300\"",
        "null",
        "true",
        "[300]",
        "{}",
        "9223372036854775808",
        "18446744073709551615",
        &longer,
    ] {
        assert_eq!(refusal(&on_size(token)), DefinitionError::MaxAge, "{token}");
        assert_eq!(
            refusal(&on_clock(token)),
            DefinitionError::MaxAge,
            "{token}"
        );
    }
    assert_eq!(
        DefinitionError::MaxAge.to_string(),
        "maximum age must be a positive whole number of seconds in range"
    );
    // The optional member neither stands in for a required one nor opens the object.
    let kind = "\"type\": \"int\", \"unit\": \"bytes\"";
    let no_unit = edit(OPS, kind, "\"type\": \"int\"");
    assert_eq!(refusal(&no_unit), DefinitionError::MissingMember);
    let misspelled = edit(OPS, "max_age_seconds", "max_age");
    assert_eq!(refusal(&misspelled), DefinitionError::UnknownMember);
}

#[test]
fn the_shipped_definitions_keep_their_digests_and_have_no_limit() {
    for (id, body, digest) in [
        (
            "mail.delivery.v1",
            include_str!("../../../docs/examples/domain-profiles/mail-v1.json"),
            "sha256:31fb6da0c5ad54c5366e906412122a831d573ca782203cb0ff8b64875586ddd2",
        ),
        (
            "object.storage.v1",
            include_str!("../../../docs/examples/domain-profiles/object-storage-v1.json"),
            "sha256:4464f6d1228ce980dc9dee65ab24f03dbe4a920364364b30419f35fcaab7453a",
        ),
    ] {
        let reference = ProfileRef::new(id, ProfileDigest::parse(digest).unwrap()).unwrap();
        let registry = ProfileRegistry::build(&[(reference.clone(), body.as_bytes())]).unwrap();
        let facts = registry.resolve(&reference).unwrap().facts();
        assert_eq!(facts.len(), 1);
        assert!(facts.values().all(|fact| fact.max_age_seconds.is_none()));
    }
}

#[test]
fn every_defect_refuses_the_permitted_control_with_its_own_reason() {
    assert_eq!(Case::control().decide_v1(), PERMIT);
    for defect in vocabulary_defects().iter().chain(&fact_defects()) {
        let decided = defect.case.decide_v1();
        assert_eq!(decided, defect.expected(), "{}", defect.name);
    }
}

#[test]
fn several_items_of_one_field_are_judged_together_in_every_order() {
    let base = Case::control();
    let aged = |value: i64, producer, observed_at| {
        let mut seen = base.observation("m.size", size(value), producer);
        seen.observed_at = observed_at;
        Supplied::Observed(seen)
    };
    let now = |value, producer| aged(value, producer, NOW);
    let (old, ahead) = (NOW - 300, NOW + 1);
    let (claim, unknown) = (Supplied::Unverified, Supplied::Unknown);
    let twice = Some(Code::DuplicateObservation);
    let conflict = Some(Code::FactConflict);
    let third = || now(32, "probe");
    for (items, code) in [
        (vec![now(32, "gateway"), now(32, "meter")], None),
        (vec![now(32, "gateway"), now(32, "meter"), third()], None),
        // Both values satisfy the grant, and still nobody can say which one is true.
        (vec![now(32, "gateway"), now(33, "meter")], conflict),
        (
            vec![now(33, "gateway"), now(32, "meter"), third()],
            conflict,
        ),
        // A good observation does not make up for a bad one beside it.
        (
            vec![now(32, "gateway"), aged(32, "meter", old)],
            Some(Code::FactStale),
        ),
        (
            vec![now(32, "gateway"), aged(32, "meter", ahead)],
            Some(Code::FactFuture),
        ),
        (
            vec![now(32, "gateway"), now(32, "stranger")],
            Some(Code::FactProducer),
        ),
        (
            vec![now(32, "gateway"), unknown.clone()],
            Some(Code::FactUnknown),
        ),
        // An ignored insertion error does not hide the second item, even an identical one.
        (vec![now(32, "gateway"), now(32, "gateway")], twice),
        (vec![now(32, "gateway"), now(33, "gateway")], twice),
        (
            vec![now(32, "gateway"), now(32, "meter"), now(32, "gateway")],
            twice,
        ),
        (vec![claim.clone(), claim.clone()], twice),
        (vec![unknown.clone(), unknown.clone()], twice),
        (vec![now(32, "gateway"), claim.clone()], twice),
        (vec![unknown, claim], twice),
        // Two defects at once.
        (
            vec![aged(32, "gateway", old), aged(32, "meter", ahead)],
            Some(Code::FactFuture),
        ),
        (
            vec![now(32, "gateway"), now(33, "meter"), aged(32, "probe", old)],
            Some(Code::FactStale),
        ),
    ] {
        let expected = code.map_or(PERMIT, |code| refused(code, Some(0), Some("m.size")));
        let mut case = Case::control().without("m.size");
        for item in &items {
            case = case.with("m.size", item.clone());
        }
        for order in case.orders() {
            assert_eq!(order.decide_v1(), expected, "{items:?}");
        }
    }
}

#[test]
fn equal_decimals_agree_whatever_their_scale() {
    let priced = |mantissa, scale| {
        let second = Decimal::new(mantissa, scale).unwrap();
        assert_eq!(second.scale(), scale);
        let case = Case::control().seen("a.amount", Scalar::Decimal(second), "bank");
        case.decide_v1()
    };
    for (mantissa, scale) in [(15, 1), (150, 2), (1500, 3)] {
        assert_eq!(priced(mantissa, scale), PERMIT, "{mantissa} at {scale}");
    }
    let conflict = refused(Code::FactConflict, Some(1), Some("a.amount"));
    assert_eq!(priced(1501, 3), conflict);
}

#[test]
fn items_no_grant_needs_are_never_read() {
    let claimed = Case::control()
        .with("context.time", Supplied::Unverified)
        .with("context.time", Supplied::Unknown)
        .with("b.other", Supplied::Unknown)
        .seen("b.other", Scalar::Bool(true), "stranger");
    assert_eq!(claimed.decide_v1(), PERMIT);
}

#[test]
fn a_host_can_record_every_item_it_supplied() {
    let case = Case::control()
        .seen("m.size", size(33), "meter")
        .seen("m.size", size(32), "gateway")
        .with("m.size", Supplied::Unknown);
    let mut expected = case.items.clone();
    expected.sort_by_key(|(field, _)| *field);
    let facts = case.facts();
    let kept: Vec<_> = facts
        .iter()
        .map(|(field, item)| (field, item.clone()))
        .collect();
    assert_eq!(kept, expected);
}

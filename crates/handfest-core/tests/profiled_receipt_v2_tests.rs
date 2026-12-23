//! Version 2 profiled decisions: agreement with version 1, the documented evidence digest, supply
//! order, precedence, the refusal before the observations, and frozen frames (HF-202).

use handfest_core as fixture_types;

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared test fixtures and wire vectors"
)]
#[path = "common/receipt_v2_oracle.rs"]
mod support;

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared profiled cases"
)]
#[path = "common/profiled_cases.rs"]
mod cases;

#[path = "common/profiled_oracle.rs"]
mod oracle;

use std::collections::BTreeMap;

use cases::{
    fact_defects, key, proof, signed_defects, size, usd, vocabulary_defects, Case, Defect, END, NOW,
};
use handfest_core::ast::{ActorDecl, Decimal, Scalar};
use handfest_core::gate::{authorize_v2, ProfiledDecisionV2, VerifiedFacts, VerifiedRevocation};
use handfest_core::profile::{
    ProfileDigest, ProfileObservation, ProfileRefusalCode as Code, Supplied,
};
use handfest_core::receipt::{
    EvidenceState, ReceiptCursor, ReceiptInput, ReceiptV2, VerdictV2, VerifiedVerdict,
};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, Verdict};
use oracle::Reached;
use support::wire::{self, OracleChargeGroup, OracleFrameInput, OracleSum, OracleVerdict};

fn evidence(decision: &ProfiledDecisionV2) -> [u8; 32] {
    let EvidenceState::Evaluated(digest) = decision.receipt.evidence() else {
        panic!("a profiled decision is always evaluated");
    };
    digest.0
}

/// The complete frame, written down from the reference: only typed inputs come from the case.
fn frame(case: &Case, verdict: OracleVerdict, reached: Reached<'_>) -> Vec<u8> {
    let mut charges = Vec::new();
    if verdict == OracleVerdict::Permit {
        // One call on every grant, and the observed amount on the child, which alone sums it.
        let amount = OracleSum::new("USD", "a.amount", "1.5");
        charges = vec![(case.id(0).0, vec![]), (case.id(1).0, vec![amount])];
        charges.sort_by_key(|(id, _)| *id);
    }
    let request = &case.request;
    let input = OracleFrameInput {
        prev: case.prev.map(|hash| hash.0),
        chain_ids: vec![case.id(0).0, case.id(1).0],
        actor_scheme: request.actor_key.scheme().into(),
        actor_value: request.actor_key.value().into(),
        action: request.action.clone(),
        resource_kind: request.resource_kind.clone(),
        resource_id: request.resource_id.clone(),
        timestamp: case.now,
        verdict,
        charges: charges
            .into_iter()
            .map(|(mandate_id, sums)| OracleChargeGroup {
                mandate_id,
                calls: 1,
                sums,
            })
            .collect(),
        evidence: Some(oracle::digest(case, reached)),
    };
    wire::encode_v2_frame(&input).0
}

/// Requires the version 1 outcome and the independently encoded frame.
#[track_caller]
fn check(name: &str, case: &Case, byte: Option<u8>, reached: Reached<'_>) {
    let decision = case.decide_v2();
    let outcome = (decision.verdict.clone(), decision.refusal.clone());
    assert_eq!(outcome, case.decide_v1(), "{name}");
    let verdict = byte.map_or(OracleVerdict::Permit, OracleVerdict::Deny);
    let encoded = decision.receipt.encode();
    assert_eq!(encoded, frame(case, verdict, reached), "{name}");
    assert_eq!(ReceiptV2::decode(&encoded).unwrap(), decision.receipt);
}

#[test]
fn a_permit_has_the_documented_digest_and_charges_the_observed_amount() {
    let control = Case::control();
    check("control", &control, None, Reached::Leaf(Some(3)));
    assert_eq!(control.decide_v2().verdict, Verdict::Permit);
    // Earlier consumption is read as it is, and only this decision's increment is charged.
    let mut used = control;
    let id = used.id(1);
    used.usage.set_calls(id, 2);
    let earlier = Decimal::parse("7.5").unwrap();
    used.usage.set_sum(id, "USD", "a.amount", earlier);
    check("used", &used, None, Reached::Leaf(Some(3)));
}

#[test]
fn every_defect_has_its_reason_code_and_documented_digest_and_charges_nothing() {
    let refuses = |row: &Defect, reached: Reached<'_>| {
        assert_eq!(row.case.decide_v1(), row.expected(), "{}", row.name);
        check(row.name, &row.case, Some(row.byte), reached);
        let receipt = row.case.decide_v2().receipt;
        assert!(receipt.charges().is_empty(), "{}", row.name);
        let VerdictV2::Deny(code) = receipt.verdict() else {
            panic!("{} was permitted", row.name);
        };
        assert_eq!(code.as_u8(), row.byte, "{}", row.name);
    };
    for row in vocabulary_defects() {
        refuses(&row, Reached::Vocabulary);
    }
    for row in fact_defects() {
        refuses(&row, Reached::Field(row.field.unwrap()));
    }
    for row in signed_defects() {
        let last = match row.byte {
            20 | 21 => Some(2),
            25..=28 => Some(3),
            _ => None,
        };
        refuses(&row, Reached::Leaf(last));
    }
}

fn revoked(case: &mut Case) {
    let actor = ActorDecl::new(ActorKind::Org, "A", key(1), BTreeMap::new()).unwrap();
    let target = RevocationTarget::Mandate(case.id(0));
    let ast = RevocationAst::new(actor, target, 1_000, None).unwrap();
    let revocation = VerifiedRevocation::legacy(ast, proof(&key(1), 1_000, 2_000));
    case.revocations.insert(revocation).unwrap();
}

/// Refusals that concern proof, actor, revocation or request syntax, with their byte.
fn preconditions() -> Vec<(&'static str, u8, Case)> {
    let changed = |change: fn(&mut Case)| {
        let mut case = Case::control();
        change(&mut case);
        case
    };
    let ask = |action, kind, id| Case::control().asking(action, kind, id);
    let stranger = changed(|case| case.request.actor_key = key(9));
    vec![
        ("expired chain", 6, changed(|case| case.now = END)),
        ("other actor", 8, stranger),
        ("revoked chain", 9, changed(revoked)),
        ("bad action", 11, ask("mail.*", "mailbox", "org/a")),
        ("bad kind", 12, ask("mail.send", "bad.kind", "org/a")),
        ("bad ID", 13, ask("mail.send", "mailbox", "org\n/a")),
    ]
}

#[test]
fn a_refusal_before_request_syntax_adds_no_profile_entry_and_is_not_blinded() {
    for (name, byte, case) in preconditions() {
        let decision = case.decide_v2();
        assert_eq!(decision.refusal, None, "{name}");
        let VerdictV2::Deny(code) = decision.receipt.verdict() else {
            panic!("{name} was permitted");
        };
        assert_eq!(code.as_u8(), byte, "{name}");
        let mut blinded = case.clone();
        blinded.blinding = [0xB2; 32];
        assert_eq!(blinded.decide_v2(), decision, "{name}");
        if byte == 8 {
            check(name, &case, Some(byte), Reached::Actor);
        }
    }
}

#[test]
fn the_early_refusal_is_the_full_decision_and_reads_no_facts_or_usage() {
    let vocabulary = vocabulary_defects().into_iter();
    let mut early = preconditions();
    early.extend(vocabulary.map(|row| (row.name, row.byte, row.case)));
    for (name, _, case) in early {
        let refusal = case.refuse_early().unwrap_or_else(|| panic!("{name}"));
        assert_ne!(refusal.verdict, Verdict::Permit, "{name}");
        assert_eq!(refusal, case.decide_v2(), "{name}");
        let bytes = refusal.receipt.encode();
        assert_eq!(bytes, case.decide_v2().receipt.encode(), "{name}");
        // Neither defective facts nor exhausted usage changes any of it.
        let mut spoiled = case
            .without("m.size")
            .with("a.amount", Supplied::Unverified);
        for hop in [0, 1] {
            let id = spoiled.id(hop);
            spoiled.usage.set_calls(id, u64::MAX);
        }
        assert_eq!(spoiled.refuse_early().as_ref(), Some(&refusal), "{name}");
        assert_eq!(spoiled.decide_v2(), refusal, "{name}");
    }
    // Later refusals are not its business, and its silence is not a permit.
    assert_eq!(Case::control().refuse_early(), None);
    for row in fact_defects().iter().chain(&signed_defects()) {
        assert_eq!(row.case.refuse_early(), None, "{}", row.name);
        assert_ne!(
            row.case.decide_v2().verdict,
            Verdict::Permit,
            "{}",
            row.name
        );
    }
}

#[test]
fn every_bound_part_changes_the_digest_and_an_unread_field_does_not() {
    type Change = fn(&mut ProfileObservation);
    let digest = |case: &Case| evidence(&case.decide_v2());
    let control = Case::control();
    let size_with = |change: Change| Case::control().alter("m.size", change);
    let mut blinded = control.clone();
    blinded.blinding[31] ^= 1;
    let agreed = Case::control().seen("m.size", size(32), "meter");
    // Parts that can differ between two permits.
    for (part, case) in [
        ("blinding", blinded),
        ("value", size_with(|seen| seen.value = size(33))),
        ("source", size_with(|seen| seen.producer = "meter".into())),
        ("time", size_with(|seen| seen.observed_at += 1)),
        ("host limit", size_with(|seen| seen.max_age_seconds += 1)),
        ("second source", agreed),
    ] {
        assert_eq!(case.decide_v2().verdict, Verdict::Permit, "{part}");
        assert_ne!(digest(&case), digest(&control), "{part}");
    }
    // Parts that can only differ between two refusals of one code.
    let units: [Change; 2] = [
        |seen| seen.unit = None,
        |seen| seen.unit = Some("kilobytes".into()),
    ];
    let kinds: [Change; 2] = [
        |seen| seen.resource_kind = "object".into(),
        |seen| seen.resource_kind = "printer".into(),
    ];
    let ids: [Change; 2] = [
        |seen| seen.resource_id = "org/b".into(),
        |seen| seen.resource_id = "org/c".into(),
    ];
    let profiles: [Change; 2] = [
        |seen| seen.profile = ProfileDigest::sha256(b"one"),
        |seen| seen.profile = ProfileDigest::sha256(b"two"),
    ];
    for (code, changes) in [
        (Code::FactUnit, units),
        (Code::FactResource, kinds),
        (Code::FactResource, ids),
        (Code::FactProfile, profiles),
    ] {
        let [one, two] = changes.map(size_with);
        for case in [&one, &two] {
            assert_eq!(case.decide_v2().refusal.unwrap().code, code);
        }
        assert_ne!(digest(&one), digest(&two), "{code:?}");
    }
    // What the decision does not read, it does not bind.
    let unread = Case::control()
        .with("b.other", Supplied::Unverified)
        .with("context.time", Supplied::Unknown);
    assert_eq!(unread.decide_v2(), control.decide_v2());
    let stopped = Case::control().without("a.amount");
    let later = stopped
        .clone()
        .alter("m.size", |seen| seen.value = size(33));
    assert_eq!(stopped.decide_v2().refusal.unwrap().code, Code::FactMissing);
    assert_eq!(later.decide_v2(), stopped.decide_v2());
}

#[test]
fn supply_order_leaves_no_trace_in_the_receipt() {
    let base = Case::control().without("m.size");
    let seen = |value, producer| {
        let seen = base.observation("m.size", size(value), producer);
        Supplied::Observed(seen)
    };
    for (items, code) in [
        (
            vec![seen(32, "gateway"), seen(32, "meter"), seen(32, "probe")],
            None,
        ),
        (
            vec![seen(33, "gateway"), seen(32, "meter"), seen(32, "probe")],
            Some(47),
        ),
        (
            vec![seen(32, "gateway"), seen(32, "meter"), seen(32, "gateway")],
            Some(36),
        ),
        (
            vec![seen(32, "gateway"), Supplied::Unknown, Supplied::Unverified],
            Some(36),
        ),
        (
            vec![seen(32, "gateway"), seen(32, "meter"), Supplied::Unknown],
            Some(38),
        ),
    ] {
        let mut case = base.clone();
        for item in items {
            case = case.with("m.size", item);
        }
        let reached = match code {
            None => Reached::Leaf(Some(3)),
            Some(_) => Reached::Field("m.size"),
        };
        check("first order", &case, code, reached);
        let first = case.decide_v2();
        let orders = case.orders();
        assert_eq!(orders.len(), 120);
        for order in orders {
            assert_eq!(order.decide_v2().receipt.encode(), first.receipt.encode());
        }
    }
}

/// The fourteen adjacent pairs of the failure table that one request can violate together. The
/// other three exclude each other: a gate without context checks no vocabulary, an absent field has
/// no second item, and an unverified claim beside an unknown answer is itself a duplicate.
#[test]
fn of_two_adjacent_defects_the_earlier_one_gives_the_reason() {
    type Change = fn(&mut ProfileObservation);
    let ask = |action, kind, id| Case::control().asking(action, kind, id);
    let bare = || Case::control().without("m.size");
    let both = |change: Change| Case::control().alter("m.size", change);
    let stale_probe = || {
        let mut seen = Case::control().observation("m.size", size(32), "probe");
        seen.observed_at -= 300;
        Supplied::Observed(seen)
    };
    let claims = bare().with("m.size", Supplied::Unverified);
    let claims = claims.with("m.size", Supplied::Unverified);
    let unknown = Case::control().with("m.size", Supplied::Unknown);
    let pairs = [
        (31, ask("mail.purge", "printer", "org/a")),
        (32, ask("mail.send", "printer", "org/a")),
        (33, ask("mail.send", "object", "other/a")),
        (34, ask("mail.send", "mailbox", "other/a").without("m.size")),
        (36, claims),
        (
            38,
            unknown.alter("m.size", |seen| seen.producer = "stranger".into()),
        ),
        (
            39,
            both(|seen| {
                seen.producer = "stranger".into();
                seen.profile = ProfileDigest::sha256(b"other");
            }),
        ),
        (
            40,
            both(|seen| {
                seen.profile = ProfileDigest::sha256(b"other");
                seen.resource_id = "org/b".into();
            }),
        ),
        (
            41,
            both(|seen| {
                seen.resource_id = "org/b".into();
                seen.value = Scalar::Str("a\nb".into());
            }),
        ),
        (42, both(|seen| seen.value = Scalar::Str("a\nb".into()))),
        (
            43,
            both(|seen| {
                seen.value = usd("32.0");
                seen.unit = None;
            }),
        ),
        (
            44,
            both(|seen| {
                seen.unit = None;
                seen.observed_at = NOW + 1;
            }),
        ),
        (
            45,
            both(|seen| seen.observed_at = NOW + 1).with("m.size", stale_probe()),
        ),
        (
            46,
            Case::control()
                .seen("m.size", size(33), "meter")
                .with("m.size", stale_probe()),
        ),
    ];
    let mut bytes = Vec::new();
    for (byte, case) in pairs {
        let reached = match byte {
            31..=34 => Reached::Vocabulary,
            _ => Reached::Field("m.size"),
        };
        for order in case.orders() {
            check(&format!("code {byte}"), &order, Some(byte), reached);
        }
        bytes.push(byte);
    }
    assert_eq!(
        bytes,
        [31, 32, 33, 34, 36, 38, 39, 40, 41, 42, 43, 44, 45, 46]
    );
}

/// One production frame for every code from 30 to 47, in code order. Each starts a chain, so that a
/// fresh cursor of any reader gets as far as its code.
fn new_frames() -> Vec<(u8, Vec<u8>)> {
    let control = Case::control();
    let context = authorize_v2(
        &control.chain,
        &control.request,
        &VerifiedFacts::new(),
        &control.usage,
        control.now,
        None,
    );
    let mut frames = BTreeMap::from([(30, context.encode())]);
    for row in vocabulary_defects().iter().chain(&fact_defects()) {
        let mut first = row.case.clone();
        first.prev = None;
        let frame = first.decide_v2().receipt.encode();
        frames.entry(row.byte).or_insert(frame);
    }
    frames.into_iter().collect()
}

#[test]
fn every_new_code_keeps_its_frozen_frame() {
    let frozen: Vec<(u8, String)> = include_str!("fixtures/hf202_code_frames.txt")
        .lines()
        .map(|line| {
            let (code, frame) = line.split_once(' ').unwrap();
            (code.parse().unwrap(), frame.to_string())
        })
        .collect();
    let codes: Vec<_> = frozen.iter().map(|(code, _)| *code).collect();
    assert_eq!(codes, (30..=47).collect::<Vec<_>>());
    for ((byte, frame), (_, expected)) in new_frames().into_iter().zip(&frozen) {
        assert_eq!(wire::to_lower_hex(&frame), *expected, "code {byte}");
        // This reader accepts it, as the first receipt of a chain and as the denial it is.
        let mut cursor = ReceiptCursor::new();
        let view = cursor.append(ReceiptInput::V2(&frame)).unwrap();
        assert_eq!(cursor.last_hash(), Some(view.receipt_hash()));
        let VerifiedVerdict::V2(VerdictV2::Deny(code)) = view.verdict() else {
            panic!("code {byte} was permitted");
        };
        assert_eq!(code.as_u8(), byte);
    }
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|part| part == needle)
}

/// Synthetic canaries in every value position and in the blinding value. The one value a receipt
/// publishes is the declared sum of a permit.
#[test]
fn no_receipt_reason_error_or_debug_output_shows_a_value_or_the_blinding() {
    const SIZE: i64 = 7_123_456_789;
    let blinding: [u8; 32] = std::array::from_fn(|at| 0xC0 + u8::try_from(at).unwrap());
    let texts = ["canary-name-5520", "7123456789", "6.417", "c0c1c2c3"];
    let raw = [b"canary-name-5520".to_vec(), SIZE.to_be_bytes().to_vec()];
    let raw = [&raw[..], &[blinding.to_vec()]].concat();
    let mut listed = format!("{blinding:?}");
    listed.truncate(listed.len() / 2);
    let silent = |case: &Case, byte: Option<u8>| {
        let decision = case.decide_v2();
        let (verdict, refusal) = case.decide_v1();
        let frame = decision.receipt.encode();
        let shown = refusal.map(|refusal| format!("{refusal} {refusal:?}"));
        let blinding = handfest_core::receipt::EvidenceBlinding::new(case.blinding);
        let facts = case.facts();
        let mut text = format!("{shown:?} {verdict:?} {blinding:?} {facts:?} {facts:#?}");
        for (_, item) in &case.items {
            text += &format!("{item:?} {item:#?}");
        }
        text += &format!("{decision:?} {decision:#?}");
        text += &wire::to_lower_hex(&frame);
        for canary in texts {
            assert!(!text.contains(canary), "{canary} in {text}");
        }
        assert!(!text.contains(&listed), "{text}");
        for canary in &raw {
            assert!(!holds(&frame, canary), "raw {canary:?}");
            assert!(
                !text.contains(&wire::to_lower_hex(canary)),
                "hex {canary:?}"
            );
        }
        assert_eq!(decision.receipt.charges().is_empty(), byte.is_some());
    };
    let mut control = Case::control().without("a.amount");
    control = control.seen("a.amount", usd("6.417"), "billing");
    control = control.alter("m.name", |seen| {
        seen.value = Scalar::Str("abcanary-name-5520".into());
    });
    control.blinding = blinding;
    silent(&control, None);
    // The predicate on a value, the sum of a value, its validity, and its agreement.
    let large = control
        .clone()
        .alter("m.size", |seen| seen.value = size(SIZE));
    silent(&large, Some(19));
    let mut spent = control.clone();
    let id = spent.id(1);
    let earlier = Decimal::parse("8.0").unwrap();
    spent.usage.set_sum(id, "USD", "a.amount", earlier);
    silent(&spent, Some(28));
    let invalid = control.clone().alter("m.name", |seen| {
        seen.value = Scalar::Str("canary-name-5520\n".into());
    });
    silent(&invalid, Some(42));
    silent(
        &control.clone().seen("m.size", size(SIZE), "meter"),
        Some(47),
    );
    let twice = control.clone().seen("m.size", size(SIZE), "gateway");
    silent(&twice, Some(36));
    // The error of the ignored duplicate names only its field.
    let mut facts = control.facts();
    let again = control.observation("m.size", size(SIZE), "gateway");
    let error = facts.insert_verified("m.size", again).unwrap_err();
    let shown = format!("{error} {error:?}");
    assert!(shown.contains("m.size") && !shown.contains("7123456789"));

    let mut other = control.clone();
    other.blinding[31] ^= 1;
    assert_ne!(evidence(&control.decide_v2()), evidence(&other.decide_v2()));
}

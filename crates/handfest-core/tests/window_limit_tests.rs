//! Limits over a period of time: their text, their counting rule and their judgment.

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

use cases::Case;
use handfest_core::ast::{
    AstError, Decimal, HandfestAst, HandfestAstBuilder, MandateId, Quota, Scalar,
    MAX_RFC3339_TIMESTAMP,
};
use handfest_core::cnl::{parse_canonical, parse_mandate, render_canonical, ParseError};
use handfest_core::gate::{
    authorize, authorize_v2_with_reason, ActionRequest, QuotaSnapshot, RevocationSnapshot,
    VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
};
use handfest_core::receipt::{EvidenceState, ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::window::{WindowError, WindowTally};
use handfest_core::{AssuranceLevel, Verdict};
use support::fixtures::IndepEvidence;
use support::wire::{
    encode_v2_frame, two_sum_vector_input, OracleChargeGroup, OracleFrameInput, OracleSum,
};

const NOW: i64 = 1_764_000_000;
const FIELD: &str = "payment.amount";

/// A root grant with `limits` after its `ON` line.
fn root_text(limits: &str) -> String {
    format!(
        "HANDFEST v1\nFROM org \"acme\" (key: ed25519:aaaa)\nTO agent \"lead\" (key: ed25519:bbbb)\nDELEGATION max 1 hop\nALLOW pay.send\nON account \"ops-*\"\n{limits}"
    )
}

fn root(limits: &str) -> HandfestAst {
    parse_mandate(&root_text(limits)).unwrap()
}

/// Periods as a draft may spell them, their canonical spelling and their seconds.
const PERIODS: [(&str, &str, u32); 21] = [
    ("1 second", "1 second", 1),
    ("1 seconds", "1 second", 1),
    ("59 seconds", "59 seconds", 59),
    ("60 seconds", "1 minute", 60),
    ("61 seconds", "61 seconds", 61),
    ("2 minute", "2 minutes", 120),
    ("59 minutes", "59 minutes", 3_540),
    ("60 minutes", "1 hour", 3_600),
    ("61 minutes", "61 minutes", 3_660),
    ("3599 seconds", "3599 seconds", 3_599),
    ("3601 seconds", "3601 seconds", 3_601),
    ("90 minutes", "90 minutes", 5_400),
    ("01 hours", "1 hour", 3_600),
    ("23 hours", "23 hours", 82_800),
    ("24 hours", "1 day", 86_400),
    ("25 hour", "25 hours", 90_000),
    ("36 hours", "36 hours", 129_600),
    ("1 days", "1 day", 86_400),
    ("366 day", "366 days", 31_622_400),
    ("31622399 seconds", "31622399 seconds", 31_622_399),
    ("31622400 seconds", "366 days", 31_622_400),
];

#[test]
fn hf206_canonical_text_round_trips() {
    for (draft, canonical, seconds) in PERIODS {
        for bound in ["1 call", "5 calls", "50.0 USD sum(payment.amount)"] {
            let ast = root(&format!("LIMIT {bound} in any {draft}\n"));
            let text = root_text(&format!("LIMIT {bound} in any {canonical}\n"));
            assert_eq!(render_canonical(&ast), text);
            assert_eq!(parse_canonical(&text).unwrap(), ast);
            let [limit] = ast.limits() else {
                panic!("one line is one limit");
            };
            assert_eq!(limit.window().unwrap().seconds(), seconds, "{draft}");
            if draft != canonical {
                let signed = root_text(&format!("LIMIT {bound} in any {draft}\n"));
                let expected = ParseError::NonCanonical { expected: text };
                assert_eq!(parse_canonical(&signed), Err(expected));
            }
        }
    }

    // Lifetime lines first and in their own order, then calls, then sums, shorter periods first.
    let shuffled = "LIMIT 9.0 EUR sum(payment.amount) in any 1 day
  AND 1.0 USD sum(payment.fee) in any 24 hours
  AND 8.50 USD sum(payment.amount) in any 86400 seconds
  AND 2.0 USD sum(payment.fee) in any 1 minute
  AND 7 calls in any 1 day
  AND 1 calls in any 60 minutes
  AND 1 call in any 1 hour
  AND 9 calls in any 1 second
  AND 50.0 USD sum(payment.amount)
  AND 100 calls\n";
    let ordered = "LIMIT 100 calls
  AND 50.0 USD sum(payment.amount)
  AND 9 calls in any 1 second
  AND 1 call in any 1 hour
  AND 7 calls in any 1 day
  AND 2.0 USD sum(payment.fee) in any 1 minute
  AND 9.0 EUR sum(payment.amount) in any 1 day
  AND 8.5 USD sum(payment.amount) in any 1 day
  AND 1.0 USD sum(payment.fee) in any 1 day\n";
    let ast = root(shuffled);
    assert_eq!(render_canonical(&ast), root_text(ordered));
    assert_eq!(parse_canonical(&root_text(ordered)).unwrap(), ast);
    assert_eq!(ast.mandate_id(), root(ordered).mandate_id());
    assert_ne!(
        root("LIMIT 5 calls in any 1 hour\n").mandate_id(),
        root("LIMIT 5 calls\n").mandate_id()
    );
}

#[test]
fn hf206_non_canonical_spellings() {
    const RANGE: &str = "is not between 1 second and 366 days";
    const WHOLE: &str = "is not a whole number of units";
    const UNIT: &str = "has no unit second, minute, hour or day";
    const ZERO: &str = "limit over a period must be above zero";
    const TWICE: &str = "two different limits for one measure in any 1 hour";

    let periods = [
        ("0 seconds", RANGE),
        ("367 days", RANGE),
        ("31622401 seconds", RANGE),
        ("4294967297 seconds", RANGE),
        ("18446744073709551615 days", RANGE),
        ("18446744073709551616 days", WHOLE),
        ("1.5 hours", WHOLE),
        ("-1 hours", WHOLE),
        ("1 week", UNIT),
        ("1 month", UNIT),
        ("1 Hour", UNIT),
    ]
    .map(|(period, fault)| {
        let limit = format!("5 calls in any {period}");
        (limit, format!("period '{period}' {fault}"))
    });
    let bounds = [
        ("0 calls in any 1 hour", ZERO),
        ("0.0 USD sum(payment.amount) in any 1 hour", ZERO),
        ("0.00 USD sum(payment.amount) in any 1 hour", ZERO),
        (
            "5 calls in any 1 hour\n  AND 6 calls in any 60 minutes",
            TWICE,
        ),
        (
            "1.0 USD sum(a.b) in any 1 hour\n  AND 2.0 USD sum(a.b) in any 1 hour",
            TWICE,
        ),
        (
            "5 calls in any 1 hour\n  AND 6 calls in any 1 day\n  AND 4 calls in any 1 hour",
            TWICE,
        ),
    ]
    .map(|(limit, fault)| (limit.to_string(), fault.to_string()));
    for (limits, message) in periods.into_iter().chain(bounds) {
        let text = root_text(&format!("LIMIT {limits}\n"));
        for parsed in [parse_mandate(&text), parse_canonical(&text)] {
            let Err(ParseError::Ast { error, .. }) = parsed else {
                panic!("'{limits}' must be refused as a limit: {parsed:?}");
            };
            assert_eq!(error, AstError::InvalidQuota(message.clone()), "{limits}");
        }
    }

    // Anything that is not the clause is trailing text, as before.
    let malformed = [
        (
            "5 calls per 1 hour",
            "unexpected trailing text 'per 1 hour'",
        ),
        (
            "5 calls inany 1 hour",
            "unexpected trailing text 'inany 1 hour'",
        ),
        (
            "5.0 USD sum(a.b)in any 1 hour",
            "unexpected trailing text 'in any 1 hour'",
        ),
        ("5 calls in", "expected space"),
        ("5 calls in 1 hour", "expected 'any'"),
        ("5 calls in any1 hour", "expected space"),
        ("5 calls in any 1hour", "expected space"),
        (
            "5 calls in any 1 hour UTC",
            "unexpected trailing text 'UTC'",
        ),
    ];
    for (limit, message) in malformed {
        let text = root_text(&format!("LIMIT {limit}\n"));
        let expected = ParseError::Syntax {
            line: 7,
            message: message.into(),
        };
        assert_eq!(parse_mandate(&text), Err(expected), "{limit}");
    }

    // A draft may space the clause out. The signed text may not.
    let spaced = root_text("LIMIT 5 calls  in  any  1  hour \n");
    let expected = root_text("LIMIT 5 calls in any 1 hour\n");
    assert_eq!(render_canonical(&parse_mandate(&spaced).unwrap()), expected);
    assert_eq!(
        parse_canonical(&spaced),
        Err(ParseError::NonCanonical { expected })
    );
}

#[test]
fn hf206_built_limits_obey_the_text_rules() {
    let build = |limits: &[Quota]| {
        HandfestAstBuilder {
            limits: limits.to_vec(),
            ..root("").into_builder()
        }
        .build()
    };
    let parsed = root("LIMIT 1.5 USD sum(a.b) in any 1 hour\n");
    let Quota::WindowSum { window, .. } = parsed.limits()[0] else {
        panic!("a sum over a period");
    };
    let sum = |(mantissa, scale): (i128, u8), unit: &str, field: &str| Quota::WindowSum {
        window,
        unit: unit.into(),
        field: field.into(),
        max: Decimal::new(mantissa, scale).unwrap(),
    };
    // Equal amounts with other scales are one limit. Another unit or field is another measure.
    let same = [sum((150, 2), "USD", "a.b"), sum((15, 1), "USD", "a.b")];
    assert_eq!(build(&same).unwrap(), parsed);
    let others = [
        sum((15, 1), "USD", "a.b"),
        sum((2, 0), "EUR", "a.b"),
        sum((2, 0), "USD", "a.c"),
    ];
    assert_eq!(build(&others).unwrap().limits().len(), 3);

    let invalid = |detail: &str| Err(AstError::InvalidQuota(detail.into()));
    assert_eq!(
        build(&[sum((0, 0), "USD", "a.b")]),
        invalid("limit over a period must be above zero")
    );
    assert_eq!(
        build(&[sum((-1, 0), "USD", "a.b")]),
        invalid("sum quota bound must be non-negative")
    );
    assert_eq!(
        build(&[sum((1, 0), "US D", "a.b")]),
        Err(AstError::InvalidIdent("US D".into()))
    );
    assert_eq!(
        build(&[sum((1, 0), "USD", "a..b")]),
        Err(AstError::InvalidFieldPath("a..b".into()))
    );
}

/// Permits and the time of each, in the order a ledger would hold them.
struct Host {
    chain: Vec<VerifiedMandate>,
    receipts: Vec<ReceiptV2>,
}

fn verified(ast: HandfestAst) -> VerifiedMandate {
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".into(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: 0,
        valid_until: MAX_RFC3339_TIMESTAMP,
    };
    VerifiedMandate::legacy(ast, proof)
}

fn facts(amount: &str) -> VerifiedFacts {
    VerifiedFacts::new().with(FIELD, Scalar::Decimal(dec(amount)))
}

fn dec(text: &str) -> Decimal {
    Decimal::parse(text).unwrap()
}

impl Host {
    fn new(limits: &str) -> Self {
        Self {
            chain: vec![verified(root(limits))],
            receipts: Vec::new(),
        }
    }

    fn chained(root_limits: &str, child_limits: &str) -> Self {
        let mut host = Self::new(root_limits);
        let parent = host.id(0);
        let text = format!(
            "HANDFEST v1\nPARENT {parent}\nFROM agent \"lead\" (key: ed25519:bbbb)\nTO agent \"bot\" (key: ed25519:cccc)\nDELEGATION max 0 hops\nALLOW pay.send\nON account \"ops-*\"\n{child_limits}"
        );
        host.chain.push(verified(parse_mandate(&text).unwrap()));
        host
    }

    fn id(&self, hop: usize) -> MandateId {
        self.chain[hop].ast.mandate_id()
    }

    fn request(&self) -> ActionRequest {
        ActionRequest {
            actor_key: self.chain.last().unwrap().ast.to().key().clone(),
            action: "pay.send".into(),
            resource_kind: "account".into(),
            resource_id: "ops-1".into(),
        }
    }

    /// Lifetime usage and window usage of every mandate, both from the recorded receipts.
    fn usage(&self, now: i64) -> QuotaSnapshot {
        let mut tally = WindowTally::new(now, self.chain.iter().map(|one| &one.ast));
        let mut usage = QuotaSnapshot::new();
        for receipt in &self.receipts {
            tally.observe(receipt).unwrap();
            for group in receipt.charges() {
                let id = group.mandate_id();
                usage.set_calls(id, usage.calls_for(&id) + group.calls());
                for charge in group.sums() {
                    let sum = usage.sum_for(&id, charge.unit(), charge.field());
                    let sum = sum.checked_add(&charge.amount()).unwrap();
                    usage.set_sum(id, charge.unit(), charge.field(), sum);
                }
            }
        }
        tally.supply(&mut usage);
        usage
    }

    /// Decides one request at `NOW` on `usage` and records nothing.
    fn rule(&self, facts: &VerifiedFacts, usage: &QuotaSnapshot) -> (Verdict, ReceiptV2) {
        let revocations = RevocationSnapshot::new();
        let request = self.request();
        authorize_v2_with_reason(&self.chain, &request, facts, usage, &revocations, NOW, None)
    }

    /// Decides one request on the recorded history and records its receipt.
    fn ask(&mut self, now: i64, amount: &str) -> Verdict {
        let previous = self.receipts.last().map(ReceiptV2::receipt_hash);
        let (request, facts, usage) = (self.request(), facts(amount), self.usage(now));
        let (verdict, receipt) = authorize_v2_with_reason(
            &self.chain,
            &request,
            &facts,
            &usage,
            &RevocationSnapshot::new(),
            now,
            previous,
        );
        self.receipts.push(receipt);
        verdict
    }
}

fn denied(reason: String) -> Verdict {
    Verdict::Deny { reason }
}

#[test]
fn hf206_closed_edge() {
    for (period, seconds) in [("1 second", 1), ("1 hour", 3_600), ("366 days", 31_622_400)] {
        let mut calls = Host::new(&format!("LIMIT 2 calls in any {period}\n"));
        let mut sums = Host::new(&format!("LIMIT 0.3 USD sum({FIELD}) in any {period}\n"));
        for amount in ["0.1", "0.2"] {
            assert_eq!(calls.ask(NOW, amount), Verdict::Permit);
            assert_eq!(sums.ask(NOW, amount), Verdict::Permit);
        }
        let full = format!(
            "hop 0 ({}): call quota exhausted (2/2 in any {period})",
            calls.id(0)
        );
        let over = format!(
            "hop 0 ({}): sum quota exceeded for '{FIELD}' (0.4 USD > 0.3 USD in any {period})",
            sums.id(0)
        );
        for now in [NOW, NOW + seconds] {
            assert_eq!(calls.ask(now, "0.1"), denied(full.clone()));
            assert_eq!(sums.ask(now, "0.1"), denied(over.clone()));
        }
        // Denials count nowhere, and more than the whole period has passed.
        assert_eq!(calls.ask(NOW + seconds + 1, "0.1"), Verdict::Permit);
        assert_eq!(sums.ask(NOW + seconds + 1, "0.3"), Verdict::Permit);
        let still = sums.ask(NOW + seconds + 1, "0.1");
        assert_eq!(still, denied(over));
    }
}

/// Xorshift with a fixed seed.
struct Generator(u64);

impl Generator {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// What still counts for a request at `now`, by the text of the rule: every earlier permit whose
/// counted time is `now - window` or later. Written without the product's rule.
fn still_counts(permits: &[(i64, u64)], now: i64, window: i64) -> (u64, u64) {
    let counting = (0..permits.len()).filter(|at| {
        let counted_time = permits[..=*at].iter().map(|(time, _)| *time).max();
        counted_time.unwrap() >= now - window
    });
    counting.fold((0, 0), |(calls, tenths), at| {
        (calls + 1, tenths + permits[at].1)
    })
}

#[test]
fn hf206_generated_sequences_keep_every_window() {
    let limits = [(2, 7, 3), (5, 12, 10), (3, 9, 25)];
    let mut random = Generator(0x4846_3230_3621);
    let (mut permitted, mut refused, mut backwards) = (0, 0, 0);
    for (calls, tenths, window) in limits {
        for _ in 0..60 {
            let mut host = Host::new(&format!(
                "LIMIT {calls} calls in any {window} seconds\n  AND 0.{tenths:02} USD sum({FIELD}) in any {window} seconds\n"
            ));
            let mut permits: Vec<(i64, u64)> = Vec::new();
            let mut now = NOW;
            for _ in 0..30 {
                let step = i64::try_from(random.below(12)).unwrap();
                // Mostly forward, sometimes equal, sometimes back by more than a period.
                now += [step, 0, step, -3 * step][usize::try_from(random.below(4)).unwrap()];
                let amount = random.below(5);
                let (used, sum) = still_counts(&permits, now, window);
                let fits = used < calls && sum + amount <= tenths;
                let verdict = host.ask(now, &format!("0.{amount:02}"));
                assert_eq!(verdict == Verdict::Permit, fits, "{permits:?} at {now}");
                if fits {
                    permitted += 1;
                    backwards += u32::from(permits.iter().any(|(time, _)| *time > now));
                    permits.push((now, amount));
                } else {
                    refused += 1;
                }
            }
            // The guarantee on decision times, whatever the order of recording was.
            for (start, _) in &permits {
                let stretch = permits
                    .iter()
                    .filter(|(time, _)| (*start..=start + window).contains(time));
                let (count, sum) = stretch.fold((0, 0), |(n, s), (_, a)| (n + 1, s + a));
                assert!(count <= calls && sum <= tenths, "{permits:?} from {start}");
            }
        }
    }
    assert!(permitted > 500 && refused > 500 && backwards > 50);
}

/// A sealed permit that charges one call and `sums` to `mandate`.
fn permit_charging(mandate: MandateId, sums: &[&str]) -> ReceiptV2 {
    let input = OracleFrameInput {
        chain_ids: vec![mandate.0],
        charges: vec![OracleChargeGroup {
            mandate_id: mandate.0,
            calls: 1,
            sums: sums
                .iter()
                .map(|amount| OracleSum::new("USD", FIELD, amount))
                .collect(),
        }],
        ..two_sum_vector_input(None)
    };
    ReceiptV2::decode(&encode_v2_frame(&input).0).unwrap()
}

#[test]
fn hf206_tally_reports_contradicting_receipts() {
    let host = Host::new(&format!("LIMIT 9.0 USD sum({FIELD}) in any 1 hour\n"));
    let mandate_id = host.id(0);
    let lifetime = root("LIMIT 5 calls\n");
    let new = || WindowTally::new(NOW, [&host.chain[0].ast, &lifetime]);

    let missing = WindowError::MissingCharge {
        mandate_id,
        unit: "USD".into(),
        field: FIELD.into(),
    };
    let bare = permit_charging(mandate_id, &[]);
    assert_eq!(new().observe(&bare), Err(missing.clone()));
    assert_eq!(
        missing.to_string(),
        format!("a recorded permit under {mandate_id} lacks its charge for USD sum({FIELD})")
    );
    let huge = permit_charging(mandate_id, &[&format!("{}.0", i128::MAX)]);
    let mut tally = new();
    assert_eq!(tally.observe(&huge), Ok(()));
    let overflow = WindowError::Overflow { mandate_id };
    assert_eq!(tally.observe(&huge), Err(overflow.clone()));
    assert_eq!(
        overflow.to_string(),
        format!("the recorded sums under {mandate_id} overflow")
    );

    // A tally that failed states nothing, for no mandate.
    let mut usage = QuotaSnapshot::new();
    tally.supply(&mut usage);
    assert_eq!(usage, QuotaSnapshot::new());
    assert_eq!(tally.mandates().count(), 0);

    // Nothing seen is a statement that nothing was used, for tracked mandates only.
    let mut usage = QuotaSnapshot::new();
    new().supply(&mut usage);
    let window = host.chain[0].ast.limits()[0].window().unwrap();
    assert_eq!(
        usage.window_sum(&mandate_id, "USD", FIELD, window),
        Some(Decimal::ZERO)
    );
    assert_eq!(usage.window_calls(&mandate_id, window), None);
    assert_eq!(usage.windows.len(), 1);
    assert_eq!(new().mandates().collect::<Vec<_>>(), [mandate_id]);

    // A permit of another mandate counts nowhere. An old one counts in the totals alone.
    let mut tally = WindowTally::new(NOW + 9_999_999_999, [&host.chain[0].ast]);
    let other = permit_charging(lifetime.mandate_id(), &["4.0"]);
    let old = permit_charging(mandate_id, &["4.0"]);
    for receipt in [&other, &old] {
        tally.observe(receipt).unwrap();
    }
    assert_eq!(tally.permits(&mandate_id), 1);
    assert_eq!(tally.permits(&lifetime.mandate_id()), 0);
    let totals: Vec<_> = tally.totals(&mandate_id).collect();
    assert_eq!(totals, [("USD", FIELD, dec("4.0"))]);
    assert_eq!(tally.totals(&lifetime.mandate_id()).count(), 0);
    tally.supply(&mut usage);
    let counting = usage.window_sum(&mandate_id, "USD", FIELD, window);
    assert_eq!(counting, Some(Decimal::ZERO));
}

#[test]
fn hf206_sums_of_other_units_and_fields_stay_apart() {
    const FEE: &str = "payment.fee";
    let ast = root(&format!(
        "LIMIT 9.0 EUR sum({FIELD}) in any 1 hour\n  AND 9.0 USD sum({FEE}) in any 1 hour\n  AND 9.0 USD sum({FIELD}) in any 1 hour\n"
    ));
    let (mandate, window) = (ast.mandate_id(), ast.limits()[0].window().unwrap());
    let measures = [
        ("EUR", FIELD, "1.0"),
        ("USD", FIELD, "2.0"),
        ("USD", FEE, "4.0"),
    ];
    let input = OracleFrameInput {
        chain_ids: vec![mandate.0],
        charges: vec![OracleChargeGroup {
            mandate_id: mandate.0,
            calls: 1,
            sums: measures
                .map(|(unit, field, amount)| OracleSum::new(unit, field, amount))
                .into(),
        }],
        ..two_sum_vector_input(None)
    };
    let permit = ReceiptV2::decode(&encode_v2_frame(&input).0).unwrap();
    let mut tally = WindowTally::new(permit.timestamp(), [&ast]);
    tally.observe(&permit).unwrap();
    let mut usage = QuotaSnapshot::new();
    tally.supply(&mut usage);
    for (unit, field, amount) in measures {
        let counting = usage.window_sum(&mandate, unit, field, window);
        assert_eq!(counting, Some(dec(amount)), "{unit} {field}");
    }
}

/// The permit that is judged again takes up no period, but a permit that is recorded after it with
/// an earlier time still counts from its time.
#[test]
fn hf207_permit_judged_again_sets_the_counted_time() {
    let ast = root("LIMIT 2 calls in any 1 hour\n");
    let (mandate, window) = (ast.mandate_id(), ast.limits()[0].window().unwrap());
    let permit = |timestamp: i64| {
        let input = OracleFrameInput {
            timestamp,
            chain_ids: vec![mandate.0],
            charges: vec![OracleChargeGroup {
                mandate_id: mandate.0,
                calls: 1,
                sums: vec![],
            }],
            ..two_sum_vector_input(None)
        };
        ReceiptV2::decode(&encode_v2_frame(&input).0).unwrap()
    };
    let calls = |own_time: i64| {
        let mut tally = WindowTally::new(NOW + 3_600, [&ast]);
        tally.observe_judged_again(&permit(own_time)).unwrap();
        tally.observe(&permit(NOW - 1)).unwrap();
        assert_eq!(tally.permits(&mandate), 2);
        let mut usage = QuotaSnapshot::new();
        tally.supply(&mut usage);
        usage.window_calls(&mandate, window)
    };
    assert_eq!(calls(NOW), Some(1), "the later permit counts from NOW");
    assert_eq!(calls(NOW - 1), Some(0), "both are older than the period");
}

fn code_of(receipt: &ReceiptV2) -> RefusalCode {
    assert!(receipt.charges().is_empty(), "a denial charges nothing");
    match receipt.verdict() {
        VerdictV2::Deny(code) => code,
        VerdictV2::Permit => panic!("expected a denial"),
    }
}

#[test]
fn hf206_combined_limits_report_the_first_failure() {
    use RefusalCode::{CallQuotaExhausted as Calls, SumQuotaExceeded as Sum};

    let mut host = Host::new(&format!(
        "LIMIT 4 calls\n  AND 0.9 USD sum({FIELD})\n  AND 2 calls in any 1 minute\n  AND 0.3 USD sum({FIELD}) in any 1 hour\n"
    ));
    let hop = format!("hop 0 ({})", host.id(0));
    let calls = |detail: &str| Some((Calls, format!("{hop}: call quota exhausted ({detail})")));
    let sum = |detail: &str| {
        let reason = format!("{hop}: sum quota exceeded for '{FIELD}' ({detail})");
        Some((Sum, reason))
    };
    let steps = [
        (0, "0.1", None),
        (0, "0.2", None),
        // Both windows are full. The calls come first.
        (0, "0.1", calls("2/2 in any 1 minute")),
        (61, "0.1", sum("0.4 USD > 0.3 USD in any 1 hour")),
        (3_601, "0.3", None),
        (3_601, "0.1", sum("0.4 USD > 0.3 USD in any 1 hour")),
        // A lifetime limit and a window fail together. The lifetime limit is reported.
        (7_202, "0.4", sum("1.0 USD > 0.9 USD")),
        (7_202, "0.0", None),
        (7_202, "0.0", calls("4/4")),
        (99_999, "0.0", calls("4/4")),
    ];
    for (after, amount, refusal) in steps {
        let verdict = host.ask(NOW + after, amount);
        let receipt = host.receipts.last().unwrap();
        match refusal {
            None => {
                assert_eq!(verdict, Verdict::Permit, "{after} {amount}");
                let [group] = receipt.charges() else {
                    panic!("one mandate is charged");
                };
                // The lifetime sum and the windowed sum are one charge.
                assert_eq!(group.sums().len(), 1);
                assert_eq!(group.sums()[0].amount(), dec(amount));
            }
            Some((code, reason)) => {
                assert_eq!(verdict, denied(reason), "{after} {amount}");
                assert_eq!(code_of(receipt), code);
            }
        }
    }

    // Hops from the root: a full window of the root is reported before the child's own limits.
    let host = Host::chained("LIMIT 5 calls in any 1 hour\n", "LIMIT 5 calls\n");
    let window = host.chain[0].ast.limits()[0].window().unwrap();
    let mut usage = QuotaSnapshot::new();
    usage.set_calls(host.id(1), 5);
    let mut reason = |calls| {
        usage.set_window_calls(host.id(0), window, calls);
        let (verdict, receipt) = host.rule(&facts("0.0"), &usage);
        assert_eq!(code_of(&receipt), Calls);
        verdict
    };
    let root_full = format!(
        "hop 0 ({}): call quota exhausted (5/5 in any 1 hour)",
        host.id(0)
    );
    assert_eq!(reason(5), denied(root_full));
    let child_full = format!("hop 1 ({}): call quota exhausted (5/5)", host.id(1));
    assert_eq!(reason(4), denied(child_full));
}

#[test]
fn hf206_window_faults_have_the_lifetime_codes() {
    let sums = Host::new(&format!("LIMIT 0.3 USD sum({FIELD}) in any 1 hour\n"));
    let calls = Host::new("LIMIT 3 calls in any 1 hour\n");
    let window = calls.chain[0].ast.limits()[0].window().unwrap();
    let used = |amount: &str| {
        let mut usage = QuotaSnapshot::new();
        usage.set_window_sum(sums.id(0), "USD", FIELD, window, dec(amount));
        usage
    };
    let largest = format!("{}.0", i128::MAX);
    let cases = [
        (
            VerifiedFacts::new(),
            used("0.0"),
            RefusalCode::MissingSumFact,
            format!("missing required fact '{FIELD}' for sum quota"),
        ),
        (
            VerifiedFacts::new().with(FIELD, Scalar::Int(1)),
            used("0.0"),
            RefusalCode::InvalidSumFactType,
            format!("type mismatch for sum quota fact '{FIELD}': expected Decimal, got Int"),
        ),
        (
            facts("-0.1"),
            used("0.0"),
            RefusalCode::NegativeSumFact,
            format!("negative value for sum quota fact '{FIELD}'"),
        ),
        (
            facts("0.1"),
            used("-0.1"),
            RefusalCode::NegativePriorSum,
            format!("negative prior sum quota usage for '{FIELD}'"),
        ),
        (
            facts(&largest),
            used(&largest),
            RefusalCode::SumOverflow,
            "sum quota arithmetic overflow".into(),
        ),
    ];
    for (facts, usage, code, detail) in cases {
        let (verdict, receipt) = sums.rule(&facts, &usage);
        assert_eq!(verdict, denied(format!("hop 0 ({}): {detail}", sums.id(0))));
        assert_eq!(code_of(&receipt), code);
    }
    let mut usage = QuotaSnapshot::new();
    usage.set_window_calls(calls.id(0), window, u64::MAX);
    let (verdict, receipt) = calls.rule(&facts("0.1"), &usage);
    let reason = format!("hop 0 ({}): call counter overflow", calls.id(0));
    assert_eq!(verdict, denied(reason));
    assert_eq!(code_of(&receipt), RefusalCode::CallCounterOverflow);
}

/// A permit is added to the total of the grant too, and that total empties in no period.
#[test]
fn hf206_a_total_that_cannot_grow_refuses() {
    let host = Host::new(&format!("LIMIT 0.3 USD sum({FIELD}) in any 1 hour\n"));
    let window = host.chain[0].ast.limits()[0].window().unwrap();
    let largest = format!("{}.0", i128::MAX);
    let reason = |detail: &str| denied(format!("hop 0 ({}): {detail}", host.id(0)));
    let usage = |total: &str, counting: Option<&str>| {
        let mut usage = QuotaSnapshot::new();
        usage.set_sum(host.id(0), "USD", FIELD, dec(total));
        if let Some(counting) = counting {
            usage.set_window_sum(host.id(0), "USD", FIELD, window, dec(counting));
        }
        usage
    };
    let (verdict, receipt) = host.rule(&facts("0.1"), &usage(&largest, Some("0.0")));
    assert_eq!(verdict, reason("sum quota arithmetic overflow"));
    assert_eq!(code_of(&receipt), RefusalCode::SumOverflow);
    // The evidence states the total that refused, and not what counts in the period.
    let mut expected = IndepEvidence::default();
    expected.add_valid_preamble(&host.chain, &host.request(), NOW, true);
    let key = |scope| IndepEvidence::sum_key(scope, 0, 0, "USD", FIELD);
    expected.put(key(19), IndepEvidence::val_dec("0.1"));
    expected.put(key(20), IndepEvidence::val_dec(&largest));
    let expected = EvidenceState::Evaluated(expected.seal().1);
    assert_eq!(receipt.evidence(), expected);

    let (verdict, receipt) = host.rule(&facts("0.1"), &usage(&largest, None));
    assert_eq!(
        verdict,
        reason(&format!(
            "sum quota usage for '{FIELD}' in any 1 hour unknown"
        ))
    );
    assert_eq!(code_of(&receipt), RefusalCode::SumQuotaExceeded);
    // A large total with room for the amount changes nothing.
    let (verdict, _) = host.rule(&facts("0.1"), &usage("99999999999999999999.0", Some("0.2")));
    assert_eq!(verdict, Verdict::Permit);
}

#[test]
fn hf206_gate_refuses_unsupplied_usage() {
    let sums = Host::new(&format!("LIMIT 0.3 USD sum({FIELD}) in any 1 hour\n"));
    let calls = Host::new("LIMIT 3 calls in any 1 hour\n");
    let window = calls.chain[0].ast.limits()[0].window().unwrap();
    for (host, code, detail) in [
        (
            &calls,
            RefusalCode::CallQuotaExhausted,
            "call quota usage in any 1 hour unknown".to_string(),
        ),
        (
            &sums,
            RefusalCode::SumQuotaExceeded,
            format!("sum quota usage for '{FIELD}' in any 1 hour unknown"),
        ),
    ] {
        // Lifetime usage is there, and so is a window of the other measure. Neither stands in.
        let mut usage = QuotaSnapshot::new();
        usage.set_calls(host.id(0), 0);
        usage.set_sum(host.id(0), "USD", FIELD, Decimal::ZERO);
        let mut other = usage.clone();
        if host.id(0) == calls.id(0) {
            other.set_window_sum(host.id(0), "USD", FIELD, window, Decimal::ZERO);
        } else {
            other.set_window_calls(host.id(0), window, 0);
        }
        let expected = denied(format!("hop 0 ({}): {detail}", host.id(0)));
        for usage in [QuotaSnapshot::new(), usage, other] {
            let (verdict, receipt) = host.rule(&facts("0.1"), &usage);
            assert_eq!(verdict, expected);
            assert_eq!(code_of(&receipt), code);
            let (request, facts) = (host.request(), facts("0.1"));
            let (first, _) = authorize(&host.chain, &request, &facts, &usage, NOW, None);
            assert_eq!(first, expected);
        }
        let zero = host.usage(NOW);
        assert_eq!(host.rule(&facts("0.1"), &zero).0, Verdict::Permit);
    }
}

/// The digest is built here from the documented framing, so that it binds the window value itself.
#[test]
fn hf206_window_usage_changes_the_digest() {
    let host = Host::new(&format!(
        "LIMIT 9 calls\n  AND 9 calls in any 1 hour\n  AND 0.9 USD sum({FIELD}) in any 1 hour\n"
    ));
    let window = host.chain[0].ast.limits()[1].window().unwrap();
    let request = host.request();
    let evidence = |calls: Option<u64>, sum: Option<&str>| {
        let mut usage = QuotaSnapshot::new();
        usage.set_calls(host.id(0), 4);
        let mut expected = IndepEvidence::default();
        expected.add_valid_preamble(&host.chain, &request, NOW, true);
        expected.put(IndepEvidence::call_key(0, 0), IndepEvidence::val_u64(4));
        let absent = IndepEvidence::val_absent;
        if let Some(calls) = calls {
            usage.set_window_calls(host.id(0), window, calls);
        }
        let value = calls.map_or_else(absent, IndepEvidence::val_u64);
        expected.put(IndepEvidence::call_key(0, 1), value);
        if calls.is_some() {
            if let Some(sum) = sum {
                usage.set_window_sum(host.id(0), "USD", FIELD, window, dec(sum));
            }
            let key = |scope| IndepEvidence::sum_key(scope, 0, 2, "USD", FIELD);
            expected.put(key(19), IndepEvidence::val_dec("0.1"));
            expected.put(key(20), sum.map_or_else(absent, IndepEvidence::val_dec));
        }
        let (verdict, receipt) = host.rule(&facts("0.1"), &usage);
        assert_eq!(verdict == Verdict::Permit, calls.is_some() && sum.is_some());
        let expected = EvidenceState::Evaluated(expected.seal().1);
        assert_eq!(receipt.evidence(), expected, "{calls:?} {sum:?}");
        expected
    };
    let base = evidence(Some(1), Some("0.2"));
    let others = [
        evidence(Some(2), Some("0.2")),
        evidence(Some(1), Some("0.3")),
        evidence(Some(0), Some("0.2")),
        evidence(Some(1), Some("0.0")),
        evidence(Some(1), None),
        evidence(None, None),
    ];
    for (at, other) in others.iter().enumerate() {
        assert_ne!(*other, base);
        assert!(!others[..at].contains(other), "every value is its own");
    }
}

#[test]
fn hf206_profile_checks_windowed_sum_unit() {
    use handfest_core::profile::{
        preflight_profiled_drafts, resolve_profiled_chain, ProfileChainError, ProfileGrantError,
        ProfileRefusalCode as Code, ProfileRegistry,
    };

    const TERMS: &str = "ALLOW mail.send\nON mailbox \"org/a\"\nLIMIT ";
    let registry = ProfileRegistry::build(&[(cases::pin(cases::OPS), cases::OPS.as_bytes())]);
    let registry = registry.unwrap();
    let checked = |limit: &str| {
        let case = Case::bare(cases::OPS, &[&format!("{TERMS}{limit}")]);
        let drafts: Vec<_> = case.chain.iter().map(|one| one.ast.clone()).collect();
        let draft = preflight_profiled_drafts(&drafts, &registry).map(|_| ());
        let signed = resolve_profiled_chain(&case.chain, &registry).map(|_| ());
        assert_eq!(draft, signed);
        signed
    };
    for period in ["", " in any 1 hour"] {
        let sum = |unit: &str, field: &str| checked(&format!("9.0 {unit} sum({field}){period}"));
        let refused = |source| Err(ProfileChainError::Grant { hop: 0, source });
        assert_eq!(sum("USD", "a.amount"), Ok(()));
        let unit = ProfileGrantError::SumTypeOrUnit("a.amount".into());
        assert_eq!(sum("EUR", "a.amount"), refused(unit));
        let kind = ProfileGrantError::SumTypeOrUnit("m.size".into());
        assert_eq!(sum("bytes", "m.size"), refused(kind));
        let field = ProfileGrantError::UndeclaredField("a.other".into());
        assert_eq!(sum("USD", "a.other"), refused(field));
    }

    let limits = format!("{TERMS}2 calls in any 1 hour\n  AND 9.0 USD sum(a.amount) in any 1 hour");
    let bare = Case::bare(cases::OPS, &[&limits]);
    let id = bare.id(0);
    let window = bare.chain[0].ast.limits()[0].window().unwrap();
    let decide = |case: &Case, calls: Option<u64>, sum: &str| {
        let mut case = case.clone();
        if let Some(calls) = calls {
            case.usage.set_window_calls(id, window, calls);
            let sum = Decimal::parse(sum).unwrap();
            case.usage
                .set_window_sum(id, "USD", "a.amount", window, sum);
        }
        let decision = case.decide_v2();
        assert_eq!(
            case.decide_v1(),
            (decision.verdict, decision.refusal.clone())
        );
        (decision.refusal, decision.receipt)
    };
    let refused = |code, field: Option<&str>| cases::refused(code, Some(0), field).1;

    // The profile asks for the field that only the windowed sum reads.
    let (refusal, _) = decide(&bare, Some(0), "0.0");
    assert_eq!(refusal, refused(Code::FactMissing, Some("a.amount")));
    let seen = bare.seen("a.amount", cases::usd("1.50"), "billing");
    let (refusal, receipt) = decide(&seen, Some(1), "7.5");
    assert_eq!(refusal, None);
    assert_eq!(receipt.charges()[0].sums()[0].amount(), dec("1.50"));
    let (refusal, _) = decide(&seen, Some(2), "0.0");
    assert_eq!(refusal, refused(Code::CallsExhausted, None));
    let (refusal, _) = decide(&seen, Some(0), "7.51");
    assert_eq!(refusal, refused(Code::SumExceeded, Some("a.amount")));
    let (refusal, _) = decide(&seen, None, "");
    assert_eq!(refusal, refused(Code::CallsExhausted, None));
}

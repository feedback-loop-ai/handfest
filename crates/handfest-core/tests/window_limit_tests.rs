//! Limits over a period of time: their text, their counting rule and their judgment.

use handfest_core::ast::{AstError, Decimal, HandfestAst, HandfestAstBuilder, Quota};
use handfest_core::cnl::{parse_canonical, parse_mandate, render_canonical, ParseError};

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

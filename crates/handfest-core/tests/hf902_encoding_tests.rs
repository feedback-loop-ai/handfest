//! HF-902: the one definition of actor-kind text, assurance text and signature-text syntax.
//!
//! Every expectation is a literal written by hand, never the output of a formatter.

use handfest_core::envelope::{
    format_actor_kind, format_assurance, parse_actor_kind, parse_assurance, validate_signature_hex,
    SignatureHexError,
};
use handfest_core::{ActorKind, AssuranceLevel};

const ACTOR_KINDS: [(ActorKind, &str); 4] = [
    (ActorKind::Human, "human"),
    (ActorKind::Org, "org"),
    (ActorKind::Agent, "agent"),
    (ActorKind::Service, "service"),
];

const ASSURANCES: [(AssuranceLevel, &str); 5] = [
    (AssuranceLevel::LocalKey, "local_key"),
    (AssuranceLevel::CryptoWallet, "crypto_wallet"),
    (AssuranceLevel::Passkey, "passkey"),
    (AssuranceLevel::SubstantialEidas, "substantial_eidas"),
    (AssuranceLevel::QualifiedQes, "qualified_qes"),
];

/// Empty, case, whitespace, NUL, hyphen, truncated, Cyrillic lookalike and other category.
const BAD_ACTOR_KINDS: [&str; 15] = [
    "",
    "Human",
    "ORG",
    "Agent",
    "Service",
    " human",
    "human ",
    "human\n",
    "human\0",
    "hu-man",
    "huma",
    "servic",
    "hum\u{0430}n",
    "local_key",
    "robot",
];

const BAD_ASSURANCES: [&str; 15] = [
    "",
    "LOCAL_KEY",
    "Crypto_Wallet",
    "Passkey",
    "Substantial_Eidas",
    "Qualified_QES",
    " local_key",
    "local_key ",
    "local_key\n",
    "local_key\0",
    "local-key",
    "local_ke",
    "loc\u{0430}l_key",
    "human",
    "eidas",
];

#[test]
fn hf902_labels_match_literal_tables() {
    for (kind, literal) in ACTOR_KINDS {
        assert_eq!(format_actor_kind(kind), literal);
        assert_eq!(parse_actor_kind(literal), Some(kind));
    }
    for (level, literal) in ASSURANCES {
        assert_eq!(format_assurance(level), literal);
        assert_eq!(parse_assurance(literal), Some(level));
    }
}

#[test]
fn hf902_labels_refuse_noncanonical() {
    for raw in BAD_ACTOR_KINDS {
        assert_eq!(parse_actor_kind(raw), None, "{raw:?}");
    }
    for raw in BAD_ASSURANCES {
        assert_eq!(parse_assurance(raw), None, "{raw:?}");
    }
    // Neither parser reads the other category's labels.
    for (_, assurance) in ASSURANCES {
        assert_eq!(parse_actor_kind(assurance), None, "{assurance}");
    }
    for (_, kind) in ACTOR_KINDS {
        assert_eq!(parse_assurance(kind), None, "{kind}");
    }
}

#[test]
fn hf902_signature_syntax_classification() {
    let digit = |offset| Err(SignatureHexError::InvalidDigit { offset });
    let odd = |bytes| Err(SignatureHexError::OddLength { bytes });
    let long = "ab".repeat(64);
    for (raw, expected) in [
        ("00", Ok(())),
        ("0a", Ok(())),
        ("0123456789abcdef", Ok(())),
        (long.as_str(), Ok(())),
        ("", Err(SignatureHexError::Empty)),
        ("0", odd(1)),
        ("000", odd(3)),
        // Odd length is reported ahead of the invalid byte.
        ("0G0", odd(3)),
        ("0A", digit(1)),
        ("A0", digit(0)),
        ("0g", digit(1)),
        ("00/0", digit(2)),
        ("00:0", digit(2)),
        ("00`0", digit(2)),
        // Two invalid bytes: the first one is reported.
        ("0Gg0", digit(1)),
        (" 0a0", digit(0)),
        ("0a0 ", digit(3)),
        ("0a0\n", digit(3)),
        ("0a0\0", digit(3)),
        // Length and offset count bytes: the letter below is two bytes long.
        ("0\u{e9}0", digit(1)),
        ("\u{e9}0", odd(3)),
    ] {
        assert_eq!(validate_signature_hex(raw), expected, "{raw:?}");
    }
}

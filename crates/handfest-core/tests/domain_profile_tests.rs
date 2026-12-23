//! Signed profile clause, definition registry, grant vocabulary and chain binding tests (HF-201).

use std::error::Error as _;

use handfest_core::ast::{AstError, HandfestAst, MandateId, Predicate, Quota};
use handfest_core::cnl::{parse_canonical, parse_mandate, render_canonical, ParseError};
use handfest_core::gate::{
    verify_chain_structure, verify_draft_chain_structure, verify_legacy_chain_structure,
    ChainStructureError, VerifiedAnchorProof, VerifiedMandate,
};
use handfest_core::lattice::NarrowError;
use handfest_core::profile::{
    is_reviewable_line, is_reviewable_text, preflight_profiled_drafts, resolve_profiled_chain,
    DefinitionError, ProfileChainError, ProfileDigest, ProfileGrantError, ProfileRef,
    ProfileRegistry, ProfileRegistryError,
};
use handfest_core::AssuranceLevel;

/// Two action families over three kinds, with every scalar type declared.
const OPS: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "ops.v1",
  "actions": {
    "mail.send": { "meaning": "Send one message", "resource_kinds": ["mailbox", "queue"] },
    "mail.archive": { "meaning": "Archive one message", "resource_kinds": ["mailbox"] },
    "object.read": { "meaning": "Read one object", "resource_kinds": ["object"] }
  },
  "resources": {
    "mailbox": { "meaning": "One mailbox", "id_scope": "org/*" },
    "queue": { "meaning": "One outgoing queue", "id_scope": "org/*" },
    "object": { "meaning": "One stored object", "id_scope": "objects/team/*" }
  },
  "facts": {
    "m.amount": { "meaning": "Charged amount", "type": "decimal", "unit": "USD", "producers": ["billing"] },
    "m.flag": { "meaning": "External recipient", "type": "bool", "unit": null, "producers": ["gateway"] },
    "m.name": { "meaning": "Recipient name", "type": "str", "unit": null, "producers": ["gateway"] },
    "m.ratio": { "meaning": "Plain ratio", "type": "decimal", "unit": null, "producers": ["gateway"] },
    "m.size": { "meaning": "Encoded size", "type": "int", "unit": "bytes", "producers": ["gateway", "meter"] },
    "m.when": { "meaning": "Queue time", "type": "timestamp", "unit": null, "producers": ["gateway"] }
  }
}
"#;

const DIGEST_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn key(actor: char) -> String {
    format!("ed25519:{}", actor.to_string().repeat(64))
}

fn pin(id: &str, bytes: &[u8]) -> ProfileRef {
    ProfileRef::new(id, ProfileDigest::sha256(bytes)).expect("valid profile reference")
}

fn reference(id: &str, digest: &str) -> ProfileRef {
    ProfileRef::new(id, ProfileDigest::parse(digest).unwrap()).unwrap()
}

/// Replaces the only occurrence of `from`, so a fixture edit can never silently do nothing.
fn edit(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "one occurrence of {from}");
    text.replacen(from, to, 1)
}

fn ops_registry() -> ProfileRegistry {
    ProfileRegistry::build(&[(pin("ops.v1", OPS.as_bytes()), OPS.as_bytes())]).unwrap()
}

/// One hop: signer `from`, grantee `to`, hop budget, and everything from ALLOW onward.
#[derive(Clone)]
struct Hop {
    profile: Option<ProfileRef>,
    hops: u32,
    terms: String,
}

fn hop(profile: Option<ProfileRef>, hops: u32, terms: &str) -> Hop {
    Hop {
        profile,
        hops,
        terms: terms.to_string(),
    }
}

fn ops(hops: u32, terms: &str) -> Hop {
    hop(Some(pin("ops.v1", OPS.as_bytes())), hops, terms)
}

/// Links the hops root first with correct parent IDs and handoffs.
fn drafts(hops: &[Hop]) -> Vec<HandfestAst> {
    let actors = ['1', '2', '3', '4'];
    let mut parent: Option<MandateId> = None;
    let mut out = Vec::new();
    for (i, item) in hops.iter().enumerate() {
        let profile = item
            .profile
            .as_ref()
            .map_or(String::new(), |profile| format!("PROFILE {profile}\n"));
        let parent_line = parent.map_or(String::new(), |id| format!("PARENT {id}\n"));
        let word = if item.hops == 1 { "hop" } else { "hops" };
        let text = format!(
            "HANDFEST v1\n{profile}{parent_line}FROM org \"A{i}\" (key: {})\nTO org \"A{}\" (key: {})\nDELEGATION max {} {word}\n{}\n",
            key(actors[i]),
            i + 1,
            key(actors[i + 1]),
            item.hops,
            item.terms,
        );
        let ast = parse_mandate(&text).unwrap_or_else(|err| panic!("{err}\n{text}"));
        parent = Some(ast.mandate_id());
        out.push(ast);
    }
    out
}

fn verified(drafts: &[HandfestAst]) -> Vec<VerifiedMandate> {
    drafts
        .iter()
        .map(|ast| {
            VerifiedMandate::legacy(
                ast.clone(),
                VerifiedAnchorProof {
                    anchor_id: "local-ed25519".into(),
                    assurance: AssuranceLevel::LocalKey,
                    signer_key: ast.from().key().clone(),
                    actor_kind: ast.from().kind(),
                    valid_from: 0,
                    valid_until: 100,
                },
            )
        })
        .collect()
}

/// Requires the draft check and the verified-chain check to agree, and returns their outcome.
fn bind(registry: &ProfileRegistry, hops: &[Hop]) -> Result<Vec<MandateId>, ProfileChainError> {
    let drafts = drafts(hops);
    let preflight = preflight_profiled_drafts(&drafts, registry);
    let chain = verified(&drafts);
    let resolved =
        resolve_profiled_chain(&chain, registry).map(|resolved| resolved.chain_ids().to_vec());
    assert_eq!(preflight, resolved);
    preflight
}

const TERMS: &str = "ALLOW mail.send\nON mailbox \"org/team/*\"";

fn canonical(clause: &str) -> String {
    format!(
        "HANDFEST v1\n{clause}FROM org \"A\" (key: {})\nTO org \"B\" (key: {})\nDELEGATION max 0 hops\n{TERMS}\n",
        key('1'),
        key('2')
    )
}

#[test]
fn profile_clause_is_one_canonical_line_kept_by_builder_edits() {
    let clause = format!("PROFILE Mail.delivery-v1 {DIGEST_A}\n");
    let text = canonical(&clause);
    let ast = parse_canonical(&text).unwrap();
    let expected = reference("Mail.delivery-v1", DIGEST_A);
    assert_eq!(ast.profile(), Some(&expected));
    assert_eq!(expected.id(), "Mail.delivery-v1");
    assert_eq!(expected.digest().to_string(), DIGEST_A);
    assert_eq!(
        format!("{:?}", expected.digest()),
        format!("ProfileDigest(\"{DIGEST_A}\")")
    );
    assert_eq!(render_canonical(&ast), text);
    assert_eq!(ast.mandate_id(), MandateId::sha256(text.as_bytes()));

    let mut builder = ast.clone().into_builder();
    builder.max_hops = 1;
    assert_eq!(builder.build().unwrap().profile(), Some(&expected));

    let mut builder = ast.clone().into_builder();
    builder.profile = None;
    let unbound = builder.build().unwrap();
    assert_eq!(render_canonical(&unbound), canonical(""));
    assert_ne!(unbound.mandate_id(), ast.mandate_id());

    // The clause precedes PARENT, and case is part of the signed words.
    let child = canonical(&format!("{clause}PARENT {DIGEST_B}\n"));
    assert_eq!(render_canonical(&parse_canonical(&child).unwrap()), child);
    let lower = parse_canonical(&edit(&text, "Mail.", "mail.")).unwrap();
    assert_ne!(lower.profile(), ast.profile());
    assert_ne!(lower.mandate_id(), ast.mandate_id());
}

#[test]
fn malformed_duplicate_and_displaced_profile_clauses_do_not_parse() {
    let good = format!("PROFILE ops.v1 {DIGEST_A}\n");
    let syntax = |line, message: &str| ParseError::Syntax {
        line,
        message: message.into(),
    };
    let field = |id: &str| ParseError::Ast {
        line: 2,
        error: AstError::InvalidFieldPath(id.into()),
    };
    let short = format!("PROFILE ops.v1 {}\n", &DIGEST_A[..70]);
    let upper = format!("PROFILE ops.v1 {}\n", DIGEST_A.replace("aaaa", "AAAA"));
    let cases = [
        ("PROFILE\n".to_string(), syntax(2, "expected space")),
        ("PROFILE ops.v1\n".into(), syntax(2, "expected space")),
        (format!("PROFILE {DIGEST_A}\n"), syntax(2, "expected space")),
        (format!("PROFILE ops..v1 {DIGEST_A}\n"), field("ops..v1")),
        (format!("PROFILE .ops {DIGEST_A}\n"), field(".ops")),
        (format!("PROFILE ops. {DIGEST_A}\n"), field("ops.")),
        (
            short,
            syntax(
                2,
                "invalid profile digest: expected 64 lowercase hex characters",
            ),
        ),
        (
            upper,
            syntax(
                2,
                "invalid profile digest: digest must contain only lowercase hex digits",
            ),
        ),
        (
            "PROFILE ops.v1 md5:00\n".into(),
            syntax(2, "invalid profile digest: must start with 'sha256:'"),
        ),
        (
            format!("PROFILE ops.v1 {DIGEST_A} extra\n"),
            syntax(2, "unexpected trailing text 'extra'"),
        ),
        (
            format!("PROFILES ops.v1 {DIGEST_A}\n"),
            syntax(2, "expected 'FROM'"),
        ),
        (format!("{good}{good}"), syntax(3, "expected 'FROM'")),
        (
            format!("PARENT {DIGEST_B}\n{good}"),
            syntax(3, "expected 'FROM'"),
        ),
    ];
    assert_eq!(
        parse_mandate("HANDFEST v1\n"),
        Err(syntax(2, "expected 'FROM' clause, found end of input"))
    );
    for (clause, expected) in cases {
        assert_eq!(
            parse_mandate(&canonical(&clause)),
            Err(expected),
            "{clause}"
        );
    }
    parse_canonical(&canonical(&good)).unwrap();

    // Extra spaces parse for formatting but are never canonical.
    let spaced = canonical(&good.replace(' ', "  "));
    let expected = canonical(&good);
    assert_eq!(render_canonical(&parse_mandate(&spaced).unwrap()), expected);
    assert_eq!(
        parse_canonical(&spaced),
        Err(ParseError::NonCanonical { expected })
    );
    assert_eq!(
        ProfileRef::new("bad id", ProfileDigest::sha256(b"")),
        Err(AstError::InvalidFieldPath("bad id".into()))
    );
}

#[test]
fn review_guards_reject_every_forbidden_scalar_and_keep_line_feed_multiline_only() {
    let forbidden = "\u{061C}\u{200E}\u{200F}\u{2028}\u{2029}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}\u{0}\t\r\u{7f}\u{85}";
    for c in forbidden.chars() {
        let text = format!("a{c}b");
        assert!(!is_reviewable_text(&text), "{c:?}");
        assert!(!is_reviewable_line(&text), "{c:?}");
    }
    assert!(is_reviewable_text("a\nb"));
    assert!(!is_reviewable_line("a\nb"));
    assert!(is_reviewable_line(" child-é "));
    for blank in ["", " ", "\u{2003}"] {
        assert!(!is_reviewable_line(blank));
    }
}

#[test]
fn registry_resolves_only_the_exact_pinned_revision() {
    let other = edit(OPS, "Send one message", "Queue one message");
    let (a, b) = (
        pin("ops.v1", OPS.as_bytes()),
        pin("ops.v1", other.as_bytes()),
    );
    for entries in [
        [(a.clone(), OPS.as_bytes()), (b.clone(), other.as_bytes())],
        [(b.clone(), other.as_bytes()), (a.clone(), OPS.as_bytes())],
    ] {
        let registry = ProfileRegistry::build(&entries).unwrap();
        for (reference, meaning) in [(&a, "Send one message"), (&b, "Queue one message")] {
            let definition = registry.resolve(reference).unwrap();
            assert_eq!(definition.actions()["mail.send"].meaning, meaning);
        }
    }

    let registry = ops_registry();
    let revision = ProfileChainError::UnknownRevision(b.clone());
    assert_eq!(registry.resolve(&b), Err(revision.clone()));
    assert_eq!(revision.code(), "profile_unknown_revision");
    let cased = pin("Ops.v1", OPS.as_bytes());
    let unknown = ProfileChainError::UnknownId(cased.clone());
    assert_eq!(registry.resolve(&cased), Err(unknown.clone()));
    assert_eq!(unknown.code(), "profile_unknown_id");
    assert_eq!(
        revision.to_string(),
        format!("only other revisions are configured for profile '{b}'")
    );
    assert_eq!(
        unknown.to_string(),
        format!("no definition is configured for profile '{cased}'")
    );
    assert!(revision.source().is_none() && unknown.source().is_none());
    assert_eq!(
        ProfileRegistry::default().resolve(&a),
        Err(ProfileChainError::UnknownId(a.clone()))
    );
}

#[test]
fn every_stale_property_fails_its_pin_and_the_original_bytes_still_resolve() {
    let a = pin("ops.v1", OPS.as_bytes());
    for (from, to) in [
        ("Send one message", "Send any message"),
        ("One mailbox", "Any mailbox"),
        ("Encoded size", "Decoded size"),
        ("objects/team/*", "objects/*"),
        (
            "\"type\": \"int\", \"unit\": \"bytes\"",
            "\"type\": \"int\", \"unit\": \"kbytes\"",
        ),
        ("\"type\": \"bool\"", "\"type\": \"str\""),
        ("[\"gateway\", \"meter\"]", "[\"gateway\"]"),
        ("}\n}\n", "}\n} \n"),
    ] {
        let stale = edit(OPS, from, to);
        let mismatch = ProfileRegistryError::DigestMismatch(a.clone());
        assert_eq!(
            ProfileRegistry::build(&[(a.clone(), stale.as_bytes())]),
            Err(mismatch.clone()),
            "{from}"
        );
        assert_eq!(mismatch.code(), "profile_digest_mismatch");
        assert_eq!(
            mismatch.to_string(),
            format!("definition bytes do not match profile '{a}'")
        );
        assert!(mismatch.source().is_none());
        ProfileRegistry::build(&[(a.clone(), OPS.as_bytes())]).unwrap();
    }
}

#[test]
fn registry_checks_duplicates_then_digests_then_bodies_and_publishes_nothing_on_failure() {
    let a = pin("ops.v1", OPS.as_bytes());
    let good = (a.clone(), OPS.as_bytes());
    let stale = (a.clone(), &b"stale"[..]);
    let duplicate = ProfileRegistryError::DuplicateReference(a.clone());
    assert_eq!(duplicate.code(), "profile_duplicate_reference");
    assert_eq!(
        duplicate.to_string(),
        format!("profile '{a}' is configured more than once")
    );
    assert!(duplicate.source().is_none());
    for pair in [
        [good.clone(), stale.clone()],
        [stale.clone(), good.clone()],
        [good.clone(), good.clone()],
    ] {
        assert_eq!(ProfileRegistry::build(&pair), Err(duplicate.clone()));
    }

    for (bytes, cause) in [
        (&b"{ not json"[..], DefinitionError::Json),
        (&b"\xff\xfe"[..], DefinitionError::Utf8),
        (&b"\xef\xbb\xbf{}"[..], DefinitionError::Json),
    ] {
        let matching = pin("bad", bytes);
        let stale = pin("bad", b"other");
        assert_eq!(
            ProfileRegistry::build(&[good.clone(), (stale.clone(), bytes)]),
            Err(ProfileRegistryError::DigestMismatch(stale))
        );
        let invalid = ProfileRegistryError::InvalidDefinition {
            reference: matching.clone(),
            source: cause,
        };
        for entries in [
            [good.clone(), (matching.clone(), bytes)],
            [(matching.clone(), bytes), good.clone()],
        ] {
            assert_eq!(ProfileRegistry::build(&entries), Err(invalid.clone()));
        }
        assert_eq!(invalid.code(), "profile_invalid_definition");
        assert_eq!(
            invalid.to_string(),
            format!("invalid definition for profile '{matching}': {cause}")
        );
        assert_eq!(invalid.source().unwrap().to_string(), cause.to_string());
        // A repeated claim is reported before the malformed body is decoded.
        assert_eq!(
            ProfileRegistry::build(&[(matching.clone(), bytes), (matching.clone(), bytes)]),
            Err(ProfileRegistryError::DuplicateReference(matching))
        );
    }
}

/// Builds `body` under its own correct digest.
fn build_pinned(body: &str) -> Result<ProfileRegistry, ProfileRegistryError> {
    ProfileRegistry::build(&[(pin("ops.v1", body.as_bytes()), body.as_bytes())])
}

#[test]
fn definitions_with_correct_pins_still_need_the_exact_schema() {
    use DefinitionError as E;
    let size = "\"type\": \"int\", \"unit\": \"bytes\"";
    let cases: &[(&str, &str, E)] = &[
        ("domain-profile/v1", "domain-profile/v2", E::Schema),
        ("\"handfest.domain-profile/v1\"", "1", E::MemberType),
        ("\"id\": \"ops.v1\"", "\"id\": \"Ops.v1\"", E::IdMismatch),
        ("\"id\": \"ops.v1\"", "\"id\": 1", E::MemberType),
        ("\"id\": \"ops.v1\",", "", E::MissingMember),
        (
            "\"id\": \"ops.v1\"",
            "\"id\": \"ops.v1\", \"note\": null",
            E::UnknownMember,
        ),
        (
            "\"id\": \"ops.v1\"",
            "\"id\": \"ops.v1\", \"\\u0069d\": \"ops.v1\"",
            E::DuplicateMember,
        ),
        ("\"meaning\": \"One mailbox\", ", "", E::MissingMember),
        (
            "\"One mailbox\"",
            "\"One mailbox\", \"x\": 1",
            E::UnknownMember,
        ),
        ("\"mail.send\":", "\"mail.*\":", E::Identifier),
        ("\"object\": {", "\"object.v1\": {", E::Identifier),
        ("\"m.flag\":", "\"m..flag\":", E::Identifier),
        ("[\"mailbox\", \"queue\"]", "[]", E::EmptyList),
        ("[\"mailbox\", \"queue\"]", "\"mailbox\"", E::MemberType),
        (
            "[\"mailbox\", \"queue\"]",
            "[\"mailbox\", 1]",
            E::MemberType,
        ),
        (
            "[\"mailbox\", \"queue\"]",
            "[\"mailbox\", \"mailbox\"]",
            E::DuplicateListEntry,
        ),
        (
            "[\"mailbox\", \"queue\"]",
            "[\"mailbox\", \"bad kind\"]",
            E::Identifier,
        ),
        (
            "[\"mailbox\", \"queue\"]",
            "[\"mailbox\", \"printer\"]",
            E::UnknownResourceKind,
        ),
        ("[\"gateway\", \"meter\"]", "[]", E::EmptyList),
        (
            "[\"gateway\", \"meter\"]",
            "[\"gateway\", \"gateway\"]",
            E::DuplicateListEntry,
        ),
        (
            "[\"gateway\", \"meter\"]",
            "[\"gateway\", \"a..b\"]",
            E::Identifier,
        ),
        ("objects/team/*", "*", E::Scope),
        ("objects/team/*", "", E::Scope),
        ("objects/team/*", "objects/\\u202e*", E::UnsafeText),
        ("objects/team/*", "objects/\u{202E}*", E::UnsafeText),
        ("objects/team/*", "objects/\\n*", E::UnsafeText),
        ("\"objects/team/*\"", "7", E::MemberType),
        (
            size,
            "\"type\": \"Int\", \"unit\": \"bytes\"",
            E::ScalarType,
        ),
        (
            size,
            "\"type\": \"float\", \"unit\": \"bytes\"",
            E::ScalarType,
        ),
        (size, "\"type\": \"int\"", E::MissingMember),
        (size, "\"type\": 1, \"unit\": \"bytes\"", E::MemberType),
        (size, "\"type\": \"int\", \"unit\": \"\"", E::Unit),
        (size, "\"type\": \"int\", \"unit\": \"k bytes\"", E::Unit),
        (size, "\"type\": \"int\", \"unit\": 1", E::Unit),
        (
            "\"type\": \"str\", \"unit\": null",
            "\"type\": \"str\", \"unit\": \"bytes\"",
            E::Unit,
        ),
        (
            "[\"gateway\", \"meter\"]",
            "[\"gateway\", \"handfest.clock\"]",
            E::Clock,
        ),
    ];
    for (from, to, cause) in cases {
        let body = edit(OPS, from, to);
        let error = build_pinned(&body).expect_err(to);
        let ProfileRegistryError::InvalidDefinition { source, .. } = error else {
            panic!("{error}");
        };
        assert_eq!(source, *cause, "{from} -> {to}");
        assert!(is_reviewable_line(&source.to_string()));
    }
    build_pinned(OPS).unwrap();
    build_pinned(&edit(OPS, "objects/team/*", "objects/équipe/*")).unwrap();

    let shapes = [
        ("[]".to_string(), E::MemberType),
        (edit_section(OPS, "actions", "{}"), E::EmptyVocabulary),
        (edit_section(OPS, "resources", "{}"), E::EmptyVocabulary),
        (
            edit_section(&edit_section(OPS, "actions", "{}"), "resources", "{}"),
            E::EmptyVocabulary,
        ),
        (edit_section(OPS, "actions", "[]"), E::MemberType),
        (
            edit_section(OPS, "actions", "{ \"mail.send\": 3 }"),
            E::MemberType,
        ),
        (edit_section(OPS, "resources", "null"), E::MemberType),
        (edit_section(OPS, "facts", "3"), E::MemberType),
        (
            edit_section(OPS, "facts", "{ \"m.size\": 3 }"),
            E::MemberType,
        ),
    ];
    for (body, cause) in shapes {
        assert!(
            matches!(build_pinned(&body), Err(ProfileRegistryError::InvalidDefinition { source, .. }) if source == cause),
            "{body}"
        );
    }
    assert_eq!(
        E::EmptyVocabulary.to_string(),
        "actions and resources must not be empty"
    );
    build_pinned(&edit_section(OPS, "facts", "{}")).unwrap();
}

/// Replaces the whole value of a top-level object member.
fn edit_section(body: &str, name: &str, value: &str) -> String {
    let start = body.find(&format!("\"{name}\": {{")).unwrap() + name.len() + 4;
    let end = start + body[start..].find("\n  }").map_or(2, |end| end + 4);
    format!("{}{value}{}", &body[..start], &body[end..])
}

#[test]
fn meanings_are_reviewed_after_decoding_and_kept_exactly() {
    let positions = ["Send one message", "One mailbox", "Encoded size"];
    let read_back = |registry: &ProfileRegistry, body: &str| {
        let definition = registry.resolve(&pin("ops.v1", body.as_bytes())).unwrap();
        [
            definition.actions()["mail.send"].meaning.clone(),
            definition.resources()["mailbox"].meaning.clone(),
            definition.facts()["m.size"].meaning.clone(),
        ]
    };
    for (index, original) in positions.into_iter().enumerate() {
        for (text, cause) in [
            ("", DefinitionError::BlankMeaning),
            ("   ", DefinitionError::BlankMeaning),
            ("\u{2003}", DefinitionError::BlankMeaning),
            ("a\u{202E}b", DefinitionError::UnsafeText),
            ("a\\u202eb", DefinitionError::UnsafeText),
            ("a\\u2067b", DefinitionError::UnsafeText),
            ("a\\nb", DefinitionError::UnsafeText),
            ("a\\u0007b", DefinitionError::UnsafeText),
        ] {
            let error = build_pinned(&edit(OPS, original, text)).unwrap_err();
            assert!(
                matches!(&error, ProfileRegistryError::InvalidDefinition { source, .. } if *source == cause),
                "{original}: {error}"
            );
            assert!(is_reviewable_line(&error.to_string()));
        }
        for (text, decoded) in [
            ("  spaced ", "  spaced "),
            ("spaced", "spaced"),
            ("\u{2003}é\u{2003}", "\u{2003}é\u{2003}"),
            ("\\u2003\\u00e9\\u2003", "\u{2003}é\u{2003}"),
        ] {
            let body = edit(OPS, original, text);
            assert_eq!(
                read_back(&build_pinned(&body).unwrap(), &body)[index],
                decoded
            );
        }
    }
}

#[test]
fn clock_field_needs_its_reserved_declaration() {
    let with_clock = |kind: &str, unit: &str, producers: &str| {
        edit(
            OPS,
            "\"facts\": {",
            &format!("\"facts\": {{ \"context.time\": {{ \"meaning\": \"Trusted gate time\", \"type\": \"{kind}\", \"unit\": {unit}, \"producers\": [{producers}] }},"),
        )
    };
    build_pinned(&with_clock("timestamp", "null", "\"handfest.clock\"")).unwrap();
    for (kind, unit, producers, cause) in [
        ("int", "null", "\"handfest.clock\"", DefinitionError::Clock),
        ("timestamp", "null", "\"gateway\"", DefinitionError::Clock),
        (
            "timestamp",
            "null",
            "\"handfest.clock\", \"gateway\"",
            DefinitionError::Clock,
        ),
        (
            "timestamp",
            "\"seconds\"",
            "\"handfest.clock\"",
            DefinitionError::Unit,
        ),
    ] {
        assert!(
            matches!(build_pinned(&with_clock(kind, unit, producers)), Err(ProfileRegistryError::InvalidDefinition { source, .. }) if source == cause)
        );
    }
}

#[test]
fn scalar_spellings_are_exact_while_the_policy_map_keeps_its_aliases() {
    use handfest_core::ast::ScalarKind;
    use handfest_core::policy::ToolPolicyMap;
    let policy = |spelling: &str| {
        ToolPolicyMap::from_json_str(&format!(
            r#"{{"tools": {{"t": {{"action": "a.b", "resource_kind": "k", "static_resource_id": "x", "arg_facts": {{"p": {{"field": "f.g", "type": "{spelling}"}}}}}}}}}}"#
        ))
    };
    for (spelling, alias, kind) in [
        ("str", "Str", ScalarKind::Str),
        ("int", "Int", ScalarKind::Int),
        ("decimal", "Decimal", ScalarKind::Decimal),
        ("bool", "Bool", ScalarKind::Bool),
        ("timestamp", "Timestamp", ScalarKind::Timestamp),
    ] {
        let declared = |name: &str| {
            edit(
                OPS,
                "\"m.flag\": { \"meaning\": \"External recipient\", \"type\": \"bool\"",
                &format!(
                    "\"m.flag\": {{ \"meaning\": \"External recipient\", \"type\": \"{name}\""
                ),
            )
        };
        let body = declared(spelling);
        let registry = build_pinned(&body).unwrap();
        let definition = registry.resolve(&pin("ops.v1", body.as_bytes())).unwrap();
        assert_eq!(definition.facts()["m.flag"].kind, kind);
        let refused = declared(alias);
        assert_eq!(
            build_pinned(&refused).unwrap_err(),
            ProfileRegistryError::InvalidDefinition {
                reference: pin("ops.v1", refused.as_bytes()),
                source: DefinitionError::ScalarType,
            }
        );
        for accepted in [spelling, alias] {
            policy(accepted).unwrap_or_else(|err| panic!("{accepted}: {err}"));
        }
    }
}

fn grant_error(hop: usize, source: ProfileGrantError) -> ProfileChainError {
    ProfileChainError::Grant { hop, source }
}

#[test]
fn every_grant_term_must_fit_the_pinned_vocabulary() {
    let registry = ops_registry();
    let send = "ALLOW mail.send\nON mailbox \"org/team/*\"";
    let read = "ALLOW object.read\nON object \"objects/team/*\"";
    let with = |terms: &str| format!("{send}\n{terms}");
    // (refused terms, stable code, offending term as displayed, repaired terms)
    let cases: Vec<(String, &str, &str, String)> = vec![
        (
            "ALLOW mail.purge\nON mailbox \"org/team/*\"".into(),
            "profile_undeclared_action",
            "action 'mail.purge' matches no declared action",
            send.into(),
        ),
        (
            "ALLOW mail.send, mail.purge\nON mailbox \"org/team/*\"".into(),
            "profile_undeclared_action",
            "action 'mail.purge' matches no declared action",
            "ALLOW mail.*\nON mailbox \"org/team/*\"".into(),
        ),
        (
            "ALLOW mail.send\nON printer \"org/team/*\"".into(),
            "profile_undeclared_resource_kind",
            "resource kind 'printer' is not declared",
            send.into(),
        ),
        (
            "ALLOW object.read\nON object \"objects/*\"".into(),
            "profile_selector_out_of_scope",
            "resource 'object \"objects/*\"' exceeds the declared ID scope of its kind",
            read.into(),
        ),
        (
            "ALLOW object.read\nON object \"objects/teams/*\"".into(),
            "profile_selector_out_of_scope",
            "resource 'object \"objects/teams/*\"' exceeds the declared ID scope of its kind",
            "ALLOW object.read\nON object \"objects/team/a/*\"".into(),
        ),
        (
            "ALLOW object.read\nON object \"org/team/item\"".into(),
            "profile_selector_out_of_scope",
            "resource 'object \"org/team/item\"' exceeds the declared ID scope of its kind",
            "ALLOW object.read\nON object \"objects/team/item\"".into(),
        ),
        // The selector is shown as the signed text spells it.
        (
            r#"ALLOW object.read
ON object "org/\"team\\item""#
                .into(),
            "profile_selector_out_of_scope",
            r#"resource 'object "org/\"team\\item"' exceeds the declared ID scope of its kind"#,
            r#"ALLOW object.read
ON object "objects/team/\"team\\item""#
                .into(),
        ),
        (
            "ALLOW mail.archive\nON queue \"org/team/*\"".into(),
            "profile_incompatible_action_resource",
            "action 'mail.archive' supports none of the selected resource kinds",
            "ALLOW mail.archive\nON mailbox \"org/team/*\"".into(),
        ),
        (
            "ALLOW mail.send, object.read\nON mailbox \"org/team/*\"".into(),
            "profile_incompatible_action_resource",
            "action 'object.read' supports none of the selected resource kinds",
            "ALLOW mail.send, object.read\nON mailbox \"org/team/*\", object \"objects/team/*\""
                .into(),
        ),
        (
            "ALLOW mail.send\nON mailbox \"org/team/*\", object \"objects/team/*\"".into(),
            "profile_incompatible_action_resource",
            "resource kind 'object' is supported by none of the allowed actions",
            "ALLOW mail.send\nON mailbox \"org/team/*\", queue \"org/team/*\"".into(),
        ),
        (
            with("WHERE m.other == 1"),
            "profile_undeclared_field",
            "field 'm.other' is not declared",
            with("WHERE m.size == 1"),
        ),
        (
            with("WHERE context.time < 2026-11-26T12:00:00Z"),
            "profile_undeclared_field",
            "field 'context.time' is not declared",
            with("WHERE m.when < 2026-11-26T12:00:00Z"),
        ),
        (
            with("LIMIT 5.00 USD sum(m.other)"),
            "profile_undeclared_field",
            "field 'm.other' is not declared",
            with("LIMIT 5.00 USD sum(m.amount)"),
        ),
        (
            with("LIMIT 5.00 EUR sum(m.amount)"),
            "profile_sum_type_or_unit",
            "sum over 'm.amount' does not fit its declared type or unit",
            with("LIMIT 5.00 USD sum(m.amount)"),
        ),
        (
            with("LIMIT 5.00 USD sum(m.ratio)"),
            "profile_sum_type_or_unit",
            "sum over 'm.ratio' does not fit its declared type or unit",
            with("LIMIT 5.00 USD sum(m.amount)"),
        ),
        (
            with("LIMIT 5.00 bytes sum(m.size)"),
            "profile_sum_type_or_unit",
            "sum over 'm.size' does not fit its declared type or unit",
            with("LIMIT 5 calls"),
        ),
    ];
    for (refused, code, message, repaired) in cases {
        let error = bind(&registry, &[ops(0, &refused)]).expect_err(&refused);
        assert_eq!(error.code(), code, "{refused}");
        assert_eq!(error.to_string(), format!("hop 0: {message}"));
        assert_eq!(error.source().unwrap().to_string(), message);
        assert_eq!(
            error.source().unwrap().source().map(ToString::to_string),
            None
        );
        bind(&registry, &[ops(0, &repaired)]).unwrap_or_else(|err| panic!("{repaired}: {err}"));
    }
}

#[test]
fn predicates_need_literals_and_operators_of_the_declared_type() {
    let registry = ops_registry();
    let refused = [
        ("m.size == \"7\"", "m.size == 7"),
        ("m.size >= 7.5", "m.size >= 7"),
        ("m.size IN {\"7\", 7}", "m.size IN {7}"),
        ("m.size IN {7, true}", "m.size IN {7}"),
        ("m.size PREFIX \"7\"", "m.size == 7"),
        ("m.flag > false", "m.flag == false"),
        ("m.flag >= false", "m.flag == false"),
        ("m.flag < false", "m.flag == false"),
        ("m.flag <= false", "m.flag == false"),
        ("m.amount < 7", "m.amount < 7.00"),
        ("m.name == 7", "m.name PREFIX \"7\""),
        ("m.when <= 7", "m.when <= 2026-11-26T12:00:00Z"),
    ];
    for (refused, repaired) in refused {
        let field = refused.split(' ').next().unwrap().to_string();
        let error = grant_error(0, ProfileGrantError::PredicateType(field.clone()));
        let hop = |predicate: &str| ops(0, &format!("{TERMS}\nWHERE {predicate}"));
        assert_eq!(
            bind(&registry, &[hop(refused)]),
            Err(error.clone()),
            "{refused}"
        );
        assert_eq!(error.code(), "profile_predicate_type");
        assert_eq!(
            error.to_string(),
            format!("hop 0: predicate on '{field}' does not fit its declared type")
        );
        bind(&registry, &[hop(repaired)]).unwrap_or_else(|err| panic!("{repaired}: {err}"));
    }
}

#[test]
fn each_declared_kind_of_an_action_is_usable_in_either_list_order() {
    let reversed = edit(OPS, "[\"mailbox\", \"queue\"]", "[\"queue\", \"mailbox\"]");
    for body in [OPS, &reversed] {
        let registry = build_pinned(body).unwrap();
        for on in [
            "mailbox \"org/a\"",
            "queue \"org/a\"",
            "mailbox \"org/a\", queue \"org/a\"",
        ] {
            let hop = hop(
                Some(pin("ops.v1", body.as_bytes())),
                0,
                &format!("ALLOW mail.send\nON {on}"),
            );
            bind(&registry, &[hop]).unwrap();
        }
    }
}

#[test]
fn unsafe_canonical_text_and_anchor_labels_do_not_bind() {
    let registry = ops_registry();
    let unsafe_text = grant_error(0, ProfileGrantError::UnsafeReviewText);
    assert_eq!(unsafe_text.code(), "profile_unsafe_review_text");
    assert_eq!(
        unsafe_text.to_string(),
        "hop 0: text cannot be shown safely for review"
    );
    let named = |suffix: &str| ops(0, &format!("ALLOW mail.send\nON mailbox \"org/{suffix}\""));
    assert_eq!(bind(&registry, &[named("a\u{202E}b")]), Err(unsafe_text));
    bind(&registry, &[named("a\u{e9}b")]).unwrap();

    let drafts = drafts(&[ops(1, TERMS), ops(0, TERMS)]);
    for hop in 0..2 {
        for (anchor, safe) in [
            ("child-\u{e9}", true),
            ("child-\u{202E}\u{e9}", false),
            ("a\nb", false),
            (" ", false),
        ] {
            let mut chain = verified(&drafts);
            chain[hop].proof.anchor_id = anchor.into();
            let resolved =
                resolve_profiled_chain(&chain, &registry).map(|chain| chain.chain().len());
            let expected = if safe {
                Ok(2)
            } else {
                Err(grant_error(hop, ProfileGrantError::UnsafeReviewText))
            };
            assert_eq!(resolved, expected, "{anchor:?}");
        }
    }
}

#[test]
fn unprofiled_chains_never_gain_an_inferred_binding() {
    for registry in [ProfileRegistry::default(), ops_registry()] {
        for hops in [
            vec![hop(None, 0, TERMS)],
            vec![hop(None, 1, TERMS), hop(None, 0, TERMS)],
        ] {
            let error = bind(&registry, &hops).unwrap_err();
            assert_eq!(error, ProfileChainError::BindingRequired);
            assert_eq!(error.code(), "profile_binding_required");
            assert_eq!(error.to_string(), "mandate chain pins no profile");
            assert!(error.source().is_none());
            verify_legacy_chain_structure(&verified(&drafts(&hops))).unwrap();
        }
    }
    let error = bind(&ops_registry(), &[]).unwrap_err();
    assert_eq!(
        error,
        ProfileChainError::Structure(ChainStructureError::EmptyChain)
    );
    assert_eq!(error.code(), "attenuation_failed");
}

fn attenuation(hop: usize, source: NarrowError) -> ChainStructureError {
    ChainStructureError::AttenuationFailed {
        hop,
        source: Box::new(source),
    }
}

/// Requires the signed, draft and legacy structure validators to report the same first failure.
fn structure_error(hops: &[Hop]) -> ChainStructureError {
    let drafts = drafts(hops);
    let error = verify_chain_structure(&verified(&drafts)).unwrap_err();
    assert_eq!(verify_draft_chain_structure(&drafts), Err(error.clone()));
    assert_eq!(
        verify_legacy_chain_structure(&verified(&drafts)),
        Err(error.clone())
    );
    // An empty registry would give a resolution error if structure were not checked first.
    assert_eq!(
        bind(&ProfileRegistry::default(), hops),
        Err(ProfileChainError::Structure(error.clone()))
    );
    error
}

#[test]
fn links_require_the_same_pin_id_digest_and_presence() {
    let a = reference("ops.v1", DIGEST_A);
    for (parent, child, label) in [
        (
            Some(a.clone()),
            Some(reference("ops.v2", DIGEST_A)),
            "'ops.v1 sha256:aa",
        ),
        (
            Some(a.clone()),
            Some(reference("Ops.v1", DIGEST_A)),
            "'ops.v1 sha256:aa",
        ),
        (
            Some(reference("Ops.v1", DIGEST_A)),
            Some(a.clone()),
            "'Ops.v1 sha256:aa",
        ),
        (
            Some(a.clone()),
            Some(reference("ops.v1", DIGEST_B)),
            "'ops.v1 sha256:aa",
        ),
        (Some(a.clone()), None, "'ops.v1 sha256:aa"),
        (None, Some(a.clone()), "no profile, child pins 'ops.v1"),
    ] {
        let error = structure_error(&[hop(parent.clone(), 1, TERMS), hop(child.clone(), 0, TERMS)]);
        assert_eq!(
            error,
            attenuation(0, NarrowError::ProfileMismatch { parent, child })
        );
        assert_eq!(error.code(), "profile_mismatch");
        let text = error.to_string();
        let prefix = "hop 0 -> 1: attenuation check failed: profile mismatch: parent pins ";
        assert!(text.starts_with(&format!("{prefix}{label}")), "{text}");
        assert!(error.source().is_some());
        let wrapped = ProfileChainError::from(error.clone());
        assert_eq!(wrapped.code(), "profile_mismatch");
        assert_eq!(wrapped.to_string(), text);
        assert_eq!(wrapped.source().unwrap().to_string(), text);
    }
    let same = [
        hop(Some(a.clone()), 1, TERMS),
        hop(Some(a.clone()), 0, TERMS),
    ];
    verify_chain_structure(&verified(&drafts(&same))).unwrap();

    let b = reference("ops.v1", DIGEST_B);
    let late = [
        hop(Some(a.clone()), 2, TERMS),
        hop(Some(a.clone()), 1, TERMS),
        hop(Some(b.clone()), 0, TERMS),
    ];
    assert_eq!(
        structure_error(&late),
        attenuation(
            1,
            NarrowError::ProfileMismatch {
                parent: Some(a),
                child: Some(b)
            }
        )
    );
}

#[test]
fn each_link_checks_budget_then_pin_then_terms_and_links_run_root_first() {
    let a = Some(reference("ops.v1", DIGEST_A));
    let b = Some(reference("ops.v1", DIGEST_B));
    let wide = "ALLOW mail.send\nON mailbox \"org/*\"";
    let widening = |hop| {
        let wide = drafts(&[ops(0, wide)]).remove(0);
        attenuation(
            hop,
            NarrowError::ResourceWidening {
                resource: wide.on()[0].clone(),
            },
        )
    };
    let link = |hops, pin: &Option<ProfileRef>, terms| {
        [hop(a.clone(), 1, TERMS), hop(pin.clone(), hops, terms)]
    };
    let budget = structure_error(&link(1, &b, wide));
    assert_eq!(
        budget,
        ChainStructureError::MaxHopsExceeded {
            hop: 0,
            parent_max_hops: 1,
            child_max_hops: 1
        }
    );
    assert_eq!(budget.code(), "attenuation_failed");
    let mismatch = |hop, child: &Option<ProfileRef>| {
        attenuation(
            hop,
            NarrowError::ProfileMismatch {
                parent: a.clone(),
                child: child.clone(),
            },
        )
    };
    assert_eq!(structure_error(&link(0, &b, wide)), mismatch(0, &b));
    assert_eq!(structure_error(&link(0, &a, wide)), widening(0));
    assert_eq!(widening(0).code(), "attenuation_failed");
    let narrow = "ALLOW mail.send\nON mailbox \"org/team/item\"";
    verify_chain_structure(&verified(&drafts(&link(0, &a, narrow)))).unwrap();

    // A later mixed link never hides an earlier widening.
    let three = |middle| {
        [
            hop(a.clone(), 2, TERMS),
            hop(a.clone(), 1, middle),
            hop(None, 0, narrow),
        ]
    };
    assert_eq!(structure_error(&three(wide)), widening(0));
    assert_eq!(structure_error(&three(TERMS)), mismatch(1, &None));
}

#[test]
fn same_pin_links_still_need_every_parent_restriction() {
    let registry = ops_registry();
    let terms = |action: &str, amount: &str, calls: &str, sum: &str| {
        format!("ALLOW {action}\nON mailbox \"org/team/*\"\nWHERE m.amount <= {amount}\nLIMIT {calls} calls\n  AND {sum} USD sum(m.amount)")
    };
    let root = ops(1, &terms("mail.send", "5.00", "3", "9.00"));
    let ast = drafts(std::slice::from_ref(&root)).remove(0);
    let implied: Predicate = ast.where_clauses()[0].clone();
    let quota = |wanted: fn(&Quota) -> bool| NarrowError::QuotaWidening {
        quota: ast
            .limits()
            .iter()
            .find(|quota| wanted(quota))
            .unwrap()
            .clone(),
    };
    let calls = quota(|quota| matches!(quota, Quota::Calls(_)));
    let sum = quota(|quota| matches!(quota, Quota::Sum { .. }));
    let predicate = NarrowError::PredicateNotImplied { predicate: implied };
    let base = "ALLOW mail.send\nON mailbox \"org/team/*\"\n";
    let cases = [
        (terms("mail.send", "6.00", "3", "9.00"), predicate.clone()),
        (terms("mail.send", "5.00", "4", "9.00"), calls.clone()),
        (terms("mail.send", "5.00", "3", "9.01"), sum.clone()),
        (
            format!("{base}LIMIT 3 calls\n  AND 9.00 USD sum(m.amount)"),
            predicate,
        ),
        (
            format!("{base}WHERE m.amount <= 5.00\nLIMIT 9.00 USD sum(m.amount)"),
            calls,
        ),
        (format!("{base}WHERE m.amount <= 5.00\nLIMIT 3 calls"), sum),
        (
            terms("mail.*", "5.00", "3", "9.00"),
            NarrowError::ActionWidening {
                action: handfest_core::ast::ActionPat::parse("mail.*").unwrap(),
            },
        ),
    ];
    for (child, cause) in cases {
        assert_eq!(
            bind(&registry, &[root.clone(), ops(0, &child)]),
            Err(ProfileChainError::Structure(attenuation(0, cause))),
            "{child}"
        );
    }
    bind(
        &registry,
        &[
            root.clone(),
            ops(0, &terms("mail.send", "5.00", "3", "9.00")),
        ],
    )
    .unwrap();
    bind(
        &registry,
        &[root, ops(0, &terms("mail.send", "4.00", "2", "8.99"))],
    )
    .unwrap();
}

#[test]
fn vocabulary_is_checked_at_every_hop_and_not_only_at_the_leaf() {
    let registry = ops_registry();
    let extra = "ALLOW mail.purge, mail.send\nON mailbox \"org/team/*\"";
    let undeclared = |hop| {
        let action = handfest_core::ast::ActionPat::parse("mail.purge").unwrap();
        Err(grant_error(
            hop,
            ProfileGrantError::UndeclaredAction(action),
        ))
    };
    assert_eq!(
        bind(&registry, &[ops(1, extra), ops(0, TERMS)]),
        undeclared(0)
    );
    let all = "ALLOW mail.*\nON mailbox \"org/team/*\"";
    let chain = |middle| [ops(2, all), ops(1, middle), ops(0, TERMS)];
    verify_chain_structure(&verified(&drafts(&chain(extra)))).unwrap();
    assert_eq!(bind(&registry, &chain(extra)), undeclared(1));
    assert_eq!(bind(&registry, &chain(TERMS)).unwrap().len(), 3);
}

#[test]
fn consumers_without_context_refuse_the_first_profiled_hop_after_structure() {
    let profiled = verified(&drafts(&[ops(1, TERMS), ops(0, TERMS)]));
    let error = verify_legacy_chain_structure(&profiled).unwrap_err();
    assert_eq!(
        error,
        ChainStructureError::ProfileContextRequired { hop: 0 }
    );
    assert_eq!(error.code(), "profile_context_required");
    assert_eq!(error.to_string(), "hop 0: profile_context_required");
    assert!(error.source().is_none());

    let chain = verified(&drafts(&[ops(1, TERMS), ops(0, TERMS)]));
    let registry = ops_registry();
    let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
    assert_eq!(resolved.reference(), &pin("ops.v1", OPS.as_bytes()));
    assert_eq!(resolved.definition().actions().len(), 3);
    assert_eq!(resolved.chain(), chain);
    assert_eq!(resolved.chain_ids()[0], chain[0].ast.mandate_id());
}

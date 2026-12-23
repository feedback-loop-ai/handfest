//! Reviews, records, comparisons and every refusal before the first signature.

use handfest_anchors::{
    format_fido2_ed25519_key_id, signing_payload, Fido2AssertionEnvelope, MandateSigner,
    DEFAULT_FIDO2_RP_ID, FIDO2_FLAG_UP,
};
use handfest_core::gate::ChainStructureError;
use handfest_core::lattice::NarrowError;
use handfest_core::profile::{ProfileChainError, ProfileGrantError, ProfileRegistry};
use sha2::{Digest, Sha256};

use super::walkthrough::review::{render_review, Draft, MappingFault, PolicyCause, ReviewedHop};
use super::walkthrough::{authenticate, compare_outputs, software_key, source_hop};
use super::*;

const GUIDE: &str = include_str!("../../../../docs/guides/domain-profiles.md");

type Change = fn(&mut Bench);
/// Changes the mapping array that a record holds at the given pointer.
type Remap = fn(&mut Value, &str);

fn cut(record: &mut Value, pointer: &str, entry: usize) {
    let entries = record.pointer_mut(pointer).unwrap();
    entries.as_array_mut().unwrap().remove(entry);
}

/// Applies one change at a time to a fresh accepted case of two hops.
fn each(cases: &[(&str, Change)], check: impl Fn(&Bench, &str)) {
    for (line, change) in cases {
        let mut bench = Bench::new(chain(2));
        change(&mut bench);
        check(&bench, line);
    }
}

/// The complete block of one mapped member as the review shows it.
fn shown(from: &str, to: &str, meaning: &str) -> String {
    format!("  {from}\n    -> {to}\n    proposed meaning: {meaning}\n")
}

fn block<'a>(review: &'a str, from: &str, until: &str) -> &'a str {
    let start = review.find(from).expect(from) + from.len();
    let len = review[start..].find(until).expect(until);
    &review[start..start + len]
}

#[test]
fn chains_of_one_to_three_hops_are_reviewed_and_released_whole() {
    for len in [1, 2, 3] {
        Bench::new(chain(len)).accepted();
    }
}

/// The guide's one marked comparison, after which it signs nothing.
fn comparison() -> &'static str {
    let [begin, end] = ["begin", "end"].map(|side| format!("<!-- hf201 comparison: {side} -->\n"));
    assert_eq!(
        [&begin, &end].map(|mark| GUIDE.matches(mark.as_str()).count()),
        [1, 1]
    );
    let fenced = block(GUIDE, &begin, &end);
    let (before, after) = GUIDE.split_once(fenced).unwrap();
    assert!(!before.contains("$private/released") && !after.contains("\" sign "));
    fenced
        .strip_prefix("```bash\n")
        .unwrap()
        .strip_suffix("```\n")
        .unwrap()
}

/// Direct unsigned check of the drafts up to `hop`.
fn preflights(bench: &Bench, hop: usize) -> bool {
    let operand = bench.plan["profile"].as_str().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_handfest"))
        .args(["profile-preflight", "--profile", operand, "--"])
        .args((0..=hop).map(|hop| bench.draft_path(hop)))
        .output()
        .unwrap();
    output.status.success()
}

#[test]
fn the_comparison_in_the_guide_stops_every_difference_before_signing() {
    let comparison = comparison();
    let restrictions = [
        "WHERE billing.total <= 100.0\n",
        "\n  AND change.region == \"eu\"",
    ];
    let clause = format!("PROFILE {}\n", pin(DEFINITION));
    let digest = clause.trim_end().rsplit(' ').next().unwrap();
    let other = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    for (hop, restriction) in restrictions.into_iter().enumerate() {
        let mut bench = Bench::new(chain(2));
        let drafts = bench.drafts.clone();
        for (from, to, valid) in [
            (restriction, "", true),
            (&clause, "", false),
            ("review.local.v1", "review.local.v2", false),
            (digest, other, false),
        ] {
            reword(&mut bench, hop, from, to, false);
            assert_eq!(preflights(&bench, hop), valid, "{from}");
            let outcome = bench.guided(comparison);
            bench.refused(&outcome, &format!("policy mismatch at hop {hop}"));
            assert_eq!(bench.trace(), Vec::<String>::new());
            bench.drafts.clone_from(&drafts);
            bench.renew();
        }
        let (start, end) = (bench.hops[hop].start - 1, bench.hops[hop].end + 1);
        for (member, line, time) in [("valid_from", "start", start), ("valid_until", "end", end)] {
            let time = format_rfc3339_utc(time);
            put(&mut bench.plan, &format!("/hops/{hop}/{member}"), time);
            let outcome = bench.guided(comparison);
            bench.refused(&outcome, &format!("{line} mismatch at hop {hop}"));
            assert_eq!(bench.trace(), ["keyid 0", "keyid 1"]);
            bench.renew();
        }
        bench.released(&bench.guided(comparison));

        let output = Command::new(env!("CARGO_BIN_EXE_handfest"))
            .args([
                "verify",
                "--profile",
                bench.plan["profile"].as_str().unwrap(),
            ])
            .args([0, 1].map(|hop| bench.out().join(format!("hop-{hop}.json"))))
            .output()
            .unwrap();
        let ids: Vec<_> = drafts.iter().map(|words| id(words).to_string()).collect();
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            json!({
                "status": "verified", "hops": 2, "chain_ids": ids,
                "profile": {"id": "review.local.v1", "digest": digest}
            })
        );
    }
}

#[test]
fn the_review_shows_every_member_beside_the_definition_it_would_use() {
    let bench = Bench::new(chain(2));
    let review = bench.accepted();
    assert!(review.starts_with(&format!(
        "selected definition: {}\nhops: 2\n\n=== hop 0 ===\nsource {}\n{}replacement {}\n{}signer: {}\nactor kind: human\nanchor: \"anchor-0\"\nstart: {START}\nend: {END}\nproposed interpretation:\n",
        pin(DEFINITION), id(&bench.sources[0]), bench.sources[0], id(&bench.drafts[0]),
        bench.drafts[0], actor(0).key_id(),
    )));
    let child = &review[review.find("=== hop 1 ===").unwrap()..];
    let expected = [
        shown(
            "[0.0] DELEGATION max 0 hops",
            "[0.0] DELEGATION max 0 hops",
            "same depth",
        ),
        shown(
            "[1.0] ALLOW git.pr.merge",
            "[1.0] ALLOW review.write",
            "merge a change",
        ),
        shown(
            "[2.0] ON repo \"feedback-loop-ai/*\"",
            "[2.0] ON repository \"feedback-loop-ai/*\"",
            "same repositories",
        ),
        shown(
            "[3.0] WHERE amount.usd <= 100.0",
            "[3.0] WHERE billing.total <= 100.0",
            "Carry the approved item limit",
        ),
        shown(
            "[4.0] WHERE region == \"eu\"",
            "[4.0] WHERE change.region == \"eu\"",
            "only European changes",
        ),
        shown(
            "[5.0] LIMIT 3 calls",
            "[5.0] LIMIT 3 calls",
            "same number of calls",
        ),
    ];
    let proposal = block(child, "proposed interpretation:\n", "selected definition");
    assert_eq!(proposal, expected.concat());
    assert_eq!(
        block(child, "selected definition says:\n", "\nThis is a proposal."),
        "  [1.0] ALLOW review.write covers:\n    review.write: Merge one reviewed change (on archive, repository)\n  [2.0] ON repository \"feedback-loop-ai/*\"\n    repository: One hosted repository (scope repository \"feedback-loop-ai/*\")\n  billing.total: Measured item total (type decimal, unit USD, produced by billing.audit, billing.primary)\n  change.region: Region of the change (type str, unit none, produced by review.host)\n"
    );

    // Only the labelled proposal follows a changed meaning.
    let mut changed = Bench::new(chain(2));
    put(
        &mut changed.plan,
        "/hops/1/proposed_mapping/4/meaning",
        "  other words  ",
    );
    assert_eq!(
        changed.review().stdout,
        review.replace("only European changes", "  other words  ")
    );
    only(&changed.issue(), "clause mapping mismatch at hop 1");
    put(
        &mut changed.approved,
        "/hops/1/approved_mapping/4/meaning",
        "other words",
    );
    only(&changed.issue(), "clause mapping mismatch at hop 1");
    put(
        &mut changed.approved,
        "/hops/1/approved_mapping/4/meaning",
        "  other words  ",
    );
    changed.accepted();
}

#[test]
fn unusable_inputs_are_refused_before_any_signer_is_captured() {
    let cases: &[(&str, Change)] = &[
        ("input capture failed at hop 1", |b| {
            fs::remove_file(b.source_path(1)).unwrap()
        }),
        ("input capture failed at hop 1", |b| {
            fs::remove_file(b.draft_path(1)).unwrap()
        }),
        ("definition capture failed", |b| {
            fs::remove_file(b.path("definition.json")).unwrap()
        }),
        ("authentication failed at hop 1", |b| {
            fs::write(b.source_path(1), "{}").unwrap()
        }),
        ("authentication failed at hop 1", |b| {
            let mut signed = sign(&b.hops[1], &b.sources[1]);
            let last = if signed.signature_hex.ends_with('0') {
                "1"
            } else {
                "0"
            };
            signed.signature_hex.replace_range(127.., last);
            b.put_source(1, &signed);
        }),
        ("source chain invalid at hop 1", |b| {
            b.sources[1] = edit(&b.sources[1], "LIMIT 3", "LIMIT 9");
            b.renew();
        }),
        ("source chain invalid at hop 1", |b| {
            b.sources[1] = edit(&b.sources[1], "max 0 hops", "max 1 hop");
            b.renew();
        }),
        ("source chain invalid at hop 0", |b| {
            let parent = format!("v1\nPARENT {}\n", id(&b.sources[1]));
            b.sources[0] = edit(&b.sources[0], "v1\n", &parent);
            b.renew();
        }),
        ("profile_digest_mismatch", |b| {
            let stale = edit(DEFINITION, "Measured item total", "Measured item count");
            fs::write(b.path("definition.json"), stale).unwrap();
        }),
        ("invalid draft at hop 1", |b| {
            let words = edit(&b.drafts[1], "FROM agent", "FROM  agent");
            fs::write(b.draft_path(1), words).unwrap();
        }),
        ("invalid draft at hop 1", |b| {
            fs::write(b.draft_path(1), "HANDFEST v2\n").unwrap()
        }),
        ("invalid draft at hop 1", |b| {
            fs::write(b.draft_path(1), b"\xff").unwrap()
        }),
    ];
    each(cases, |bench, line| bench.both_refused(line));

    let broken = edit(DEFINITION, "\"handfest.domain-profile/v1\"", "\"other/v1\"");
    Bench::with(chain(2), &broken).both_refused("profile_invalid_definition");
}

#[test]
fn a_chain_error_names_the_child_of_the_failing_link() {
    let source = Box::new(NarrowError::EmptyActions);
    for (error, hop) in [
        (ChainStructureError::EmptyChain, 0),
        (ChainStructureError::RootHasParent, 0),
        (ChainStructureError::ProfileContextRequired { hop: 1 }, 1),
        (ChainStructureError::AttenuationFailed { hop: 1, source }, 2),
    ] {
        assert_eq!(source_hop(&error), hop, "{error:?}");
    }
}

#[test]
fn both_records_are_closed_at_every_level() {
    let bench = Bench::new(chain(2));
    let missing = [("working.json", "working"), ("approved.json", "approved")];
    for (file, record) in missing {
        let line = format!("invalid {record} record");
        bench.write_records();
        fs::remove_file(bench.path(file)).unwrap();
        bench.refused(
            &bench.issue_records(&bench.out(), &bench.path("temp")),
            &line,
        );
        // Each first member of an object is repeated with the same value, then joined by another.
        let text = [&bench.plan, &bench.approved][usize::from(record == "approved")].to_string();
        let mapping = format!(
            "\"{}_mapping\":[",
            if record == "working" {
                "proposed"
            } else {
                "approved"
            }
        );
        let hop = if record == "working" {
            "\"anchor_id\":\"anchor-0\","
        } else {
            "\"actor_kind\":\"human\","
        };
        let profile = &text[text.find("\"profile\":").unwrap()..text.len() - 1];
        let meaning = "\"meaning\":\"merge a change\",";
        let entry = text.find(meaning).unwrap();
        assert!(text[..entry].contains(&mapping));
        let mut members = vec![
            (text.len() - 1, format!(",{profile}")),
            (text.find(hop).unwrap(), hop.into()),
            (entry, meaning.into()),
        ];
        if record == "approved" {
            let pinned = "\"id\":\"review.local.v1\"";
            members.push((text.find(pinned).unwrap(), format!("{pinned},")));
        }
        for (at, member) in members {
            let unknown = if member.starts_with(',') {
                ",\"extra\":0"
            } else {
                "\"extra\":0,"
            };
            for added in [member.as_str(), unknown] {
                let mut changed = text.clone();
                changed.insert_str(at, added);
                assert!(serde_json::from_str::<Value>(&changed).is_ok());
                bench.write_records();
                fs::write(bench.path(file), &changed).unwrap();
                bench.refused(
                    &bench.issue_records(&bench.out(), &bench.path("temp")),
                    &line,
                );
                if record == "working" {
                    bench.refused(&bench.review_records(&bench.path("temp")), &line);
                }
                assert_eq!(bench.trace(), Vec::<String>::new());
            }
        }
    }
    bench.accepted();
}

#[test]
fn malformed_record_values_are_refused() {
    let plan: &[(&str, &str)] = &[
        ("/profile", "review.local.v1"),
        ("/profile", "review.local.v1=definition.json"),
        ("/profile", "review.local.v1@sha256:0=definition.json"),
        ("/hops/1/valid_from", "2026-11-26"),
    ];
    for (pointer, value) in plan {
        let mut bench = Bench::new(chain(2));
        put(&mut bench.plan, pointer, *value);
        bench.both_refused("invalid working record");
        put(&mut bench.plan, pointer, 7);
        bench.both_refused("invalid working record");
    }
    let approved = [
        "/profile/id",
        "/profile/digest",
        "/hops/1/source_id",
        "/hops/1/draft_id",
        "/hops/1/parent",
        "/hops/1/signer",
        "/hops/1/actor_kind",
        "/hops/1/assurance",
        "/hops/1/valid_until",
    ];
    for pointer in approved {
        let mut bench = Bench::new(chain(2));
        for value in [json!("?"), json!(7)] {
            put(&mut bench.approved, pointer, value);
            bench.issue_refused("invalid approved record");
        }
    }
    // The parent relationship is always stated, even for the root.
    let mut bench = Bench::new(chain(2));
    bench.approved["hops"][0]
        .as_object_mut()
        .unwrap()
        .remove("parent");
    bench.issue_refused("invalid approved record");
}

#[test]
fn both_records_need_the_same_nonzero_number_of_hops() {
    let mut bench = Bench::new(chain(2));
    let hops = bench.plan["hops"].take();
    bench.plan["hops"] = json!([]);
    bench.both_refused("hop count mismatch");
    bench.approved["hops"].as_array_mut().unwrap().clear();
    bench.issue_refused("hop count mismatch");
    bench.renew();
    bench.approved["hops"].as_array_mut().unwrap().pop();
    bench.issue_refused("hop count mismatch");
    bench.renew();
    assert_eq!(bench.plan["hops"], hops);
    bench.accepted();
}

/// Changes the replacement words of one hop, optionally with the issuer's approval of them.
fn reword(bench: &mut Bench, hop: usize, from: &str, to: &str, approve: bool) {
    let words = edit(&bench.drafts[hop], from, to);
    bench.redraft(hop, &words);
    if approve {
        bench.approve_draft(hop);
    }
}

#[test]
fn every_policy_difference_has_one_line_and_its_own_private_cause() {
    const OTHER_ID: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let cases: &[(PolicyCause, usize, Change)] = &[
        (PolicyCause::SourceWords, 1, |b| {
            let words = edit(&b.sources[1], "LIMIT 3", "LIMIT 2");
            b.put_source(1, &sign(&b.hops[1], &words));
        }),
        (PolicyCause::SourceId, 1, |b| {
            put(&mut b.approved, "/hops/1/source_id", OTHER_ID)
        }),
        (PolicyCause::DraftWords, 1, |b| {
            let last = "\n  AND change.region == \"eu\"";
            reword(b, 1, last, "", false);
        }),
        (PolicyCause::DraftId, 1, |b| {
            put(&mut b.approved, "/hops/1/draft_id", OTHER_ID)
        }),
        (PolicyCause::DraftWords, 1, |b| {
            reword(b, 1, "review.local.v1", "review.local.v2", false)
        }),
        (PolicyCause::DraftWords, 1, |b| {
            let digest = pin(DEFINITION);
            reword(b, 1, digest.split_once(' ').unwrap().1, OTHER_ID, false);
        }),
        (PolicyCause::DraftWords, 1, |b| {
            let clause = format!("PROFILE {}\n", pin(DEFINITION));
            reword(b, 1, &clause, "", false);
        }),
        (PolicyCause::DraftWords, 1, |b| {
            let parent = id(&b.drafts[0]).to_string();
            reword(b, 1, &parent, &id(&b.sources[0]).to_string(), false);
        }),
        (PolicyCause::Parent, 1, |b| {
            let old = id(&b.sources[0]).to_string();
            put(&mut b.approved, "/hops/1/parent", old);
        }),
        (PolicyCause::Pin, 0, |b| {
            put(&mut b.approved, "/profile/id", "review.local.v2")
        }),
        (PolicyCause::Pin, 0, |b| {
            put(&mut b.approved, "/profile/digest", OTHER_ID)
        }),
    ];
    for (cause, hop, change) in cases {
        let mut bench = Bench::new(chain(2));
        change(&mut bench);
        bench.issue_refused(&format!("policy mismatch at hop {hop}"));
        assert_eq!(bench.cause(), Refusal::Policy(*hop, *cause));
        // A signer that cannot be captured is never reached.
        fs::remove_file(bench.key_path(0)).unwrap();
        bench.issue_refused(&format!("policy mismatch at hop {hop}"));
    }
}

#[test]
fn authenticated_outputs_pass_through_the_same_policy_comparison() {
    let bench = Bench::new(chain(2));
    let signed = |words: &[String]| {
        let hops = bench.hops.iter().zip(words);
        let bytes: Vec<_> = hops
            .map(|(hop, words)| serde_json::to_vec(&sign(hop, words)).unwrap())
            .collect();
        authenticate(&bytes).unwrap()
    };
    let (sources, issued) = (signed(&bench.sources), signed(&bench.drafts));
    let compare = |record: &Value| {
        let approved = serde_json::from_value(record.clone()).unwrap();
        compare_outputs(&issued, &approved, &sources)
    };
    assert_eq!(compare(&bench.approved), Ok(()));
    let old = id(&bench.sources[0]).to_string();
    for (pointer, value, hop, cause) in [
        ("/profile/id", "review.local.v2", 0, PolicyCause::Pin),
        ("/hops/1/parent", &old, 1, PolicyCause::Parent),
    ] {
        let mut record = bench.approved.clone();
        put(&mut record, pointer, value);
        assert_eq!(compare(&record), Err(Refusal::Policy(hop, cause)));
    }
}

#[test]
fn each_mapping_array_is_checked_against_the_retained_policies() {
    let line = |fault, hop| Refusal::Mapping(hop, fault).to_string();
    let cases: &[(MappingFault, Remap)] = &[
        (MappingFault::Missing, |record, at| cut(record, at, 4)),
        (MappingFault::Duplicate, |record, at| {
            let entries = record.pointer_mut(at).unwrap().as_array_mut().unwrap();
            entries.push(entries[4].clone());
        }),
        (MappingFault::Extra, |record, at| {
            let entries = record.pointer_mut(at).unwrap().as_array_mut().unwrap();
            entries.push(records(&[([6, 0, 5, 0], "more".into())])[0].clone());
        }),
        (MappingFault::Extra, |record, at| {
            let entries = record.pointer_mut(at).unwrap().as_array_mut().unwrap();
            entries.push(records(&[([5, 1, 5, 0], "more".into())])[0].clone());
        }),
        (MappingFault::Extra, |record, at| {
            put(record, &format!("{at}/4/target_member"), 1)
        }),
        (MappingFault::UnmappedReplacement, |record, at| {
            put(record, &format!("{at}/4/target_occurrence"), 3);
        }),
    ];
    let (proposed, approved) = ("/hops/1/proposed_mapping", "/hops/1/approved_mapping");
    for (fault, change) in cases {
        let mut bench = Bench::new(chain(2));
        change(&mut bench.approved, approved);
        bench.issue_refused(&line(*fault, 1));
        // Two arrays that agree with each other are still incomplete.
        change(&mut bench.plan, proposed);
        bench.both_refused(&line(*fault, 1));
        assert_eq!(bench.cause(), Refusal::Mapping(1, *fault));
        bench.record(DEFINITION);
        change(&mut bench.plan, proposed);
        bench.both_refused(&line(*fault, 1));
        bench.record(DEFINITION);
        bench.accepted();
    }
    let mut bench = Bench::new(chain(2));
    put(
        &mut bench.approved,
        &format!("{approved}/4/target_occurrence"),
        5,
    );
    put(
        &mut bench.approved,
        &format!("{approved}/5/target_occurrence"),
        4,
    );
    bench.issue_refused("clause mapping mismatch at hop 1");
}

#[test]
fn the_order_of_an_array_does_not_matter() {
    let mut bench = Bench::new(chain(2));
    let entries = bench.plan.pointer_mut("/hops/1/proposed_mapping").unwrap();
    entries.as_array_mut().unwrap().reverse();
    bench.accepted();
}

/// One hop with two actions and two selectors whose replacements sort the other way round.
fn lists() -> Vec<Hop> {
    let mut hops = chain(1);
    hops[0].source = "ALLOW git.pr.merge, git.pr.read\nON repo \"feedback-loop-ai/*\", repo \"sample,testing\"\nLIMIT 3 calls\n".into();
    hops[0].draft = "ALLOW review.read, review.write\nON archive \"sample,testing\", repository \"feedback-loop-ai/*\"\nLIMIT 3 calls\n".into();
    let entry = |coordinates, meaning: &str| (coordinates, meaning.to_string());
    hops[0].mapping = vec![
        entry([0, 0, 0, 0], "same depth"),
        entry([1, 0, 1, 1], "merge becomes write"),
        entry([1, 1, 1, 0], "read stays read"),
        entry([2, 0, 2, 1], "hosted repositories"),
        entry([2, 1, 2, 0], "the archived sample"),
        entry([3, 0, 3, 0], "same calls"),
    ];
    hops
}

#[test]
fn list_members_are_mapped_one_by_one() {
    let mut bench = Bench::new(lists());
    let review = bench.accepted();
    for (from, to, meaning) in [
        (
            "[1.0] ALLOW git.pr.merge",
            "[1.1] ALLOW review.write",
            "merge becomes write",
        ),
        (
            "[1.1] ALLOW git.pr.read",
            "[1.0] ALLOW review.read",
            "read stays read",
        ),
        (
            "[2.0] ON repo \"feedback-loop-ai/*\"",
            "[2.1] ON repository \"feedback-loop-ai/*\"",
            "hosted repositories",
        ),
        (
            "[2.1] ON repo \"sample,testing\"",
            "[2.0] ON archive \"sample,testing\"",
            "the archived sample",
        ),
    ] {
        assert!(
            review.contains(&shown(from, to, meaning)),
            "{from}\n{review}"
        );
    }
    for (first, second) in [(1, 2), (3, 4)] {
        bench.record(DEFINITION);
        cut(&mut bench.plan, "/hops/0/proposed_mapping", second);
        cut(&mut bench.approved, "/hops/0/approved_mapping", second);
        bench.both_refused("missing clause mapping at hop 0");

        // An exchange is visible in the review and is not what the issuer approved.
        bench.record(DEFINITION);
        for (entry, member) in [(first, 0), (second, 1)] {
            put(
                &mut bench.plan,
                &format!("/hops/0/proposed_mapping/{entry}/target_member"),
                member,
            );
        }
        let exchanged = bench.review();
        assert_eq!((exchanged.status, exchanged.stdout == review), (0, false));
        bench.issue_refused("clause mapping mismatch at hop 0");
    }
}

#[test]
fn an_addition_cannot_be_mapped() {
    let additions = [
        (
            "ALLOW review.write",
            "ALLOW review.read, review.write",
            [1, 1],
        ),
        (
            "ON repository",
            "ON archive \"sample,a\", repository",
            [2, 1],
        ),
        (
            "repository \"feedback-loop-ai/*\"",
            "repository \"feedback-loop-ai/*\", repository \"feedback-loop-ai/x\"",
            [2, 0],
        ),
    ];
    for (from, to, target) in additions {
        let mut hops = chain(1);
        hops[0].draft = edit(&hops[0].draft, from, to);
        let occurrence = target[0];
        hops[0].mapping[occurrence].0[3] = target[1];
        let mut bench = Bench::new(hops);
        bench.both_refused("unmapped replacement at hop 0");
        let other = records(&[([occurrence, 0, occurrence, 1 - target[1]], "added".into())]);
        for (record, side) in [
            (&mut bench.plan, "proposed"),
            (&mut bench.approved, "approved"),
        ] {
            let entries = record["hops"][0][format!("{side}_mapping")]
                .as_array_mut()
                .unwrap();
            entries.push(other[0].clone());
        }
        bench.both_refused("duplicate clause mapping at hop 0");
    }
}

#[test]
fn several_sources_may_become_one_member_with_each_meaning_kept() {
    let mut hops = lists();
    hops[0].draft =
        "ALLOW review.read\nON repository \"feedback-loop-ai/*\"\nLIMIT 3 calls\n".into();
    hops[0].source =
        "ALLOW git.pr.merge, git.pr.read\nON repo \"feedback-loop-ai/*\"\nLIMIT 3 calls\n".into();
    hops[0].mapping.remove(4);
    for entry in &mut hops[0].mapping {
        entry.0[3] = 0;
    }
    hops[0].mapping[1].1 = "reduce write to read".into();
    let review = Bench::new(hops).accepted();
    for (from, meaning) in [
        ("0] ALLOW git.pr.merge", "reduce write to read"),
        ("1] ALLOW git.pr.read", "read stays read"),
    ] {
        assert!(review.contains(&shown(
            &format!("[1.{from}"),
            "[1.0] ALLOW review.read",
            meaning
        )));
    }
}

#[test]
fn each_action_member_lists_all_its_matches_in_the_definition() {
    let mut hops = lists();
    hops[0].draft =
        "ALLOW review.*, review.read\nON repository \"feedback-loop-ai/*\"\nLIMIT 3 calls\n".into();
    hops[0].source =
        "ALLOW git.pr.merge, git.pr.read\nON repo \"feedback-loop-ai/*\"\nLIMIT 3 calls\n".into();
    hops[0].mapping.remove(4);
    hops[0].mapping[1].0[3] = 0;
    hops[0].mapping[2].0[3] = 1;
    hops[0].mapping[3].0[3] = 0;
    let write = "\"review.write\": {\"meaning\": \"Merge one reviewed change\", \"resource_kinds\": [\"repository\", \"archive\"]},\n    ";
    let other = "\"other.read\":";
    let moved = edit(
        &edit(DEFINITION, write, ""),
        other,
        &format!("{write}{other}"),
    );
    for definition in [DEFINITION, &moved] {
        let review = Bench::with(hops.clone(), definition).accepted();
        assert_eq!(
            block(&review, "selected definition says:\n", "  [2.0]"),
            "  [1.0] ALLOW review.* covers:\n    review.read: Read one reviewed change (on repository)\n    review.write: Merge one reviewed change (on archive, repository)\n  [1.1] ALLOW review.read covers:\n    review.read: Read one reviewed change (on repository)\n"
        );
    }
}

#[test]
fn a_selector_is_shown_as_the_signed_text_spells_it() {
    let quoted = r#""feedback-loop-ai/a\"b\\c""#;
    let mut hops = lists();
    hops[0].source = edit(&hops[0].source, "\"feedback-loop-ai/*\"", quoted);
    hops[0].draft = edit(&hops[0].draft, "\"feedback-loop-ai/*\"", quoted);
    let scope = r#""feedback-loop-ai/a\"b\\*""#;
    let review = Bench::with(hops, &edit(DEFINITION, "\"feedback-loop-ai/*\"", scope)).accepted();
    let [from, to] = ["[2.0] ON repo", "[2.1] ON repository"].map(|on| format!("{on} {quoted}"));
    for expected in [
        shown(&from, &to, "hosted repositories"),
        format!("  {to}\n    repository: One hosted repository (scope repository {scope})\n"),
    ] {
        assert!(review.contains(&expected), "{expected}\n{review}");
    }
}

#[test]
fn every_restricted_field_is_shown_with_its_declared_type() {
    let facts = "\"facts\": {";
    let more = r#""facts": {
    "change.count": {"meaning": "Changed files", "type": "int", "unit": "files", "producers": ["review.host"]},
    "change.ready": {"meaning": "Checks passed", "type": "bool", "unit": null, "producers": ["review.host"]},
    "change.when": {"meaning": "Time of the change", "type": "timestamp", "unit": null, "producers": ["review.host"]},"#;
    let mut hops = chain(1);
    hops[0].draft = "ALLOW review.write\nON repository \"feedback-loop-ai/*\"\nWHERE change.count <= 3\n  AND change.ready == true\n  AND change.region == \"eu\"\n  AND change.when <= 2026-11-26T18:00:00Z\nLIMIT 9.0 USD sum(billing.total)\n".into();
    hops[0].source = edit(
        &edit(&hops[0].draft, "review.write", "git.pr.merge"),
        "repository",
        "repo",
    );
    hops[0].mapping = straight(&[
        "depth", "merge", "where", "count", "ready", "eu", "when", "sum",
    ]);
    let review = Bench::with(hops, &edit(DEFINITION, facts, more)).accepted();
    let fields = "  billing.total: Measured item total (type decimal, unit USD, produced by billing.audit, billing.primary)
  change.count: Changed files (type int, unit files, produced by review.host)
  change.ready: Checks passed (type bool, unit none, produced by review.host)
  change.region: Region of the change (type str, unit none, produced by review.host)
  change.when: Time of the change (type timestamp, unit none, produced by review.host)
";
    assert!(review.contains(fields), "{review}");
}

#[test]
fn a_facts_age_limit_is_shown_only_when_the_definition_sets_one() {
    let plain = "\"producers\": [\"review.host\"]";
    assert!(DEFINITION.contains(plain), "{DEFINITION}");
    let mut hops = chain(1);
    hops[0].draft = "ALLOW review.write\nON repository \"feedback-loop-ai/*\"\nWHERE change.region == \"eu\"\nLIMIT 9.0 USD sum(billing.total)\n".into();
    hops[0].source = edit(
        &edit(&hops[0].draft, "review.write", "git.pr.merge"),
        "repository",
        "repo",
    );
    hops[0].mapping = straight(&["depth", "merge", "where", "eu", "sum"]);
    let limited = DEFINITION.replacen(plain, &format!("{plain}, \"max_age_seconds\": 90"), 1);
    let total = "  billing.total: Measured item total (type decimal, unit USD, produced by billing.audit, billing.primary)\n";
    let region =
        "  change.region: Region of the change (type str, unit none, produced by review.host";
    for (definition, limit) in [
        (DEFINITION, ")\n"),
        (limited.as_str(), ", younger than 90 seconds)\n"),
    ] {
        let review = Bench::with(hops.clone(), definition).accepted();
        let expected = format!("{total}{region}{limit}");
        assert!(review.contains(&expected), "{expected}\n{review}");
    }
}

#[test]
fn every_proof_operand_is_compared_at_review_and_at_issue() {
    let key = |index: u8| actor(index).key_id().to_string();
    let anchor = "/hops/1/anchor_id";
    let cases: &[(&str, Change)] = &[
        ("signer mismatch at hop 1", |b| {
            reword(
                b,
                1,
                &actor(1).key_id().to_string(),
                &actor(7).key_id().to_string(),
                true,
            );
        }),
        ("actor kind mismatch at hop 1", |b| {
            reword(b, 1, "FROM agent", "FROM service", true)
        }),
        ("missing anchor at hop 1", |b| {
            b.plan["hops"][1]
                .as_object_mut()
                .unwrap()
                .remove("anchor_id");
        }),
        ("anchor mismatch at hop 1", |b| {
            put(&mut b.plan, "/hops/1/anchor_id", "anchor-0")
        }),
        ("start mismatch at hop 1", |b| {
            put(&mut b.plan, "/hops/1/valid_from", "2026-11-26T10:00:59Z")
        }),
        ("end mismatch at hop 1", |b| {
            put(&mut b.plan, "/hops/1/valid_until", "2026-11-26T19:59:01Z")
        }),
    ];
    for (line, change) in cases {
        let mut bench = Bench::new(chain(2));
        change(&mut bench);
        bench.review_refused(line);
        bench.refused(&bench.issue(), line);
        assert_eq!(bench.trace(), ["keyid 0", "keyid 1"], "{line}");
    }
    // The issuer's record has to agree too, and it alone knows the approved assurance.
    for (pointer, value, line) in [
        ("/hops/1/signer", key(7), "signer mismatch at hop 1"),
        (
            "/hops/1/actor_kind",
            "service".into(),
            "actor kind mismatch at hop 1",
        ),
        (
            "/hops/1/assurance",
            "passkey".into(),
            "assurance mismatch at hop 1",
        ),
        (anchor, "anchor-0".into(), "anchor mismatch at hop 1"),
        (
            "/hops/1/valid_from",
            START.into(),
            "start mismatch at hop 1",
        ),
        ("/hops/1/valid_until", END.into(), "end mismatch at hop 1"),
    ] {
        let mut bench = Bench::new(chain(2));
        put(&mut bench.approved, pointer, value);
        bench.refused(&bench.issue(), line);
        assert_eq!(bench.trace(), ["keyid 0", "keyid 1"], "{line}");
        bench.record(DEFINITION);
        bench.issued();
    }
}

#[test]
fn the_default_anchor_must_still_be_named() {
    let mut hops = chain(2);
    hops[1].anchor = "local-ed25519".into();
    let mut bench = Bench::new(hops);
    bench.accepted();
    bench.plan["hops"][1]
        .as_object_mut()
        .unwrap()
        .remove("anchor_id");
    bench.review_refused("missing anchor at hop 1");
    bench.refused(&bench.issue(), "missing anchor at hop 1");
    assert_eq!(bench.count("sign"), 0);
}

#[test]
fn a_source_outside_its_window_keeps_exactly_that_window() {
    const YEAR: i64 = 365 * 86_400;
    for shift in [-YEAR, 2 * YEAR] {
        let mut hops = chain(1);
        hops[0].start += shift;
        hops[0].end += shift;
        let (start, end) = (
            format_rfc3339_utc(hops[0].start),
            format_rfc3339_utc(hops[0].end),
        );
        let mut bench = Bench::new(hops);
        let review = bench.accepted();
        assert!(review.contains(&format!("start: {start}\nend: {end}\n")));

        put(&mut bench.plan, "/hops/0/valid_until", END);
        bench.review_refused("end mismatch at hop 0");
        bench.refused(&bench.issue(), "end mismatch at hop 0");
        put(&mut bench.approved, "/hops/0/valid_until", END);
        bench.refused(&bench.issue(), "end mismatch at hop 0");
        assert_eq!(bench.trace(), ["keyid 0"]);
    }
}

#[test]
fn unsafe_or_blank_text_is_refused_at_its_hop_before_anything_is_shown() {
    let wire = format!("agent \"P{BIDI}2\"");
    let mut name = Bench::new(chain(2));
    name.sources[1] = edit(&name.sources[1], "agent \"P2\"", &wire);
    name.renew();
    let mut selector = Bench::new(chain(2));
    selector.sources[1] = edit(&selector.sources[1], "ai/*", &format!("ai/{BIDI}*"));
    selector.renew();
    let mut draft = Bench::new(chain(2));
    reword(&mut draft, 1, "agent \"P2\"", &wire, true);
    let mut hops = chain(2);
    hops[1].anchor = format!("anchor{BIDI}");
    for bench in [name, selector, draft, Bench::new(hops)] {
        bench.both_refused("unsafe review text at hop 1");
    }

    let unsafe_meaning = format!("only {BIDI} changes");
    for meaning in [&unsafe_meaning, "", " ", "    ", "\u{2003}", "two\nlines"] {
        let mut bench = Bench::new(chain(2));
        let approved = "/hops/1/approved_mapping/4/meaning";
        put(&mut bench.approved, approved, meaning);
        // A blank at a later hop is reported ahead of a policy difference at an earlier one.
        put(
            &mut bench.approved,
            "/hops/0/source_id",
            id(&bench.sources[1]).to_string(),
        );
        bench.issue_refused("unsafe review text at hop 1");
        put(
            &mut bench.plan,
            "/hops/1/proposed_mapping/4/meaning",
            meaning,
        );
        bench.both_refused("unsafe review text at hop 1");
        put(&mut bench.approved, approved, "only European changes");
        bench.both_refused("unsafe review text at hop 1");
        // The same text as an escape instead of a literal character.
        let escaped: String = meaning
            .chars()
            .map(|c| format!("\\u{:04x}", c as u32))
            .collect();
        let plan = bench.plan.to_string();
        let literal = serde_json::to_string(meaning).unwrap();
        let plan = edit(
            &plan,
            &format!("\"meaning\":{literal}"),
            &format!("\"meaning\":\"{escaped}\""),
        );
        fs::write(bench.path("working.json"), plan).unwrap();
        bench.refused(
            &bench.review_records(&bench.path("temp")),
            "unsafe review text at hop 1",
        );
    }
    // An unsafe signed anchor is refused as text even where both records name a safe one.
    let mut hops = chain(2);
    hops[1].anchor = format!("anchor{BIDI}");
    let mut anchored = Bench::new(hops);
    put(&mut anchored.plan, "/hops/1/anchor_id", "anchor-1");
    put(&mut anchored.approved, "/hops/1/anchor_id", "anchor-1");
    anchored.both_refused("unsafe review text at hop 1");
    for (record, pointer) in [
        ("plan", "/hops/1/anchor_id"),
        ("approved", "/hops/1/anchor_id"),
    ] {
        let mut bench = Bench::new(chain(2));
        let record = if record == "plan" {
            &mut bench.plan
        } else {
            &mut bench.approved
        };
        put(record, pointer, unsafe_meaning.as_str());
        bench.issue_refused("unsafe review text at hop 1");
    }
    let mut spaced = Bench::new(chain(2));
    for (record, side) in [
        (&mut spaced.plan, "proposed"),
        (&mut spaced.approved, "approved"),
    ] {
        put(
            record,
            &format!("/hops/1/{side}_mapping/4/meaning"),
            "  replacement term  ",
        );
    }
    assert!(spaced
        .accepted()
        .contains("proposed meaning:   replacement term  \n"));
}

#[test]
fn the_first_of_two_faults_is_reported() {
    let end = |b: &mut Bench, hop: usize| {
        put(&mut b.plan, &format!("/hops/{hop}/valid_until"), EARLIER);
    };
    const EARLIER: &str = "2026-11-26T15:00:00Z";
    let mut bench = Bench::new(chain(2));
    put(&mut bench.plan, "/hops/1/anchor_id", "other");
    end(&mut bench, 1);
    bench.review_refused("anchor mismatch at hop 1");
    bench.refused(&bench.issue(), "anchor mismatch at hop 1");

    bench.record(DEFINITION);
    put(&mut bench.plan, "/hops/0/anchor_id", "other");
    reword(&mut bench, 1, "FROM agent", "FROM service", true);
    bench.review_refused("anchor mismatch at hop 0");
    bench.refused(&bench.issue(), "anchor mismatch at hop 0");

    // A removed restriction is a policy difference, not the mapping fault it causes.
    let mut bench = Bench::new(chain(2));
    reword(&mut bench, 1, "\n  AND change.region == \"eu\"", "", false);
    bench.review_refused("extra clause mapping at hop 1");
    bench.issue_refused("policy mismatch at hop 1");
    let mut forged = sign(&bench.hops[1], &bench.sources[1]);
    forged.valid_until += 1;
    bench.put_source(1, &forged);
    bench.issue_refused("authentication failed at hop 1");

    // Every source is authenticated before the definition is looked at.
    fs::write(bench.path("definition.json"), "{}").unwrap();
    bench.both_refused("authentication failed at hop 1");
    fs::remove_file(bench.path("definition.json")).unwrap();
    bench.both_refused("definition capture failed");
}

#[test]
fn a_term_outside_the_vocabulary_fails_the_unsigned_check() {
    let mut bench = Bench::new(chain(2));
    reword(&mut bench, 1, "change.region", "change.owner", true);
    bench.refused(&bench.review(), "preflight failed");
    assert_eq!(bench.trace(), ["profile-preflight 0"]);
    bench.refused(&bench.issue(), "preflight failed");
    assert_eq!(bench.trace(), ["keyid 0", "keyid 1", "profile-preflight 0"]);

    put(&mut bench.plan, "/hops/1/valid_until", END);
    bench.review_refused("end mismatch at hop 1");
    cut(&mut bench.plan, "/hops/1/proposed_mapping", 4);
    bench.both_refused("missing clause mapping at hop 1");
}

/// The executable is the operator's choice. One that approves every draft with the right IDs
/// changes no refusal, and nothing is shown, signed or left behind.
#[test]
fn a_preflight_that_approves_everything_decides_nothing() {
    let faults: [(&str, &str, &str); 4] = [
        (
            "change.region",
            "change.owner",
            "field 'change.owner' is not declared",
        ),
        (
            "ON repository",
            "ON printer",
            "resource kind 'printer' is not declared",
        ),
        (
            "\"feedback-loop-ai/*\"",
            "\"*\"",
            "resource 'repository \"*\"' exceeds the declared ID scope of its kind",
        ),
        (
            "ALLOW review.write",
            "ALLOW review.erase",
            "action 'review.erase' matches no declared action",
        ),
    ];
    for (from, to, cause) in faults {
        let mut bench = Bench::new(chain(2));
        // The root changes too where the child would otherwise be broader than its parent.
        for hop in 0..2 {
            if bench.drafts[hop].contains(from) {
                reword(&mut bench, hop, from, to, true);
            }
            let (old, new) = (bench.draft_parent(1), id(&bench.drafts[0]).to_string());
            if old != new {
                reword(&mut bench, 1, &old, &new, true);
                put(&mut bench.approved, "/hops/1/parent", new);
            }
        }
        let ids = [0, 1].map(|hop| format!("\"{}\"", id(&bench.drafts[hop])));
        let approve = format!(
            "printf '{{\"draft_ids\":[%s]}}\\n' '{}' > \"$log.out\"\n: > \"$log.err\"\nstatus=0",
            ids.join(",")
        );
        bench.after = at("profile-preflight 0", &approve);
        bench.refused(&bench.review(), "preflight failed");
        assert_eq!(bench.trace(), ["profile-preflight 0"]);
        bench.refused(&bench.issue(), "preflight failed");
        assert_eq!(bench.count("sign"), 0, "{to}");
        let Refusal::Vocabulary(ProfileChainError::Grant { source, .. }) = bench.cause() else {
            panic!("{to}");
        };
        assert_eq!(source.to_string(), cause);
    }
}

#[test]
fn a_draft_outside_the_definition_is_never_rendered() {
    let bench = Bench::new(chain(1));
    let source = verify_chain(&[sign(&bench.hops[0], &bench.sources[0])]).unwrap();
    let pinned = parse_mandate(&bench.drafts[0]).unwrap();
    let reference = pinned.profile().unwrap();
    let entries = [(reference.clone(), DEFINITION.as_bytes())];
    let registry = ProfileRegistry::build(&entries).unwrap();
    let definition = registry.resolve(reference).unwrap();
    let render = |words: String| {
        let ast = parse_mandate(&words).unwrap();
        let hop = ReviewedHop {
            source: &source[0],
            source_words: &bench.sources[0],
            draft: &Draft { words, ast },
            mapping: &[],
        };
        render_review(reference, definition, &[hop])
    };
    assert!(render(bench.drafts[0].clone()).is_ok());
    for (from, to) in [
        ("ALLOW review.write", "ALLOW review.erase"),
        ("ON repository", "ON printer"),
        ("billing.total", "billing.other"),
    ] {
        let error = render(bench.drafts[0].replace(from, to)).unwrap_err();
        let ProfileChainError::Grant { hop: 0, source } = error else {
            panic!("{error:?}");
        };
        match source {
            ProfileGrantError::UndeclaredAction(action) => {
                assert_eq!(action.to_string(), "review.erase");
            }
            ProfileGrantError::UndeclaredResourceKind(kind) => assert_eq!(kind.kind(), "printer"),
            ProfileGrantError::UndeclaredField(field) => assert_eq!(field, "billing.other"),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn an_obsolete_parent_link_is_refused_before_signing() {
    let mut bench = Bench::new(chain(3));
    let (new, old) = (
        id(&bench.drafts[1]).to_string(),
        id(&bench.sources[1]).to_string(),
    );
    reword(&mut bench, 2, &new, &old, false);
    bench.issue_refused("policy mismatch at hop 2");
    // Even an approved obsolete link cannot pass the check of the whole chain.
    bench.approve_draft(2);
    put(&mut bench.approved, "/hops/2/parent", old);
    bench.refused(&bench.issue(), "preflight failed");
    assert_eq!(bench.count("sign"), 0);
}

/// Pins one source to another valid revision of the vocabulary and records it as approved.
fn profiled_source(len: usize) -> Bench {
    let mut bench = Bench::new(chain(len));
    let other = edit(DEFINITION, "Unrelated reading", "Other reading");
    let last = len - 1;
    let text = bench.drafts[last].replace(&pin(DEFINITION), &pin(&other));
    bench.sources[last] = match last {
        0 => text,
        _ => text.replace(
            &id(&bench.drafts[0]).to_string(),
            &id(&bench.sources[0]).to_string(),
        ),
    };
    bench.renew();
    bench
}

#[test]
fn a_profiled_source_is_refused_before_its_chain_is_judged() {
    for len in [1, 2] {
        let line = format!("legacy source required at hop {}", len - 1);
        let mut bench = profiled_source(len);
        let bytes: Vec<_> = (0..len)
            .map(|n| fs::read(bench.source_path(n)).unwrap())
            .collect();
        let sources = authenticate(&bytes).unwrap();
        assert_eq!(sources[len - 1].words, bench.sources[len - 1]);
        bench.both_refused(&line);
        for hop in 0..len {
            fs::remove_file(bench.key_path(hop)).unwrap();
        }
        bench.both_refused(&line);
        assert_eq!(bench.cause(), Refusal::LegacySource(len - 1));

        for (n, hop) in chain(len).iter().enumerate() {
            let key = serde_json::to_string(&actor(hop.from).to_key_file()).unwrap();
            fs::write(bench.key_path(n), key).unwrap();
        }
        bench.sources = words(&bench.hops, None, |hop| &hop.source);
        bench.renew();
        bench.accepted();
    }
}

/// Signs a root's words as a security key does: the evidence is the authenticator's flags.
fn sign_with_authenticator(hop: &Hop, words: &str) -> SignedMandate {
    let key = actor(hop.from);
    let mut signed = SignedMandate {
        canonical_words: words.into(),
        anchor_id: hop.anchor.clone(),
        assurance: "passkey".into(),
        actor_kind: hop.kind.into(),
        signer_key: authenticator(hop.from),
        valid_from: hop.start,
        valid_until: hop.end,
        signature_hex: String::new(),
    };
    let mut auth_data = Sha256::digest(DEFAULT_FIDO2_RP_ID).to_vec();
    auth_data.extend([FIDO2_FLAG_UP, 0, 0, 0, 7]);
    let mut message = auth_data.clone();
    message.extend(Sha256::digest(signing_payload(&signed)));
    let assertion = Fido2AssertionEnvelope {
        rp_id: DEFAULT_FIDO2_RP_ID.into(),
        auth_data,
        signature: key.sign_payload(&message).unwrap().try_into().unwrap(),
    };
    signed.signature_hex = hex::encode(assertion.encode().unwrap());
    signed
}

fn authenticator(index: u8) -> String {
    let key = actor(index).public_key_bytes();
    format_fido2_ed25519_key_id(&key).unwrap().to_string()
}

#[test]
fn a_source_with_verified_evidence_is_refused_before_any_signature() {
    let mut bench = Bench::new(chain(1));
    let (local, passkey) = (actor(0).key_id().to_string(), authenticator(0));
    for text in [&mut bench.sources[0], &mut bench.drafts[0]] {
        *text = edit(text, &local, &passkey);
    }
    bench.redraft(0, &bench.drafts[0].clone());
    bench.record(DEFINITION);
    let source = sign_with_authenticator(&bench.hops[0], &bench.sources[0]);
    bench.put_source(0, &source);
    put(&mut bench.approved, "/hops/0/signer", passkey);
    put(&mut bench.approved, "/hops/0/assurance", "passkey");

    let grants = authenticate(&[fs::read(bench.source_path(0)).unwrap()]).unwrap();
    assert!(grants[0].grant.has_evidence_attachment());
    let review = bench.review();
    assert_eq!((review.status, review.stderr.as_str()), (0, ""));
    // The key file of the plan is usable, but it is not the authenticator that signed the source.
    bench.refused(&bench.issue(), "signer mismatch at hop 0");
    assert_eq!(bench.trace(), ["keyid 0"]);

    bench.sources = words(&bench.hops, None, |hop| &hop.source);
    bench.drafts = words(&bench.hops, Some(&pin(DEFINITION)), |hop| &hop.draft);
    bench.renew();
    let grants = authenticate(&[fs::read(bench.source_path(0)).unwrap()]).unwrap();
    assert!(!grants[0].grant.has_evidence_attachment());
    bench.accepted();
}

#[test]
fn the_preflight_reply_is_exact() {
    let unlisted = "0".repeat(64);
    let edits = [
        // Another well-formed ID in the middle, one missing, one repeated and one malformed.
        (
            format!(r#"sed -i 's/\(",".*\)[0-9a-f]\{{64\}}\(","\)/\1{unlisted}\2/' "$log.out""#),
            "draft ID mismatch at hop 1",
        ),
        (r#"sed -i 's/,"[^"]*"\]/]/' "$log.out""#.into(), ""),
        (
            r#"sed -i 's/,\("[^"]*"\)\]/,\1,\1]/' "$log.out""#.into(),
            "",
        ),
        (r#"sed -i 's/sha256:/sha512:/' "$log.out""#.into(), ""),
        (r#"sed -i 's/\["[^"]*"/[0/' "$log.out""#.into(), ""),
        (r#"sed -i 's/:\[.*\]/:0/' "$log.out""#.into(), ""),
        (r#"echo '[]' > "$log.out""#.into(), ""),
        (r#"echo '{}' > "$log.out""#.into(), ""),
        (r#"printf '\377\n' > "$log.out""#.into(), ""),
        // Other spellings of the same value.
        (r#"sed -i 's/,/, /' "$log.out""#.into(), ""),
        (r#"sed -i 's/^/ /' "$log.out""#.into(), ""),
        (r#"sed -i 's/$/\r/' "$log.out""#.into(), ""),
        (r#"echo >> "$log.out""#.into(), ""),
        (r#"printf '%s' "$(cat "$log.out")" > "$log.out""#.into(), ""),
        (
            r#"sed -i 's/draft_ids/\\u0064raft_ids/' "$log.out""#.into(),
            "",
        ),
        (r#"sed -i 's/}/,"extra":0}/' "$log.out""#.into(), ""),
        (r#"sed -i 's/{\(.*\)}/{\1,\1}/' "$log.out""#.into(), ""),
        (r#"echo marker >> "$log.err""#.into(), ""),
    ];
    let mut bench = Bench::new(chain(3));
    for (action, line) in edits {
        let line = if line.is_empty() {
            "invalid preflight response"
        } else {
            line
        };
        bench.after = at("profile-preflight 0", &action);
        bench.refused(&bench.review(), line);
        bench.refused(&bench.issue(), line);
        assert_eq!(
            (bench.count("keyid"), bench.count("sign")),
            (3, 0),
            "{action}"
        );
    }
    bench.after = at("profile-preflight 0", "status=3");
    bench.refused(&bench.review(), "preflight failed");
    bench.refused(&bench.issue(), "preflight failed");
    bench.after.clear();
    bench.accepted();
}

#[test]
fn a_child_that_cannot_start_has_failed() {
    let mut bench = Bench::new(chain(2));
    bench.write_records();
    let (plan, reviewed, out) = (
        bench.path("working.json"),
        bench.path("approved.json"),
        bench.out(),
    );
    let missing = bench.path("no-handfest");
    let issue = |handfest: &Path| {
        let line: [&Path; 10] = [
            "example".as_ref(),
            "issue".as_ref(),
            "--handfest".as_ref(),
            handfest,
            "--plan".as_ref(),
            &plan,
            "--reviewed".as_ref(),
            &reviewed,
            "--out".as_ref(),
            &out,
        ];
        walkthrough::run(line, &bench.path("temp"))
    };
    bench.refused(&issue(&missing), "key identification failed at hop 0");
    let review: [&Path; 6] = [
        "example".as_ref(),
        "review".as_ref(),
        "--handfest".as_ref(),
        &missing,
        "--plan".as_ref(),
        &plan,
    ];
    bench.refused(
        &walkthrough::run(review, &bench.path("temp")),
        "preflight failed",
    );

    bench.after = at("keyid 1", "chmod 600 \"$0\"");
    bench.refused(&bench.issue(), "preflight failed");
    assert_eq!(bench.trace(), ["keyid 0", "keyid 1"]);
    bench.after = at("profile-preflight 0", "chmod 600 \"$0\"");
    bench.refused(&bench.issue(), "signing failed at hop 0");
    assert_eq!(bench.count("sign"), 0);
    bench.after.clear();
    bench.issued();
}

#[test]
fn every_operand_of_both_commands_is_required() {
    let bench = Bench::new(chain(1));
    bench.write_records();
    let handfest = bench.write_wrapper();
    let pairs = [
        ("--handfest", handfest),
        ("--plan", bench.path("working.json")),
        ("--reviewed", bench.path("approved.json")),
        ("--out", bench.out()),
    ];
    for (command, count) in [("review", 2), ("issue", 4)] {
        for (omitted, _) in &pairs[..count] {
            let mut line = vec!["example".into(), command.into()];
            for (flag, value) in pairs[..count].iter().filter(|(flag, _)| flag != omitted) {
                line.extend([PathBuf::from(flag), value.clone()]);
            }
            let outcome = walkthrough::run(line, &bench.path("temp"));
            assert_eq!((outcome.status, outcome.stdout.as_str()), (2, ""));
            let listed = outcome
                .stderr
                .lines()
                .filter(|line| line.starts_with("  --"));
            let listed: Vec<_> = listed
                .map(|line| line.trim().split_once(' ').unwrap().0)
                .collect();
            assert_eq!(listed, [*omitted], "{}", outcome.stderr);
            assert_eq!(bench.trace(), Vec::<String>::new());
            bench.is_clean();
        }
    }
    let help = walkthrough::run(["example", "--help"], &bench.path("temp"));
    assert_eq!((help.status, help.stderr.as_str()), (0, ""));
    assert!(help.stdout.contains("issue"));
    bench.accepted();
}

#[test]
fn only_the_exact_software_spelling_identifies_a_signer() {
    let good = actor(0).key_id().to_string();
    let digits = good.strip_prefix("ed25519:").unwrap();
    assert_eq!(
        software_key(format!("{good}\n").as_bytes()),
        Some(actor(0).key_id())
    );
    for bad in [
        String::new(),
        good.clone(),
        format!("{good}\n\n"),
        format!("{good} \n"),
        format!(" {good}\n"),
        format!("{good}\r\n"),
        format!("{good}\n{good}\n"),
        "ed25519:xyz\n".into(),
        format!("ed25519:{}\n", &digits[1..]),
        format!("ed25519:{digits}0\n"),
        format!("ed25519:{}g\n", &digits[1..]),
        format!("ed25519:{}\n", digits.to_uppercase()),
        format!("passkey:{digits}\n"),
    ] {
        assert_eq!(software_key(bad.as_bytes()), None, "{bad:?}");
    }
    assert_eq!(software_key(b"\xff\n"), None);
}

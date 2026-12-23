//! Proofs of the HF-205 rule that chooses one grant chain among several.

use handfest_core::ast::{
    encode_lower_hex, AstError, Decimal, KeyId, MandateId, Scalar, MAX_RFC3339_TIMESTAMP,
    MIN_RFC3339_TIMESTAMP,
};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    verify_legacy_chain_structure, ActionRequest, ChainStructureError, QuotaSnapshot,
    RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
};
use handfest_core::profile::{ProfileDigest, ProfileRef};
use handfest_core::receipt::{EvidenceState, ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::select::{
    actor_mismatch_reason, check_candidate_limits, judge_chain, select, CandidateSet,
    RefusedCandidate, Selection, SelectionError, SelectionInputs, MAX_CANDIDATES,
    MAX_CANDIDATE_MANDATES,
};
use handfest_core::trust::{GateInputs, TrustBinding, TrustCause, TrustPolicy, TrustRuling};
use handfest_core::{AssuranceLevel, Verdict};
use serde_json::{json, Value};

const NOW: i64 = 1_764_000_000;
const ALICE: u8 = 0xa1;
const BOB: u8 = 0xb2;
const AGENT: u8 = 0xdd;

type Chain = Vec<VerifiedMandate>;

fn key(byte: u8) -> KeyId {
    KeyId::new("ed25519", format!("{byte:02x}").repeat(32)).unwrap()
}

fn verified(words: &str) -> VerifiedMandate {
    let ast = parse_mandate(words).unwrap_or_else(|err| panic!("{err}: {words}"));
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".into(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: NOW - 100,
        valid_until: NOW + 100,
    };
    VerifiedMandate::legacy(ast, proof)
}

/// A root of `signer` to the agent. `name` alone tells roots with equal terms apart.
fn root(signer: u8, name: &str, terms: &str) -> VerifiedMandate {
    let (from, to) = (key(signer), key(AGENT));
    verified(&format!(
        "HANDFEST v1\nFROM human \"{name}\" (key: {from})\nTO agent \"bot\" (key: {to})\nDELEGATION max 9 hops\nALLOW git.pr.merge\nON repo \"acme/*\"\n{terms}"
    ))
}

/// The agent's own grant below `parent`.
fn child(parent: &VerifiedMandate, name: &str, hops: u32, resource: &str) -> VerifiedMandate {
    let (parent, bot) = (parent.ast.mandate_id(), key(AGENT));
    let unit = if hops == 1 { "hop" } else { "hops" };
    verified(&format!(
        "HANDFEST v1\nPARENT {parent}\nFROM agent \"bot\" (key: {bot})\nTO agent \"{name}\" (key: {bot})\nDELEGATION max {hops} {unit}\nALLOW git.pr.merge\nON repo \"{resource}\"\n"
    ))
}

/// A chain of `hops` grants that permits [`request`].
fn chain(name: &str, hops: u32) -> Chain {
    let mut chain = vec![root(ALICE, name, "")];
    for below in 1..hops {
        let parent = chain.last().unwrap();
        chain.push(child(parent, "bot", 9 - below, "acme/*"));
    }
    chain
}

/// The order that a user gets from sorting the printed IDs.
fn printed_ids(chain: &[VerifiedMandate]) -> Vec<String> {
    let ids = chain.iter().map(|hop| hop.ast.mandate_id().to_string());
    ids.collect()
}

fn request() -> ActionRequest {
    ActionRequest {
        actor_key: key(AGENT),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "acme/app".into(),
    }
}

/// Everything beside the candidates, with values that permit an unconditional grant.
struct World {
    request: ActionRequest,
    facts: VerifiedFacts,
    usage: QuotaSnapshot,
    revocations: RevocationSnapshot,
    now: i64,
    trust: Option<TrustBinding>,
}

impl World {
    fn new() -> Self {
        Self {
            request: request(),
            facts: VerifiedFacts::new(),
            usage: QuotaSnapshot::new(),
            revocations: RevocationSnapshot::new(),
            now: NOW,
            trust: None,
        }
    }

    fn select(&self, set: &CandidateSet) -> Result<Selection, SelectionError> {
        let inputs = SelectionInputs {
            request: &self.request,
            facts: &self.facts,
            usage: &self.usage,
            revocations: &self.revocations,
            now: self.now,
            prev_receipt_hash: None,
            trust: self.trust.as_ref(),
        };
        select(set, inputs)
    }

    /// The single-chain ruling on `chain`.
    fn alone(&self, chain: &[VerifiedMandate]) -> TrustRuling {
        let inputs = GateInputs {
            chain,
            request: &self.request,
            facts: &self.facts,
            usage: &self.usage,
            revocations: &self.revocations,
            now: self.now,
            prev_receipt_hash: None,
        };
        judge_chain(self.trust.as_ref(), inputs)
    }
}

fn set(chains: Vec<Chain>) -> CandidateSet {
    CandidateSet::new(key(AGENT), chains).unwrap()
}

fn permutations(items: &[Chain]) -> Vec<Vec<Chain>> {
    if items.is_empty() {
        return vec![vec![]];
    }
    let mut all = Vec::new();
    for at in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(at);
        for tail in permutations(&rest) {
            all.push([vec![first.clone()], tail].concat());
        }
    }
    all
}

/// A policy whose one rule gives every repository to `owner`.
fn owned_by(owner: u8) -> TrustBinding {
    let policy = json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": "repo",
            "resource_pattern": "*",
            "actions": ["git.pr.merge"],
            "owners": [key(owner).to_string()],
            "require": []
        }]
    });
    TrustPolicy::from_json_bytes(policy.to_string().as_bytes())
        .unwrap()
        .bind(None)
        .unwrap()
}

/// Two roots and two children of the first one, which is also a candidate by itself.
#[test]
fn hf205_order_is_by_ids_prefix_first() {
    let first = root(ALICE, "first", "");
    let candidates = vec![
        vec![first.clone()],
        vec![first.clone(), child(&first, "left", 0, "acme/*")],
        vec![first.clone(), child(&first, "right", 0, "acme/*")],
        vec![root(ALICE, "second", "")],
    ];
    let mut expected: Vec<_> = candidates.iter().map(|chain| printed_ids(chain)).collect();
    expected.sort();
    let prefix = printed_ids(&candidates[0]);
    let prefix = expected.iter().position(|ids| *ids == prefix).unwrap();
    assert_eq!(expected[prefix + 1].len(), 2, "the prefix comes first");

    let orders = permutations(&candidates);
    assert_eq!(orders.len(), 24);
    for order in orders {
        let set = set(order);
        let mut found = Vec::new();
        for candidate in set.candidates() {
            let ids = candidate.chain_ids().iter().map(ToString::to_string);
            let ids: Vec<String> = ids.collect();
            assert_eq!(printed_ids(candidate.chain()), ids);
            found.push(ids);
        }
        assert_eq!(found, expected);
        let selection = World::new().select(&set).unwrap();
        let chosen = selection.ruling().receipt.chain_ids().iter();
        let chosen: Vec<String> = chosen.map(ToString::to_string).collect();
        assert_eq!(chosen, expected[0]);
    }
}

/// The ruling on the chosen chain is its single-chain ruling, wherever it stands in the order.
#[test]
fn hf205_first_eligible_is_ruled_on_as_alone() {
    let limited = |name| vec![root(ALICE, name, "LIMIT 1 calls\n")];
    let set = set(["one", "two", "three"].map(limited).to_vec());
    let mut world = World::new();
    for candidate in set.candidates() {
        let alone = world.alone(candidate.chain());
        assert_eq!(alone.verdict, Verdict::Permit);
        assert_eq!(world.select(&set), Ok(Selection::Ruled(alone)));
        world.usage.set_calls(candidate.chain_ids()[0], 1);
    }
    let selection = world.select(&set).unwrap();
    assert!(
        matches!(selection, Selection::NoMatch { .. }),
        "{selection:?}"
    );
}

/// A set of one gives the chain's own denial and a set of two the denial of the choice.
#[test]
fn hf205_actor_mismatch_names_a_chain_only_for_a_set_of_one() {
    let mut world = World::new();
    world.request.actor_key = key(BOB);
    let one = chain("one", 2);
    let ids: Vec<MandateId> = one.iter().map(|hop| hop.ast.mandate_id()).collect();
    for (chains, expected) in [
        (vec![one.clone()], ids),
        (vec![one, chain("two", 1)], vec![]),
    ] {
        let selection = world.select(&set(chains)).unwrap();
        let Selection::ActorMismatch(ruling) = selection else {
            panic!("{selection:?}");
        };
        let receipt = &ruling.receipt;
        assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::PreGate));
        assert_eq!(receipt.actor_key(), &key(AGENT), "the actor of the set");
        assert_eq!(receipt.resource_id(), "acme/app");
        assert_eq!(receipt.chain_ids(), expected);
        let reason = actor_mismatch_reason(&key(BOB), &key(AGENT));
        let expected = format!(
            "request actor_key '{}' does not match engine actor_key '{}'",
            key(BOB),
            key(AGENT)
        );
        assert_eq!(reason, expected);
        assert_eq!(ruling.verdict, Verdict::Deny { reason });
        assert_eq!(ruling.denial, None);
    }
}

/// Requires `expected` for the faulty chain at position 0 and at position 1 beside a sound one.
#[track_caller]
fn assert_refused_in_both_orders(
    faulty: &[VerifiedMandate],
    expected: impl Fn(usize) -> SelectionError,
    text: &str,
) {
    for at in [0, 1] {
        let mut chains = vec![chain("sound", 1)];
        chains.insert(at, faulty.to_vec());
        let error = CandidateSet::new(key(AGENT), chains).unwrap_err();
        assert_eq!(error, expected(at));
        assert_eq!(error.to_string(), text.replace("{at}", &at.to_string()));
        assert_eq!(format!("{error:?}"), format!("SelectionError({error})"));
        assert!(std::error::Error::source(&error).is_none());
    }
}

/// Requires the structure fault that the library refuses a single chain for.
#[track_caller]
fn assert_unsound(faulty: &[VerifiedMandate], text: &str) {
    let source = verify_legacy_chain_structure(faulty).unwrap_err();
    let expected = |candidate| SelectionError::UnsoundCandidate {
        candidate,
        source: source.clone(),
    };
    assert_refused_in_both_orders(faulty, expected, text);
}

#[test]
fn hf205_each_refusal_row() {
    let none = CandidateSet::new(key(AGENT), vec![]).unwrap_err();
    assert_eq!(none, SelectionError::NoCandidate);
    assert_eq!(none.to_string(), "no candidate chain was given");

    // The same chain twice, and once more in other envelopes of the same texts.
    let sound = chain("sound", 1);
    let mut renewed = sound.clone();
    renewed[0].proof.valid_until += 50;
    for twice in [&sound, &renewed] {
        assert_refused_in_both_orders(
            twice,
            |_| SelectionError::DuplicateCandidate {
                first: 0,
                second: 1,
            },
            "candidates 0 and 1 have the same sequence of mandate IDs",
        );
    }
    let apart = vec![sound, chain("between", 2), renewed];
    assert_eq!(
        CandidateSet::new(key(AGENT), apart).unwrap_err(),
        SelectionError::DuplicateCandidate {
            first: 0,
            second: 2
        }
    );

    let top = root(ALICE, "top", "");
    let below = child(&top, "bot", 2, "acme/app");
    let wider = child(&top, "bot", 0, "*");
    let unlinked = child(&top, "bot", 0, "acme/app");
    let deeper = child(&below, "bot", 2, "acme/app");
    assert_unsound(&[], "candidate {at}: empty_chain");
    assert_unsound(
        std::slice::from_ref(&below),
        "candidate {at}: root_has_parent hop=0",
    );
    assert_unsound(
        &[top.clone(), wider],
        "candidate {at}: attenuation_failed hop=1",
    );
    assert_unsound(
        &[top.clone(), below.clone(), unlinked],
        "candidate {at}: attenuation_failed hop=2",
    );
    assert_unsound(
        &[top.clone(), below, deeper],
        "candidate {at}: max_hops_exceeded hop=2",
    );
    let mut pinned = top.ast.into_builder();
    pinned.profile = Some(ProfileRef::new("ops.v1", ProfileDigest::sha256(b"test")).unwrap());
    let pinned = VerifiedMandate::legacy(pinned.build().unwrap(), top.proof);
    assert_unsound(&[pinned], "candidate {at}: profile_context_required hop=0");

    // No built mandate reaches this fault, so its text is read from the error itself.
    let invalid = SelectionError::UnsoundCandidate {
        candidate: 3,
        source: ChainStructureError::InvalidMandateAst {
            hop: 1,
            source: AstError::InvalidMandateId("quoted".into()),
        },
    };
    assert_eq!(invalid.to_string(), "candidate 3: invalid_mandate hop=1");
}

#[test]
fn hf205_time_out_of_range_is_refused_for_two() {
    let mut world = World::new();
    let (one, two) = (chain("one", 1), chain("two", 1));
    let single = set(vec![one.clone()]);
    for timestamp in [MIN_RFC3339_TIMESTAMP - 1, MAX_RFC3339_TIMESTAMP + 1] {
        world.now = timestamp;
        let refused = SelectionError::TimeOutOfRange { timestamp };
        for chains in [[one.clone(), two.clone()], [two.clone(), one.clone()]] {
            assert_eq!(world.select(&set(chains.to_vec())), Err(refused.clone()));
        }
        let alone = world.alone(&one);
        let code = VerdictV2::Deny(RefusalCode::InvalidTime);
        assert_eq!(alone.receipt.verdict(), code);
        assert_eq!(world.select(&single), Ok(Selection::Ruled(alone)));

        world.request.actor_key = key(BOB);
        assert_eq!(world.select(&single), Err(refused.clone()));
        world.request.actor_key = key(AGENT);
        let text = format!(
            "decision time {timestamp} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
        );
        assert_eq!(refused.to_string(), text);
    }
}

#[test]
fn hf205_limits_16_and_64() {
    assert_eq!((MAX_CANDIDATES, MAX_CANDIDATE_MANDATES), (16, 64));
    let chains = |hops: &[u32]| -> Vec<Chain> {
        let hops = hops.iter().enumerate();
        hops.map(|(at, hops)| chain(&format!("grant {at}"), *hops))
            .collect()
    };
    assert_eq!(check_candidate_limits(&[4; 16]), Ok(()));
    let full = set(chains(&[4; 16]));
    assert_eq!(full.candidates().len(), 16);
    let selection = World::new().select(&full).unwrap();
    assert_eq!(selection.ruling().verdict, Verdict::Permit);

    let refused = |hops: &[u32]| {
        let mandates: Vec<usize> = hops.iter().map(|hops| *hops as usize).collect();
        let error = CandidateSet::new(key(AGENT), chains(hops)).unwrap_err();
        assert_eq!(check_candidate_limits(&mandates), Err(error.clone()));
        error
    };
    let error = refused(&[1; 17]);
    assert_eq!(error, SelectionError::TooManyCandidates { count: 17 });
    let text = "17 candidate chains exceed the limit of 16";
    assert_eq!(error.to_string(), text);
    let mut hops = [4; 16];
    hops[7] = 5;
    let error = refused(&hops);
    assert_eq!(error, SelectionError::TooManyMandates { count: 65 });
    let text = "65 mandates over all candidate chains exceed the limit of 64";
    assert_eq!(error.to_string(), text);
    let count = usize::MAX;
    let huge = SelectionError::TooManyMandates { count };
    assert_eq!(check_candidate_limits(&[count, 2]), Err(huge));
}

/// The outcome of a set in which nothing is eligible: ruling, reason and refused candidates.
fn no_match(selection: Selection) -> (TrustRuling, String, Vec<RefusedCandidate>) {
    let Selection::NoMatch { ruling, refused } = selection else {
        panic!("{selection:?}");
    };
    let Verdict::Deny { reason } = ruling.verdict.clone() else {
        panic!("a no match permits");
    };
    (ruling, reason, refused)
}

const NO_MATCH_REASON: &str = r#"no_eligible_grant [{"chain_ids":["sha256:22eeaa44b851dae03379ded635bd69415b12bedff6ff356d402c70ac57694e0d","sha256:7d85117d6aca33b3a686486bafb615db71d6d8b25cf781d1002c18c8a6d64d17"],"code":"TrustPolicy","denial":"trust-policy sha256:8d2ca0a08c30959b22a247f265a5d5898b8656a20a6faff8aabedbfea4aa4f6b cause=untrusted_owner_root"},{"chain_ids":["sha256:ae90fac4545086267a91b1a67cea4649640c56e32bba2df673b54db688a3ce93"],"code":"PredicateFailed"},{"chain_ids":["sha256:b0a58f248b7eed3149eadbed06cc3cf374a8b7924760145ecf67c78d31619cba"],"code":"CallQuotaExhausted"}]"#;
const NO_MATCH_FRAME: &str = "48414e44464553542d524543454950542d763200000000000000000000000000000000000765643235353139000000000000004064646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464000000000000000c6769742e70722e6d6572676500000000000000047265706f000000000000000861636d652f617070000000006924810001010000000000000000001b951e3e85edac6ec37f63c22772f983749cafd8b188da77e4a31f8c9d0c16d5";

/// One chain that the policy refuses, one with a used-up limit and one with a failing condition.
#[test]
fn hf205_no_match_vector() {
    let mut world = World::new();
    world.trust = Some(owned_by(ALICE));
    let author = Scalar::Str("someone".into());
    world.facts.insert("resource.author", author);
    let foreign = root(BOB, "foreign", "");
    let foreign = vec![foreign.clone(), child(&foreign, "bot", 0, "acme/app")];
    let used = root(ALICE, "used", "LIMIT 3 calls\n");
    world.usage.set_calls(used.ast.mandate_id(), 3);
    let failing = root(ALICE, "failing", "WHERE resource.author == \"lead\"\n");
    let policy = world.alone(&foreign).denial.unwrap();
    assert_eq!(policy.cause, TrustCause::UntrustedOwnerRoot);
    let chains = [foreign, vec![used], vec![failing]];
    let refusal = |chain: usize, code, denial| {
        let chain_ids = chains[chain].iter().map(|hop| hop.ast.mandate_id());
        let chain_ids = chain_ids.collect();
        RefusedCandidate {
            chain_ids,
            code,
            denial,
        }
    };
    let mut expected = vec![
        refusal(0, RefusalCode::TrustPolicy, Some(policy)),
        refusal(1, RefusalCode::CallQuotaExhausted, None),
        refusal(2, RefusalCode::PredicateFailed, None),
    ];
    expected.sort_by_key(|one| one.chain_ids[0].to_string());
    let list = expected.iter().map(|one| {
        let ids: Vec<_> = one.chain_ids.iter().map(ToString::to_string).collect();
        let mut item = json!({ "chain_ids": ids, "code": format!("{:?}", one.code) });
        if let Some(denial) = &one.denial {
            item["denial"] = json!(denial.to_string());
        }
        item
    });
    let list = Value::Array(list.collect());

    for order in permutations(&chains) {
        let (ruling, reason, refused) = no_match(world.select(&set(order)).unwrap());
        assert_eq!(refused, expected);
        assert_eq!(reason, NO_MATCH_REASON);
        let json = reason.strip_prefix("no_eligible_grant ").unwrap();
        assert_eq!(serde_json::from_str::<Value>(json).unwrap(), list);

        let receipt = &ruling.receipt;
        assert_eq!(ruling.denial, None);
        assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::PreGate));
        assert_eq!(receipt.chain_ids(), []);
        assert_eq!(receipt.charges(), []);
        assert_eq!(receipt.evidence(), EvidenceState::NotEvaluated);
        assert_eq!(receipt.actor_key(), &key(AGENT));
        assert_eq!(receipt.timestamp(), NOW);
        assert_eq!(encode_lower_hex(&receipt.encode()), NO_MATCH_FRAME);
        assert_eq!(ReceiptV2::decode(&receipt.encode()).as_ref(), Ok(receipt));
    }
}

/// Terms of a grant, and the value or term that its single-chain reason quotes.
const QUOTED: [(&str, &str); 10] = [
    ("WHERE resource.text == \"canary-wanted\"\n", "canary-text"),
    ("WHERE resource.count < 7\n", "424242"),
    ("WHERE resource.rate < 7.0\n", "515151.5"),
    ("WHERE resource.seen < 2001-01-01T00:00:00Z\n", "2005-03-18"),
    (
        "WHERE resource.canaryflag == \"canary-wanted\"\n",
        "canaryflag",
    ),
    ("WHERE resource.canaryabsent == \"x\"\n", "canaryabsent"),
    ("LIMIT 414141.5 USD sum(resource.amount)\n", "616161.25"),
    ("LIMIT 1.0 USD sum(resource.canarydebt)\n", "canarydebt"),
    ("LIMIT 1.0 USD sum(resource.canaryunpaid)\n", "canaryunpaid"),
    ("LIMIT 1.0 USD sum(resource.canaryflag)\n", "canaryflag"),
];
const CANARIES: [&str; 9] = [
    "canary",
    "424242",
    "515151",
    "616161",
    "414141",
    "1111111111",
    "2005-03-18",
    "holder",
    "acme/*",
];

#[test]
fn hf205_no_match_quotes_no_value_or_condition() {
    let mut world = World::new();
    let decimal = |raw| Scalar::Decimal(Decimal::parse(raw).unwrap());
    for (field, value) in [
        ("resource.text", Scalar::Str("canary-text".into())),
        ("resource.count", Scalar::Int(424_242)),
        ("resource.rate", decimal("515151.5")),
        ("resource.seen", Scalar::Timestamp(1_111_111_111)),
        ("resource.canaryflag", Scalar::Bool(true)),
        ("resource.amount", decimal("616161.25")),
        ("resource.canarydebt", decimal("-1.5")),
    ] {
        world.facts.insert(field, value);
    }
    let mut chains = Vec::new();
    for (at, (terms, quoted)) in QUOTED.iter().enumerate() {
        let chain = vec![root(ALICE, &format!("holder {at}"), terms)];
        let Verdict::Deny { reason } = world.alone(&chain).verdict else {
            panic!("{terms} permits");
        };
        assert!(reason.contains(quoted), "{reason} does not quote {quoted}");
        chains.push(chain);
    }
    let set = set(chains);
    let selection = world.select(&set).unwrap();
    let mut texts = vec![format!("{selection:?}"), format!("{set:?}")];
    let (ruling, reason, refused) = no_match(selection);
    assert_eq!(refused.len(), QUOTED.len());
    let frame = String::from_utf8_lossy(&ruling.receipt.encode()).into_owned();
    texts.extend([reason, frame, format!("{refused:?}")]);

    // A child that asks for more quotes its grant in the structure error.
    let top = root(ALICE, "holder", "WHERE resource.text == \"canary-text\"\n");
    let wide = child(&top, "bot", 0, "canary-wanted/*");
    let error = CandidateSet::new(key(AGENT), vec![vec![top, wide]]).unwrap_err();
    let SelectionError::UnsoundCandidate { source, .. } = &error else {
        panic!("{error}");
    };
    assert!(format!("{source:?}").contains("canary"), "{source:?}");
    texts.extend([error.to_string(), format!("{error:?}")]);

    for text in texts {
        for canary in CANARIES {
            assert!(!text.contains(canary), "{canary} in {text}");
        }
    }
}

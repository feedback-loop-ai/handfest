//! Proofs of the HF-207 operation identity and of the keyed commitment to a request.

use handfest_core::ast::{encode_lower_hex, Decimal, KeyId, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate};
use handfest_core::operation::{
    Commitment, CommitmentInputs, CommitmentKey, OperationId, OperationIdError, Payload,
    MAX_OPERATION_ID_BYTES,
};
use handfest_core::select::CandidateSet;
use handfest_core::trust::{TenantId, TrustPolicy};
use handfest_core::AssuranceLevel;
use sha2::{Digest, Sha256};

const NOW: i64 = 1_764_000_000;
const SECRET: [u8; 32] = [0xc7; 32];
const PAYLOAD: [u8; 32] = [0xe3; 32];

type Chain = Vec<VerifiedMandate>;

fn key(byte: u8) -> KeyId {
    KeyId::new("ed25519", format!("{byte:02x}").repeat(32)).unwrap()
}

fn verified(words: &str) -> VerifiedMandate {
    let ast = parse_mandate(words).unwrap();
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

/// A root named `name`, with a grant below it where `hops` is 2.
fn chain(name: &str, hops: usize) -> Chain {
    let (owner, agent) = (key(0xa1), key(0xdd));
    let root = verified(&format!(
        "HANDFEST v1\nFROM human \"{name}\" (key: {owner})\nTO agent \"bot\" (key: {agent})\nDELEGATION max 1 hop\nALLOW mail.send\nON mailbox \"ops-*\"\n"
    ));
    let child = verified(&format!(
        "HANDFEST v1\nPARENT {}\nFROM agent \"bot\" (key: {agent})\nTO agent \"bot\" (key: {agent})\nDELEGATION max 0 hops\nALLOW mail.send\nON mailbox \"ops-*\"\n",
        root.ast.mandate_id()
    ));
    [root, child].into_iter().take(hops).collect()
}

/// One request with every input of its commitment. Each test changes one part.
#[derive(Clone)]
struct Asked {
    secret: [u8; 32],
    identity: &'static str,
    set_actor: KeyId,
    chains: Vec<Chain>,
    request: ActionRequest,
    facts: VerifiedFacts,
    tenant: Option<TenantId>,
    payload: Payload,
}

impl Asked {
    fn new() -> Self {
        Self {
            secret: SECRET,
            identity: "op-1",
            set_actor: key(0xdd),
            chains: vec![chain("one", 2), chain("two", 1)],
            request: ActionRequest {
                actor_key: key(0xdd),
                action: "mail.send".into(),
                resource_kind: "mailbox".into(),
                resource_id: "ops-main".into(),
            },
            facts: VerifiedFacts::new()
                .with("a.text", Scalar::Str("né".into()))
                .with("b.count", Scalar::Int(-7))
                .with("c.at", Scalar::Timestamp(NOW))
                .with("d.amount", Scalar::Decimal(Decimal::parse("20.5").unwrap()))
                .with("e.seen", Scalar::Bool(true)),
            tenant: Some(TenantId::parse("acme").unwrap()),
            payload: Payload::Digest(PAYLOAD),
        }
    }

    fn set(&self) -> CandidateSet {
        CandidateSet::new(self.set_actor.clone(), self.chains.clone()).unwrap()
    }

    fn commit(&self) -> [u8; 32] {
        let inputs = CommitmentInputs {
            candidates: &self.set(),
            request: &self.request,
            facts: &self.facts,
            tenant: self.tenant.as_ref(),
            payload: self.payload,
        };
        let operation = OperationId::parse(self.identity).unwrap();
        *Commitment::compute(&CommitmentKey::new(self.secret), &operation, &inputs).as_bytes()
    }
}

fn text(value: &str) -> Vec<u8> {
    let len = u64::try_from(value.len()).unwrap();
    [&len.to_be_bytes()[..], value.as_bytes()].concat()
}

/// HMAC written from RFC 2104 for a 32-byte key, without the product's function.
fn hmac(key: [u8; 32], message: &[u8]) -> [u8; 32] {
    let block = |byte: u8| {
        let padded = key.iter().chain(&[0; 32]);
        padded.map(|secret| secret ^ byte).collect::<Vec<u8>>()
    };
    let inner = Sha256::digest([&block(0x36)[..], message].concat());
    Sha256::digest([&block(0x5c)[..], &inner[..]].concat()).into()
}

fn identity_digest(identity: &str) -> [u8; 32] {
    Sha256::digest([&b"HANDFEST-OPERATION-ID-v1\0"[..], &text(identity)].concat()).into()
}

/// The encoding of the data model, written from its text and without the product's writers.
fn expected(asked: &Asked) -> [u8; 32] {
    let label = [
        &b"HANDFEST-OPERATION-KEY-v1\0"[..],
        &identity_digest(asked.identity),
    ];
    let identity_key = hmac(asked.secret, &label.concat());
    let count = |n: usize| u64::try_from(n).unwrap().to_be_bytes().to_vec();
    let request = &asked.request;
    let mut parts = vec![
        b"HANDFEST-OPERATION-COMMITMENT-v1\0".to_vec(),
        text(request.actor_key.scheme()),
        text(request.actor_key.value()),
        match &asked.tenant {
            None => vec![0],
            Some(tenant) => [vec![1], text(&tenant.to_string())].concat(),
        },
        text(&request.action),
        text(&request.resource_kind),
        text(&request.resource_id),
        count(asked.facts.0.len()),
    ];
    let mut facts: Vec<_> = asked.facts.0.iter().collect();
    facts.sort_by_key(|(name, _)| name.as_bytes());
    for (name, value) in facts {
        parts.push(text(name));
        parts.push(match value {
            Scalar::Str(value) => [vec![1], text(value)].concat(),
            Scalar::Int(value) => [vec![2], value.to_be_bytes().to_vec()].concat(),
            Scalar::Timestamp(value) => [vec![3], value.to_be_bytes().to_vec()].concat(),
            Scalar::Decimal(value) => [vec![4], text(&value.to_string())].concat(),
            Scalar::Bool(value) => vec![5, u8::from(*value)],
        });
    }
    parts.push(match asked.payload {
        Payload::Absent => vec![0],
        Payload::Digest(digest) => [vec![1], digest.to_vec()].concat(),
    });
    let mut chains: Vec<Vec<[u8; 32]>> = asked
        .chains
        .iter()
        .map(|chain| {
            let ids = chain.iter().map(|hop| *hop.ast.mandate_id().as_bytes());
            ids.collect()
        })
        .collect();
    chains.sort();
    parts.push(count(chains.len()));
    for ids in chains {
        parts.push(count(ids.len()));
        parts.extend(ids.into_iter().map(|id| id.to_vec()));
    }
    hmac(identity_key, &parts.concat())
}

#[test]
fn hf207_digest_and_commitment_have_their_frozen_values() {
    let identity = OperationId::parse("op-1").unwrap();
    assert_eq!(identity.digest(), identity_digest("op-1"));
    assert_eq!(
        encode_lower_hex(&identity.digest()),
        "30971d9d23c5ea79229df6ed829e2654e2f02bfd2dd106a6c7533ff556cdceb9"
    );
    let asked = Asked::new();
    assert_eq!(asked.commit(), expected(&asked));
    assert_eq!(
        encode_lower_hex(&asked.commit()),
        "809723ed98253a4b160b75948ece2097f364734cd85f81b62567815b28bd4199"
    );
    let bare = Asked {
        chains: vec![chain("one", 1)],
        facts: VerifiedFacts::new(),
        tenant: None,
        payload: Payload::Absent,
        ..Asked::new()
    };
    assert_eq!(bare.commit(), expected(&bare));
    assert_eq!(
        encode_lower_hex(&bare.commit()),
        "9cbe946fdd4eb15e537edd6624d3e137e1cfe82837d015da298bc72307322ac5"
    );
}

/// Each change is of one bound item. The change of a name, a type and a value each count.
#[test]
fn hf207_each_bound_item_changes_the_commitment() {
    let fact = |name: &'static str, value: Scalar| {
        move |asked: &mut Asked| {
            asked.facts.insert(name, value.clone());
        }
    };
    let decimal = |raw: &str| Scalar::Decimal(Decimal::parse(raw).unwrap());
    type Change = Box<dyn Fn(&mut Asked)>;
    let changes: Vec<(&str, Change)> = vec![
        ("key", Box::new(|a| a.secret[31] ^= 1)),
        ("identity", Box::new(|a| a.identity = "op-2")),
        (
            "actor value",
            Box::new(|a| {
                a.request.actor_key = key(0xde);
                a.set_actor = key(0xde);
            }),
        ),
        (
            "actor scheme",
            Box::new(|a| a.request.actor_key = KeyId::new("other", "dd".repeat(32)).unwrap()),
        ),
        ("no tenant", Box::new(|a| a.tenant = None)),
        (
            "tenant",
            Box::new(|a| a.tenant = Some(TenantId::parse("umbrella").unwrap())),
        ),
        (
            "action",
            Box::new(|a| a.request.action = "mail.read".into()),
        ),
        (
            "resource kind",
            Box::new(|a| a.request.resource_kind = "folder".into()),
        ),
        (
            "resource ID",
            Box::new(|a| a.request.resource_id = "ops-other".into()),
        ),
        (
            "boundary between kind and ID",
            Box::new(|a| {
                a.request.resource_kind = "mailboxo".into();
                a.request.resource_id = "ps-main".into();
            }),
        ),
        ("text", Box::new(fact("a.text", Scalar::Str("ne".into())))),
        ("integer", Box::new(fact("b.count", Scalar::Int(-8)))),
        ("time", Box::new(fact("c.at", Scalar::Timestamp(NOW + 1)))),
        ("decimal", Box::new(fact("d.amount", decimal("20.6")))),
        ("boolean", Box::new(fact("e.seen", Scalar::Bool(false)))),
        ("type", Box::new(fact("c.at", Scalar::Int(NOW)))),
        ("one more fact", Box::new(fact("f.new", Scalar::Int(1)))),
        (
            "one fact less",
            Box::new(|a| {
                a.facts.0.remove("e.seen").unwrap();
            }),
        ),
        (
            "fact name",
            Box::new(|a| {
                let value = a.facts.0.remove("e.seen").unwrap();
                a.facts.insert("e.heard", value);
            }),
        ),
        ("no payload", Box::new(|a| a.payload = Payload::Absent)),
        (
            "payload",
            Box::new(|a| a.payload = Payload::Digest([0xe4; 32])),
        ),
        (
            "one candidate less",
            Box::new(|a| {
                a.chains.pop().unwrap();
            }),
        ),
        (
            "one candidate more",
            Box::new(|a| a.chains.push(chain("three", 1))),
        ),
        (
            "a shorter candidate",
            Box::new(|a| a.chains[0] = chain("one", 1)),
        ),
        (
            "another candidate",
            Box::new(|a| a.chains[1] = chain("three", 1)),
        ),
    ];
    let mut seen = vec![("unchanged", Asked::new().commit())];
    for (name, change) in changes {
        let mut asked = Asked::new();
        change(&mut asked);
        let commitment = asked.commit();
        assert_eq!(commitment, expected(&asked), "{name}");
        let same = seen.iter().find(|(_, other)| *other == commitment);
        assert_eq!(same.map(|(other, _)| other), None, "{name}");
        seen.push((name, commitment));
    }
}

#[test]
fn hf207_unbound_items_leave_the_commitment() {
    let unchanged = Asked::new().commit();
    let mut reversed = Asked::new();
    reversed.chains.reverse();
    assert_eq!(reversed.commit(), unchanged);

    let mut renewed = Asked::new();
    for hop in renewed.chains.iter_mut().flatten() {
        hop.proof.valid_until += 1_000;
        hop.proof.anchor_id = "another-anchor".into();
    }
    assert_eq!(renewed.commit(), unchanged);

    let mut longer = Asked::new();
    let same_amount = Scalar::Decimal(Decimal::parse("20.500").unwrap());
    longer.facts.insert("d.amount", same_amount);
    assert_eq!(longer.commit(), unchanged, "one value, one canonical form");
}

#[test]
fn hf207_identity_has_its_form_and_bounds() {
    let longest = "x".repeat(MAX_OPERATION_ID_BYTES);
    for accepted in ["x", "AZaz09._:-", &longest] {
        let identity = OperationId::parse(accepted).unwrap();
        assert_eq!(identity.digest(), identity_digest(accepted));
    }
    assert_eq!(MAX_OPERATION_ID_BYTES, 128);
    assert_eq!(OperationId::parse(""), Err(OperationIdError::Empty));
    let above = OperationId::parse(&"x".repeat(129));
    assert_eq!(above, Err(OperationIdError::TooLong { len: 129 }));
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte);
    let refused: Vec<char> = (0..=127u8)
        .filter(|byte| !allowed(*byte))
        .map(char::from)
        .collect();
    assert_eq!(refused.len(), 128 - 66);
    for other in refused.into_iter().chain(['é', '٣', '\u{ff0d}']) {
        assert_eq!(
            OperationId::parse(&format!("op{other}1")),
            Err(OperationIdError::ForbiddenByte { index: 2 }),
            "{other:?}"
        );
    }
    let [upper, lower] = ["OP-1", "op-1"].map(|raw| OperationId::parse(raw).unwrap());
    assert_ne!(upper, lower);
    assert_ne!(upper.digest(), lower.digest());
}

/// The key, the payload digest and the identity do not appear in any text that these types print.
#[test]
fn hf207_no_printed_form_shows_a_canary() {
    const CANARY: &str = "canary-identity";
    let mut printed = vec![
        format!("{:?}", CommitmentKey::new(SECRET)),
        format!("{:?}", Payload::Digest(PAYLOAD)),
        format!("{:?}", OperationId::parse(CANARY).unwrap()),
    ];
    assert_eq!(
        printed,
        [
            "CommitmentKey { .. }",
            "Digest(..)",
            "OperationId { len: 15 }"
        ]
    );
    assert_eq!(format!("{:?}", Payload::Absent), "Absent");
    for (raw, message) in [
        (String::new(), "operation identity is empty"),
        (
            CANARY.repeat(9),
            "operation identity of 135 bytes exceeds the limit of 128",
        ),
        (
            format!("{CANARY}/"),
            "operation identity has a byte outside A-Z a-z 0-9 . _ : - at position 15",
        ),
    ] {
        let error = OperationId::parse(&raw).unwrap_err();
        assert_eq!(error.to_string(), message);
        printed.extend([error.to_string(), format!("{error:?}")]);
    }
    let bytes = |byte: u8| {
        [
            format!("{byte:02x}"),
            format!("{byte:02X}"),
            byte.to_string(),
        ]
    };
    let secrets = [bytes(SECRET[0]), bytes(PAYLOAD[0])].concat();
    for text in printed {
        assert!(!text.contains("canary"), "{text}");
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{text}: {secret}");
        }
    }
}

/// The tenant that a commitment binds is the one that the policy was bound to.
#[test]
fn hf207_binding_names_its_tenant() {
    let policy = |tenancy: &str, tenant: &str| {
        let text = format!(
            r#"{{"schema":"handfest.trust-policy/v1","tenancy":"{tenancy}","rules":[{{{tenant}"resource_kind":"mailbox","resource_pattern":"*","actions":["mail.send"],"owners":["{}"],"require":[]}}]}}"#,
            key(0xa1)
        );
        TrustPolicy::from_json_bytes(text.as_bytes()).unwrap()
    };
    let acme = TenantId::parse("acme").unwrap();
    let bound = policy("multi", r#""tenant":"acme","#).bind(Some(acme.clone()));
    assert_eq!(bound.unwrap().tenant(), Some(&acme));
    assert_eq!(policy("single", "").bind(None).unwrap().tenant(), None);
}

//! Signs one whole set of published grants, revocations and trust policy with new keys.
//!
//! The private keys are drawn from the system's random device, used once and dropped. No file and no
//! message holds one.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use handfest_anchors::{sign_revocation_with, Ed25519Keypair, SignedMandate, SignedRevocation};
use handfest_core::ast::{ActorDecl, MandateId};
use handfest_core::envelope::parse_actor_kind;
use handfest_core::profile::{ProfileDigest, ProfileRef};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use serde::Serialize;

const DEFINITION: &[u8] = include_bytes!("suite/mail-access-v1.json");
const PROFILE_ID: &str = "mail.access.v1";
/// The wall clock at the start of every case.
const START: i64 = 1_795_600_000;
/// Every proof is valid from here, and until [`VALID_UNTIL`] unless its row says otherwise.
const VALID_FROM: i64 = 1_700_000_000;
const VALID_UNTIL: i64 = 4_000_000_000;

/// Every key with the kind of its actor.
const PARTIES: [(&str, &str); 7] = [
    ("assistant", "agent"),
    ("other", "agent"),
    ("owner-alpha", "org"),
    ("owner-bravo", "org"),
    ("owner-cedar", "org"),
    ("reader", "agent"),
    ("stranger", "org"),
];

/// Each mailbox of the tenant with its owner.
const OWNERS: [(&str, &str); 3] = [
    ("m-alpha", "owner-alpha"),
    ("m-bravo", "owner-bravo"),
    ("m-cedar", "owner-cedar"),
];

/// The terms of one published grant. A root goes to the assistant and a child from the assistant to
/// the reader.
struct Grant {
    name: &'static str,
    /// The owner that signs a root, or the parent of a child.
    from: Source,
    terms: String,
    valid_until: i64,
}

#[derive(Clone, Copy)]
enum Source {
    Owner(&'static str),
    Parent(&'static str),
}

fn everything_on(mailbox: &str) -> String {
    format!("ALLOW mail.*\nON folder \"mailbox/{mailbox}/*\", message \"mailbox/{mailbox}/*\"")
}

fn reads(actions: &str) -> String {
    format!("ALLOW {actions}\nON message \"mailbox/m-alpha/*\"")
}

fn lists(action: &str) -> String {
    format!("ALLOW {action}, mail.message.search, mail.ref.read\nON folder \"mailbox/m-alpha/inbox\", message \"mailbox/m-alpha/inbox/*\"")
}

/// Every published grant, each after its parent.
fn grants() -> Vec<Grant> {
    use Source::{Owner, Parent};
    let (code, all) = ("mail.code.read", everything_on("m-alpha"));
    let (headers, body) = ("mail.headers.read", "mail.body.read");
    let where_good =
        "WHERE message.auth.dmarc == \"pass\"\n  AND message.from.domain == \"example.org\"";
    let list_without_ref = lists(code).replace(", mail.ref.read", "");
    let reads_and_ref = reads("mail.code.read, mail.ref.read");
    let grants = [
        ("alpha-root", Owner("owner-alpha"), all.clone()),
        ("bravo-root", Owner("owner-bravo"), everything_on("m-bravo")),
        // The terms of alpha-root, by a key that owns nothing and by the owner of another mailbox.
        ("stranger-root", Owner("stranger"), all.clone()),
        ("bravo-over-alpha", Owner("owner-bravo"), all),
        ("narrow-root", Owner("owner-alpha"), reads(code)),
        // Two that name the mailbox in another way than the server does.
        (
            "address-root",
            Owner("owner-alpha"),
            everything_on("pilot@example.org"),
        ),
        (
            "capital-root",
            Owner("owner-alpha"),
            everything_on("M-ALPHA"),
        ),
        ("alpha-code", Parent("alpha-root"), reads(code)),
        ("alpha-headers", Parent("alpha-root"), reads(headers)),
        ("alpha-body", Parent("alpha-root"), reads(body)),
        ("alpha-code-list", Parent("alpha-root"), lists(code)),
        ("alpha-no-ref", Parent("alpha-root"), list_without_ref),
        ("alpha-no-search", Parent("alpha-root"), reads_and_ref),
        ("alpha-headers-list", Parent("alpha-root"), lists(headers)),
        ("alpha-body-list", Parent("alpha-root"), lists(body)),
        (
            "alpha-code-where",
            Parent("alpha-root"),
            format!("{}\n{where_good}", reads(code)),
        ),
        (
            "alpha-code-list-where",
            Parent("alpha-root"),
            format!("{}\n{where_good}", lists(code)),
        ),
        (
            "alpha-headers-where",
            Parent("alpha-root"),
            format!("{}\n{where_good}", reads(headers)),
        ),
        (
            "alpha-headers-list-where",
            Parent("alpha-root"),
            format!("{}\n{where_good}", lists(headers)),
        ),
        (
            "alpha-body-where",
            Parent("alpha-root"),
            format!("{}\n{where_good}", reads(body)),
        ),
        (
            "alpha-body-list-where",
            Parent("alpha-root"),
            format!("{}\n{where_good}", lists(body)),
        ),
        ("narrow-child", Parent("narrow-root"), reads(code)),
        (
            "narrow-widened",
            Parent("narrow-root"),
            reads("mail.code.read, mail.headers.read"),
        ),
        ("narrow-widened-list", Parent("narrow-root"), lists(code)),
        ("alpha-code-short", Parent("alpha-root"), reads(code)),
        ("alpha-code-list-short", Parent("alpha-root"), lists(code)),
        (
            "alpha-code-one",
            Parent("alpha-root"),
            format!("{}\nLIMIT 1 call", reads(code)),
        ),
        (
            "alpha-code-list-one",
            Parent("alpha-root"),
            format!("{}\nLIMIT 1 call", lists(code)),
        ),
        (
            "alpha-code-two",
            Parent("alpha-root"),
            format!("{}\nLIMIT 2 calls", reads(code)),
        ),
    ];
    let grants = grants.into_iter();
    grants
        .map(|(name, from, terms)| Grant {
            name,
            from,
            terms,
            valid_until: if name.ends_with("-short") {
                START + 30
            } else {
                VALID_UNTIL
            },
        })
        .collect()
}

/// Each revocation with the grant that it ends, the signer of that grant and the time from which it
/// counts.
const REVOCATIONS: [(&str, &str, &str, i64); 4] = [
    ("alpha-code-list-now", "alpha-code-list", "assistant", START),
    ("alpha-code-now", "alpha-code", "assistant", START),
    ("alpha-root-later", "alpha-root", "owner-alpha", START + 30),
    ("alpha-root-now", "alpha-root", "owner-alpha", START),
];

/// Writes `keys.json`, `grants.json`, `revocations.json` and `policy.json` of a new set into `dir`.
/// Nothing is written if `random` fails.
pub(crate) fn generate(dir: &Path, random: &mut impl Read) -> Result<(), Box<dyn Error>> {
    let mut keys = Keys::new();
    for (name, _) in PARTIES {
        keys.insert(name, draw(random)?);
    }
    let public = keys.iter();
    let public = public.map(|(name, key)| (*name, key.key_id().to_string()));
    let public: BTreeMap<_, _> = public.collect();
    let grants = sign_grants(&keys)?;
    let revocations = sign_revocations(&keys, &grants)?;
    write(dir, "keys.json", &public)?;
    write(dir, "grants.json", &grants)?;
    write(dir, "revocations.json", &revocations)?;
    Ok(fs::write(dir.join("policy.json"), policy(&public))?)
}

type Keys = BTreeMap<&'static str, Ed25519Keypair>;

fn draw(random: &mut impl Read) -> io::Result<Ed25519Keypair> {
    let mut secret = [0; 32];
    random.read_exact(&mut secret)?;
    Ok(Ed25519Keypair::from_secret_bytes(secret))
}

fn write(dir: &Path, name: &str, value: &impl Serialize) -> Result<(), Box<dyn Error>> {
    let text = serde_json::to_string_pretty(value)?;
    Ok(fs::write(dir.join(name), text + "\n")?)
}

fn sign_grants(keys: &Keys) -> Result<BTreeMap<&'static str, SignedMandate>, Box<dyn Error>> {
    let profile = ProfileRef::new(PROFILE_ID, ProfileDigest::sha256(DEFINITION))?;
    let actor = |(name, kind): &(&'static str, &str)| {
        let key = keys[name].key_id();
        (*name, format!("{kind} \"{name}\" (key: {key})"))
    };
    let actors: BTreeMap<_, _> = PARTIES.iter().map(actor).collect();
    let mut signed = BTreeMap::<_, SignedMandate>::new();
    for grant in grants() {
        let (parent, [from, to], hops) = match grant.from {
            Source::Owner(owner) => (String::new(), [owner, "assistant"], "1 hop"),
            Source::Parent(parent) => {
                let id = MandateId::sha256(signed[parent].canonical_words.as_bytes());
                (format!("PARENT {id}\n"), ["assistant", "reader"], "0 hops")
            }
        };
        let words = format!(
            "HANDFEST v1\nPROFILE {profile}\n{parent}FROM {}\nTO {}\nDELEGATION max {hops}\n{}\n",
            actors[from], actors[to], grant.terms,
        );
        let (key, until) = (&keys[from], grant.valid_until);
        let envelope = key.sign_mandate(&words, "local-ed25519", VALID_FROM, until)?;
        signed.insert(grant.name, envelope);
    }
    Ok(signed)
}

fn sign_revocations(
    keys: &Keys,
    grants: &BTreeMap<&'static str, SignedMandate>,
) -> Result<BTreeMap<&'static str, SignedRevocation>, Box<dyn Error>> {
    let mut signed = BTreeMap::new();
    for (name, grant, signer, effective_at) in REVOCATIONS {
        let key = &keys[signer];
        let party = PARTIES.iter().find(|(name, _)| *name == signer);
        let kind = party.and_then(|(_, kind)| parse_actor_kind(kind));
        let kind = kind.ok_or("a revocation needs a signer of the set")?;
        let by = ActorDecl::new(kind, signer, key.key_id(), [].into())?;
        let words = grants[grant].canonical_words.as_bytes();
        let target = RevocationTarget::Mandate(MandateId::sha256(words));
        let ast = RevocationAst::new(by, target, effective_at, None)?;
        let words = render_canonical_revocation(&ast);
        let envelope = sign_revocation_with(key, &words, "local-ed25519", VALID_FROM, VALID_UNTIL)?;
        signed.insert(name, envelope);
    }
    Ok(signed)
}

/// Two rules for each mailbox, which name its owner and no other mailbox.
fn policy(public: &BTreeMap<&str, String>) -> String {
    let read = r#""mail.body.read", "mail.code.read", "mail.headers.read", "mail.ref.read""#;
    let mut rules = Vec::new();
    for (mailbox, owner) in OWNERS {
        for (kind, actions) in [("folder", r#""mail.message.search""#), ("message", read)] {
            let rule = format!(
                r#"    {{
      "tenant": "acme",
      "resource_kind": "{kind}",
      "resource_pattern": "mailbox/{mailbox}/*",
      "actions": [{actions}],
      "owners": ["{}"],
      "require": []
    }}"#,
                public[owner]
            );
            rules.push(rule);
        }
    }
    let rules = rules.join(",\n");
    format!("{{\n  \"schema\": \"handfest.trust-policy/v1\",\n  \"tenancy\": \"multi\",\n  \"rules\": [\n{rules}\n  ]\n}}\n")
}

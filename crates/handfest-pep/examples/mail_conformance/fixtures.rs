//! Reads the published files and refuses whatever does not hold together.
//!
//! The signed texts and the bytes of the policy are handed on exactly as they are published.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::marker::PhantomData;
use std::path::Path;

use handfest_anchors::{verify_revocation, SignedMandate, SignedRevocation};
use handfest_core::ast::{KeyId, MandateId};
use handfest_core::profile::{ProfileDigest, ProfileRef};
use handfest_core::revocation::RevocationId;
use handfest_core::trust::TrustPolicy;
use handfest_pep::verify_mandate_envelopes;
use serde::de::{DeserializeOwned, Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::identity::Mailbox;
use crate::store::Message;

/// Why a published file is not used. None of these quotes the content of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FixtureError {
    Unreadable(&'static str),
    /// Not the closed format, or against one of its rules, at this place.
    Malformed {
        file: &'static str,
        line: usize,
        column: usize,
    },
    /// The table is of another version.
    Version,
    /// The definition does not have the digest that the table names.
    ProfileDigest,
    Policy,
    /// The signature of the grant or revocation with this name does not verify.
    Signature(String),
    /// The grant or revocation with this name is signed by a key that has no name.
    UnknownKey(String),
}

impl fmt::Display for FixtureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(file) => write!(f, "{file} cannot be read"),
            Self::Malformed { file, line, column } => {
                write!(f, "{file} is malformed at line {line}, column {column}")
            }
            Self::Version => f.write_str("the table is of an unknown version"),
            Self::ProfileDigest => f.write_str("the definition has another digest"),
            Self::Policy => f.write_str("the trust policy is not valid"),
            Self::Signature(name) => write!(f, "{name} does not verify"),
            Self::UnknownKey(name) => write!(f, "{name} is signed by an unnamed key"),
        }
    }
}

impl std::error::Error for FixtureError {}

/// A map in which each name is written once.
pub(crate) struct Names<T>(pub(crate) BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Names<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for Entries<T> {
            type Value = Names<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Names<T>, A::Error> {
                let mut names = BTreeMap::new();
                while let Some((name, value)) = entries.next_entry()? {
                    let former = names.insert(name, value);
                    former.map_or(Ok(()), |_| Err(A::Error::custom("a repeated name")))?;
                }
                Ok(Names(names))
            }
        }

        deserializer.deserialize_map(Entries(PhantomData))
    }
}

/// `mailboxes.json`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mailboxes {
    pub(crate) mailboxes: Vec<Mailbox>,
    #[expect(
        dead_code,
        reason = "the server follows no alias, and one that did would fail a case"
    )]
    aliases: Vec<Alias>,
    pub(crate) folders: Vec<String>,
    /// The messages of each world by mailbox ID.
    pub(crate) worlds: Names<Names<Vec<Message>>>,
    pub(crate) refused_directories: Names<Vec<Mailbox>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "read only so that its form is checked")]
struct Alias {
    address: String,
    target: String,
}

pub(crate) struct Fixtures {
    pub(crate) definition: Vec<u8>,
    pub(crate) profile: ProfileRef,
    pub(crate) policy: TrustPolicy,
    pub(crate) keys: BTreeMap<String, KeyId>,
    pub(crate) grants: BTreeMap<String, SignedMandate>,
    pub(crate) grant_ids: BTreeMap<String, MandateId>,
    pub(crate) revocations: BTreeMap<String, SignedRevocation>,
    pub(crate) revocation_ids: BTreeMap<String, RevocationId>,
    pub(crate) mailboxes: Mailboxes,
}

impl Fixtures {
    /// Reads every file of `dir` but the table, which names `profile`.
    pub(crate) fn load(dir: &Path, profile: ProfileRef) -> Result<Self, FixtureError> {
        let definition = bytes(dir, "mail-access-v1.json")?;
        if ProfileDigest::sha256(&definition) != profile.digest() {
            return Err(FixtureError::ProfileDigest);
        }
        let policy = TrustPolicy::from_json_bytes(&bytes(dir, "policy.json")?);
        let Names(keys) = read::<Names<KeyText>>(dir, "keys.json")?;
        let keys: BTreeMap<_, _> = keys.into_iter().map(|(name, key)| (name, key.0)).collect();
        let named = |name: &String, signer: &KeyId| {
            let mut known = keys.values();
            let known = known.any(|key| key == signer);
            known
                .then_some(())
                .ok_or_else(|| FixtureError::UnknownKey(name.clone()))
        };

        let Names(grants) = read::<Names<SignedMandate>>(dir, "grants.json")?;
        let mut grant_ids = BTreeMap::new();
        for (name, grant) in &grants {
            let verified = verify_mandate_envelopes(std::slice::from_ref(grant));
            let verified = verified.map_err(|_| FixtureError::Signature(name.clone()))?;
            named(name, &verified[0].proof.signer_key)?;
            grant_ids.insert(name.clone(), verified[0].ast.mandate_id());
        }
        let Names(revocations) = read::<Names<SignedRevocation>>(dir, "revocations.json")?;
        let mut revocation_ids = BTreeMap::new();
        for (name, revocation) in &revocations {
            let verified = verify_revocation(revocation);
            let verified = verified.map_err(|_| FixtureError::Signature(name.clone()))?;
            named(name, &verified.proof.signer_key)?;
            revocation_ids.insert(name.clone(), verified.ast.revocation_id());
        }
        Ok(Self {
            definition,
            profile,
            policy: policy.map_err(|_| FixtureError::Policy)?,
            keys,
            grants,
            grant_ids,
            revocations,
            revocation_ids,
            mailboxes: read(dir, "mailboxes.json")?,
        })
    }
}

struct KeyText(KeyId);

impl<'de> Deserialize<'de> for KeyText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let key = KeyId::parse(&text);
        key.map(Self).map_err(|_| D::Error::custom("not a key ID"))
    }
}

fn bytes(dir: &Path, file: &'static str) -> Result<Vec<u8>, FixtureError> {
    fs::read(dir.join(file)).map_err(|_| FixtureError::Unreadable(file))
}

/// Reads one published file of the closed format `T`.
pub(crate) fn read<T: DeserializeOwned>(dir: &Path, file: &'static str) -> Result<T, FixtureError> {
    serde_json::from_slice(&bytes(dir, file)?).map_err(|error| FixtureError::Malformed {
        file,
        line: error.line(),
        column: error.column(),
    })
}

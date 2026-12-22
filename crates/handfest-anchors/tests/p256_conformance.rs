//! Public, offline P-256 conformance tests. See docs/reference/p256-conformance.md.

use handfest_anchors::{P256Error, P256PublicKey};
use serde::de::DeserializeSeed;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const NIST: &str = "nist_sigver";
const WYCH: &str = "wycheproof_p1363";
const NIST_FILE: &str = "nist-cavp-fips186-4-sigver.rsp";
const WYCH_FILE: &str = "ecdsa_secp256r1_sha256_p1363_test.json";
const WYCH_LICENSE_FILE: &str = "LICENSE.wycheproof";
const GROUP: &str = "[P-256,SHA-256]";
const SCHEMA: &str = "ecdsa_p1363_verify_schema_v1.json";
const REQUIRED_P1363_LEN: usize = 64;
const SUITE_FIELDS: &[&str] = &[
    "source",
    "status",
    "missing_evidence",
    "case_ids",
    "expectations",
    "unsupported",
    "counts",
];

type SuiteId = &'static str;
type Check<T> = Result<T, Problem>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DispositionMap {
    Expectations,
    Unsupported,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManifestKeyKind {
    RootField,
    Suite,
    SuiteField,
    SourceField,
    Count,
}

#[derive(Debug, PartialEq, Eq)]
enum Problem {
    Metadata(SuiteId, &'static str, Option<usize>, &'static str, String),
    Count(SuiteId, &'static str, usize, usize),
    MissingStatus(SuiteId, &'static str),
    UnknownStatus(SuiteId, &'static str, String),
    UnexpectedEvidence(SuiteId, &'static str),
    MissingEvidence(SuiteId, &'static str),
    BlankEvidence(SuiteId, &'static str, usize),
    Open(SuiteId, Vec<String>),
    DuplicateCaseId(SuiteId, String),
    DuplicateDisposition {
        suite: String,
        case_id: String,
        maps: DispositionMap,
    },
    DuplicateManifestKey {
        suite: Option<String>,
        kind: ManifestKeyKind,
        key: String,
    },
    UnknownVerdict(SuiteId, String, String),
    MissingDecision(SuiteId, String),
    InvalidOutcome {
        suite: SuiteId,
        case_id: String,
        status: String,
        outcome: String,
    },
    MissingConditionalRationale(SuiteId, String),
    IneligibleExclusion {
        suite: SuiteId,
        case_id: String,
        label: String,
        actual_len: usize,
        required_len: usize,
    },
    ExtraDecision(SuiteId, String),
    Inventory(SuiteId, usize),
    MissingSourceField(SuiteId, &'static str),
    Malformed(String, String),
}

fn malformed(suite: impl Into<String>, detail: impl Into<String>) -> Problem {
    Problem::Malformed(suite.into(), detail.into())
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ObservedVerdict {
    Accept,
    KeyRefuse(P256Error),
    VerifyRefuse(P256Error),
    Unsupported(String),
}

impl ObservedVerdict {
    fn status(&self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::KeyRefuse(_) | Self::VerifyRefuse(_) => "refuse",
            Self::Unsupported(_) => "unsupported",
        }
    }
    fn render_outcome(&self) -> String {
        match self {
            Self::Accept => "verify:Ok(())".to_owned(),
            Self::KeyRefuse(err) => format!("key:{err:?}"),
            Self::VerifyRefuse(err) => format!("verify:{err:?}"),
            Self::Unsupported(reason) => reason.clone(),
        }
    }
}

/// Reads the closed written notation. Exclusions have no outcome notation.
fn parse_outcome(raw: &str) -> Option<ObservedVerdict> {
    use ObservedVerdict::{Accept, KeyRefuse, VerifyRefuse};
    let arg = |variant: &str| raw.strip_prefix(variant)?.strip_suffix(')');
    let parsed = if let Some(len) = arg("key:InvalidLength(") {
        KeyRefuse(P256Error::InvalidLength(len.parse().ok()?))
    } else if let Some(prefix) = arg("key:InvalidPrefix(") {
        KeyRefuse(P256Error::InvalidPrefix(prefix.parse().ok()?))
    } else {
        match raw {
            "verify:Ok(())" => Accept,
            "key:CoordinateOutOfRange" => KeyRefuse(P256Error::CoordinateOutOfRange),
            "key:NotOnCurve" => KeyRefuse(P256Error::NotOnCurve),
            "verify:InvalidSignatureScalar" => VerifyRefuse(P256Error::InvalidSignatureScalar),
            "verify:PointAtInfinity" => VerifyRefuse(P256Error::PointAtInfinity),
            "verify:SignatureMismatch" => VerifyRefuse(P256Error::SignatureMismatch),
            _ => return None,
        }
    };
    (parsed.render_outcome() == raw).then_some(parsed)
}

fn parse_expected_verdict(id: SuiteId, case_id: &str, exp: &Expectation) -> Check<ObservedVerdict> {
    parse_outcome(&exp.outcome)
        .filter(|parsed| parsed.status() == exp.status)
        .ok_or_else(|| Problem::InvalidOutcome {
            suite: id,
            case_id: case_id.to_owned(),
            status: exp.status.clone(),
            outcome: exp.outcome.clone(),
        })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Expectation {
    status: String,
    outcome: String,
    #[serde(default)]
    rationale: Option<String>,
}

impl Expectation {
    fn new(status: &str, outcome: impl Into<String>, rationale: Option<&str>) -> Self {
        Self {
            status: status.to_owned(),
            outcome: outcome.into(),
            rationale: rationale.map(str::to_owned),
        }
    }
}

type Source = BTreeMap<String, String>;

struct Suite<S = String> {
    source: Source,
    status: S,
    missing_evidence: Vec<String>,
    case_ids: Vec<String>,
    expectations: BTreeMap<String, Expectation>,
    unsupported: BTreeMap<String, String>,
    counts: BTreeMap<String, usize>,
}
type RawSuite = Suite<Option<String>>;

struct UniqueMapSeed<'a, V, F> {
    err: &'a mut Option<Problem>,
    on_dup: F,
    marker: std::marker::PhantomData<V>,
}

impl<'de, V: Deserialize<'de>, F: FnOnce(String) -> Problem> DeserializeSeed<'de>
    for UniqueMapSeed<'_, V, F>
{
    type Value = BTreeMap<String, V>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de, V: Deserialize<'de>, F: FnOnce(String) -> Problem> serde::de::Visitor<'de>
    for UniqueMapSeed<'_, V, F>
{
    type Value = BTreeMap<String, V>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object with unique keys")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut access: A,
    ) -> Result<Self::Value, A::Error> {
        let mut map = BTreeMap::new();
        while let Some(key) = access.next_key::<String>()? {
            if map.contains_key(&key) {
                *self.err = Some((self.on_dup)(key));
                return Err(serde::de::Error::custom("duplicate manifest map key"));
            }
            let value = access.next_value::<V>()?;
            map.insert(key, value);
        }
        Ok(map)
    }
}

fn dup_disposition(suite: &str, maps: DispositionMap) -> impl FnOnce(String) -> Problem {
    let suite = suite.to_owned();
    move |case_id| Problem::DuplicateDisposition {
        suite,
        case_id,
        maps,
    }
}

fn dup_key(suite: Option<&str>, kind: ManifestKeyKind, key: impl Into<String>) -> Problem {
    Problem::DuplicateManifestKey {
        suite: suite.map(str::to_owned),
        kind,
        key: key.into(),
    }
}

fn dup_field(suite: &str, kind: ManifestKeyKind) -> impl FnOnce(String) -> Problem {
    let suite = suite.to_owned();
    move |key| dup_key(Some(&suite), kind, key)
}

fn record_dup_field<E: serde::de::Error>(err: &mut Option<Problem>, suite: &str, key: String) -> E {
    *err = Some(dup_key(Some(suite), ManifestKeyKind::SuiteField, key));
    serde::de::Error::custom("duplicate suite field")
}

fn assign_unique_field<'de, A: serde::de::MapAccess<'de>, T: Deserialize<'de>>(
    slot: &mut Option<T>,
    access: &mut A,
    err: &mut Option<Problem>,
    suite: &str,
    key: String,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(record_dup_field(err, suite, key));
    }
    *slot = Some(access.next_value()?);
    Ok(())
}

fn assign_unique_seeded<
    'de,
    A: serde::de::MapAccess<'de>,
    V: Deserialize<'de>,
    F: FnOnce(String) -> Problem,
>(
    slot: &mut Option<BTreeMap<String, V>>,
    access: &mut A,
    err: &mut Option<Problem>,
    suite: &str,
    key: String,
    on_dup: F,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(record_dup_field(err, suite, key));
    }
    let seed = UniqueMapSeed {
        err,
        on_dup,
        marker: std::marker::PhantomData,
    };
    *slot = Some(access.next_value_seed(seed)?);
    Ok(())
}

struct RawSuiteSeed<'a> {
    suite: &'a str,
    err: &'a mut Option<Problem>,
}

impl<'de> DeserializeSeed<'de> for RawSuiteSeed<'_> {
    type Value = RawSuite;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

#[derive(Default)]
struct RawSuiteParts {
    source: Option<Source>,
    status: Option<Option<String>>,
    missing_evidence: Option<Vec<String>>,
    case_ids: Option<Vec<String>>,
    expectations: Option<BTreeMap<String, Expectation>>,
    unsupported: Option<BTreeMap<String, String>>,
    counts: Option<BTreeMap<String, usize>>,
}

impl RawSuiteParts {
    fn finish<E: serde::de::Error>(self) -> Result<RawSuite, E> {
        fn req<T, E: serde::de::Error>(v: Option<T>, f: &'static str) -> Result<T, E> {
            v.ok_or_else(|| E::missing_field(f))
        }
        Ok(RawSuite {
            source: req(self.source, "source")?,
            status: self.status.flatten(),
            missing_evidence: req(self.missing_evidence, "missing_evidence")?,
            case_ids: req(self.case_ids, "case_ids")?,
            expectations: req(self.expectations, "expectations")?,
            unsupported: req(self.unsupported, "unsupported")?,
            counts: req(self.counts, "counts")?,
        })
    }
}

impl<'de> serde::de::Visitor<'de> for RawSuiteSeed<'_> {
    type Value = RawSuite;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a suite manifest object")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut p = RawSuiteParts::default();
        let (err, s) = (self.err, self.suite);
        while let Some(k) = a.next_key::<String>()? {
            match k.as_str() {
                "source" => {
                    let f = dup_field(s, ManifestKeyKind::SourceField);
                    assign_unique_seeded(&mut p.source, &mut a, err, s, k, f)?;
                }
                "status" => assign_unique_field(&mut p.status, &mut a, err, s, k)?,
                "missing_evidence" => {
                    assign_unique_field(&mut p.missing_evidence, &mut a, err, s, k)?
                }
                "case_ids" => assign_unique_field(&mut p.case_ids, &mut a, err, s, k)?,
                "expectations" => {
                    let f = dup_disposition(s, DispositionMap::Expectations);
                    assign_unique_seeded(&mut p.expectations, &mut a, err, s, k, f)?;
                }
                "unsupported" => {
                    let f = dup_disposition(s, DispositionMap::Unsupported);
                    assign_unique_seeded(&mut p.unsupported, &mut a, err, s, k, f)?;
                }
                "counts" => {
                    let f = dup_field(s, ManifestKeyKind::Count);
                    assign_unique_seeded(&mut p.counts, &mut a, err, s, k, f)?;
                }
                _ => return Err(serde::de::Error::unknown_field(&k, SUITE_FIELDS)),
            }
        }
        let raw = p.finish()?;
        for key in raw.expectations.keys() {
            if raw.unsupported.contains_key(key) {
                *err = Some(dup_disposition(s, DispositionMap::Both)(key.clone()));
                return Err(serde::de::Error::custom("conflicting case dispositions"));
            }
        }
        Ok(raw)
    }
}

struct SuitesSeed<'a> {
    err: &'a mut Option<Problem>,
}

impl<'de> DeserializeSeed<'de> for SuitesSeed<'_> {
    type Value = BTreeMap<String, RawSuite>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> serde::de::Visitor<'de> for SuitesSeed<'_> {
    type Value = BTreeMap<String, RawSuite>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a map of suites with unique keys")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut access: A,
    ) -> Result<Self::Value, A::Error> {
        let mut suites = BTreeMap::new();
        while let Some(key) = access.next_key::<String>()? {
            if suites.contains_key(&key) {
                *self.err = Some(dup_key(None, ManifestKeyKind::Suite, key));
                return Err(serde::de::Error::custom("duplicate suite key"));
            }
            let raw = match access.next_value_seed(RawSuiteSeed {
                suite: &key,
                err: self.err,
            }) {
                Ok(raw) => raw,
                Err(e) => {
                    if self.err.is_none() {
                        *self.err = Some(malformed(key, e.to_string()));
                    }
                    return Err(e);
                }
            };
            suites.insert(key, raw);
        }
        Ok(suites)
    }
}

struct ManifestSeed<'a> {
    err: &'a mut Option<Problem>,
}

impl<'de> DeserializeSeed<'de> for ManifestSeed<'_> {
    type Value = BTreeMap<String, RawSuite>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> serde::de::Visitor<'de> for ManifestSeed<'_> {
    type Value = BTreeMap<String, RawSuite>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a manifest root object")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut access: A,
    ) -> Result<Self::Value, A::Error> {
        let mut suites = None;
        while let Some(key) = access.next_key::<String>()? {
            match key.as_str() {
                "suites" => {
                    if suites.is_some() {
                        *self.err = Some(dup_key(None, ManifestKeyKind::RootField, key));
                        return Err(serde::de::Error::custom("duplicate root field"));
                    }
                    suites = Some(access.next_value_seed(SuitesSeed { err: self.err })?);
                }
                _ => return Err(serde::de::Error::unknown_field(&key, &["suites"])),
            }
        }
        suites.ok_or_else(|| serde::de::Error::missing_field("suites"))
    }
}

fn validate_suite_status(id: SuiteId, status: &str, missing_evidence: &[String]) -> Check<()> {
    match (status, missing_evidence.is_empty()) {
        ("verified", false) => Err(Problem::UnexpectedEvidence(id, "missing_evidence")),
        ("open", true) => Err(Problem::MissingEvidence(id, "missing_evidence")),
        ("open", false) => {
            if let Some(index) = missing_evidence
                .iter()
                .position(|entry| entry.trim().is_empty())
            {
                return Err(Problem::BlankEvidence(id, "missing_evidence", index));
            }
            Ok(())
        }
        ("verified", true) => Ok(()),
        _ => Err(Problem::UnknownStatus(id, "status", status.to_owned())),
    }
}

// These pins come from the independently staged archive and Git objects.
// Retained files must match the same pins as the upstream claims.
const NIST_SHA: &str = "e9841c3d12e323042751460d0b8ef4bc59c2640105ec7da4852775f80ab10191";
const ARCHIVE_SHA: &str = "fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752";
const README_SHA: &str = "4f82fd967392f327e29db9318643379cedb760dfea73c249b4f9a1ffd09bb0c8";
const WYCH_SHA: &str = "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986";
const LICENSE_SHA: &str = "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd";
type Pin = (&'static str, &'static str);
const NIST_PINS: &[Pin] = &[
    ("source.file", NIST_FILE),
    ("source.sha256", NIST_SHA),
    ("source.upstream_sha256", NIST_SHA),
    ("source.archive_sha256", ARCHIVE_SHA),
    ("source.readme_sha256", README_SHA),
    ("source.member", "186-4ecdsatestvectors/SigVer.rsp"),
    ("source.readme_member", "186-4ecdsatestvectors/Readme.txt"),
];
const WYCH_PINS: &[Pin] = &[
    ("source.file", WYCH_FILE),
    ("source.license_file", WYCH_LICENSE_FILE),
    ("source.sha256", WYCH_SHA),
    ("source.upstream_sha256", WYCH_SHA),
    ("source.license_sha256", LICENSE_SHA),
    ("source.upstream_license_sha256", LICENSE_SHA),
    (
        "source.revision",
        "c0cfeee0654850a5f407628a00381e6e685227cd",
    ),
    (
        "source.corpus_path",
        "testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json",
    ),
    (
        "source.corpus_blob_id",
        "d5c41c1d498a69f81e9ddf49bc217217e1ccc2b8",
    ),
    ("source.license_path", "LICENSE"),
    (
        "source.license_blob_id",
        "7a4a3ea2424c09fbe48d455aed1eaa94d9124835",
    ),
];

fn validate_source_identity(id: SuiteId, source: &Source) -> Check<()> {
    let pins = if id == NIST { NIST_PINS } else { WYCH_PINS };
    for &(field, expected) in pins {
        let actual = source
            .get(&field["source.".len()..])
            .filter(|v| !v.trim().is_empty())
            .ok_or(Problem::MissingSourceField(id, field))?;
        if actual != expected {
            return Err(Problem::Metadata(id, field, None, expected, actual.clone()));
        }
    }
    Ok(())
}

fn validate_raw_suite(id: SuiteId, raw: RawSuite) -> Check<Suite> {
    validate_source_identity(id, &raw.source)?;
    let Some(status) = raw.status else {
        return Err(Problem::MissingStatus(id, "status"));
    };
    validate_suite_status(id, &status, &raw.missing_evidence)?;
    Ok(Suite {
        source: raw.source,
        status,
        missing_evidence: raw.missing_evidence,
        case_ids: raw.case_ids,
        expectations: raw.expectations,
        unsupported: raw.unsupported,
        counts: raw.counts,
    })
}

fn parse_manifest_suite(id: SuiteId, bytes: &[u8]) -> Check<Suite> {
    let mut err = None;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let mut suites = match (ManifestSeed { err: &mut err }).deserialize(&mut de) {
        Ok(suites) => suites,
        Err(e) => return Err(err.unwrap_or_else(|| malformed("manifest", e.to_string()))),
    };
    de.end().map_err(|e| malformed("manifest", e.to_string()))?;
    let raw = suites
        .remove(id)
        .ok_or_else(|| malformed(id, format!("missing suite {id}")))?;
    validate_raw_suite(id, raw)
}

fn parse_raw_suite_bytes(id: SuiteId, bytes: &[u8]) -> Check<Suite> {
    let mut err = None;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let raw = match (RawSuiteSeed {
        suite: id,
        err: &mut err,
    })
    .deserialize(&mut de)
    {
        Ok(raw) => raw,
        Err(e) => return Err(err.unwrap_or_else(|| malformed(id, e.to_string()))),
    };
    de.end().map_err(|e| malformed(id, e.to_string()))?;
    validate_raw_suite(id, raw)
}

fn file(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/p256")
        .join(name);
    std::fs::read(path).unwrap_or_else(|e| panic!("required fixture {name}: {e}"))
}

fn manifest_value(id: SuiteId) -> Value {
    let mut root: Value = serde_json::from_slice(&file("manifest.json")).unwrap();
    root["suites"][id].take()
}

fn suite(id: SuiteId) -> Suite {
    parse_manifest_suite(id, &file("manifest.json")).unwrap()
}

fn checked(name: &str, sha256: &str) -> Vec<u8> {
    let bytes = file(name);
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        sha256,
        "SHA-256 mismatch for {name}"
    );
    bytes
}

fn checked_corpus_file(id: SuiteId, source: &Source) -> Check<Vec<u8>> {
    validate_source_identity(id, source)?;
    Ok(checked(&source["file"], &source["sha256"]))
}

fn checked_wycheproof_license(source: &Source) -> Check<Vec<u8>> {
    validate_source_identity(WYCH, source)?;
    Ok(checked(&source["license_file"], &source["license_sha256"]))
}

#[derive(Debug)]
enum Input {
    Message(Vec<u8>),
    Digest([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NistSource {
    line: usize,
    reason: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct WycheproofSource {
    group: usize,
    flags: Vec<String>,
    comment: String,
}

#[derive(Debug)]
struct Case {
    wycheproof_source: Option<WycheproofSource>,
    id: String,
    key: Vec<u8>,
    input: Input,
    sig: Vec<u8>,
    label: String,
    nist_source: Option<NistSource>,
}

fn unknown_verdict(id: SuiteId, case: &Case) -> Problem {
    Problem::UnknownVerdict(id, case.id.clone(), case.label.clone())
}

fn validate_cases(id: SuiteId, cases: Vec<Case>) -> Check<Vec<Case>> {
    if cases.is_empty() {
        return Err(malformed(id, "empty selection"));
    }
    let mut seen = BTreeSet::new();
    for case in &cases {
        if !seen.insert(&case.id) {
            return Err(Problem::DuplicateCaseId(id, case.id.clone()));
        }
        let known = match id {
            NIST => matches!(case.label.as_str(), "P" | "F"),
            WYCH => matches!(case.label.as_str(), "valid" | "invalid" | "acceptable"),
            _ => false,
        };
        if !known {
            return Err(unknown_verdict(id, case));
        }
    }
    Ok(cases)
}

fn nist_row(id: String, source_line: usize, mut row: BTreeMap<&str, &str>) -> Check<Case> {
    let bad = || malformed(NIST, id.clone());
    let bytes = |x: &str| hex::decode(x).map_err(|_| bad());
    let wide = |x: &str| -> Check<[u8; 32]> {
        let raw = bytes(x)?;
        if raw.is_empty() || raw.len() > 32 {
            return Err(bad());
        }
        let mut padded = [0; 32];
        padded[32 - raw.len()..].copy_from_slice(&raw);
        Ok(padded)
    };
    let input = match (row.remove("Msg"), row.remove("Digest")) {
        (Some(text), None) => Input::Message(bytes(text)?),
        (None, Some(text)) => Input::Digest(bytes(text)?.try_into().map_err(|_| bad())?),
        _ => return Err(bad()),
    };
    let mut key = vec![4];
    let mut sig = Vec::new();
    for field in ["Qx", "Qy"] {
        key.extend(wide(row.remove(field).ok_or_else(bad)?)?);
    }
    for field in ["R", "S"] {
        sig.extend(wide(row.remove(field).ok_or_else(bad)?)?);
    }
    let result_raw = row.remove("Result").ok_or_else(bad)?.trim();
    let (label, reason) = match result_raw.split_once(char::is_whitespace) {
        Some((code, rest)) if !code.is_empty() => {
            let rest = rest.trim();
            (code.to_owned(), (!rest.is_empty()).then(|| rest.to_owned()))
        }
        None if !result_raw.is_empty() => (result_raw.to_owned(), None),
        _ => return Err(bad()),
    };
    if !row.is_empty() {
        return Err(bad());
    }
    Ok(Case {
        id,
        key,
        input,
        sig,
        label,
        wycheproof_source: None,
        nist_source: Some(NistSource {
            line: source_line,
            reason,
        }),
    })
}

fn nist(bytes: &[u8]) -> Check<Vec<Case>> {
    nist_cases(bytes, GROUP)
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn nist_cases(bytes: &[u8], namespace: &str) -> Check<Vec<Case>> {
    let (mut occurrence, mut ordinal, mut selected) = (0, 0, false);
    let mut start_line = None;
    let mut cases = Vec::new();
    let mut row = BTreeMap::new();
    let lines = bytes.split_inclusive(|&c| c == b'\n');
    for (line, raw) in lines.chain([b"[end]".as_slice()]).enumerate() {
        let bad = || malformed(NIST, format!("line {}", line + 1));
        let next = ordinal + 1;
        let bad_case = || malformed(NIST, format!("{namespace}/{occurrence}/{next}"));
        let in_case = selected && (!raw.starts_with(b"[") || !row.is_empty());
        // Only the CR of a CRLF pair is a line ending; any other CR is malformed.
        let raw = std::str::from_utf8(raw)
            .ok()
            .map(|l| l.strip_suffix('\n').map_or(l, strip_cr))
            .filter(|l| !l.contains('\r'))
            .ok_or_else(|| if in_case { bad_case() } else { bad() })?;
        if raw.starts_with('[') {
            if !row.is_empty() {
                return Err(bad_case());
            }
            if selected && ordinal == 0 {
                return Err(bad());
            }
            selected = raw == GROUP;
            start_line = None;
            if selected {
                occurrence += 1;
                ordinal = 0;
            }
        } else if selected && !raw.is_empty() {
            let (field, value) = raw.split_once(" = ").ok_or_else(bad_case)?;
            if row.is_empty() {
                start_line = Some(line + 1);
            }
            if row.insert(field, value).is_some() {
                return Err(bad_case());
            }
            if field == "Result" {
                ordinal += 1;
                cases.push(nist_row(
                    format!("{namespace}/{occurrence}/{ordinal}"),
                    start_line.take().ok_or_else(bad_case)?,
                    std::mem::take(&mut row),
                )?);
            }
        }
    }
    validate_cases(NIST, cases)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Corpus {
    schema: String,
    number_of_tests: usize,
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(rename = "publicKey")]
    public: Public,
    sha: String,
    tests: Vec<Vector>,
}

#[derive(Deserialize)]
struct Public {
    curve: String,
    uncompressed: String,
}

#[derive(Deserialize)]
struct Vector {
    flags: Vec<String>,
    comment: String,
    #[serde(rename = "tcId")]
    id: u64,
    msg: String,
    sig: String,
    result: String,
}

fn metadata(
    field: &'static str,
    group: Option<usize>,
    expected: &'static str,
    actual: &str,
) -> Check<()> {
    if actual == expected {
        return Ok(());
    }
    let actual = actual.to_owned();
    Err(Problem::Metadata(WYCH, field, group, expected, actual))
}

fn wyche(bytes: &[u8]) -> Check<Vec<Case>> {
    let source: Corpus =
        serde_json::from_slice(bytes).map_err(|e| malformed(WYCH, e.to_string()))?;
    metadata("schema", None, SCHEMA, &source.schema)?;
    let mut cases = Vec::new();
    for (index, g) in source.test_groups.into_iter().enumerate() {
        metadata("curve", Some(index + 1), "secp256r1", &g.public.curve)?;
        metadata("sha", Some(index + 1), "SHA-256", &g.sha)?;
        for vector in g.tests {
            let id = vector.id.to_string();
            let decode = |s: &str| hex::decode(s).map_err(|_| malformed(WYCH, id.clone()));
            cases.push(Case {
                key: decode(&g.public.uncompressed)?,
                input: Input::Message(decode(&vector.msg)?),
                sig: decode(&vector.sig)?,
                label: vector.result,
                id,
                nist_source: None,
                wycheproof_source: Some(WycheproofSource {
                    group: index + 1,
                    flags: vector.flags,
                    comment: vector.comment,
                }),
            });
        }
    }
    let (declared, parsed) = (source.number_of_tests, cases.len());
    if declared != parsed {
        return Err(Problem::Count(WYCH, "numberOfTests", declared, parsed));
    }
    validate_cases(WYCH, cases)
}

fn unsupported_reason(size: usize) -> String {
    format!(
        "{size}-byte P1363 signature does not match the required {REQUIRED_P1363_LEN}-byte width (two 32-byte scalars) without altering the input."
    )
}

fn check_case_decision(id: SuiteId, s: &Suite, case: &Case) -> Check<ObservedVerdict> {
    if let Some(reason) = s.unsupported.get(&case.id) {
        if id != WYCH || case.label != "invalid" || case.sig.len() == REQUIRED_P1363_LEN {
            return Err(Problem::IneligibleExclusion {
                suite: id,
                case_id: case.id.clone(),
                label: case.label.clone(),
                actual_len: case.sig.len(),
                required_len: REQUIRED_P1363_LEN,
            });
        }
        if reason != &unsupported_reason(case.sig.len()) {
            return Err(Problem::MissingDecision(id, case.id.clone()));
        }
        return Ok(ObservedVerdict::Unsupported(reason.clone()));
    }
    if case.sig.len() != REQUIRED_P1363_LEN {
        return Err(Problem::MissingDecision(id, case.id.clone()));
    }
    let Some(exp) = s.expectations.get(&case.id) else {
        return Err(Problem::MissingDecision(id, case.id.clone()));
    };
    validate_expectation_for_label(id, case, exp)?;
    parse_expected_verdict(id, &case.id, exp)
}

fn validate_expectation_for_label(id: SuiteId, case: &Case, exp: &Expectation) -> Check<()> {
    let missing = || Problem::MissingDecision(id, case.id.clone());
    match case.label.as_str() {
        "P" | "valid" if exp.status != "accept" => return Err(missing()),
        "F" | "invalid" if exp.status != "refuse" => return Err(missing()),
        "P" | "valid" | "F" | "invalid" => {}
        "acceptable" => {
            if !matches!(exp.status.as_str(), "accept" | "refuse") {
                return Err(missing());
            }
            if !exp
                .rationale
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty())
            {
                return Err(Problem::MissingConditionalRationale(id, case.id.clone()));
            }
        }
        _ => return Err(unknown_verdict(id, case)),
    }
    Ok(())
}

fn decisions(id: SuiteId, s: &Suite, cases: &[Case]) -> Check<Vec<ObservedVerdict>> {
    for (index, (want, got)) in s.case_ids.iter().zip(cases).enumerate() {
        if want != &got.id {
            return Err(Problem::Inventory(id, index));
        }
    }
    if s.case_ids.len() != cases.len() {
        return Err(Problem::Inventory(id, cases.len().min(s.case_ids.len())));
    }
    let ids: BTreeSet<_> = s.case_ids.iter().collect();
    for key in s.expectations.keys().chain(s.unsupported.keys()) {
        if !ids.contains(key) {
            return Err(Problem::ExtraDecision(id, key.clone()));
        }
    }
    let mut expected = Vec::with_capacity(cases.len());
    for case in cases {
        expected.push(check_case_decision(id, s, case)?);
    }
    Ok(expected)
}

fn observe(case: &Case) -> ObservedVerdict {
    if case.sig.len() != REQUIRED_P1363_LEN {
        return ObservedVerdict::Unsupported(unsupported_reason(case.sig.len()));
    }
    let key = match P256PublicKey::from_sec1_uncompressed(&case.key) {
        Ok(key) => key,
        Err(err) => return ObservedVerdict::KeyRefuse(err),
    };
    assert_eq!(key.as_sec1_bytes().as_slice(), case.key, "key {}", case.id);
    let digest = match &case.input {
        Input::Message(bytes) => Sha256::digest(bytes).into(),
        Input::Digest(digest) => *digest,
    };
    let (r, s) = case.sig.split_at(32);
    match key.verify_prehash(&digest, r.try_into().unwrap(), s.try_into().unwrap()) {
        Ok(()) => ObservedVerdict::Accept,
        Err(err) => ObservedVerdict::VerifyRefuse(err),
    }
}

/// Measured dispositions. `executed` is arithmetic (accepted + refused), so it adds no
/// independent evidence; the source inventory comparison does.
fn counts(observed: &[ObservedVerdict]) -> BTreeMap<&'static str, usize> {
    let total = |name: &str| observed.iter().filter(|v| v.status() == name).count();
    let (accepted, refused, unsupported) = (total("accept"), total("refuse"), total("unsupported"));
    BTreeMap::from([
        ("declared", observed.len()),
        ("executed", accepted + refused),
        ("accepted", accepted),
        ("refused", refused),
        ("unsupported", unsupported),
    ])
}

fn reconcile(id: SuiteId, s: &Suite, observed: &[ObservedVerdict]) -> Check<()> {
    if s.status == "open" {
        return Err(Problem::Open(id, s.missing_evidence.clone()));
    }
    let measured = counts(observed);
    for (field, &actual) in &measured {
        let missing = || malformed(id, format!("counts missing field {field}"));
        let &claimed = s.counts.get(*field).ok_or_else(missing)?;
        if claimed != actual {
            return Err(Problem::Count(id, field, claimed, actual));
        }
    }
    if s.counts.len() != measured.len() {
        return Err(malformed(id, "counts has an extra field"));
    }
    if measured["declared"] != s.case_ids.len() {
        return Err(malformed(id, "accounting"));
    }
    Ok(())
}

fn audit_cases(id: SuiteId, s: &Suite, cases: &[Case]) -> Vec<ObservedVerdict> {
    let expected_verdicts = decisions(id, s, cases).unwrap();
    let mut observed = Vec::with_capacity(cases.len());
    for (case, expected) in cases.iter().zip(expected_verdicts) {
        let actual = observe(case);
        assert_eq!(
            actual, expected,
            "{id} case {} (NIST {:?}, Wycheproof {:?}): expected {expected:?}, observed {actual:?}",
            case.id, case.nist_source, case.wycheproof_source
        );
        observed.push(actual);
    }
    reconcile(id, s, &observed).unwrap();
    observed
}

fn audit(id: SuiteId, s: &Suite, cases: &[Case]) -> Vec<ObservedVerdict> {
    let observed = audit_cases(id, s, cases);
    assert!(observed.contains(&ObservedVerdict::Accept));
    assert!(observed
        .iter()
        .any(|v| matches!(v, ObservedVerdict::VerifyRefuse(_))));
    observed
}

fn report(check: &str, ids: &[String], results: &[ObservedVerdict]) {
    assert_eq!(ids.len(), results.len());
    for (id, v) in ids.iter().zip(results) {
        let row = json!({"check": check, "case": id, "status": v.status(), "outcome": v.render_outcome()});
        println!("HF105 {row}");
    }
    println!(
        "HF105 {}",
        json!({"check": check, "counts": counts(results)})
    );
}

fn load(id: SuiteId, s: &Suite) -> Vec<Case> {
    let input = checked_corpus_file(id, &s.source).unwrap();
    match id {
        NIST => nist(&input),
        WYCH => wyche(&input),
        _ => unreachable!(),
    }
    .unwrap()
}

fn run(check: &str, id: SuiteId) {
    let s = suite(id);
    let observed = audit(id, &s, &load(id, &s));
    report(check, &s.case_ids, &observed);
}

#[test]
fn p256_conformance_nist_sigver() {
    run("p256_conformance_nist_sigver", NIST);
}

#[test]
fn p256_conformance_wycheproof_p1363() {
    run("p256_conformance_wycheproof_p1363", WYCH);
}

/// Case IDs and signature widths read from the raw source, bypassing the typed loaders.
fn raw_inventory(id: SuiteId, bytes: &[u8]) -> Vec<(String, usize)> {
    if id == WYCH {
        let root: Value = serde_json::from_slice(bytes).unwrap();
        let groups = root["testGroups"].as_array().unwrap().iter();
        return groups
            .flat_map(|g| g["tests"].as_array().unwrap())
            .map(|t| (t["tcId"].to_string(), t["sig"].as_str().unwrap().len() / 2))
            .collect();
    }
    let text = std::str::from_utf8(bytes).unwrap();
    let groups = text.split("\r\n[").filter(|g| g.starts_with(&GROUP[1..]));
    let rows = groups.map(|g| g.matches("\r\nMsg = ").count()).enumerate();
    rows.flat_map(|(g, n)| (1..=n).map(move |row| (format!("{GROUP}/{}/{row}", g + 1), 64)))
        .collect()
}

fn account(id: SuiteId, s: &Suite, bytes: &[u8], size: usize) {
    let cases = match id {
        NIST => nist(bytes),
        _ => wyche(bytes),
    }
    .unwrap();
    let raw = raw_inventory(id, bytes);
    assert_eq!(raw.len(), size, "{id} source inventory");
    let loaded: Vec<_> = cases.iter().map(|c| (c.id.clone(), c.sig.len())).collect();
    assert_eq!(loaded, raw, "{id} loaded cases differ from the raw source");
    let observed = audit(id, s, &cases);
    assert_eq!(observed.len(), raw.len(), "{id} observed case count");
}

#[test]
fn p256_conformance_fixture_integrity() {
    let check = "p256_conformance_fixture_integrity";
    let emit = |case: &str, outcome: &str| {
        let row = json!({"check": check, "case": case, "status": "accept", "outcome": outcome});
        println!("HF105 {row}");
    };
    let (n, w) = (suite(NIST), suite(WYCH));
    let nist_bytes = checked_corpus_file(NIST, &n.source).unwrap();
    emit("nist-member-sha256", "sha256-match");
    let wyche_bytes = checked_corpus_file(WYCH, &w.source).unwrap();
    emit("wycheproof-vectors-sha256", "sha256-match");
    checked_wycheproof_license(&w.source).unwrap();
    emit("wycheproof-license-sha256", "sha256-match");
    account(NIST, &n, &nist_bytes, 15);
    emit("nist-accounting", "accounting-match");
    account(WYCH, &w, &wyche_bytes, 262);
    emit("wycheproof-accounting", "accounting-match");
    let counts =
        json!({"declared": 5, "executed": 5, "accepted": 5, "refused": 0, "unsupported": 0});
    println!("HF105 {}", json!({"check": check, "counts": counts}));
}

fn wyche_input() -> Value {
    let source = suite(WYCH).source;
    serde_json::from_slice(&checked_corpus_file(WYCH, &source).unwrap()).unwrap()
}

fn parse_wyche(v: &Value) -> Check<Vec<Case>> {
    wyche(&serde_json::to_vec(v).unwrap())
}

fn make_conditional_case() -> (Suite, Vec<Case>, String) {
    let mut input = wyche_input();
    let mut s = suite(WYCH);
    let index = parse_wyche(&input)
        .unwrap()
        .iter()
        .position(|v| v.label == "valid")
        .unwrap();
    let mut all = input["testGroups"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .flat_map(|group| group["tests"].as_array_mut().unwrap().iter_mut());
    all.nth(index).unwrap()["result"] = json!("acceptable");
    let cases = parse_wyche(&input).unwrap();
    let id = cases[index].id.clone();
    s.expectations.get_mut(&id).unwrap().rationale =
        Some("Valid P1363 source signature; either S form is accepted at this boundary.".into());
    (s, cases, id)
}

#[test]
fn fixture_validation_rejects_wycheproof_source_metadata() {
    let mut input = wyche_input();
    let len = parse_wyche(&input).unwrap().len();
    let curve = "/testGroups/1/publicKey/curve";
    for (field, group, path, expected) in [
        ("schema", None, "/schema", SCHEMA),
        ("curve", Some(2), curve, "secp256r1"),
        ("sha", Some(2), "/testGroups/1/sha", "SHA-256"),
    ] {
        let mut bad = input.clone();
        *bad.pointer_mut(path).unwrap() = json!("changed");
        let error = Problem::Metadata(WYCH, field, group, expected, "changed".into());
        assert_eq!(parse_wyche(&bad).err(), Some(error));
    }
    input["numberOfTests"] = json!(len + 1);
    let count = Problem::Count(WYCH, "numberOfTests", len + 1, len);
    assert_eq!(parse_wyche(&input).err(), Some(count));
}

#[test]
fn fixture_validation_rejects_duplicate_case_id() {
    let mut input = wyche_input();
    let cases = parse_wyche(&input).unwrap();
    let tests = &mut input["testGroups"][0]["tests"];
    tests[1]["tcId"] = tests[0]["tcId"].clone();
    assert_eq!(
        parse_wyche(&input).unwrap_err(),
        Problem::DuplicateCaseId(WYCH, cases[0].id.clone())
    );
}

#[test]
fn fixture_validation_rejects_unknown_verdict_label() {
    let mut input = wyche_input();
    let cases = parse_wyche(&input).unwrap();
    input["testGroups"][0]["tests"][0]["result"] = json!("other");
    assert_eq!(
        parse_wyche(&input).unwrap_err(),
        Problem::UnknownVerdict(WYCH, cases[0].id.clone(), "other".into())
    );
    let source = suite(NIST).source;
    let bytes = checked_corpus_file(NIST, &source).unwrap();
    let cases = nist(&bytes).unwrap();
    let (head, tail) = std::str::from_utf8(&bytes)
        .unwrap()
        .split_once(GROUP)
        .unwrap();
    let altered = tail.replacen("Result = F ", "Result = other ", 1);
    assert_eq!(
        nist(format!("{head}{GROUP}{altered}").as_bytes()).unwrap_err(),
        Problem::UnknownVerdict(NIST, cases[0].id.clone(), "other".into())
    );
}
#[test]
fn fixture_validation_rejects_empty_selection() {
    assert_eq!(
        nist(b"[P-384,SHA-384]\n").unwrap_err(),
        malformed(NIST, "empty selection")
    );
}
#[test]
fn fixture_validation_rejects_unmatched_decision() {
    let mut s = suite(NIST);
    let cases = load(NIST, &s);
    decisions(NIST, &s, &cases).unwrap();
    s.expectations.insert(
        "extra".into(),
        Expectation::new("accept", "verify:Ok(())", None),
    );
    assert_eq!(
        decisions(NIST, &s, &cases),
        Err(Problem::ExtraDecision(NIST, "extra".into()))
    );
}

#[test]
fn fixture_validation_rejects_missing_decision() {
    let (mut s, cases, id) = make_conditional_case();
    decisions(WYCH, &s, &cases).unwrap();
    s.expectations.remove(&id).unwrap();
    assert_eq!(
        decisions(WYCH, &s, &cases),
        Err(Problem::MissingDecision(WYCH, id))
    );
}

#[test]
fn fixture_validation_rejects_missing_conditional_rationale() {
    let (mut s, cases, id) = make_conditional_case();
    decisions(WYCH, &s, &cases).unwrap();
    audit(WYCH, &s, &cases);
    s.expectations.get_mut(&id).unwrap().rationale = None;
    assert_eq!(
        decisions(WYCH, &s, &cases),
        Err(Problem::MissingConditionalRationale(WYCH, id.clone()))
    );
    s.expectations.get_mut(&id).unwrap().rationale = Some(" \t\n ".into());
    assert_eq!(
        decisions(WYCH, &s, &cases),
        Err(Problem::MissingConditionalRationale(WYCH, id))
    );
}

#[test]
fn fixture_validation_rejects_ineligible_wycheproof_exclusion() {
    let mut s = suite(WYCH);
    let mut cases = load(WYCH, &s);
    let ineligible = |id: &str, label: &str, actual_len| {
        Err(Problem::IneligibleExclusion {
            suite: WYCH,
            case_id: id.into(),
            label: label.into(),
            actual_len,
            required_len: REQUIRED_P1363_LEN,
        })
    };
    let idx2 = cases.iter().position(|c| c.id == "2").unwrap();
    assert_eq!(
        (cases[idx2].label.as_str(), cases[idx2].sig.len()),
        ("invalid", 66)
    );
    decisions(WYCH, &s, &cases).unwrap();
    cases[idx2].label = "valid".into();
    assert_eq!(decisions(WYCH, &s, &cases), ineligible("2", "valid", 66));
    cases[idx2].label = "invalid".into();
    decisions(WYCH, &s, &cases).unwrap();
    let reason2 = s.unsupported.remove("2").unwrap();
    let missing = || Err(Problem::MissingDecision(WYCH, "2".into()));
    assert_eq!(reason2, unsupported_reason(66));
    assert_eq!(decisions(WYCH, &s, &cases), missing());
    s.unsupported.insert("2".into(), unsupported_reason(68));
    assert_eq!(decisions(WYCH, &s, &cases), missing());
    s.unsupported.insert("2".into(), reason2);
    s.expectations
        .insert("2".into(), s.expectations["4"].clone());
    let reason2 = s.unsupported.remove("2").unwrap();
    assert_eq!(decisions(WYCH, &s, &cases), missing());
    s.expectations.remove("2").unwrap();
    s.unsupported.insert("2".into(), reason2);
    decisions(WYCH, &s, &cases).unwrap();
    let idx4 = cases.iter().position(|c| c.id == "4").unwrap();
    assert_eq!(
        (cases[idx4].label.as_str(), cases[idx4].sig.len()),
        ("invalid", REQUIRED_P1363_LEN)
    );
    assert_eq!(
        observe(&cases[idx4]),
        ObservedVerdict::VerifyRefuse(P256Error::SignatureMismatch)
    );
    let original_exp = s.expectations.remove("4").unwrap();
    s.unsupported
        .insert("4".into(), unsupported_reason(REQUIRED_P1363_LEN));
    let original_counts = s.counts.clone();
    assert_eq!((s.counts["declared"], s.counts["accepted"]), (262, 173));
    s.counts.insert("executed".into(), 240);
    s.counts.insert("refused".into(), 67);
    s.counts.insert("unsupported".into(), 22);
    assert_eq!(
        decisions(WYCH, &s, &cases),
        ineligible("4", "invalid", REQUIRED_P1363_LEN)
    );
    s.unsupported.remove("4").unwrap();
    s.expectations.insert("4".into(), original_exp);
    s.counts = original_counts;
    decisions(WYCH, &s, &cases).unwrap();
}
#[test]
fn fixture_validation_rejects_duplicate_raw_disposition() {
    let raw_manifest = String::from_utf8(file("manifest.json")).unwrap();
    assert!(parse_manifest_suite(NIST, raw_manifest.as_bytes()).is_ok());
    assert!(parse_manifest_suite(WYCH, raw_manifest.as_bytes()).is_ok());
    for (marker, repl, case_id, maps) in [
        (
            r#""1": {"#,
            r#""1": {"status": "refuse", "outcome": "verify:SignatureMismatch"}, "1": {"#,
            "1",
            DispositionMap::Expectations,
        ),
        (
            r#""2": "66-byte"#,
            r#""2": "first reason", "2": "66-byte"#,
            "2",
            DispositionMap::Unsupported,
        ),
    ] {
        let dup = raw_manifest.replacen(marker, repl, 1);
        assert_ne!(dup, raw_manifest);
        let expected = Some(Problem::DuplicateDisposition {
            suite: WYCH.into(),
            case_id: case_id.into(),
            maps,
        });
        assert_eq!(parse_manifest_suite(WYCH, dup.as_bytes()).err(), expected);
        assert_eq!(parse_manifest_suite(NIST, dup.as_bytes()).err(), expected);
    }
    for (owner, case_id) in [(NIST, format!("{GROUP}/1/1")), (WYCH, "1".into())] {
        let mut m: Value = serde_json::from_str(&raw_manifest).unwrap();
        m["suites"][owner]["unsupported"][&case_id] = json!("cross-map collision");
        let expected = Some(Problem::DuplicateDisposition {
            suite: owner.into(),
            case_id: case_id.clone(),
            maps: DispositionMap::Both,
        });
        let single = serde_json::to_vec(&m["suites"][owner]).unwrap();
        assert_eq!(parse_raw_suite_bytes(owner, &single).err(), expected);
        let bytes = serde_json::to_vec(&m).unwrap();
        for asked in [NIST, WYCH] {
            assert_eq!(parse_manifest_suite(asked, &bytes).err(), expected);
        }
        m["suites"][owner]["unsupported"]
            .as_object_mut()
            .unwrap()
            .remove(&case_id);
        let ok_single = serde_json::to_vec(&m["suites"][owner]).unwrap();
        assert!(parse_raw_suite_bytes(owner, &ok_single).is_ok());
        let ok_bytes = serde_json::to_vec(&m).unwrap();
        for asked in [NIST, WYCH] {
            assert!(parse_manifest_suite(asked, &ok_bytes).is_ok());
        }
    }
}

#[test]
fn fixture_validation_rejects_trailing_json() {
    let manifest = file("manifest.json");
    let raw = serde_json::to_vec(&manifest_value(NIST)).unwrap();
    type Parse = fn(SuiteId, &[u8]) -> Check<Suite>;
    let check = |owner: &str, mut bytes: Vec<u8>, parse: Parse| {
        parse(NIST, &bytes).unwrap();
        bytes.extend_from_slice(b"\n{}");
        let error = parse(NIST, &bytes).err().expect("trailing JSON accepted");
        assert!(
            matches!(&error, Problem::Malformed(id, m) if id == owner && m.starts_with("trailing characters")),
            "{error:?}"
        );
    };
    check("manifest", manifest, parse_manifest_suite);
    check(NIST, raw, parse_raw_suite_bytes);
}

#[test]
fn fixture_validation_rejects_duplicate_manifest_keys() {
    use ManifestKeyKind as K;
    let raw = String::from_utf8(file("manifest.json")).unwrap();
    assert!(parse_manifest_suite(NIST, raw.as_bytes()).is_ok());
    let check = |m: &str, r: &str, owner: Option<SuiteId>, kind: K, key: &str| {
        let dup = raw.replacen(m, r, 1);
        assert_ne!(dup, raw);
        let exp = Some(Problem::DuplicateManifestKey {
            suite: owner.map(str::to_owned),
            kind,
            key: key.to_owned(),
        });
        for asked in [NIST, WYCH] {
            assert_eq!(parse_manifest_suite(asked, dup.as_bytes()).err(), exp);
        }
        if let (Some(id), K::SourceField) = (owner, kind) {
            let base = serde_json::to_string_pretty(&manifest_value(id)).unwrap();
            let single = base.replacen(m, r, 1);
            assert_ne!(single, base);
            assert_eq!(parse_raw_suite_bytes(id, single.as_bytes()).err(), exp);
        }
    };
    let wm = r#""wycheproof_p1363": {"#;
    let nist_json = serde_json::to_string(&manifest_value(NIST)).unwrap();
    let ds = format!(r#""nist_sigver": {nist_json}, {wm}"#);
    let dc = r#""declared": 262, "declared": 262"#;
    check(r#""declared": 262"#, dc, Some(WYCH), K::Count, "declared");
    let mut sf = manifest_value(WYCH);
    sf["expectations"]["1"] = json!({"status": "refuse", "outcome": "verify:SignatureMismatch"});
    sf["unsupported"]["2"] = json!("dup");
    for k in "counts source status missing_evidence case_ids expectations unsupported".split(' ') {
        let r = format!(r#"{wm}"{k}": {}, "#, sf[k]);
        check(wm, &r, Some(WYCH), K::SuiteField, k);
    }
    for (o, k, m) in [
        (WYCH, "revision", r#""revision": ""#),
        (WYCH, "license_file", r#""license_file": ""#),
        (NIST, "member", r#""member": ""#),
        (NIST, "file", r#""file": "nist-cavp"#),
    ] {
        let r = format!(r#""{k}": "dup", {m}"#);
        check(m, &r, Some(o), K::SourceField, k);
    }
    check(wm, &ds, None, K::Suite, NIST);
    let dr = r#""suites": {}, "suites": {"#;
    check(r#""suites": {"#, dr, None, K::RootField, "suites");
}
#[test]
fn fixture_validation_rejects_invalid_expected_outcome() {
    let mut s = suite(NIST);
    let cases = load(NIST, &s);
    decisions(NIST, &s, &cases).unwrap();
    let refuse_id = format!("{GROUP}/1/1");
    assert_eq!(s.expectations[&refuse_id].status, "refuse");
    for bad_outcome in [
        "verify:Typo",
        "verify:Ok(())",
        "key:SignatureMismatch",
        "verify:NotOnCurve",
        "key:InvalidLength(064)",
        "key:InvalidPrefix(256)",
        "other:SignatureMismatch",
        "   ",
    ] {
        s.expectations.get_mut(&refuse_id).unwrap().outcome = bad_outcome.into();
        assert_eq!(
            decisions(NIST, &s, &cases),
            Err(Problem::InvalidOutcome {
                suite: NIST,
                case_id: refuse_id.clone(),
                status: "refuse".into(),
                outcome: bad_outcome.into(),
            })
        );
    }
    use ObservedVerdict::{KeyRefuse as K, VerifyRefuse as V};
    use P256Error as E;
    for (encoded, expected) in [
        ("key:InvalidLength(64)", K(E::InvalidLength(64))),
        ("key:InvalidPrefix(2)", K(E::InvalidPrefix(2))),
        ("key:CoordinateOutOfRange", K(E::CoordinateOutOfRange)),
        ("key:NotOnCurve", K(E::NotOnCurve)),
        (
            "verify:InvalidSignatureScalar",
            V(E::InvalidSignatureScalar),
        ),
        ("verify:PointAtInfinity", V(E::PointAtInfinity)),
        ("verify:SignatureMismatch", V(E::SignatureMismatch)),
    ] {
        s.expectations.get_mut(&refuse_id).unwrap().outcome = encoded.into();
        let decoded = decisions(NIST, &s, &cases).unwrap();
        assert_eq!(decoded[0], expected);
        assert_eq!(decoded[0].render_outcome(), encoded);
    }
    let accept_id = format!("{GROUP}/1/4");
    assert_eq!(s.expectations[&accept_id].status, "accept");
    for bad_outcome in ["verify:Typo", "verify:SignatureMismatch", "key:NotOnCurve"] {
        s.expectations.get_mut(&accept_id).unwrap().outcome = bad_outcome.into();
        assert_eq!(
            decisions(NIST, &s, &cases),
            Err(Problem::InvalidOutcome {
                suite: NIST,
                case_id: accept_id.clone(),
                status: "accept".into(),
                outcome: bad_outcome.into(),
            })
        );
    }
}
#[test]
fn fixture_validation_rejects_invalid_suite_evidence() {
    let s = suite(NIST);
    let results = audit(NIST, &s, &load(NIST, &s));
    let pin = manifest_value(NIST);
    let verified = parse_raw_suite_bytes(NIST, &serde_json::to_vec(&pin).unwrap()).unwrap();
    reconcile(NIST, &verified, &results).unwrap();
    let mut open = pin.clone();
    open["status"] = json!("open");
    open["missing_evidence"] = json!(["upstream-blob-check"]);
    let open_suite = parse_raw_suite_bytes(NIST, &serde_json::to_vec(&open).unwrap()).unwrap();
    assert_eq!(s.counts, open_suite.counts);
    assert_eq!(
        reconcile(NIST, &open_suite, &results),
        Err(Problem::Open(NIST, vec!["upstream-blob-check".into()]))
    );
    let set = |base: &Value, k: &str, v: Value| {
        let mut x = base.clone();
        x[k] = v;
        x
    };
    let mut missing = pin.clone();
    missing.as_object_mut().unwrap().remove("status");
    use Problem as P;
    let me = "missing_evidence";
    for (trial, expected) in [
        (missing, P::MissingStatus(NIST, "status")),
        (
            set(&pin, "status", json!("other")),
            P::UnknownStatus(NIST, "status", "other".into()),
        ),
        (
            set(&pin, me, json!(["review"])),
            P::UnexpectedEvidence(NIST, me),
        ),
        (set(&open, me, json!([])), P::MissingEvidence(NIST, me)),
        (
            set(&open, me, json!(["   "])),
            P::BlankEvidence(NIST, me, 0),
        ),
        (
            set(&open, me, json!(["upstream-blob-check", "\t \n"])),
            P::BlankEvidence(NIST, me, 1),
        ),
    ] {
        let bytes = serde_json::to_vec(&trial).unwrap();
        assert_eq!(parse_raw_suite_bytes(NIST, &bytes).err(), Some(expected));
    }
}
#[test]
fn fixture_validation_rejects_inconsistent_counts() {
    let mut s = suite(NIST);
    let cases = load(NIST, &s);
    let results = audit(NIST, &s, &cases);
    let fail = |suite: &Suite| reconcile(NIST, suite, &results).unwrap_err();
    let original = s.counts.clone();
    s.counts.insert("extra".into(), 0);
    assert_eq!(fail(&s), malformed(NIST, "counts has an extra field"));
    s.counts.remove("unsupported").unwrap();
    assert_eq!(s.counts.len(), original.len());
    assert_eq!(
        fail(&s),
        malformed(NIST, "counts missing field unsupported")
    );
    s.counts.clone_from(&original);
    reconcile(NIST, &s, &results).unwrap();
    let last = s.case_ids.pop().unwrap();
    assert_eq!(fail(&s), malformed(NIST, "accounting"));
    s.case_ids.push(last);
    for key in ["declared", "executed", "accepted", "refused", "unsupported"] {
        let current = original[key];
        s.counts.insert(key.to_owned(), current + 1);
        assert_eq!(fail(&s), Problem::Count(NIST, key, current + 1, current));
        s.counts.clone_from(&original);
    }
    let n = original["accepted"];
    s.counts.insert("accepted".into(), n + 1);
    s.counts.insert("refused".into(), original["refused"] - 1);
    assert_eq!(fail(&s), Problem::Count(NIST, "accepted", n + 1, n));
}
#[test]
fn nist_explicit_digest_passes_verbatim() {
    let s = suite(NIST);
    let cases = load(NIST, &s);
    let passing = cases.iter().find(|c| c.label == "P").unwrap();
    let Input::Message(msg) = &passing.input else {
        panic!("expected retained NIST case to supply Msg");
    };
    // SHA-256 of the message of [P-256,SHA-256]/1/4, computed outside this crate.
    let digest_hex = "d1b8ef21eb4182ee270638061063a3f3c16c114e33937f69fb232cc833965a94";
    let expected_digest: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    assert_eq!(expected_digest, <[u8; 32]>::from(Sha256::digest(msg)));
    let body = format!("{}Result = P (0 )\n", nist_key_sig_lines(passing));
    let row = |hdr: &str| format!("{GROUP}\n{hdr}{body}");
    let m_hdr = format!("Msg = {}\n", hex::encode(msg));
    let d_hdr = format!("Digest = {digest_hex}\n");
    let parse_local = |r: &str| nist_cases(r.as_bytes(), "local-digest");
    let parsed = parse_local(&row(&d_hdr)).unwrap();
    assert_eq!((&passing.id, parsed.len()), (&format!("{GROUP}/1/4"), 1));
    assert!(matches!(parsed[0].input, Input::Digest(d) if d == expected_digest));
    let reason = Some("(0 )".into());
    let ok_src = Some(NistSource { line: 2, reason });
    let id = "local-digest/1/1".to_owned();
    assert_eq!((&parsed[0].nist_source, &parsed[0].id), (&ok_src, &id));
    assert!(!s.case_ids.contains(&id));
    let ok_exp = Expectation::new("accept", "verify:Ok(())", None);
    let one_accept = counts(&[ObservedVerdict::Accept])
        .into_iter()
        .map(|(k, v)| (k.into(), v))
        .collect();
    let local_suite = Suite {
        source: Source::new(),
        status: "verified".into(),
        missing_evidence: Vec::new(),
        case_ids: vec![id.clone()],
        expectations: BTreeMap::from([(id.clone(), ok_exp)]),
        unsupported: BTreeMap::new(),
        counts: one_accept,
    };
    let got = audit_cases(NIST, &local_suite, &parsed);
    assert_eq!(got, vec![ObservedVerdict::Accept]);
    // The same row carrying the digest of the digest is refused by the verifier.
    let rehashed = hex::encode(Sha256::digest(expected_digest));
    let again = parse_local(&row(&format!("Digest = {rehashed}\n"))).unwrap();
    let mismatch = ObservedVerdict::VerifyRefuse(P256Error::SignatureMismatch);
    assert_eq!(observe(&again[0]), mismatch);
    let non_hex_digest = format!("{}g", &digest_hex[..63]);
    assert_eq!(non_hex_digest.len(), 64);
    let local_err = Problem::Malformed(NIST.into(), id);
    for hdr in [
        format!("{m_hdr}{d_hdr}"),
        format!("{d_hdr}{d_hdr}"),
        String::new(),
        "Digest = \n".into(),
        "Digest =\n".into(),
        "Digest =xyz\n".into(),
        format!("Digest = {non_hex_digest}\n"),
        format!("Digest = {}\n", &digest_hex[..62]),
        format!("Digest = {digest_hex}00\n"),
        format!("Digest = {digest_hex}\r\r\n"),
        format!("Digest = \r{digest_hex}\n"),
        format!("Digest = {digest_hex}\rQx = 00\n"),
    ] {
        assert_eq!(parse_local(&row(&hdr)).unwrap_err(), local_err);
    }
    let g_err = Problem::Malformed(NIST.into(), format!("{GROUP}/1/1"));
    let clean = row(&m_hdr);
    let crlf = nist(clean.replace('\n', "\r\n").as_bytes()).unwrap();
    assert_eq!(
        crlf[0].nist_source,
        nist(clean.as_bytes()).unwrap()[0].nist_source
    );
    assert_eq!(
        nist(format!("{clean}\r").as_bytes()).unwrap_err(),
        malformed(NIST, format!("{GROUP}/1/2"))
    );
    let extra = clean.replace("Result =", "Comment = unexpected\nResult =");
    assert_eq!(nist(clean.as_bytes()).unwrap()[0].label, "P");
    assert_eq!(nist(extra.as_bytes()).unwrap_err(), g_err);
    for hdr in ["Digest = \n", "Digest =xyz\n"] {
        assert_eq!(nist(row(hdr).as_bytes()).unwrap_err(), g_err);
    }
    assert_incomplete_nist_rows(&m_hdr, &d_hdr, &body);
}

fn nist_key_sig_lines(case: &Case) -> String {
    format!(
        "Qx = {}\nQy = {}\nR = {}\nS = {}\n",
        hex::encode(&case.key[1..33]),
        hex::encode(&case.key[33..65]),
        hex::encode(&case.sig[..32]),
        hex::encode(&case.sig[32..64]),
    )
}

fn assert_incomplete_nist_rows(msg_hdr: &str, dig_hdr: &str, body: &str) {
    let reason = Some("(0 )".into());
    let err = |d: String| Problem::Malformed(NIST.into(), d);
    let line_err = |n: usize| err(format!("line {n}"));
    let fail = |a: &str, b: &[u8], ns| nist_cases(&[a.as_bytes(), b].concat(), ns).unwrap_err();
    assert_eq!(nist(b"[P-384,SHA-384]\n\xff\n").unwrap_err(), line_err(2));
    let mut pinned = file(NIST_FILE);
    let pos = std::str::from_utf8(&pinned)
        .unwrap()
        .find("[P-256,SHA-384]")
        .unwrap();
    pinned[pos + 11] = 0xff;
    assert_eq!(nist(&pinned).unwrap_err(), line_err(1399));
    let endings: [&[u8]; 3] = [b"", b"[P-384,SHA-384]\n", b"[P-384,\xff]\n"];
    let g = format!("{GROUP}\n");
    for (ns, hdr, partial) in [
        (GROUP, msg_hdr, "Msg = 00\n"),
        ("local-digest", dig_hdr, "Digest = 00\n"),
    ] {
        let one = format!("{g}{hdr}{body}");
        for end in endings {
            assert_eq!(fail(&g, end, ns), line_err(2));
        }
        assert_eq!(fail(&g, b"\xff\n", ns), err(format!("{ns}/1/1")));
        assert_eq!(fail(&format!("{one}\n"), endings[2], ns), line_err(9));
        for (prefix, suffix, line) in [
            (g.clone(), "1/1", 2),
            (format!("{one}\n"), "1/2", 9),
            (format!("{one}\n{g}"), "2/1", 10),
        ] {
            let id = format!("{ns}/{suffix}");
            let expected = err(id.clone());
            for end in endings {
                assert_eq!(fail(&format!("{prefix}{partial}"), end, ns), expected);
            }
            let row = format!("{prefix}{hdr}{body}");
            for pos in [
                prefix.len() + row[prefix.len()..].find(" = ").unwrap() + 3,
                row.rfind("Qx = ").unwrap() + 5,
            ] {
                let mut bad = row.as_bytes().to_vec();
                bad[pos] = 0xff;
                assert_eq!(nist_cases(&bad, ns).unwrap_err(), expected);
            }
            let ok = nist_cases(row.as_bytes(), ns).unwrap();
            assert_eq!(ok.len(), if line == 2 { 1 } else { 2 });
            for (c, id, line) in [
                (&ok[0], format!("{ns}/1/1"), 2),
                (ok.last().unwrap(), id, line),
            ] {
                let loc = Some(NistSource {
                    line,
                    reason: reason.clone(),
                });
                assert_eq!((&c.id, c.label.as_str(), &c.nist_source), (&id, "P", &loc));
            }
        }
    }
}

#[test]
fn fixture_validation_rejects_mismatched_source_file_identity() {
    let n = suite(NIST);
    let w = suite(WYCH);
    assert!(checked_corpus_file(NIST, &n.source).is_ok());
    assert!(checked_corpus_file(WYCH, &w.source).is_ok());
    assert!(checked_wycheproof_license(&w.source).is_ok());
    let parse = |id, source: Value| {
        let mut raw = manifest_value(id);
        raw["source"] = source;
        parse_raw_suite_bytes(id, &serde_json::to_vec(&raw).unwrap()).err()
    };
    for (id, field, sha, expected, other, digest) in [
        (
            WYCH,
            "license_file",
            "license_sha256",
            WYCH_LICENSE_FILE,
            WYCH_FILE,
            WYCH_SHA,
        ),
        (WYCH, "file", "sha256", WYCH_FILE, NIST_FILE, NIST_SHA),
        (NIST, "file", "sha256", NIST_FILE, WYCH_FILE, WYCH_SHA),
    ] {
        let mut source = manifest_value(id)["source"].take();
        source[field] = json!(other);
        source[sha] = json!(digest);
        let path = if field == "file" {
            "source.file"
        } else {
            "source.license_file"
        };
        let expected = Some(Problem::Metadata(id, path, None, expected, other.into()));
        if field == "license_file" {
            let swap: Source = serde_json::from_value(source.clone()).unwrap();
            assert_eq!(checked_wycheproof_license(&swap).err(), expected);
        }
        assert_eq!(parse(id, source), expected);
    }
}
#[test]
fn fixture_validation_binds_source_digests() {
    for (id, pins, size) in [(NIST, NIST_PINS, 7), (WYCH, WYCH_PINS, 11)] {
        assert_eq!(pins.len(), size);
        for &(path, pin) in pins {
            let name = &path["source.".len()..];
            let parse = |claim: Option<&str>| {
                let mut raw = manifest_value(id);
                let source = raw["source"].as_object_mut().unwrap();
                assert_eq!(source.remove(name), Some(json!(pin)));
                if let Some(claim) = claim {
                    source.insert(name.into(), json!(claim));
                }
                parse_raw_suite_bytes(id, &serde_json::to_vec(&raw).unwrap()).err()
            };
            let other = if pin == WYCH_SHA {
                LICENSE_SHA
            } else {
                WYCH_SHA
            };
            assert_eq!(
                parse(Some(other)),
                Some(Problem::Metadata(id, path, None, pin, other.into()))
            );
            for absent in [None, Some(" ")] {
                let missing = Problem::MissingSourceField(id, path);
                assert_eq!(parse(absent), Some(missing));
            }
            assert_eq!(parse(Some(pin)), None);
        }
    }
}

#[test]
fn fixture_validation_preserves_wycheproof_context() {
    let source = wyche_input();
    let cases = parse_wyche(&source).unwrap();
    let mut rows = cases.iter();
    for (i, g) in source["testGroups"].as_array().unwrap().iter().enumerate() {
        for t in g["tests"].as_array().unwrap() {
            let case = rows.next().unwrap();
            assert_eq!(case.id, t["tcId"].to_string());
            let ctx = case.wycheproof_source.as_ref().unwrap();
            assert_eq!(ctx.group, i + 1);
            assert_eq!(json!(ctx.flags), t["flags"]);
            assert_eq!(ctx.comment, t["comment"]);
        }
    }
    assert!(rows.next().is_none());
    // Each context value follows its own source field, one change at a time.
    let context = |changed: &str| {
        let mut input = source.clone();
        let groups = &mut input["testGroups"];
        let mut row = groups[0]["tests"].as_array_mut().unwrap().remove(0);
        let mut target = 0;
        match changed {
            "group" => target = 1,
            "flags" => row["flags"] = json!(["Changed"]),
            "comment" => row["comment"] = json!("changed"),
            _ => {}
        }
        let tests = groups[target]["tests"].as_array_mut().unwrap();
        tests.insert(0, row);
        let loaded = parse_wyche(&input).unwrap();
        let case = loaded.into_iter().find(|c| c.id == "1").unwrap();
        let ctx = case.wycheproof_source.unwrap();
        (ctx.group, ctx.flags, ctx.comment)
    };
    let (group, flags, comment) = context("nothing");
    assert_eq!((group, &comment), (1, &"signature malleability".to_owned()));
    assert_ne!(flags, ["Changed"]);
    assert_eq!(context("group"), (2, flags.clone(), comment.clone()));
    assert_eq!(context("flags"), (1, vec!["Changed".into()], comment));
    assert_eq!(context("comment"), (1, flags, "changed".into()));
}

#[test]
fn fixture_validation_preserves_nist_source_location_and_reason() {
    let s = suite(NIST);
    let cases = load(NIST, &s);
    let expected: [(usize, &str, &str); 15] = [
        (1294, "F", "(3 - S changed)"),
        (1301, "F", "(2 - R changed)"),
        (1308, "F", "(4 - Q changed)"),
        (1315, "P", "(0 )"),
        (1322, "P", "(0 )"),
        (1329, "F", "(2 - R changed)"),
        (1336, "F", "(4 - Q changed)"),
        (1343, "F", "(1 - Message changed)"),
        (1350, "F", "(3 - S changed)"),
        (1357, "F", "(2 - R changed)"),
        (1364, "F", "(3 - S changed)"),
        (1371, "F", "(1 - Message changed)"),
        (1378, "F", "(4 - Q changed)"),
        (1385, "F", "(1 - Message changed)"),
        (1392, "P", "(0 )"),
    ];
    assert_eq!(cases.len(), expected.len());
    for (i, (case, (line, label, reason))) in cases.iter().zip(expected).enumerate() {
        assert_eq!(
            (&case.id, case.label.as_str()),
            (&format!("{GROUP}/1/{}", i + 1), label)
        );
        assert_eq!(
            case.nist_source,
            Some(NistSource {
                line,
                reason: Some(reason.to_owned())
            })
        );
    }
    // Line, verdict and reason each follow their own source text, one change at a time.
    let text = String::from_utf8(file(NIST_FILE)).unwrap();
    let (head, tail) = text.split_once(GROUP).unwrap();
    let first = |head: &str, result: &str| {
        let tail = tail.replacen("Result = F (3 - S changed)", result, 1);
        let mut cases = nist(format!("{head}{GROUP}{tail}").as_bytes()).unwrap();
        let case = cases.remove(0);
        let source = case.nist_source.unwrap();
        (source.line, case.label, source.reason.unwrap())
    };
    let row = |line, label: &str, reason: &str| (line, label.to_owned(), reason.to_owned());
    let (plain, shifted) = ("Result = F (3 - S changed)", format!("\r\n{head}"));
    assert_eq!(first(head, plain), row(1294, "F", "(3 - S changed)"));
    assert_eq!(first(&shifted, plain), row(1295, "F", "(3 - S changed)"));
    let verdict = first(head, "Result = P (3 - S changed)");
    assert_eq!(verdict, row(1294, "P", "(3 - S changed)"));
    assert_eq!(first(head, "Result = F (9)"), row(1294, "F", "(9)"));
    let passing = &cases[3];
    let Input::Message(msg) = &passing.input else {
        panic!("expected retained NIST case to supply Msg");
    };
    let bare_result = format!(
        "{GROUP}\nMsg = {}\n{}Result = P\n",
        hex::encode(msg),
        nist_key_sig_lines(passing),
    );
    let parsed_bare = nist(bare_result.as_bytes()).unwrap();
    assert_eq!(
        parsed_bare[0].nist_source,
        Some(NistSource {
            line: 2,
            reason: None,
        })
    );
}

#[test]
fn fixture_validation_attributes_malformed_manifest_suite() {
    let raw_manifest = file("manifest.json");
    assert!(parse_manifest_suite(NIST, &raw_manifest).is_ok());
    assert!(parse_manifest_suite(WYCH, &raw_manifest).is_ok());
    for (id, other, value) in [(NIST, WYCH, json!(123)), (WYCH, NIST, json!(true))] {
        let mut bad: Value = serde_json::from_slice(&raw_manifest).unwrap();
        bad["suites"][other]["status"] = value;
        let err = parse_manifest_suite(id, &serde_json::to_vec(&bad).unwrap())
            .err()
            .unwrap();
        match err {
            Problem::Malformed(suite, msg) => {
                assert_eq!(suite, other);
                assert!(
                    msg.contains("invalid type"),
                    "expected serde type error detail, got: {msg}"
                );
            }
            other => panic!("expected malformed suite, got {other:?}"),
        }
    }
}

#[test]
fn fixture_validation_rejects_reordered_inventory() {
    let mut s = suite(NIST);
    let cases = load(NIST, &s);
    decisions(NIST, &s, &cases).unwrap();
    let (id0, id1) = (format!("{GROUP}/1/1"), format!("{GROUP}/1/2"));
    assert_eq!((&s.case_ids[0], &s.case_ids[1]), (&id0, &id1));
    assert_eq!(s.expectations[&id0], s.expectations[&id1]);
    s.case_ids.swap(0, 1);
    assert_eq!(
        decisions(NIST, &s, &cases),
        Err(Problem::Inventory(NIST, 0))
    );
    s.case_ids.swap(0, 1);
    s.case_ids.pop();
    let end = cases.len() - 1;
    assert_eq!(
        decisions(NIST, &s, &cases),
        Err(Problem::Inventory(NIST, end))
    );
}
#[test]
fn fixture_validation_rejects_label_status_mismatch() {
    for (id, pass_label, fail_label) in [(NIST, "P", "F"), (WYCH, "valid", "invalid")] {
        let base = suite(id);
        let cases = load(id, &base);
        decisions(id, &base, &cases).unwrap();
        for (label, status, outcome) in [
            (pass_label, "refuse", "verify:SignatureMismatch"),
            (fail_label, "accept", "verify:Ok(())"),
        ] {
            let case_id = cases
                .iter()
                .find(|c| c.label == label && c.sig.len() == REQUIRED_P1363_LEN)
                .unwrap()
                .id
                .clone();
            let mut s = suite(id);
            *s.expectations.get_mut(&case_id).unwrap() = Expectation::new(status, outcome, None);
            let got = decisions(id, &s, &cases);
            assert_eq!(got, Err(Problem::MissingDecision(id, case_id)));
        }
    }
    let (mut s, mut cases, id) = make_conditional_case();
    decisions(WYCH, &s, &cases).unwrap();
    s.expectations.get_mut(&id).unwrap().status = "review".into();
    let missing = Problem::MissingDecision(WYCH, id.clone());
    assert_eq!(decisions(WYCH, &s, &cases), Err(missing));
    let index = cases.iter().position(|c| c.id == id).unwrap();
    cases[index].label = "other".into();
    let unknown = Problem::UnknownVerdict(WYCH, id, "other".into());
    assert_eq!(decisions(WYCH, &s, &cases), Err(unknown));
}

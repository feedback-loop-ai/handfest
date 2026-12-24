//! The one JSON encoding of a record, and the reader that accepts nothing else.
//!
//! Reading parses, decodes into the typed record, encodes again and compares bytes. That single
//! comparison refuses every other order, spacing, spelling, repeated row and unknown member.

use std::collections::BTreeMap;

use handfest_anchors::{SignedMandate, SignedRevocation};
use handfest_core::ast::{
    decode_lower_hex_32, encode_lower_hex, Decimal, KeyId, MandateId, Scalar, WindowLength,
};
use handfest_core::exact_json::{parse_exact_json, ExactJson, JsonError, JsonNumber};
use handfest_core::gate::{ActionRequest, MandateUsage, QuotaSnapshot};
use handfest_core::json_num::{is_canonical_json_int_syntax, parse_json_decimal};
use handfest_core::profile::ProfileDigest;
use handfest_core::window::WindowUsage;

use super::{
    DecisionRecord, GrantInputs, ProfiledRecordInputs, RecordError, RecordedInputs, RecordedItem,
    RecordedObservation, RecordedState, RecordedTrust, Redactable, MAX_RECORD_BYTES,
    MAX_RECORD_CHAIN, MAX_RECORD_DEPTH, MAX_RECORD_FACTS, MAX_RECORD_REVOCATIONS, MAX_RECORD_SUMS,
    MAX_RECORD_USAGE,
};

const SCHEMA_PREFIX: &str = "handfest.decision-record/v";
const SCHEMA_V1: &str = "handfest.decision-record/v1";
const MARKER: &str = "redacted";

type Read<T> = Result<T, RecordError>;

pub(super) fn encode(record: &DecisionRecord) -> Read<Vec<u8>> {
    if record.chain.is_empty() {
        return Err(RecordError::Unreadable);
    }
    let bytes = record_json(record)?.to_json_string().into_bytes();
    within(bytes.len(), MAX_RECORD_BYTES)?;
    Ok(bytes)
}

pub(super) fn decode(bytes: &[u8]) -> Read<DecisionRecord> {
    within(bytes.len(), MAX_RECORD_BYTES)?;
    let text = std::str::from_utf8(bytes).map_err(|_| RecordError::Unreadable)?;
    // At the parser's own depth, so that a later version that nests deeper is still recognized.
    let json = parse_exact_json(text).map_err(|err| match err {
        JsonError::MaxDepthExceeded => RecordError::TooLarge,
        _ => RecordError::Unreadable,
    })?;
    let members = Members::of(&json)?;
    require_version_1(members.text("schema")?)?;
    within(depth(&json), MAX_RECORD_DEPTH)?;
    let record = read_record(&members)?;
    if encode(&record)? != bytes {
        return Err(RecordError::NotCanonical);
    }
    Ok(record)
}

fn require_version_1(schema: &str) -> Read<()> {
    if schema == SCHEMA_V1 {
        return Ok(());
    }
    let is_later = schema.strip_prefix(SCHEMA_PREFIX).is_some_and(|version| {
        version != "0" && !version.starts_with('-') && is_canonical_json_int_syntax(version)
    });
    Err(if is_later {
        RecordError::UnsupportedVersion
    } else {
        RecordError::Unreadable
    })
}

const fn within(size: usize, bound: usize) -> Read<()> {
    if size > bound {
        return Err(RecordError::TooLarge);
    }
    Ok(())
}

fn depth(json: &ExactJson) -> usize {
    match json {
        ExactJson::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        ExactJson::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        ExactJson::Null | ExactJson::Bool(_) | ExactJson::Number(_) | ExactJson::Str(_) => 0,
    }
}

// Writing.

fn object<'n>(members: impl IntoIterator<Item = (&'n str, ExactJson)>) -> ExactJson {
    let members = members
        .into_iter()
        .map(|(name, value)| (name.to_string(), value));
    ExactJson::Object(members.collect())
}

fn text<T: ToString + ?Sized>(value: &T) -> ExactJson {
    ExactJson::Str(value.to_string())
}

fn number(value: impl ToString) -> ExactJson {
    ExactJson::Number(JsonNumber::parse(value.to_string()).expect("an integer is a JSON number"))
}

fn optional<T: ToString>(value: Option<&T>) -> ExactJson {
    value.map_or(ExactJson::Null, text)
}

fn list<T>(items: &[T], bound: usize, write: impl Fn(&T) -> ExactJson) -> Read<ExactJson> {
    within(items.len(), bound)?;
    Ok(ExactJson::Array(items.iter().map(write).collect()))
}

fn redactable<T>(value: &Redactable<T>, write: impl FnOnce(&T) -> ExactJson) -> ExactJson {
    value
        .value()
        .map_or_else(|| object([(MARKER, ExactJson::Bool(true))]), write)
}

fn record_json(record: &DecisionRecord) -> Read<ExactJson> {
    let request = object([
        ("actor_key", text(&record.request.actor_key)),
        ("action", text(&record.request.action)),
        ("resource_kind", text(&record.request.resource_kind)),
        ("resource_id", text(&record.request.resource_id)),
    ]);
    let chain = list(&record.chain, MAX_RECORD_CHAIN, |item| {
        redactable(item, |signed| Envelope::of_mandate(signed).json())
    })?;
    let revocations = list(&record.revocations, MAX_RECORD_REVOCATIONS, |item| {
        redactable(item, |signed| Envelope::of_revocation(signed).json())
    })?;
    let inputs = match &record.inputs {
        RecordedInputs::Grant(grant) => grant_json(grant)?,
        RecordedInputs::Profiled(profiled) => profiled_json(profiled)?,
    };
    let mut members = BTreeMap::from([
        ("schema", text(SCHEMA_V1)),
        ("receipt_hash", text(&record.receipt_hash)),
        ("decided_at", number(record.decided_at)),
        (
            "previous_receipt_hash",
            optional(record.previous_receipt_hash.as_ref()),
        ),
        ("chain", chain),
        ("request", request),
        ("revocations", revocations),
        ("usage", usage_json(&record.usage)?),
        ("inputs", inputs),
    ]);
    // Only a grant with a limit over a period has this member.
    if !record.usage.windows.is_empty() {
        members.insert("window_usage", window_usage_json(&record.usage)?);
    }
    Ok(object(members))
}

fn window_usage_json(usage: &QuotaSnapshot) -> Read<ExactJson> {
    let rows: Vec<_> = usage.windows.iter().collect();
    for (_, row) in &rows {
        within(row.calls.len().max(row.sums.len()), MAX_RECORD_SUMS)?;
    }
    list(&rows, MAX_RECORD_USAGE, |(mandate, row)| {
        let calls = row.calls.iter().map(|(window, calls)| {
            object([
                ("seconds", number(window.seconds())),
                ("calls", number(*calls)),
            ])
        });
        let sums = row.sums.iter().map(|((unit, field, window), amount)| {
            object([
                ("unit", text(unit)),
                ("field", text(field)),
                ("seconds", number(window.seconds())),
                ("amount", text(amount)),
            ])
        });
        object([
            ("mandate", text(mandate)),
            ("calls", ExactJson::Array(calls.collect())),
            ("sums", ExactJson::Array(sums.collect())),
        ])
    })
}

fn usage_json(usage: &QuotaSnapshot) -> Read<ExactJson> {
    let rows: Vec<_> = usage.per_mandate.iter().collect();
    for (_, row) in &rows {
        within(row.sums.len(), MAX_RECORD_SUMS)?;
    }
    list(&rows, MAX_RECORD_USAGE, |(mandate, row)| {
        let sums = row.sums.iter().map(|((unit, field), amount)| {
            object([
                ("unit", text(unit)),
                ("field", text(field)),
                ("amount", text(amount)),
            ])
        });
        object([
            ("mandate", text(mandate)),
            ("calls", number(row.calls)),
            ("sums", ExactJson::Array(sums.collect())),
        ])
    })
}

fn grant_json(grant: &GrantInputs) -> Read<ExactJson> {
    let facts: Vec<_> = grant.facts.iter().collect();
    let facts = list(&facts, MAX_RECORD_FACTS, |(field, value)| {
        object([
            ("field", text(field)),
            ("value", redactable(value, scalar_json)),
        ])
    })?;
    let trust = match &grant.trust {
        RecordedTrust::Unpinned => object([("kind", text("unpinned"))]),
        RecordedTrust::Policy { policy, tenant } => object([
            ("kind", text("policy")),
            ("policy", redactable(policy, text)),
            ("tenant", optional(tenant.as_ref())),
        ]),
    };
    Ok(object([
        ("kind", text("grant")),
        ("facts", facts),
        ("trust", trust),
    ]))
}

fn profiled_json(profiled: &ProfiledRecordInputs) -> Read<ExactJson> {
    let mut items: Vec<_> = profiled.items.iter().collect();
    // Stable, so the items of one field keep their order.
    items.sort_by(|one, other| one.field.cmp(&other.field));
    let items = list(&items, MAX_RECORD_FACTS, |item| item_json(item))?;
    let blinding = redactable(&profiled.blinding, |bytes| text(&encode_lower_hex(bytes)));
    Ok(object([
        ("kind", text("profiled")),
        ("items", items),
        ("definition", redactable(&profiled.definition, text)),
        ("blinding", blinding),
    ]))
}

fn item_json(item: &RecordedItem) -> ExactJson {
    let field = ("field", text(&item.field));
    match &item.state {
        RecordedState::Unverified => object([field, ("state", text("unverified"))]),
        RecordedState::Unknown => object([field, ("state", text("unknown"))]),
        RecordedState::Observed(seen) => object([
            field,
            ("state", text("observed")),
            ("value", redactable(&seen.value, scalar_json)),
            ("unit", optional(seen.unit.as_ref())),
            ("producer", text(&seen.producer)),
            ("resource_kind", text(&seen.resource_kind)),
            ("resource_id", text(&seen.resource_id)),
            ("observed_at", number(seen.observed_at)),
            ("max_age_seconds", number(seen.max_age_seconds)),
            ("profile", text(&seen.profile)),
        ]),
    }
}

fn scalar_json(value: &Scalar) -> ExactJson {
    let (kind, value) = match value {
        Scalar::Str(value) => ("str", text(value)),
        Scalar::Timestamp(value) => ("timestamp", number(value)),
        Scalar::Decimal(value) => ("decimal", text(value)),
        Scalar::Int(value) => ("int", number(value)),
        Scalar::Bool(value) => ("bool", ExactJson::Bool(*value)),
    };
    object([("type", text(kind)), ("value", value)])
}

/// The members of a signed mandate and of a signed revocation, which are the same eight.
struct Envelope<'a> {
    canonical_words: &'a str,
    anchor_id: &'a str,
    assurance: &'a str,
    actor_kind: &'a str,
    signer_key: &'a str,
    valid_from: i64,
    valid_until: i64,
    signature_hex: &'a str,
}

impl<'a> Envelope<'a> {
    fn of_mandate(signed: &'a SignedMandate) -> Self {
        Self {
            canonical_words: &signed.canonical_words,
            anchor_id: &signed.anchor_id,
            assurance: &signed.assurance,
            actor_kind: &signed.actor_kind,
            signer_key: &signed.signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
            signature_hex: &signed.signature_hex,
        }
    }

    fn of_revocation(signed: &'a SignedRevocation) -> Self {
        Self {
            canonical_words: &signed.canonical_words,
            anchor_id: &signed.anchor_id,
            assurance: &signed.assurance,
            actor_kind: &signed.actor_kind,
            signer_key: &signed.signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
            signature_hex: &signed.signature_hex,
        }
    }

    fn json(&self) -> ExactJson {
        object([
            ("canonical_words", text(self.canonical_words)),
            ("anchor_id", text(self.anchor_id)),
            ("assurance", text(self.assurance)),
            ("actor_kind", text(self.actor_kind)),
            ("signer_key", text(self.signer_key)),
            ("valid_from", number(self.valid_from)),
            ("valid_until", number(self.valid_until)),
            ("signature_hex", text(self.signature_hex)),
        ])
    }

    fn read(json: &'a ExactJson) -> Read<Self> {
        let members = Members::of(json)?;
        Ok(Self {
            canonical_words: members.text("canonical_words")?,
            anchor_id: members.text("anchor_id")?,
            assurance: members.text("assurance")?,
            actor_kind: members.text("actor_kind")?,
            signer_key: members.text("signer_key")?,
            valid_from: members.integer("valid_from")?,
            valid_until: members.integer("valid_until")?,
            signature_hex: members.text("signature_hex")?,
        })
    }

    fn to_mandate(&self) -> SignedMandate {
        SignedMandate {
            canonical_words: self.canonical_words.to_string(),
            anchor_id: self.anchor_id.to_string(),
            assurance: self.assurance.to_string(),
            actor_kind: self.actor_kind.to_string(),
            signer_key: self.signer_key.to_string(),
            valid_from: self.valid_from,
            valid_until: self.valid_until,
            signature_hex: self.signature_hex.to_string(),
        }
    }

    fn to_revocation(&self) -> SignedRevocation {
        SignedRevocation {
            canonical_words: self.canonical_words.to_string(),
            anchor_id: self.anchor_id.to_string(),
            assurance: self.assurance.to_string(),
            actor_kind: self.actor_kind.to_string(),
            signer_key: self.signer_key.to_string(),
            valid_from: self.valid_from,
            valid_until: self.valid_until,
            signature_hex: self.signature_hex.to_string(),
        }
    }
}

// Reading. A member that is not asked for is found by the comparison of the bytes.

struct Members<'a>(&'a BTreeMap<String, ExactJson>);

impl<'a> Members<'a> {
    fn of(json: &'a ExactJson) -> Read<Self> {
        json.as_object().map(Self).ok_or(RecordError::Unreadable)
    }

    fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    fn get(&self, name: &str) -> Read<&'a ExactJson> {
        self.0.get(name).ok_or(RecordError::Unreadable)
    }

    fn text(&self, name: &str) -> Read<&'a str> {
        self.get(name)?.as_str().ok_or(RecordError::Unreadable)
    }

    fn parsed<T, E>(&self, name: &str, parse: impl FnOnce(&str) -> Result<T, E>) -> Read<T> {
        parse(self.text(name)?).map_err(|_| RecordError::Unreadable)
    }

    /// The member, or nothing where it is null. It is never left out.
    fn optional<T>(
        &self,
        name: &str,
        read: impl FnOnce(&'a ExactJson) -> Read<T>,
    ) -> Read<Option<T>> {
        match self.get(name)? {
            ExactJson::Null => Ok(None),
            json => read(json).map(Some),
        }
    }

    fn integer<T: TryFrom<i128>>(&self, name: &str) -> Read<T> {
        read_integer(self.get(name)?)
    }

    fn list<T>(
        &self,
        name: &str,
        bound: usize,
        read: impl Fn(&'a ExactJson) -> Read<T>,
    ) -> Read<Vec<T>> {
        let ExactJson::Array(items) = self.get(name)? else {
            return Err(RecordError::Unreadable);
        };
        within(items.len(), bound)?;
        items.iter().map(read).collect()
    }
}

/// Reads an integer in any spelling. The comparison of the bytes then refuses every spelling but
/// ours as not canonical.
fn read_integer<T: TryFrom<i128>>(json: &ExactJson) -> Read<T> {
    let ExactJson::Number(raw) = json else {
        return Err(RecordError::Unreadable);
    };
    let value = parse_json_decimal(raw.as_str()).map_err(|_| RecordError::Unreadable)?;
    let unit = 10_i128
        .checked_pow(u32::from(value.scale()))
        .ok_or(RecordError::Unreadable)?;
    if value.mantissa() % unit != 0 {
        return Err(RecordError::Unreadable);
    }
    T::try_from(value.mantissa() / unit).map_err(|_| RecordError::Unreadable)
}

fn read_redactable<'a, T>(
    json: &'a ExactJson,
    read: impl FnOnce(&'a ExactJson) -> Read<T>,
) -> Read<Redactable<T>> {
    let is_marker = json.as_object().is_some_and(|members| {
        members.len() == 1 && members.get(MARKER) == Some(&ExactJson::Bool(true))
    });
    if is_marker {
        return Ok(Redactable::Redacted);
    }
    read(json).map(Redactable::Value)
}

fn read_text(json: &ExactJson) -> Read<String> {
    json.as_str()
        .map(str::to_string)
        .ok_or(RecordError::Unreadable)
}

fn read_record(members: &Members<'_>) -> Read<DecisionRecord> {
    let chain = members.list("chain", MAX_RECORD_CHAIN, |json| {
        read_redactable(json, |json| Ok(Envelope::read(json)?.to_mandate()))
    })?;
    let revocations = members.list("revocations", MAX_RECORD_REVOCATIONS, |json| {
        read_redactable(json, |json| Ok(Envelope::read(json)?.to_revocation()))
    })?;
    let request = Members::of(members.get("request")?)?;
    let inputs = Members::of(members.get("inputs")?)?;
    Ok(DecisionRecord {
        receipt_hash: members.parsed("receipt_hash", MandateId::parse)?,
        decided_at: members.integer("decided_at")?,
        previous_receipt_hash: members.optional("previous_receipt_hash", |json| {
            MandateId::parse(&read_text(json)?).map_err(|_| RecordError::Unreadable)
        })?,
        chain,
        request: ActionRequest {
            actor_key: request.parsed("actor_key", KeyId::parse)?,
            action: request.text("action")?.to_string(),
            resource_kind: request.text("resource_kind")?.to_string(),
            resource_id: request.text("resource_id")?.to_string(),
        },
        revocations,
        usage: read_usage(members)?,
        inputs: match inputs.text("kind")? {
            "grant" => RecordedInputs::Grant(read_grant(&inputs)?),
            "profiled" => RecordedInputs::Profiled(read_profiled(&inputs)?),
            _ => return Err(RecordError::Unreadable),
        },
    })
}

/// Rows, sums and facts go through maps, so another order and a repeated key do not survive.
fn read_usage(members: &Members<'_>) -> Read<QuotaSnapshot> {
    let rows = members.list("usage", MAX_RECORD_USAGE, |json| {
        let row = Members::of(json)?;
        let sums = row.list("sums", MAX_RECORD_SUMS, |json| {
            let sum = Members::of(json)?;
            let key = (
                sum.text("unit")?.to_string(),
                sum.text("field")?.to_string(),
            );
            Ok((key, sum.parsed("amount", Decimal::parse)?))
        })?;
        let usage = MandateUsage {
            calls: row.integer("calls")?,
            sums: sums.into_iter().collect(),
        };
        Ok((row.parsed("mandate", MandateId::parse)?, usage))
    })?;
    Ok(QuotaSnapshot {
        per_mandate: rows.into_iter().collect(),
        windows: read_window_usage(members)?,
    })
}

fn read_window_usage(members: &Members<'_>) -> Read<BTreeMap<MandateId, WindowUsage>> {
    if !members.has("window_usage") {
        return Ok(BTreeMap::new());
    }
    let rows = members.list("window_usage", MAX_RECORD_USAGE, |json| {
        let row = Members::of(json)?;
        let calls = row.list("calls", MAX_RECORD_SUMS, |json| {
            let calls = Members::of(json)?;
            Ok((read_window(&calls)?, calls.integer("calls")?))
        })?;
        let sums = row.list("sums", MAX_RECORD_SUMS, |json| {
            let sum = Members::of(json)?;
            let (unit, field) = (sum.text("unit")?, sum.text("field")?);
            let key = (unit.to_string(), field.to_string(), read_window(&sum)?);
            Ok((key, sum.parsed("amount", Decimal::parse)?))
        })?;
        let usage = WindowUsage {
            calls: calls.into_iter().collect(),
            sums: sums.into_iter().collect(),
        };
        Ok((row.parsed("mandate", MandateId::parse)?, usage))
    })?;
    Ok(rows.into_iter().collect())
}

fn read_window(members: &Members<'_>) -> Read<WindowLength> {
    WindowLength::from_seconds(members.integer("seconds")?).map_err(|_| RecordError::Unreadable)
}

fn read_grant(inputs: &Members<'_>) -> Read<GrantInputs> {
    let facts = inputs.list("facts", MAX_RECORD_FACTS, |json| {
        let fact = Members::of(json)?;
        let value = read_redactable(fact.get("value")?, read_scalar)?;
        Ok((fact.text("field")?.to_string(), value))
    })?;
    let trust = Members::of(inputs.get("trust")?)?;
    let trust = match trust.text("kind")? {
        "unpinned" => RecordedTrust::Unpinned,
        "policy" => RecordedTrust::Policy {
            policy: read_redactable(trust.get("policy")?, read_text)?,
            tenant: trust.optional("tenant", read_text)?,
        },
        _ => return Err(RecordError::Unreadable),
    };
    Ok(GrantInputs {
        facts: facts.into_iter().collect(),
        trust,
    })
}

fn read_profiled(inputs: &Members<'_>) -> Read<ProfiledRecordInputs> {
    Ok(ProfiledRecordInputs {
        items: inputs.list("items", MAX_RECORD_FACTS, read_item)?,
        definition: read_redactable(inputs.get("definition")?, read_text)?,
        blinding: read_redactable(inputs.get("blinding")?, |json| {
            let raw = json.as_str().ok_or(RecordError::Unreadable)?;
            decode_lower_hex_32(raw).map_err(|_| RecordError::Unreadable)
        })?,
    })
}

fn read_item(json: &ExactJson) -> Read<RecordedItem> {
    let item = Members::of(json)?;
    let state = match item.text("state")? {
        "unverified" => RecordedState::Unverified,
        "unknown" => RecordedState::Unknown,
        "observed" => RecordedState::Observed(RecordedObservation {
            value: read_redactable(item.get("value")?, read_scalar)?,
            unit: item.optional("unit", read_text)?,
            producer: item.text("producer")?.to_string(),
            resource_kind: item.text("resource_kind")?.to_string(),
            resource_id: item.text("resource_id")?.to_string(),
            observed_at: item.integer("observed_at")?,
            max_age_seconds: item.integer("max_age_seconds")?,
            profile: item.parsed("profile", ProfileDigest::parse)?,
        }),
        _ => return Err(RecordError::Unreadable),
    };
    Ok(RecordedItem {
        field: item.text("field")?.to_string(),
        state,
    })
}

fn read_scalar(json: &ExactJson) -> Read<Scalar> {
    let typed = Members::of(json)?;
    let value = typed.get("value")?;
    Ok(match typed.text("type")? {
        "str" => Scalar::Str(read_text(value)?),
        "timestamp" => Scalar::Timestamp(read_integer(value)?),
        "decimal" => Scalar::Decimal(typed.parsed("value", Decimal::parse)?),
        "int" => Scalar::Int(read_integer(value)?),
        "bool" => match value {
            ExactJson::Bool(value) => Scalar::Bool(*value),
            ExactJson::Null
            | ExactJson::Number(_)
            | ExactJson::Str(_)
            | ExactJson::Array(_)
            | ExactJson::Object(_) => return Err(RecordError::Unreadable),
        },
        _ => return Err(RecordError::Unreadable),
    })
}

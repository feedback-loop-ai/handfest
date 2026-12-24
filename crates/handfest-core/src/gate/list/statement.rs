//! The canonical statement of one list call and the two blinding values derived from it.
//!
//! A receipt has no member for rows. Its evidence digest covers the 32-byte blinding value, and for
//! a list call that value is an authentication code of this statement under the call secret. So the
//! digest binds the query, or the query with every row judged and returned, and says nothing about
//! them to anyone without the secret. The secret itself enters no evidence.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::profile::{ProfileDefinition, ProfileFacts};
use crate::receipt::codec::{write_str, write_u64};
use crate::receipt::evidence::encode_supplied;
use crate::receipt::EvidenceBlinding;

use super::cursor::Position;
use super::mac::hmac_sha256;
use super::page::{Judged, Selection};
use super::row::{RowCause, Verdict};
use super::{ListClear, ListQuestion};

const DOMAIN: &str = "HANDFEST-LIST-STATEMENT-v1";
const STAGE_QUERY: u8 = 1;
const STAGE_FULL: u8 = 2;

const TAG_ABSENT: u8 = 0;
const TAG_PRESENT: u8 = 1;

/// Writes an absent or a present text, so that no text stands for an absent one.
pub(super) fn write_optional(out: &mut Vec<u8>, text: Option<&str>) {
    match text {
        None => out.push(TAG_ABSENT),
        Some(text) => {
            out.push(TAG_PRESENT);
            write_str(out, text);
        }
    }
}

pub(super) fn write_strings(out: &mut Vec<u8>, texts: &[String]) {
    write_u64(out, texts.len() as u64);
    for text in texts {
        write_str(out, text);
    }
}

fn write_position(out: &mut Vec<u8>, position: Option<&Position>) {
    write_optional(out, position.map(|at| at.order.as_str()));
    write_optional(out, position.map(|at| at.row_id.as_str()));
}

/// The value that binds the query alone: what a refusal before the collection is opened commits to.
pub(super) fn query_value(question: &ListQuestion<'_>) -> EvidenceBlinding {
    derive(question, &query(question, STAGE_QUERY))
}

/// The value that binds the query, every candidate as it was judged and the page as it is returned.
pub(super) fn full_value(
    question: &ListQuestion<'_>,
    clear: &ListClear<'_>,
    judged: &[Judged<'_>],
    selection: &Selection<'_>,
) -> EvidenceBlinding {
    derive(question, &full(question, clear, judged, selection))
}

fn derive(question: &ListQuestion<'_>, statement: &[u8]) -> EvidenceBlinding {
    EvidenceBlinding::new(hmac_sha256(question.secret.expose(), statement))
}

fn query(question: &ListQuestion<'_>, stage: u8) -> Vec<u8> {
    let (terms, scope) = (question.description.terms(), question.scope);
    let mut out = Vec::new();
    write_str(&mut out, DOMAIN);
    out.push(stage);
    write_str(&mut out, &terms.collection_kind);
    write_str(&mut out, question.collection_id);
    write_str(&mut out, &terms.list_action);
    write_optional(&mut out, scope.term.as_deref());
    write_strings(&mut out, &scope.fields);
    write_str(&mut out, &terms.order_field);
    write_u64(&mut out, u64::from(scope.limit));
    write_optional(&mut out, scope.cursor.as_deref());
    out
}

fn full(
    question: &ListQuestion<'_>,
    clear: &ListClear<'_>,
    judged: &[Judged<'_>],
    selection: &Selection<'_>,
) -> Vec<u8> {
    let terms = question.description.terms();
    let mut out = query(question, STAGE_FULL);
    write_str(&mut out, &terms.row_kind);
    write_u64(&mut out, clear.reads().len() as u64);
    for field in clear.reads() {
        write_str(&mut out, &field.action);
    }
    write_optional(&mut out, terms.count_field.as_deref());
    write_position(&mut out, clear.start.as_ref());
    write_u64(&mut out, judged.len() as u64);
    for Judged { candidate, verdict } in judged {
        write_str(&mut out, &candidate.row_id);
        write_sets(&mut out, &candidate.facts, clear.resolved().definition());
        match verdict {
            Verdict::Visible { values, .. } => {
                out.push(TAG_VISIBLE);
                write_str(&mut out, &values.order);
                out.push(u8::from(values.matched));
            }
            Verdict::LeftOut(cause) => out.push(tag(cause)),
        }
    }
    write_u64(&mut out, selection.rows.len() as u64);
    for row in &selection.rows {
        write_str(&mut out, &row.id);
        write_u64(&mut out, row.fields.len() as u64);
        for (name, value) in &row.fields {
            write_str(&mut out, name);
            write_str(&mut out, value);
        }
    }
    write_position(&mut out, selection.next.as_ref());
    out
}

/// Every set as the source answered it, under the action it was asked for, in ascending order.
fn write_sets(
    out: &mut Vec<u8>,
    sets: &BTreeMap<String, ProfileFacts>,
    definition: &ProfileDefinition,
) {
    write_u64(out, sets.len() as u64);
    for (action, facts) in sets {
        write_str(out, action);
        let mut items: Vec<_> = facts
            .iter()
            .map(|(field, item)| {
                let declared = definition.facts().get(field);
                let limit = declared.and_then(|fact| fact.max_age_seconds);
                (field, encode_supplied(item, limit))
            })
            .collect();
        // Supply order within a field decides nothing, so it leaves no trace.
        items.sort_unstable();
        write_u64(out, items.len() as u64);
        for (field, item) in items {
            write_str(out, field);
            write_u64(out, item.len() as u64);
            out.extend_from_slice(&item);
        }
    }
}

const TAG_VISIBLE: u8 = 0;

/// The variant of a cause. Its members follow from the bound sets and the chain.
const fn tag(cause: &RowCause) -> u8 {
    match cause {
        RowCause::InvalidId => 1,
        RowCause::OutsideGrant => 2,
        RowCause::Policy => 3,
        RowCause::MissingSet { .. } => 4,
        RowCause::Fact { .. } => 5,
        RowCause::CountNotOne { .. } => 6,
        RowCause::Condition { .. } => 7,
        RowCause::NegativeSum { .. } => 8,
        RowCause::SumDisagrees { .. } => 9,
        RowCause::Unreadable => 10,
        RowCause::ValueTooLong => 11,
        RowCause::OrderTooLong => 12,
        RowCause::VisibleOnlyLater => 13,
        RowCause::DuplicateId => 14,
    }
}

#[cfg(test)]
mod tests {
    use super::super::cursor::bound;
    use super::super::page::{drop_duplicates, select, ListRow};
    use super::super::row::{judge_candidate, Candidate, Preparation, RowValues};
    use super::super::{
        authorize_list, CursorKey, ListDescription, ListField, ListRuling, ListScope, ListTerms,
        ResourceState,
    };
    use super::*;
    use crate::ast::{KeyId, Scalar};
    use crate::cnl::parse_mandate;
    use crate::gate::{
        QuotaSnapshot, RevocationSnapshot, VerifiedAnchorProof, VerifiedMandate, CONTEXT_TIME,
    };
    use crate::profile::{
        resolve_profiled_chain, ProfileDigest, ProfileObservation, ProfileRef, ProfileRegistry,
        Supplied,
    };
    use crate::receipt::codec::write_key;
    use crate::receipt::evidence::{EvidenceRecorder, RevocationRole, RevocationSubject};
    use crate::receipt::EvidenceState;
    use crate::trust::TrustPolicy;
    use crate::{ActorKind, AssuranceLevel};
    use alloc::format;
    use alloc::string::ToString;

    const DEFINITION: &str = r#"{"schema": "handfest.domain-profile/v1", "id": "box.v1",
      "actions": {
        "mail.code.read": {"meaning": "Read", "resource_kinds": ["message", "note"]},
        "mail.date.read": {"meaning": "Read", "resource_kinds": ["message", "note"]},
        "mail.list": {"meaning": "List", "resource_kinds": ["folder", "shelf"]},
        "mail.search": {"meaning": "List", "resource_kinds": ["folder", "shelf"]}},
      "resources": {
        "folder": {"meaning": "Folder", "id_scope": "box/*"},
        "message": {"meaning": "Message", "id_scope": "box/*"},
        "note": {"meaning": "Note", "id_scope": "box/*"},
        "shelf": {"meaning": "Shelf", "id_scope": "box/*"}},
      "facts": {
        "context.time": {"meaning": "Gate time", "type": "timestamp", "unit": null, "producers": ["handfest.clock"]},
        "message.count": {"meaning": "One", "type": "decimal", "unit": "rows", "producers": ["store"]},
        "message.label": {"meaning": "Label", "type": "str", "unit": null, "producers": ["store"], "max_age_seconds": 300}}}"#;
    const NOW: i64 = 5_000;

    /// What the server and the caller give. Nothing else enters a statement but what judging makes
    /// of it.
    struct Inputs {
        definition: String,
        /// The conditions of the grant, or nothing.
        conditions: &'static str,
        terms: ListTerms,
        folder: String,
        scope: ListScope,
        rows: Vec<Candidate>,
    }

    /// What judging made of the inputs, each part open to a change of its own.
    struct Made<'a, 'q> {
        clear: ListClear<'q>,
        judged: Vec<Judged<'a>>,
        rows: Vec<ListRow>,
        next: Option<Position>,
    }

    fn field(name: &str, action: &str) -> ListField {
        ListField {
            name: name.into(),
            action: action.into(),
            searchable: true,
        }
    }

    fn label(row: &str, pin: ProfileDigest) -> ProfileObservation {
        ProfileObservation {
            value: Scalar::Str("signin".into()),
            unit: None,
            producer: "store".into(),
            resource_kind: "message".into(),
            resource_id: row.into(),
            observed_at: NOW,
            max_age_seconds: 600,
            profile: pin,
        }
    }

    fn row(id: &str, date: &str) -> Candidate {
        let pin = ProfileDigest::sha256(DEFINITION.as_bytes());
        let mut facts = ProfileFacts::new();
        let first = facts.insert_verified("message.label", label(id, pin));
        first.unwrap();
        facts.insert_unknown("message.count").unwrap();
        let fields = [("code", format!("code {id}")), ("date", date.into())];
        let actions = ["mail.code.read", "mail.date.read"];
        Candidate {
            row_id: id.into(),
            facts: actions.map(|name| (name.into(), facts.clone())).into(),
            prepared: Preparation::Read(RowValues {
                fields: fields.map(|(name, value)| (name.into(), value)).into(),
                order: date.into(),
                matched: true,
            }),
        }
    }

    fn inputs() -> Inputs {
        Inputs {
            definition: DEFINITION.into(),
            conditions: "",
            terms: ListTerms {
                list_action: "mail.search".into(),
                collection_kind: "folder".into(),
                row_kind: "message".into(),
                fields: [
                    field("code", "mail.code.read"),
                    field("date", "mail.date.read"),
                ]
                .into(),
                order_field: "date".into(),
                count_field: Some("message.count".into()),
            },
            folder: "box/in".into(),
            scope: ListScope {
                term: None,
                fields: ["code".to_string(), "date".to_string()].into(),
                limit: 2,
                cursor: None,
            },
            rows: [row("box/a", "1"), row("box/b", "2"), row("box/c", "3")].into(),
        }
    }

    fn key(digit: &str) -> KeyId {
        KeyId::new("ed25519", digit.repeat(64)).unwrap()
    }

    /// Runs `check` on the call of `inputs` and on what judging makes of it.
    fn judged<T>(inputs: &Inputs, check: impl FnOnce(&ListQuestion<'_>, Made<'_, '_>) -> T) -> T {
        let body = inputs.definition.as_bytes();
        let pin = ProfileRef::new("box.v1", ProfileDigest::sha256(body)).unwrap();
        let registry = ProfileRegistry::build(&[(pin.clone(), body)]).unwrap();
        let (owner, agent) = (key("1"), key("2"));
        let grant = format!("HANDFEST v1\nPROFILE {pin}\nFROM org \"A\" (key: {owner})\nTO org \"B\" (key: {agent})\nDELEGATION max 1 hops\nALLOW mail.*\nON folder \"box/*\", message \"box/*\", note \"box/*\", shelf \"box/*\"\n{}", inputs.conditions);
        let proof = VerifiedAnchorProof {
            anchor_id: "local-ed25519".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: owner.clone(),
            actor_kind: ActorKind::Org,
            valid_from: 0,
            valid_until: 9_000,
        };
        let chain = [VerifiedMandate::legacy(
            parse_mandate(&grant).unwrap(),
            proof,
        )];
        let rule = |kind: &str| {
            format!(
                r#"{{"resource_kind": "{kind}", "resource_pattern": "box/*", "actions": ["mail.*"], "owners": ["{owner}"], "require": []}}"#
            )
        };
        let rules = ["folder", "message", "note", "shelf"].map(rule).join(",");
        let policy = format!(
            r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [{rules}]}}"#
        );
        let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
        let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
        let description = ListDescription::new(inputs.terms.clone(), resolved.definition());
        let question = ListQuestion {
            chain: &chain,
            registry: &registry,
            policy: &policy.bind(None).unwrap(),
            caller_tenant: None,
            actor_key: &agent,
            description: &description.unwrap(),
            collection_id: &inputs.folder,
            scope: &inputs.scope,
            secret: EvidenceBlinding::new([3; 32]),
            cursor_key: &CursorKey::new([4; 32]),
        };
        let reads = super::super::check_request(&question).unwrap();
        let clear = ListClear::new(&question, resolved, reads, None);
        let judge = |candidate| Judged {
            candidate,
            verdict: match judge_candidate(&clear, &question, candidate, NOW) {
                Ok((values, sums)) => Verdict::Visible { values, sums },
                Err(cause) => Verdict::LeftOut(cause),
            },
        };
        let mut judged: Vec<_> = inputs.rows.iter().map(judge).collect();
        drop_duplicates(&mut judged);
        let (rows, next) = {
            let selection = select(&clear, &question, &judged);
            (selection.rows, selection.next)
        };
        let made = Made {
            clear,
            judged,
            rows,
            next,
        };
        check(&question, made)
    }

    /// The query statement and the full one of `inputs`, after `change` altered what was made.
    fn statements(inputs: &Inputs, change: impl FnOnce(&mut Made<'_, '_>)) -> [Vec<u8>; 2] {
        judged(inputs, |question, mut made| {
            change(&mut made);
            let mut selection = select(&made.clear, question, &made.judged);
            (selection.rows, selection.next) = (made.rows, made.next);
            let whole = full(question, &made.clear, &made.judged, &selection);
            [query(question, STAGE_QUERY), whole]
        })
    }

    fn changed(change: impl FnOnce(&mut Inputs)) -> [Vec<u8>; 2] {
        let mut inputs = inputs();
        change(&mut inputs);
        statements(&inputs, |_| ())
    }

    /// Requires every statement to differ from every other.
    fn distinct(statements: impl IntoIterator<Item = (&'static str, Vec<u8>)>) {
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for (name, statement) in statements {
            assert!(!seen.contains(&statement), "{name}");
            seen.push(statement);
        }
    }

    /// The encoding written out by hand: a length before each text and list, a tag before each
    /// optional text.
    #[derive(Default)]
    struct Expected(Vec<u8>);

    impl Expected {
        fn number(mut self, number: u64) -> Self {
            self.0.extend_from_slice(&number.to_be_bytes());
            self
        }

        fn byte(mut self, byte: u8) -> Self {
            self.0.push(byte);
            self
        }

        fn bytes(self, bytes: &[u8]) -> Self {
            let mut out = self.number(bytes.len() as u64);
            out.0.extend_from_slice(bytes);
            out
        }

        fn texts(self, texts: &[&str]) -> Self {
            let texts = texts.iter();
            texts.fold(self, |out, text| out.bytes(text.as_bytes()))
        }

        fn some(self, texts: &[&str]) -> Self {
            let texts = texts.iter();
            texts.fold(self, |out, text| out.byte(1).bytes(text.as_bytes()))
        }
    }

    fn expected_query(stage: u8) -> Expected {
        let out = Expected::default().texts(&["HANDFEST-LIST-STATEMENT-v1"]);
        let out = out.byte(stage).texts(&["folder", "box/in", "mail.search"]);
        let out = out.byte(0).number(2).texts(&["code", "date", "date"]);
        out.number(2).byte(0)
    }

    #[test]
    fn both_statements_hold_each_member_once_in_the_stated_order() {
        let mut out = expected_query(2).texts(&["message"]).number(2);
        out = out.texts(&["mail.code.read", "mail.date.read"]);
        // The row-count field, no starting position, three candidates.
        out = out.some(&["message.count"]).byte(0).byte(0).number(3);
        let pin = ProfileDigest::sha256(DEFINITION.as_bytes());
        for (id, date) in [("box/a", "1"), ("box/b", "2"), ("box/c", "3")] {
            out = out.texts(&[id]).number(2);
            for action in ["mail.code.read", "mail.date.read"] {
                let seen = Supplied::Observed(label(id, pin));
                out = out.texts(&[action]).number(2).texts(&["message.count"]);
                out = out.bytes(&encode_supplied(&Supplied::Unknown, None));
                out = out.texts(&["message.label"]);
                out = out.bytes(&encode_supplied(&seen, Some(300)));
            }
            out = out.byte(0).texts(&[date]).byte(1);
        }
        out = out.number(2);
        for (id, date) in [("box/a", "1"), ("box/b", "2")] {
            let code = format!("code {id}");
            out = out.texts(&[id]).number(2);
            out = out.texts(&["code", &code, "date", date]);
        }
        out = out.some(&["2", "box/b"]);
        assert_eq!(changed(|_| ()), [expected_query(1).0, out.0]);
    }

    #[test]
    fn a_cursor_is_bound_to_the_caller_the_grants_the_query_and_its_position() {
        judged(&inputs(), |question, made| {
            let position = made.next.unwrap();
            let ids = made.clear.resolved().chain_ids();
            let mut out = Expected::default().texts(&["HANDFEST-LIST-CURSOR-v1"]);
            write_key(&mut out.0, question.actor_key);
            out = out.byte(0).number(1);
            out.0.extend_from_slice(ids[0].as_bytes());
            out = out.texts(&["mail.search", "folder", "box/in"]).byte(0);
            out = out.number(2).texts(&["code", "date", "date"]);
            out = out.texts(&["2", "box/b"]);
            assert_eq!(bound(question, ids, &position), out.0);
        });
    }

    #[test]
    fn each_member_of_the_query_changes_both_statements() {
        type Change = (&'static str, fn(&mut Inputs));
        let changes: [Change; 12] = [
            ("nothing", |_| ()),
            ("collection kind", |to| {
                to.terms.collection_kind = "shelf".into()
            }),
            ("collection", |to| to.folder = "box/on".into()),
            ("list action", |to| {
                to.terms.list_action = "mail.list".into()
            }),
            ("empty term", |to| to.scope.term = Some(String::new())),
            ("term", |to| to.scope.term = Some("code".into())),
            ("fields", |to| drop(to.scope.fields.pop())),
            ("field order", |to| to.scope.fields.reverse()),
            ("order field", |to| to.terms.order_field = "code".into()),
            ("limit", |to| to.scope.limit = 3),
            ("empty cursor", |to| to.scope.cursor = Some(String::new())),
            ("cursor", |to| to.scope.cursor = Some("00".into())),
        ];
        for stage in [0, 1] {
            distinct(changes.map(|(name, change)| (name, changed(change)[stage].clone())));
        }
    }

    #[test]
    fn each_input_of_the_full_statement_changes_it_alone() {
        type Change = (&'static str, fn(&mut Inputs));
        fn set(to: &mut Inputs) -> &mut ProfileFacts {
            to.rows[0].facts.get_mut("mail.code.read").unwrap()
        }
        fn values(to: &mut Inputs) -> &mut RowValues {
            match &mut to.rows[2].prepared {
                Preparation::Read(values) => values,
                _ => panic!("not read"),
            }
        }
        let changes: [Change; 12] = [
            ("nothing", |_| ()),
            ("row kind", |to| to.terms.row_kind = "note".into()),
            ("count field", |to| to.terms.count_field = None),
            ("one candidate less", |to| drop(to.rows.pop())),
            ("candidate order", |to| to.rows.swap(0, 1)),
            ("candidate id", |to| to.rows[2].row_id = "box/d".into()),
            ("a further item", |to| {
                set(to).insert_unknown("m.x").unwrap()
            }),
            ("a set less", |to| {
                drop(to.rows[0].facts.remove("mail.date.read"))
            }),
            ("the action of a set", |to| {
                let facts = to.rows[0].facts.remove("mail.date.read").unwrap();
                to.rows[0].facts.insert("mail.list".into(), facts);
            }),
            ("order value", |to| values(to).order = "4".into()),
            ("match", |to| values(to).matched = false),
            ("age limit of the definition", |to| {
                to.definition = to.definition.replace("300", "301");
            }),
        ];
        let query = changed(|_| ())[0].clone();
        for (name, change) in changes {
            assert_eq!(changed(change)[0], query, "{name}");
        }
        distinct(changes.map(|(name, change)| (name, changed(change)[1].clone())));
    }

    #[test]
    fn each_outcome_and_each_part_of_the_page_changes_the_full_statement_alone() {
        type Change = (&'static str, fn(&mut Made<'_, '_>));
        fn outcome(made: &mut Made<'_, '_>, cause: RowCause) {
            made.judged[0].verdict = Verdict::LeftOut(cause);
        }
        fn at(order: &str, row_id: &str) -> Option<Position> {
            let (order, row_id) = (order.into(), row_id.into());
            Some(Position { order, row_id })
        }
        let changes: [Change; 14] = [
            ("nothing", |_| ()),
            ("actions of the fields", |made| made.clear.reads.swap(0, 1)),
            ("start", |made| made.clear.start = at("0", "box/b")),
            ("start order", |made| made.clear.start = at("1", "box/b")),
            ("start id", |made| made.clear.start = at("0", "box/c")),
            ("next", |made| made.next = None),
            ("next order", |made| made.next = at("1", "box/b")),
            ("next id", |made| made.next = at("2", "box/c")),
            ("one row less", |made| drop(made.rows.pop())),
            ("row order", |made| made.rows.swap(0, 1)),
            ("row id", |made| made.rows[0].id = "box/x".into()),
            ("one field less", |made| drop(made.rows[0].fields.pop())),
            ("field name", |made| {
                made.rows[0].fields[0].0 = "body".into()
            }),
            ("field value", |made| {
                made.rows[0].fields[0].1 = "other".into()
            }),
        ];
        let whole = |change: fn(&mut Made<'_, '_>)| {
            let [_, full] = statements(&inputs(), change);
            full
        };
        distinct(changes.map(|(name, change)| (name, whole(change))));

        let action = || String::from("mail.code.read");
        let refusal = crate::profile::ProfileRefusal {
            code: crate::profile::ProfileRefusalCode::FactStale,
            hop: None,
            field: None,
        };
        let causes = [
            RowCause::InvalidId,
            RowCause::OutsideGrant,
            RowCause::Policy,
            RowCause::MissingSet { action: action() },
            RowCause::Fact {
                action: action(),
                refusal,
            },
            RowCause::CountNotOne { action: action() },
            RowCause::Condition { action: action() },
            RowCause::NegativeSum { action: action() },
            RowCause::SumDisagrees {
                field: action(),
                first: action(),
                other: action(),
            },
            RowCause::Unreadable,
            RowCause::ValueTooLong,
            RowCause::OrderTooLong,
            RowCause::VisibleOnlyLater,
            RowCause::DuplicateId,
        ];
        let causes = causes.into_iter().map(|cause| {
            let [_, full] = statements(&inputs(), |made| outcome(made, cause));
            ("a cause", full)
        });
        distinct(causes.chain([("visible", whole(|_| ()))]));
    }

    #[test]
    fn supply_order_within_a_set_leaves_no_trace() {
        let with = |values: [&str; 2]| {
            changed(|to| {
                let facts = to.rows[0].facts.get_mut("mail.code.read").unwrap();
                for value in values {
                    let mut seen = label("box/a", ProfileDigest::sha256(b"x"));
                    seen.value = Scalar::Str(value.into());
                    let _ = facts.insert_verified("message.label", seen);
                }
            })
        };
        assert_eq!(with(["one", "two"]), with(["two", "one"]));
        assert_ne!(with(["one", "two"]), with(["one", "one"]));
    }

    /// Every entry of the evidence is written out here, so that none can be left out unnoticed.
    #[test]
    fn the_evidence_of_a_permit_holds_the_clock_of_each_signed_condition_on_the_time() {
        let mut inputs = inputs();
        inputs.conditions = "WHERE context.time >= 1970-01-01T01:00:00Z\n  AND context.time < 1970-01-01T02:00:00Z\n";
        judged(&inputs, |question, made| {
            let state = ResourceState {
                usage: &QuotaSnapshot::new(),
                revocations: &RevocationSnapshot::new(),
                prev_receipt_hash: None,
                now: NOW,
            };
            let ruling = authorize_list(question, &inputs.rows, &state).unwrap();
            let ListRuling::Permit { receipt, .. } = ruling else {
                panic!("{ruling:?}")
            };
            let id = made.clear.resolved().chain_ids()[0];
            let (owner, agent) = (key("1"), key("2"));
            let mut expected = EvidenceRecorder::new();
            expected.observe_chain_presence(true);
            expected.observe_mandate_id(0, id);
            expected.observe_clock(NOW);
            expected.observe_proof_signer(0, &owner);
            expected.observe_proof_actor_kind(0, ActorKind::Org);
            expected.observe_proof_valid_from(0, 0);
            expected.observe_proof_valid_until(0, 9_000);
            expected.observe_proof_anchor_id(0, "local-ed25519");
            expected.observe_request_actor(&agent);
            for (role, subject) in [
                (RevocationRole::Mandate, RevocationSubject::Mandate(id)),
                (RevocationRole::IssuerKey, RevocationSubject::Key(&owner)),
                (RevocationRole::GranteeKey, RevocationSubject::Key(&agent)),
            ] {
                expected.observe_revocation_match(0, role, subject, false);
            }
            expected.observe_request_action("mail.search");
            expected.observe_request_resource_kind("folder");
            expected.observe_request_resource_id("box/in");
            expected.observe_profile(ProfileDigest::sha256(DEFINITION.as_bytes()));
            let selection = select(&made.clear, question, &made.judged);
            let bound = full_value(question, &made.clear, &made.judged, &selection);
            expected.observe_blinding(bound);
            expected.observe_predicate_clock(0, 0, CONTEXT_TIME, NOW);
            expected.observe_predicate_clock(0, 1, CONTEXT_TIME, NOW);
            assert_eq!(
                receipt.evidence(),
                EvidenceState::Evaluated(expected.seal())
            );
        });
    }
}

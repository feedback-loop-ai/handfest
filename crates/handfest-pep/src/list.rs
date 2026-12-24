//! The gate of a server that lists or searches its own rows under a profiled grant (HF-204).
//!
//! [`ListGate`] asks the server's [`ListView`] for the rows of one collection, for the facts of each
//! and for the values of those that the caller may see. It matches, orders and pages only those,
//! records and charges one decision for the page, and returns the page once that is committed.

use std::collections::BTreeMap;
use std::fmt;

use handfest_core::gate::{
    admit_row, judge_row, ActionRequest, Candidate, CursorKey, ListClear, ListDescription,
    ListDescriptionError, ListQuestion, ListRuling, ListScope, ListSourceFault, ListTerms,
    Preparation, QuotaSnapshot, RefusedList, RevocationSnapshot, RowValues, VerifiedMandate,
    MAX_LIST_CANDIDATES, MAX_LIST_ORDER_BYTES, MAX_LIST_ROW_BYTES,
};
use handfest_core::profile::{ProfileFacts, ProfileRef, ProfileRegistry, ProfileRegistryError};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::TrustBinding;
use handfest_ledger::{
    LedgerError, ListCall, ListLedger, ListScreening, Recorded, ResourceLedger, UnverifiedCall,
};

use crate::clock::Clock;
use crate::facts::{observe_required, FactProvider, FactQuery, FactsUnavailable};
use crate::resource::{Caller, ViewUnavailable};

mod record;

pub use record::{ListOutcome, ListRecord};

/// What a caller asks for: which fields of the rows of one collection. Every member is untrusted. It
/// has none for a caller, a tenant or a fact, as [`Operation`](crate::Operation) has none.
///
/// Its debug form shows nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct ListRequest {
    pub collection_id: String,
    /// What to search for, or none for a list. It is matched only against those asked fields that the
    /// description calls searchable, on rows that the caller may see.
    pub term: Option<String>,
    /// The fields to return, by the names of the description: 1 to 16, each once.
    pub fields: Vec<String>,
    /// The most rows on the page: 1 to 100.
    pub limit: u32,
    /// The cursor of the page before, or none for the first.
    pub cursor: Option<String>,
}

impl ListRequest {
    fn scope(&self) -> ListScope {
        ListScope {
            term: self.term.clone(),
            fields: self.fields.clone(),
            limit: self.limit,
            cursor: self.cursor.clone(),
        }
    }
}

impl fmt::Debug for ListRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListRequest { .. }")
    }
}

/// One call of the gate.
#[derive(Clone, Copy)]
pub struct ListGateCall<'a> {
    /// The grants whose envelopes were verified, as in [`GateCall::chain`](crate::GateCall::chain).
    pub chain: &'a [VerifiedMandate],
    pub caller: &'a Caller,
    pub request: &'a ListRequest,
    /// The secret of this call: fresh, unpredictable, and kept with the call record. It never enters
    /// the evidence. The value that does is derived from it.
    pub blinding: EvidenceBlinding,
}

/// The server's rows of one collection, for one call.
///
/// Hand over the rows of that collection and no other, chosen without regard to the term or the
/// cursor. Read all of them, their facts and their fields from one consistent state, which is
/// immutable or held still until the call returns. Let no row's facts, fields or order value depend on
/// another row. There is no place here at which the server cuts, counts or pages: the gate does.
pub trait ListView {
    /// What the server needs to answer for one row. Every row is dropped after the decision was
    /// recorded, and before the view.
    type Row;

    /// Every row of the collection with its ID, at most 1,000. More refuse the call. If they cannot
    /// be produced, the call is refused as if the collection could not be opened.
    fn candidates(&mut self) -> Result<Vec<(String, Self::Row)>, ViewUnavailable>;

    /// Answers one question about one row, as [`FactProvider::observe`] does for one request.
    ///
    /// `query` names the caller, **one** action and the row. The answer is for that action and that
    /// caller alone, also where the action is the list action, for which the definition need not
    /// declare the row's kind. The gate files each answer under the action it asked for and never
    /// lets it serve another. An observation names no action, so nothing checks that the answer was
    /// made for the one that was asked.
    ///
    /// It is asked once for each judged action of each row that the grants, the definition and the
    /// policy admit, also after an answer that hides the row: at most 18 times for a row and 18,000
    /// for a call. **A question is no access and no use of the row.** Change nothing, record no
    /// access, and let no answer depend on how many questions came before: otherwise rows that the
    /// caller may not see could use up the answers that others need.
    ///
    /// A value that a signed limit sums must be the same for every judged action, or the row is left
    /// out. If this fails, every needed fact of this one question is unknown and the row is left out.
    fn facts(
        &mut self,
        row: &Self::Row,
        query: &FactQuery<'_>,
    ) -> Result<ProfileFacts, FactsUnavailable>;

    /// Reads one described field of a row that the caller may see. `None` leaves the row out.
    fn field(&mut self, row: &Self::Row, name: &str) -> Option<String>;

    /// Makes a text whose byte order is the order of the list from the value of the order field, for
    /// example a reversed date. It is at most 256 bytes long, or the row is left out.
    fn order_value(&mut self, value: &str) -> String;

    /// Whether a row matches `term`. `values` has the asked searchable fields of that row, as names
    /// and values in the order asked. It has neither the row's ID nor a field that was not asked for.
    fn matches(&mut self, term: &str, values: &[(&str, &str)]) -> bool;
}

/// Why a gate could not be built from its configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListGateError {
    Definition(ProfileRegistryError),
    /// The definition does not support what the description says of the server.
    Description(ListDescriptionError),
}

impl fmt::Display for ListGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Definition(error) => write!(f, "domain definition: {error}"),
            Self::Description(error) => write!(f, "list description: {error}"),
        }
    }
}

impl std::error::Error for ListGateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Definition(error) => Some(error),
            Self::Description(error) => Some(error),
        }
    }
}

/// Lists and searches the rows of one server under one domain definition and one trust policy, on one
/// ledger.
///
/// Every gate has a policy and a pinned definition. There is no mode without either. Decide every
/// list through it: a list that is decided with a [`ResourceGate`](crate::ResourceGate) filters no
/// row.
///
/// The ledger calls the clock and its own revocation authenticator inside its transaction, while the
/// server's view is open. [`ListLedger`] states what both owe: they finish within a bounded time and
/// never wait for that view or for the ledger.
pub struct ListGate<L, C> {
    policy: TrustBinding,
    registry: ProfileRegistry,
    description: ListDescription,
    revocations: RevocationSnapshot,
    ledger: L,
    clock: C,
    cursor_key: CursorKey,
}

impl<L: ListLedger + ResourceLedger, C: Clock> ListGate<L, C> {
    /// `definition` is the exact document that `reference` names, and `description` says which list
    /// action, kinds and fields the server has and which action each field is read under. Both come
    /// from the server's own configuration.
    pub fn new(
        policy: TrustBinding,
        reference: &ProfileRef,
        definition: &[u8],
        description: ListTerms,
        ledger: L,
        clock: C,
        cursor_key: CursorKey,
    ) -> Result<Self, ListGateError> {
        let registry = ProfileRegistry::build(&[(reference.clone(), definition)])
            .map_err(ListGateError::Definition)?;
        let resolved = registry
            .resolve(reference)
            .expect("a registry resolves the reference it was built with");
        let description =
            ListDescription::new(description, resolved).map_err(ListGateError::Description)?;
        Ok(Self {
            policy,
            registry,
            description,
            revocations: RevocationSnapshot::new(),
            ledger,
            clock,
            cursor_key,
        })
    }

    /// Sets the verified revocations that the server knows itself. They apply beside the stored
    /// ones. A second call replaces the set of the first, so pass all of them at once.
    #[must_use]
    pub fn with_revocations(mut self, revocations: RevocationSnapshot) -> Self {
        self.revocations = revocations;
        self
    }

    /// Records the refusal of a list whose envelopes did not verify, so that there is no chain. It
    /// names no mandate and reads no stored revocation.
    pub fn refuse_unverified(
        &mut self,
        caller: &Caller,
        collection_id: &str,
    ) -> Result<ListOutcome, LedgerError> {
        let terms = self.description.terms();
        let request = ActionRequest {
            actor_key: caller.actor_key.clone(),
            action: terms.list_action.clone(),
            resource_kind: terms.collection_kind.clone(),
            resource_id: collection_id.into(),
        };
        let refused = self.ledger.record_resource_unverified(UnverifiedCall {
            policy: &self.policy,
            caller_tenant: caller.tenant.as_ref(),
            request: &request,
            clock: &|| self.clock.now_unix(),
        })?;
        let unread = Recorded {
            outcome: refused.into(),
            usage: QuotaSnapshot::new(),
            revocations: RevocationSnapshot::new(),
        };
        Ok(refused_early(unread, None))
    }

    /// Decides one page.
    ///
    /// 1. All that needs no row is judged first: tenant, grants, clock, proofs, actor, revocations,
    ///    request, the signed `ALLOW` and `ON` terms, trust policy, signed conditions on the time,
    ///    cursor. A refusal is recorded, and `open` does not run.
    /// 2. `open` gets the collection's ID and gives a view of its rows.
    /// 3. For each row the grants, the definition and the policy are judged for the action of every
    ///    field that the call reads. Only then is the view asked for facts, once for each action.
    /// 4. The values of a row are read only if every answer holds. Match and order see nothing else.
    /// 5. The ledger judges the call and every row again, from the start and at a new clock reading,
    ///    takes the page, records the result and charges a permit, in one transaction. A page over a
    ///    signed limit is refused and not cut.
    ///
    /// A page holds only rows of which the caller may read every returned field and the order field.
    /// A row that cannot be read, or whose facts fail, is left out and refuses nothing.
    ///
    /// Each page is a full call of its own with its own receipt and charge, and the gate keeps nothing
    /// between two of them. A row that is added before the position of a cursor is not on the pages
    /// after it, and a row whose order value changes between two pages can be missed or returned
    /// twice.
    ///
    /// The gate holds no ledger lock while `open` or the view runs. The view is dropped when the call
    /// ends, also when the server's code panics.
    ///
    /// # Errors
    ///
    /// An error means that no page was given. It does not say that nothing was recorded: a commit can
    /// persist and still report a failure.
    pub fn list<V: ListView>(
        &mut self,
        call: ListGateCall<'_>,
        open: impl FnOnce(&str) -> Result<V, ViewUnavailable>,
    ) -> Result<ListOutcome, LedgerError> {
        let scope = call.request.scope();
        let list_call = ListCall {
            question: ListQuestion {
                chain: call.chain,
                registry: &self.registry,
                policy: &self.policy,
                caller_tenant: call.caller.tenant.as_ref(),
                actor_key: &call.caller.actor_key,
                description: &self.description,
                collection_id: &call.request.collection_id,
                scope: &scope,
                secret: call.blinding,
                cursor_key: &self.cursor_key,
            },
            extra_revocations: &self.revocations,
            clock: &|| self.clock.now_unix(),
        };
        let clear = match self.ledger.screen_list(list_call)? {
            ListScreening::Clear(clear) => clear,
            ListScreening::Refused(recorded) => return Ok(refused_early(recorded, None)),
        };
        let mut refuse = |fault| {
            let recorded = self.ledger.record_list_fault(list_call, fault)?;
            Ok(refused_early(recorded, Some(fault)))
        };
        // The view and every row are held until this call returns, so that what a server keeps still
        // with either stays still through the commit.
        let Ok(mut view) = open(&call.request.collection_id) else {
            return refuse(ListSourceFault::Unavailable);
        };
        let Ok(rows) = view.candidates() else {
            return refuse(ListSourceFault::Unavailable);
        };
        if rows.len() > MAX_LIST_CANDIDATES {
            return refuse(ListSourceFault::TooManyCandidates);
        }
        let mut candidates = Vec::with_capacity(rows.len());
        for (row_id, row) in &rows {
            let question = &list_call.question;
            candidates.push(prepare(
                &clear,
                question,
                &self.clock,
                &mut view,
                (row_id.clone(), row),
            ));
        }
        let recorded = self.ledger.record_list_decision(list_call, &candidates)?;
        Ok(decided(recorded, candidates))
    }
}

/// Has the facts of one row observed and, if the caller may see it, its values read.
fn prepare<V: ListView, C: Clock>(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    clock: &C,
    view: &mut V,
    (row_id, row): (String, &V::Row),
) -> Candidate {
    let mut facts = BTreeMap::new();
    let mut prepared = Preparation::NotRead;
    if admit_row(clear, question, &row_id).is_ok() {
        facts = ask(clear, question, view, (&row_id, row));
        // Read after the last answer, so that no observation is newer than the judgment.
        let now = clock.now_unix();
        if judge_row(clear, question, &row_id, &facts, now).is_ok() {
            prepared = read(clear, question, view, row);
        }
    }
    Candidate {
        row_id,
        facts,
        prepared,
    }
}

/// One set of facts for each judged action. Every question is put, also after one that failed, so
/// that the number of questions tells the server nothing about the answers.
fn ask<V: ListView>(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    view: &mut V,
    (row_id, row): (&str, &V::Row),
) -> BTreeMap<String, ProfileFacts> {
    let asked = clear.asks_facts();
    let sets = clear.judged_actions().iter().map(|action| {
        let set = if asked {
            let request = ActionRequest {
                actor_key: question.actor_key.clone(),
                action: action.clone(),
                resource_kind: question.description.terms().row_kind.clone(),
                resource_id: row_id.into(),
            };
            observe_required(clear.resolved(), &request, &mut RowSource { view, row })
        } else {
            ProfileFacts::new()
        };
        (action.clone(), set)
    });
    sets.collect()
}

/// The fact source that one row of a view is.
struct RowSource<'v, V: ListView> {
    view: &'v mut V,
    row: &'v V::Row,
}

impl<V: ListView> FactProvider for RowSource<'_, V> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        self.view.facts(self.row, query)
    }
}

/// Reads the fields that the call reads on a row, then its order value, then whether it matches.
/// After a value over its bound it keeps none and calls no further function for the row.
fn read<V: ListView>(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    view: &mut V,
    row: &V::Row,
) -> Preparation {
    let mut fields = BTreeMap::new();
    let mut bytes = 0_usize;
    for field in clear.reads() {
        let Some(value) = view.field(row, &field.name) else {
            return Preparation::Unreadable;
        };
        bytes = bytes.saturating_add(value.len());
        if bytes > MAX_LIST_ROW_BYTES {
            return Preparation::ValueTooLong;
        }
        fields.insert(field.name.clone(), value);
    }
    let order = view.order_value(&fields[&question.description.order_field().name]);
    if order.len() > MAX_LIST_ORDER_BYTES {
        return Preparation::OrderTooLong;
    }
    let matched = question.scope.term.as_deref().is_none_or(|term| {
        let searched = clear.asked().iter().filter(|field| field.searchable);
        let values: Vec<_> = searched
            .map(|field| (field.name.as_str(), fields[&field.name].as_str()))
            .collect();
        view.matches(term, &values)
    });
    Preparation::Read(RowValues {
        fields,
        order,
        matched,
    })
}

/// A refusal before any row was judged.
fn refused_early(
    recorded: Recorded<RefusedList>,
    source_fault: Option<ListSourceFault>,
) -> ListOutcome {
    let RefusedList { receipt, refusal } = recorded.outcome;
    ListOutcome::Refused {
        refusal,
        record: ListRecord {
            receipt,
            candidates: Vec::new(),
            source_fault,
            left_out: Vec::new(),
            revocations: recorded.revocations,
            usage: recorded.usage,
        },
    }
}

fn decided(recorded: Recorded<ListRuling>, candidates: Vec<Candidate>) -> ListOutcome {
    let Recorded {
        outcome,
        usage,
        revocations,
    } = recorded;
    let record = |receipt, left_out| ListRecord {
        receipt,
        candidates,
        source_fault: None,
        left_out,
        revocations,
        usage,
    };
    match outcome {
        ListRuling::Permit {
            receipt,
            page,
            left_out,
        } => ListOutcome::Permitted {
            page,
            record: record(receipt, left_out),
        },
        ListRuling::Refused { refused, left_out } => {
            let RefusedList { receipt, refusal } = refused;
            ListOutcome::Refused {
                refusal,
                record: record(receipt, left_out),
            }
        }
    }
}

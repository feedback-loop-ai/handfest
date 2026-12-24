//! The judgment of a list or search call: which rows and fields of one collection a caller may see
//! (HF-204).
//!
//! Every function is pure and stores nothing. An enforcing ledger calls them inside its exclusive
//! transaction, and a replay calls them again with the recorded inputs. The first failing row
//! refuses the call:
//!
//! | Row | Refused when |
//! | --- | --- |
//! | 1 to 4 | the tenant, the grants, the clock, a proof, the actor's key or a revocation, as for one resource |
//! | 5 | the operation or the request is not well formed or passes a bound |
//! | 6 | the list action on the collection is outside the definition's vocabulary |
//! | 7 | a grant does not allow the list action, the collection or the action of a field the call reads |
//! | 8 | the trust policy does not admit the list action on the collection |
//! | 9 | a signed condition on the time does not hold |
//! | 10 | the cursor was not issued for this caller, chain and query |
//! | 11, 12 | the server could not produce its rows, or produced too many |
//! | 13 | a signed limit does not admit the call with the totals of its page |
//!
//! Every other signed condition is one on rows. A row that fails is left out, and refuses nothing.

mod cursor;
mod description;
mod mac;
mod page;
mod row;
mod statement;

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{KeyId, Predicate, Quota};
use crate::profile::{
    resolve_profiled_chain, ProfileFacts, ProfileRegistry, ResolvedProfiledChain,
};
use crate::receipt::{EvidenceBlinding, ReceiptError, ReceiptV2, RefusalCode};
use crate::trust::{TenantId, TrustBinding};

use super::evaluation::{
    check_before_observations, check_profiled_scope, evaluate_predicate, EvalContext,
    ProfiledDenial, ProfiledSink,
};
use super::profiled::{refuse_by, seal_ruling, ProfiledInputs};
use super::resource::{
    refuse_unavailable_resource, screen_resource, RefusalCause, RefusedResource, ResourceQuestion,
    ResourceRuling, ResourceScreen, ResourceState,
};
use super::{build_denial_receipt_v2, ActionRequest, VerifiedMandate, CONTEXT_TIME};

pub use cursor::CursorKey;
pub use description::{ListDescription, ListDescriptionError, ListField, ListTerms};
pub use page::{ListPage, ListRow};
pub use row::{
    admit_row, judge_row, Candidate, LeftOut, Preparation, RowCause, RowValues,
    MAX_LIST_ORDER_BYTES, MAX_LIST_ROW_BYTES,
};

use cursor::Position;
use page::{Judged, Selection};
use row::Verdict;

/// Most candidates of one call. A larger collection is split into partitions of its own.
pub const MAX_LIST_CANDIDATES: usize = 1_000;
const MAX_FIELDS: usize = 16;
const MAX_LIMIT: u32 = 100;
const MAX_TERM_BYTES: usize = 256;
const MAX_CURSOR_BYTES: usize = 2_048;

static NO_FACTS: ProfileFacts = ProfileFacts::new();

/// What a caller asks of one collection. All of it is untrusted.
#[derive(Clone, PartialEq, Eq)]
pub struct ListScope {
    /// A search term, matched against the asked fields that are searchable, or none for a list.
    pub term: Option<String>,
    /// The fields to return, 1 to 16 and each once.
    pub fields: Vec<String>,
    /// Most rows to return, 1 to 100.
    pub limit: u32,
    /// The cursor of the page before, as the caller gave it.
    pub cursor: Option<String>,
}

/// What stays the same for one call: the grants, whose definition and policy apply, who asks and
/// for what.
#[derive(Clone, Copy)]
pub struct ListQuestion<'a> {
    /// Grants whose envelopes an anchor verifier has verified, in the order they were presented.
    pub chain: &'a [VerifiedMandate],
    pub registry: &'a ProfileRegistry,
    pub policy: &'a TrustBinding,
    /// The tenant that the server's own authentication established for the caller.
    pub caller_tenant: Option<&'a TenantId>,
    /// The caller's authenticated key.
    pub actor_key: &'a KeyId,
    pub description: &'a ListDescription,
    pub collection_id: &'a str,
    pub scope: &'a ListScope,
    /// Fresh for each call, unpredictable, and kept with the call record. It enters no evidence:
    /// the judgment derives from it the two values that do.
    pub secret: EvidenceBlinding,
    pub cursor_key: &'a CursorKey,
}

/// What the grants read of the row count, decided once from every grant of the chain.
#[derive(Clone, Copy)]
enum RowCount<'a> {
    /// A signed condition reads the field, so the source's answers decide and each must be one.
    Judged(&'a str),
    /// Only a signed sum reads it, so the gate states one for each row.
    Stated(&'a str),
    Unread,
}

impl<'a> RowCount<'a> {
    fn of(chain: &[VerifiedMandate], summed: &BTreeSet<&str>, field: Option<&'a str>) -> Self {
        let read = |field: &&str| conditions(chain).any(|(.., pred)| pred.field_path() == *field);
        match field {
            Some(field) if read(&field) => Self::Judged(field),
            Some(field) if summed.contains(field) => Self::Stated(field),
            Some(_) | None => Self::Unread,
        }
    }
}

/// Every signed condition with its hop and position, root first.
fn conditions(chain: &[VerifiedMandate]) -> impl Iterator<Item = (usize, usize, &Predicate)> {
    chain.iter().enumerate().flat_map(|(hop, vm)| {
        let conditions = vm.ast.where_clauses().iter().enumerate();
        conditions.map(move |(ordinal, condition)| (hop, ordinal, condition))
    })
}

/// A call that rows 1 to 10 do not refuse. This is **not** a permit: no row has been judged and no
/// limit consulted.
pub struct ListClear<'a> {
    resolved: ResolvedProfiledChain<'a>,
    /// The asked fields in asked order, then the order field unless it is one of them.
    reads: Vec<&'a ListField>,
    asked: usize,
    judged_actions: Vec<String>,
    field_actions: usize,
    count: RowCount<'a>,
    summed: BTreeSet<&'a str>,
    start: Option<Position>,
}

impl<'a> ListClear<'a> {
    fn new(
        question: &ListQuestion<'a>,
        resolved: ResolvedProfiledChain<'a>,
        reads: Vec<&'a ListField>,
        start: Option<Position>,
    ) -> Self {
        let terms = question.description.terms();
        let chain = resolved.chain();
        let mut judged_actions: Vec<String> = Vec::new();
        for field in &reads {
            if !judged_actions.contains(&field.action) {
                judged_actions.push(field.action.clone());
            }
        }
        let field_actions = judged_actions.len();
        // A condition names no action, so it is one of the list action too.
        if conditions(chain).any(|(.., condition)| condition.field_path() != CONTEXT_TIME) {
            judged_actions.push(terms.list_action.clone());
        }
        let limits = chain.iter().flat_map(|vm| vm.ast.limits());
        let summed: BTreeSet<&str> = limits
            .filter_map(|limit| match limit {
                Quota::Calls(_) | Quota::WindowCalls { .. } => None,
                Quota::Sum { field, .. } | Quota::WindowSum { field, .. } => Some(field.as_str()),
            })
            .collect();
        Self {
            count: RowCount::of(chain, &summed, terms.count_field.as_deref()),
            resolved,
            reads,
            asked: question.scope.fields.len(),
            judged_actions,
            field_actions,
            summed,
            start,
        }
    }

    /// The grants, bound to the definition they pin.
    #[must_use]
    pub const fn resolved(&self) -> &ResolvedProfiledChain<'a> {
        &self.resolved
    }

    /// The fields that the caller asked for, in that order.
    #[must_use]
    pub fn asked(&self) -> &[&'a ListField] {
        &self.reads[..self.asked]
    }

    /// The fields that the call reads on a row, each once: those asked for, then the order field.
    #[must_use]
    pub fn reads(&self) -> &[&'a ListField] {
        &self.reads
    }

    /// The actions whose facts decide on a row, each once and in the order they are judged: those of
    /// the asked fields, that of the order field, then the list action when a grant has a condition
    /// on rows. Each row is asked about once for each.
    #[must_use]
    pub fn judged_actions(&self) -> &[String] {
        &self.judged_actions
    }

    /// Whether the grants need a fact of a row that the gate does not state itself. If not, no
    /// question is put, and an empty set stands for each judged action.
    #[must_use]
    pub fn asks_facts(&self) -> bool {
        self.resolved
            .required_fields()
            .any(|field| match self.count {
                RowCount::Stated(count) => field != count,
                RowCount::Judged(_) | RowCount::Unread => true,
            })
    }

    fn field_actions(&self) -> &[String] {
        &self.judged_actions[..self.field_actions]
    }
}

/// A bound or rule that the request does not keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListRequestError {
    /// No field or more than 16 are asked for.
    FieldCount,
    /// A field is asked for that the description does not have.
    UnknownField,
    RepeatedField,
    /// The page limit is not 1 to 100.
    Limit,
    /// The term is over 256 bytes.
    TermTooLong,
    /// There is a term, and none of the asked fields is searchable.
    NothingToSearch,
    /// The cursor is over 2,048 bytes.
    CursorTooLong,
}

/// Why a list call was refused, from the judgment that sealed the receipt.
///
/// No member holds a value, a term, a blinding value or a quota total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListCause {
    /// A check that a list shares with the decision on one resource. Here
    /// [`RefusalCause::ResourceUnavailable`] also means that the rows could not be produced.
    Gate(RefusalCause),
    InvalidRequest(ListRequestError),
    /// The cursor was not issued by this gate for this caller, chain and query.
    CursorMismatch,
    /// There are more than [`MAX_LIST_CANDIDATES`] candidates.
    TooManyCandidates,
}

/// One typed refusal. A caller matches on `cause` and never needs to parse `reason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRefusal {
    /// The code that the receipt carries.
    pub code: RefusalCode,
    /// The text recorded beside the receipt.
    pub reason: String,
    pub cause: ListCause,
}

/// A sealed denial, which charges nothing and returns no row, with its typed refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedList {
    pub receipt: ReceiptV2,
    pub refusal: ListRefusal,
}

impl From<RefusedResource> for RefusedList {
    fn from(refused: RefusedResource) -> Self {
        let RefusedResource { receipt, refusal } = refused;
        Self {
            receipt,
            refusal: ListRefusal {
                code: refusal.code,
                reason: refusal.reason,
                cause: ListCause::Gate(refusal.cause),
            },
        }
    }
}

/// Which fault of the server stopped a call before any row was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListSourceFault {
    /// The collection could not be opened or its candidates produced.
    Unavailable,
    /// There are more than [`MAX_LIST_CANDIDATES`] candidates.
    TooManyCandidates,
}

/// Outcome of [`screen_list`].
#[derive(Debug)]
pub enum ListScreen<'a> {
    /// No row from 1 to 10 refuses. This is **not** a permit.
    Clear(ListClear<'a>),
    Refused(RefusedList),
}

/// Outcome of [`authorize_list`]. The rows left out are for the operator and never for the caller.
#[derive(Clone, PartialEq, Eq)]
pub enum ListRuling {
    Permit {
        receipt: ReceiptV2,
        page: ListPage,
        left_out: Vec<LeftOut>,
    },
    Refused {
        refused: RefusedList,
        left_out: Vec<LeftOut>,
    },
}

impl fmt::Debug for ListScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListScope { .. }")
    }
}

impl fmt::Debug for ListQuestion<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListQuestion { .. }")
    }
}

impl fmt::Debug for ListClear<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListClear { .. }")
    }
}

/// Shows the receipt or the refusal, and not how many rows were returned or left out.
impl fmt::Debug for ListRuling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Permit { receipt, .. } => f.debug_tuple("Permit").field(receipt).finish(),
            Self::Refused { refused, .. } => f.debug_tuple("Refused").field(refused).finish(),
        }
    }
}

/// Judges rows 1 to 10, which need nothing from the collection. Reads no usage.
///
/// A clock reading outside the receipt range is an error on rows 1 and 2 and a refusal on row 3.
pub fn screen_list<'a>(
    question: &ListQuestion<'a>,
    state: &ResourceState<'_>,
) -> Result<ListScreen<'a>, ReceiptError> {
    let request = list_request(question);
    let asked = ResourceQuestion {
        chain: question.chain,
        registry: question.registry,
        policy: question.policy,
        caller_tenant: question.caller_tenant,
        request: &request,
        blinding: statement::query_value(question),
    };
    let Ok(resolved) = resolve_profiled_chain(question.chain, question.registry) else {
        // Row 1 or 2. This judgment always refuses, and names the first of the two that fails.
        let refused = refuse_unavailable_resource(&asked, state)?;
        return Ok(ListScreen::Refused(refused.into()));
    };
    let call = Call {
        question,
        state,
        resolved: &resolved,
        request: &request,
    };
    let (vocabulary, trust) = match screen_resource(&asked, state)? {
        ResourceScreen::Clear(_) => (None, None),
        ResourceScreen::Refused(refused) => match refused.refusal.cause {
            // Rows 1 to 4 and the form of the operation precede the bounds of the request.
            RefusalCause::TenantMismatch
            | RefusalCause::ChainUnverified
            | RefusalCause::Grants(_)
            | RefusalCause::Proof(_)
            | RefusalCause::Revoked(_)
            | RefusalCause::Operation
            | RefusalCause::ResourceUnavailable => return Ok(ListScreen::Refused(refused.into())),
            RefusalCause::Profile(_) => (Some(refused), None),
            RefusalCause::Trust(_) => (None, Some(refused)),
        },
    };
    let reads = match check_request(question) {
        Ok(reads) => reads,
        Err(error) => {
            let refused = call.refuse(ListCause::InvalidRequest(error), "invalid_list_request");
            return refused.map(ListScreen::Refused);
        }
    };
    let refused = vocabulary
        .or_else(|| call.check_field_actions(&reads))
        .or(trust)
        .or_else(|| call.check_time());
    if let Some(refused) = refused {
        return Ok(ListScreen::Refused(refused.into()));
    }
    let cursor = question.scope.cursor.as_deref();
    let start = match cursor.map(|given| cursor::accept(question, resolved.chain_ids(), given)) {
        None => None,
        Some(Some(start)) => Some(start),
        Some(None) => {
            let refused = call.refuse(ListCause::CursorMismatch, "cursor_mismatch");
            return refused.map(ListScreen::Refused);
        }
    };
    let clear = ListClear::new(question, resolved, reads, start);
    Ok(ListScreen::Clear(clear))
}

/// Judges rows 1 to 10 again and otherwise refuses for `fault` (row 11 or 12).
pub fn refuse_list_source(
    question: &ListQuestion<'_>,
    fault: ListSourceFault,
    state: &ResourceState<'_>,
) -> Result<RefusedList, ReceiptError> {
    match screen_list(question, state)? {
        ListScreen::Refused(refused) => Ok(refused),
        ListScreen::Clear(clear) => refuse_source(question, state, &clear, fault),
    }
}

/// Judges the call and every candidate from the start, takes the page and checks every signed limit
/// against its totals. This is the only judgment here that permits.
///
/// A candidate is on the page only if the caller may read every field that the call reads on it: the
/// grants, the vocabulary and the policy admit each field action on the row, and the facts asked for
/// each judged action hold for that action. Matching, order, position and limit come after that.
///
/// Where a signed condition reads the row count, each answer for it must be exactly one. Where only
/// a signed sum reads it, the gate counts one for each returned row and reads no answer: it cannot
/// notice a description that names the wrong field.
pub fn authorize_list(
    question: &ListQuestion<'_>,
    candidates: &[Candidate],
    state: &ResourceState<'_>,
) -> Result<ListRuling, ReceiptError> {
    let early = |refused| ListRuling::Refused {
        refused,
        left_out: Vec::new(),
    };
    let clear = match screen_list(question, state)? {
        ListScreen::Clear(clear) => clear,
        ListScreen::Refused(refused) => return Ok(early(refused)),
    };
    if candidates.len() > MAX_LIST_CANDIDATES {
        let fault = ListSourceFault::TooManyCandidates;
        return refuse_source(question, state, &clear, fault).map(early);
    }
    let mut judged: Vec<Judged<'_>> = candidates
        .iter()
        .map(|candidate| Judged {
            candidate,
            verdict: match row::judge_candidate(&clear, question, candidate, state.now) {
                Ok((values, sums)) => Verdict::Visible { values, sums },
                Err(cause) => Verdict::LeftOut(cause),
            },
        })
        .collect();
    page::drop_duplicates(&mut judged);
    let selection = page::select(&clear, question, &judged);
    let left_out = page::left_out(&judged);

    let resolved = clear.resolved();
    let request = list_request(question);
    let call = Call {
        question,
        state,
        resolved,
        request: &request,
    };
    let full = statement::full_value(question, &clear, &judged, &selection);
    let ruling = seal_ruling(resolved, &call.inputs(full), |ctx, sink| {
        check_before_observations(resolved, ctx, sink)?;
        check_time(resolved, ctx, sink)?;
        page::check_limits(resolved, &selection, ctx, sink)
    });
    Ok(match ruling {
        ResourceRuling::Permit(receipt) => ListRuling::Permit {
            receipt,
            page: finish(question, &clear, selection),
            left_out,
        },
        ResourceRuling::Refused(refused) => ListRuling::Refused {
            refused: refused.into(),
            left_out,
        },
    })
}

fn finish(
    question: &ListQuestion<'_>,
    clear: &ListClear<'_>,
    selection: Selection<'_>,
) -> ListPage {
    let ids = clear.resolved().chain_ids();
    ListPage {
        next: selection.next.map(|at| cursor::issue(question, ids, &at)),
        rows: selection.rows,
    }
}

fn refuse_source(
    question: &ListQuestion<'_>,
    state: &ResourceState<'_>,
    clear: &ListClear<'_>,
    fault: ListSourceFault,
) -> Result<RefusedList, ReceiptError> {
    let unavailable = ListCause::Gate(RefusalCause::ResourceUnavailable);
    let (cause, reason) = match fault {
        ListSourceFault::Unavailable => (unavailable, "resource_unavailable"),
        ListSourceFault::TooManyCandidates => (ListCause::TooManyCandidates, "too_many_candidates"),
    };
    let call = Call {
        question,
        state,
        resolved: clear.resolved(),
        request: &list_request(question),
    };
    call.refuse(cause, reason)
}

fn list_request(question: &ListQuestion<'_>) -> ActionRequest {
    let terms = question.description.terms();
    ActionRequest {
        actor_key: question.actor_key.clone(),
        action: terms.list_action.clone(),
        resource_kind: terms.collection_kind.clone(),
        resource_id: question.collection_id.into(),
    }
}

/// Checks the bounds of the request and returns the fields that the call reads.
fn check_request<'a>(question: &ListQuestion<'a>) -> Result<Vec<&'a ListField>, ListRequestError> {
    let scope = question.scope;
    if scope.fields.is_empty() || scope.fields.len() > MAX_FIELDS {
        return Err(ListRequestError::FieldCount);
    }
    let mut reads: Vec<&ListField> = Vec::with_capacity(scope.fields.len() + 1);
    for name in &scope.fields {
        let field = question.description.field(name);
        let field = field.ok_or(ListRequestError::UnknownField)?;
        if reads.contains(&field) {
            return Err(ListRequestError::RepeatedField);
        }
        reads.push(field);
    }
    if scope.limit == 0 || scope.limit > MAX_LIMIT {
        return Err(ListRequestError::Limit);
    }
    if let Some(term) = &scope.term {
        if term.len() > MAX_TERM_BYTES {
            return Err(ListRequestError::TermTooLong);
        }
        if !reads.iter().any(|field| field.searchable) {
            return Err(ListRequestError::NothingToSearch);
        }
    }
    let cursor = scope.cursor.as_ref();
    if cursor.is_some_and(|cursor| cursor.len() > MAX_CURSOR_BYTES) {
        return Err(ListRequestError::CursorTooLong);
    }
    let order = question.description.order_field();
    if !reads.contains(&order) {
        reads.push(order);
    }
    Ok(reads)
}

/// One call whose grants resolved, for the checks that seal a refusal of their own.
struct Call<'c, 'a> {
    question: &'c ListQuestion<'a>,
    state: &'c ResourceState<'c>,
    resolved: &'c ResolvedProfiledChain<'a>,
    request: &'c ActionRequest,
}

impl<'c> Call<'c, '_> {
    /// Without a fact: those of rows enter the evidence only through `blinding`.
    fn inputs(&self, blinding: EvidenceBlinding) -> ProfiledInputs<'c> {
        ProfiledInputs {
            request: self.request,
            facts: &NO_FACTS,
            usage: self.state.usage,
            revocations: self.state.revocations,
            prev_receipt_hash: self.state.prev_receipt_hash,
            blinding,
            now: self.state.now,
        }
    }

    /// Seals the refusal of `check`, if it has one, with the evidence of the checks before it and
    /// the query.
    fn refuse_by(
        &self,
        check: impl FnOnce(&EvalContext<'_>, &mut ProfiledSink<'_>) -> Result<(), ProfiledDenial>,
    ) -> Option<RefusedResource> {
        let inputs = self.inputs(statement::query_value(self.question));
        refuse_by(self.resolved, &inputs, |ctx, sink| {
            check_before_observations(self.resolved, ctx, sink)?;
            check(ctx, sink)
        })
    }

    /// Checks that every grant allows the action of every field that the call reads. The list action
    /// already covers the collection, so only `ALLOW` can fail.
    fn check_field_actions(&self, reads: &[&ListField]) -> Option<RefusedResource> {
        self.refuse_by(|ctx, sink| {
            reads.iter().try_for_each(|field| {
                let request = ActionRequest {
                    action: field.action.clone(),
                    ..ctx.request.clone()
                };
                check_profiled_scope(self.resolved, &request, sink)
            })
        })
    }

    fn check_time(&self) -> Option<RefusedResource> {
        self.refuse_by(|ctx, sink| check_time(self.resolved, ctx, sink))
    }

    /// A refusal without evaluated evidence that names every grant.
    fn refuse(&self, cause: ListCause, reason: &str) -> Result<RefusedList, ReceiptError> {
        let ids = self.resolved.chain_ids().to_vec();
        let prev = self.state.prev_receipt_hash;
        let receipt = build_denial_receipt_v2(ids, self.request, self.state.now, prev)?;
        let refusal = ListRefusal {
            code: RefusalCode::PreGate,
            reason: reason.to_string(),
            cause,
        };
        Ok(RefusedList { receipt, refusal })
    }
}

/// Judges the signed conditions on the time, the only ones that are judged for the collection.
fn check_time(
    resolved: &ResolvedProfiledChain<'_>,
    ctx: &EvalContext<'_>,
    sink: &mut ProfiledSink<'_>,
) -> Result<(), ProfiledDenial> {
    conditions(resolved.chain())
        .filter(|(.., condition)| condition.field_path() == CONTEXT_TIME)
        .try_for_each(|(hop, ordinal, condition)| {
            evaluate_predicate(hop, ordinal, condition, ctx.facts, ctx.now, sink)
        })
}

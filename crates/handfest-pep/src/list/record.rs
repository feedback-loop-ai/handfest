//! What one list call returns: the caller's page, and apart from it the operator's record.

use std::fmt;

use handfest_core::gate::{
    Candidate, LeftOut, ListPage, ListRefusal, ListSourceFault, QuotaSnapshot, RevocationSnapshot,
};
use handfest_core::receipt::ReceiptV2;

/// What the judgment that sealed `receipt` read, and why it left rows out.
///
/// It is for the operator and **never** for the caller: it names every row that the caller may not
/// see. With the server's own inputs, the call secret and the cursor key among them, it reproduces
/// the receipt and its reason: with `authorize_list` of `handfest_core::gate` where a decision was
/// recorded, with `refuse_list_source` where `source_fault` holds one, with
/// `refuse_unverified_resource` where the envelopes did not verify, and with `screen_list` for every
/// other refusal. The previous receipt hash and the decision time are members of the receipt.
///
/// The debug form shows the receipt alone.
#[derive(Clone)]
pub struct ListRecord {
    pub receipt: ReceiptV2,
    /// Every row that the view handed over, with each answer under the action it was asked for and
    /// exactly as the view gave it. Empty where a call was refused
    /// before its rows reached the decision. A refusal at the decision keeps them.
    pub candidates: Vec<Candidate>,
    /// Which fault of the view stopped the call, if one did.
    pub source_fault: Option<ListSourceFault>,
    /// Every row that was left out and why. A cause names actions, fields and codes and never a
    /// value.
    pub left_out: Vec<LeftOut>,
    /// The authenticated stored revocations and those of the server.
    pub revocations: RevocationSnapshot,
    /// The usage of every grant that the ledger read for a decision, whatever it decided, and none
    /// for a call that was refused before one.
    pub usage: QuotaSnapshot,
}

impl fmt::Debug for ListRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListRecord")
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

/// Outcome of one list call. Its debug form shows the receipt alone.
#[derive(Clone)]
#[must_use]
pub enum ListOutcome {
    /// The permit was committed and charged. Send the caller `page` and nothing else.
    Permitted { page: ListPage, record: ListRecord },
    /// The refusal was recorded and charged nothing. The caller may see its reason and code.
    Refused {
        /// Why, as a type. Match on its cause instead of reading its text.
        refusal: ListRefusal,
        record: ListRecord,
    },
}

impl fmt::Debug for ListOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, record) = match self {
            Self::Permitted { record, .. } => ("Permitted", record),
            Self::Refused { record, .. } => ("Refused", record),
        };
        f.debug_struct(name)
            .field("record", record)
            .finish_non_exhaustive()
    }
}

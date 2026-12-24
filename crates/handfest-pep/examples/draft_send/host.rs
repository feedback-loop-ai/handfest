//! The trusted host: it draws the identity of a draft and keeps one intent for each approved one.

use std::io;
use std::path::PathBuf;

use handfest_anchors::SignedMandate;
use handfest_core::ast::encode_lower_hex;
use handfest_core::operation::OperationId;
use handfest_core::trust::{TrustBinding, TrustPolicy};

use crate::approval::{approval_text, check_approval, question, screen, Parties};
use crate::codec::Parcel;
use crate::draft::DraftRefusal;
use crate::outbox::Outbox;
use crate::outcome::{AdmitError, HostFailure, Refusal};
use crate::proposal::Proposal;

/// The source of the policy or the revocations gave no answer.
#[derive(Debug)]
pub(crate) struct SourceUnavailable;

/// Where the host reads its trust policy and revocations. A failed reading is an error and never
/// an empty or an earlier value.
pub(crate) trait TrustSource {
    /// The present bytes of a trust policy of single tenancy.
    fn policy(&self) -> Result<Vec<u8>, SourceUnavailable>;
}

/// Everything of a host but its provider. The agent can write none of it.
pub(crate) struct Host<S> {
    pub(crate) parties: Parties,
    pub(crate) source: S,
    pub(crate) outbox: Outbox,
    /// The file that holds the commitment key. An intent keeps this path and never the key.
    pub(crate) key_file: PathBuf,
}

impl<S: TrustSource> Host<S> {
    /// Gives a proposal the two values that no agent may choose. `entropy` returns unpredictable
    /// bytes, new ones with each call.
    pub(crate) fn draft(
        &self,
        proposal: Proposal,
        mut entropy: impl FnMut() -> [u8; 32],
    ) -> Result<Parcel, DraftRefusal> {
        let identity = format!("send-{}", encode_lower_hex(&entropy()[..16]));
        proposal.into_parcel(identity, entropy())
    }

    /// Keeps one durable intent for an approved draft and gives its identity.
    ///
    /// Every call checks the offered draft, its contents and the approval, also where the intent
    /// exists already. It keeps the first approval of an identity.
    pub(crate) fn admit(
        &self,
        canonical: &[u8],
        contents: &[Vec<u8>],
        approval: &SignedMandate,
    ) -> Result<OperationId, AdmitError> {
        let parcel = Parcel::new(canonical.to_vec(), contents.to_vec()).map_err(Refusal::Draft)?;
        let (mailbox, digest) = (&parcel.draft().fields().from, parcel.digest());
        let text = approval_text(&self.parties, mailbox, digest)?;
        let chain = check_approval(&text, approval)?;
        let operation = parcel.draft().operation();
        let mut kept = self.outbox.load(operation).map_err(store)?;
        if kept.is_none() {
            let policy = self.policy().map_err(|_| Refusal::PolicyUnreadable)?;
            screen(&chain, &question(&self.parties, mailbox, digest), &policy)?;
            // Another attempt may publish first. Then its intent is the one that is compared.
            self.outbox
                .publish(&parcel, approval, &self.key_file)
                .map_err(store)?;
            kept = self.outbox.load(operation).map_err(store)?;
        }
        let kept = kept.ok_or(AdmitError::Failed(HostFailure::Store))?;
        if kept.canonical != canonical {
            return Err(Refusal::OtherDraft.into());
        }
        self.outbox.sync().map_err(store)?;
        Ok(operation.clone())
    }

    /// Reads the policy now. Bytes that are not a policy of single tenancy are as good as none.
    fn policy(&self) -> Result<TrustBinding, SourceUnavailable> {
        let policy = TrustPolicy::from_json_bytes(&self.source.policy()?);
        let bound = policy.and_then(|policy| policy.bind(None));
        bound.map_err(|_| SourceUnavailable)
    }
}

fn store(_: io::Error) -> AdmitError {
    AdmitError::Failed(HostFailure::Store)
}

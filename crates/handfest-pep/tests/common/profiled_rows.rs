//! Stored revocations beside a profiled chain (HF-201 with HF-903).
//!
//! Included by path beside `profiled_chains.rs`. The recording API does not authenticate, so a
//! ledger can hold a coherent row whose signature is wrong.

use std::path::Path;

use handfest_anchors::{verify_revocation, SignedMandate};
use handfest_core::ast::{parse_rfc3339_utc, ActorDecl, MandateId};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;

use super::profiled_chains::key;

/// The one stored row of a trial.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Row {
    /// Genuine, and about a grant outside the chain.
    Unrelated,
    /// Genuine, by the root's issuer, and in force against the root.
    Revoking,
    /// The unrelated statement with one altered signature digit.
    Bad,
}

/// Records `row` in the ledger at `db` and returns the ID of the revocation.
pub(crate) fn record(db: &Path, chain: &[SignedMandate], row: Row) -> String {
    let target = match row {
        Row::Revoking => MandateId::sha256(chain[0].canonical_words.as_bytes()),
        Row::Unrelated | Row::Bad => MandateId::sha256(b"another mandate"),
    };
    let window = ["2026-11-26T11:00:00Z", "2026-11-26T20:00:00Z"];
    let [from, until] = window.map(|instant| parse_rfc3339_utc(instant).unwrap());
    let issuer = key(0);
    let by = ActorDecl::new(ActorKind::Org, "A0", issuer.key_id(), [].into()).unwrap();
    let ast = RevocationAst::new(by, RevocationTarget::Mandate(target), from, None).unwrap();
    let words = render_canonical_revocation(&ast);
    let signed = issuer.sign_revocation(&words, "local-ed25519", from, until);
    let signed = signed.unwrap();
    let mut signature = signed.signature_hex.clone();
    if row == Row::Bad {
        let first = if signature.starts_with('0') { "1" } else { "0" };
        signature.replace_range(..1, first);
    }
    let verified = verify_revocation(&signed).unwrap();
    let mut ledger = SqliteLedger::open(db).unwrap();
    let id = ledger.record_revocation(&verified, &signature).unwrap();
    id.to_string()
}

/// The typed ledger error that names the bad row `id`, the first of its ledger.
pub(crate) fn failed(id: &str) -> String {
    format!("ledger integrity error: stored revocation {id} at seq 1 failed authentication: invalid anchor signature: signature error")
}

//! The demonstration: one approved send, the same send asked for again, an edited draft and a send
//! that is revoked after its claim. Everything in it is synthetic, and its keys are disposable.

use std::error::Error;
use std::path::Path;

use handfest_anchors::{
    verify_revocation, AnchorRevocationAuthenticator, Ed25519Keypair, SignedMandate,
};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::RevocationSnapshot;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use handfest_pep::Clock;
use serde_json::json;

use crate::approval::Parties;
use crate::codec::{encode, Parcel};
use crate::draft::Draft;
use crate::host::{Host, SourceUnavailable, Step, TrustSource};
use crate::outbox::Outbox;
use crate::outcome::Refusal;
use crate::proposal::Proposal;
use crate::provider::AcceptingProvider;
use crate::review::{review, Review};

/// What stands between these two lines is for the sender alone.
pub(crate) const REVIEW_BEGINS: &str = "----- the sender reads -----";
pub(crate) const REVIEW_ENDS: &str = "----- end of what the sender reads -----";

const ANCHOR: &str = "local-ed25519";
const HOUR: i64 = 3_600;

/// The host's configuration. The revocations of this host are all in its ledger.
struct Configured {
    policy: Vec<u8>,
}

impl TrustSource for Configured {
    fn policy(&self) -> Result<Vec<u8>, SourceUnavailable> {
        Ok(self.policy.clone())
    }

    fn revocations(&self) -> Result<RevocationSnapshot, SourceUnavailable> {
        Ok(RevocationSnapshot::new())
    }
}

/// The sender's side, which holds the signing key. The agent reaches neither.
struct Sender {
    key: Ed25519Keypair,
    parties: Parties,
    valid_from: i64,
}

impl Sender {
    fn valid_until(&self) -> i64 {
        self.valid_from + HOUR
    }

    /// The review of the draft and contents that arrived here.
    fn read(&self, canonical: &[u8], contents: &[Vec<u8>]) -> Result<Review, Refusal> {
        let (from, until) = (self.valid_from, self.valid_until());
        review(&self.parties, canonical, contents, from, until)
    }

    /// Signs the text of a review that the sender has read, with the window that it showed.
    fn sign(&self, read: &Review) -> Result<SignedMandate, Box<dyn Error>> {
        let (from, until) = (self.valid_from, self.valid_until());
        Ok(self.key.sign_mandate(&read.text, ANCHOR, from, until)?)
    }

    /// Revokes an approval in the ledger, through a handle of the sender's own.
    fn revoke(&self, approval: &SignedMandate, ledger: &Path) -> Result<(), Box<dyn Error>> {
        let approved = parse_mandate(&approval.canonical_words)?;
        let target = RevocationTarget::Mandate(approved.mandate_id());
        let revocation =
            RevocationAst::new(approved.from().clone(), target, self.valid_from, None)?;
        let words = render_canonical_revocation(&revocation);
        let (from, until) = (self.valid_from, self.valid_until());
        let signed = self.key.sign_revocation(&words, ANCHOR, from, until)?;
        let verified = verify_revocation(&signed)?;
        let ledger = SqliteLedger::open_existing(ledger)?;
        let authenticator = AnchorRevocationAuthenticator::default_registry();
        let mut ledger = ledger.with_revocation_authenticator(authenticator);
        ledger.record_revocation(&verified, &signed.signature_hex)?;
        Ok(())
    }
}

/// What the agent proposes. Its bcc recipient, subject and body belong in no log.
fn proposed(subject: &str) -> Result<Proposal, Box<dyn Error>> {
    let proposal = json!({
        "version": 1,
        "from": "desk@example.org",
        "to": ["ada@example.net"],
        "cc": [],
        "bcc": ["archive@example.net"],
        "subject": subject,
        "body": "Dear Ada,\nyour synthetic order is ready.\n",
        "attachments": [{"name": "order.csv", "type": "text/csv"}],
    });
    let contents = vec![b"item,count\nsample,2\n".to_vec()];
    Ok(Proposal::parse(proposal.to_string().as_bytes(), contents)?)
}

/// The draft with one more hidden recipient, under the identity that was approved.
fn edited(parcel: &Parcel) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut fields = parcel.draft().fields().clone();
    fields.bcc.push("eve@example.net".to_string());
    Ok(encode(&Draft::new(fields)?))
}

/// Runs the demonstration on new files in `dir` and gives the lines to print.
///
/// `key_file` holds the 32 bytes of the commitment key. `entropy` returns unpredictable bytes, new
/// ones with each call.
pub(crate) fn flow(
    dir: &Path,
    key_file: &Path,
    clock: impl Clock,
    mut entropy: impl FnMut() -> [u8; 32],
) -> Result<Vec<String>, Box<dyn Error>> {
    let key = Ed25519Keypair::from_secret_bytes(entropy());
    let agent = Ed25519Keypair::from_secret_bytes(entropy()).key_id();
    let policy = json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": "mailbox",
            "resource_pattern": "*@example.org",
            "actions": ["mail.send"],
            "owners": [key.key_id().to_string()],
            "require": [],
        }],
    });
    let parties = Parties::new(
        (ActorKind::Human, "Dana Example", key.key_id()),
        (ActorKind::Agent, "desk-agent", agent),
    )?;
    let sender = Sender {
        key,
        parties: parties.clone(),
        valid_from: clock.now_unix(),
    };

    let ledger_file = dir.join("ledger.sqlite");
    drop(SqliteLedger::open(&ledger_file)?);
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    SqliteLedger::upgrade(&ledger_file, &authenticator)?;
    let ledger = SqliteLedger::open_existing(&ledger_file)?;
    let outbox = Outbox::new(dir.join("outbox"));
    outbox.create()?;
    let mut host = Host {
        parties,
        ledger: ledger.with_revocation_authenticator(authenticator),
        clock,
        source: Configured {
            policy: policy.to_string().into_bytes(),
        },
        outbox,
        key_file: key_file.to_path_buf(),
    };
    let mut provider = AcceptingProvider::default();

    let draft = host.draft(proposed("Your order")?, &mut entropy)?;
    let read = sender.read(draft.canonical(), draft.contents())?;
    let mut lines = vec![REVIEW_BEGINS.to_string()];
    lines.extend(read.screen.lines().map(str::to_string));
    lines.push(REVIEW_ENDS.to_string());

    let approval = sender.sign(&read)?;
    let send = host.admit(draft.canonical(), draft.contents(), &approval)?;
    for asked in ["The approved send", "The same send asked for again"] {
        let outcome = host.dispatch(&send, &mut provider, |_| {})?;
        lines.push(format!("{asked}: {outcome}"));
        lines.push(format!("  provider calls so far: {}", provider.calls));
    }

    let answer = host.admit(&edited(&draft)?, draft.contents(), &approval);
    let answer = answer.map_or_else(
        |answer| format!("refused: {answer}"),
        |_| "admitted".to_string(),
    );
    lines.push(format!("An edited draft under that approval: {answer}"));

    let draft = host.draft(proposed("Your next order")?, &mut entropy)?;
    let approval = sender.sign(&sender.read(draft.canonical(), draft.contents())?)?;
    let send = host.admit(draft.canonical(), draft.contents(), &approval)?;
    let mut revoked = Ok(());
    let outcome = host.dispatch(&send, &mut provider, |step| {
        if step == Step::Claimed {
            revoked = sender.revoke(&approval, &ledger_file);
        }
    })?;
    revoked?;
    lines.push(format!("Another send, revoked after its claim: {outcome}"));
    lines.push(format!("  provider calls so far: {}", provider.calls));
    lines.push(format!(
        "Effects at the provider, which is a fake and sends no mail: {}",
        provider.effects()
    ));
    Ok(lines)
}

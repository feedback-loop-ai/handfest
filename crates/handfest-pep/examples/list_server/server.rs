//! The server core: synthetic messages in memory, one list gate, and one way to list them.

use std::cell::Cell;
use std::path::Path;

use handfest_anchors::{AnchorRevocationAuthenticator, Ed25519Keypair, SignedMandate};
use handfest_core::ast::{Decimal, MandateId, Scalar};
use handfest_core::gate::{CursorKey, ListField, ListPage, ListTerms};
use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicy};
use handfest_ledger::{LedgerError, SqliteLedger};
use handfest_pep::{
    verify_mandate_envelopes, Caller, Clock, FactQuery, FactsUnavailable, ListGate, ListGateCall,
    ListOutcome, ListRecord, ListRequest, ListView, ViewUnavailable,
};

type Setup<T> = Result<T, Box<dyn std::error::Error>>;

const DEFINITION: &[u8] = include_bytes!("mailbox-list-v1.json");
const TENANT: &str = "acme";
/// Every grant is valid in `[VALID_FROM, VALID_UNTIL)`.
const VALID_FROM: i64 = 1_700_000_000;
const VALID_UNTIL: i64 = 4_000_000_000;

pub(crate) const INBOX: &str = "mailbox/pilot/inbox";

/// What the server established about a connection before it reads a request. A real server fills it
/// from its own authentication; here the demo and the tests state it.
pub(crate) struct Session {
    pub(crate) caller: Caller,
    /// The grants that the caller presented, still unverified.
    pub(crate) grants: Vec<SignedMandate>,
}

/// One synthetic message.
#[derive(Clone)]
pub(crate) struct Message {
    pub(crate) id: String,
    pub(crate) label: &'static str,
    /// When it arrived, as `YYYY-MM-DDThh:mm:ssZ`.
    pub(crate) date: String,
    pub(crate) headers: String,
    pub(crate) body: String,
    pub(crate) code: String,
}

/// What the caller is shown. A refusal gives its reason and nothing else.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Page(ListPage),
    Refused(String),
}

pub(crate) struct Server<C> {
    gate: ListGate<SqliteLedger<AnchorRevocationAuthenticator>, C>,
    clock: C,
    messages: Vec<Message>,
    opened: Cell<u32>,
    /// The operator's records, with the secret of each call. They never go to a caller.
    pub(crate) records: Vec<(EvidenceBlinding, ListRecord)>,
}

/// The view: the messages of one folder as they are when the call starts. Nothing changes them while
/// the call borrows them.
struct Folder<'a, C> {
    messages: Vec<&'a Message>,
    clock: &'a C,
}

impl<'a, C: Clock> ListView for Folder<'a, C> {
    type Row = &'a Message;

    fn candidates(&mut self) -> Result<Vec<(String, &'a Message)>, ViewUnavailable> {
        let messages = self.messages.iter();
        Ok(messages.map(|row| (row.id.clone(), *row)).collect())
    }

    /// The label and the count are the same for every action of this server, so the answer does not
    /// depend on which one is asked about. That holds for the list action on a message too.
    fn facts(
        &mut self,
        row: &&'a Message,
        query: &FactQuery<'_>,
    ) -> Result<ProfileFacts, FactsUnavailable> {
        let one = Decimal::parse("1.0").map_err(|_| FactsUnavailable)?;
        let mut facts = ProfileFacts::new();
        for (field, value, unit) in [
            ("message.label", Scalar::Str(row.label.into()), None),
            ("message.count", Scalar::Decimal(one), Some("rows")),
        ] {
            let observation = ProfileObservation {
                value,
                unit: unit.map(str::to_string),
                producer: "mail.store".into(),
                resource_kind: "message".into(),
                resource_id: row.id.clone(),
                observed_at: self.clock.now_unix(),
                max_age_seconds: 30,
                profile: query.profile.digest(),
            };
            facts
                .insert_verified(field, observation)
                .map_err(|_| FactsUnavailable)?;
        }
        Ok(facts)
    }

    fn field(&mut self, row: &&'a Message, name: &str) -> Option<String> {
        match name {
            "body" => Some(row.body.clone()),
            "code" => Some(row.code.clone()),
            "date" => Some(row.date.clone()),
            "headers" => Some(row.headers.clone()),
            _ => None,
        }
    }

    /// Newest first: each digit is taken from nine, so a later date sorts before an earlier one.
    fn order_value(&mut self, date: &str) -> String {
        let digits = date.chars().filter_map(|digit| digit.to_digit(10));
        digits.map(|digit| (9 - digit).to_string()).collect()
    }

    fn matches(&mut self, term: &str, values: &[(&str, &str)]) -> bool {
        values.iter().any(|(_, value)| value.contains(term))
    }
}

impl<C: Clock + Clone> Server<C> {
    /// Opens the ledger at `path` with the authenticator of stored revocations. `cursor_key` stays
    /// secret and the same for as long as a cursor must work.
    pub(crate) fn new(
        path: &Path,
        clock: C,
        messages: Vec<Message>,
        cursor_key: CursorKey,
    ) -> Setup<Self> {
        let ledger = SqliteLedger::open(path)?
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
        let gate = ListGate::new(
            policy()?,
            &definition()?,
            DEFINITION,
            description(),
            ledger,
            clock.clone(),
            cursor_key,
        )?;
        Ok(Self {
            gate,
            clock,
            messages,
            opened: Cell::new(0),
            records: Vec::new(),
        })
    }

    /// How often a folder was opened so far.
    pub(crate) fn opened(&self) -> u32 {
        self.opened.get()
    }

    /// The one way to the messages. `secret` must be fresh for each call.
    ///
    /// An error means that there is no page. It does not say that nothing was recorded.
    pub(crate) fn handle(
        &mut self,
        session: &Session,
        request: &ListRequest,
        secret: EvidenceBlinding,
    ) -> Result<Reply, LedgerError> {
        let outcome = if let Ok(chain) = verify_mandate_envelopes(&session.grants) {
            let call = ListGateCall {
                chain: &chain,
                caller: &session.caller,
                request,
                blinding: secret,
            };
            let open = |folder: &str| {
                self.opened.set(self.opened.get() + 1);
                let inside =
                    |row: &&Message| row.id.rsplit_once('/').map(|(at, _)| at) == Some(folder);
                Ok(Folder {
                    messages: self.messages.iter().filter(inside).collect(),
                    clock: &self.clock,
                })
            };
            self.gate.list(call, open)?
        } else {
            let folder = &request.collection_id;
            self.gate.refuse_unverified(&session.caller, folder)?
        };
        let (reply, record) = match outcome {
            ListOutcome::Permitted { page, record } => (Reply::Page(page), record),
            ListOutcome::Refused { refusal, record } => (Reply::Refused(refusal.reason), record),
        };
        self.records.push((secret, record));
        Ok(reply)
    }
}

/// Which fields a list can show, and which action each is read under.
fn description() -> ListTerms {
    let field = |name: &str, searchable| ListField {
        name: name.into(),
        action: format!("mail.{name}.read"),
        searchable,
    };
    ListTerms {
        list_action: "mail.message.search".into(),
        collection_kind: "folder".into(),
        row_kind: "message".into(),
        fields: vec![
            field("body", true),
            field("code", true),
            field("date", false),
            field("headers", true),
        ],
        order_field: "date".into(),
        count_field: Some("message.count".into()),
    }
}

fn definition() -> Setup<ProfileRef> {
    let digest = ProfileDigest::sha256(DEFINITION);
    Ok(ProfileRef::new("mailbox.list.v1", digest)?)
}

/// The operator's policy: the owner's key alone may grant access to the folders and messages of its
/// tenant.
fn policy() -> Setup<TrustBinding> {
    let rule = |kind: &str| {
        format!(
            r#"{{"tenant": "{TENANT}", "resource_kind": "{kind}", "resource_pattern": "mailbox/*", "actions": ["mail.*"], "owners": ["{}"], "require": []}}"#,
            owner().key_id()
        )
    };
    let text = format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{}, {}]}}"#,
        rule("folder"),
        rule("message")
    );
    let policy = TrustPolicy::from_json_bytes(text.as_bytes())?;
    Ok(policy.bind(Some(TenantId::parse(TENANT)?))?)
}

/// Fixed seeds. These keys protect nothing, and every run makes the same ones.
fn owner() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x61; 32])
}

fn assistant() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x62; 32])
}

fn reader() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x63; 32])
}

/// The session of the reading agent. The owner lets its assistant list and read one mailbox. The
/// assistant hands on the codes of the messages with the label `signin` in the inbox, for `rows`
/// messages in all. The date is among them, because the list is in its order.
pub(crate) fn reader_session(rows: u32) -> Setup<Session> {
    let head = format!("HANDFEST v1\nPROFILE {}\n", definition()?);
    let [owner, assistant, reader] = [owner(), assistant(), reader()];
    let root = format!(
        "{head}FROM org \"acme\" (key: {})\nTO agent \"assistant\" (key: {})\nDELEGATION max 1 hop\nALLOW mail.*\nON folder \"mailbox/pilot/*\", message \"mailbox/pilot/*\"\nLIMIT 1000.0 rows sum(message.count)\n",
        owner.key_id(),
        assistant.key_id(),
    );
    let child = format!(
        "{head}PARENT {}\nFROM agent \"assistant\" (key: {})\nTO agent \"reader\" (key: {})\nDELEGATION max 0 hops\nALLOW mail.code.read, mail.date.read, mail.message.search\nON folder \"{INBOX}\", message \"{INBOX}/*\"\nWHERE message.label == \"signin\"\nLIMIT {rows}.0 rows sum(message.count)\n",
        MandateId::sha256(root.as_bytes()),
        assistant.key_id(),
        reader.key_id(),
    );
    let sign = |key: &Ed25519Keypair, words: &str| {
        key.sign_mandate(words, "local-ed25519", VALID_FROM, VALID_UNTIL)
    };
    Ok(Session {
        caller: Caller {
            actor_key: reader.key_id(),
            tenant: Some(TenantId::parse(TENANT)?),
        },
        grants: vec![sign(&owner, &root)?, sign(&assistant, &child)?],
    })
}

/// A request for `fields` of the inbox, `limit` messages on a page.
pub(crate) fn request(fields: &[&str], limit: u32) -> ListRequest {
    ListRequest {
        collection_id: INBOX.into(),
        term: None,
        fields: fields.iter().map(ToString::to_string).collect(),
        limit,
        cursor: None,
    }
}

pub(crate) fn message(name: &str, label: &'static str, date: &str, code: &str) -> Message {
    Message {
        id: format!("{INBOX}/{name}"),
        label,
        date: date.into(),
        headers: "From: login@bank.example\nSubject: synthetic".into(),
        body: format!("Your code is {code}."),
        code: code.into(),
    }
}

/// The synthetic mailbox of the demo and the tests.
pub(crate) fn mailbox() -> Vec<Message> {
    vec![
        message("7f3a", "signin", "2026-11-23T08:00:00Z", "493027"),
        message("09bc", "signin", "2026-11-25T09:30:00Z", "118204"),
        message("c4d1", "bank", "2026-11-25T09:40:00Z", "555555"),
        message("e210", "signin", "2026-11-24T17:15:00Z", "760931"),
        message("51aa", "news", "2026-11-22T06:00:00Z", "111111"),
    ]
}

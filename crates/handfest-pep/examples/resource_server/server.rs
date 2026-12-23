//! The server core: synthetic messages behind locks, one gate, and one way to read a message.
//!
//! Both adapters call [`Server::handle`]. Nothing else reaches a message.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use handfest_anchors::{AnchorRevocationAuthenticator, Ed25519Keypair, SignedMandate};
use handfest_core::ast::{MandateId, Scalar};
use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicy};
use handfest_ledger::{LedgerError, SqliteLedger};
use handfest_pep::{
    verify_mandate_envelopes, Caller, Clock, FactProvider, FactQuery, FactsUnavailable, GateCall,
    GateOutcome, Operation, ResourceGate, ViewUnavailable,
};

type Setup<T> = Result<T, Box<dyn std::error::Error>>;

const DEFINITION: &[u8] = include_bytes!("mailbox-read-v1.json");
const TENANT: &str = "acme";
/// Every grant is valid in `[VALID_FROM, VALID_UNTIL)`.
const VALID_FROM: i64 = 1_700_000_000;
const VALID_UNTIL: i64 = 4_000_000_000;

pub(crate) const READ_CODE: &str = "mail.code.read";
pub(crate) const READ_HEADERS: &str = "mail.headers.read";
pub(crate) const READ_BODY: &str = "mail.body.read";

/// What the server established about a connection before it reads a request. A real server fills it
/// from its own authentication; here the demo and the tests state it.
pub(crate) struct Session {
    pub(crate) caller: Caller,
    /// The grants that the caller presented, still unverified.
    pub(crate) grants: Vec<SignedMandate>,
}

/// One synthetic message. Each part is stored under the action that reads it.
pub(crate) struct Message {
    pub(crate) sender: String,
    pub(crate) parts: BTreeMap<&'static str, String>,
}

/// What an adapter shows to the caller. A refusal does not say why: the reason is in the ledger.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Data(String),
    /// The permitted part does not exist.
    NoSuchPart,
    Refused,
}

pub(crate) struct Server<C> {
    gate: ResourceGate<SqliteLedger<AnchorRevocationAuthenticator>, C>,
    clock: C,
    messages: BTreeMap<String, Mutex<Message>>,
    opened: Cell<u32>,
}

/// The view: the lock on one message, held from before the decision until after the use.
struct LockedMessage<'a, C> {
    message: MutexGuard<'a, Message>,
    clock: &'a C,
}

impl<C: Clock> FactProvider for LockedMessage<'_, C> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        let observed_at = self.clock.now_unix();
        let bytes: usize = self.message.parts.values().map(String::len).sum();
        let bytes = i64::try_from(bytes).map_err(|_| FactsUnavailable)?;
        let mut facts = ProfileFacts::new();
        for (field, value, unit) in [
            (
                "message.sender",
                Scalar::Str(self.message.sender.clone()),
                None,
            ),
            ("message.size", Scalar::Int(bytes), Some("bytes")),
        ] {
            let observation = ProfileObservation {
                value,
                unit: unit.map(str::to_string),
                producer: "mail.store".into(),
                resource_kind: "message".into(),
                resource_id: query.request.resource_id.clone(),
                observed_at,
                max_age_seconds: 30,
                profile: query.profile.digest(),
            };
            facts
                .insert_verified(field, observation)
                .map_err(|_| FactsUnavailable)?;
        }
        Ok(facts)
    }
}

impl<C: Clock + Clone> Server<C> {
    /// Opens the ledger at `path` with the authenticator of stored revocations. Without one, every
    /// call fails as soon as anyone records a revocation in that ledger.
    pub(crate) fn new(path: &Path, clock: C, messages: BTreeMap<String, Message>) -> Setup<Self> {
        let ledger = SqliteLedger::open(path)?
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
        let messages = messages
            .into_iter()
            .map(|(id, message)| (id, Mutex::new(message)))
            .collect();
        Ok(Self {
            gate: ResourceGate::new(policy()?, definition()?, DEFINITION, ledger, clock.clone())?,
            clock,
            messages,
            opened: Cell::new(0),
        })
    }

    /// How many messages were opened so far.
    pub(crate) fn opened(&self) -> u32 {
        self.opened.get()
    }

    /// The one way to a message. `blinding` must be fresh for each call.
    ///
    /// An error means that no use ran. It does not say that nothing was recorded.
    pub(crate) fn handle(
        &mut self,
        session: &Session,
        operation: &Operation,
        blinding: EvidenceBlinding,
    ) -> Result<Reply, LedgerError> {
        let Ok(chain) = verify_mandate_envelopes(&session.grants) else {
            self.gate.refuse_unverified(&session.caller, operation)?;
            return Ok(Reply::Refused);
        };
        let call = GateCall {
            chain: &chain,
            caller: &session.caller,
            operation,
            blinding,
        };
        // A lock that another call holds is a refusal, so this never waits.
        let open = |operation: &Operation| {
            let stored = self.messages.get(&operation.resource_id);
            let message = stored.and_then(|message| message.try_lock().ok());
            let message = message.ok_or(ViewUnavailable)?;
            self.opened.set(self.opened.get() + 1);
            Ok(LockedMessage {
                message,
                clock: &self.clock,
            })
        };
        let outcome = self.gate.enforce(call, open, |view, permit| {
            let part = view.message.parts.get(permit.operation().action.as_str());
            part.cloned().ok_or(())
        })?;
        Ok(match outcome {
            GateOutcome::Refused(_) => Reply::Refused,
            GateOutcome::Permitted { used: Ok(data), .. } => Reply::Data(data),
            GateOutcome::Permitted { used: Err(()), .. } => Reply::NoSuchPart,
        })
    }
}

/// The operation on one message. The three names come from the caller.
pub(crate) fn operation(action: &str, [mailbox, folder, message]: [&str; 3]) -> Operation {
    Operation {
        action: action.into(),
        resource_kind: "message".into(),
        resource_id: format!("mailbox/{mailbox}/{folder}/{message}"),
    }
}

fn definition() -> Setup<ProfileRef> {
    let digest = ProfileDigest::sha256(DEFINITION);
    Ok(ProfileRef::new("mailbox.read.v1", digest)?)
}

/// The operator's policy: the owner's key alone may grant access to the messages of its tenant.
fn policy() -> Setup<TrustBinding> {
    let text = format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{{"tenant": "{TENANT}", "resource_kind": "message", "resource_pattern": "mailbox/*", "actions": ["mail.*"], "owners": ["{}"], "require": []}}]}}"#,
        owner().key_id()
    );
    let policy = TrustPolicy::from_json_bytes(text.as_bytes())?;
    Ok(policy.bind(Some(TenantId::parse(TENANT)?))?)
}

/// Fixed seeds. These keys protect nothing, and every run makes the same ones.
fn owner() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x51; 32])
}

fn assistant() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x52; 32])
}

fn reader() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x53; 32])
}

/// The session of the reading agent. The owner lets its assistant read the codes and headers of one
/// mailbox. The assistant hands on `actions` for the inbox alone, for one call.
pub(crate) fn reader_session(actions: &str) -> Setup<Session> {
    let head = format!("HANDFEST v1\nPROFILE {}\n", definition()?);
    let terms = "WHERE message.sender PREFIX \"login@\"\n  AND message.size <= 4096";
    let [owner, assistant, reader] = [owner(), assistant(), reader()];
    let root = format!(
        "{head}FROM org \"acme\" (key: {})\nTO agent \"assistant\" (key: {})\nDELEGATION max 1 hop\nALLOW mail.code.read, mail.headers.read\nON message \"mailbox/pilot/*\"\n{terms}\nLIMIT 100 calls\n",
        owner.key_id(),
        assistant.key_id(),
    );
    let child = format!(
        "{head}PARENT {}\nFROM agent \"assistant\" (key: {})\nTO agent \"reader\" (key: {})\nDELEGATION max 0 hops\nALLOW {actions}\nON message \"mailbox/pilot/inbox/*\"\n{terms}\nLIMIT 1 call\n",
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

/// The synthetic mailbox of the demo and the tests.
pub(crate) fn mailbox() -> BTreeMap<String, Message> {
    let message = |id: &str, sender: &str, body: &str, code: Option<&str>| {
        let headers = format!("From: {sender}\nSubject: synthetic");
        let mut parts = BTreeMap::from([(READ_HEADERS, headers), (READ_BODY, body.to_string())]);
        if let Some(code) = code {
            parts.insert(READ_CODE, code.to_string());
        }
        let sender = sender.to_string();
        (format!("mailbox/pilot/{id}"), Message { sender, parts })
    };
    let login = "login@bank.example";
    let long = "x".repeat(5_000);
    BTreeMap::from([
        message("inbox/1", login, "Your code is 493027.", Some("493027")),
        message("inbox/2", login, "Your card has shipped.", None),
        message(
            "inbox/3",
            "news@shop.example",
            "Sale: use 111111.",
            Some("111111"),
        ),
        message("inbox/4", login, &long, Some("222222")),
        message("archive/1", login, "Your code was 384756.", Some("384756")),
    ])
}

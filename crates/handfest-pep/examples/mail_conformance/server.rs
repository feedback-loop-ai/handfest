//! The server core that both adapters share: what a caller may see is decided here, by the three
//! gates of Handfest, and nowhere else.
//!
//! Before a gate the server only refuses. A reply with data is made inside a gate's use, or from a
//! page that a gate has committed.

use std::convert::Infallible;
use std::path::Path;
use std::time::Duration;

use handfest_anchors::{AnchorRevocationAuthenticator, SignedMandate};
use handfest_core::gate::{ActionRequest, CursorKey, ListField, ListTerms, VerifiedMandate};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::TenantId;
use handfest_ledger::{LedgerError, SqliteLedger};
use handfest_pep::{
    verify_mandate_envelopes, Caller, Canceller, Clock, GateCall, GateOutcome, ListGate,
    ListGateCall, ListOutcome, ListRequest, MonotonicClock, Operation as Asked, RegistrationId,
    ResourceGate, ServerRevocations, WaitGate, WaitLimits,
};

use crate::closed::{Channel, Field, Operation, Part, Reply, Row};
use crate::events::{Events, Handle, Notes, Outlet};
use crate::fixtures::Fixtures;
use crate::identity::{canonical_address, is_folder, is_id, Directory};
use crate::store::{folder_id, last_part, Fault, Message, Store, StoreError};

pub(crate) type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;
type Setup<T> = Result<T, Box<dyn std::error::Error>>;

/// The tenant that the trust policy is bound to.
const TENANT: &str = "acme";

/// What the server established about a connection before it reads a request.
pub(crate) struct Session {
    pub(crate) caller: Caller,
    /// The grants that the caller presented, still unverified.
    pub(crate) grants: Vec<SignedMandate>,
}

/// The secrets of a server. A real one draws them unpredictably.
pub(crate) struct Secrets {
    pub(crate) cursor_key: CursorKey,
    /// Gives a fresh value for each decision.
    pub(crate) blinding: Box<dyn FnMut() -> EvidenceBlinding>,
}

/// What a request gets: a reply now, or nothing until an event or a notice.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Now(Reply),
    Waiting(Handle),
}

pub(crate) struct Server<C, M> {
    directory: Directory,
    store: Store,
    clock: C,
    reads: ResourceGate<Ledger, C>,
    lists: ListGate<Ledger, C>,
    events: Events<C, M>,
    /// Records what is refused before a gate.
    denials: Ledger,
    blinding: Box<dyn FnMut() -> EvidenceBlinding>,
    notes: Notes,
}

impl<C: Clock + Clone, M: MonotonicClock + Clone> Server<C, M> {
    /// A server with the messages of one world, on the ledger file at `path`.
    pub(crate) fn new(
        path: &Path,
        fixtures: &Fixtures,
        world: &str,
        (limits, lifetime): (WaitLimits, Duration),
        (clock, monotonic): (C, M),
        secrets: Secrets,
    ) -> Setup<Self> {
        let mailboxes = &fixtures.mailboxes;
        let directory = Directory::load(&mailboxes.mailboxes)?;
        let mut store = Store::new(mailboxes.folders.clone());
        let world = mailboxes.worlds.0.get(world).ok_or("no such world")?;
        for (id, messages) in &world.0 {
            let mailbox = directory.by_id(id).ok_or(StoreError::NoMailbox)?;
            for message in messages {
                let folder = message.folder.as_deref().ok_or("a message has no folder")?;
                store.add(mailbox, folder, message.clone())?;
            }
        }
        let tenant = TenantId::parse(TENANT)?;
        let policy = fixtures.policy.clone().bind(Some(tenant))?;
        let (profile, definition) = (&fixtures.profile, &fixtures.definition[..]);
        let gate = || {
            let (policy, ledger) = (policy.clone(), open_ledger(path)?);
            let gate =
                ResourceGate::new(policy, profile.clone(), definition, ledger, clock.clone());
            Setup::Ok(gate?)
        };
        let (reads, waiting) = (gate()?, gate()?);
        let revocations = ServerRevocations::StoredOnly;
        let waits = WaitGate::new(waiting, monotonic.clone(), limits, revocations);
        let lists = ListGate::new(
            policy,
            profile,
            definition,
            description(),
            open_ledger(path)?,
            clock.clone(),
            secrets.cursor_key,
        )?;
        Ok(Self {
            directory,
            store,
            reads,
            lists,
            events: Events::new(waits, (clock.clone(), monotonic), lifetime),
            clock,
            denials: open_ledger(path)?,
            blinding: secrets.blinding,
            notes: Notes::default(),
        })
    }

    /// Serves one request of an authenticated session. `operation` is what an adapter made of it, or
    /// none where the request states no operation.
    pub(crate) fn request(&mut self, session: &Session, operation: Option<&Operation>) -> Answer {
        let named = operation.and_then(|operation| Some((operation, well_formed(operation)?)));
        let Some((operation, address)) = named else {
            return self.refuse(session, "bad_request", Reply::BadRequest);
        };
        let tenant = session.caller.tenant.as_ref().map(ToString::to_string);
        let mailbox = self
            .directory
            .resolve(&tenant.unwrap_or_default(), &address);
        let Some(mailbox) = mailbox.map(|mailbox| mailbox.id.clone()) else {
            return self.refuse(session, "resource_unavailable", Reply::Refused);
        };
        let chain = verify_mandate_envelopes(&session.grants).ok();
        let chain = chain.as_deref();
        let (part, folder, channel) = match operation {
            Operation::Read {
                folder,
                message,
                part,
                ..
            } => {
                let id = format!("{}/{message}", folder_id(&mailbox, folder));
                let reply = self.read(session, chain, &asked(*part, id), *part);
                return self.answered(reply);
            }
            Operation::List {
                folder,
                fields,
                limit,
                term,
                cursor,
                ..
            } => {
                let request = ListRequest {
                    collection_id: folder_id(&mailbox, folder),
                    term: term.clone(),
                    fields: fields
                        .iter()
                        .map(|field| field_name(*field).into())
                        .collect(),
                    limit: *limit,
                    cursor: cursor.clone(),
                };
                let reply = self.list(session, chain, &request, fields);
                return self.answered(reply);
            }
            Operation::Wait { folder, part, .. } => (*part, folder, Channel::Answer),
            Operation::Subscribe { folder, part, .. } => (*part, folder, Channel::Stream),
        };
        let watched = asked(part, folder_id(&mailbox, folder) + "/");
        self.register(session, chain, &watched, (part, channel))
    }

    /// Records a refusal that comes before every gate, in fixed words. None is from the request.
    fn refuse(&mut self, session: &Session, reason: &str, reply: Reply) -> Answer {
        let words = ActionRequest {
            actor_key: session.caller.actor_key.clone(),
            action: "conformance.refused".into(),
            resource_kind: "unresolved".into(),
            resource_id: "unresolved".into(),
        };
        let (now, reason) = (self.clock.now_unix(), reason.to_string());
        let recorded = self.denials.record_denial(Vec::new(), &words, now, reason);
        self.answered(recorded.map(|_| reply))
    }

    /// A call of the ledger that fails is one fixed reply, whatever was asked. The gates also fail on
    /// a stored revocation that does not verify, and the refusal before every gate does not. Other
    /// damage tells requests apart too, which the reference page lists.
    fn answered(&mut self, reply: Result<Reply, LedgerError>) -> Answer {
        Answer::Now(reply.unwrap_or_else(|_| {
            self.notes.ledger_faults += 1;
            Reply::Unavailable
        }))
    }

    fn read(
        &mut self,
        session: &Session,
        chain: Option<&[VerifiedMandate]>,
        operation: &Asked,
        part: Part,
    ) -> Result<Reply, LedgerError> {
        let Some(chain) = chain else {
            self.reads.refuse_unverified(&session.caller, operation)?;
            return Ok(Reply::Refused);
        };
        let call = GateCall {
            chain,
            caller: &session.caller,
            operation,
            blinding: (self.blinding)(),
        };
        let open = |operation: &Asked| {
            let view = self.store.open(&self.clock, &operation.resource_id, part)?;
            self.notes.opened.push(operation.resource_id.clone());
            Ok(view)
        };
        let outcome = self.reads.enforce(call, open, |view, permit| {
            Ok::<_, Infallible>(Reply::Data {
                message: last_part(&permit.operation().resource_id).to_string(),
                part,
                value: view.value(),
            })
        })?;
        Ok(match outcome {
            GateOutcome::Refused(_) => Reply::Refused,
            GateOutcome::Permitted { used: Ok(data), .. } => data,
        })
    }

    fn list(
        &mut self,
        session: &Session,
        chain: Option<&[VerifiedMandate]>,
        request: &ListRequest,
        fields: &[Field],
    ) -> Result<Reply, LedgerError> {
        let outcome = if let Some(chain) = chain {
            let call = ListGateCall {
                chain,
                caller: &session.caller,
                request,
                blinding: (self.blinding)(),
            };
            let (store, clock, opened) = (&self.store, &self.clock, &mut self.notes.opened);
            self.lists.list(call, |folder: &str| {
                store.open_folder(clock, folder, opened)
            })?
        } else {
            let folder = &request.collection_id;
            self.lists.refuse_unverified(&session.caller, folder)?
        };
        let (reply, record) = match outcome {
            ListOutcome::Refused { record, .. } => (Reply::Refused, record),
            ListOutcome::Permitted { page, record } => {
                let rows = page.rows.into_iter().map(|row| {
                    let values = row.fields.into_iter().map(|(_, value)| value);
                    Row {
                        message: last_part(&row.id).to_string(),
                        fields: fields.iter().copied().zip(values).collect(),
                    }
                });
                let (rows, next) = (rows.collect(), page.next);
                (Reply::Page { rows, next }, record)
            }
        };
        let left_out = record.left_out.into_iter();
        let left_out = left_out.map(|row| (row.row_id, row.cause.to_string()));
        self.notes.left_out.extend(left_out);
        Ok(reply)
    }

    fn register(
        &mut self,
        session: &Session,
        chain: Option<&[VerifiedMandate]>,
        watched: &Asked,
        shown: (Part, Channel),
    ) -> Answer {
        let Some(chain) = chain else {
            let refused = self.reads.refuse_unverified(&session.caller, watched);
            return self.answered(refused.map(|_| Reply::Refused));
        };
        let call = GateCall {
            chain,
            caller: &session.caller,
            operation: watched,
            blinding: (self.blinding)(),
        };
        let registered = self.events.register(call, shown, &mut self.notes);
        registered.map_or_else(Answer::Now, Answer::Waiting)
    }

    /// A message arrives in a folder of the mailbox with the ID `mailbox`. It is stored, and then
    /// offered to the registrations that it concerns.
    pub(crate) fn arrive(
        &mut self,
        mailbox: &str,
        folder: &str,
        message: Message,
        outlet: &mut dyn Outlet,
    ) -> Result<(), StoreError> {
        let mailbox = self.directory.by_id(mailbox);
        let mailbox = mailbox.ok_or(StoreError::NoMailbox)?;
        let id = self.store.add(mailbox, folder, message)?;
        let (store, blinding) = (&self.store, &mut self.blinding);
        self.events
            .offer(store, &id, blinding, outlet, &mut self.notes);
        Ok(())
    }

    /// The server's regular check of everything that waits. A server runs it at least once in each
    /// maximum revocation age.
    pub(crate) fn tick(&mut self, outlet: &mut dyn Outlet) {
        self.events
            .tick(&mut self.blinding, outlet, &mut self.notes);
    }

    /// Changes what the server's own fact source says of one message, or takes the change back.
    pub(crate) fn set_fault(&mut self, resource_id: &str, fact: &str, fault: Option<Fault>) {
        self.store.set_fault(resource_id, fact, fault);
    }

    /// Has `hook` run on every observation of the fact source.
    pub(crate) fn on_observe(&mut self, hook: Box<dyn Fn()>) {
        self.store.on_observe(hook);
    }

    /// What was noted since the last time.
    pub(crate) fn take_notes(&mut self) -> Notes {
        std::mem::take(&mut self.notes)
    }

    /// The means to cancel one registration that is open or waits for its notice.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "a test alone cancels, to show that a push is written inside its use"
        )
    )]
    pub(crate) fn canceller(&self, handle: Handle) -> Option<(Canceller, RegistrationId)> {
        self.events.canceller(handle)
    }
}

/// The one form of the address, if every name of the operation has an accepted form and a list asks
/// for more than references.
///
/// A list gate judges the asked fields alone. Rows of references alone would therefore show a caller
/// of codes the messages that have none.
fn well_formed(operation: &Operation) -> Option<String> {
    let (address, folder) = match operation {
        Operation::List { fields, .. }
            if !fields.is_empty() && fields.iter().all(|field| *field == Field::Ref) =>
        {
            return None;
        }
        Operation::Read {
            address,
            folder,
            message,
            ..
        } => is_id(message).then_some((address, folder))?,
        Operation::List {
            address, folder, ..
        }
        | Operation::Wait {
            address, folder, ..
        }
        | Operation::Subscribe {
            address, folder, ..
        } => (address, folder),
    };
    canonical_address(address).filter(|_| is_folder(folder))
}

/// The action that reads a part of a message, on `resource_id`.
fn asked(part: Part, resource_id: String) -> Asked {
    let action = match part {
        Part::Code => "mail.code.read",
        Part::Headers => "mail.headers.read",
        Part::Body | Part::Preview => "mail.body.read",
    };
    Asked {
        action: action.into(),
        resource_kind: "message".into(),
        resource_id,
    }
}

const fn field_name(field: Field) -> &'static str {
    match field {
        Field::Code => "code",
        Field::Headers => "headers",
        Field::Body => "body",
        Field::Preview => "preview",
        Field::Ref => "ref",
    }
}

/// Which fields a list can show, and which action each is read under.
fn description() -> ListTerms {
    let field = |field, action: &str, searchable| ListField {
        name: field_name(field).into(),
        action: action.into(),
        searchable,
    };
    ListTerms {
        list_action: "mail.message.search".into(),
        collection_kind: "folder".into(),
        row_kind: "message".into(),
        fields: vec![
            field(Field::Body, "mail.body.read", true),
            field(Field::Code, "mail.code.read", true),
            field(Field::Headers, "mail.headers.read", true),
            field(Field::Preview, "mail.body.read", true),
            field(Field::Ref, "mail.ref.read", false),
        ],
        order_field: field_name(Field::Ref).into(),
        count_field: None,
    }
}

/// Without the authenticator every call fails once anyone records a revocation in the ledger.
pub(crate) fn open_ledger(path: &Path) -> Result<Ledger, LedgerError> {
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    Ok(SqliteLedger::open(path)?.with_revocation_authenticator(authenticator))
}

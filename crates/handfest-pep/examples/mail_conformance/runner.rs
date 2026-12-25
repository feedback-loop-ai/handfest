//! Replays the case table through one adapter at a time, and compares.
//!
//! It stands for everything around the server: the callers, their connections, the clocks and the
//! person who revokes. Each case has a server and a ledger of its own. It reaches an adapter through
//! [`Adapter`] and [`Client`] alone.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use handfest_anchors::{verify_revocation, SignedMandate, SignedRevocation};
use handfest_core::gate::CursorKey;
use handfest_core::receipt::{EvidenceBlinding, EvidenceState, ReceiptV2, VerdictV2};
use handfest_core::receipt::{ReceiptCursor, ReceiptInput};
use handfest_core::trust::TenantId;
use handfest_ledger::SqliteLedger;
use handfest_pep::{Caller, Clock, MonotonicClock, WaitLimits};
use tempfile::TempDir;

use crate::client::Client;
use crate::closed::{Adapter, Channel, Operation, Reply};
use crate::events::{Handle, Outlet};
use crate::fixtures::{FixtureError, Fixtures};
use crate::identity::Directory;
use crate::server::{open_ledger, Answer, Ledger, Secrets, Server, Session};
use crate::table::{
    Act, Action, Advance, Asked, Case, CursorSpec, Expected, Point, Record, Request, Start, Step,
    Table, Told, Verdict,
};

/// The table with the fixtures that it uses.
pub(crate) struct Suite {
    pub(crate) table: Table,
    pub(crate) fixtures: Fixtures,
}

impl Suite {
    pub(crate) fn load(dir: &Path) -> Result<Self, FixtureError> {
        let table = Table::load(dir)?;
        let fixtures = Fixtures::load(dir, table.profile.reference()?)?;
        Ok(Self { table, fixtures })
    }
}

/// One step of one case on one adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct At {
    pub(crate) case: String,
    pub(crate) adapter: String,
    /// From zero, or none for the case as a whole.
    pub(crate) step: Option<usize>,
}

/// Why a replay failed. None of these quotes what a message or a reply holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunError {
    /// What is named here is not what the table states.
    Mismatch(At, &'static str),
    /// The two adapters did not do the same.
    Disagreement(At, &'static str),
    /// The client of the adapter cannot write this operation.
    Unsupported(At),
    /// A case, a step or a point inside a step did not happen.
    NotRun(At),
    /// The table names what the fixtures do not hold, or the ledger file cannot be used.
    Setup(At, &'static str),
}

impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on {}", self.case, self.adapter)?;
        match self.step {
            Some(step) => write!(f, ", step {step}"),
            None => Ok(()),
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch(at, what) => write!(f, "{at}: other {what} than the table states"),
            Self::Disagreement(at, what) => write!(f, "{at}: the adapters differ in {what}"),
            Self::Unsupported(at) => write!(f, "{at}: the client cannot write the operation"),
            Self::NotRun(at) => write!(f, "{at}: not run"),
            Self::Setup(at, what) => write!(f, "{at}: {what}"),
        }
    }
}

impl std::error::Error for RunError {}

/// Everything that one case did on one adapter.
pub(crate) struct Run {
    pub(crate) case: String,
    pub(crate) adapter: String,
    pub(crate) steps: Vec<Trace>,
    /// Holds the ledger until a test has read it.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the tests alone search the ledger's files")
    )]
    pub(crate) ledger_dir: TempDir,
}

/// What one step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Trace {
    /// What the adapter made of the request, if the step was one.
    pub(crate) operation: Option<Option<Operation>>,
    pub(crate) sent: Vec<Sent>,
    pub(crate) receipts: Vec<Receipt>,
    pub(crate) left_out: Vec<(String, String)>,
    pub(crate) opened: Vec<String>,
    /// The name of the request that opened the registration, and the cause.
    pub(crate) endings: Vec<(String, String)>,
    pub(crate) withheld: Vec<(String, String)>,
}

/// What one caller got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sent {
    /// The name of the request.
    pub(crate) to: String,
    pub(crate) session: String,
    /// Exactly what the adapter wrote.
    pub(crate) written: String,
    /// The same without the framing of the transport.
    pub(crate) body: String,
    /// The cursor that the core made for this page.
    pub(crate) cursor: Option<String>,
}

/// One decision as the ledger holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub(crate) bytes: Vec<u8>,
    pub(crate) reason: Option<String>,
}

/// The two clocks, what is to happen once inside the current step, and the runner's own handle of
/// the ledger. The hooks of the server share it.
struct World {
    wall: Cell<i64>,
    monotonic: Cell<Duration>,
    pending: RefCell<Option<(Point, Act)>>,
    /// The fact source was asked, so the next reading is the one inside the transaction.
    observed: Cell<bool>,
    revocations: BTreeMap<String, SignedRevocation>,
    ledger: RefCell<Ledger>,
    revocation_failed: Cell<bool>,
}

impl World {
    /// Does what the step asks for at `point`, the first time that it is reached.
    fn reach(&self, point: Point) {
        let due = self.pending.borrow_mut().take_if(|(at, _)| *at == point);
        match due {
            Some((_, Act::Advance(by))) => self.advance(by),
            Some((_, Act::Revoke(name))) => self.revoke(&name),
            None => {}
        }
    }

    fn advance(&self, by: Advance) {
        self.wall.set(self.wall.get() + by.wall_seconds);
        let nanos = Duration::from_nanos(by.monotonic_nanos.unsigned_abs());
        let now = self.monotonic.get();
        self.monotonic.set(if by.monotonic_nanos < 0 {
            now.saturating_sub(nanos)
        } else {
            now + nanos
        });
    }

    fn revoke(&self, name: &str) {
        let signed = self.revocations.get(name);
        let verified = signed.and_then(|signed| verify_revocation(signed).ok());
        let recorded = signed.zip(verified).is_some_and(|(signed, verified)| {
            let mut ledger = self.ledger.borrow_mut();
            let recorded = ledger.record_revocation(&verified, &signed.signature_hex);
            recorded.is_ok()
        });
        if !recorded {
            self.revocation_failed.set(true);
        }
    }
}

#[derive(Clone)]
struct Wall(Rc<World>);

impl Clock for Wall {
    fn now_unix(&self) -> i64 {
        self.0.wall.get()
    }
}

#[derive(Clone)]
struct Monotonic(Rc<World>);

impl MonotonicClock for Monotonic {
    fn monotonic_now(&self) -> Duration {
        let now = self.0.monotonic.get();
        if self.0.observed.take() {
            self.0.reach(Point::Commit);
        }
        now
    }
}

/// One request as its connection remembers it.
struct Connection<'a, I> {
    request: &'a Request,
    number: usize,
    id: I,
}

/// The connections of one adapter. A push is framed and written while the gate's use runs.
struct Connections<'a, A: Adapter, C> {
    adapter: &'a A,
    client: &'a C,
    world: Rc<World>,
    waiting: BTreeMap<Handle, Connection<'a, A::Id>>,
    /// Each with the number of its request.
    sent: Vec<(usize, Sent)>,
}

impl<A, C> Connections<'_, A, C>
where
    A: Adapter,
    C: Client<Input = A::Input, Output = A::Output>,
{
    fn write(&self, to: &Connection<'_, A::Id>, channel: Channel, reply: &Reply) -> (usize, Sent) {
        let written = self.adapter.frame(&to.id, channel, reply);
        let written = self.client.written(&written);
        let cursor = match reply {
            Reply::Page { next, .. } => next.clone(),
            _ => None,
        };
        let sent = Sent {
            to: to.request.name.clone(),
            session: to.request.session.clone(),
            body: self.client.body(&written),
            written,
            cursor,
        };
        (to.number, sent)
    }

    fn named(&self, notes: Vec<(Handle, String)>) -> Vec<(String, String)> {
        let name = |handle: &Handle| self.waiting[handle].request.name.clone();
        let notes = notes.into_iter();
        notes.map(|(of, cause)| (name(&of), cause)).collect()
    }
}

impl<A, C> Outlet for Connections<'_, A, C>
where
    A: Adapter,
    C: Client<Input = A::Input, Output = A::Output>,
{
    fn send(&mut self, handle: Handle, channel: Channel, reply: &Reply) {
        let sent = self.write(&self.waiting[&handle], channel, reply);
        self.sent.push(sent);
        self.world.reach(Point::Use);
    }
}

/// One case on one adapter while it runs.
struct Replay<'a, A: Adapter, C> {
    suite: &'a Suite,
    case: &'a Case,
    adapter: &'a str,
    server: Server<Wall, Monotonic>,
    connections: Connections<'a, A, C>,
    /// What each numbered request asked, for the bytes that its replies must have.
    asked: BTreeMap<usize, &'a Asked>,
    /// The cursor of the page that each named request got.
    cursors: BTreeMap<&'a str, String>,
    path: PathBuf,
    recorded: usize,
}

/// Replays `case` through `adapter`, which is called `name`, and compares every step with the
/// table. `client` writes the requests and the bytes that the replies must have.
pub(crate) fn run<A, C>(
    suite: &Suite,
    case: &Case,
    name: &str,
    (adapter, client): (&A, &C),
) -> Result<Run, RunError>
where
    A: Adapter,
    C: Client<Input = A::Input, Output = A::Output>,
{
    let setup = |what| RunError::Setup(whole(&case.id, name), what);
    let ledger_dir = TempDir::new().map_err(|_| setup("no directory for its ledger"))?;
    let path = ledger_dir.path().join("ledger.sqlite");
    let ledger = open_ledger(&path).map_err(|_| setup("no ledger"))?;
    let start = &suite.table.start;
    let world = Rc::new(World {
        wall: Cell::new(start.time),
        monotonic: Cell::new(Duration::from_secs(start.monotonic_seconds)),
        pending: RefCell::new(None),
        observed: Cell::new(false),
        revocations: suite.fixtures.revocations.clone(),
        ledger: RefCell::new(ledger),
        revocation_failed: Cell::new(false),
    });
    let server = server(suite, &case.world, &world, &path);
    let mut server = server.map_err(|_| setup("no server for its world"))?;
    let hook = Rc::clone(&world);
    server.on_observe(Box::new(move || {
        hook.observed.set(true);
        hook.reach(Point::Observation);
    }));
    let mut replay = Replay {
        suite,
        case,
        adapter: name,
        server,
        connections: Connections {
            adapter,
            client,
            world,
            waiting: BTreeMap::new(),
            sent: Vec::new(),
        },
        asked: BTreeMap::new(),
        cursors: BTreeMap::new(),
        path,
        recorded: 0,
    };
    let steps = case.steps.iter().enumerate();
    let steps = steps.map(|(number, step)| replay.step(number, step));
    Ok(Run {
        case: case.id.clone(),
        adapter: name.into(),
        steps: steps.collect::<Result<_, _>>()?,
        ledger_dir,
    })
}

type Built = Result<Server<Wall, Monotonic>, Box<dyn std::error::Error>>;

/// A server whose secrets are the same in every run, so that two runs seal equal bytes.
fn server(suite: &Suite, messages: &str, world: &Rc<World>, path: &Path) -> Built {
    let Start {
        max_open,
        max_open_per_caller,
        max_lifetime_seconds,
        max_revocation_age_seconds,
        ..
    } = suite.table.start;
    let limits = WaitLimits::new(max_open, max_open_per_caller, max_lifetime_seconds)?;
    let limits = limits.with_max_revocation_age(max_revocation_age_seconds)?;
    let mut drawn = 0_u64;
    let blinding = move || {
        drawn += 1;
        let mut value = [0; 32];
        value[..8].copy_from_slice(&drawn.to_be_bytes());
        EvidenceBlinding::new(value)
    };
    let secrets = Secrets {
        cursor_key: CursorKey::new([7; 32]),
        blinding: Box::new(blinding),
    };
    Server::new(
        path,
        &suite.fixtures,
        messages,
        (limits, Duration::from_secs(max_lifetime_seconds)),
        (Wall(Rc::clone(world)), Monotonic(Rc::clone(world))),
        secrets,
    )
}

impl<'a, A, C> Replay<'a, A, C>
where
    A: Adapter,
    C: Client<Input = A::Input, Output = A::Output>,
{
    fn at(&self, step: usize) -> At {
        At {
            step: Some(step),
            ..whole(&self.case.id, self.adapter)
        }
    }

    fn step(&mut self, number: usize, step: &'a Step) -> Result<Trace, RunError> {
        let world = Rc::clone(&self.connections.world);
        world.pending.replace(step.during.clone());
        world.observed.set(false);
        let at = self.at(number);
        let file = |_| RunError::Setup(at.clone(), "its ledger file cannot be used");
        let operation = if step.ledger_fault {
            let intact = fs::read(&self.path).map_err(file)?;
            fs::write(&self.path, vec![0; intact.len()]).map_err(file)?;
            let operation = self.perform(number, &step.action)?;
            fs::write(&self.path, intact).map_err(file)?;
            operation
        } else {
            self.perform(number, &step.action)?
        };
        if world.revocation_failed.get() {
            return Err(RunError::Setup(at, "the revocation is not recorded"));
        }
        if world.pending.take().is_some() {
            return Err(RunError::NotRun(at));
        }
        self.finish(number, step, operation)
    }

    /// Does the one action of a step, and gives what the adapter made of it if it is a request.
    fn perform(
        &mut self,
        number: usize,
        action: &'a Action,
    ) -> Result<Option<Option<Operation>>, RunError> {
        let at = self.at(number);
        match action {
            Action::Request(request) => return self.request(at, number, request).map(Some),
            Action::Arrive(arrival) => {
                let (mailbox, folder) = (&arrival.mailbox, &arrival.folder);
                let message = arrival.message.clone();
                let connections = &mut self.connections;
                let arrived = self.server.arrive(mailbox, folder, message, connections);
                arrived.map_err(|_| RunError::Setup(at, "the message cannot arrive"))?;
            }
            Action::Tick => self.server.tick(&mut self.connections),
            Action::Advance(by) => self.connections.world.advance(*by),
            Action::Revoke(name) => self.connections.world.revoke(name),
            Action::Fault(on) => {
                let fault = Some(on.fault);
                self.server.set_fault(&on.resource, &on.fact, fault);
            }
            Action::ClearFault(of) => self.server.set_fault(&of.resource, &of.fact, None),
            Action::Load(load) => {
                let refused = &self.suite.fixtures.mailboxes.refused_directories.0;
                let directory = refused.get(&load.directory);
                let directory = directory
                    .ok_or_else(|| RunError::Setup(at.clone(), "there is no such directory"))?;
                let refusal = Directory::load(directory).err();
                if refusal.map(|refusal| format!("{refusal:?}")).as_ref() != Some(&load.refusal) {
                    return Err(RunError::Mismatch(at, "refusal"));
                }
            }
        }
        Ok(None)
    }

    fn request(
        &mut self,
        at: At,
        number: usize,
        request: &'a Request,
    ) -> Result<Option<Operation>, RunError> {
        let setup = |what| RunError::Setup(at.clone(), what);
        let session = self.session(request);
        let session = session.ok_or_else(|| setup("there is no such session"))?;
        let cursor = match &request.operation {
            Asked::List(list) => list.cursor.as_ref(),
            Asked::Read(_) | Asked::Wait(_) | Asked::Subscribe(_) => None,
        };
        let cursor = match cursor {
            Some(CursorSpec::Of(name)) => {
                let cursor = self.cursors.get(name.as_str()).map(String::as_str);
                Some(cursor.ok_or_else(|| setup("there is no such cursor"))?)
            }
            Some(CursorSpec::Text(text)) => Some(&**text),
            None => None,
        };
        let (connections, asked) = (&mut self.connections, &request.operation);
        let tamper = request.tamper.as_ref();
        let input = connections.client.request(number, asked, cursor, tamper);
        let input = input.ok_or(RunError::Unsupported(at))?;
        let (id, operation) = connections.adapter.parse(&input);
        let connection = Connection {
            request,
            number,
            id,
        };
        let is_same = match tamper {
            Some(_) => operation.is_none(),
            None => operation == Some(asked.operation(cursor)),
        };
        if !is_same {
            return Err(RunError::Mismatch(self.at(number), "operation"));
        }
        self.asked.insert(number, asked);
        match self.server.request(&session, operation.as_ref()) {
            Answer::Now(reply) => {
                let sent = connections.write(&connection, Channel::Answer, &reply);
                if let Some(cursor) = &sent.1.cursor {
                    self.cursors.insert(&request.name, cursor.clone());
                }
                connections.sent.push(sent);
            }
            Answer::Waiting(handle) => {
                connections.waiting.insert(handle, connection);
            }
        }
        Ok(operation)
    }

    /// The session as the server's authentication would establish it.
    fn session(&self, request: &Request) -> Option<Session> {
        let spec = self.suite.table.sessions.0.get(&request.session)?;
        let fixtures = &self.suite.fixtures;
        let grants = spec.grants.iter().map(|name| {
            let grant = fixtures.grants.get(name)?.clone();
            let is_damaged = spec.damaged.contains(name);
            Some(if is_damaged { damaged(grant) } else { grant })
        });
        Some(Session {
            caller: Caller {
                actor_key: fixtures.keys.get(&spec.key)?.clone(),
                tenant: Some(TenantId::parse(&spec.tenant).ok()?),
            },
            grants: grants.collect::<Option<_>>()?,
        })
    }

    /// Takes everything that the step left behind and compares it with the table.
    fn finish(
        &mut self,
        number: usize,
        step: &Step,
        operation: Option<Option<Operation>>,
    ) -> Result<Trace, RunError> {
        let at = self.at(number);
        let mismatch = |what| RunError::Mismatch(at.clone(), what);
        let decisions = SqliteLedger::open_read_only(&self.path);
        let decisions = decisions.and_then(|ledger| ledger.list_receipts());
        let decisions = decisions.map_err(|_| mismatch("ledger"))?;
        let mut chain = ReceiptCursor::new();
        let mut receipts = Vec::new();
        for decision in &decisions {
            let receipt = decision.receipt().as_v2();
            let bytes = receipt.ok_or_else(|| mismatch("receipt version"))?.encode();
            // Its hash is made again from its bytes, and its previous hash is that of the last.
            let linked = chain.append(ReceiptInput::V2(&bytes));
            linked.map_err(|_| mismatch("receipt chain"))?;
            let reason = decision.reason().map(str::to_string);
            receipts.push(Receipt { bytes, reason });
        }
        let receipts = receipts.split_off(self.recorded);
        self.recorded = decisions.len();

        let notes = self.server.take_notes();
        let (numbers, sent): (Vec<_>, _) = self.connections.sent.drain(..).unzip();
        let trace = Trace {
            operation,
            sent,
            receipts,
            left_out: notes.left_out,
            opened: notes.opened,
            endings: self.connections.named(notes.endings),
            withheld: self.connections.named(notes.withheld),
        };
        if notes.ledger_faults != u32::from(step.ledger_fault) {
            return Err(mismatch("ledger failures"));
        }
        let (fixtures, expected) = (&self.suite.fixtures, &step.expected);
        self.replies(expected, &trace.sent, &numbers)
            .and_then(|()| records(fixtures, &expected.records, &trace.receipts))
            .and_then(|()| noted(expected, &trace))
            .map_err(mismatch)?;
        Ok(trace)
    }

    /// Every reply, in order, against the bytes that the client expects for it.
    fn replies(
        &self,
        expected: &Expected,
        sent: &[Sent],
        numbers: &[usize],
    ) -> Result<(), &'static str> {
        if expected.replies.len() != sent.len() {
            return Err("number of replies");
        }
        for ((stated, sent), request) in expected.replies.iter().zip(sent).zip(numbers) {
            let has_next = matches!(&stated.reply, Told::Page(page) if page.next);
            if stated.to != sent.to || has_next != sent.cursor.is_some() {
                return Err("caller or cursor");
            }
            let (asked, cursor) = (self.asked[request], sent.cursor.as_deref());
            let client = self.connections.client;
            if client.expected(*request, asked, &stated.reply, cursor) != sent.written {
                return Err("reply");
            }
        }
        Ok(())
    }
}

fn whole(case: &str, adapter: &str) -> At {
    At {
        case: case.into(),
        adapter: adapter.into(),
        step: None,
    }
}

/// The grant with the last character of its signature changed, as the format states it.
fn damaged(mut grant: SignedMandate) -> SignedMandate {
    let last = grant.signature_hex.pop();
    let other = if last == Some('0') { '1' } else { '0' };
    grant.signature_hex.push(other);
    grant
}

/// Compares the notes, which state no more than names, resource IDs and causes.
fn noted(expected: &Expected, trace: &Trace) -> Result<(), &'static str> {
    let left_out = expected.left_out.iter();
    let left_out = left_out.map(|row| (&row.resource, &row.cause));
    if !left_out.eq(trace.left_out.iter().map(|(row, cause)| (row, cause))) {
        return Err("left-out rows");
    }
    if expected.opened != trace.opened {
        return Err("opened messages");
    }
    let endings = expected.endings.iter().map(|end| (&end.of, &end.cause));
    if !endings.eq(trace.endings.iter().map(|(of, cause)| (of, cause))) {
        return Err("endings");
    }
    Ok(())
}

/// Compares every receipt and its reason with the record that the table states.
fn records(
    fixtures: &Fixtures,
    expected: &[Record],
    receipts: &[Receipt],
) -> Result<(), &'static str> {
    if expected.len() != receipts.len() {
        return Err("number of records");
    }
    for (stated, found) in expected.iter().zip(receipts) {
        let receipt = ReceiptV2::decode(&found.bytes).map_err(|_| "receipt")?;
        let (verdict, code) = match receipt.verdict() {
            VerdictV2::Permit => (Verdict::Permit, None),
            VerdictV2::Deny(code) => (Verdict::Deny, Some(code.name())),
        };
        if (stated.verdict, stated.code.as_deref()) != (verdict, code) {
            return Err("verdict or code");
        }
        if stated.reason.as_ref().map(|text| filled(text, fixtures)) != found.reason {
            return Err("reason");
        }
        let id = |name| fixtures.grant_ids.get(name);
        let is_same = fixtures.keys.get(&stated.actor) == Some(receipt.actor_key())
            && stated.action == receipt.action()
            && stated.kind == receipt.resource_kind()
            && stated.resource == receipt.resource_id()
            && stated.time == receipt.timestamp()
            && stated.evaluated == matches!(receipt.evidence(), EvidenceState::Evaluated(_))
            && stated
                .grants
                .iter()
                .map(id)
                .eq(receipt.chain_ids().iter().map(Some));
        if !is_same {
            return Err("record");
        }
        // A receipt states its charges in the order of the grants' IDs.
        let charged = stated.charged.iter().map(|name| (id(name).copied(), 1));
        let charged: BTreeMap<_, _> = charged.collect();
        let charges = receipt.charges().iter();
        let charges = charges.map(|charge| (Some(charge.mandate_id()), charge.calls()));
        if charged != charges.collect() {
            return Err("charges");
        }
    }
    Ok(())
}

/// The reason with the published IDs in place of their names.
fn filled(text: &str, fixtures: &Fixtures) -> String {
    let mut text = text.replace("{policy}", &fixtures.policy.id().to_string());
    let mut fill = |kind: &str, name: &String, id: String| {
        text = text.replace(&format!("{{{kind}:{name}}}"), &id);
    };
    for (name, id) in &fixtures.grant_ids {
        fill("mandate", name, id.to_string());
    }
    for (name, id) in &fixtures.revocation_ids {
        fill("revocation", name, id.to_string());
    }
    for (name, key) in &fixtures.keys {
        fill("key", name, key.to_string());
    }
    text
}

/// Compares the runs of one case on two adapters, step by step.
pub(crate) fn agree(one: &Run, other: &Run) -> Result<(), RunError> {
    let at = |step| At {
        step: Some(step),
        ..whole(&one.case, &format!("{} and {}", one.adapter, other.adapter))
    };
    let bodies = |trace: &Trace| -> Vec<_> {
        let sent = trace.sent.iter();
        sent.map(|sent| (sent.to.clone(), sent.body.clone(), sent.cursor.clone()))
            .collect()
    };
    for (step, (one, other)) in one.steps.iter().zip(&other.steps).enumerate() {
        let differs = [
            (one.operation != other.operation, "operations"),
            (bodies(one) != bodies(other), "replies"),
            (one.receipts != other.receipts, "receipts"),
            (one.left_out != other.left_out, "left-out rows"),
            (one.opened != other.opened, "opened messages"),
            (one.endings != other.endings, "endings"),
            (one.withheld != other.withheld, "withheld events"),
        ];
        if let Some((_, what)) = differs.into_iter().find(|(differs, _)| *differs) {
            return Err(RunError::Disagreement(at(step), what));
        }
    }
    if one.steps.len() == other.steps.len() {
        Ok(())
    } else {
        let shorter = one.steps.len().min(other.steps.len());
        Err(RunError::Disagreement(at(shorter), "steps"))
    }
}

/// Requires every step of every case on each of `adapters`, and from a case that repeats the
/// replies of another one the same bytes at each step.
pub(crate) fn complete(table: &Table, adapters: &[&str], runs: &[&Run]) -> Result<(), RunError> {
    let find = |case: &str, adapter: &str| {
        let mut runs = runs.iter();
        let run = runs.find(|run| run.case == case && run.adapter == adapter);
        let run = run.copied();
        run.ok_or_else(|| RunError::NotRun(whole(case, adapter)))
    };
    let written = |trace: &Trace| -> Vec<_> {
        let sent = trace.sent.iter();
        sent.map(|sent| sent.written.clone()).collect()
    };
    for case in &table.cases {
        for adapter in adapters {
            let run = find(&case.id, adapter)?;
            let at = |step| At {
                step: Some(step),
                ..whole(&case.id, adapter)
            };
            if run.steps.len() != case.steps.len() {
                return Err(RunError::NotRun(at(run.steps.len())));
            }
            let Some(twin) = &case.same_replies_as else {
                continue;
            };
            let twin = find(twin, adapter)?;
            let mut steps = run.steps.iter().zip(&twin.steps);
            if let Some(step) = steps.position(|(one, other)| written(one) != written(other)) {
                return Err(RunError::Mismatch(
                    at(step),
                    "bytes than those of the case that it repeats, which is not what",
                ));
            }
        }
    }
    Ok(())
}

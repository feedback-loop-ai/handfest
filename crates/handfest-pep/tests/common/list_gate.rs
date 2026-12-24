//! A server's side of the list gate, shared by several test programs (HF-204): the signed delegated
//! chain, definition, description, policy, ledger file, clock and a view that records what it is
//! asked and answers it by row and by action.
//!
//! Included by path. Keys are disposable and all data is synthetic.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::LazyLock;

use handfest_anchors::{
    sign_revocation_with, verify_revocation, AnchorRevocationAuthenticator, Ed25519Keypair,
    SignedMandate,
};
use handfest_core::ast::{ActorDecl, Decimal, KeyId, MandateId, Scalar};
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::gate::{
    CursorKey, LeftOut, ListField, ListPage, ListRefusal, ListTerms, RevocationSnapshot, RowCause,
    VerifiedMandate, VerifiedRevocation,
};
use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef};
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicy};
use handfest_core::ActorKind;
use handfest_ledger::{LedgerError, ListLedger, ResourceLedger, SqliteLedger};
use handfest_pep::{
    verify_mandate_envelopes, Caller, Clock, FactProvider, FactQuery, FactsUnavailable, GateCall,
    GateOutcome, ListGate, ListGateCall, ListOutcome, ListRecord, ListRequest, ListView, Operation,
    ResourceGate, ViewUnavailable,
};

/// Every proof window is `[START, END)`.
pub(crate) const START: i64 = 1_700_000_000;
pub(crate) const END: i64 = 4_000_000_000;
pub(crate) const NOW: i64 = 1_795_600_000;
pub(crate) const FOLDER: &str = "box/in";

pub(crate) const SEARCH: &str = "mail.search";
pub(crate) const CODE: &str = "mail.code.read";
pub(crate) const BODY: &str = "mail.body.read";
pub(crate) const DATE: &str = "mail.date.read";
/// Everything that a server of this definition can be asked, on every row.
pub(crate) const ALL: &str = "ALLOW mail.*\nON folder \"box/*\", message \"box/*\"";

pub(crate) type FileLedger = SqliteLedger<AnchorRevocationAuthenticator>;

/// The definition, with `more` numbered field actions beside the ordinary ones.
pub(crate) fn definition(more: usize) -> String {
    let more: String = (0..more)
        .map(|at| {
            format!(
                r#""mail.f{at:02}.read": {{ "meaning": "Read", "resource_kinds": ["message"] }}, "#
            )
        })
        .collect();
    format!(
        r#"{{
  "schema": "handfest.domain-profile/v1", "id": "box.v1",
  "actions": {{ {more}
    "mail.body.read": {{ "meaning": "Read one body", "resource_kinds": ["message"] }},
    "mail.code.read": {{ "meaning": "Read one code", "resource_kinds": ["message"] }},
    "mail.date.read": {{ "meaning": "Read one date", "resource_kinds": ["message"] }},
    "mail.search": {{ "meaning": "List one folder", "resource_kinds": ["folder"] }}
  }},
  "resources": {{
    "folder": {{ "meaning": "One folder", "id_scope": "box/*" }},
    "message": {{ "meaning": "One message", "id_scope": "box/*" }}
  }},
  "facts": {{
    "context.time": {{ "meaning": "Trusted gate time", "type": "timestamp", "unit": null, "producers": ["handfest.clock"] }},
    "message.cost": {{ "meaning": "Price", "type": "decimal", "unit": "USD", "producers": ["store"] }},
    "message.count": {{ "meaning": "One for each message", "type": "decimal", "unit": "rows", "producers": ["store"] }},
    "message.label": {{ "meaning": "Label", "type": "str", "unit": null, "producers": ["index", "store"] }},
    "message.released": {{ "meaning": "Released for the asked action", "type": "bool", "unit": null, "producers": ["store"], "max_age_seconds": 300 }}
  }}
}}"#
    )
}

/// The key of the caller. Making one takes too long to do it for each question.
static ACTOR: LazyLock<KeyId> = LazyLock::new(|| key(3).key_id());

thread_local! {
    /// Every chain that was signed and verified, by what it was made from.
    static SIGNED: RefCell<BTreeMap<String, Vec<VerifiedMandate>>> = const { RefCell::new(BTreeMap::new()) };
}

pub(crate) fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

pub(crate) fn dec(value: &str) -> Scalar {
    Scalar::Decimal(Decimal::parse(value).unwrap())
}

/// What the store says of one field.
#[derive(Clone)]
pub(crate) enum Said {
    Value(Scalar),
    Unknown,
}

/// Everything the store says of a row for one action, or that it cannot answer.
pub(crate) type Reply = Option<BTreeMap<&'static str, Said>>;

#[derive(Clone)]
pub(crate) struct Mail {
    pub(crate) id: String,
    pub(crate) values: BTreeMap<String, String>,
    /// The answer for every action that `other` does not name.
    pub(crate) reply: Reply,
    pub(crate) other: BTreeMap<String, Reply>,
    /// When the store read its facts, or 0 for the time of the question.
    pub(crate) read_at: i64,
    /// Fields of which a second source says something else.
    pub(crate) disputed: Vec<&'static str>,
}

impl Mail {
    /// A released `signin` message.
    pub(crate) fn new(name: &str, date: &str) -> Self {
        let values = [
            ("code", format!("code-{name}")),
            ("body", format!("body of {name}")),
            ("date", date.to_string()),
        ];
        let facts = [
            ("message.released", Scalar::Bool(true)),
            ("message.label", Scalar::Str("signin".into())),
            ("message.count", dec("1.0")),
            ("message.cost", dec("1.5")),
        ];
        Self {
            id: format!("{FOLDER}/{name}"),
            values: values.map(|(name, value)| (name.into(), value)).into(),
            reply: Some(facts.map(|(name, value)| (name, Said::Value(value))).into()),
            other: BTreeMap::new(),
            read_at: 0,
            disputed: Vec::new(),
        }
    }

    pub(crate) fn value(mut self, field: &str, value: &str) -> Self {
        self.values.insert(field.into(), value.into());
        self
    }

    pub(crate) fn without(mut self, field: &str) -> Self {
        self.values.remove(field);
        self
    }

    pub(crate) fn at(mut self, id: &str) -> Self {
        self.id = id.into();
        self
    }

    pub(crate) fn conflicts(mut self, field: &'static str) -> Self {
        self.disputed.push(field);
        self
    }

    fn change(&mut self, action: Option<&str>) -> &mut Reply {
        match action {
            None => &mut self.reply,
            Some(action) => {
                let reply = self.reply.clone();
                self.other.entry(action.into()).or_insert(reply)
            }
        }
    }

    /// Says `said` of `field` for `action`, or for each that has no answer of its own.
    pub(crate) fn says(mut self, action: Option<&str>, field: &'static str, said: Said) -> Self {
        let facts = self.change(action).as_mut().unwrap();
        facts.insert(field, said);
        self
    }

    pub(crate) fn lacks(mut self, action: Option<&str>, field: &str) -> Self {
        self.change(action).as_mut().unwrap().remove(field);
        self
    }

    /// The store cannot answer for `action`.
    pub(crate) fn fails(mut self, action: Option<&str>) -> Self {
        *self.change(action) = None;
        self
    }

    /// Not released for these actions.
    pub(crate) fn withheld(self, actions: &[&str]) -> Self {
        actions.iter().fold(self, |mail, action| {
            let held = Said::Value(Scalar::Bool(false));
            mail.says(Some(action), "message.released", held)
        })
    }

    fn answer(&self, query: &FactQuery<'_>, at: i64) -> Result<ProfileFacts, FactsUnavailable> {
        let request = query.request;
        let reply = self.other.get(&request.action).unwrap_or(&self.reply);
        let reply = reply.as_ref().ok_or(FactsUnavailable)?;
        let mut facts = ProfileFacts::new();
        let at = if self.read_at == 0 { at } else { self.read_at };
        for (field, said) in reply {
            let unit = match *field {
                "message.count" => Some("rows".to_string()),
                "message.cost" => Some("USD".to_string()),
                _ => None,
            };
            let inserted = match said {
                Said::Unknown => facts.insert_unknown(*field),
                Said::Value(value) => {
                    let seen = ProfileObservation {
                        value: value.clone(),
                        unit,
                        producer: "store".into(),
                        resource_kind: request.resource_kind.clone(),
                        resource_id: self.id.clone(),
                        observed_at: at,
                        max_age_seconds: 600,
                        profile: query.profile.digest(),
                    };
                    if self.disputed.contains(field) {
                        let other = ProfileObservation {
                            value: Scalar::Str("disputed".into()),
                            producer: "index".into(),
                            ..seen.clone()
                        };
                        facts.insert_verified(*field, other).unwrap();
                    }
                    facts.insert_verified(*field, seen)
                }
            };
            inserted.unwrap();
        }
        Ok(facts)
    }

    pub(crate) fn name(&self) -> String {
        name(&self.id)
    }
}

pub(crate) fn name(id: &str) -> String {
    id.rsplit('/').next().unwrap().to_string()
}

/// A clock that moves only when a test moves it.
#[derive(Clone)]
pub(crate) struct Ticks(pub(crate) Rc<Cell<i64>>);

impl Clock for Ticks {
    fn now_unix(&self) -> i64 {
        self.0.get()
    }
}

/// What the server's code was called for, in order. A row is named by the last part of its ID.
pub(crate) type Log = Rc<RefCell<Vec<String>>>;

/// Runs before the view answers the call that `.0` names, once.
pub(crate) type Hook<'a> = (&'static str, Box<dyn FnOnce() + 'a>);

pub(crate) struct Mailbox<'a> {
    pub(crate) mails: Result<Vec<Mail>, ViewUnavailable>,
    pub(crate) clock: Ticks,
    pub(crate) log: Log,
    pub(crate) hook: Option<Hook<'a>>,
}

impl Mailbox<'_> {
    fn saw(&mut self, event: String) {
        if self.hook.as_ref().is_some_and(|(at, _)| *at == event) {
            let (_, run) = self.hook.take().unwrap();
            run();
        }
        self.log.borrow_mut().push(event);
    }
}

impl ListView for Mailbox<'_> {
    type Row = Mail;

    fn candidates(&mut self) -> Result<Vec<(String, Mail)>, ViewUnavailable> {
        self.saw("candidates".into());
        let mails = self.mails.clone()?.into_iter();
        Ok(mails.map(|mail| (mail.id.clone(), mail)).collect())
    }

    fn facts(
        &mut self,
        row: &Mail,
        query: &FactQuery<'_>,
    ) -> Result<ProfileFacts, FactsUnavailable> {
        assert_eq!(query.request.resource_id, row.id);
        assert_eq!(query.request.resource_kind, "message");
        assert_eq!(query.request.actor_key, *ACTOR);
        let (name, action) = (row.name(), &query.request.action);
        self.saw(format!("facts {name} {action} {}", query.fields.join("+")));
        row.answer(query, self.clock.now_unix())
    }

    fn field(&mut self, row: &Mail, field: &str) -> Option<String> {
        self.saw(format!("field {} {field}", row.name()));
        row.values.get(field).cloned()
    }

    fn order_value(&mut self, value: &str) -> String {
        self.saw(format!("order {value}"));
        value.into()
    }

    fn matches(&mut self, term: &str, values: &[(&str, &str)]) -> bool {
        let shown: Vec<_> = values
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        self.saw(format!("matches {term} {}", shown.join("|")));
        values.iter().any(|(_, value)| value.contains(term))
    }
}

/// The same store as a single read sees it.
struct Single<'a>(&'a Mail, Ticks);

impl FactProvider for Single<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        self.0.answer(query, self.1.now_unix())
    }
}

pub(crate) fn description() -> ListTerms {
    let field = |name: &str, action: &str, searchable| ListField {
        name: name.into(),
        action: action.into(),
        searchable,
    };
    ListTerms {
        list_action: SEARCH.into(),
        collection_kind: "folder".into(),
        row_kind: "message".into(),
        fields: vec![
            field("code", CODE, true),
            field("body", BODY, true),
            field("date", DATE, false),
        ],
        order_field: "date".into(),
        count_field: Some("message.count".into()),
    }
}

/// A single-tenant policy in which key 1 owns every folder and the messages that match `rows`.
pub(crate) fn policy_text(owner: u8, rows: &str) -> String {
    let owner = key(owner).key_id();
    let rule = |kind: &str, pattern: &str| {
        format!(
            r#"{{"resource_kind": "{kind}", "resource_pattern": "{pattern}", "actions": ["mail.*"], "owners": ["{owner}"], "require": []}}"#
        )
    };
    let (folder, message) = (rule("folder", "box/*"), rule("message", rows));
    format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [{folder}, {message}]}}"#
    )
}

/// One server with a ledger file of its own.
pub(crate) struct Server {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) definition: String,
    pub(crate) description: ListTerms,
    pub(crate) policy: String,
    pub(crate) grants: Vec<String>,
    pub(crate) mails: Vec<Mail>,
    pub(crate) clock: Ticks,
    pub(crate) log: Log,
    pub(crate) secret: [u8; 32],
    pub(crate) cursor_key: [u8; 32],
}

impl Server {
    /// Key 1 grants to key 2 and key 2 to key 3, who calls. `grants` are their terms.
    pub(crate) fn new(grants: [&str; 2], mails: Vec<Mail>) -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            definition: definition(0),
            description: description(),
            policy: policy_text(1, "box/*"),
            grants: grants.map(str::to_string).into(),
            mails,
            clock: Ticks(Rc::new(Cell::new(NOW))),
            log: Log::default(),
            secret: [0xB1; 32],
            cursor_key: [0xC2; 32],
        }
    }

    pub(crate) fn reference(&self) -> ProfileRef {
        let digest = ProfileDigest::sha256(self.definition.as_bytes());
        ProfileRef::new("box.v1", digest).unwrap()
    }

    pub(crate) fn chain(&self) -> Vec<VerifiedMandate> {
        let source = format!("{} {}", self.reference(), self.grants.join("|"));
        SIGNED.with_borrow_mut(|signed| {
            let chain = signed
                .entry(source)
                .or_insert_with(|| verify_mandate_envelopes(&self.sign()).unwrap());
            chain.clone()
        })
    }

    /// The signed envelopes, root first.
    pub(crate) fn sign(&self) -> Vec<SignedMandate> {
        let mut link = String::new();
        let mut signed = Vec::new();
        for (seed, terms) in (1..).zip(&self.grants) {
            let words = format!(
                "HANDFEST v1\nPROFILE {}\n{link}FROM org \"A{seed}\" (key: {})\nTO org \"A{}\" (key: {})\nDELEGATION max {} hops\n{terms}\n",
                self.reference(), key(seed).key_id(), seed + 1, key(seed + 1).key_id(), 9 - seed,
            );
            // A grant is signed in its one canonical form.
            let words = render_canonical(&parse_mandate(&words).unwrap());
            link = format!("PARENT {}\n", MandateId::sha256(words.as_bytes()));
            let grant = key(seed).sign_mandate(&words, "local-ed25519", START, END);
            signed.push(grant.unwrap());
        }
        signed
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.dir.path().join("ledger.sqlite")
    }

    pub(crate) fn ledger(&self) -> FileLedger {
        SqliteLedger::open(self.path())
            .unwrap()
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
    }

    pub(crate) fn binding(&self) -> TrustBinding {
        let policy = TrustPolicy::from_json_bytes(self.policy.as_bytes()).unwrap();
        policy.bind(None).unwrap()
    }

    pub(crate) fn gate(&self) -> ListGate<FileLedger, Ticks> {
        self.gate_on(self.ledger())
    }

    pub(crate) fn gate_on<L>(&self, ledger: L) -> ListGate<L, Ticks>
    where
        L: ListLedger + ResourceLedger,
    {
        self.gate_with(ledger, self.clock.clone())
    }

    pub(crate) fn gate_with<L, C>(&self, ledger: L, clock: C) -> ListGate<L, C>
    where
        L: ListLedger + ResourceLedger,
        C: Clock,
    {
        let gate = ListGate::new(
            self.binding(),
            &self.reference(),
            self.definition.as_bytes(),
            self.description.clone(),
            ledger,
            clock,
            CursorKey::new(self.cursor_key),
        );
        gate.unwrap()
    }

    pub(crate) fn view<'a>(&self) -> Mailbox<'a> {
        self.log.borrow_mut().push("open".into());
        Mailbox {
            mails: Ok(self.mails.clone()),
            clock: self.clock.clone(),
            log: self.log.clone(),
            hook: None,
        }
    }

    pub(crate) fn ask(&self, request: &ListRequest) -> Result<ListOutcome, LedgerError> {
        self.ask_as(&caller(), request, |_| Ok(self.view()))
    }

    pub(crate) fn ask_as<'a>(
        &self,
        caller: &Caller,
        request: &ListRequest,
        open: impl FnOnce(&str) -> Result<Mailbox<'a>, ViewUnavailable>,
    ) -> Result<ListOutcome, LedgerError> {
        self.gate()
            .list(self.call(&self.chain(), caller, request), open)
    }

    pub(crate) const fn call<'a>(
        &self,
        chain: &'a [VerifiedMandate],
        caller: &'a Caller,
        request: &'a ListRequest,
    ) -> ListGateCall<'a> {
        ListGateCall {
            chain,
            caller,
            request,
            blinding: EvidenceBlinding::new(self.secret),
        }
    }

    /// The genuine revocation of the root grant by its issuer, in force since [`START`].
    fn revocation(&self) -> (VerifiedRevocation, String) {
        let issuer = key(1);
        let by = ActorDecl::new(ActorKind::Org, "A1", issuer.key_id(), [].into()).unwrap();
        let root = RevocationTarget::Mandate(self.chain()[0].ast.mandate_id());
        let ast = RevocationAst::new(by, root, START, None).unwrap();
        let words = render_canonical_revocation(&ast);
        let signed = sign_revocation_with(&issuer, &words, "local-ed25519", START, END).unwrap();
        (verify_revocation(&signed).unwrap(), signed.signature_hex)
    }

    pub(crate) fn revocation_of_root(&self) -> RevocationSnapshot {
        let mut known = RevocationSnapshot::new();
        known.insert(self.revocation().0).unwrap();
        known
    }

    /// Records that revocation in the ledger, from a handle of its own.
    pub(crate) fn revoke_root(&self) {
        let (verified, signature) = self.revocation();
        let mut ledger = self.ledger();
        ledger.record_revocation(&verified, &signature).unwrap();
    }

    /// The receipt hash and the reason of every recorded decision, oldest first.
    pub(crate) fn recorded(&self) -> Vec<(MandateId, Option<String>)> {
        let recorded = self.ledger().list_receipts().unwrap();
        let frames = recorded.iter().map(|decision| {
            let reason = decision.reason().map(str::to_string);
            (decision.receipt().receipt_hash(), reason)
        });
        frames.collect()
    }

    #[track_caller]
    pub(crate) fn page(&self, request: &ListRequest) -> (ListPage, ListRecord) {
        permitted(self.ask(request).unwrap())
    }

    #[track_caller]
    pub(crate) fn refusal(&self, request: &ListRequest) -> (ListRefusal, ListRecord) {
        refused(self.ask(request).unwrap())
    }

    /// The names of the rows on a page.
    #[track_caller]
    pub(crate) fn names(&self, request: &ListRequest) -> Vec<String> {
        names(&self.page(request).0)
    }

    /// Why each row was left out, by its name.
    #[track_caller]
    pub(crate) fn causes(&self, request: &ListRequest) -> Vec<(String, RowCause)> {
        causes(&self.page(request).1.left_out)
    }

    /// The rows of a whole traversal, page by page.
    #[track_caller]
    pub(crate) fn traverse(&self, request: &ListRequest) -> Vec<Vec<String>> {
        let mut request = request.clone();
        let mut pages = Vec::new();
        loop {
            assert!(pages.len() <= self.mails.len(), "a page was returned again");
            let (page, _) = self.page(&request);
            pages.push(names(&page));
            request.cursor = page.next;
            if request.cursor.is_none() {
                return pages;
            }
        }
    }

    /// The receipt of a single read of `mail` through the resource gate, on the same facts and clock
    /// and on a ledger of its own, or none when it is refused.
    pub(crate) fn read(&self, mail: &Mail, action: &str) -> Option<ReceiptV2> {
        let dir = tempfile::tempdir().unwrap();
        let ledger = SqliteLedger::open(dir.path().join("reads.sqlite")).unwrap();
        self.read_on(ledger, mail, action)
    }

    pub(crate) fn read_on(
        &self,
        ledger: impl ResourceLedger,
        mail: &Mail,
        action: &str,
    ) -> Option<ReceiptV2> {
        let mut gate = ResourceGate::new(
            self.binding(),
            self.reference(),
            self.definition.as_bytes(),
            ledger,
            self.clock.clone(),
        )
        .unwrap();
        let operation = Operation {
            action: action.into(),
            resource_kind: "message".into(),
            resource_id: mail.id.clone(),
        };
        let call = GateCall {
            chain: &self.chain(),
            caller: &caller(),
            operation: &operation,
            blinding: EvidenceBlinding::new(self.secret),
        };
        let view = Single(mail, self.clock.clone());
        match gate.enforce(call, |_| Ok(view), |_, _| Ok::<(), ()>(())) {
            Ok(GateOutcome::Permitted { record, .. }) => Some(record.receipt),
            Ok(GateOutcome::Refused(_)) => None,
            Err(error) => panic!("{error}"),
        }
    }

    /// What the server was called for since the last look.
    pub(crate) fn take_log(&self) -> Vec<String> {
        self.log.take()
    }

    /// The questions since the last look, as `row action`.
    pub(crate) fn questions(&self) -> Vec<String> {
        let log = self.take_log();
        let asked = log.iter().filter_map(|event| event.strip_prefix("facts "));
        let short = asked.map(|event| event.rsplit_once(' ').unwrap().0.to_string());
        short.collect()
    }

    /// The charges of a receipt, root first: calls, then each sum as `amount field`.
    pub(crate) fn charges(&self, receipt: &ReceiptV2) -> Vec<(u64, Vec<String>)> {
        let chain = self.chain();
        let ids = chain.iter().map(|hop| hop.ast.mandate_id());
        ids.map(|id| {
            let mut groups = receipt.charges().iter();
            let group = groups.find(|group| group.mandate_id() == id).unwrap();
            let sums = group.sums().iter();
            let sums = sums.map(|sum| format!("{} {}", sum.amount(), sum.field()));
            (group.calls(), sums.collect())
        })
        .collect()
    }
}

pub(crate) fn caller() -> Caller {
    Caller {
        actor_key: ACTOR.clone(),
        tenant: None,
    }
}

pub(crate) fn stranger() -> Caller {
    Caller {
        actor_key: ACTOR.clone(),
        tenant: Some(TenantId::parse("other").unwrap()),
    }
}

/// A list of these fields, 100 rows on a page.
pub(crate) fn list(fields: &[&str]) -> ListRequest {
    ListRequest {
        collection_id: FOLDER.into(),
        term: None,
        fields: fields.iter().map(ToString::to_string).collect(),
        limit: 100,
        cursor: None,
    }
}

pub(crate) fn search(term: &str, fields: &[&str]) -> ListRequest {
    ListRequest {
        term: Some(term.into()),
        ..list(fields)
    }
}

pub(crate) fn names(page: &ListPage) -> Vec<String> {
    page.rows.iter().map(|row| name(&row.id)).collect()
}

pub(crate) fn causes(left_out: &[LeftOut]) -> Vec<(String, RowCause)> {
    let rows = left_out.iter();
    rows.map(|row| (name(&row.row_id), row.cause.clone()))
        .collect()
}

#[track_caller]
pub(crate) fn permitted(outcome: ListOutcome) -> (ListPage, ListRecord) {
    match outcome {
        ListOutcome::Permitted { page, record } => (page, record),
        ListOutcome::Refused { refusal, .. } => panic!("{refusal:?}"),
    }
}

#[track_caller]
pub(crate) fn refused(outcome: ListOutcome) -> (ListRefusal, ListRecord) {
    match outcome {
        ListOutcome::Refused { refusal, record } => (refusal, record),
        ListOutcome::Permitted { page, .. } => panic!("permitted {:?}", names(&page)),
    }
}

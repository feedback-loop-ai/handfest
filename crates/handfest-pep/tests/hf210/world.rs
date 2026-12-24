//! What the cases share: disposable keys, the configured parties, a trust policy, a fixed time and
//! one disposable host on files of its own.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::thread;

use handfest_anchors::{AnchorRevocationAuthenticator, Ed25519Keypair, SignedMandate};
use handfest_core::ast::encode_lower_hex;
use handfest_core::gate::RevocationSnapshot;
use handfest_core::operation::OperationId;
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use handfest_pep::Clock;
use tempfile::TempDir;

use crate::approval::{approval_text, Parties};
use crate::codec::Parcel;
use crate::draft_cases::Message;
use crate::fake_provider::FakeProvider;
use crate::host::{Host, SourceUnavailable, Step, TrustSource};
use crate::outbox::Outbox;
use crate::outcome::{AdmitError, HostFailure, Outcome};

pub(crate) const NOW: i64 = 1_795_600_000;
/// Every approval is valid in `[START, END)` unless a case says otherwise.
pub(crate) const START: i64 = NOW - 100;
pub(crate) const END: i64 = NOW + 100;

/// Seeds of the disposable keys.
pub(crate) const SENDER: u8 = 1;
pub(crate) const AGENT: u8 = 2;
pub(crate) const STRANGER: u8 = 3;

pub(crate) fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

pub(crate) fn parties() -> Parties {
    Parties::new(
        (ActorKind::Human, "Dana Example", key(SENDER).key_id()),
        (ActorKind::Agent, "desk-agent", key(AGENT).key_id()),
    )
    .unwrap()
}

/// A single-tenancy policy under which key `owner` owns every mailbox of example.org.
pub(crate) fn policy_bytes(owner: u8, require: &str) -> Vec<u8> {
    format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [{{"resource_kind": "mailbox", "resource_pattern": "*@example.org", "actions": ["mail.send"], "owners": ["{}"], "require": {require}}}]}}"#,
        key(owner).key_id()
    )
    .into_bytes()
}

pub(crate) fn policy(owner: u8, require: &str) -> TrustBinding {
    let policy = TrustPolicy::from_json_bytes(&policy_bytes(owner, require)).unwrap();
    policy.bind(None).unwrap()
}

pub(crate) fn sign(seed: u8, text: &str) -> SignedMandate {
    let signed = key(seed).sign_mandate(text, "local-ed25519", START, END);
    signed.unwrap()
}

/// The one text that approves the parcel.
pub(crate) fn text_for(parcel: &Parcel) -> String {
    approval_text(&parties(), &parcel.draft().fields().from, parcel.digest()).unwrap()
}

/// The approval of the parcel by its sender.
pub(crate) fn approve(parcel: &Parcel) -> SignedMandate {
    sign(SENDER, &text_for(parcel))
}

/// The host's sources, which a case can change or make unreadable at any moment.
pub(crate) struct Trust {
    pub(crate) policy: RefCell<Option<Vec<u8>>>,
    pub(crate) revocations: RefCell<Option<RevocationSnapshot>>,
}

impl TrustSource for &Trust {
    fn policy(&self) -> Result<Vec<u8>, SourceUnavailable> {
        self.policy.borrow().clone().ok_or(SourceUnavailable)
    }

    fn revocations(&self) -> Result<RevocationSnapshot, SourceUnavailable> {
        self.revocations.borrow().clone().ok_or(SourceUnavailable)
    }
}

/// The host's clock, which stands still until a case sets it.
pub(crate) struct Time(pub(crate) Cell<i64>);

impl Clock for &Time {
    fn now_unix(&self) -> i64 {
        self.0.get()
    }
}

pub(crate) type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;

/// One disposable host. Dropping it checks that no approval has more than one permit.
pub(crate) struct World {
    owned: Option<TempDir>,
    pub(crate) root: PathBuf,
    pub(crate) trust: Trust,
    pub(crate) time: Time,
}

impl World {
    pub(crate) fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let mut world = Self::at(dir.path());
        world.owned = Some(dir);
        world.outbox().create().unwrap();
        fs::write(world.key_file(), [0xc7; 32]).unwrap();
        drop(SqliteLedger::open(world.ledger_file()).unwrap());
        let authenticator = AnchorRevocationAuthenticator::default_registry();
        SqliteLedger::upgrade(&world.ledger_file(), &authenticator).unwrap();
        world
    }

    /// The same host in another thread or process.
    pub(crate) fn at(root: &Path) -> Self {
        Self {
            owned: None,
            root: root.to_path_buf(),
            trust: Trust {
                policy: RefCell::new(Some(policy_bytes(SENDER, "[]"))),
                revocations: RefCell::new(Some(RevocationSnapshot::new())),
            },
            time: Time(Cell::new(NOW)),
        }
    }

    pub(crate) fn outbox_dir(&self) -> PathBuf {
        self.root.join("outbox")
    }

    pub(crate) fn outbox(&self) -> Outbox {
        Outbox::new(self.outbox_dir())
    }

    pub(crate) fn key_file(&self) -> PathBuf {
        self.root.join("commitment.key")
    }

    pub(crate) fn ledger_file(&self) -> PathBuf {
        self.root.join("ledger.sqlite")
    }

    pub(crate) fn ledger(&self) -> Ledger {
        let ledger = SqliteLedger::open_existing(self.ledger_file()).unwrap();
        ledger.with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
    }

    pub(crate) fn host(&self) -> Host<Ledger, &Time, &Trust> {
        Host {
            parties: parties(),
            ledger: self.ledger(),
            clock: &self.time,
            source: &self.trust,
            outbox: self.outbox(),
            key_file: self.key_file(),
        }
    }

    pub(crate) fn admit(
        &self,
        message: &Message,
        approval: &SignedMandate,
    ) -> Result<OperationId, AdmitError> {
        let canonical = message.parcel().canonical().to_vec();
        self.host().admit(&canonical, &message.contents, approval)
    }

    /// Admits the message under the approval of its sender.
    pub(crate) fn admitted(&self, message: &Message) -> OperationId {
        self.admit(message, &approve(&message.parcel())).unwrap()
    }

    /// Dispatches on a host that was just started.
    pub(crate) fn dispatch(
        &self,
        operation: &OperationId,
        provider: &mut FakeProvider,
        observe: impl FnMut(Step),
    ) -> Result<Outcome, HostFailure> {
        self.host().dispatch(operation, provider, observe)
    }

    /// Runs a dispatch that stops right after `last`, as a host does that is ended there.
    pub(crate) fn stop_after(
        &self,
        operation: &OperationId,
        provider: &mut FakeProvider,
        last: Step,
    ) {
        let run = AssertUnwindSafe(|| {
            self.dispatch(operation, provider, |step| {
                // This unwinds without the message that a panic prints.
                if step == last {
                    resume_unwind(Box::new(last));
                }
            })
        });
        let stopped = catch_unwind(run).expect_err("the host ran on");
        assert_eq!(stopped.downcast_ref(), Some(&last));
    }

    /// Where the intent of an identity stands.
    pub(crate) fn intent_dir(&self, operation: &OperationId) -> PathBuf {
        self.outbox_dir()
            .join(encode_lower_hex(&operation.digest()))
    }

    /// Every byte of the outbox and the ledger, by path.
    pub(crate) fn state(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut open = vec![self.root.clone()];
        while let Some(dir) = open.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    found.insert(path.clone(), Vec::new());
                    open.push(path);
                } else {
                    found.insert(path.clone(), fs::read(path).unwrap());
                }
            }
        }
        found
    }

    /// The receipts, the identified operations and the charges of each approval.
    pub(crate) fn recorded(&self) -> (usize, usize, Vec<u64>) {
        // A read-only open keeps a descriptor while any ledger of the process is open for writing,
        // and a process may keep 64 of them. The concurrent tests together pass that.
        let audit = self.ledger().audit_full_snapshot(None, false).unwrap();
        let charges = audit.coverage.calls.iter().map(|one| one.stored).collect();
        (
            audit.verified_receipts,
            audit.identified_operations,
            charges,
        )
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if self.owned.is_some() && !thread::panicking() {
            let (_, _, charges) = self.recorded();
            assert!(charges.iter().all(|charge| *charge <= 1), "{charges:?}");
        }
    }
}

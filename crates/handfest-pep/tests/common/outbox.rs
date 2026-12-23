//! A local outbox and a fake provider that show the duties of a host around an identified call.
//! Every value is synthetic, and nothing leaves the directory.
//!
//! Each host step leaves one durable file before the next one starts, so a host that dies can tell
//! from the files how far it came. What it cannot tell is whether a provider got a claimed handoff.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use handfest_anchors::{AnchorRevocationAuthenticator, SignedMandate};
use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::select::CandidateSet;
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    authorize_operation, check_fresh_authority, verify_mandate_chain, Authorization,
    DispatchAuthority, FixedClock, FreshAuthorityError, OperationCall, OperationRecord,
};
use serde_json::{json, Value};

type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;

/// The steps after each of which a host can die, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostStep {
    Prepared,
    Authorized,
    Noted,
    Authority,
    Claimed,
    Sent,
    Answered,
}

pub(crate) const HOST_STEPS: [HostStep; 7] = [
    HostStep::Prepared,
    HostStep::Authorized,
    HostStep::Noted,
    HostStep::Authority,
    HostStep::Claimed,
    HostStep::Sent,
    HostStep::Answered,
];

/// How a run of the host ended.
#[derive(Debug)]
pub(crate) enum End {
    Denied,
    /// The permit is recorded and gives no authority now. Nothing was claimed.
    Withheld(FreshAuthorityError),
    /// Another claimant has the handoff.
    ClaimedElsewhere,
    /// The handoff was claimed and no answer is known. It is never sent again.
    Unknown,
    Answered(String),
}

/// What the host keeps before its first call.
pub(crate) struct Prepared {
    pub(crate) identity: String,
    pub(crate) grant: SignedMandate,
    pub(crate) resource: String,
    pub(crate) payload: String,
    /// The file that holds the commitment key. The key itself is not in the outbox.
    pub(crate) key_file: PathBuf,
}

/// The one right to send, made by the claimant that created the claim file.
pub(crate) struct Claim {
    payload: Vec<u8>,
}

/// The payload to be sent is not the one that the permit is bound to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PayloadDiffers;

/// The outbox of one operation.
pub(crate) struct Outbox {
    dir: PathBuf,
    ledger: PathBuf,
    now: i64,
}

fn digest(bytes: &[u8]) -> Payload {
    Payload::Digest(*MandateId::sha256(bytes).as_bytes())
}

/// Writes a whole file under a name of its own first, so that no reader sees a part of it.
fn write_durably(path: &Path, bytes: &[u8]) {
    let part = path.with_extension("part");
    let mut file = File::create(&part).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    fs::rename(&part, path).unwrap();
    sync_directory(path);
}

fn sync_directory(of: &Path) {
    let dir = File::open(of.parent().unwrap()).unwrap();
    dir.sync_all().unwrap();
}

impl Outbox {
    pub(crate) fn new(dir: &Path, ledger: &Path, now: i64) -> Self {
        Self {
            dir: dir.to_path_buf(),
            ledger: ledger.to_path_buf(),
            now,
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.file(name)).ok()
    }

    /// Step 1. The inputs do not change once they are kept.
    pub(crate) fn prepare(&self, wanted: &Prepared) {
        if self.read("prepared").is_some() {
            return;
        }
        let kept = json!({
            "identity": wanted.identity,
            "grant": serde_json::to_value(&wanted.grant).unwrap(),
            "resource": wanted.resource,
            "payload": wanted.payload,
            "key_file": wanted.key_file,
        });
        write_durably(&self.file("prepared"), kept.to_string().as_bytes());
    }

    fn prepared(&self) -> Prepared {
        let kept: Value = serde_json::from_str(&self.read("prepared").unwrap()).unwrap();
        let text = |name: &str| kept[name].as_str().unwrap().to_string();
        Prepared {
            identity: text("identity"),
            grant: serde_json::from_value(kept["grant"].clone()).unwrap(),
            resource: text("resource"),
            payload: text("payload"),
            key_file: PathBuf::from(text("key_file")),
        }
    }

    pub(crate) fn open(&self) -> Ledger {
        SqliteLedger::open(&self.ledger)
            .unwrap()
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
    }

    fn lend<T>(&self, run: impl FnOnce(OperationCall<'_>) -> T) -> T {
        let prepared = self.prepared();
        let key = fs::read(&prepared.key_file).unwrap().try_into().unwrap();
        let chain = verify_mandate_chain(&[prepared.grant]).unwrap();
        let actor: KeyId = chain[0].ast.to().key().clone();
        run(OperationCall {
            operation: &OperationId::parse(&prepared.identity).unwrap(),
            key: &CommitmentKey::new(key),
            payload: digest(prepared.payload.as_bytes()),
            candidates: &CandidateSet::new(actor.clone(), vec![chain]).unwrap(),
            request: &ActionRequest {
                actor_key: actor,
                action: "mail.send".to_string(),
                resource_kind: "mailbox".to_string(),
                resource_id: prepared.resource,
            },
            facts: &VerifiedFacts::new(),
            extra_revocations: &RevocationSnapshot::new(),
            trust: None,
        })
    }

    /// Step 2.
    pub(crate) fn authorize(&self, ledger: &mut Ledger) -> Authorization {
        let clock = FixedClock::new(self.now);
        self.lend(|call| authorize_operation(ledger, call, &clock))
            .unwrap()
    }

    /// Step 4 after a replay.
    pub(crate) fn fresh_authority(
        &self,
        ledger: &mut Ledger,
        recorded: &OperationRecord,
    ) -> Result<DispatchAuthority, FreshAuthorityError> {
        let clock = FixedClock::new(self.now);
        self.lend(|call| check_fresh_authority(ledger, call, recorded, &clock))
    }

    /// Step 5. Only authority can claim, only for the payload that it is bound to, and only once.
    pub(crate) fn claim(
        &self,
        authority: DispatchAuthority,
        payload: &[u8],
    ) -> Result<Option<Claim>, PayloadDiffers> {
        if digest(payload) != authority.payload() {
            return Err(PayloadDiffers);
        }
        let path = self.file("claim");
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => return Ok(None),
            Err(err) => panic!("claim: {err}"),
        };
        let position = authority.record().position();
        file.write_all(position.to_string().as_bytes()).unwrap();
        file.sync_all().unwrap();
        sync_directory(&path);
        Ok(Some(Claim {
            payload: payload.to_vec(),
        }))
    }

    /// Runs the operation from wherever an earlier host left it. `reached` is told of each step
    /// once what it leaves is durable.
    pub(crate) fn run(&self, wanted: &Prepared, reached: &dyn Fn(HostStep)) -> End {
        if let Some(answer) = self.read("answer") {
            return End::Answered(answer);
        }
        if self.file("claim").exists() {
            return End::Unknown;
        }
        self.prepare(wanted);
        reached(HostStep::Prepared);
        if self.read("result").as_deref() == Some("denied") {
            return End::Denied;
        }

        let mut ledger = self.open();
        let result = self.authorize(&mut ledger);
        reached(HostStep::Authorized);
        let (permit, authority) = match result {
            Authorization::Permitted(authority) => (true, Ok(authority)),
            Authorization::Denied(record) => (false, Err(record)),
            Authorization::Replayed(record) => (record.is_permit(), Err(record)),
            Authorization::ActorMismatch { reason, .. } => panic!("{reason}"),
        };
        let noted = if permit { "permitted" } else { "denied" };
        write_durably(&self.file("result"), noted.as_bytes());
        reached(HostStep::Noted);
        if !permit {
            return End::Denied;
        }

        let authority = authority.or_else(|record| self.fresh_authority(&mut ledger, &record));
        let authority = match authority {
            Ok(authority) => authority,
            Err(refused) => return End::Withheld(refused),
        };
        reached(HostStep::Authority);
        let payload = self.prepared().payload;
        let Some(claim) = self.claim(authority, payload.as_bytes()).unwrap() else {
            return End::ClaimedElsewhere;
        };
        reached(HostStep::Claimed);
        let answer = Provider::beside(&self.ledger).send(claim);
        reached(HostStep::Sent);
        write_durably(&self.file("answer"), answer.as_bytes());
        reached(HostStep::Answered);
        End::Answered(answer)
    }
}

/// Records the digest of every payload that it is sent. It has no protection against repeats.
pub(crate) struct Provider {
    log: PathBuf,
}

impl Provider {
    pub(crate) fn beside(ledger: &Path) -> Self {
        Self {
            log: ledger.with_file_name("provider.log"),
        }
    }

    pub(crate) fn send(&self, claim: Claim) -> String {
        let received = MandateId::sha256(&claim.payload).to_string();
        let mut log = OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.log)
            .unwrap();
        writeln!(log, "{received}").unwrap();
        log.sync_all().unwrap();
        format!("accepted {received}")
    }

    pub(crate) fn calls(&self) -> Vec<String> {
        let log = fs::read_to_string(&self.log).unwrap_or_default();
        log.lines().map(str::to_string).collect()
    }
}

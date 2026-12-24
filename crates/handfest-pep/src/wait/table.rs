//! The open registrations of one wait gate, in memory.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use handfest_core::gate::{ActionRequest, ResourceQuestion, VerifiedMandate};
use handfest_core::profile::ProfileRegistry;
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::TrustBinding;

use super::confirm::Finding;
use super::limits::WaitLimits;
use super::outcome::{EndCause, Ended, NotRegistered, Withholding};
use super::time::{reaches, Mark, Reading};
use crate::resource::{request, Caller, GateCall, Operation};

/// Names one registration of one wait gate of this process. It is never used again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegistrationId {
    gate: u64,
    sequence: u64,
}

/// What a registration binds. Nothing changes it, and it permits nothing.
pub(super) struct Registration {
    caller: Caller,
    chain: Vec<VerifiedMandate>,
    /// The action and kind of every event, and the watched resource.
    watched: Operation,
    opened: Reading,
}

impl Registration {
    pub(super) fn new(call: &GateCall<'_>, opened: Reading) -> Self {
        Self {
            caller: call.caller.clone(),
            chain: call.chain.to_vec(),
            watched: call.operation.clone(),
            opened,
        }
    }

    pub(super) fn covers(&self, resource_id: &str) -> bool {
        let watched = self.watched.resource_id.as_str();
        if watched.ends_with('/') {
            resource_id.starts_with(watched)
        } else {
            resource_id == watched
        }
    }

    pub(super) fn has_lapsed(&self, now: Reading, limits: &WaitLimits) -> bool {
        reaches(self.opened, now, limits.max_lifetime)
    }

    /// The registered action and kind on the resource of one event.
    pub(super) fn operation_on(&self, resource_id: &str) -> Operation {
        Operation {
            action: self.watched.action.clone(),
            resource_kind: self.watched.resource_kind.clone(),
            resource_id: resource_id.to_string(),
        }
    }

    pub(super) fn request_for(&self, operation: &Operation) -> ActionRequest {
        request(&self.caller, operation)
    }

    pub(super) fn watched_request(&self) -> ActionRequest {
        self.request_for(&self.watched)
    }

    /// What the gate is asked about `request` for this caller and chain.
    pub(super) fn question<'a>(
        &'a self,
        policy: &'a TrustBinding,
        registry: &'a ProfileRegistry,
        request: &'a ActionRequest,
        blinding: EvidenceBlinding,
    ) -> ResourceQuestion<'a> {
        ResourceQuestion {
            chain: &self.chain,
            registry,
            policy,
            caller_tenant: self.caller.tenant.as_ref(),
            request,
            blinding,
        }
    }
}

struct Entry {
    registration: Arc<Registration>,
    /// A use may be running.
    in_use: bool,
}

struct State {
    gate: u64,
    next: u64,
    open: BTreeMap<RegistrationId, Entry>,
    /// Endings that no call has returned yet.
    ended: Vec<Ended>,
}

impl State {
    /// Ends one registration, unless it has already ended or was cancelled.
    fn end(&mut self, id: RegistrationId, cause: EndCause) {
        if self.open.remove(&id).is_some() {
            self.ended.push(Ended { id, cause });
        }
    }
}

/// Locked for map operations alone: never while the ledger, a clock, the revocation source or any
/// other code of the server runs.
#[derive(Clone)]
pub(super) struct Table(Arc<Mutex<State>>);

impl Table {
    pub(super) fn new(gate: u64) -> Self {
        Self(Arc::new(Mutex::new(State {
            gate,
            next: 0,
            open: BTreeMap::new(),
            ended: Vec::new(),
        })))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether one more registration of `caller` fits.
    pub(super) fn has_room(
        &self,
        caller: &Caller,
        limits: &WaitLimits,
    ) -> Result<(), NotRegistered> {
        let state = self.lock();
        if state.open.len() >= limits.max_open {
            return Err(NotRegistered::TooManyOpen);
        }
        let entries = state.open.values();
        let of_caller = entries.filter(|entry| entry.registration.caller == *caller);
        if of_caller.count() >= limits.max_open_per_caller {
            return Err(NotRegistered::TooManyForCaller);
        }
        Ok(())
    }

    pub(super) fn open(&self, registration: Registration) -> RegistrationId {
        let mut state = self.lock();
        let id = RegistrationId {
            gate: state.gate,
            sequence: state.next,
        };
        state.next += 1;
        let entry = Entry {
            registration: Arc::new(registration),
            in_use: false,
        };
        state.open.insert(id, entry);
        id
    }

    pub(super) fn get(&self, id: RegistrationId) -> Option<Arc<Registration>> {
        let state = self.lock();
        let entry = state.open.get(&id)?;
        Some(Arc::clone(&entry.registration))
    }

    pub(super) fn all(&self) -> Vec<(RegistrationId, Arc<Registration>)> {
        let state = self.lock();
        let entries = state.open.iter();
        entries
            .map(|(id, entry)| (*id, Arc::clone(&entry.registration)))
            .collect()
    }

    pub(super) fn end(&self, id: RegistrationId, cause: EndCause) {
        self.lock().end(id, cause);
    }

    pub(super) fn end_lapsed(&self, now: Reading, limits: &WaitLimits) {
        let mut state = self.lock();
        let entries = state.open.iter();
        let lapsed = entries.filter(|(_, entry)| entry.registration.has_lapsed(now, limits));
        for id in lapsed.map(|(id, _)| *id).collect::<Vec<_>>() {
            state.end(id, EndCause::Lapsed);
        }
    }

    /// Ends every registration if a clock has read below its mark.
    pub(super) fn settle_clock(&self, mark: &Mark) {
        if !mark.went_back() {
            return;
        }
        let mut state = self.lock();
        for id in state.open.keys().copied().collect::<Vec<_>>() {
            state.end(id, EndCause::ClockWentBack);
        }
        mark.settle();
    }

    /// The last point at which anything in Handfest can stop the use. A missing entry was cancelled,
    /// which withholds whatever else was found. With no finding the entry is in use from here on.
    pub(super) fn confirm(
        &self,
        id: RegistrationId,
        finding: Option<Finding>,
    ) -> Result<(), Box<Withholding>> {
        let mut state = self.lock();
        let Some(entry) = state.open.get_mut(&id) else {
            return Err(Box::new(Withholding::Cancelled));
        };
        let Some(Finding { cause, ending }) = finding else {
            entry.in_use = true;
            return Ok(());
        };
        if let Some(ending) = ending {
            state.end(id, ending);
        }
        Err(Box::new(cause))
    }

    pub(super) fn take_ended(&self) -> Vec<Ended> {
        std::mem::take(&mut self.lock().ended)
    }

    pub(super) fn clear(&self) {
        self.lock().open.clear();
    }

    fn cancel(&self, id: RegistrationId, by: Option<&Caller>) -> Option<Cancelled> {
        let mut state = self.lock();
        let entry = state.open.get(&id)?;
        if by.is_some_and(|caller| entry.registration.caller != *caller) {
            return None;
        }
        let use_may_be_running = entry.in_use;
        state.open.remove(&id);
        Some(Cancelled { use_may_be_running })
    }
}

/// Settles the entry of one delivery or handoff on every way out, a panic included.
pub(super) struct Settle<'a> {
    pub(super) table: &'a Table,
    pub(super) mark: &'a Mark,
    pub(super) id: RegistrationId,
    /// The registration ends with this attempt. A handoff sets it from its start, so that a panic
    /// at any point closes it, and takes it back only where it returns before it asked the gate.
    pub(super) closes: bool,
}

impl Drop for Settle<'_> {
    fn drop(&mut self) {
        let mut state = self.table.lock();
        if self.closes {
            let cause = if self.mark.went_back() {
                EndCause::ClockWentBack
            } else {
                EndCause::HandedOff
            };
            state.end(self.id, cause);
        } else if let Some(entry) = state.open.get_mut(&self.id) {
            entry.in_use = false;
        }
    }
}

/// Cancels registrations of one wait gate from any thread, also while the gate is busy or the
/// ledger cannot be reached. It shares only the table of the wait gate and holds no ledger.
#[derive(Clone)]
pub struct Canceller(pub(super) Table);

/// A registration that was cancelled. It has ended, and no later event reaches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancelled {
    /// A use had passed its last judgment. This cancellation does not stop it.
    pub use_may_be_running: bool,
}

impl Canceller {
    /// Cancels for the caller who registered. None means that this caller has no such open
    /// registration, and does not tell whether another caller has it.
    #[must_use]
    pub fn cancel(&self, caller: &Caller, id: RegistrationId) -> Option<Cancelled> {
        self.0.cancel(id, Some(caller))
    }

    /// Cancels for the server itself, for example when the caller's session ends.
    #[must_use]
    pub fn cancel_by_server(&self, id: RegistrationId) -> Option<Cancelled> {
        self.0.cancel(id, None)
    }
}

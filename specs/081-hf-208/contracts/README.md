# HF-208 contracts · Interfaces, refusals and compatibility

[Plan](../plan.md) · [Data](../data-model.md)

## Interface

Names are the design's; signatures are abbreviated. All are new.

### `handfest-ledger` (proposed `revocation_read.rs`)

```rust
pub trait StoredRevocationReader {
    /// Every stored revocation, authenticated, read without the exclusive lock.
    fn stored_revocations(&self) -> Result<RevocationSnapshot, LedgerError>;
}
impl<L: ReceiptLedger> StoredRevocationReader for L;   // load_revocations
```

Contract: authenticate every stored row or fail; take no lock that excludes readers. `ResourceLedger` gains one stated duty: its clock is read after the stored revocations are authenticated, inside that transaction. A wait gate measures age from that reading, and withholds if it was never taken.

### `handfest-pep` (proposed `wait/`)

```rust
pub trait MonotonicClock { fn monotonic_now(&self) -> Duration; }  // never decreases
pub struct SystemMonotonicClock;                                    // new()

pub struct SourceReading { pub revocations: RevocationSnapshot, pub read_at: i64 } // any i64; one whose age overflows is too old
pub struct RevocationSourceUnavailable;
pub trait RevocationSource { fn read(&mut self) -> Result<SourceReading, RevocationSourceUnavailable>; }
pub enum ServerRevocations { StoredOnly, Source(Box<dyn RevocationSource + Send>) }

pub struct WaitLimits;   // new(max_open, max_open_per_caller, max_lifetime_seconds) -> Result<_, LimitsError>
                         // with_max_revocation_age(seconds) -> Result<_, LimitsError>; default 1
pub struct RegistrationId;   // Copy, Eq, Ord, Hash, Debug
pub struct Event<'a> { pub resource_id: &'a str, pub blinding: EvidenceBlinding }

WaitGate::new(gate: ResourceGate<L, C>, monotonic: M, limits: WaitLimits, revocations: ServerRevocations)
    // L: ResourceLedger + StoredRevocationReader, C: Clock, M: MonotonicClock
waits.register(call: GateCall<'_>) -> Registering      // operation.resource_id is the watched resource
waits.deliver(id, event: Event<'_>, open, use_view) -> Attempt<T, E>
waits.handoff(id, event: Event<'_>, open, use_view) -> Attempt<T, E>
waits.check(blinding: impl FnMut(RegistrationId) -> EvidenceBlinding) -> CheckReport
waits.canceller() -> Canceller                          // Clone + Send + Sync
canceller.cancel(&caller, id)  -> Option<Cancelled>    // None: unknown, ended or not yours
canceller.cancel_by_server(id) -> Option<Cancelled>
pub struct Cancelled { pub use_may_be_running: bool }
```

`open` and `use_view` have the types of `ResourceGate::enforce`. `open` receives the registration's action and kind with the event's resource ID.

```rust
pub struct Registering { pub outcome: Result<RegistrationId, NotRegistered>, pub ended: Vec<Ended> }
pub enum NotRegistered { ClockWentBack, TooManyOpen, TooManyForCaller, Revocations(SourceFault),
                         Refused(Box<RefusedCall>), LedgerUnknown(LedgerError) }

pub struct Attempt<T, E> { pub outcome: Outcome<T, E>, pub ended: Vec<Ended> }
pub enum Outcome<T, E> {
    NotAttempted(NotAttempted),                          // nothing recorded or charged
    Refused(RefusedCall),                                // denial recorded, nothing charged
    LedgerUnknown(LedgerError),                          // record and charge unknown; no use
    Withheld { cause: Withholding, record: GateRecord }, // permit committed and charged; no use
    Used { used: Result<T, E>, record: GateRecord },     // the use ran once
}
pub enum NotAttempted { NotOpen, Lapsed, ClockWentBack, Unwatched, Revocations(SourceFault) }
pub enum SourceFault { Unavailable, TooOld, FromTheFuture }
pub enum Withholding { Cancelled, ClockWentBack, Lapsed, StaleSourceReading, StaleStoredRevocations,
                       FactSourceFailed, Judgment(Option<ResourceRefusal>) }

pub struct Ended { pub id: RegistrationId, pub cause: EndCause }
pub enum EndCause { Refused(ResourceRefusal), Unrecorded(ResourceRefusal), Lapsed, ClockWentBack, HandedOff }
pub struct CheckReport { pub ended: Vec<Ended>, pub records: Vec<(RegistrationId, GateRecord)>,
                         pub source_failure: Option<SourceFault>,
                         pub ledger_failure: Option<LedgerError>,
                         pub next_due: Duration }  // monotonic
```

`Withholding` is listed in the order in which step 6 reports when several causes hold; all are evaluated, whichever is reported. `Judgment(None)` is a judgment that could not be computed, and ends nothing.

`ended` in `Registering`, `Attempt` and `CheckReport` lists every ending not yet reported, cancellations excepted, so the server can wake those callers. A call that panics returns nothing; the next one reports its endings. `Unrecorded` is a standing refusal for which the ledger holds no denial: one of step 6, or one that a check could not record. The debug form of `Outcome` and `Attempt` shows whether the use succeeded and neither its value nor its error. Results are `#[must_use]`.

### Refusals and endings

| Cause of the gate's refusal | Kind | A wait or stream |
| --- | --- | --- |
| `TenantMismatch`, `ChainUnverified`, `Grants`, `Proof`, `Revoked`, `Trust` | Standing | Ends |
| `Profile` with `CallsExhausted` or `CallsOverflow` | Standing | Ends |
| `Operation`, `ResourceUnavailable`, every other `Profile` code | Event | Stays |

The same classification applies to the judgment of step 6. A handoff ends once the resource gate has been asked, or on a panic: with `Refused(..)` or `Unrecorded(..)` for a standing refusal, `Lapsed` or `ClockWentBack` where one of those holds, else `HandedOff`. A cancelled entry is not listed.

| Situation | Result | Recorded | Charged | Registration |
| --- | --- | --- | --- | --- |
| Unknown, ended or another gate's ID | `NotOpen` | No | No | |
| Lifetime reached | `Lapsed` | No | No | Ends |
| A clock went back | `ClockWentBack` | No | No | All end |
| Event outside the watched resource | `Unwatched` | No | No | Stays |
| Source failed, too old or from the future, judged after it answered | `Revocations` | No | No | Stays; the revocations of a refused answer are kept |
| Gate refusal | `Refused` | Denial | No | By the table above |
| Ledger error | `LedgerUnknown` | Unknown | Unknown | Delivery stays, handoff ends |
| Step 6 | `Withheld` | Permit | Yes | Ends on cancellation, lifetime, clock and a standing refusal of the judgment; a handoff ends in any case |
| Use fails or panics | `Used` with the error, or the panic | Permit | Yes | Delivery stays, handoff ends |

A permit, `Used` included, does not show that anything was delivered or sent.

| Check finds | Result |
| --- | --- |
| Clock went back | All end, no record, nothing more is read or written |
| Stored revocations unreadable | `ledger_failure`; no entry is judged; lapsed entries still end |
| Source failed or its answer refused | `source_failure`; entries are judged on the stored and remembered revocations |
| A record fails | `ledger_failure`; every refused entry ends `Unrecorded`, and nothing more is written |

An unverified envelope never reaches the wait gate. The server records it with `refuse_unverified` of a resource gate on its own ledger handle.

### Server duties

Those of the [resource gate](../../../docs/guides/embedding-facts.md#your-duties-to-the-gate), and: check at least once in each maximum revocation age, and at once after a suspend; bound every observation and use so that checks can run; cancel a registration when the caller's session or authentication ends; wake callers whose registrations ended; offer only events of the watched resource, one for each delivery; show a caller no difference between a withheld event and none; disclose no withheld event without a new delivery; answer from the revocation source with its whole set, authenticated, and an honest reading time; supply honest clocks that return promptly and never wait for the view or the ledger; keep the effect of a handoff inside its use; build a new wait gate after a change of policy or definition.

### HF-207 room

An identified handoff is a further method beside `handoff` with its own argument type. `Event` and `handoff` do not change for it.

## Compatibility

* Additive only: new types, traits, modules and methods. No existing signature, error variant, receipt code or byte changes.
* `ResourceGate::enforce` behaves as before; its body moved into a crate-private function.
* `decide_profiled`, `GateEngine`, every ledger method and every shipped command are unchanged. The shipped commands still refuse profiled grants.
* No schema change, migration, Cargo change or new dependency. A version 1 ledger refuses, as for the resource gate. Deliveries are ordinary version 2 receipts that the existing `audit` verifies. Audit cannot tell a delivery from a single call or a withheld permit from a used one.
* A server-written `ResourceLedger` keeps compiling. To serve a wait gate it also needs the reader and the clock duty.

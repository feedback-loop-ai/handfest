# HF-205 contract

## Interface

### Core

```rust
// handfest_core::select
pub const MAX_CANDIDATES: usize = 16;
pub const MAX_CANDIDATE_MANDATES: usize = 64;

/// Takes the number of mandates of each candidate. Callers use it before they read anything.
pub fn check_candidate_limits(mandates: &[usize]) -> Result<(), SelectionError>;

impl CandidateSet {
    pub fn new(actor_key: KeyId, chains: Vec<Vec<VerifiedMandate>>)
        -> Result<Self, SelectionError>;
    pub fn actor_key(&self) -> &KeyId;
    pub fn candidates(&self) -> &[Candidate];          // selection order
}
impl Candidate {
    pub fn chain_ids(&self) -> &[MandateId];
    pub fn chain(&self) -> &[VerifiedMandate];
}

/// The ledger's judgment of one chain: the gate, then the policy when there is one.
pub fn judge_chain(trust: Option<&TrustBinding>, inputs: GateInputs<'_>) -> TrustRuling;

pub fn select(set: &CandidateSet, inputs: SelectionInputs<'_>)
    -> Result<Selection, SelectionError>;

pub fn actor_mismatch_reason(request_actor: &KeyId, expected: &KeyId) -> String;
```

`select` proves nothing about signatures, as the existing gate does not: its chains are `VerifiedMandate` values from a verifier. On an actor mismatch with one candidate, the ledger composes the stored reason with its existing `resolve_pre_gate_denial_reason`; the receipt bytes do not depend on it.

### Ledger

```rust
pub struct AtomicSelectRequest<'a> {
    pub candidates: &'a CandidateSet,
    pub request: &'a ActionRequest,
    pub facts: &'a VerifiedFacts,
    pub extra_revocations: &'a RevocationSnapshot,
    pub trust: Option<&'a TrustBinding>,
    pub now: i64,
}
pub enum SelectError { Refused(SelectionError), Ledger(LedgerError) }

pub trait SelectionLedger: ReceiptLedger {
    fn select_and_record(&mut self, eval: AtomicSelectRequest<'_>)
        -> Result<Selection, SelectError>;
}
pub trait TransactionalSelectionLedger: TransactionalLedger + SelectionLedger {
    // the three hooks and the atomicity contract of `evaluate_and_record_atomic`
    fn select_and_record_atomic(..) -> Result<Selection, SelectError>;
}
```

The contract of `SelectionLedger`: rule only through `handfest_core::select::select`; in one exclusive write, authenticate stored revocations as `ReceiptLedger` requires, read the usage of every mandate of every candidate, record one receipt with its reason and apply that receipt's charges; record nothing on an error; never try another candidate after a failed record. `SqliteLedger<A: RevocationAuthenticator>` implements both traits. `AnchoredLedger<L, W>` implements `SelectionLedger` over such a ledger and not `TransactionalSelectionLedger`, because it has no `TransactionalLedger` to build on. A backend that implements neither is unaffected.

### Library

```rust
// handfest_pep
pub fn authorize_candidates<L: SelectionLedger, C: Clock + ?Sized>(
    ledger: &mut L,
    candidates: &CandidateSet,
    request: &ActionRequest,
    facts: &VerifiedFacts,
    extra_revocations: &RevocationSnapshot,
    trust: Option<&TrustBinding>,
    clock: &C,
) -> Result<Selection, SelectError>;
```

Its documentation states: the host chooses the set from a source the requesting actor cannot write; offering a chain offers its whole authority; `extra_revocations`, `facts` and the clock are the host's too. An embedder verifies each chain with `verify_mandate_chain_with` before building the set. `None` for `trust` establishes no owner binding and no evidence requirement.

### Command

```text
handfest check --ledger <PATH> (--chain <FILE>... | --candidate <FILE>... [--candidate <FILE>...]...)
               --actor-key <KEY_ID> --now <TS> (<DIRECT> | <POLICY_MAP>)
               (--trust-policy <PATH> [--tenant <ID>] | --unpinned) [OPTIONS]
```

Each `--candidate` is one chain, root first; repeated `--chain` still extends one chain. One of the two is required and they exclude each other; either fault is a usage error with exit 2 that names both options. The occurrences are kept apart with clap's grouped values (`ArgMatches::get_occurrences`), in a small `Args` type where the derive cannot express it; a test with `--candidate a b --candidate c` binds the grouping.

| Outcome | stdout | Exit |
| --- | --- | --- |
| Permit | `{"verdict":"permit","receipt_hash":…,"chain_ids":[…]}` | 0 |
| No match | `{"verdict":"deny","reason":…,"receipt_hash":…,"candidates":[{"chain_ids":[…],"code":…,"denial":…}]}`, `denial` only for `TrustPolicy` | 1 |
| Denial of one candidate | What `--chain` prints | 1 |
| Refusal | Nothing; `stderr` as below | 1 |

### Refusal of the whole request

Positions are zero-based and follow the order in which candidates were given. The command names the candidate and its first file for a fault of one candidate, and keeps its existing lines for trust, witness, mapping, ledger and repair faults.

| Condition | Typed error | Ledger |
| --- | --- | --- |
| No candidate; more than 16; more than 64 mandates | `SelectionError::NoCandidate`, `TooManyCandidates { count }`, `TooManyMandates { count }` | Not opened |
| Same ID sequence twice | `SelectionError::DuplicateCandidate { first, second }` | Not opened |
| Unreadable or malformed envelope | The command's `EnvelopeError` for that candidate | Not opened |
| Bad signature or unknown anchor | `AnchorError` for that candidate | Not opened |
| Empty chain, root with parent, widening, unlinked, invalid mandate, profile pin | `SelectionError::UnsoundCandidate { candidate, source: ChainStructureError }`; the text names the fault and hop and quotes no grant text | Not opened |
| Malformed actor key | `AstError::InvalidKeyId`; a set cannot be built without a `KeyId` | Not opened |
| Extra revocation, trust policy, tenant or witness mode unusable | As today | Not opened |
| Time outside the supported range, with two or more candidates or a mismatch | `SelectionError::TimeOutOfRange { timestamp }` | Unchanged |
| Ledger missing where required, older layout, busy, unreadable, failed integrity | `LedgerError`, as today | Unchanged |
| Stored revocation that does not authenticate | `LedgerError::RevocationAuthentication` | Unchanged |
| Corrupt or negative counter of any candidate's mandate | `LedgerError::QuotaAccounting` | Unchanged |
| Repair needed or lost record on a witnessed write | As today | Unchanged |
| Chosen candidate cannot be recorded or charged | The `LedgerError` of that step | Unchanged |

One candidate with a time out of range is ruled as the single-chain path rules it. The command's own parsing of `--now` is unchanged.

### Trust boundaries

Envelopes are untrusted until a verifier accepts them. Which verified chains are offered, the extra revocations, facts, policy and time are the host's. The request's actor, action and resource come from the caller and order nothing.

## Compatibility

* Existing commands, library calls, traits, error enums and records are unchanged. `--chain` is no longer marked required by itself, but a command without both options is still a usage error, now naming both, and the help of `check` lists `--candidate`.
* The new traits are additive; no existing implementation must change.
* A reader or auditor from the planning base verifies a ledger that holds selection records. An earlier `handfest` rejects `--candidate` as an unknown option before it opens anything.
* There is no migration, schema change or configuration. Removing the feature leaves every record readable.
* The other enforcement points, `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request`, `handfest verify`, the approver and installed hooks and guidance, take one chain as before.

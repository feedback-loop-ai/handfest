# HF-206 contract

## Interface

### Signed text

```ebnf
quota       = bound [ window ] ;
bound       = uint ( " call" | " calls" )
            | decimal " " unit_ident " sum(" field_path ")" ;
window      = " in any " uint " " time_unit ;
time_unit   = "second" | "seconds" | "minute" | "minutes"
            | "hour" | "hours" | "day" | "days" ;
```

Canonical text: the largest unit that divides the length; the singular exactly for the count 1; a length of 1 second to 366 days; a bound above zero; no two window lines of one measure and length; lifetime lines first, then window calls, then window sums, shorter lengths first, sums then by unit and field. A draft may use any unit and either form.

```text
LIMIT 100 calls
  AND 5 calls in any 1 hour
  AND 50.0 USD sum(payment.amount) in any 1 day
```

### Library

`handfest-core`, all additive:

```rust
pub struct ast::WindowLength;                       // seconds(), Display = canonical spelling
pub enum ast::Quota { Calls, Sum, WindowCalls { window, max }, WindowSum { window, unit, field, max } }
impl ast::Quota { pub fn sum_key(&self) -> Option<(&str, &str)>; pub fn window(&self) -> Option<WindowLength>; }

pub struct gate::QuotaSnapshot { pub per_mandate, pub windows: BTreeMap<MandateId, window::WindowUsage> }
impl gate::QuotaSnapshot { set_window_calls, set_window_sum, window_calls -> Option<u64>, window_sum -> Option<Decimal> }

impl window::WindowTally {
    pub fn new<'a>(now: i64, mandates: impl IntoIterator<Item = &'a HandfestAst>) -> Self;
    pub fn observe(&mut self, receipt: &ReceiptV2) -> Result<(), WindowError>;  // recorded order
    pub fn mandates(&self) -> impl Iterator<Item = MandateId> + '_;
    pub fn permits(&self, mandate: &MandateId) -> u64;
    pub fn totals(&self, mandate: &MandateId) -> impl Iterator<Item = (&str, &str, Decimal)>;
    pub fn supply(&self, usage: &mut QuotaSnapshot);
}
pub enum window::WindowError { MissingCharge { mandate_id, unit, field }, Overflow { mandate_id } }
```

No gate, selection, trust, ledger or PEP signature changes. An embedder that wants a window limit permitted must feed `WindowTally` its own recorded receipts in order and call `supply` with the decision time it gives to the gate. A tally that saw nothing supplies zero, which is a statement that nothing was used; an embedder that cannot say that does not supply it.

`decide_profiled` chooses its decision time only after the host has passed its usage in. A host there builds the tally for a time no later than the decision, for example the clock's reading before the call. An earlier time counts every charge that a later one counts, so it never grants more. A clock that goes back between the two readings is part of the [stated excess](../spec.md#clock-rules).

**Backend contract** (`ReceiptLedger` and `SelectionLedger` documentation): a backend derives window usage from its recorded charges inside its deciding transaction, or does not supply it. The pure gate then refuses the limit.

### Refusals

| Condition | Version 2 code | Profile code | Version 1 reason |
| --- | --- | --- | --- |
| Window of calls full | `CallQuotaExhausted` | `profile_calls_exhausted` | `hop {hop} ({mid}): call quota exhausted ({used}/{max} in any {length})` |
| Window of a sum full | `SumQuotaExceeded` | `profile_sum_exceeded` | `hop {hop} ({mid}): sum quota exceeded for '{field}' ({next} {unit} > {max} {unit} in any {length})` |
| Call usage unknown | `CallQuotaExhausted` | `profile_calls_exhausted` | `hop {hop} ({mid}): call quota usage in any {length} unknown` |
| Sum usage unknown | `SumQuotaExceeded` | `profile_sum_exceeded` | `hop {hop} ({mid}): sum quota usage for '{field}' in any {length} unknown` |
| Fact missing, mistyped or negative, or overflow | the lifetime code | the lifetime code | the lifetime reason |

Lifetime reasons keep their bytes. No reason states a time, a time when a slot frees, or another actor's amounts beyond what a lifetime reason already shows. A no match over several candidates lists codes only.

Order: hops from the root, then canonical line order. So a lifetime limit is reported before a window limit of the same mandate.

A ledger error (`LedgerError::Integrity` or `QuotaAccounting`) is not a refusal: nothing is recorded. `handfest check` prints it as it prints other ledger errors, and the proxies forward nothing.

### Surfaces

| Surface | Window limit |
| --- | --- |
| `fmt` | Normalizes a draft; refuses what the spec refuses |
| `sign`, `request`, approver | Normalize, then show and sign the canonical text. No summary and no usage |
| `verify` | Parses and checks narrowing. Reads no usage |
| `check` (single and `--candidate`), `handfest-mcp`, `handfest-exec`, `handfest-http` | Enforce through the ledger. Output and denial shapes unchanged. `--now` is the decision time where given |
| `profile-preflight`, profile checks | The unit and field of a windowed sum must match the definition, as for a lifetime sum. Shipped commands still refuse profiled grants |
| MCP `tools/list` | Does not consider usage, as today |
| `audit` | Unchanged. It reconciles counters and judges no limit |

## Compatibility

* **Text, bytes and IDs.** Every mandate valid today parses, renders and hashes as before. Narrowing verdicts, receipts and evidence digests of lifetime limits are unchanged.
* **Earlier programs** refuse a windowed text at parse time. They neither drop the window nor charge. Their `audit` accepts a ledger that holds windowed permits, since frames and counters are as before.
* **Mixed versions on one ledger.** An earlier writer cannot load a chain with a windowed mandate, and it charges no windowed mandate. It can keep writing for other chains. No rollback rule changes.
* **Migration.** None. A version 2 ledger takes window limits at once. A transitioned version 1 ledger does too, unless its carried counters name the mandate, which no shipped program could have caused.
* **Library source.** A match on `Quota` without a wildcard needs two more arms. A struct literal of `QuotaSnapshot` needs the `windows` member. No release tag exists. In the workspace, beside the production matches of `handfest-core`, two files need the arms: the profile example `walkthrough/review.rs` and the test oracle `crates/handfest-core/tests/common/profiled_oracle.rs`, which `profiled_receipt_v2_tests.rs` includes. The oracle's new arm names both variants and panics, since no oracle case holds a window limit; its existing arms and every assertion stay. HF-212 has both kinds of site.
* **Cost.** Chains without a window limit behave as before. With one, a decision also passes over the receipts, as described in [research](../research.md#the-tradeoff).
* **Dependencies.** None added; `Cargo.toml` and `Cargo.lock` do not change.

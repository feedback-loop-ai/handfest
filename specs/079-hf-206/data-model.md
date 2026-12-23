# HF-206 data model

## State and constraints

No stored data is added or changed. The ledger layout, the receipt frame, the evidence framing and the refusal codes are those of the planning base.

### Signed limits (`handfest-core`)

`WindowLength` (new, `src/ast/window_length.rs`): a private `NonZeroU32` of seconds, 1 to 31,622,400 (366 days). It is the one home of the unit table. It parses a count and a unit, and displays the canonical spelling: the largest unit that divides exactly, singular for 1.

`Quota` (closed enum, `src/ast/mandate.rs`) gains two variants, declared after `Sum`, so that the derived order is the line order of the spec:

| Variant | Fields, in order | Invariant |
| --- | --- | --- |
| `Calls(u64)` | unchanged | |
| `Sum` | `max, unit, field`, unchanged | `max` not negative |
| `WindowCalls` | `window: WindowLength`, `max: NonZeroU64` | the type refuses zero |
| `WindowSum` | `window: WindowLength`, `unit`, `field`, `max: Decimal` | `max` above zero |

`HandfestAst::validate` also refuses two window limits with the same measure and length and different bounds. Exact repeats are removed by the existing deduplication. `Quota::sum_key` returns `(unit, field)` for both sum variants and is what profile validation reads. `Quota::window` returns the length of a window variant.

### Usage that the gate is given

```text
QuotaSnapshot
  per_mandate: MandateId -> MandateUsage { calls, sums }        unchanged, lifetime
  windows:     MandateId -> WindowUsage                          new
WindowUsage
  calls: WindowLength -> u64
  sums:  (unit, field, WindowLength) -> Decimal
```

For a window limit, an entry means "this is what still counts at the decision time", zero included. **No entry means unknown, and the gate refuses.** A lifetime limit never reads `windows`, and a window limit never reads `per_mandate`.

The evidence entry that the gate already makes for a limit (scope 18 for calls, 20 for sums, keyed by hop and line number) holds the window value, or the absent tag when unknown. The mandate ID in the same digest fixes the kind of the limit.

### The counting rule (`src/window.rs`, new)

`WindowTally` is built for one decision time and a fixed set of mandates, so a mandate cannot be added after receipts were seen. Mandates with no window limit are ignored.

For each tracked mandate it keeps: the number of permits seen, the latest decision time among them (the counted time), the total of every windowed `(unit, field)`, and for each window limit what still counts. `observe(receipt)` is called in recorded order. For each charge group of a tracked mandate it:

1. raises the counted time to the later of itself and the receipt's time;
2. adds one permit and each windowed sum charge to the totals; a permit without such a charge is `WindowError::MissingCharge`;
3. for each window limit of length W, adds the call or the amount when `counted time >= now - W` (saturating).

The counted time never falls, so it is final when a permit is seen and one forward pass is enough. A sum that `Decimal` cannot hold is `WindowError::Overflow`. `supply(&mut QuotaSnapshot)` writes one entry for every window limit of every tracked mandate.

**Why the guarantee on decision times holds.** Take all permits of a mandate with decision times in `[s, s + W]` and the one of them recorded last, with time `t`. Every other one was recorded before it and has a counted time of at least `s >= t - W`. So it was counted when the last one was judged, and together they are within the bound.

### A charge over time

```text
recorded at decision time r
  counted time c = max(r, c of the mandate's earlier permits)
  counts for a request at t   while c >= t - W
  leaves                      when t > c + W
```

A later clock reading that is earlier than `c` still counts it. Nothing removes a charge.

### Derivation in the SQLite ledger (`src/window.rs`, new)

One function, called by both deciding transactions after `load_quota_snapshot` and inside the same transaction:

1. Keep the mandates of the request that have a window limit and have no row in `carried_calls`. A mandate with such a row gets no window entry, so the gate refuses it as unknown.
2. If none is left, return. No receipt is read.
3. Run one query on `receipts_v2`, in `seq` order, for the frames where `instr(frame, id)` finds the ID of the tracked mandate nearest the root of a chain of the request. Decode each with `ReceiptV2::decode` and observe it. One condition for each chain is enough: the gate permits only a linked chain from its root (`verify_chain_runtime_prevalidated`), so a permit that charges a mandate holds the IDs of all its ancestors. That is one condition for `check` and at most 16 (`MAX_CANDIDATES`) for a selection, however long a chain is.
4. Require, for each tracked mandate, that the permits number the stored call count (no row is 0) and that each windowed sum total equals the stored total.
5. Supply the usage.

| Finding | Error | Effect |
| --- | --- | --- |
| A frame that the pass selected does not decode | `LedgerError::Integrity` | Nothing decided, recorded or charged |
| Count or total differs, a permit lacks a charge, or a total overflows | `LedgerError::QuotaAccounting` | Same |

The messages name the mandate and the finding and no count or amount. No `LedgerError` variant is added.

The raw-bytes filter cannot miss a receipt that names the mandate, because chain IDs and charge groups hold those bytes. A chance match elsewhere in a frame costs one decode and counts nothing, since only charge groups are counted. A frame altered so that the filter misses it leaves the permits short of the counter.

### Delegation

`check_quotas` asks, for each parent limit, whether one child limit implies it:

| Parent | Child | Implies when |
| --- | --- | --- |
| `Calls(N)` | `Calls(n)` | `n <= N` |
| `Sum(N)` | `Sum(n)`, same unit and field | `n <= N` |
| `WindowCalls(P, N)` | `Calls(n)` | `n <= N` |
| `WindowCalls(P, N)` | `WindowCalls(C, n)` | `n * k <= N` |
| `WindowSum(P, N)` | `Sum(n)`, same unit and field | `n <= N` |
| `WindowSum(P, N)` | `WindowSum(C, n)`, same unit and field | `n * k <= N` |
| any other pair | | never |

`k = P / (C + 1) + 1` with whole-number division. The product is checked: `u64::checked_mul` for calls and a new `Decimal::checked_mul_u64` for sums, which shares the normalization of `checked_add`. A product that cannot be held implies nothing, and the chain is refused as `NarrowError::QuotaWidening`.

### Limits of what is stored

The guarantee covers one ledger file. A decision trusts the stored receipts as far as it trusts the stored counters today: it checks each decoded frame's own hash and the two totals, and leaves the hash chain to `audit`. Someone who can write the file can change usage, as they can change a counter. Restoring an older copy restores older usage.

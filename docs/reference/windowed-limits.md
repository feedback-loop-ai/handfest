# Limits over a period of time

A grant can limit how many calls it allows, or how much it lets someone spend, within any stretch of time of a stated length. `LIMIT 5 calls in any 1 hour` lets five calls through in every hour, wherever that hour starts. A limit without a period counts over the whole life of the grant and is called a lifetime limit here.

* [How to write one](#how-to-write-one)
* [What counts](#what-counts)
* [What it does not limit](#what-it-does-not-limit)
* [Clocks](#clocks)
* [Delegation](#delegation)
* [Refusals](#refusals)
* [Errors that decide nothing](#errors-that-decide-nothing)
* [What a receipt shows](#what-a-receipt-shows)
* [What a decision costs](#what-a-decision-costs)
* [Commands](#commands)
* [Library use](#library-use)

## How to write one

Add `in any`, a count and a unit after a limit:

```text
LIMIT 100 calls
  AND 5 calls in any 1 hour
  AND 50.0 USD sum(payment.amount) in any 1 day
```

The units are `second`, `minute`, `hour` and `day`, each in singular or plural. A day is always 86,400 seconds. It is not a calendar day. A period lasts from 1 second to 366 days, and its limit must be above zero.

A draft may use any unit. `handfest fmt` and every signing command write the one canonical text: the largest unit that divides the length, so `in any 60 minutes` becomes `in any 1 hour`. Lifetime limits come first, then calls over a period, then sums over a period, each with shorter periods first. A signed text in any other spelling is refused. So are two different limits for the same measure and period.

## What counts

**The window slides.** No period starts at the top of an hour, at midnight or at the signing time, so there is no boundary at which a second allowance appears.

**A charge counts until more than the whole period has passed.** After five permits at 10:00:00 under `5 calls in any 1 hour`, a request at 11:00:00 is refused and one at 11:00:01 is permitted.

**A charge is a permit** of this grant or of any grant below it. For calls it counts one. For a sum it counts the exact amount in the permit's receipt. A denial counts nowhere.

**The counted time** of a permit is the latest decision time among that permit and all permits of the same grant recorded before it. It never runs backwards. An earlier permit counts when its counted time is not older than the period, also when it lies after the time of the request.

## What it does not limit

**A limit over a period alone puts no bound on the total over an unlimited time.** Five calls in any hour are up to 120 calls in a day, day after day. Write a lifetime limit beside it when the total matters. The validity of the signature bounds the total too: one signature that is valid for V seconds, over N calls in any W seconds, gives at most N × (floor(V / (W + 1)) + 1) permits. Signing the same text again for another time adds to that.

## Clocks

Handfest has no trusted clock. It counts by the decision time that the enforcement point gives, in whole seconds, cut down.

**In decision times the limit always holds.** In every stretch of decision times as long as the period, both ends included, the permits stay within the limit. This is so in whatever order they were recorded and whichever clocks gave the times.

**In true time it holds as well as the clocks do.** Measure the error of each clock reading against the true time at which its decision is committed, so that waiting between the two is part of the error. If all errors lie within s seconds of each other, every true stretch of W − s seconds holds at most N. A true stretch of L seconds holds at most N × (floor(ceil(L + s) / (W + 1)) + 1). What this allows above N is the excess. A period of a few seconds therefore protects little on a busy ledger.

| Case | What happens |
| --- | --- |
| The clock goes back | Nothing is refused for that reason. Newer charges still count, so none of them returns allowance. A permit takes the counted time of a newer charge where there is one. Where there is none, it stops counting early, which is part of the excess |
| The clock jumps ahead by more than the period | Earlier charges stop counting at once, and the full limit is free again after each such jump |
| A permit was recorded far ahead of the true time | It and every later permit of the grant count until true time has passed it by more than the period. The limit can stay used up that long. The remedy is a grant with a different text. A new signature over the same text keeps the count, and editing the ledger is no remedy |
| Several permits at the same time | All of them count |
| Programs with different clocks on one ledger | The limit holds in decision times. In true time, s is the spread between the clocks |
| Someone chooses the time who should not | The limit gives no protection in true time. Lifetime limits are not affected |

**Whoever controls the time controls the window.** `handfest check --now` takes the time from its caller, so only the host may set it. The three proxies read the clock of their host. These programs read the time before the ledger is locked, so the wait for the lock is part of the error. The [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource), the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources) and [identified calls](operations.md#the-time-of-a-judgment) read it while they hold the lock.

## Delegation

A child must restate each limit of its parent with one limit of its own that is at least as strict. Let the parent allow N in a period of P seconds, and the child n in C seconds.

| The parent has | One child limit satisfies it |
| --- | --- |
| a lifetime limit N | a lifetime limit n ≤ N. **No limit over a period does** |
| N in any P | a lifetime limit n ≤ N |
| N in any P | n in any C with n × k ≤ N, where k = floor(P / (C + 1)) + 1 |

The factor k is the number of separate child periods that can start inside one period of the parent. It is 1 when the child's period is as long or longer. Under `4 calls in any 1 hour`, a child may have `2 calls in any 30 minutes` and not 3. Sums follow the same rule with exact decimals, the same unit and the same field. A parent limit that only two child limits together would satisfy is refused.

Every permit charges every grant of its chain, and each grant's limits are checked against its own charges. A full window of a parent refuses a child that has room, and siblings share the window of their parent.

## Refusals

A request over the limit is denied, recorded and charged nothing. The refusal codes are those of lifetime limits: `CallQuotaExhausted` and `SumQuotaExceeded`. The reason names the hop, the grant and the period:

```text
hop 0 (sha256:…): call quota exhausted (5/5 in any 1 hour)
hop 0 (sha256:…): sum quota exceeded for 'payment.amount' (60.0 USD > 50.0 USD in any 1 day)
```

**The first failing limit is reported.** Hops are judged from the root, and within a grant the limits in the order of its text. When a lifetime limit and a limit over a period both fail, the reason names the lifetime limit, because waiting will not help. No reason says when the next call becomes free.

**A sum also needs room in the total of its grant.** The ledger adds every permit to a total that no period empties. If that total can no longer hold the amount as an exact decimal, the request is refused with `SumOverflow`. This takes a total of about 1.7 × 10³⁸ divided by ten for each decimal place in use. The total never falls, so such a grant stays refused for that amount. The remedy is a grant with a different text.

**Unknown usage is refused.** A ledger that began as version 1 can carry call counters without the times and amounts behind them. If a carried counter names a grant with a limit over a period, that limit refuses every request with the reason `usage in any … unknown`. No shipped program can create this state, because every program that wrote version 1 receipts refuses the text of such a grant.

## Errors that decide nothing

The ledger compares the receipts it reads with its counters. A request fails with an error, and nothing is decided, recorded or charged, when the history of a grant with a limit over a period contradicts itself:

* the permits found do not number the stored call count;
* their amounts do not add up to the stored total of a limited sum;
* a permit lacks the amount for a limited sum;
* a receipt that must be read cannot be decoded.

The same error comes when the amounts inside the period have no exact decimal sum, although the history is sound. This takes amounts that use up all decimal places beside very large ones, such as 28 places beside 20 billion. The request can succeed later, when one of them has left the period.

With several candidate chains, a full or unknown window skips its chain, and one of these errors in the history of any candidate refuses the whole request.

## What a receipt shows

Receipts keep their format. **The amount of every summed field is published in the receipt**, for everyone who holds it, as with a lifetime sum. The evidence digest covers the usage that each limit was judged on.

The receipts of a ledger and the signed texts are enough to compute every window again. `handfest audit` compares the counters with the receipts and judges no limit, neither over a lifetime nor over a period. [`handfest replay`](decision-replay.md) judges both again for each decision that has a record.

## What a decision costs

A decision on a chain with no limit over a period reads no history, unless it is an [identified call](operations.md#cost-and-busy-writers), which verifies the whole ledger. The table below is for calls without an identity. With a limit over a period, the ledger reads its receipts once in the deciding transaction and decodes each one that names a grant with such a limit, denials included. **The work grows with the number of receipts in the ledger**, however old they are. An actor who may ask can lengthen later decisions about their own grant by collecting denials.

One decision, measured in a release build on a disk, with one receipt in ten naming the limited grant:

| Receipts | Ledger file | Lifetime limits only | With a limit over a period |
| ---: | ---: | ---: | ---: |
| 1,000 | 0.6 MB | 11 ms | 16 ms |
| 10,000 | 5.2 MB | 19 ms | 21 ms |
| 100,000 | 51.4 MB | 55 ms | 126 ms |

The ledger is locked during this time, and another writer waits at most 5 seconds before it is refused as busy. The largest measurement is about 2.5% of that. A refused writer permits nothing. The [delivery record](windowed-limits-delivery.md#measurement) holds the machine and the method.

## Commands

| Command | Limit over a period |
| --- | --- |
| `fmt` | Writes the canonical text, or refuses the draft |
| `sign`, `request` and the approver | Show and sign the canonical text. They add no summary and no usage |
| `verify` | Checks delegation. It reads no usage |
| `check`, with one chain or a choice of several, `handfest-mcp`, `handfest-exec`, `handfest-http` | Enforce it. Their output has the same shape as before |
| `profile-preflight` and profile checks | Hold the unit and field of the sum to the definition, as for a lifetime sum. Shipped commands still refuse profiled grants |
| MCP tool discovery | Does not consider usage |
| `audit` | Judges no limit |
| Identified calls of the [library](operations.md) | Enforce it. A check for fresh authority leaves out the charge of its own operation |
| `replay` | Counts the period again from the receipts and judges the limit |

Programs from before this feature refuse the text of such a grant. They can audit a ledger that holds its receipts.

## Library use

The pure gate in `handfest-core` refuses a limit over a period unless the caller supplies its usage. Embedders who keep their own history feed their receipts in recorded order to `handfest_core::window::WindowTally` and call `supply` with the decision time they give to the gate. A tally that saw no receipt states that nothing was used. If you cannot say that, do not supply it. A tally that met a receipt which contradicts a grant supplies nothing any more.

A ledger backend derives this usage from its recorded charges inside its deciding transaction, or supplies none. `SqliteLedger` does the former. To judge a recorded permit again, give its own receipt to `observe_judged_again`, in its place among the others, so that it does not take up its own period.

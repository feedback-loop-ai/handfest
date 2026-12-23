# HF-205 research

## Decision

A candidate set is admitted as a whole, ordered by mandate IDs from the root, and judged in that order inside the ledger's exclusive write transaction; the first chain that the gate and the trust policy permit is recorded and charged. The pure rule lives in `handfest_core::select`, the transaction in a new module of the ledger, and `handfest check` and one library function use them. The reasons for each user-visible choice, with the alternative not taken, are in the spec's [clarifications](spec.md#clarifications); this page adds what design found.

### The seven questions

| Question | Answer | What a caller can influence or learn |
| --- | --- | --- |
| Order | The mandate IDs from the root, as bytes; a prefix first. A user sorts the IDs that `handfest verify` prints; an auditor needs the chains alone | No request member orders anything. Whoever writes a mandate can vary its text until it sorts where they like among chains that share the hops above it. Quota, expiry and narrowness are not read |
| One transaction | Revocations, usage, choice, record and charge in one `BEGIN EXCLUSIVE` | Two requests are serialized; the second reads the first's charge |
| No combining | Each chain is judged alone. Duplicate ID sequences refuse the set. A shared ancestor has one counter and rises by one. A prefix sorts first and charges fewer mandates | Offering a parent beside its narrower child offers the parent's whole authority |
| Failure of one candidate | A chain that was verified, is sound and was judged and denied is skipped. Everything that cannot be judged, and every shared fault, refuses the request | An amount, a resource or a missing fact can make an earlier chain ineligible; it cannot pass over an eligible one |
| Record | A permit is the single-chain record. A no match is one `PreGate` denial with no chain and a value-free reason that the entry hash binds | An auditor sees that a choice was made only for a no match |
| Limits | 16 candidates, 64 mandates, checked before any file is read | At most 16 judgments while the write lock is held |
| Single chain | The same function judges and records; frozen values from the base | Nothing |

### Inputs that a host must keep from the caller

The spec assumes that the host chooses the candidate set. Reading the gate adds three inputs with the same duty, which the security model must state: the extra revocation files, the facts and the decision time. The grantee of a mandate may revoke it (`find_active_hop_revocation` in `crates/handfest-core/src/revocation.rs`), so an actor that can add its own `--revocation` file can make an earlier chain ineligible for one request, and the next chain is then charged; nothing records the file. A caller that sets `--now` can do the same with a validity window. A single-chain `check` already takes all three from whoever writes its command line. Selection adds one consequence: another budget is then spent. No code changes, because a host that lets the caller write these arguments has no enforcement to begin with, and a genuine renunciation is meant to stop the chain.

### What an earlier program accepts

A selection permit is a single-chain version 2 record. A no match is a `PreGate` frame with an empty chain list, a shape the base already writes through `record_denial` when no chain can be loaded (`GateEngine::record_chain_unavailable_denial`), with a reason in the column the base reads and hashes. So the base reader and auditor should accept both; `check-hf205-prior-program.py` proves it rather than assumes it.

The token `no_eligible_grant` marks the records that selection writes. The reasons that shipped programs store for other denials start with fixed text of their own, so a caller of those programs cannot forge the token. A library host that calls `record_denial` writes whatever reason it chooses.

### The receipt and evidence digest

Every receipt comes from `authorize_v2_with_reason`, `TrustBinding::authorize` or `build_denial_receipt_v2`, unchanged. A union usage snapshot gives the gate the same entry for each mandate as a per-chain snapshot, because the gate and `compute_quota_updates` read it only by mandate ID, so the evidence digest of a permit is unchanged.

## Alternatives

### How the choice is made

| Alternative | Why not |
| --- | --- |
| **Simplest: a loop in `check` or the host** that calls the existing `evaluate_and_record` chain by chain until one permits. No new core or ledger code | Each refused chain records a denial, so one request writes up to 16 records; the loop spans several transactions; and a ledger fault in the middle leaves a partial history. It is neither one decision nor one record |
| Probe with the pure gate on a read snapshot, then record on the chosen chain | Two requests can probe the same last call; the loser is denied although another chain is eligible. FR-003 forbids it |
| A method on `GateEngine` over several engines | An engine owns its ledger, and the choice belongs inside the transaction |
| Generalize `evaluate_in_transaction` to a list of chains | Rewrites the function that every single-chain decision runs and that HF-203 also works beside. A second body that shares the record step is smaller and keeps the single path's reads in place |

### The record step

Copying the few calls that charge and append into the new body would leave `write.rs` almost untouched but give the charge invariant two homes. Moving them into one private `record_ruling` is a small edit to a shared function and is taken; the frozen values and the existing fault tests of `write.rs` hold the single-chain behavior. The same holds for `judge_chain`, which replaces the private `rule_unpinned`, so that the judgment of a candidate is the single-chain one by construction. The cost is a merge point with HF-203.

### Skipping by refusal code

A closed list of skippable codes would refuse on any other. Every structural code is already impossible after admission and the time codes after the range check, so the list would add arms that no test can reach, and a new gate code would need a decision in a second place. Admission is where unjudgeable chains are refused; after it, a denial is a judgment.

### The reason of a no match

Free text such as `sha256:… CallQuotaExhausted; …` is shorter, but a trust denial holds spaces, quotes and an `error="…"` part, so a reader would have to scrape it. A JSON array after the token parses with any JSON reader and is written by the existing `write_json_string`.

### Entry types

A new `LedgerError` variant for a time out of range would force arms into the command's classifiers and collide with other work on those matches, so the operation has its own `SelectError`. A new `PepError` variant would break exhaustive matches in the proxies, so the library entry point returns `SelectError`.

### Command operands

A flat repeated option loses where one chain ends. A file format that lists chains adds a parser and a second way to write a chain. One `--candidate` per chain, with the files after it, follows `--chain`.

### Recorded for the operator

The choices visible to users or embedders are those of the spec's clarifications: order by mandate IDs; refuse rather than skip what cannot be judged; `PreGate` with a value-free reason; no trace of the choice on a permit; limits of 16 and 64; `check` and the library only. Design adds two: the list in the reason is JSON, and the host duties above cover extra revocations, facts and time. None needs a ledger schema change or a receipt field, so nothing is stopped.

# HF-211 research · Choices and their costs

## Decision

A closed operation table in an example broker, one definition revision for that table, and HF-203's resource gate deciding every mapped operation before the broker's own change.

The main tradeoff: **a record and a charge before the effect, over exactness of the charge.** A broker change that fails after the commit stays charged, and no receipt shows whether it took effect. A host with two claims loses one to a fault of the store. The alternative, reserve, act and confirm, needs an operation identity and an expiry, which HF-207 owns, and a new ledger state.

A second tradeoff: **preconditions outside the grant over reasons in the receipt.** Assignment, head and cancellation hold for every grant because no grant states them. In exchange the ledger records only `resource_unavailable`, and the cause is in the broker's own log.

A third: **holds that do not wait over fairness.** A second operation on a held queue or run is refused and recorded, not queued. Nothing can deadlock and no wait runs under a ledger lock, and a busy run makes callers retry, each retry adding a row.

Choices made in this phase, within what the [specification](spec.md#clarifications) fixed:

| Choice | Taken | Why, and what it costs |
| --- | --- | --- |
| Where the table lives | Rust constants beside a literal definition digest | An operator cannot repoint a row under signed grants. A new operation needs a release. |
| What binds table to digest | The action meanings are composed from the rows | A signer reads the preconditions at review. A test can compare. The text is less free than hand-written meanings. A change of the code of a precondition with unchanged words is caught by behavior tests only. |
| Two revisions | Only version 1 is built. The contract says: the gate follows the pin of the verified grants | Old grants keep their meaning. The alternative, one deployment or endpoint for each revision, needs no selection at all and suits a server that prefers it. |
| Unit of the hold | One queue for a claim, one run otherwise | Unrelated work does not collide. A lock for each realm is simpler and refuses far more. |
| Queued entries | Not runs until claimed | A run grant cannot view or cancel waiting work. Cancelling a queued entry would be a new row. |
| Unmapped request words | `broker.unmapped`, `unmapped`, `unmapped` | No client text reaches the ledger, unlike the shipped proxies. An auditor sees that something unmapped was asked, not what. |
| Claimed statements | A typed member that nothing reads | The test can state a worker, realm, platform, assignment and head. A server that rejects unknown statements instead is also safe. |
| Policy | One document with rules for each realm, bound once for each gate | One owner key may own two realms, which the operator grant needs. Separate owners for each realm then take separate root grants. |
| Faults | One watcher on the store's steps | Tests order and fail the fixture without a second store type. The demo is its other user. |

## Alternatives

**The simpler design: check, then act, with no resource gate.** The broker would call `decide_profiled`, or the unprofiled `evaluate_and_record`, and then change its store. `decide_profiled` records and charges nothing, so limits and audit are lost. `evaluate_and_record` refuses profiled grants; with unprofiled grants the signer reads no operation meanings, no definition pins the table, no tenant policy is judged before the store is looked up, and the charge is not ordered against a hold on the run. It saves the definition and the view, and fails the story's demand for the same policy and receipts. Rejected.

| Alternative | Why not |
| --- | --- |
| The table as a JSON file the server reads | Fits the configuration rule, and lets a row point at another action without new signatures. |
| The table inside the definition | Needs a new member of `handfest.domain-profile/v1`, so a schema change. |
| Assignment and head as facts | The receipt's reason would name them, and a grant without the condition would allow appending to an unassigned run. |
| One grant for claim and append with a sum over a claim count | One chain to revoke. The limit then rests on a value the broker reports. |
| A realm resource kind | No version 1 operation acts on a whole realm. |
| A gate that records unmapped operations | A new library method for one caller. `record_denial` is public and writes the same frame. |
| A library module or a crate | Publishes an interface for a server that does not exist. |
| Holding a ledger transaction open over the broker change | Serializes all writers behind a foreign store and still cannot make two stores atomic. |

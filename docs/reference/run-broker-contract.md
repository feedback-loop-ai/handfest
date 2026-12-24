# Proposed contract for a run broker

> [!IMPORTANT]
> **Proposed. Brokkr does not support this contract, and nothing consumes it.** The server it describes does not exist. No statement on this page is about an interface or a plan of Brokkr.

A run broker would be a server in front of the run stores of several hosts. This page says what such a server would have to supply, hold and never do, so that a [grant for one worker host](../guides/run-broker.md) means what it says. The synthetic example [`run_broker`](../../crates/handfest-pep/examples/run_broker/broker.rs) shows the Handfest side. **Handfest checks none of these duties.**

A **realm** is the server's unit of isolation and the tenant of its [trust policy](trust-policy.md). A **table** maps each operation of the server to one action, one resource form and the server's own preconditions. A **definition** is the [domain profile](../guides/domain-profiles.md) that grants pin.

## What it would have to supply

* **Authentication of every caller.** It gives one actor key and one realm, through a mapping that the server controls.
* **One hold for each queue and each run,** shared by every endpoint over that store. From before the server reads what a decision depends on until its own change has ended, nothing else can change it.
* **A fresh, unpredictable blinding value of 32 bytes** for each decision.

## What it would have to hold

* **The runs, queues, assignments, heads, cancellations and platform labels,** each read from its own store under the hold. A label is only as good as whoever set it there.
* **Names of one form.** It accepts a realm, queue or run name only as an ASCII letter or digit and then at most 127 letters, digits, `.`, `_` or `-`. With `/` or `*` in a name, a pattern in a grant could cover what its issuer did not mean.
* **Names that it never uses again for something else.** A grant names a resource by its ID alone, so a run, queue or realm that took an old name would inherit every grant for it. Names are compared byte for byte.
* **The trust policy,** bound to the caller's realm, with rules for a realm that name only the resources of that realm.
* **For each definition revision it serves, one table, that definition and their gates as one unit** behind its own endpoint or deployment.
* **One ledger for all writers of a grant,** apart from the transaction of its own store. Limits count only what that ledger holds.

## What it would never do

* Let a client or a worker host reach the store by another path, or write the policy, the definition, the table or the ledger.
* Take a caller, a realm, an assignment or a platform label from the request it is deciding.
* Act for an operation that its table does not hold.
* **Use a table with a gate of another definition, or pick the pair from anything in a request, its grants included.**
* **Act after a read of its own state has failed,** whether or not a grant needs that value.
* Change or disclose anything before a permit is committed, or keep a permit for a later call.
* **Act where a precondition of the table's row does not hold under the hold,** whatever the grant allows. In the proposed table: append to a run that is not assigned to the caller's key, or where the head that the caller states is not the stored head, and claim from a queue with no waiting entry.
* Append to or cancel a run that has ended.
* Change a table without a new definition revision that issuers sign into new grants.

## Duties of every embedding server

The server also keeps every [duty to the gate](../guides/embedding-facts.md#your-duties-to-the-gate) of the embedding guide. Among them: it bounds every wait, its clock, revocation authenticator and witness never wait for a hold or for the ledger, and it attaches the authenticator of stored revocations to every ledger handle.

It has to bound its request rate, because every refusal adds a row to the ledger.

## What the contract leaves open

* A failed or interrupted change after a committed permit stays charged. The server cannot tell a caller from the receipt whether a change took effect.
* A repeated request is a new decision with a new charge. [Identified operations](operations.md) answer a retry with the recorded decision, but the resource gate that this example uses takes no identity.
* Following a run is a stream of reads. `run.view` decides one read. A server that lets a caller follow a run rechecks each line with a [wait gate](../guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects), which this example does not use.
* Listing runs, enqueue, reindex and migrate have no row in the table.

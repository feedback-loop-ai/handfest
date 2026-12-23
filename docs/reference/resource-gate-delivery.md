# Resource gate delivery record

HF-203 lets a server enforce a [profiled grant](../guides/domain-profiles.md) on a resource that it owns. The [guide](../guides/embedding-facts.md#9-enforce-on-your-own-resource) describes the use. This record holds what was observed, what stays unproved, what other stories must recheck and which documents are stale.

## What stays unproved

The gate cannot check the server that embeds it. A permit does not show that the view held the resource still, that the server used only the resource and the action of the permit, that no other path reached the resource, that a use took effect or took effect only once, or that the server's authentication named the right caller. The [guide](../guides/embedding-facts.md#what-stays-unproved) states this to embedders.

* **The shipped commands still refuse profiled grants.** `handfest check`, `handfest request`, the approver and the three proxies have no definitions. This story enables none of them.
* The gate was not built into a real server. The example holds synthetic messages in memory and opens no connection.
* The server owes a clock, a revocation authenticator and a witness that never wait for the resource or the ledger. No test here can show that of another server's code.
* Handfest stores no recorded inputs. HF-212 owns that.

## Rechecks with unmerged stories

HF-907 and HF-904 were read at `09dfeb0` and `cc90a34`. None of their code is copied, and neither is merged here. HF-205, HF-212 and HF-911 have no code that could be read. Repeat each row on the tree that holds both changes, whichever merges first.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-907 | `crates/handfest-approver`, its `Cargo.toml`, `Cargo.lock`, `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md`, `docs/reference/cli.md`, `README.md`, the quickstart and folder guides | Both stories' statements stay in `ARCHITECTURE.md`, the security model and the status page. The approver still refuses a profiled request before any prompt. Run the dependency and license checks on the merged lock file. This story's checks for unchanged lock and test files hold only on its own branch |
| HF-904 | `crates/handfest-cli` (`main.rs`, new modules), `plugins`, `ARCHITECTURE.md` (the CLI row of the crate table), `docs/reference/cli.md`, the quickstart, `packaging/README.md` | `resource_gate_ledger_tests` passes with its `revoke` command. No installed guidance claims that a shipped command enforces a profiled grant. A revocation made by its documented steps on a shared ledger refuses the gate. The CLI reference keeps its refusal wording |
| HF-205 | Core `gate.rs`, `gate/evaluation.rs`, `gate/evaluation/scope.rs`, `gate/profiled.rs`, `gate/resource.rs`, `trust.rs`, `lib.rs`, `receipt/mod.rs`. Ledger `lib.rs`, `resource.rs`, `write.rs` (the shared `append_and_charge`), `write_resource.rs`, `anchored.rs`, `anchored_resource.rs`, `sqlite_trust.rs` (a comment). Pep `engine.rs`, `lib.rs`, `resource.rs`. `ARCHITECTURE.md`, the security model, status page, receipt and CLI references | Selection must not bypass the order, tenant, policy, scope or definition checks. It must charge only the chosen chain on the gate path too, and keep the typed causes. Recheck the exports and which mandate IDs a refusal names when several chains were considered. Decide whether its no-match outcome needs a row and a cause. Each story's statements stay in the shared documents |
| HF-212 | Core `gate.rs`, `gate/evaluation.rs`, `gate/profiled.rs`, `gate/resource.rs`, `lib.rs`, `receipt/mod.rs`. Ledger `lib.rs`, `resource.rs`, `write.rs`, `write_resource.rs`, `anchored.rs`, `anchored_resource.rs`, `sqlite_trust.rs` (a comment). Pep `engine.rs`, `lib.rs`, `resource.rs`. `ARCHITECTURE.md`, the receipt and CLI references, the embedding guide, security model and status page | It can record every member of `DecisionRecord` and the question's inputs, the policy bytes and tenant among them. Its replay reaches the resource functions and not only `authorize_profiled_v2`. Redaction keeps values, totals and blinding out of all output. Where it stores inputs, those of a gate receipt commit in the same transaction as the receipt and its charges, on a plain and a witnessed ledger, for all four appending methods of `ResourceLedger`, `record_resource_unverified` included. The envelopes that did not verify never reach the gate, so it has to add them to that call. No gate receipt is left without its inputs |
| HF-911 | `crates/handfest-approver`. Statements that name it in `README.md`, `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md`, `docs/reference/cli.md`, the quickstart, the folder guides and the product brief | This story changes no prompt code and leaves each statement in place. A profiled draft is still refused before any prompt. Older delivery and evidence records that name it are history and are not changed |
| HF-103 | `crates/handfest-http/tests/hf903_http_tests.rs`. The targets `resource_ledger_tests`, `resource_gate_tests`, `resource_gate_order_tests`, `resource_example_tests`, `resource_gate_ledger_tests` and the module `write_resource_tests` | It owns the load-sensitive HTTP target, which this story does not change. Repeat this story's tests with concurrent gates and a busy ledger under its changes |

## Stale documents, left unchanged

Both are refreshed once before the release rehearsal.

* [Product brief](../product-brief.md), lines 130 (HF-203 row), 136, 252 (contract of an embedded server), 272 (`handfest-core`), 274 (`handfest-ledger`), 275 (`handfest-pep`), 278 (`handfest-http`) and 288 (embedded resource authorization). Its line links into core `gate.rs` on 272 and 287 and into ledger `write.rs` on 44 and 327 shift.
* [P-256 review packet](p256-review-packet.md): the digest rows and expected results of core `gate.rs` and `gate/evaluation.rs`, on lines 172, 173, 218 and 219. Its file list does not name `gate/evaluation/scope.rs`, which takes checks out of a listed file. `scripts/check-review-packet.py` already fails at the planning base.

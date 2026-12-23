# Quickstart: HF-212

The commands of this file exist only after implementation. They use a scratch directory, synthetic data and disposable keys, and no network.

## Setup

Build the workspace, then run the story's tests and document checks from the repository root. Every test of this story has `hf212` in its name. The full gates are in the [plan](plan.md#commands).

```bash
cargo build --workspace --locked
cargo test --workspace --locked hf212
cargo test --workspace --all-features --locked hf212
python3 -I scripts/check-hf212-documents.py --self-test
python3 -I scripts/check-hf212-documents.py
```

To try capture and replay by hand, take a signed chain and a request as in the [quickstart guide](../../docs/guides/quickstart.md), and name an owner-only directory.

```bash
mkdir -m 700 records
handfest check --ledger ledger.sqlite --chain root.json leaf.json --actor-key "$ACTOR" \
  --action git.read --resource-kind repo --resource-id org/app --unpinned \
  --now 2026-12-23T12:00:00Z --capture records
handfest replay --ledger ledger.sqlite --records records --accept-unpinned
```

## Expected results

* The tests and both document checks pass; no test is ignored. The HF-212 check fails if `replay` leaves a command list, if an architecture page loses its replay sentence or if the `write.rs` link of `specs/architecture.md` moves off its code.
* `check` prints the same JSON as without `--capture`, and `records` holds one `0600` file named by the receipt hash.
* `replay` exits 0 with `"result":"reproduced"`, `order`, `charges` and `totals` `verified` and `checkpoint` `not_checked`.
* `replay` with `--tenant` and no `--accept-trust-policy` is a usage error and exits 2.
* After a request value in the record, such as `resource_id`, or a fact that the decision read is changed, `replay` exits 10. A change to a fact that the decision did not read changes nothing. This example supplies no facts.
* After a whole chain envelope is replaced by `{"redacted":true}`, `replay` exits 12. After the record is removed, it exits 11.

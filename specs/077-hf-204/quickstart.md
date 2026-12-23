# Quickstart: verify list and search authorization (HF-204)

The files named here are proposed; the commands work once the implementation is in place.

## Setup

A clean checkout, the pinned Rust toolchain and Python 3. No network, service or real mailbox:
all data is synthetic.

```bash
cargo run -p handfest-pep --example list_server --locked
cargo test -p handfest-core --test single_action_frozen_tests --test list_judgment_tests --test list_statement_tests --locked
cargo test -p handfest-core --lib gate::list --locked
cargo test -p handfest-ledger --lib list --locked
cargo test -p handfest-ledger --test list_ledger_tests --locked
cargo test -p handfest-pep --test list_gate_tests --test list_paired_tests --test list_order_tests --test list_action_facts_tests --test list_example_tests --locked
cargo test -p handfest-cli --test list_audit_cli_tests --locked
python3 -I scripts/check-hf204-documents.py
python3 -I scripts/check-hf204-documents.py --self-test
python3 -I scripts/check-hf202-documents.py
python3 -I scripts/check-hf203-documents.py
python3 -I scripts/check-hf205-documents.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
```

## Expected results

- The example lists a synthetic mailbox under a code-only grant: only the codes of `signin`
  messages, newest first, in pages. Asking for bodies is refused before the mailbox is opened. No
  socket is used.
- Paired collections that differ only in hidden rows give identical pages and cursors under a
  controlled clock with equal readings.
- With a view whose fact differs by action, no list or search returns a field that a single read of
  its action through `ResourceGate` refuses, and the view is asked once for each judged action of
  each admitted row.
- Under a condition on the row count, a row whose source does not answer one for every judged action
  is absent and charges nothing. Where only a sum limit reads the count, each returned row charges
  one, whatever the source states.
- All tests and checks pass and no existing test changed. The document check's self-test reports
  that each removed or restored statement was noticed.
- Coverage of added and changed production lines and branches is 100 percent, measured as the
  delivery record `docs/reference/list-gate-delivery.md` describes.

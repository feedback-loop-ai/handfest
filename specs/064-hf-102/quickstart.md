# HF-102 · Implementation verification

## Setup

Run from the root with the pinned Rust toolchain from [rust-toolchain.toml](../../rust-toolchain.toml), after the planned code and tests are in place. Use local temporary databases, disposable deterministic keys, verified facts and fixed UTC clocks. Use an otherwise eligible chain spanning all boundary times. Give the stored-late and stored-early scenarios separate disposable ledgers and independent receipt and quota baselines. Exercise the witness feature with the repository's local test doubles.

```bash
cargo test --locked -p handfest-core --test revocation_tests
cargo test --locked -p handfest-cli --test revocation_cli_tests
cargo test --locked -p handfest-ledger --test revocation_tests
cargo test --locked -p handfest-mcp --test revocation_mcp_tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
```

The feature-enabled gates include `witness-ots` in CLI and ledger. Local proof covers the code and transaction behavior. Real signing hardware, live witnessing and the frozen manuscript's benchmark results are outside this evidence.

## Expected results

- With each file and ledger assignment, MCP discovery lists the mapped tool at 10:04:59 and omits it at 10:10. Both reads leave receipts and quotas unchanged.
- A valid signature over an empty proof window authenticates individually. Core insertion rejects the equal endpoints, and each CLI command reports an invalid revocation proof in either file order.

- At 10:04:59 verification succeeds, the eligible request permits and an unmapped tool records its fallback. At 10:05:00 and every later US1 row within the mandate windows, both denial paths and verification match the same expected hop, target and ID. Exercise both targets, both file orders, both source assignments and a pre-cutoff replay with initial quotas restored in the fixture.
- At a tied cutoff the single-statement ruling holds before and at the boundary. Repetition and grouping yield the same match. Unrelated or unauthorized IDs contribute zero matches. An eligible distinct ID can still win when the duplicated ID is ineligible.
- Each invalid same-ID file fails at its admission boundary in either order. A valid file paired with corrupt stored history fails integrity. Those cases commit zero decisions and charges.
- Reopening reproduces the combined result. Omitting the transient file leaves only the original stored envelope. At 10:10, stored-early revokes and stored-late yields verified, permit and fallback. Audit validates the original stored history.
- A completed denial adds exactly one correctly attributed, hash-valid receipt and changes neither counter at any hop. A runtime-invalid chain supplies the reason even with active revocation. MCP denials deliver the existing JSON-RPC error and zero forwarded requests.

Record actual command outcomes and mutation checks against the expected evidence in the delivery run. [Traceability and mutation targets](plan.md#verification)

# Quickstart · Issue grants with an OpenPGP signing key

## Setup

Use the test suite’s stored GnuPG output and generated packet variants. The fixtures need no personal keyring.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --test openpgp_tests
```

## Expected results

- An OpenPGP grant can serve as the first step of a mixed two-step authorization.
- Neither a different key type nor a changed packet yields an accepted proof.

The selected local command passed (14 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/openpgp.rs`](../../crates/handfest-anchors/src/openpgp.rs) | Implementation | `ea58445` |
| [`crates/handfest-anchors/src/revocation.rs`](../../crates/handfest-anchors/src/revocation.rs) | Implementation | `ce157ab` |
| [`crates/handfest-anchors/tests/openpgp_tests.rs`](../../crates/handfest-anchors/tests/openpgp_tests.rs) | Verification | `ea58445` |

# Authentication of stored revocations (HF-903)

## Starting point

Prepared revision: `cd47725c6d78e296b3d4e76215dc1e92ca63b872` on `delivery/126-hf-903`. It contains `a193aac4cb8b1d4d0c9b2a0747eec88780feac08` and differs from it only under `specs/126-hf-903`.

Before any edit, on that revision:

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, and with `--all-features` | passed |
| `cargo test --workspace --locked --no-fail-fast` | 1,135 passed, 0 failed, 0 ignored |
| `cargo test --workspace --all-features --locked --no-fail-fast` | 1,147 passed, 0 failed, 0 ignored |
| All-feature inventory (`-- --list`) | 1,145 entries |
| `duplicate_cutoffs` | 12 passed |
| `hf107_cli_cutoffs` | 7 passed |

No failure was already present. The pass counts include a few child-process summaries that some tests print, so they exceed the inventory slightly.

## Cost of authenticating every stored row

`cargo run --release --locked -p handfest-cli --example hf903_revocation_cost` was run on 2026-12-23 before any program was wired to the authenticator. Machine: AMD Ryzen Threadripper PRO 3995WX with 8 CPUs visible, Linux 7.0.0-38-generic, release profile, ledger file in the temporary directory. The figures say nothing about slower disks or processors.

A whole decision transaction over genuine Ed25519 rows, and the structural read of the same rows, median of five:

| Stored rows | Decision, ms | Structural read, ms |
| ---: | ---: | ---: |
| 0 | 10.68 | 0.07 |
| 10 | 12.32 | 0.30 |
| 100 | 20.71 | 1.29 |
| 1,000 | 93.59 | 11.12 |
| 10,000 | 863.75 | 133.76 |

Time for one verification with the default registry (mean of 500, each sample asserted to verify before it was timed), and the decision time derived from it. The last column is the row count at which one decision would hold the exclusive lock for longer than the 5 s lock wait:

| Scheme | One verification, ms | 10 rows, ms | 100 rows, ms | 1,000 rows, ms | 10,000 rows, ms | Rows at 5 s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 | 0.0655 | 11.5 | 18.6 | 89.5 | 799.2 | 63,273 |
| PIV | 0.0619 | 11.4 | 18.2 | 86.0 | 763.6 | 66,263 |
| OpenPGP | 0.0633 | 11.4 | 18.3 | 87.3 | 777.1 | 65,097 |
| FIDO2 Ed25519 | 0.0830 | 11.6 | 20.3 | 107.0 | 974.4 | 51,772 |
| SSH-SK Ed25519 | 0.0905 | 11.7 | 21.1 | 114.6 | 1,049.5 | 48,029 |
| WebAuthn P-256 | 0.2233 | 13.0 | 34.3 | 247.3 | 2,377.2 | 21,083 |
| SSH-SK P-256 | 0.2331 | 13.1 | 35.3 | 257.1 | 2,475.3 | 20,244 |

The derived columns are calculated, not measured. 100 rows stay far below 1 s for every scheme, so the condition for a report to the operator before shipping was not met. No cache was added and no row is skipped.

The `paper2_bench` example, whose revocation case now attaches the real authenticator, ran to completion once in a release build after the wiring (1m09s, exit 0). No recorded result was updated.

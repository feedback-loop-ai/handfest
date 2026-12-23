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

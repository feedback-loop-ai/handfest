# Quickstart · Check the locked workspace and embedded core

## Setup

Install the repository toolchain and cache the locked dependencies. Full CI also requires `thumbv7em-none-eabihf`, the formatting and lint components, Bash and Python.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --workspace --locked
```

## Expected results

- The job includes two reduced-feature build checks and a reduced-feature host test.
- The job includes a warning-denying workspace lint, a locked test run and the hook suite.

The selected local command passed. The default workspace run passed 792 tests. See [the full set of checks](../assurance.md).

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | Implementation and checks | `631936b` |
| [`Cargo.toml`](../../Cargo.toml) | Configuration | `044f72c` |
| [`Cargo.lock`](../../Cargo.lock) | Configuration | `044f72c` |
| [`rust-toolchain.toml`](../../rust-toolchain.toml) | Configuration | `8320a05` |
| [`clippy.toml`](../../clippy.toml) | Configuration | `8320a05` |
| [`deny.toml`](../../deny.toml) | Configuration | `044f72c` |
| [`LICENSE-APACHE`](../../LICENSE-APACHE) | Implementation | `8320a05` |
| [`LICENSE-MIT`](../../LICENSE-MIT) | Implementation | `8320a05` |
| [`.gitignore`](../../.gitignore) | Implementation | `8320a05` |
| [`docs/house-rules.md`](../../docs/house-rules.md) | Reference | `9bfa474` |

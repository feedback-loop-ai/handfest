# Implementation plan · Load operator credentials after authorization

**Handfest** · Rust 2021 · `handfest-pep`, `handfest-exec`, `handfest-http` · [Repository pin](repos.yaml)

## Technical approach

`CredentialSource::validate` checks the reference without reading the value. After a permit the adapter calls `load`, which reads the environment or checks path components and the opened file, validates the text and wraps it in `SecretString`.

## Project structure

- [`crates/handfest-pep/src/secret.rs`](../../crates/handfest-pep/src/secret.rs)
- [`crates/handfest-exec/src/executor.rs`](../../crates/handfest-exec/src/executor.rs)
- [`crates/handfest-http/src/proxy.rs`](../../crates/handfest-http/src/proxy.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [034 · Shared authorization for a verified mandate chain](../034-shared-authorization/spec.md)
- [037 · Run a permitted process with a controlled environment](../037-process-execution/spec.md)
- [040 · Authorize and forward an HTTP request](../040-http-forwarding/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Allow an approved operation to use an operator credential without requiring the caller to supply its value. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4400ae3` · feat(pep,exec,http,mcp): extract shared handfest-pep and add zero-dep handfest-exec & handfest-http PEPs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

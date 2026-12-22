# HF-106 research

## Decision

Deliver a Markdown record, a Markdown packet whose fenced blocks are the commands, and a standard-library runner for those blocks. State the interim recommendation in [plan](plan.md#the-recommendation-the-record-states) and leave the choice open.

Everything below was read or compared at design time. Nothing was built.

### Current verifier

- [p256.rs](../../crates/handfest-anchors/src/p256.rs) is 713 lines, verify-only for public inputs, with 274 lines of unit tests in [p256_tests.rs](../../crates/handfest-anchors/src/p256_tests.rs). It has two commits, the latest on 2026-11-30.
- `P256PublicKey::from_sec1_uncompressed` accepts only 65-byte uncompressed SEC1. `verify_prehash` takes a 32-byte digest and two 32-byte scalars and accepts both S forms. `P256Error` has seven variants.
- `normalize_low_s` and `decode_minimal_positive_be_u256` are encoding rules used by the adapters. They stay in-house under either choice.
- `P256PublicKey`, `P256Error` and `P256_UNCOMPRESSED_KEY_LEN` are public exports of [lib.rs](../../crates/handfest-anchors/src/lib.rs).
- Direct callers, all in the anchors crate: [ssh_sk_p256.rs](../../crates/handfest-anchors/src/ssh_sk_p256.rs) (`parse_p256_key_from_key_id`, mandate and revocation verification), [webauthn_p256.rs](../../crates/handfest-anchors/src/webauthn_p256.rs) (low-S rule) and [webauthn_p256_signer.rs](../../crates/handfest-anchors/src/webauthn_p256_signer.rs). `SshSkP256PublicKey::public_key` and `webauthn_p256_key_id` carry `P256PublicKey` in their public signatures.
- Outside the crate, no code names `P256PublicKey` or `P256Error`. It reaches the verifier through adapter items: [keyid.rs](../../crates/handfest-cli/src/keyid.rs) (`SshSkAnyPublicKey`, `WebauthnP256Credential`), the approver's [signer.rs](../../crates/handfest-approver/src/signer.rs) (`SshSkAnySigner`, `WebauthnP256Signer`) and [paper2_bench.rs](../../crates/handfest-cli/examples/paper2_bench.rs) (`verify_webauthn_p256`, `WebauthnP256Signer`). Clippy with `--all-targets` builds that example, so an API change would reach it. The CLI, PEP, MCP, HTTP and exec crates also verify through `AnchorRegistry::default_registry`, which registers both P-256 verifiers.
- The SSH-SK and WebAuthn tests sign with `test_sign_prehash_with_nonce` and `test_public_key_from_secret` from `p256.rs`. Adoption has to replace these helpers.
- The module comment claims constant-time arithmetic, while `JacobianPoint::mul_add` branches on scalar bits. Verification inputs are public. This is a reviewer question.
- `is_multiple_of` is called in `handfest-core` and `handfest-anchors`. It may be newer than the declared Rust 1.88. That is unverified: `cargo +1.88.0 check --workspace --locked`.
- No outside audit or review of this verifier was located in the tracked `docs/`, `specs/`, `backlog/`, `README.md` or `ARCHITECTURE.md`.

### Evaluation baselines

- `Cargo.lock` holds `getrandom` 0.2.17 and 0.4.3 and `syn` 2.0.119 and 3.0.10. [deny.toml](../../deny.toml) sets `multiple-versions = "deny"` and lists no skip. `cargo deny` was not run, so whether it rejects today's graph is unverified. The evaluation therefore compares with a recorded baseline.
- The same holds for Rust 1.88: the workspace may not build on it today, so the library is judged in a throwaway crate and the workspace result is recorded separately.

### Library lines

From a retained copy of the crates.io index taken for the 20 December 2026 comparison (public source `https://index.crates.io/p2/56/p256`, copy SHA-256 `f87ae4179b04bfd3b78341b6bc592b9795a80ff2f105f9fc3b95d82d837bc134`). The index changes over time, so compare version records, not the file digest.

| Release | Declared Rust | `sha2` | Checksum | Note |
| --- | --- | --- | --- | --- |
| 0.14.0 | 1.85 | `^0.11` | `d2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a` | Published 2026-07-03 |
| 0.13.2 | 1.65 | `^0.10` | `c9863ad85fa8f4460f9c48cb909d38a0d689dba1f6f6988a5e3e0d31071bcd4b` | Published 2023-04-15. No later 0.13 release in the copy. License field absent from the index |

- 0.13.2 goes with `ecdsa` 0.16, which declares `digest` `^0.10.7` and `signature` `<2.3`, and `elliptic-curve` 0.13 with `rand_core` `^0.6.4`. These are lines the lockfile already holds. No new duplicate is expected, but no graph was resolved.
- In 0.13.2 the `ecdsa` feature also enables signing. A verify-only selection would need a direct `ecdsa` dependency.
- `ed25519-dalek` 3.0.0 declares `sha2` `^0.11`, `signature` `^3` and `rand_core` `^0.10`. Upgrading it with the workspace `sha2` and `rand_core` might remove the duplicates that 0.14.0 causes. This is a reading of declared requirements only, and it widens the change to Ed25519.
- Library error types, accepted SEC1 encodings and high-S behavior are unverified. An adapter has to keep its own 65-byte check to hold today's refusals. The evaluation therefore compares primitive cases by status only and allows one high-S conversion.
- The [HF-105 manifest](../../crates/handfest-anchors/tests/fixtures/p256/manifest.json) lists 21 Wycheproof cases as `unsupported` for their width. Each is labelled `invalid` in the corpus, so requiring refusal contradicts no source label.
- The adapter tests assert exact messages from encoding and low-S rules that run before `verify_prehash`. The revocation test asserts the Display text of `P256Error::SignatureMismatch`.
- No library was run against the HF-105 corpora. No crate archive is available here.

### Earlier statements

| # | Statement | Outcome at design | Compared with |
| --- | --- | --- | --- |
| 1 | Upstream says 0.14.0's curve arithmetic lacks an independent audit | confirmed against a copy | README at commit `27e62fdf973ef5f1b0a81d4577bec0aa323cde5f`, copy SHA-256 `b555f21e306f2a7e12b3db3fa1e9ebbfe8fd25713c0a3e9485ecb51f9c67b2a6` |
| 2 | 0.14.0 declares Rust 1.85 and Apache-2.0 or MIT | confirmed against copies. 0.13.2 license unverified | Manifest at that commit, copy SHA-256 `b6d6adebb746b9b3d90bde1deafbfe541240807e36e13d282dcaa49923b6b388`, and the index record |
| 3 | `ecdsa` enables SHA-256 and pulls `sha2` 0.11, against 0.10.9 and a deny-duplicates policy | confirmed, and its context corrected: the lockfile already holds two versions each of `getrandom` and `syn` | Same manifest, `Cargo.lock`, `deny.toml` |
| 4 | The small resolver examples selected 26 and 55 packages | confirmed against retained lockfiles, a dated observation of 20 December 2026 | Copies, SHA-256 `2de2f16f80384e737821ab00c526bb7e44e49d3857000b008a88d4025135ec01` and `45d3f5296ded141c8f13a6abbbbf6f4431b615821ca17777bf0cb2241834db08` |
| 5 | Seven names resolved twice: `block-buffer`, `cpufeatures`, `crypto-common`, `digest`, `rand_core`, `sha2`, `signature` | confirmed against the retained lockfile, same date and limit | Second copy above |
| 6 | Repeating resolution offline gave identical lockfiles | unverified. Only one lockfile per example and the logs are retained | `cargo +1.98.0 generate-lockfile --offline` twice, then `cmp` |
| 7 | The registry checksum of 0.14.0 | confirmed against the retained index record | Table above |

The delivery repeats each comparison it can and records its own outcome. The retained copies are not public and no tracked file points to them. A packet command never needs them.

## Alternatives

| Alternative | Why not |
| --- | --- |
| Simpler: a documented manual procedure, or a short shell loop that extracts and runs the blocks | Meets "documented check" with less code. It compares exit status only, or needs a second copy of the expected results, and it does not report skipped commands or refuse a malformed block. The runner costs more code and keeps one source of truth. |
| A Rust integration test that runs the packet | It would start Cargo inside `cargo test`, tie every later edit of a reviewed file to the default gates and block unrelated stories. |
| Reuse the HF-105 reproduction blocks | They require `4d0b71c` and inputs outside Git. |
| Digests in a separate manifest file | A second format and parser. A `sha256sum --check` block in the packet works for a reviewer by hand and in the runner. |
| Recommend adopting 0.13.2 now | It likely adds no duplicate version, but nothing about it was built or run, the retained index shows no release on that line since April 2023 and its audit status is unverified. |
| Recommend adopting 0.14.0 now | Needs policy exceptions or a wider Ed25519 and `sha2` upgrade, and upstream states no independent audit of its curve arithmetic. |
| Require the library to reproduce HF-105's typed outcomes | A library with an opaque error would fail while accepting and refusing exactly the right inputs. The lost detail is an adoption cost, not a conformance failure. |
| Exclude the 21 wrong-width cases from the evaluation | They are the inputs on which a lenient signature parser would show. All are labelled invalid. |
| Also judge 0.14.0 with a companion `ed25519-dalek`, `sha2` and `rand_core` upgrade | It might remove the duplicates, but it changes Ed25519 and needs its own tests and scope. The owner can ask for it. |
| Absolute pass conditions: `cargo deny` accepts the graph, the workspace builds on 1.88 | Shorter, but either may already fail before a library is added. The condition could then never be observed. |
| A required block list inside the runner | The runner would refuse a shortened packet by itself, but it would hold a second inventory and every temporary-repository test would need all thirteen blocks. The test of the real packet binds the list instead. |
| Recommend keeping the verifier without conditions | Treats passing corpora as assurance they do not give. |
| Compare `ring`, `aws-lc-rs` or `openssl` in depth | Issue 19 names RustCrypto. No source for the others is held, so the record asserts nothing about them and names `https://crates.io/crates/<name>` as the place to start. |

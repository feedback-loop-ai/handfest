# P-256 conformance evidence

HF-105 checks Handfest's P-256 verification against two public corpora, ten SSH-SK and WebAuthn adapter cases and one signed MCP revocation. Everything runs offline with `cargo test`. This record holds the sources, results, controls, historical findings and limits.

| Revision | Full SHA |
| --- | --- |
| Approved plan | `3051d99761de02bdd689542351adce046a3ec050` |
| Final test revision | `4d0b71cd79eced0d70e5256952f6fef7c4510166` |
| Previous test revision, replaced | `6980b41db96dfe5aa81710e27bf50723758ecc56` |

Every result below was observed at the final test revision unless a row says otherwise. The line links open the tree at the HF-110 evidence revision `65d1e29`, where each was read again. Later commits may change only this file and the task marks. All dispositions are the implementer's. When this was written, verification and independent review of this revision had not run. The review of the previous delivery and the changes it led to are under [review of `afb7e51`](#review-of-afb7e51).

## Result

| Check | Declared | Executed | Accepted | Refused | Unsupported |
| --- | --- | --- | --- | --- | --- |
| `p256_conformance_nist_sigver` | 15 | 15 | 3 | 12 | 0 |
| `p256_conformance_wycheproof_p1363` | 262 | 241 | 173 | 68 | 21 |
| Both corpora | 277 | 256 | 176 | 80 | 21 |
| `ssh_sk_p256::tests::p256_conformance_ssh_sk` | 4 | 4 | 2 | 2 | 0 |
| `webauthn_p256::tests::p256_conformance_webauthn` | 6 | 6 | 1 | 5 | 0 |

* These are counts of emitted case records, compared with IDs and lengths enumerated separately from the source files. Observed totals equal the expected ones, with no unexpected verdict in either of two runs. The adapter cases stay outside the 277.
* Two equations also hold and are only arithmetic: declared = executed + unsupported, and executed = accepted + refused.
* All NIST refusals are `verify:SignatureMismatch`. The Wycheproof refusals are 50 `verify:InvalidSignatureScalar`, 13 `verify:SignatureMismatch` and 5 `verify:PointAtInfinity`.
* `p256_conformance_fixture_integrity` adds three `sha256-match` and two `accounting-match` records. Each run emits 297 records, including five summaries.
* No corpus case has an upstream `acceptable` verdict. The rule for one, a reviewed decision with a nonblank rationale, is exercised with a local case only.
* The full workspace gate passed on its first run at this revision, with temporary test files in memory. This gives no evidence about slow disks. On disk, inherited `handfest-ledger` tests failed at earlier revisions. See [failed attempts](#failed-attempts).

## Reproduce

Use a clean checkout of the final test revision, a populated Cargo cache and the staged inputs in `.brokkr/state/tasks/handfest-roadmap/HF-105-inputs`. The [quickstart](../../specs/067-hf-105/quickstart.md) holds the complete blocks. These are their default inputs and the shortest check.

```bash
export CARGO_NET_OFFLINE=true
export HF105_APPROVAL=3051d99761de02bdd689542351adce046a3ec050
export HF105_TEST_SHA="${HF105_TEST_SHA:-4d0b71cd79eced0d70e5256952f6fef7c4510166}"
test "$(git rev-parse HEAD)" = "$HF105_TEST_SHA"
cargo test --offline --locked -p handfest-anchors --test p256_conformance
cargo test --offline --locked -p handfest-anchors --lib p256_conformance
cargo test --offline --locked -p handfest-mcp --test p256_revocation_conformance
```

| Quickstart block | Observed |
| --- | --- |
| [Provenance](../../specs/067-hf-105/quickstart.md#final-provenance-replay) | Exit 0. Printed the full test SHA and three `working copy and raw Git blob match` lines. |
| [Replay](../../specs/067-hf-105/quickstart.md#offline-verifier-replay) | Exit 0. 594 records in two identical runs. The 24 `fixture_validation_` tests, including the 19 contract selectors, and the digest selector passed. |
| [MCP revocation](../../specs/067-hf-105/quickstart.md#workspace-revocation-proof) | Exit 0. Signer, emitter, envelope comparison and snapshot test passed. |
| [Isolated package](../../specs/067-hf-105/quickstart.md#isolated-anchors-package) | Exit 0. 44 library tests passed. |
| [Inherited SSH and CLI](../../specs/067-hf-105/quickstart.md#inherited-ssh-checks-and-restored-p-256-regressions) | Exit 0. Every named selector and all 13 SSH target tests passed. |
| [Workspace gates](../../specs/067-hf-105/quickstart.md#final-workspace-gates) | First attempt, exit 0, with `TMPDIR` in memory. Format and `clippy -D warnings` clean. 829 workspace tests and 86 `witness-ots` CLI tests passed, none failed or ignored. |
| [Review 1198](../../specs/067-hf-105/quickstart.md#review-1198-controls) | Exit 0. Both selectors passed. |
| [History, pre-test stage](../../specs/067-hf-105/quickstart.md#final-evidence-reconciliation) | Exit 0. Eight parent edges, all inside the approved paths. |

Cargo 1.98.0 (797e8a9bc 2026-08-05) and rustc 1.98.0 (88d9e12ae 2026-08-18) on Linux.

### Failed attempts

Full workspace gate runs, oldest first:

| Revision | Temporary files | Result |
| --- | --- | --- |
| `6980b41`, first | on disk | Exit 101. `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors` in `handfest-ledger` failed with `hot rollback journal … requires recovery before read-only audit`. The `witness-ots` step did not start. |
| `6980b41`, second | on disk | Exit 101. Same test, same diagnostic. |
| `6980b41`, third | on disk | Exit 0. 826 passed. |
| `9e44bf2`, verification | on disk | Exit 101. `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit` failed with `Storage("database is locked")`. |
| `9e44bf2`, three repeats | on disk | Exit 101 each time, same error. The first and third stopped at the test named in the first row, the second at `audit_snapshot_stays_consistent_under_concurrent_writes`. |
| `9e44bf2`, one repeat with `--no-fail-fast` | on disk | Exit 101. 823 passed and 3 failed, all with the same error: the tests from the first and fourth rows and `concurrent_multi_thread_open_on_fresh_database_initializes_schema_cleanly`. |
| `9e44bf2`, three repeats | in memory | Exit 0 each time, 826 passed. |
| `afb7e51`, verification and review | in memory | Passed, 826 tests, as stated in the review record. |
| `4d0b71c`, this revision | in memory | Exit 0 on the first run. The figures above come from it. |

`9e44bf2f78fe9f1537b31a6b50784260ae2bdf1d` and `afb7e51c5db96dc5b9dcf4f2e0b8a984d2580fba` differ from `6980b41db96dfe5aa81710e27bf50723758ecc56` only in this file and the task marks.

By operator decision of 2026-12-22 the verification gate keeps temporary test files in memory. No ledger test, assertion or timeout changed. HF-910 owns the ledger defect, which is still open.

HF-105 changes nothing in `handfest-ledger`. Run alone, 40 times per round, the first test gave the same diagnostic 24 and 31 times at the approved plan revision, and 29 and 34 times at `6980b41`. The host load average was between 226 and 274 on eight cores. One more failure at the plan revision had a cause that was not captured. The reader has a fixed 500 ms budget to see the journal clear, so the test depends on timing. It failed this way before HF-105.

The later failures are lock timeouts. SQLite waits at most 5 seconds for a lock, and each commit waits for `fsync`. To test slow storage as the cause, a preload library delayed each `fsync` and `fdatasync` call. The tests ran unmodified at the HF-901 revision `e0d75aa52697c238cdc553b6cc261975d0bedc6b`, which has no HF-105 change:

| Test in `handfest-ledger` | No delay | Delayed |
| --- | --- | --- |
| `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit` | 0 of 5 failed | 4 of 5 at 100 ms, 5 of 5 at 200 ms and at 300 ms |
| `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors` | 4 of 10 failed | 10 of 10 at 200 ms |
| `audit_snapshot_stays_consistent_under_concurrent_writes` | 0 of 10 failed | 10 of 10 at 200 ms |
| `concurrent_multi_thread_open_on_fresh_database_initializes_schema_cleanly` | 0 of 10 failed | 0 of 10 at 200 ms alone, 1 of 6 at 300 ms with its whole target |

All four can therefore fail without HF-105 when storage is slow. In memory the second and third passed 10 of 10 at that revision. Those trials were not repeated for this revision. Until HF-910 lands, the workspace gate can fail on this host's disk for reasons outside HF-105.

## Sources

| File | Origin | SHA-256, retained and upstream |
| --- | --- | --- |
| [nist-cavp-fips186-4-sigver.rsp](../../crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp) | `186-4ecdsatestvectors/SigVer.rsp` in the [NIST CAVP archive](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-4ecdsatestvectors.zip), listed on the [CAVP page](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/digital-signatures) | `e9841c3d12e323042751460d0b8ef4bc59c2640105ec7da4852775f80ab10191` |
| [ecdsa_secp256r1_sha256_p1363_test.json](../../crates/handfest-anchors/tests/fixtures/p256/ecdsa_secp256r1_sha256_p1363_test.json) | [Wycheproof](https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json) at `c0cfeee0654850a5f407628a00381e6e685227cd`, blob `d5c41c1d498a69f81e9ddf49bc217217e1ccc2b8` | `c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986` |
| [LICENSE.wycheproof](../../crates/handfest-anchors/tests/fixtures/p256/LICENSE.wycheproof) | `LICENSE` at the same commit, blob `7a4a3ea2424c09fbe48d455aed1eaa94d9124835` | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |

* The NIST archive has SHA-256 `fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752` and its readme `4f82fd967392f327e29db9318643379cedb760dfea73c249b4f9a1ffd09bb0c8`.
* Before anything was retained, all seven staged files matched their pinned digests, both NIST members matched the archive entries byte for byte, and both Wycheproof files matched their blobs at the pinned commit. The same checks passed again at the final test revision.
* **NIST terms.** The staged terms carry the non-SRD notice. Works of NIST employees are not subject to copyright in the United States and may be subject to foreign copyright. They come as is, without warranty. The archive readme and the `SigVer.rsp` header name no third-party terms.
* **Wycheproof terms.** Apache License 2.0, retained in full. The pinned README says Copyright 2016-2026 The Wycheproof Authors. The tree listing shows `LICENSE` and no notice file. Nine groups name `github/davidben/ecdsa-r-s-edge-cases` or `github/davidben/ecdsa-s-pow2` as their source.
* [manifest.json](../../crates/handfest-anchors/tests/fixtures/p256/manifest.json) records these facts, the ordered case IDs, one expectation or exclusion per case, and the counts. Both suites are `verified` with no missing evidence. [.gitattributes](../../crates/handfest-anchors/tests/fixtures/p256/.gitattributes) stops Git from changing line endings.
* A separate Python implementation of P-256 computed the expectations before execution. It agreed with every upstream label.

This read-only comparison repeats the byte checks. The [pre-retention blocks](../../specs/067-hf-105/quickstart.md#pre-retention-provenance) also check names, pins and digests, and hold the original copy commands. The copy commands overwrite the retained files, so do not use them to check a checkout.

```bash
inputs=.brokkr/state/tasks/handfest-roadmap/HF-105-inputs
fixtures=crates/handfest-anchors/tests/fixtures/p256
commit=c0cfeee0654850a5f407628a00381e6e685227cd
corpus=ecdsa_secp256r1_sha256_p1363_test.json
python3 -c 'import sys, zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))' \
  "$inputs/186-4ecdsatestvectors.zip" 186-4ecdsatestvectors/SigVer.rsp \
  | cmp - "$fixtures/nist-cavp-fips186-4-sigver.rsp"
git --git-dir="$inputs/wycheproof.git" cat-file blob "$commit:testvectors_v1/$corpus" | cmp - "$fixtures/$corpus"
git --git-dir="$inputs/wycheproof.git" cat-file blob "$commit:LICENSE" | cmp - "$fixtures/LICENSE.wycheproof"
sha256sum "$fixtures/nist-cavp-fips186-4-sigver.rsp" "$fixtures/$corpus" "$fixtures/LICENSE.wycheproof"
```

### NIST cases

`Line` is where the row starts in the retained file.

| Case | Line | Upstream result | Observed |
| --- | --- | --- | --- |
| `[P-256,SHA-256]/1/1` | 1294 | `F (3 - S changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/2` | 1301 | `F (2 - R changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/3` | 1308 | `F (4 - Q changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/4` | 1315 | `P (0 )` | accept `verify:Ok(())` |
| `[P-256,SHA-256]/1/5` | 1322 | `P (0 )` | accept `verify:Ok(())` |
| `[P-256,SHA-256]/1/6` | 1329 | `F (2 - R changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/7` | 1336 | `F (4 - Q changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/8` | 1343 | `F (1 - Message changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/9` | 1350 | `F (3 - S changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/10` | 1357 | `F (2 - R changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/11` | 1364 | `F (3 - S changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/12` | 1371 | `F (1 - Message changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/13` | 1378 | `F (4 - Q changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/14` | 1385 | `F (1 - Message changed)` | refuse `verify:SignatureMismatch` |
| `[P-256,SHA-256]/1/15` | 1392 | `P (0 )` | accept `verify:Ok(())` |

### Unsupported Wycheproof cases

`verify_prehash` takes two 32-byte scalars, so a signature of another width cannot reach it unaltered. All 21 cases are labeled `invalid` upstream. They count as unsupported and prove nothing about the verifier. For each one the reason was derived from the raw width and equals the manifest entry and the emitted record.

| Case | Group | Upstream comment | Flags | Label | Actual bytes | Required bytes |
| --- | --- | --- | --- | --- | --- | --- |
| `2` | 1 | replaced r by r + n | RangeCheck | invalid | 66 | 64 |
| `3` | 1 | replaced r by r + 256 * n | RangeCheck | invalid | 68 | 64 |
| `5` | 1 | replaced r by r + 2**256 | IntegerOverflow | invalid | 66 | 64 |
| `6` | 1 | replaced r by r + 2**320 | IntegerOverflow | invalid | 82 | 64 |
| `7` | 1 | replaced s by s + n | RangeCheck | invalid | 66 | 64 |
| `8` | 1 | replaced s by s + 256 * n | RangeCheck | invalid | 68 | 64 |
| `9` | 1 | replaced s by s + 2**256 | IntegerOverflow | invalid | 66 | 64 |
| `10` | 1 | replaced s by s + 2**320 | IntegerOverflow | invalid | 82 | 64 |
| `121` | 6 | incorrect size of signature | SmallRandS, ArithmeticError, SignatureSize | invalid | 2 | 64 |
| `123` | 7 | incorrect size of signature | SmallRandS, ArithmeticError, SignatureSize | invalid | 2 | 64 |
| `125` | 8 | incorrect size of signature | SmallRandS, ArithmeticError, SignatureSize | invalid | 2 | 64 |
| `127` | 9 | incorrect size of signature | SmallRandS, ArithmeticError, SignatureSize | invalid | 2 | 64 |
| `129` | 10 | incorrect size of signature | SmallRandS, ArithmeticError, SignatureSize | invalid | 2 | 64 |
| `131` | 11 | incorrect size of signature | SmallRandS, ArithmeticError, SignatureSize | invalid | 2 | 64 |
| `133` | 12 | incorrect size of signature | SmallRandS, ArithmeticError, SignatureSize | invalid | 2 | 64 |
| `135` | 13 | incorrect size of signature | SmallRandS, ArithmeticError, SignatureSize | invalid | 2 | 64 |
| `145` | 21 | incorrect size of signature | ArithmeticError, SignatureSize | invalid | 16 | 64 |
| `147` | 22 | incorrect size of signature | ArithmeticError, SignatureSize | invalid | 26 | 64 |
| `149` | 23 | incorrect size of signature | ArithmeticError, SignatureSize | invalid | 32 | 64 |
| `151` | 24 | incorrect size of signature | ArithmeticError, SignatureSize | invalid | 40 | 64 |
| `207` | 79 | point with x-coordinate 0 | ArithmeticError | invalid | 66 | 64 |

## Adapter cases

The inputs are public signatures committed before this change. [ssh_sk_p256_cli_tests.rs](../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs) supplies `P256_KEY_ID`, `P256_PUB_LINE`, `MANDATE_SSHSIG_B64` and `REVOCATION_SSHSIG_B64`. [webauthn_p256_cli_tests.rs](../../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs) supplies `KEY_ID`, `DISPATCHER_KEY_ID`, `AUTH_DATA_UP_UV_B64`, `MANDATE_CLIENT_DATA_B64` and `MANDATE_SIGNATURE_B64`. All nine copies equal their originals. Every variation edits signature bytes, and nothing was signed.

`Input` is the length and SHA-256 of the decoded `signature_hex`. `Actual result` is what the production adapter returned.

| Case | Edit | Input | Actual result |
| --- | --- | --- | --- |
| ssh_sk `low-s` | s replaced by n − s as a 32-byte mpint, enclosing lengths updated | 310 bytes, `10384a743dc4c60e10224eea2c237d343c9a9db2599438c007da94f87b4a454e` | `Ok(VerifiedMandate { … })`, in full below |
| ssh_sk `high-s` | none, the committed signature | 311 bytes, `9fb53b094594380b3ea657bf5cba588dc2840b05d2528f3b911c5c2174257209` | `Ok(VerifiedMandate { … })`, in full below |
| ssh_sk `redundant-r` | low-S form, one `00` before r, enclosing lengths updated | 311 bytes, `8cf02290c7643dc23fc1ec823e8b6908d7450f8af8486ef4bc34c5eb17378126` | `Err(InvalidSignature("non-canonical leading zero byte in ECDSA r mpint"))` |
| ssh_sk `redundant-s` | low-S form, one `00` before s, enclosing lengths updated | 311 bytes, `4086bf1d63085cb055100969f32c6431bba6810122fca74597abc59e31286167` | `Err(InvalidSignature("non-canonical leading zero byte in ECDSA s mpint"))` |
| webauthn `low-s` | none, the committed 70-byte DER signature | 265 bytes, `c14d366b5815c0a458a72dfa8d4ee87ebe95ae225a81a6dc0e847e7b98c830ab` | `Ok(VerifiedMandate { … })`, in full below |
| webauthn `high-s` | s replaced by n − s, 71-byte DER | 266 bytes, `6803716403910994036ea99b879175de78110d3cc933e605bfb93ace3ede62ec` | `Err(InvalidSignature("WebAuthn ECDSA signature is not low-S (malleable high-S encoding)"))` |
| webauthn `redundant-r` | one `00` at the start of the r INTEGER, enclosing lengths updated | 266 bytes, `81c6fe8813a419cf4e8c7ebf7e3b665cae89b861b51bad12033f1389ab68c6b0` | `Err(InvalidSignature("non-canonical leading zero byte in ECDSA r DER INTEGER"))` |
| webauthn `redundant-s` | one `00` at the start of the s INTEGER, enclosing lengths updated | 266 bytes, `d1d86b32923ab65d1c9d354271011fc0a2fdef9ca6638c4f2cb2b843b0121b2d` | `Err(InvalidSignature("non-canonical leading zero byte in ECDSA s DER INTEGER"))` |
| webauthn `trailing-outside` | one `00` after the sequence, only the field length updated | 266 bytes, `9082bf61ee2c7d8ccdcab1c73c8060cf356508beb4df8464e8f90a7ca11754ee` | `Err(InvalidSignature("ECDSA signature DER SEQUENCE length byte 0x44 does not match its 69 content byte(s)"))` |
| webauthn `trailing-inside` | one `00` at the end of the sequence, sequence and field lengths updated | 266 bytes, `ef695e25a50402c2dde1132d6dc5d414b56afdc12dd395e54185110815c6e4a8` | `Err(InvalidSignature("ECDSA signature DER SEQUENCE has 1 trailing byte(s)"))` |

Both WebAuthn S forms verify at the primitive, so refusing `high-s` is adapter policy. SSH-SK accepts both forms. [`p256_conformance_ssh_sk`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L1321) and [`p256_conformance_webauthn`](../../crates/handfest-anchors/src/webauthn_p256_tests.rs#L1380) assert every mandate and proof field and each full diagnostic. Run them with `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::p256_conformance_ssh_sk -- --exact` and `cargo test --offline --locked -p handfest-anchors --lib webauthn_p256::tests::p256_conformance_webauthn -- --exact`. Add `--show-output` to print the full inputs and results.

SSH-SK `low-s` and `high-s` returned the same value:

```text
Ok(VerifiedMandate { ast: HandfestAst { parent: None, from: ActorDecl { kind: Human, name: "Valentin", key: KeyId { scheme: "ssh-sk-p256", value: "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299" }, attrs: {} }, to: ActorDecl { kind: Agent, name: "Claude", key: KeyId { scheme: "ed25519", value: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }, attrs: {} }, max_hops: 0, allow: [ActionPat { segments: ["git", "pr", "merge"], wildcard: false }], on: [ResourceSel { kind: "repo", pattern: "feedback-loop-ai/handfest" }], where_clauses: [Predicate { field_path: "context.time", op: Gte(Timestamp(1795539600)) }, Predicate { field_path: "context.time", op: Lt(Timestamp(1795568400)) }, Predicate { field_path: "resource.author", op: Eq(Str("valentin")) }], limits: [Calls(2)] }, proof: VerifiedAnchorProof { anchor_id: "yubikey-ssh-sk", assurance: Passkey, signer_key: KeyId { scheme: "ssh-sk-p256", value: "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299" }, actor_kind: Human, valid_from: 1795539600, valid_until: 1795568400 } })
```

WebAuthn `low-s` returned:

```text
Ok(VerifiedMandate { ast: HandfestAst { parent: None, from: ActorDecl { kind: Human, name: "Valentin", key: KeyId { scheme: "webauthn-p256", value: "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794" }, attrs: {} }, to: ActorDecl { kind: Agent, name: "Dispatcher", key: KeyId { scheme: "ed25519", value: "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48" }, attrs: {} }, max_hops: 1, allow: [ActionPat { segments: ["git", "pr", "merge"], wildcard: false }], on: [ResourceSel { kind: "repo", pattern: "feedback-loop-ai/*" }], where_clauses: [], limits: [] }, proof: VerifiedAnchorProof { anchor_id: "biometric-webauthn", assurance: Passkey, signer_key: KeyId { scheme: "webauthn-p256", value: "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794" }, actor_kind: Human, valid_from: 1795539600, valid_until: 1795568400 } })
```

### SSH-SK transcript

Python recomputed these values from the public bytes, and both S forms verified against the resulting prehash in the separate P-256 implementation.

1. The preimage is the six bytes `SSHSIG` followed by four SSH strings. Each string is a four-byte big-endian length and then its bytes.
2. The 69-byte transcript is SHA-256 of the application, the flags byte, the four-byte big-endian counter and SHA-256 of the preimage.
3. ECDSA verifies SHA-256 of the transcript.

| Value | Mandate | Revocation |
| --- | --- | --- |
| Namespace string | length 20, `handfest-v1-envelope` | length 18, `handfest-v1-revoke` |
| Reserved string | length 0 | length 0 |
| Hash name string | length 6, `sha512` | length 6, `sha512` |
| Payload hash string | length 64, SHA-512 of the 739-byte payload<br>`cf5464a911ca27589b240290ab0a00903b33cdba6200f3e970e097903df1d22ffebf9017f1c7ed9aefa00544527c079b7af3bc00d8c7ad29597b306eeb6c47fd` | length 64, SHA-512 of the 576-byte payload<br>`8e4ec6428d8fa217eecbeae937b366c58d566ec4ad65a1e2384fa76c2ad783d09f3269f994837fead34173e5271d4a08cc562fd5116110049eb201f94d0b5965` |
| Preimage | 112 bytes, SHA-256 `ff01cb22d4587f4e2a6e2018bf76aa83b177cbb61c51c5ec7d7e3d541870b3cd` | 110 bytes, SHA-256 `149ceca0cf810947403bdd14dcc0df6c56111a85e16cbc782d84cd2fc8eacb73` |
| Application | `ssh:handfest`, SHA-256 `ed78ba2fc60bf0eb566bd83d1b59263eb2acfcea24a30c97700e23a8331d1bda` | the same |
| Flags and counter | `01`, 17 | `05`, 18 |
| Prehash | `839cfcd8adf260e77d33cf51286e9afea4f96969cb93c5497e941a9c5572f294` | `9ccd71031ae53ffb1872d3a1bdd3a82ee51efadc6dd2b4e8a561daffaaad3664` |
| SSHSIG strings | 135, 20, 0, 6, 120 bytes, 311 bytes in all | 135, 18, 0, 6, 121 bytes, 310 bytes in all |
| Key strings | 34, 8, 65, 12 bytes | 34, 8, 65, 12 bytes |
| r and s mpints | 32 and 33 bytes, high-S | 33 and 33 bytes, high-S |

The payload starts with the domain, `handfest-v1-envelope` or `handfest-v1-revoke`, and a zero byte. Anchor ID, assurance, actor kind and signer key follow, each after an eight-byte length. Then come the two validity times as eight-byte integers and the canonical text after an eight-byte length.

### WebAuthn transcript

| Value | Content |
| --- | --- |
| Challenge | `0yPNR-pkYM6gLpyfjsi6PGa26V9WpFiWC1onsRvGuZk`, the unpadded base64url SHA-256 of `handfest-mandate-v1:` and the 608-byte mandate payload |
| Relying party and origin | `handfest.local`, `https://handfest.local` |
| Type, flags, counter | `webauthn.get`, `05` (UP and UV), 7 |
| Authenticator data | `a92f5b7f09bfb5073010c90ae99a7e4f24f7f1bb88644b5e15ea0edf90ce1e200500000007` |
| Client data | 135 bytes, `{"type":"webauthn.get","challenge":"0yPNR-pkYM6gLpyfjsi6PGa26V9WpFiWC1onsRvGuZk","origin":"https://handfest.local","crossOrigin":false}` |
| SHA-256 of client data | `fbcff069fd2afe3caac3894d6206d17a4e5c38b273e6c26a9dfc13a443dc5105` |
| Prehash | `5424553e845347a8058b35cf9d5598c742eacfc8631d0600b92b4c969f9a35d1`, SHA-256 of the authenticator data and the client data hash |

All six cases keep these bytes. The largest signature is 71 bytes, inside the 72-byte field limit, so each refusal comes from the DER or low-S check it names.

## MCP revocation

[`ssh_sk_p256_revocation_reaches_mcp_snapshot`](../../crates/handfest-mcp/tests/p256_revocation_conformance.rs#L9) passes the public envelope to `handfest_mcp::verify_revocations`. This regression is outside the corpus and adapter counts.

| Check | Observed |
| --- | --- |
| Snapshot | One verified entry |
| Revocation ID | `sha256:d594a48ecde02fbe6b07f4f25286b60b37c634f2c520f2b5a276c1fcfcd4c9e9`. A Python SHA-256 of the canonical text with its final newline gives the same value |
| Mandate target | `sha256:47641d53dd56806a770430f7e3af5f2d755fcc132ca20994af191486eb351207`. A Python SHA-256 of the canonical SSH-SK mandate gives the same value |
| Changed scalar | Flipping the low bit of the last s byte (`88` to `89`) keeps every length and the scalar range. The result is `ProxyError::Anchor(AnchorError::InvalidSignature("P-256 ECDSA signature verification failed"))` |
| Same envelope in both crates | [`ssh_sk_p256_presigned_revocation_emits_envelope`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L1362) emits one object, and every field equals [hf105-ssh-sk-p256-revocation.json](../../crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json) |
| Comparison controls | Without the object: `expected one anchor revocation, observed 0`. With a changed `valid_from`: `anchor and MCP signed revocations differ`. The original passed before and after |

The signed actor is `Valentin`, the anchor `yubikey-ssh-sk`, the window 1795546800 to 253402300799, the flags `05` and the counter 18. The unchanged [`ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L352) also passed. It signs with a synthetic key and checks the UP+UV runner, the exact `args[5]` namespace, Passkey assurance and the registry result.

## Isolated package

`handfest-core-0.1.0.crate` and `handfest-anchors-0.1.0.crate` were built, extracted outside the checkout and resolved offline. The check printed `packaged core is local and registry dependencies match the workspace lock` before anything compiled. Cargo and rustc inside the extracted crate were 1.98.0. The unfiltered library suite passed 44 tests, including `ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace` and `ssh_sk_p256_presigned_revocation_emits_envelope`. The anchors archive now includes the three upstream files, about 1 MB uncompressed.

## Controls

Each control ran in a disposable `git clone --no-hardlinks` of the final test revision, then passed again after the original was restored. Controls change fixture inputs, bookkeeping or expected values. No loader check, verifier or policy was edited in a control.

### Failing comparisons

All 51 controls failed as intended, then passed when restored. These show that each new test can fail. A changed expected value proves only that the comparison works. The usual way, removing the tested behavior, was not used because this story forbids editing checks and verification code.

| Control | Command | Change | Observed |
| --- | --- | --- | --- |
| M03 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_nist_sigver -- --exact` | Expected value for `[P-256,SHA-256]/1/4` changed to `VerifyRefuse(SignatureMismatch)` after preflight | Comparison failed: `nist_sigver case [P-256,SHA-256]/1/4 (NIST Some(NistSource { line: 1315, reason: Some("(0 )") }), Wycheproof None): expected VerifyRefuse(SignatureMismatch), observed Accept` |
| M03w | `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_wycheproof_p1363 -- --exact` | The same for Wycheproof case `1` | Comparison failed with case `1`, group 1, its flag and comment, and actual `Accept` |
| I1 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_fixture_integrity -- --exact` | NIST file removed | `required fixture nist-cavp-fips186-4-sigver.rsp: No such file or directory` |
| I2 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_fixture_integrity -- --exact` | One digit changed in the Wycheproof corpus | `SHA-256 mismatch for ecdsa_secp256r1_sha256_p1363_test.json` |
| I3 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_fixture_integrity -- --exact` | Only `upstream_license_sha256` contradicted | `Metadata("wycheproof_p1363", "source.upstream_license_sha256", None, "58d1…", "58d0…")` |
| S1 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_manifest_structure -- --exact` | Third suite left out of the edited manifest | Test failed: expected the `unknown suite` refusal, the manifest loaded |
| S2, S3 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_manifest_structure -- --exact` | Unknown suite field or root field left out | Test failed: expected the `unknown field` refusal, the manifest loaded |
| S4 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_manifest_structure -- --exact` | Required suite field kept | Test failed: expected ``missing field `source` ``, the manifest loaded |
| S5 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_manifest_structure -- --exact` | Requested suite kept | Test failed: actual `None`, expected `missing suite nist_sigver` |
| S6 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_binds_source_digests -- --exact` | Unknown source field left out | Test failed: actual `None`, expected `unknown source field licence_sha256` |
| W1 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_wycheproof_fields -- --exact` | Odd-length hex replaced by `00` | Test failed: actual `None`, expected the refusal for the case |
| W2 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_wycheproof_fields -- --exact` | Required group field kept | Test failed: expected ``missing field `sha` ``, the corpus loaded |
| N1 to N5 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_nist_fields -- --exact` | In turn: empty value filled, odd-length hex and non-hex text replaced by `00`, 33-byte value left at 32 bytes, deleted line kept | Test failed each time: actual `None`, expected `Malformed("nist_sigver", "[P-256,SHA-256]/1/1")` |
| K1 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_invalid_expected_outcome -- --exact` | Off-curve key left unchanged | Test failed: actual `VerifyRefuse(SignatureMismatch)`, expected `KeyRefuse(NotOnCurve)` |
| B1 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_ineligible_wycheproof_exclusion -- --exact` | Balanced `executed` count raised by one | Test failed: `Count("wycheproof_p1363", "executed", 241, 240)` |
| I4 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_fixture_integrity -- --exact` | NIST accounting record not emitted | Test failed: `nist-accounting` missing from the fixed list |
| A3 | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::p256_conformance_ssh_sk -- --exact` | Case `high-s` left out | Test failed: `p256_conformance_ssh_sk case inventory` |
| A4 | `cargo test --offline --locked -p handfest-anchors --lib webauthn_p256::tests::p256_conformance_webauthn -- --exact` | Case `low-s` left out | Test failed: `p256_conformance_webauthn case inventory` |
| F, 21 controls | `cargo test --offline --locked -p handfest-anchors --test p256_conformance <selector> -- --exact` for each `fixture_validation_` test except the three named `fixture_validation_rejects_malformed_…` | One refused input made valid, or one expected value changed | Each named test failed |
| D1 | `cargo test --offline --locked -p handfest-anchors --test p256_conformance nist_explicit_digest_passes_verbatim -- --exact` | Rehashed digest replaced by the original digest | Test failed: actual `Accept`, expected `VerifyRefuse(SignatureMismatch)` |
| A1 | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::p256_conformance_ssh_sk -- --exact` | Redundant r byte left out of the input | Test failed at `redundant-r`: expected refusal, observed `Ok(VerifiedMandate …)` |
| A2 | `cargo test --offline --locked -p handfest-anchors --lib webauthn_p256::tests::p256_conformance_webauthn -- --exact` | Redundant r byte left out of the input | Test failed at `redundant-r`: expected refusal, observed `Ok(VerifiedMandate …)` |
| R1 | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::ssh_sk_p256_presigned_revocation_emits_envelope -- --exact` | Signed `valid_from` raised by one | Test failed: `InvalidSignature("P-256 ECDSA signature verification failed")` |
| R2 | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::ssh_p256_signer_checks_software_runner_results -- --exact` | Scalar change left out of the mismatch input | Test failed: actual `Ok` |
| R3 | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::ssh_p256_checks_revocation_fields_before_verification -- --exact` | Uppercase hex replaced by the original | Test failed: actual `None`, expected the lowercase-hex refusal |
| R4 | `cargo test --offline --locked -p handfest-mcp --test p256_revocation_conformance ssh_sk_p256_revocation_reaches_mcp_snapshot -- --exact` | One scalar byte changed in the public fixture | Test failed: `Anchor(InvalidSignature("P-256 ECDSA signature verification failed"))` |

### Provenance and history refusals

| Change | Observed refusal |
| --- | --- |
| Retained NIST file missing | `FileNotFoundError` naming the file |
| First byte of the Wycheproof corpus changed | `retained file mismatch ecdsa_secp256r1_sha256_p1363_test.json` |
| Only `upstream_license_sha256` contradicted | `provenance mismatch for wycheproof_p1363.source.upstream_license_sha256 (LICENSE.wycheproof)` |
| Wrong `member` in the manifest only | `provenance mismatch for nist_sigver.source.member` |
| Wrong `SigVer.rsp` path in the staged record only, and in both records | `staged archive name mismatch SigVer.rsp`, twice |
| Wrong `readme_member` in the manifest only | `provenance mismatch for nist_sigver.source.readme_member` |
| Wrong `Readme.txt` path in the staged record only, and in both records | `staged archive name mismatch Readme.txt`, twice |
| NIST Git blob converted to LF in disposable child `e4628625b9ad6eefda722dadf6cb144a570cd676` of the final test revision | `retained Git blob mismatch SigVer.rsp` |
| Inert marker `7f6028a04caa280e3f1358d0fdc06bb227227d32` and its revert `b5e06031ffce86bb0a41f2494041c2f3893092ff` placed before a commit with the test tree, `247c6bbe1e2a9f2bf1d82219b1aef4affb5ac677` | `3051d99761de02bdd689542351adce046a3ec050 -> 7f6028a04caa280e3f1358d0fdc06bb227227d32: pre-test paths ['hf105-marker.txt']` |

After each file or record control was restored, the replay printed the test SHA and all three matches. The checks left the missing and changed files as they were. The unmodified history passed after the marker control. A missing stage and a missing delivery revision were also refused.

### Replay validator refusals

These test the validator that reads emitted records, not the Rust loader. Each was refused in both runs, and the original records passed.

| Change to in-memory records | Observed refusal |
| --- | --- |
| One check removed | `missing checks ['p256_conformance_nist_sigver'], unexpected checks []` |
| One case removed | `p256_conformance_nist_sigver case inventory mismatch` |
| One acceptance and one refusal swapped in each suite, totals unchanged | Mismatch at `[P-256,SHA-256]/1/1` and at Wycheproof `1` |
| Only their outcomes swapped | Mismatch at the same two cases |
| `unsupported` count replaced by an extra field | `p256_conformance_wycheproof_p1363 summary counts missing field unsupported` |
| Case `2` claims 68 bytes in the manifest and the record | Case `2`: `exclusion reason expected '66-byte P1363 signature …', observed '68-byte P1363 signature …'` |
| Case `2` claims 68 bytes in the record only | Outcome mismatch at case `2`, expected the 66-byte reason |

### Typed loader refusals

These assertions pass because the unmodified loader returns the exact refusal.

| Input | Refusal | Test |
| --- | --- | --- |
| Empty selected NIST group, at end of file and before a header on line 2 | `Malformed("nist_sigver", "line 2")` | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) |
| Incomplete row at end of file and before the next header, at `/1/1`, `/1/2` and `/2/1`, under `[P-256,SHA-256]` and `local-digest` | `Malformed("nist_sigver", <case ID>)` in all twelve combinations. Restored rows keep their line, verdict and reason | [`assert_incomplete_nist_rows`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1609) |
| Local digest row with both inputs, neither, a duplicate, an empty, short, long or non-hex digest, a bad separator or a bare CR | `Malformed("nist_sigver", "local-digest/1/1")` | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) |
| Wycheproof case `2` with no decision, and with a 68-byte reason | `MissingDecision("wycheproof_p1363", "2")`, twice | [`fixture_validation_rejects_ineligible_wycheproof_exclusion`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1207) |
| Case `2` relabeled `valid`, and case `4` excluded with counts that `reconcile` accepts | `IneligibleExclusion` with labels `valid` and `invalid`, actual lengths 66 and 64, required length 64 | [`fixture_validation_rejects_ineligible_wycheproof_exclusion`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1207) |
| `unsupported` count replaced by an extra field of the same object size | `Malformed("nist_sigver", "counts missing field unsupported")` | [`fixture_validation_rejects_inconsistent_counts`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1478) |
| NIST `[P-256,SHA-256]/1/1` in both disposition maps. NIST, Wycheproof and direct reads | `DuplicateDisposition` with owner `nist_sigver`, that ID and `Both`, three times | [`fixture_validation_rejects_duplicate_raw_disposition`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1267) |
| Wycheproof `1` in both disposition maps. NIST, Wycheproof and direct reads | `DuplicateDisposition` with owner `wycheproof_p1363`, `1` and `Both`, three times | [`fixture_validation_rejects_duplicate_raw_disposition`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1267) |
| NIST row, under `[P-256,SHA-256]` and `local-digest`, with `Msg`, `Qx`, `Qy`, `R`, `S` or `Result` deleted. Empty `Result`. `Qx`, `Qy`, `R` or `S` empty or 33 bytes wide. Any of the five hex fields with odd-length or non-hex text | `Malformed("nist_sigver", <namespace>/1/1)` in all 50 cases. The unchanged row loads | [`fixture_validation_rejects_malformed_nist_fields`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1927) |
| Third suite in the manifest, for both requested suites | `Malformed("third_suite", "unknown suite")` | [`fixture_validation_rejects_malformed_manifest_structure`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1849) |
| Unknown field in a suite or at the root, a required field missing, a wrong JSON type, truncated JSON | `Malformed` naming the suite or `manifest`, and the field where there is one | [`fixture_validation_rejects_malformed_manifest_structure`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1849) |
| Requested suite missing | `Malformed(<suite>, "missing suite <suite>")` for each suite | [`fixture_validation_rejects_malformed_manifest_structure`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1849) |
| Unknown field `licence_sha256` in `source`, for both suites | `Malformed(<suite>, "unknown source field licence_sha256")` | [`fixture_validation_binds_source_digests`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1708) |
| Wycheproof corpus truncated, with a group missing `sha`, or with odd-length or non-hex `msg`, `sig` or key | `Malformed("wycheproof_p1363", …)`, with the case ID for bad hex | [`fixture_validation_rejects_malformed_wycheproof_fields`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1906) |
| Named open suite with intact files and balanced counts | Loads, then fails completeness with `Open("nist_sigver", ["upstream-blob-check"])` | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) |

The already rehashed local digest is different: it loads, and the verifier returns `SignatureMismatch`. The original digest is accepted. `local-digest/1/1` stays outside the corpus counts.

## Historical findings

Original severities stay visible and earlier rulings stand as history. `Addressed` is the implementer's view of the evidence at `4d0b71cd79eced0d70e5256952f6fef7c4510166`. Each command below was run at that revision. Severity and disposition are for the independent review to decide.

### Archive identities

| Archive | Identity |
| --- | --- |
| Review 1911 run archive, embedded in the export as `archive_sha256` | `a7142861b7469e16398ee4baacd7780d6e1e61e9e97d23102517e5acc149fe5e` |
| Review 1911 export, `HF-105-review-1911.json` | `b56c336a0c9fb0fcb0a53e4d40c29c70548585ce278ab853ef0b5314dd5c27b5` |
| Linked rulings source archive | `6f7cde5442530cb7a263994695cdd71530f27e2655427b99c2d4122976654685` |
| Tests-only patch, ten paths | `94b77708312b8d9c7a954212ac24b5690558074c0aef482532a9138d3a12b50c` |

The rulings export does not name a member for each linked observation. Its chief note credits correctness with the two review 1198 items. The archive keeps only IDs and severities for ten of the eleven ruling 190 findings, so those rows say `ID only`.

### Ruling 190

Run `implement-yubikey-slice-5-zero-d-4f95e711`, reviewed `719db2b`, ruling severity high.

| ID | Member | Severity | Original wording | Source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ssh-pub-bare-cr-at-eof` | correctness | high | LF splitting leaves an unterminated final segment, and unconditional CR stripping makes that segment pass validation. | [`remaining_error_branches_and_any_signer_dispatch_coverage`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L767) | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::remaining_error_branches_and_any_signer_dispatch_coverage -- --exact` | A CRLF line loads. The same line ending in a bare CR at end of file returns `InvalidPublicKey` naming the bare CR. | Addressed. |
| `ssh-signer-domain-asymmetry` | adversarial | medium | ID only. | [`signer_fails_closed_on_unknown_prefix_and_mismatched_application`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L679) | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::signer_fails_closed_on_unknown_prefix_and_mismatched_application -- --exact` | An unknown signing domain and a different application are refused with their own diagnostics. | Addressed. |
| `p256-affine-reduction-vector` | correctness and adversarial | medium | ID only. | [`affine_x_greater_than_n_reduces_modulo_n`](../../crates/handfest-anchors/src/p256_tests.rs#L226) | `cargo test --offline --locked -p handfest-anchors --lib p256::tests::affine_x_greater_than_n_reduces_modulo_n -- --exact` | A point with x = n + 3 verifies with r = 3, and r = 4 returns `SignatureMismatch`. | Addressed. |
| `p256-cavp-vector` | correctness | medium | ID only. | [`p256_conformance_nist_sigver`](../../crates/handfest-anchors/tests/p256_conformance.rs#L996) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_nist_sigver -- --exact` | Both replays matched all 15 CAVP cases, 3 accepted and 12 refused, against the separate source inventory. | Addressed. Conformance evidence only, not CAVP validation. |
| `ssh-p256-signer-refusals` | adversarial | medium | ID only. | [`ssh_p256_signer_checks_software_runner_results`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L1401) | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::ssh_p256_signer_checks_software_runner_results -- --exact` | Recorded mandate and revocation armor is accepted. Command failure, malformed armor, missing user presence and a changed scalar return their exact typed errors. | Addressed. The runner replays recorded output. |
| `ssh-p256-wire-and-metadata-refusals` | adversarial | medium | ID only. | [`ssh_p256_checks_revocation_fields_before_verification`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L1460) | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::ssh_p256_checks_revocation_fields_before_verification -- --exact` | The original envelope verifies. A truncated key field, truncated signature field, non-hex and uppercase hex, a 128-digit key and the `ed25519` scheme return their exact typed errors. | Addressed. |
| `mcp-p256-revocation-coverage` | correctness and adversarial | medium | ID only. | [`ssh_sk_p256_revocation_reaches_mcp_snapshot`](../../crates/handfest-mcp/tests/p256_revocation_conformance.rs#L9) | `cargo test --offline --locked -p handfest-mcp --test p256_revocation_conformance ssh_sk_p256_revocation_reaches_mcp_snapshot -- --exact` | Full envelope equality, one snapshot entry with the pinned ID and target, and the typed mismatch for one changed scalar byte. | Addressed. |
| `cli-p256-revocation-reason` | correctness | medium | ID only. | [`cli_ssh_sk_p256_end_to_end_sign_verify_check_revoke_and_audit`](../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs#L127) | `cargo test --offline --locked -p handfest-cli --no-default-features --test ssh_sk_p256_cli_tests cli_ssh_sk_p256_end_to_end_sign_verify_check_revoke_and_audit -- --exact` and the `witness-ots` CLI run | `verify` stderr contains `mandate chain revoked` and `revoked by sha256:`. The denied `check` JSON has a `reason` containing `revoked by sha256:`. | Addressed. This covers the denial reason. The operator text given with `--reason` is not in the denial message and no test asserts it there. |
| `ssh-base64-unreachable-empty` | adversarial | low | ID only. | [`decode_standard`](../../crates/handfest-core/src/base64.rs#L43), [`parse_openssh_pub_rejects_malformed_inputs_and_trailing_bytes`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L284) | `cargo test --offline --locked -p handfest-core --no-default-features base64::tests::rfc4648_vectors_and_all_byte_values_round_trip -- --exact` and `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests parse_openssh_pub_rejects_malformed_inputs_and_trailing_bytes -- --exact` | Empty input returns an empty vector, with no panic path. A missing key blob is refused before decoding. | Addressed. |
| `anchors-envelope-module-size` | correctness and adversarial | low | ID only. | [lib.rs](../../crates/handfest-anchors/src/lib.rs) | `wc -l crates/handfest-anchors/src/*.rs` | Inspection: `lib.rs` has 754 lines, under the 800-line rule. Envelope parts live in `revocation.rs` (392), `signer.rs` (178) and `error.rs` (200). | Addressed. |
| `p256-unused-copy-accessor` | correctness | low | ID only. | [`as_sec1_bytes`](../../crates/handfest-anchors/src/p256.rs#L195) | `grep -n "pub .*fn" crates/handfest-anchors/src/p256.rs` | Inspection: `P256PublicKey` has one byte accessor. It returns a reference, and the SSH-SK key type reuses it. | Addressed. |

### Ruling 194

Run `implement-yubikey-slice-1-ssh-sk-f4dd625f`, reviewed `91303c2`, ruling severity high. Adversarial said `security-hold` and correctness said `residual`. The archive gives no IDs, so rows use member and position.

| Item | Severity | Original wording | Source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- |
| adversarial 1 | high | 1. [high] crates/handfest-anchors/src/ssh_sk.rs:52 (and :45, :59, :65) — Bare '\r' and control-character smuggling in SshSkPublicKey::parse_openssh_pub weakens the single-key refusal boundary and allows WYSIWYS terminal key spoofing. Failing case: SshSkPublicKey::parse_openssh_pub("sk-ssh-ed25519@openssh.com &lt;B64_ATTACKER&gt;\rsk-ssh-ed25519@openssh.com &lt;B64_VICTIM&gt; bob@yubikey\n") returns Ok(SshSkPublicKey) bound to &lt;B64_ATTACKER&gt; instead of Err(AnchorError::InvalidPublicKey): line 45 only rejects NUL (0x00), str::lines() (line 52) does not split on bare '\r' (0x0d) so the multi-entry guard at line 59 is bypassed, and split_ascii_whitespace() (line 65) splits on '\r' and '\x0c' and silently discards everything after the base64 token as a comment (while terminal inspection via `cat bob.pub` overwrites &lt;B64_ATTACKER&gt; with &lt;B64_VICTIM&gt;, causing `handfest keyid --ssh-key` to emit the attacker's KeyId; similarly "sk-ssh-ed25519@openssh.com\x0c&lt;B64&gt;\n" returns Ok here while OpenSSH rejects it). | [`ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv -- --exact` | Two keys joined by a bare CR, a CR as first separator and a form feed are each refused as control characters. | Addressed. |
| adversarial 2 | medium | 2. [medium] crates/handfest-anchors/src/ssh_sk.rs:345 (and crates/handfest-anchors/src/lib.rs:551) — Weak/small-order torsion and non-canonical RFC 8032 Ed25519 public keys are accepted when parsing public keys. Failing case: SshSkPublicKey::parse_openssh_pub (and `handfest keyid --ssh-key`) on an sk-ssh-ed25519@openssh.com blob carrying the 32-byte all-zero 4-torsion key [0u8; 32] or non-canonical y = p + 3 encoding f0ff...ff7f returns Ok (deriving ssh-sk-ed25519:0000...0000 or a distinct second KeyId ssh-sk-ed25519:f0ff...ff7f for the same curve point as 0300...0000) instead of Err(AnchorError::InvalidPublicKey), because ed25519_dalek::VerifyingKey::from_bytes performs permissive ZIP-215 decompression without checking verifying_key.is_weak() or canonical encoding. | [`ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv -- --exact` | The all-zero key is refused as weak and y = p + 3 as non-canonical. | Addressed. |
| adversarial 3 | medium | 3. [medium] crates/handfest-anchors/src/ssh_sk.rs:346 (and :375-376) — Untested security/error branches in Ed25519 point decompression and inner signature-blob framing (House Rules 6 & 10). Failing case: Replacing the VerifyingKey::from_bytes error branch at ssh_sk.rs:346 (0 hits under cargo llvm-cov) or the read_u8/read_u32 truncation branches inside parse_ssh_sk_signature_blob at ssh_sk.rs:375-376 with unreachable!() leaves `cargo test --workspace --locked` green, because no test passes a 32-byte non-curve point (e.g. [2, 0, ..., 0]) and ssh_sk_tests.rs:858 only truncates the outer SSHSIG buffer rather than the inner sig_blob. | [`ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960), [`ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1091) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv -- --exact` and `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation -- --exact` | A point off the curve is refused. Inner blobs without flags and with a short counter are refused at those fields. | Addressed. |
| adversarial 4 | medium | 4. [medium] crates/handfest-anchors/src/ssh_sk.rs:428 (and :446) — Key-path validation accepts empty/NUL paths and mis-resolves `.pub` dotfiles. Failing case: When `./.pub` exists in CWD, SshSkPublicKey::from_key_path(Path::new("")) (`handfest keyid --ssh-key ""`) resolves "" + ".pub" -&gt; ".pub" and returns Ok instead of rejecting an empty path (and SshSkSigner::from_pub_str("", valid_pub, runner) / from_pub_str("a\0b.pub", valid_pub, runner) return Ok); conversely, SshSkPublicKey::from_key_path(Path::new("/dir/.pub")) on a valid `.pub` file fails with Err(AnchorError::InvalidPublicKey) looking for `/dir/.pub.pub` because Path::extension() is None for dotfiles without a stem. | [`ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv -- --exact` | Empty and NUL paths are refused, and a `.pub` dotfile loads its key. | Addressed. Raw path bytes were run on Linux only. |
| adversarial 5 | low | 5. [low] crates/handfest-anchors/src/ssh_sk.rs:487 — decode_base64_strict relies on callers never passing an empty slice and panics at the boundary. Failing case: decode_base64_strict("") passes `bytes.len().is_multiple_of(4)` (0 % 4 == 0) and panics at `.expect("callers pass non-empty base64 tokens")` instead of returning Err. | [`decode_standard`](../../crates/handfest-core/src/base64.rs#L43), [`parse_openssh_pub_rejects_malformed_inputs_and_trailing_bytes`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L284) | `cargo test --offline --locked -p handfest-core --no-default-features base64::tests::rfc4648_vectors_and_all_byte_values_round_trip -- --exact` and `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests parse_openssh_pub_rejects_malformed_inputs_and_trailing_bytes -- --exact` | The shared decoder returns an empty vector for empty input. | Addressed. |
| correctness 1 | medium | medium \| crates/handfest-anchors/src/ssh_sk.rs:90 \| Reading the whole .pub file as UTF-8 rejects a valid OpenSSH SK public key when its optional comment ends in a non-UTF-8 byte such as 0xff. OpenSSH fingerprints that file successfully, while both Handfest keyid and sign reject it during load. | [`ssh_sk_ed25519_loads_public_file_with_opaque_comment`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L267), [`pub_parsing_hardening_and_dotfile_support`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L391) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_ed25519_loads_public_file_with_opaque_comment -- --exact` and `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::pub_parsing_hardening_and_dotfile_support -- --exact` | Files whose comment holds `0xff` load for both key types. | Addressed. |
| correctness 2 | medium | medium \| crates/handfest-anchors/src/ssh_sk.rs:65 \| The .pub parser treats a bare CR between the key type and base64 field as whitespace, so keyid accepts a malformed entry that OpenSSH rejects. An otherwise valid key line with only the first space replaced by CR reproduces the format disagreement. | [`ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L960) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv -- --exact` | Replacing only the first space by CR is refused. | Addressed. |
| correctness 3 | medium | medium \| crates/handfest-anchors/tests/ssh_sk_tests.rs:685 \| All checked-in successful signatures set flags to 0x01. Replacing the bitmask check with equality to 0x01, or hashing only the UP bit, survives these fixtures and rejects valid UP+UV signatures with flags 0x05. | [`ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1091) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation -- --exact` | A signature with flags `05` verifies as Passkey. | Addressed. |
| correctness 4 | medium | medium \| crates/handfest-anchors/src/ssh_sk.rs:271 \| The SSH tests do not distinguish strict Ed25519 verification from ordinary verification. The regression case is an SSHSIG test vector with a small-order Ed25519 point where strict and ordinary verification differ. | [`ssh_sk_mandate_propagates_strict_verification_errors`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1479), [`ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1091) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_mandate_propagates_strict_verification_errors -- --exact` and `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation -- --exact` | Both complete function bodies on the mandate path matched, and four in-memory source variants were rejected. At runtime the valid UP+UV key accepted counter 7 and refused the same signature with counter 8. The source comparison, not the runtime case, separates strict from ordinary verification. | Addressed. |
| correctness 5 | medium | medium \| crates/handfest-anchors/tests/ssh_sk_tests.rs:419 \| The no-handle-read test writes an invalid but readable file. An accidental read of the handle whose bytes are discarded before loading the companion would leave the test green. | [`ssh_sk_companion_lookup_observes_reads_at_both_entry_points`](../../crates/handfest-cli/src/ssh_sk_read_observer_tests.rs#L96) | `cargo test --offline --locked -p handfest-cli --no-default-features --bin handfest tests::ssh_sk_read_observer::ssh_sk_companion_lookup_observes_reads_at_both_entry_points -- --exact` | In both resolvers the companion access time advanced, the readable dummy handle, the orphan and the idle peer stayed armed, and a deliberate discarded read advanced its control. Only reads that update access time are visible. | Addressed. A filesystem that suppresses access times cannot show this. |
| correctness 6 | medium | medium \| crates/handfest-cli/tests/cli_tests.rs:1375 \| The base64 fixture encoder is copied across crates and again in crates/handfest-cli/src/main_tests.rs:318. A fix to the two-byte padding case in one copy leaves the same encoding path in the other two copies untouched. | [`rfc4648_vectors_and_all_byte_values_round_trip`](../../crates/handfest-core/src/base64.rs#L115) | `cargo test --offline --locked -p handfest-core --no-default-features base64::tests::rfc4648_vectors_and_all_byte_values_round_trip -- --exact` | All three fixture builders call `encode_standard`. A search found no old helper names, and reading the files found no renamed padding copy. `foo → Zm9v`, `fo → Zm8=` and `f → Zg==` passed. | Addressed. |
| correctness 7 | medium | medium \| crates/handfest-cli/src/main_tests.rs:225 \| Clap failures are checked by flag text instead of the typed ErrorKind. The both-keys case would accept a different parse error that mentions both options instead of requiring ArgumentConflict. | [`cli_sign_flags_reject_conflict_or_missing_and_parse_keyid`](../../crates/handfest-cli/src/main_tests.rs#L412) | `cargo test --offline --locked -p handfest-cli --no-default-features --bin handfest tests::cli_sign_flags_reject_conflict_or_missing_and_parse_keyid -- --exact` | Conflicting and missing key options return the typed `ArgumentConflict` and `MissingRequiredArgument`. | Addressed. |
| correctness 8 | low | low \| crates/handfest-cli/tests/cli_tests.rs:1496 \| The fake ssh-keygen script interpolates temporary paths into shell source. A TMPDIR containing a literal dollar sign followed by a name such as $cache expands in the script and breaks the end-to-end test. | [`ssh_sk_end_to_end_keyid_sign_verify_check_and_audit`](../../crates/handfest-cli/tests/cli_tests.rs#L1543) | `cargo test --offline --locked -p handfest-cli --no-default-features --test cli_tests ssh_sk_end_to_end_keyid_sign_verify_check_and_audit -- --exact` | The fake signer script single-quotes every path, and the end-to-end test passed. | Addressed. Unix only. |

### Review 1590

These eight are also the last eight of the 32 historical rows.

| ID | Severity | Original observation | Original site | Current source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ssh-strict-verification-evidence` | medium | T018 relies on HF-901 for strict Ed25519 verification coverage. The named regression selects zero tests at dbfc9f6, and the combined replay used the earlier HF-105 revision 76dd32e. | `docs/reference/p256-conformance.md:159` | [`ssh_sk_mandate_propagates_strict_verification_errors`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1479), [`ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1091) | `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_mandate_propagates_strict_verification_errors -- --exact` and `cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation -- --exact` | Both complete function bodies on the mandate path matched, and four in-memory source variants were rejected. At runtime the valid UP+UV key accepted counter 7 and refused the same signature with counter 8. The source comparison, not the runtime case, separates strict from ordinary verification. | Addressed. |
| `ssh-handle-read-observation` | medium | The candidate's handle test writes a readable dummy handle and checks companion selection. Reading and discarding the handle bytes leaves every assertion passing. | `docs/reference/p256-conformance.md:160` | [`ssh_sk_companion_lookup_observes_reads_at_both_entry_points`](../../crates/handfest-cli/src/ssh_sk_read_observer_tests.rs#L96) | `cargo test --offline --locked -p handfest-cli --no-default-features --bin handfest tests::ssh_sk_read_observer::ssh_sk_companion_lookup_observes_reads_at_both_entry_points -- --exact` | In both resolvers the companion access time advanced, the readable dummy handle, the orphan and the idle peer stayed armed, and a deliberate discarded read advanced its control. Only reads that update access time are visible. | Addressed. |
| `ssh-fixture-base64-duplication` | medium | The anchor and CLI fixtures still implement Base64 padding separately at ssh_sk_tests.rs:28 and cli_tests.rs:1376. T018 credits consolidation on a different tree. | `docs/reference/p256-conformance.md:161` | [`rfc4648_vectors_and_all_byte_values_round_trip`](../../crates/handfest-core/src/base64.rs#L115) | `cargo test --offline --locked -p handfest-core --no-default-features base64::tests::rfc4648_vectors_and_all_byte_values_round_trip -- --exact` | All three fixture builders call `encode_standard`. A search found no old helper names, and reading the files found no renamed padding copy. `foo → Zm9v`, `fo → Zm8=` and `f → Zg==` passed. | Addressed. |
| `manifest-duplicate-disposition` | low | Parsing into serde_json::Value discards earlier duplicate expectation keys. Two conflicting entries for Wycheproof case 1 can pass T007 when the last entry matches the observed result. | `crates/handfest-anchors/tests/p256_conformance.rs:95` | [`fixture_validation_rejects_duplicate_raw_disposition`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1267) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_duplicate_raw_disposition -- --exact` | Two entries for case `1` whose last value is correct return `DuplicateDisposition` with `Expectations`. | Addressed. |
| `verifier-comparison-mutation-evidence` | low | T012 lacks a recorded failure from changing a passing expectation at the Rust verifier comparison. Swapping emitted records exercises only the replay validator. | `docs/reference/p256-conformance.md:115` | [`audit_cases`](../../crates/handfest-anchors/tests/p256_conformance.rs#L940) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_nist_sigver -- --exact`, control M03 | Expected `VerifyRefuse(SignatureMismatch)`, actual `Accept` at `/1/4`, then a restored pass. | Addressed. M03 edits an expected value. |
| `anchors-packaged-test-fixture` | medium | The anchors unit tests include an MCP fixture through a sibling-crate path. The anchors package contains the test source but omits the fixture, so its standalone unit tests cannot compile. | `crates/handfest-anchors/src/ssh_sk_p256_tests.rs:940` | [`presigned_revocation`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L1265) | The [package block](../../specs/067-hf-105/quickstart.md#isolated-anchors-package) | The extracted anchors crate compiled and passed 44 library tests with no MCP tree beside it. | Addressed. |
| `nist-explicit-digest-coverage` | low | T005 requires explicit NIST digests to pass through verbatim. Every retained vector supplies a message and no direct test exercises Digest, so hashing it a second time would leave the suite green. | `crates/handfest-anchors/tests/p256_conformance.rs:369` | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance nist_explicit_digest_passes_verbatim -- --exact` | The supplied digest reaches the verifier unchanged and is accepted. A rehashed one returns `SignatureMismatch`. | Addressed. |
| `open-suite-blank-evidence-test` | medium | The status controls cover an empty list and a named item. Removing the guard against a list containing only whitespace leaves the tests green and loses the required loader refusal for unnamed evidence. | `crates/handfest-anchors/tests/p256_conformance.rs:79` | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_invalid_suite_evidence -- --exact` | Blank evidence is refused at index 0 alone and at index 1 after a valid name. | Addressed. The archived guard removal was not repeated. |

### Review 1408

| ID | Severity | Original observation | Original site | Current source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `manifest-duplicate-key-attribution` | medium | Parsing Serde error text assigns duplicate dispositions to the requested suite and misclassifies duplicate counts or suite keys as case IDs. | `crates/handfest-anchors/tests/p256_conformance.rs:205` | [`fixture_validation_rejects_duplicate_manifest_keys`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1334) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_duplicate_manifest_keys -- --exact` | Duplicate root, suite, field and metadata keys carry the exact key, kind and owner. Attribution comes from the visited map, not error text. | Addressed. |
| `untyped-verifier-outcomes` | medium | The audit compares Debug strings, allowing unknown expected verifier outcomes through decision validation. | `crates/handfest-anchors/tests/p256_conformance.rs:620` | [`fixture_validation_rejects_invalid_expected_outcome`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1382) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_invalid_expected_outcome -- --exact` | Outcomes decode to `Accept`, `KeyRefuse` or `VerifyRefuse` before verification. An unknown name, a wrong boundary and a status mismatch are refused. | Addressed. |
| `metadata-mutation-evidence` | low | M10 records only the first schema assertion failure and omits isolated curve, hash and numberOfTests mutation results. | `docs/reference/p256-conformance.md:117` | [`fixture_validation_rejects_wycheproof_source_metadata`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1109) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_wycheproof_source_metadata -- --exact` | Schema, group curve, group hash and `numberOfTests` are changed one at a time, each with its exact refusal. | Addressed. The archived guard removal was not repeated. |
| `historical-test-selector-evidence` | low | Historical rows for SSH flags, signer application, PEM handling and opaque comments credit assertions outside their cited test selectors. | `docs/reference/p256-conformance.md:183` | The ruling tables in this file | Each command in those tables | Each row cites the test that contains the assertion. Flags: [`ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1091). Application: [`signer_fails_closed_on_unknown_prefix_and_mismatched_application`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L679). PEM: [`ssh_p256_signer_checks_software_runner_results`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L1401). Comments: [`ssh_sk_ed25519_loads_public_file_with_opaque_comment`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L267). | Addressed. |

### Review 1672

| ID | Severity | Original observation | Original site | Current source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `license-integrity-fixture-identity` | medium | The license check accepts the corpus path and digest together and emits a license match without reading LICENSE.wycheproof. | `crates/handfest-anchors/tests/p256_conformance.rs:1097` | [`fixture_validation_rejects_mismatched_source_file_identity`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1670) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_mismatched_source_file_identity -- --exact` | The corpus name and digest in the license fields are refused at `source.license_file`. The license file itself is read and hashed. | Addressed. |
| `nist-case-source-location-and-reason` | low | NIST case records discard the source line and the reason following the result code, losing the required mapping from case ID to source evidence. | `crates/handfest-anchors/tests/p256_conformance.rs:711` | [`fixture_validation_preserves_nist_source_location_and_reason`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1786) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_preserves_nist_source_location_and_reason -- --exact` | Selected rows keep their line, verdict and reason, such as 1294 and `(3 - S changed)`. | Addressed. |
| `malformed-manifest-suite-attribution` | low | A type error in wycheproof_p1363.status is attributed to nist_sigver when integrity requests NIST first and deserializes both suites. | `crates/handfest-anchors/tests/p256_conformance.rs:593` | [`fixture_validation_attributes_malformed_manifest_suite`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1836) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_attributes_malformed_manifest_suite -- --exact` | A numeric Wycheproof status is attributed to `wycheproof_p1363` when NIST is requested. | Addressed. |
| `open-suite-completeness-mutation-evidence` | low | T013 lacks the isolated mutation result for the named open suite with balanced counts. M09 exercises blank evidence names only. | `docs/reference/p256-conformance.md:118` | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_invalid_suite_evidence -- --exact` | The named open suite with balanced counts loads, then returns `Open` with its evidence name. | Addressed. The archived guard removal was not repeated. |
| `ssh-sk-transcript-recipe-framing` | low | The SSH-SK recipe omits the four-byte big-endian length before each of the four SSH strings following the SSHSIG magic, so its written formula yields a different digest. | `docs/reference/p256-conformance.md:91` | [SSH-SK transcript](#ssh-sk-transcript) | Recomputed in Python for this record | The recipe states all four lengths. Its prehash verified the committed mandate and revocation signatures. | Addressed. The recomputation script is not committed. The recipe is enough to repeat it. |
| `offline-provenance-reproduction-commands` | low | The T015 reference record names a mode variable and lists digests but omits the runnable archive, copy and comparison commands and a link to their quickstart blocks. | `docs/reference/p256-conformance.md:63` | [Sources](#sources) | The block in that section | The block exited 0 with three matching files. | Addressed. |

### Review 1911

Run `hf-105-v0-1-add-standard-p-256-c-95fd77c9`, result event 1910, revision `d8470fb3252e1b3743e8575cba389dec217d851a`.

| ID | Severity | Original observation | Original site | Current source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `manifest-upstream-license-digest` | medium | The Rust integrity check reads only license_sha256, and the final provenance replay never reads upstream_license_sha256, so a contradictory upstream license digest still passes. | `crates/handfest-anchors/tests/fixtures/p256/manifest.json:131` | [`fixture_validation_binds_source_digests`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1708) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_binds_source_digests -- --exact` | All retained, upstream, archive and readme digest claims are pinned. Controls I3 and the provenance replay both refused a contradicted upstream license digest. | Addressed. |
| `provenance-replay-overwrites-checkout` | low | The reference commands copy originals over the checkout before comparing bytes, so running the block can erase a local fixture change and report a match. | `docs/reference/p256-conformance.md:100` | [Sources](#sources) | The [provenance block](../../specs/067-hf-105/quickstart.md#final-provenance-replay) | The replay only reads. A missing and a changed file were still missing and changed after it refused them. | Addressed. The retention commands do overwrite and are marked so. |
| `wycheproof-case-source-context` | low | The loader drops the group ordinal, flags and comment from each Wycheproof case, leaving discrepancy diagnostics without the approved source context. | `crates/handfest-anchors/tests/p256_conformance.rs:879` | [`fixture_validation_preserves_wycheproof_context`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1743) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_preserves_wycheproof_context -- --exact` | Group, flags and comment are kept and printed on a mismatch, as control M03w shows. | Addressed. |
| `cross-map-collision-mutation-evidence` | low | T013 lacks the isolated guard-removal result for a case present in both expectations and unsupported, even though the raw-loader test asserts the exact refusal. | `docs/reference/p256-conformance.md:163` | [`fixture_validation_rejects_duplicate_raw_disposition`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1267) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_duplicate_raw_disposition -- --exact` | Overlaps are refused with `Both`. A control that removed the overlap from the input made the test fail. | Addressed. The archived guard removal was not repeated. |
| `local-digest-case-identity` | low | The synthetic digest control derived from passing NIST case /1/4 uses the ID of refused upstream case /1/1 in its audit diagnostic. | `crates/handfest-anchors/tests/p256_conformance.rs:1718` | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance nist_explicit_digest_passes_verbatim -- --exact` | The local row is `local-digest/1/1`, checked to be outside the corpus IDs. | Addressed. |

### Review 263

| ID | Severity | Original observation | Original site | Current source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ordered-inventory-negative-control` | medium | Swapping the first two NIST manifest IDs and removing the order comparison leaves all 21 tests green. Assert the exact Inventory refusal at index 0 for that swap. | `crates/handfest-anchors/tests/p256_conformance.rs:1046` | [`fixture_validation_rejects_reordered_inventory`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1954) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_reordered_inventory -- --exact` | Swapping the first two NIST IDs gives `Inventory("nist_sigver", 0)`. Truncating the list gives index 14. | Addressed. The archived guard removal was not repeated. |
| `upstream-label-status-negative-controls` | medium | All 21 tests pass with both unconditional label-to-status checks removed. Exercise a passing source row marked refuse and a failing row marked accept with internally consistent outcomes, and assert the case-specific refusal before verification. | `crates/handfest-anchors/tests/p256_conformance.rs:1013` | [`fixture_validation_rejects_label_status_mismatch`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1969) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_label_status_mismatch -- --exact` | A passing row marked refuse and a failing row marked accept are refused at decision validation, before verification. | Addressed. The archived guard removal was not repeated. |
| `nist-empty-digest-case-id` | low | Trimming an empty Digest field removes the separator the parser expects, so the error reports only a line number. Preserve the case ID in this T005 diagnostic and test the empty field. | `crates/handfest-anchors/tests/p256_conformance.rs:870` | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance nist_explicit_digest_passes_verbatim -- --exact` | `Digest = ` and `Digest =` both report the case ID. | Addressed. |
| `suite-status-mutation-evidence` | low | T013 requires isolated mutation results for each guarded control. M09a and M09b cover blank names and completeness, leaving missing or unknown status, verified with evidence and open with empty evidence undocumented. | `docs/reference/p256-conformance.md:234` | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_invalid_suite_evidence -- --exact` | Missing and unknown status, verified with evidence and open without evidence each have an exact refusal. | Addressed. The archived guard removal was not repeated. |
| `review-1911-individual-dispositions` | low | The review 1911 record gives only a count for its four low findings. Link each original observation and severity to its correction and evidence, including the former NIST/local digest ID collision. | `docs/reference/p256-conformance.md:22` | [Review 1911](#review-1911) | Each command in that table | All five review 1911 items have their own row, severity and evidence. | Addressed. |

### Review 583

| ID | Severity | Original observation | Original site | Current source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `wycheproof-exclusion-reason-negative-control` | medium | Verified head: removing the exact exclusion-reason check leaves all 23 tests green. For the 66-byte case 2, substitute the 68-byte reason and assert MissingDecision(wycheproof_p1363, 2) at decision validation. | `crates/handfest-anchors/tests/p256_conformance.rs:998` | [`fixture_validation_rejects_ineligible_wycheproof_exclusion`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1207) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_ineligible_wycheproof_exclusion -- --exact` | A 68-byte reason for case `2` returns `MissingDecision("wycheproof_p1363", "2")`. | Addressed. The archived guard removal was not repeated. |
| `conditional-status-negative-control` | medium | Verified head: removing the acceptable-case status check leaves all 23 tests green. Give the local conditional case status 'review' with its valid rationale and assert MissingDecision for that case before outcome decoding. | `crates/handfest-anchors/tests/p256_conformance.rs:1026` | [`fixture_validation_rejects_label_status_mismatch`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1969) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_label_status_mismatch -- --exact` | Status `review` with a valid rationale is refused at decision validation, before outcome decoding. | Addressed. The archived guard removal was not repeated. |
| `nist-duplicate-digest-case-id` | low | Verified head: two well-formed 32-byte Digest fields in one local row yield Malformed(nist_sigver, line 3). Include local-digest/1/1 in the duplicate-input diagnostic required by T005. | `crates/handfest-anchors/tests/p256_conformance.rs:877` | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance nist_explicit_digest_passes_verbatim -- --exact` | Two valid `Digest` fields report `local-digest/1/1`. | Addressed. |
| `review-1911-archive-digest-label` | low | Verified head: a7142861… is the embedded archive_sha256. The named HF-105-review-1911.json export hashes to b56c336a0c9fb0fcb0a53e4d40c29c70548585ce278ab853ef0b5314dd5c27b5. Label the two digests explicitly. | `docs/reference/p256-conformance.md:347` | [Archive identities](#archive-identities) | `sha256sum .brokkr/state/tasks/handfest-roadmap/HF-105-review-1911.json` | The embedded archive digest and the export digest are listed separately. The export digest was recomputed. | Addressed. |
| `provenance-replay-revision-output` | low | Verified head: the read-only replay succeeds with three filename/checksum pairs but omits the full test revision required by T022. Emit the verified commit with the successful results. | `docs/reference/p256-conformance.md:163` | [Reproduce](#reproduce) | The [provenance block](../../specs/067-hf-105/quickstart.md#final-provenance-replay) | The replay printed `Final test revision 4d0b71cd79eced0d70e5256952f6fef7c4510166` before the three matches. | Addressed. |

### Review 901

| ID | Severity | Original observation | Original site | Current source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `final-test-revision-mutation-evidence` | medium | T022/T023 require final-revision mutation evidence. M01–M24 and A01–A05 cite earlier revisions, although historical row 31 credits M04 to c955f415. Rerun and record the targeted failures and passing originals at the final test commit. | `docs/reference/p256-conformance.md:226` | [Controls](#controls) | The [replay block](../../specs/067-hf-105/quickstart.md#offline-verifier-replay) and the control commands | Every permitted control ran at the final test revision. The [M table](#earlier-controls-m01m27b) maps each older trial. | Addressed. Trials that edited a check were not repeated, so that part rests on the archived record. |
| `nist-malformed-digest-separator-case-id` | low | A selected local row containing `Digest =xyz` returns Malformed("nist_sigver", "line 2"). Include the case ID local-digest/1/1 when field syntax fails and assert that diagnostic in the digest control. | `crates/handfest-anchors/tests/p256_conformance.rs:850` | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance nist_explicit_digest_passes_verbatim -- --exact` | `Digest =xyz` reports `local-digest/1/1`. | Addressed. |

### Review 1198

The formal result was `residual` with a medium maximum on verified `d62342740eae2b9ca47ff8047cc01c246622a5ac`. These two lows remained open there.

| ID | Severity | Original observation | Original site | Current source | Command | Observed | Disposition and limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `cross-suite-disposition-collision` | low | Loading NIST succeeds when Wycheproof case 1 appears in both disposition maps. Check each suite for collisions before selecting the requested suite and assert the owning suite and case ID. | `crates/handfest-anchors/tests/p256_conformance.rs:655` | [`fixture_validation_rejects_duplicate_raw_disposition`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1267) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_duplicate_raw_disposition -- --exact` | All six reads refuse with the owner, case and `Both`. All six restored reads load. | Addressed. The archived guard removal was not repeated. |
| `incomplete-nist-row-case-id` | low | A selected local row ending after `Digest = 00` reports `line 3` at EOF. Use the pending row ID `local-digest/1/1` for the diagnostic and cover EOF and group boundaries. | `crates/handfest-anchors/tests/p256_conformance.rs:838` | [`assert_incomplete_nist_rows`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1609) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance nist_explicit_digest_passes_verbatim -- --exact` | All twelve case IDs are reported at both boundaries. The empty group keeps `line 2`, and restored rows keep their context. | Addressed. The archived guard removal was not repeated. |

### Earlier controls, M01–M27b

The earlier trials mostly removed or weakened a check. HF-105 does not allow a trial to edit checks, so the refused inputs were repeated against intact code. That proves each refusal now happens. That each test would notice its check being removed rests on the archived record at `9024c3f717ff45b8fea530c7b56401ee6db66a32`.

| ID | Archived change | Evidence at the final test revision | Scope |
| --- | --- | --- | --- |
| M01 | File deleted | Control I1 | Repeated |
| M02 | Byte flipped | Control I2 | Repeated |
| M03 | Expected `/1/4` flipped | Control M03 | Repeated |
| M04 | Loader rehashed the digest | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) and control D1 | Refused input repeated, code change not repeated |
| M05a | Duplicate-key guard removed | [`fixture_validation_rejects_duplicate_raw_disposition`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1267) | Refused input repeated, code change not repeated |
| M05b | Duplicate-suite guard removed | [`fixture_validation_rejects_duplicate_manifest_keys`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1334) | Refused input repeated, code change not repeated |
| M05c | Owner misattributed | [`fixture_validation_rejects_duplicate_raw_disposition`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1267) | Refused input repeated, code change not repeated |
| M05d | Overlap check omitted | [`fixture_validation_rejects_duplicate_raw_disposition`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1267) | Refused input repeated, code change not repeated |
| M06 | Rationale check removed | [`fixture_validation_rejects_missing_conditional_rationale`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1186) | Refused input repeated, code change not repeated |
| M07 | Label guard removed, case `2` | [`fixture_validation_rejects_ineligible_wycheproof_exclusion`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1207) | Refused input repeated, code change not repeated |
| M08 | Length guard removed, case `4` | [`fixture_validation_rejects_ineligible_wycheproof_exclusion`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1207) | Refused input repeated, code change not repeated |
| M09a | Blank evidence check weakened | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | Refused input repeated, code change not repeated |
| M09b | Completeness guard removed | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | Refused input repeated, code change not repeated |
| M09c | Missing status defaulted | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | Refused input repeated, code change not repeated |
| M09d | Unknown status allowed | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | Refused input repeated, code change not repeated |
| M09e | Verified with evidence allowed | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | Refused input repeated, code change not repeated |
| M09f | Open without evidence allowed | [`fixture_validation_rejects_invalid_suite_evidence`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1442) | Refused input repeated, code change not repeated |
| M10a | Schema check bypassed | [`fixture_validation_rejects_wycheproof_source_metadata`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1109) | Refused input repeated, code change not repeated |
| M10b | Curve check bypassed | [`fixture_validation_rejects_wycheproof_source_metadata`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1109) | Refused input repeated, code change not repeated |
| M10c | Hash check bypassed | [`fixture_validation_rejects_wycheproof_source_metadata`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1109) | Refused input repeated, code change not repeated |
| M10d | `numberOfTests` check bypassed | [`fixture_validation_rejects_wycheproof_source_metadata`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1109) | Refused input repeated, code change not repeated |
| M11 | Duplicate ID check bypassed | [`fixture_validation_rejects_duplicate_case_id`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1129) | Refused input repeated, code change not repeated |
| M12 | Label check bypassed | [`fixture_validation_rejects_unknown_verdict_label`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1139) | Refused input repeated, code change not repeated |
| M13 | Unmatched decision check bypassed | [`fixture_validation_rejects_unmatched_decision`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1161) | Refused input repeated, code change not repeated |
| M14 | Missing decision check bypassed | [`fixture_validation_rejects_missing_decision`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1178) | Refused input repeated, code change not repeated |
| M15 | Count reconciliation bypassed | [`fixture_validation_rejects_inconsistent_counts`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1478) | Refused input repeated, code change not repeated |
| M16 | Typed outcome decoding bypassed | [`fixture_validation_rejects_invalid_expected_outcome`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1382) | Refused input repeated, code change not repeated |
| M17 | License file check removed | [`fixture_validation_rejects_mismatched_source_file_identity`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1670) | Refused input repeated, code change not repeated |
| M18a | NIST line discarded | [`fixture_validation_preserves_nist_source_location_and_reason`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1786) | Refused input repeated, code change not repeated |
| M18b | NIST reason discarded | [`fixture_validation_preserves_nist_source_location_and_reason`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1786) | Refused input repeated, code change not repeated |
| M19 | Suite attribution removed | [`fixture_validation_attributes_malformed_manifest_suite`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1836) | Refused input repeated, code change not repeated |
| M20a to M20h | Each source digest check omitted | [`fixture_validation_binds_source_digests`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1708) and control I3 | Refused input repeated, code change not repeated |
| M21a | Group offset dropped | [`fixture_validation_preserves_wycheproof_context`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1743) | Refused input repeated, code change not repeated |
| M21b | Flags dropped | [`fixture_validation_preserves_wycheproof_context`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1743) | Refused input repeated, code change not repeated |
| M21c | Comment dropped | [`fixture_validation_preserves_wycheproof_context`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1743) | Refused input repeated, code change not repeated |
| M22a | Order comparison removed | [`fixture_validation_rejects_reordered_inventory`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1954) | Refused input repeated, code change not repeated |
| M22b | Length comparison removed | [`fixture_validation_rejects_reordered_inventory`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1954) | Refused input repeated, code change not repeated |
| M23a | Pass must accept, removed | [`fixture_validation_rejects_label_status_mismatch`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1969) | Refused input repeated, code change not repeated |
| M23b | Fail must refuse, removed | [`fixture_validation_rejects_label_status_mismatch`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1969) | Refused input repeated, code change not repeated |
| M24 | Separator error lost its case ID | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) | Refused input repeated, code change not repeated |
| M25 | Exact exclusion reason check removed | [`fixture_validation_rejects_ineligible_wycheproof_exclusion`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1207) | Refused input repeated, code change not repeated |
| M26 | Conditional status check removed | [`fixture_validation_rejects_label_status_mismatch`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1969) | Refused input repeated, code change not repeated |
| M27a | Duplicate field error lost its case ID | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) | Refused input repeated, code change not repeated |
| M27b | Duplicate field check removed | [`nist_explicit_digest_passes_verbatim`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1507) | Refused input repeated, code change not repeated |

### Review entry 630

Entry 630 reviewed `7d6aee69658b2b21da0b07da689209651708c6ed`. Correctness and adversarial both reported residual findings, and the chief kept medium.

| Position | Severity | Finding | Evidence now |
| --- | --- | --- | --- |
| Correctness and adversarial | medium | The replay default, tests and dispositions used the older `f0d03fc`. | The default input, all replays, M03 and every row above use the final test revision. |
| Correctness and adversarial | low | A same-size replacement of `unsupported` lacked the exact diagnostic. Adversarial added that two count equations are true by construction. | Loader and replay both name the missing field `unsupported`. The equations are labeled arithmetic, and inventories are compared separately. |
| Adversarial | low | Wycheproof case `2` needed its `MissingDecision` observation. | Observed for a missing decision and for a wrong reason. |
| Adversarial | low | An empty NIST group needed its exact diagnostic. | `Malformed("nist_sigver", "line 2")` at both boundaries. |

A later review confirmed those three fixture repairs at `9c07b0c62bc6ed252ad2aa5ded22b99ff3c32fab`. That is history, not evidence here.

### Review entry 825

Entry 825 reviewed `13fe9e72735b76171f1f6ab2494b37bf91bc3e1c`.

| Position | Severity | Finding | Disposition |
| --- | --- | --- | --- |
| Correctness, kept by the chief | medium | Seven report rows claimed more than their comparisons showed. SC-006 stayed open. | All seven are withdrawn below. The ten adapter results above are new. |
| Correctness, kept by the chief | informational | The report compared the 23 marks with the wrong baseline. They changed between `a08b3b63dc76e8d6f70d6741d096f0cc6b4e9d19` and `fe2daff7b0b236e35fc96423bfcae644c2187dad` and were already present at `7d6aee6`. | This delivery is compared directly with its own approval, `3051d99761de02bdd689542351adce046a3ec050`. |
| Adversarial | clean | Path scope, fixture repairs and inherited SSH checks were consistent. | Kept as that member's position. It does not establish where the seven claims came from. |

Verification event 17 recorded 823 top-level test passes and two separate SQLite child runs. The preceding implementation run had failed workspace attempts at events 348 and 456. The operator stop was accepted at 135 and completed at 244. The chief's residual was medium and nothing shipped.

**Withdrawn claims.** Each trial changed only the recorder's expected diagnostic at `9c07b0c62bc6ed252ad2aa5ded22b99ff3c32fab`, and the claims appeared at `13fe9e72735b76171f1f6ab2494b37bf91bc3e1c`. The adapter's refusal was the same before and after, so the trials say nothing about the adapter. All 28 archived digests were recomputed and match. The original and restored logs each show one passing test. The changed recorder is in `webauthn_p256_tests.rs` for all seven, including A01r and A01s, whose selector is the SSH-SK test.

| Withdrawn | Selector and case | Archived files and SHA-256 | Changed expectation | Actual result, before and after |
| --- | --- | --- | --- | --- |
| A01r | `ssh_sk_p256::tests::p256_conformance_ssh_sk` `redundant-r` | `A01r-changed.log` `451a3d5462300f243fe9c107a902e3d05570231602880160d3bf8780ad7bc4a7`<br>`A01r-original.log` `554efb12b607c117b8799726bfe7a57cc09562dd2c1bba315ae5c1fa69cd63c2`<br>`A01r-restored.log` `f0682540d0937e5b81b45d5dfc68a53e4fa91ad98618e1836ff807e402dd61fa`<br>`A01r.patch` `929ee980b5276d26606a540684ddec55570afbf1ab1989868e7b21226bb603ee` | `InvalidSignature("HF105 control A01r")` | `Err(InvalidSignature("non-canonical leading zero byte in ECDSA r mpint"))` |
| A01s | `ssh_sk_p256::tests::p256_conformance_ssh_sk` `redundant-s` | `A01s-changed.log` `2874d603153656783e0778c4fa1731dc1b9a0fb0fb0561da6b88f5f3515cd80d`<br>`A01s-original.log` `f0682540d0937e5b81b45d5dfc68a53e4fa91ad98618e1836ff807e402dd61fa`<br>`A01s-restored.log` `13a36dddafa8d1dbff216bb3c734a9a1bc1c87acd58f3c3719f51320fb8b9345`<br>`A01s.patch` `69a4b179080c73d81e3533dd7376fa5797037cb71cf4ac101fba06971fa42ada` | `InvalidSignature("HF105 control A01s")` | `Err(InvalidSignature("non-canonical leading zero byte in ECDSA s mpint"))` |
| A02 | `webauthn_p256::tests::p256_conformance_webauthn` `high-s` | `A02-changed.log` `c5e13d1c35fe6bcc25d5ccbacfff8e41b2e64cc95e50b4e33d38b72390807a2f`<br>`A02-original.log` `734bed51121f7d2aa9a2b2a1260e0703cce5188af20bda2793eee0d0fda13b41`<br>`A02-restored.log` `6cc2789941907756f9ade9092cfbbcf62261454522373f53d016705439e2cd3a`<br>`A02.patch` `cbbf81873d260119d9e9087809e76bcc1f242762b6b092115803b32ba6ba4def` | `InvalidSignature("HF105 control A02")` | `Err(InvalidSignature("WebAuthn ECDSA signature is not low-S (malleable high-S encoding)"))` |
| A03r | `webauthn_p256::tests::p256_conformance_webauthn` `redundant-r` | `A03r-changed.log` `7bf301eb81f2b52c9db399cc9c5df183756292cc5aac98efb562a7aee17c18b6`<br>`A03r-original.log` `50af33ca7a7e5ea3e7c6c5c241958af46471f39d252bcd1cfaa56ae60bb627f9`<br>`A03r-restored.log` `359671eeea61a93dd931ddfd7e9a951651d2e92b47fa497c63f011f16b89e125`<br>`A03r.patch` `b7caacd8e9ba8cee73a29b374cf7b3b2affd8a9999f2834abf7fc04dc4003b1f` | `InvalidSignature("HF105 control A03r")` | `Err(InvalidSignature("non-canonical leading zero byte in ECDSA r DER INTEGER"))` |
| A03s | `webauthn_p256::tests::p256_conformance_webauthn` `redundant-s` | `A03s-changed.log` `500405c900d78ee23b229c058da73bbb19a6970f0e81d57f9f3967ede0fae9e9`<br>`A03s-original.log` `c86add41a2d8993269b4ec248e0921777c44b21f9bee5f876b2cfa6d16593b49`<br>`A03s-restored.log` `359671eeea61a93dd931ddfd7e9a951651d2e92b47fa497c63f011f16b89e125`<br>`A03s.patch` `ff38ebbd6a5313216f513220bcaa71d169f6e1205cd1490aa146c2bb91c52dc1` | `InvalidSignature("HF105 control A03s")` | `Err(InvalidSignature("non-canonical leading zero byte in ECDSA s DER INTEGER"))` |
| A04 | `webauthn_p256::tests::p256_conformance_webauthn` `trailing-outside` | `A04-changed.log` `5124fff52a5ab81c1dc2a930154afdbb690880d63b9e13fdcd7ee8c23c12b511`<br>`A04-original.log` `21863d994474a859f56610b1e6e24d118404adda177c9bf9578dfc6a80b439a4`<br>`A04-restored.log` `6cdf73ab87022dd106668c605acb6270eaee74c26fe36d4ad3e973e43acaf68f`<br>`A04.patch` `31634d46f7a925a5e4839145d6e1383654556a213d7b38a46021b12fc2cd5ff6` | `InvalidSignature("HF105 control A04")` | `Err(InvalidSignature("ECDSA signature DER SEQUENCE length byte 0x44 does not match its 69 content byte(s)"))` |
| A05 | `webauthn_p256::tests::p256_conformance_webauthn` `trailing-inside` | `A05-changed.log` `0a737946401b8ce07b7e2e5eaa6dfe1e541aabd1a4c2d1dd26df22d13491e947`<br>`A05-original.log` `4cbcf264608d343f03151c94d645aca43cc00e9dd057b68a5d1f079eb889c743`<br>`A05-restored.log` `81d743e91cccbc98fdf90f5e206dba56e01c40644b37696487d1485d83c2367f`<br>`A05.patch` `eadafaaaa8855d49e3bd1792c51596f27949e26bda8bacb5277b32dcdb7aef6a` | `InvalidSignature("HF105 control A05")` | `Err(InvalidSignature("ECDSA signature DER SEQUENCE has 1 trailing byte(s)"))` |

### Review of `afb7e51`

Run `hf-105-landing-verify-and-review-131a989e` reviewed delivery `afb7e51c5db96dc5b9dcf4f2e0b8a984d2580fba` with test revision `6980b41db96dfe5aa81710e27bf50723758ecc56`. The chief ruled `residual`, medium at most, with no security finding and no specification defect. All eight findings are addressed at this revision, in the implementer's view.

| ID | Severity | Reviewer | Finding, shortened | Source | Command | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `nist-started-row-field-refusals-untested` | medium | Correctness | No test reached the refusals for missing, empty or over-wide `Qx`, `Qy`, `R` and `S`, bad hex, or an empty `Result`. | [`fixture_validation_rejects_malformed_nist_fields`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1927) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_nist_fields -- --exact` | All of those inputs are refused with the case ID, in both namespaces. Controls N1 to N5. |
| `other-loader-refusals-untested` | low | Correctness | No test reached the unknown suite field, unknown root field, missing suite or Wycheproof parse and hex refusals. | [`fixture_validation_rejects_malformed_manifest_structure`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1849)<br>[`fixture_validation_rejects_malformed_wycheproof_fields`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1906) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_manifest_structure -- --exact`<br>`cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_wycheproof_fields -- --exact` | Each is refused. Controls S2 to S5, W1 and W2. |
| `manifest-unknown-suite-ignored` | low | Adversarial | A third suite was silently discarded. | [`fixture_validation_rejects_malformed_manifest_structure`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1849) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_malformed_manifest_structure -- --exact` | The loader now refuses any suite but the two known ones. Control S1. |
| `inert-counts-setup` | info | Correctness | The count edits in the exclusion test had no effect. | [`fixture_validation_rejects_ineligible_wycheproof_exclusion`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1207) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_rejects_ineligible_wycheproof_exclusion -- --exact` | Kept, because T013 asks for balanced counts, and now used: the test shows that accounting alone accepts them before it asserts `IneligibleExclusion`. Control B1. |
| `adapter-inventory-not-asserted-in-rust` | info | Correctness | Dropping an adapter case kept `cargo test` green, and the integrity count was a literal. | [`p256_conformance_ssh_sk`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L1321)<br>[`p256_conformance_webauthn`](../../crates/handfest-anchors/src/webauthn_p256_tests.rs#L1380)<br>[`p256_conformance_fixture_integrity`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1033) | `cargo test --offline --locked -p handfest-anchors --lib ssh_sk_p256::tests::p256_conformance_ssh_sk -- --exact`<br>`cargo test --offline --locked -p handfest-anchors --lib webauthn_p256::tests::p256_conformance_webauthn -- --exact`<br>`cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_fixture_integrity -- --exact` | Each asserts a fixed ordered list, and counts follow from it. Controls A3, A4 and I4. |
| `report-status-contradiction` | info | Correctness and adversarial | This file said both that verification had not run and that it had failed. | [Introduction](#p-256-conformance-evidence), [failed attempts](#failed-attempts) | Read | Status is now given per revision. |
| `report-review-1911-direction` | info | Adversarial | A row pointed to "Review 1911 below", which is above it. | [Review 263](#review-263) | Read | Replaced by a link. |
| `manifest-source-map-open` | info | Correctness | `source` accepted unknown keys. | [`fixture_validation_binds_source_digests`](../../crates/handfest-anchors/tests/p256_conformance.rs#L1708) | `cargo test --offline --locked -p handfest-anchors --test p256_conformance fixture_validation_binds_source_digests -- --exact` | The loader now refuses any field that is neither pinned nor a known descriptive one. Control S6. |

* The tests for the two new refusals, unknown suite and unknown source field, ran first against the loader without them. Both failed there, and the other 26 tests passed. This shows that those tests detect a missing check, without removing one.
* The other refusals already existed. Their tests passed at once, and no check was removed to test them. Their controls change inputs only.
* The loader was also condensed to stay within 2,000 lines, so its code changed beyond the two new checks. All 594 replay records and every adapter input and result equal those of `6980b41db96dfe5aa81710e27bf50723758ecc56`.
* Fixtures, manifest, production code and dependencies did not change.

### Planning analyses

Later corrections do not waive these.

| Returned at | Finding | Evidence now |
| --- | --- | --- |
| `2feae26dacb4fa1c3ccad48486199d70c1d45834` | Archive names were not bound to the entries read, and the raw-blob trial was incomplete. | Six name trials and the blob control above. |
| `2feae26dacb4fa1c3ccad48486199d70c1d45834` | The package lock was not checked before compiling. | The lock check printed its result before the build. |
| `2feae26dacb4fa1c3ccad48486199d70c1d45834` | Raw task blobs, modes and every parent edge were not audited. | The history block checks all three. The pre-test stage passed. |
| Earlier analysis | `p256-refusal-test-prerequisites` | Both refusal tests are restored and pass. |
| Earlier analysis | `isolated-package-toolchain` | 1.98.0 inside the extracted crate. |
| Earlier analysis | `witness-ots-replay-command` | 86 tests passed with the feature. |
| Earlier analysis | `review-before-verify-cycle` | Dispositions here are the implementer's. Review follows verification. |
| Earlier analysis | `byte-exact-fixture-task-targets` | See [Sources](#sources). |
| `d06e812` | Exclusions had to be eligible. | `IneligibleExclusion` for cases `2` and `4`. |
| `d06e812` | A conditional verdict needed a rationale. | Refused when missing and when blank. |
| `d06e812` | A blank evidence name after a valid one had to fail. | Refused at index 1. |
| `d06e812` | Source checks had to precede retention. | Done in that order. See [Sources](#sources). |
| `1a0150d` | `blob-control-clone-cross-device`, medium | The clone used `--no-hardlinks` and confirmed its top level. Refusal and restored pass observed. |
| `1a0150d` | `post-verification-check-owner`, low | The review gate seat owns the check. It has not run. |

Draft-delivery history correction: a draft of this report may be committed before the final replay, and a fourth revision is audited after verification. Two earlier deliveries of this file, `9e44bf2` and `afb7e51`, come before the final test revision. The pre-test audit covered both. The version you are reading was written after the final replay.

### Missing history

* The member and chief records of entries 630 and 825 are known only by digest and through the [archived summary](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-825/README.md). Their full text is not in this checkout.
* `70b080ec`, `0d085492`, `d6234274`, `9c07b0c` and `13fe9e7` are not in this checkout. Statements about them come from the archived records.
* The logs of the 38 disposable history checks reported by the commission were not found.

## Limits

* These are functional conformance checks on public inputs. They are not NIST CAVP or CMVP validation and say nothing about side channels, key generation or signing.
* Only P-256 with SHA-256 is covered. The other groups in the NIST file were not run.
* The 21 unsupported cases never reach the verifier.
* The adapter and revocation signatures come from public or synthetic test keys. No hardware, browser or live OpenSSH command was used, and no new signature was made. Inherited tests still sign with synthetic keys and local mocks, under the recorded replay decision.
* The Rust integrity test pins names, paths, revisions, blob IDs and digests. It refuses unknown source fields. It neither requires nor checks the manifest's descriptive text (publisher, URLs, terms, attribution). Terms were checked by reading.
* The staged inputs are in local run state, not in Git. A checkout without them can run every test but cannot repeat the provenance comparison.
* All runs were on Linux with eight cores and high load. Other platforms were not run.
* The ledger failures described under [failed attempts](#failed-attempts) are unresolved and belong to HF-910. This revision's gates ran with temporary files in memory and say nothing about slow disks. SC-005 also needs a passing gate at verification of this revision.
* The delivery-stage history audit, the refusal controls for a fourth revision and the review seat's own check happen after this file is committed. Their results belong to the run journal. SC-006 stays open until the independent review is clean.

## Recheck at integration

The commission says HF-109 and other stories have since merged into `main` and that HF-107 is in review. None is in this checkout. These statements are unverified on any other revision, and results from an integrated revision should be recorded separately.

| Statement | Recheck |
| --- | --- |
| `067-hf-105` and the eleven paths are free, and each test file has at most 2,000 lines. The largest is `p256_conformance.rs` with 1,999, so it has room for one more line. | Look for collisions and recount. |
| HF-901 is the prerequisite. Its inherited tests, selectors and shared encoder are unchanged. | Each selector runs one passing test, its assertions still hold, and source links resolve. |
| Specimen constants, canonical text, signing payloads, windows, target, revocation ID and challenge. | Rebuild them from source. A changed value means a different signed specimen. |
| Verifier behavior, typed diagnostics, default registry and MCP mapping. | Replay both corpora, the ten adapter cases and the MCP check. |
| No new dependency, `handfest-core` and `handfest-anchors` 0.1.0, the lockfile and toolchain 1.98.0. | Compare manifests and lock, and repeat the package proof. |
| The workspace gates and `witness-ots` cover the affected features. | Reassess crates and features and run all gates. Test counts here are no baseline. |
| The recorded replay decision covers the inherited suites and their synthetic signing. | A signing or mock-signing test added by another story is not shown to be covered. The operator decides before it runs. |
| History from approval to the verified revision holds only HF-105 changes. | Integrate after the four-revision check. Merging `main` earlier needs an operator decision. |

# HF-106 data model

## State and constraints

Nothing persists in the product. The state is three tracked texts and the runner's temporary clone. The base and compared revision is `0be4a6717802d36d081f94afcf433a07ac9ec063`. `552f6662922a54398e3e20124a4b0cbf60648f4e` is the earlier basis: a result obtained there is shown only as dated history with that revision.

### Claim classes

| Class in the record and packet | Meaning |
| --- | --- |
| `checked` | Compared in this delivery with a tracked file or a named copy. Say which |
| `internal` | Result of a test or Brokkr review run by the project. Never an audit |
| `upstream` | What an upstream party declares. A copy check does not show that it is true or still current |
| `external` | Evidence from a party independent of the project. No entry exists today |
| `unverified U<n>` | Not established. `U<n>` holds the exact command or source |

Every claim carries one, including each bullet and summary line of `Status`. A statement copied from a copy that cannot be found keeps its earlier date and digest and is unverified today. A commit message or a ruling of the project about an advisory is not an advisory check. The quoted owner decision is a ruling with its attribution, date and scope, not a claim about the software. No table cell is empty. Use `none located` with the places searched, or `not run` with an unverified entry.

### Owner decision lines

The record's `Status` section holds these lines exactly, each on one line:

```text
Owner decision for v0.1: **keep the current verifier**, made on 2026-12-23 by the project owner.

> Keep Handfest's own P-256 verifier for v0.1. Do not describe it as independently reviewed. An independent review and an evaluation of p256 in a disposable copy stay open before the choice is treated as final.

The decision is for one release, v0.1. It closes no gap, accepts no library and is no evidence that the verifier is correct.
```

No other line of the record starts with `Owner decision`. `What would change it` says that its conditions reopen this decision. The independent review and the `p256` evaluation are shown as open. The record says neither that they block v0.1 nor that they are waived. The packet repeats in one sentence that the verifier is kept for v0.1 and that the review it asks for is still open.

### Record sections

In this order: `Status`, `Recommendation`, `What would change it`, `Comparison` (conformance results, audit evidence, portability, licensing, long-term maintenance cost), `What adopting would change`, `Earlier statements rechecked`, `Libraries not compared in depth`, `Unresolved questions`, `Review evidence still needed`, `Unverified claims`, `Internal test results`, `HF-107 recheck`, `Statements bound to this revision`.

The unverified register covers at least: library conformance, resolution in this workspace, transitive licenses, both evaluation baselines if not run, advisory results if not run, release-build results, tests on other platforms, current upstream audit text, the 0.13.2 license and audit statement, 0.13 maintenance, library refusals and encodings, the effects of a verify-only selection and of a companion upgrade, the issue 19 claim that `ed25519-dalek` and `sha2` are audited, and the absence of an independent review. Commands that add a library run in a disposable clone outside this workspace. Downloads go into their own new empty directory. Library conformance has no harness. Its entry says so and names the two tracked corpora, the crate archive with its checksum and a throwaway crate outside the workspace.

`HF-107 recheck` reports the rows of [research](research.md#hf-107-recheck). `What adopting would change` uses the same facts for proof fields, exports and callers.

### Library evaluation

The record holds this under `What would change it`, once per release line. It is the evaluation the owner decision leaves open. It runs in a disposable clone and a throwaway crate, never in this workspace. Baselines come first, on the unchanged workspace and lockfile.

#### Evaluated change

Only the additive form is judged, for both lines: add `p256` at that exact version with default features off and `ecdsa` requested. No workspace requirement and no existing locked version changes. If the resolver cannot do that, the line fails the Policy item.

A verify-only selection through a direct `ecdsa` dependency, and a companion upgrade of `ed25519-dalek`, `sha2` and `rand_core`, are not judged. The record lists both as unverified adoption effects. The companion upgrade reaches Ed25519 and would need its own evaluation with the Ed25519 tests.

0.14.0 is expected to fail the Policy item: the retained resolver example, with the workspace's `sha2` 0.10.9, `ed25519-dalek` 2.2.0 and `rand_core` 0.6.4 pinned, gained seven duplicated names. That is a prediction from a small example, not a result. The owner may still grant an exception. It is an owner decision outside the evaluation: the item stays failed and the recommendation does not change.

#### Disposable adapter

In the disposable clone, `P256PublicKey::verify_prehash` keeps its signature and returns the library's verdict over the stored SEC1 bytes, the digest and the two scalars. Every library refusal on that path returns `P256Error::SignatureMismatch`. Key parsing and everything else in `p256.rs`, including the test signers, stays. The primitive corpora judge the library's own key and signature parsing.

The adapter and the primitive harness pass bytes unaltered, with one permitted conversion: where a line refuses high S, both replace an S in `(n/2, n)` with `n - S` before the call. The record names this as an adapter effect.

#### Items

| Item | Command or comparison | Passes when |
| --- | --- | --- |
| Policy baseline | `cargo deny check` on the unchanged workspace, with its version. Without network, `cargo deny check bans licenses sources` and advisories stay unverified | Recorded, whatever the result |
| Toolchain baseline | `cargo +1.89.0 check --workspace --locked` on the unchanged workspace | Recorded, whatever the result |
| Primitive corpora | In the throwaway crate, each selected HF-105 case goes to the library's key parser and verifier with the key, digest and signature bytes that `observe` in `p256_conformance.rs` uses | Status only, per case: each `accept` is accepted and each `refuse` is refused. Error values are not compared. No `unsupported` case is accepted |
| Adapter and revocation | In the disposable clone, `cargo test -p handfest-anchors --lib p256_conformance` and `cargo test -p handfest-mcp --test p256_revocation_conformance` | The two adapter tests and the revocation test pass unedited, so the diagnostics below are kept |
| Policy | The same `cargo deny` command and version in the disposable clone, `deny.toml` unchanged | No violation or new exception beyond the baseline. Violations are compared by check, code, crate and version, so a further version of an already duplicated name counts as new |
| Declared Rust | `cargo +1.89.0 check` of the throwaway crate, pinned to the versions the disposable clone selects | The library and every package it adds build |
| Maintenance | Cited and dated upstream source | The line is the current release line, or upstream states that it still receives security fixes |

A line passes only when every item other than the baselines passes. A baseline that cannot be run is `not run` with an unverified entry, and no library passes the items that depend on it. A baseline failure is its own defect. It is not attributed to the library and this story does not fix it. These commands are not packet blocks.

#### Wrong-width signatures

The 21 Wycheproof cases that the manifest lists as `unsupported` carry signatures that are not 64 bytes, and each is labelled `invalid`. `verify_prehash` cannot receive them. A library may, so each is passed without padding, trimming or splitting and must be refused. A refusal by the parser or by the conversion to fixed width counts. The record reports them on their own line, as refused and accepted counts outside the accepted and refused totals. One acceptance fails the line.

#### Typed refusals

A library verdict need not say which HF-105 reason applied. The record lists this under `What adopting would change`, unverified: `InvalidSignatureScalar`, `PointAtInfinity`, `SignatureMismatch` and the key refusals may collapse, and adoption would change the typed outcomes in the HF-105 manifest and primitive tests unless the adapter keeps its own checks.

#### Diagnostics to keep

| Test | Kept result |
| --- | --- |
| `p256_conformance_ssh_sk` | `low-s` and `high-s` accepted. `redundant-r` and `redundant-s` refuse as `AnchorError::InvalidSignature` with `non-canonical leading zero byte in ECDSA r mpint` and `non-canonical leading zero byte in ECDSA s mpint` |
| `p256_conformance_webauthn` | `low-s` accepted. The other five refuse as `AnchorError::InvalidSignature` with `WebAuthn ECDSA signature is not low-S (malleable high-S encoding)`, `non-canonical leading zero byte in ECDSA r DER INTEGER`, `non-canonical leading zero byte in ECDSA s DER INTEGER`, `ECDSA signature DER SEQUENCE length byte 0x44 does not match its 69 content byte(s)` and `ECDSA signature DER SEQUENCE has 1 trailing byte(s)` |
| `ssh_sk_p256_revocation_reaches_mcp_snapshot` | The fixture is accepted with its pinned identifiers. The flipped signature refuses as `ProxyError::Anchor(AnchorError::InvalidSignature)` with `P-256 ECDSA signature verification failed` |

Only the last message comes from the verifier's error. The adapter messages come from encoding and low-S rules that run before it.

### Test gaps

| Gap | Severity | State |
| --- | --- | --- |
| No selected NIST `Qx`, `Qy`, `R` or `S` value is shorter than 32 bytes | low | open |
| The fixture loader `parse_corpus` treats every suite other than NIST as Wycheproof | low | open |

### Reviewed files

**Rule.** The set holds every file of this repository that either P-256 adapter runs to verify a grant or a revocation and to build what it returns, the WebAuthn signer that the first packet already reviewed, the HF-105 conformance tests and fixtures, and the build inputs. It also holds the tests of the verifier, both P-256 adapters and that signer: their unit-test files and the anchors integration tests written for them. The one exception among the called files is the grammar of the signed act, which is named as out of scope.

The packet's digest block lists exactly these 42 files in one here-document, with one `1 <path>: OK` rule each. Each digest equals the one from `git show 0be4a6717802d36d081f94afcf433a07ac9ec063:<path> | sha256sum`.

| Group | Count | Paths |
| --- | --- | --- |
| Verifier | 2 | `crates/handfest-anchors/src/p256.rs`, `crates/handfest-anchors/src/p256_tests.rs` |
| SSH-SK adapter | 3 | `crates/handfest-anchors/src/ssh_sk_p256.rs`, `crates/handfest-anchors/src/ssh_sk_p256_tests.rs`, `crates/handfest-anchors/src/ssh_sk.rs` |
| WebAuthn adapter and signer | 6 | `crates/handfest-anchors/src/webauthn_p256.rs`, `crates/handfest-anchors/src/webauthn_p256_tests.rs`, `crates/handfest-anchors/src/webauthn_p256_signer.rs`, `crates/handfest-anchors/src/webauthn_p256_signer_tests.rs`, `crates/handfest-anchors/src/fido2.rs`, `crates/handfest-anchors/tests/webauthn_p256_tests.rs` |
| Anchors code on the path | 5 | `crates/handfest-anchors/src/lib.rs`, `crates/handfest-anchors/src/revocation.rs`, `crates/handfest-anchors/src/error.rs`, `crates/handfest-anchors/src/lower_hex.rs`, `crates/handfest-anchors/src/evidence.rs` |
| Decoding and signed bytes | 4 | `crates/handfest-core/src/base64.rs`, `crates/handfest-core/src/exact_json.rs`, `crates/handfest-core/src/json_num.rs`, `crates/handfest-core/src/envelope.rs` |
| Returned proof and its checks | 7 | `crates/handfest-core/src/lib.rs`, `crates/handfest-core/src/gate.rs`, `crates/handfest-core/src/gate/evaluation.rs`, `crates/handfest-core/src/gate_errors.rs`, `crates/handfest-core/src/revocation.rs`, `crates/handfest-core/src/evidence.rs`, `crates/handfest-core/src/evidence/properties.rs` |
| Conformance | 6 | `crates/handfest-anchors/tests/p256_conformance.rs`, `crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp`, `crates/handfest-anchors/tests/fixtures/p256/ecdsa_secp256r1_sha256_p1363_test.json`, `crates/handfest-anchors/tests/fixtures/p256/LICENSE.wycheproof`, `crates/handfest-anchors/tests/fixtures/p256/manifest.json`, `crates/handfest-anchors/tests/fixtures/p256/.gitattributes` |
| Revocation | 2 | `crates/handfest-mcp/tests/p256_revocation_conformance.rs`, `crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json` |
| Build inputs | 7 | `Cargo.toml`, `Cargo.lock`, `crates/handfest-anchors/Cargo.toml`, `crates/handfest-core/Cargo.toml`, `crates/handfest-mcp/Cargo.toml`, `deny.toml`, `rust-toolchain.toml` |

**In scope by part.** In `gate.rs`, `gate/evaluation.rs`, `gate_errors.rs`, core `revocation.rs` and core `lib.rs`, the packet asks only about the proof types, the actor and assurance enums and the proof-shape check. The policy gate, chain revocation and revocation text in those files are out of scope.

**Called on the path and outside the set**, to be named in the packet:

- `crates/handfest-core/src/ast/`: `KeyId::parse`, the actor and mandate types, timestamp and quoted-text validation, and the decimal type the JSON number scanner uses.
- `crates/handfest-core/src/cnl.rs`: `parse_canonical`, `try_render_canonical` and `render_canonical` for mandate text.
- The text parser and renderer in core `revocation.rs`.
- The registry crates `sha2`, `hex` and `serde`, and the standard library.

All other code is not reviewed: the other verifiers, `signer.rs`, the other crates and the policy gate.

**Tests outside the set**, to be named in the packet, although some of them run code of the set:

- The test files of the core files, such as `crates/handfest-core/src/evidence/tests.rs`, `crates/handfest-core/src/exact_json_tests.rs` and `crates/handfest-core/tests/`. A test module written inside a listed file is part of that file.
- The anchors integration tests of other schemes, chains and cross-anchor evidence: every file under `crates/handfest-anchors/tests/` that the table does not list.
- The tests of the consumers, among them `crates/handfest-approver/tests/webauthn_p256_tests.rs`, `crates/handfest-cli/tests/webauthn_p256_cli_tests.rs` and `crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs`. The one MCP revocation test of HF-105 is in the set.

### Packet report fields

A reviewer report states: who reviewed and how they are independent of the project, the revision and digest-block result, what was and was not covered, method, findings with severity and reproduction, and date. The packet leaves all of it blank and contains no drafted review text.

### Integration rows

`HF-107` is part of the content and has its own section. None of these six is merged, so no conflict or compatibility is asserted.

| Story | Dependent statement | Recheck when it merges |
| --- | --- | --- |
| HF-910, ledger timing, no story file here | Workspace gate results, obtained with temporary files in memory | Run the workspace tests with temporary files on disk under both umasks |
| HF-904, installed guidance | Its brief names no verifier or dependency file, so none is expected to change (unverified) | Compare its changed files with the reviewed list, then run the runner and its tests |
| HF-907, popup confirmation | The approver's use of the P-256 signer types in the adoption cost | Reread those uses, then run the runner and its tests |
| HF-108, pinned roots and required evidence | The evidence each adapter records, and "what a signer may do is decided elsewhere". It would add consumers of the evidence, likely in core files of the set | Run the runner. Reread the gate's use of `satisfies` and the adapter evidence table, then reissue the packet |
| HF-110, totals from receipts and checkpoints | The ledger as a consumer of an attached revocation binding, and the workspace gate results | Reread the revocation write path, rerun the workspace tests and the runner |
| HF-201, versioned domain vocabulary | The signed bytes, the canonical text the adapters bind and the grammar named out of scope | Run the runner. Reread the transcript questions and both exclusion lists, then reissue the packet |

No default gate runs the packet. A story that commits a symbolic link anywhere makes the runner refuse the repository.

### Headers

The task list and the requirements checklist state no completion state: no line says that tasks are all open or all done, or that delivery has or has not happened. Only the marks say so. Neither file says or assumes that the owner decision is still to be made.

### Runner state

| State | Constraint |
| --- | --- |
| Source repository | Read only. Its `HEAD` is the tested revision. Working-tree edits and ignored files do not reach the clone |
| Clone and target directory | New temporary directory, removed afterwards |
| Committed tree | No entry of mode `120000`, or the run is refused |
| Command result | Exactly one of `PASS`, `FAIL`, `NOT-VERIFIED` |
| Environment | Only `PATH`, `HOME`, `CARGO_HOME`, `RUSTUP_HOME` and `TMPDIR` pass through, plus the fixed values in the [contract](contracts/README.md#execution) |
| Cargo cache | Populated beforehand. The runner never fetches |

# HF-106 data model

## State and constraints

Nothing persists in the product. The state is three tracked texts and the runner's temporary clone.

### Claim classes

| Class in the record and packet | Meaning |
| --- | --- |
| `checked` | Compared in this delivery with a tracked file or a named copy. Say which |
| `internal` | Result of a test or Brokkr review run by the project. Never an audit |
| `upstream` | What an upstream party declares. A copy check does not show that it is true or still current |
| `external` | Evidence from a party independent of the project. No entry exists today |
| `unverified U<n>` | Not established. `U<n>` holds the exact command or source |

No table cell is empty. Use `none located` with the places searched, or `not run` with an unverified entry.

### Record sections

In this order: `Status`, `Recommendation`, `What would change it`, `Comparison` (conformance results, audit evidence, portability, licensing, long-term maintenance cost), `What adopting would change`, `Earlier statements rechecked`, `Libraries not compared in depth`, `Unresolved questions`, `Review evidence still needed`, `Unverified claims`, `Internal test results`, `Statements bound to this revision`. `Status` names the compared revision and holds the line `Owner decision: **not made**`.

The unverified register covers at least: library conformance, resolution in this workspace, transitive licenses, both evaluation baselines (`cargo deny` today and the Rust 1.88 build), release-build results, tests on other platforms, current upstream audit text, the 0.13.2 license and audit statement, 0.13 maintenance, library refusals and encodings, the issue 19 claim that `ed25519-dalek` and `sha2` are audited, and repeated offline resolution. Commands that add a library run in a disposable clone outside this workspace. Downloads go into their own new empty directory.

Library conformance has no harness. Its entry says so and names the source: the two tracked corpora, the crate archive with its checksum, and a throwaway crate outside the workspace.

### Library evaluation

The record holds this under `What would change it`, once per release line. It runs in a disposable clone and a throwaway crate, never in this workspace. Baselines come first, on the unchanged workspace and lockfile.

| Item | Command or comparison | Passes when |
| --- | --- | --- |
| Policy baseline | `cargo deny check` on the unchanged workspace, with its version. Without network, `cargo deny check bans licenses sources` and advisories stay unverified | Recorded, whatever the result |
| Toolchain baseline | `cargo +1.88.0 check --workspace --locked` on the unchanged workspace | Recorded, whatever the result |
| Conformance | Primitive corpora in the throwaway crate. Adapter and revocation expectations in the disposable clone | Every expected HF-105 result matches |
| Policy | The same `cargo deny` command and version in the disposable clone, `deny.toml` unchanged | No violation or new exception beyond the baseline. Violations are compared by check, code, crate and version, so a further version of an already duplicated name counts as new |
| Declared Rust | `cargo +1.88.0 check` of the throwaway crate, pinned to the versions the disposable clone selects | The library and every package it adds build |
| Maintenance | Cited and dated upstream source | The line is the current release line, or upstream states that it still receives security fixes |

A baseline that cannot be run is `not run` with an unverified entry, and no library passes the items that depend on it. A baseline failure is its own defect. It is not attributed to the library and this story does not fix it. These commands are not packet blocks.

### Test gaps

| Gap | Severity | State |
| --- | --- | --- |
| No selected NIST `Qx`, `Qy`, `R` or `S` value is shorter than 32 bytes | low | open |
| The fixture loader `parse_corpus` treats every suite other than NIST as Wycheproof | low | open |

### Reviewed files

The packet's digest block lists exactly these 29 existing files. Each digest must equal the one from `git show 552f6662922a54398e3e20124a4b0cbf60648f4e:<path> | sha256sum`.

| Group | Paths |
| --- | --- |
| Verifier | `crates/handfest-anchors/src/p256.rs`, `crates/handfest-anchors/src/p256_tests.rs` |
| SSH-SK adapter | `crates/handfest-anchors/src/ssh_sk_p256.rs`, `crates/handfest-anchors/src/ssh_sk_p256_tests.rs`, `crates/handfest-anchors/src/ssh_sk.rs` |
| WebAuthn adapter and signer | `crates/handfest-anchors/src/webauthn_p256.rs`, `crates/handfest-anchors/src/webauthn_p256_tests.rs`, `crates/handfest-anchors/src/webauthn_p256_signer.rs`, `crates/handfest-anchors/src/webauthn_p256_signer_tests.rs`, `crates/handfest-anchors/src/fido2.rs` |
| Shared code on the verification path | `crates/handfest-anchors/src/lib.rs`, `crates/handfest-anchors/src/revocation.rs`, `crates/handfest-anchors/src/error.rs`, `crates/handfest-anchors/src/lower_hex.rs`, `crates/handfest-core/src/base64.rs`, `crates/handfest-core/src/exact_json.rs` |
| Conformance | `crates/handfest-anchors/tests/p256_conformance.rs`, `crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp`, `crates/handfest-anchors/tests/fixtures/p256/ecdsa_secp256r1_sha256_p1363_test.json`, `crates/handfest-anchors/tests/fixtures/p256/LICENSE.wycheproof`, `crates/handfest-anchors/tests/fixtures/p256/manifest.json`, `crates/handfest-anchors/tests/fixtures/p256/.gitattributes` |
| Revocation | `crates/handfest-mcp/tests/p256_revocation_conformance.rs`, `crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json` |
| Build inputs | `Cargo.toml`, `Cargo.lock`, `crates/handfest-anchors/Cargo.toml`, `deny.toml`, `rust-toolchain.toml` |

Other workspace code is compiled but outside the review scope. The packet says so. Mandate canonicalization and the policy gate are outside it too.

### Packet report fields

A reviewer report states: who reviewed and how they are independent of the project, the revision and digest-block result, what was and was not covered, method, findings with severity and reproduction, and date. The packet leaves all of it blank and contains no drafted review text.

### Integration rows

| Story | Dependent statement | Recheck |
| --- | --- | --- |
| HF-107 (verified evidence model) | Reviewed digests, adapter results and proof fields, public exports and caller list | Run the runner and its tests on the integrated revision. A digest failure names the changed files. Reread the callers, rerun the packet, reissue it |
| HF-910 (ledger timing, no story file here) | Workspace gate results, obtained with temporary files in memory | Rerun the workspace tests with temporary files on disk. Nothing else is asserted about it |
| HF-904 (installed guidance) | Its brief names no verifier or dependency file, so none is expected to change | Unverified. Compare its diff with the reviewed list and run the runner |
| HF-907 (popup confirmation) | Approver callers in the adoption cost | Reread the approver's use of the P-256 adapter signer types and run the runner |

### Runner state

| State | Constraint |
| --- | --- |
| Source repository | Read only. Its `HEAD` is the tested revision. Working-tree edits and ignored files do not reach the clone |
| Clone and target directory | New temporary directory, removed afterwards |
| Command result | Exactly one of `PASS`, `FAIL`, `NOT-VERIFIED` |
| Environment | Only `PATH`, `HOME`, `CARGO_HOME`, `RUSTUP_HOME` and `TMPDIR` pass through, plus the fixed values in the [contract](contracts/README.md#execution) |
| Cargo cache | Populated beforehand. The runner never fetches |

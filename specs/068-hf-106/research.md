# HF-106 research

## Decision

Keep the delivered shape: a Markdown record, a Markdown packet whose fenced blocks are the commands, and a standard-library runner. Move all of it to `0be4a6717802d36d081f94afcf433a07ac9ec063`, record the owner decision in fixed lines that a packet block checks, widen the reviewed set to 42 files in one list, and refuse any committed symbolic link.

Everything below was read or compared at design time. Nothing was built, and no Cargo or advisory command ran.

### What the new base changes

| Subject | At `552f666` | At `0be4a67` (compared here) | Recheck in delivery |
| --- | --- | --- | --- |
| Reviewed digests | 30 files | 12 of the 30 differ. 12 files join the set, five of them unchanged since `552f666` and left out of the earlier list (named under [HF-107 recheck](#hf-107-recheck)) | Take all 42 from the base objects |
| Verifier | 713 lines, 274 test lines, two commits | Unchanged | None beyond the digest |
| Declared Rust | 1.88 | 1.89. The toolchain file still pins 1.98.0 | `cargo +1.89.0 check --workspace --locked --offline`, or unverified |
| Lockfile | SHA-256 in the packet | Changed: `serde` 1.0.230, `serde_json` 1.0.157, `rusqlite` 0.41.1, `libsqlite3-sys` 0.39.1 | New digest. `sha2` 0.10.9, `digest` 0.10.7, `signature` 2.2.0, `rand_core` 0.6.4, `ed25519-dalek` 2.2.0 and `curve25519-dalek` 4.1.3 are unchanged |
| Duplicated names | `getrandom`, `syn` | The same two | The `duplicate-versions` block |
| Resolver additions (29 and 14 packages, seven second versions) | Offline `cargo add` | Bound to the old lockfile. Not repeated here | Rerun offline in a disposable clone per line, or keep as history of `552f666` and mark unverified |
| Small examples (26 and 55 packages) | Manifests with `rust-version = "1.88"` | The pins still match the lockfile. The declared version does not | Rerun with 1.89 and record both lockfile digests, or keep as history and mark unverified |
| `cargo deny` baseline | Failed on duplicates and five advisories | Not run. The advisory entries for `libsqlite3-sys` and `serde_json` should be gone | Rerun with a named database revision, or unverified |
| Release-mode anchors tests | 143 passed | The test files changed, so the figure is stale | Rerun, or remove the figure and mark unverified |
| Workspace test counts | 963 | Stale | New results. Old tables stay as dated history |
| HF-105 figures | See the packet | The test functions that print them are unchanged. One WebAuthn helper, `assert_p256_mandate`, changed with HF-107 | Replayed by the packet |

**Advisories.** RUSTSEC-2026-0459 is resolved on `main` as the project records it: commit `bcba1b2` names the fix and `libsqlite3-sys` 0.39.1 is locked. RUSTSEC-2026-0620 is open, with `curve25519-dalek` 4.1.3 locked, and the project owner leaves the update until after v0.1. Commit `4713425` states that `serde_json` 1.0.157 fixes RUSTSEC-2026-0649, 0650 and 0659. Each is a project statement until `cargo deny check advisories` runs against a named database revision.

### HF-107 recheck

Read in `git diff 552f666 0be4a67` and in the current sources. These are the facts the record reports.

| Subject | Finding |
| --- | --- |
| Verification verdicts | The signature check in [ssh_sk_p256.rs](../../crates/handfest-anchors/src/ssh_sk_p256.rs) and `verify_assertion` in [webauthn_p256.rs](../../crates/handfest-anchors/src/webauthn_p256.rs) are unchanged. SSH-SK now also returns the signed flags byte |
| Signed bytes | The payload builder moved to `build_v1_signing_payload` in [envelope.rs](../../crates/handfest-core/src/envelope.rs). The hex decoders in [lower_hex.rs](../../crates/handfest-anchors/src/lower_hex.rs) now call validators there. The pre-signed revocation fixture is unchanged, so its pass shows the same bytes for that case only |
| Proof fields | `VerifiedAnchorProof` keeps its six fields. `VerifiedMandate` and `VerifiedRevocation` gained a private evidence attachment, are built outside core with `legacy`, and compare and print without it |
| Evidence | SSH-SK records user presence as verified and, if flag `0x04` is set, user verification as claimed only. WebAuthn records both as verified |
| Attachment | Both adapters go through [anchors evidence.rs](../../crates/handfest-anchors/src/evidence.rs), which checks the postconditions, seals against [core evidence.rs](../../crates/handfest-core/src/evidence.rs) and binds a SHA-256 digest of the envelope and signature text |
| Refusals | New `AnchorError::EvidenceBinding` |
| Exports | New public `envelope` and `evidence` modules in core's [lib.rs](../../crates/handfest-core/src/lib.rs). New public `evidence` module and four attach and authenticate functions in anchors' [lib.rs](../../crates/handfest-anchors/src/lib.rs). `P256PublicKey`, `P256Error` and `P256_UNCOMPRESSED_KEY_LEN` are unchanged |
| Callers | No crate outside anchors names `P256PublicKey` or `P256Error`. The CLI key identifiers, the approver signer and the benchmark example are unchanged. CLI revocation loading now returns typed errors, and the ledger checks an attached binding before it writes a revocation |
| Effect on adoption | The evidence layer uses no P-256 type. A library behind `verify_prehash` would not change it |
| Reviewed set | 12 files join the 30. HF-107 added four: anchors `evidence.rs` and core `envelope.rs`, `evidence.rs` and `evidence/properties.rs`. It changed three that the earlier list lacked, although they already defined the returned types at `552f666`: core `lib.rs`, `gate.rs` and `revocation.rs`. The other five are byte-identical at both revisions, so the earlier list simply lacked them: `crates/handfest-anchors/tests/webauthn_p256_tests.rs`, `crates/handfest-core/src/gate/evaluation.rs`, `crates/handfest-core/src/gate_errors.rs`, `crates/handfest-core/Cargo.toml` and `crates/handfest-mcp/Cargo.toml` |

No security gap was seen in this reading. It is not a review, and the reviewer gets the evidence question below.

### Which files are reviewed

The rule and the list are in the [data model](data-model.md#reviewed-files). It was applied by following both `verify` and `verify_revocation` from the registry to the returned value. `gate.rs` and core `revocation.rs` enter because they define the returned types, `gate/evaluation.rs` and `gate_errors.rs` because the proof-shape check runs there, and `envelope.rs` because it builds the signed bytes. The act's grammar (`ast/`, `cnl.rs`) stays outside and is named. That includes `KeyId::parse` and the timestamp and text validators, which the packet must name so that the exclusion is visible.

The [public-API WebAuthn test](../../crates/handfest-anchors/tests/webauthn_p256_tests.rs) drives the adapter and the signer through the default registry and the pinned verifier. It is in the set, although the earlier list did not hold it. It is the only anchors integration test written for either P-256 adapter besides the HF-105 conformance target. The tests left outside are named in the [data model](data-model.md#reviewed-files).

### Library lines and earlier statements

The version records of `p256`, `ecdsa`, `elliptic-curve`, `ed25519-dalek`, `sha2` and `rfc6979` were recovered from the retained Cargo index cache, one JSON line per release. All six digests match those the record already gives, so these entries were compared again here, not only `p256`.

- `ecdsa` 0.17.0 is yanked. 0.17.1 declares Rust 1.87.
- `elliptic-curve` 0.14.3 declares 1.87 and `sha2` 0.11.3 declares 1.88. All now fit under the workspace's 1.89, which corrects "fits 1.88 with nothing to spare".
- `p256` 0.14.0 (Rust 1.85) and 0.13.2 (Rust 1.65) have the checksums the packet gives.

The README, manifest and both example lockfile copies also match their recorded digests. The copies are not public and no tracked file points to them. A match says nothing about what upstream serves today.

## Alternatives

| Alternative | Why not |
| --- | --- |
| Simpler: replace the 12 stale digests and keep the 30-file list | The smallest diff. It leaves the files that seal evidence and frame the signed bytes outside the review, and the packet would pass while they change. |
| Review every file of the anchors and core crates | No judgment needed. It asks a reviewer to read Ed25519, OpenPGP, PIV and the policy engine, and any change to them would fail the runner. |
| Simpler link guard: refuse only if the packet's real path differs from its clone path | One line, and it closes the reported case. A reviewed file or its parent directory could still be a link to content outside the clone, and the digests and the build would read it. The runner does not know which files are reviewed, so it refuses every committed link. The repository holds none today (`git ls-files --stage`, mode `120000`). |
| Check the owner decision inside the runner | The runner would then hold content of its own, against the rule that the packet is the only home of the commands. |
| Check the decision only in `test-review-packet.py` | No documented check for a reader, and the runner would pass a record without the decision. |
| One full packet run per damaged decision | Each needs a fresh Cargo build. The test instead runs the packet's own `owner-decision` block, taken from the real packet, through the runner in a temporary repository. |
| Add the evidence tests to the two adapter blocks | Fewer blocks, but it rewrites expected lines that already bind the HF-105 figures. A separate block leaves them as they are. |
| Keep `json_num.rs` apart and give it a rule | Two places to keep. One list with one rule each is what the finding asks. |
| Recommend adopting 0.13.2 or 0.14.0 now | Neither was built or run here, 0.13.2 shows no release since April 2023, and upstream states no independent audit of 0.14.0's arithmetic. The owner decision is to keep the verifier for v0.1. |
| Require the library to reproduce HF-105's typed outcomes | A library with an opaque error would fail while accepting and refusing exactly the right inputs. |

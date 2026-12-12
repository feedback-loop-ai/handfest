# HF-901 design · SSH-SK Ed25519 fixture evidence

## Approach

Use `124-hf-901` on `delivery/124-hf-901`. Prepare pinned `f49a673035cf1cc217d08e74ba1a41781357225f`, specify selected the change, and clarify returned `clear`. The run has no return finding. Plan against the clarified specification and the eight correctness and five adversarial findings in ruling 194, entry `implement-yubikey-slice-1-ssh-sk-f4dd625f`. HF-105 close-out depends on this correction. [Specification and decisions](spec.md) · [Brief](../../.brokkr/state/tasks/handfest-roadmap/HF-901.md) · [Archived ruling](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-evidence.json)

| Requirement | Design and observable result |
| --- | --- |
| FR-001, SC-001 | In the CLI unit module, apply one standard-library file access-time observer to `SshSkSigner::from_key_path` with a fake runner and the normal CLI `resolve_signer` wrapper with `SignerConfig::SshSk`. For each resolver, create independent direct, handle, missing-companion and discarded-read control paths. Arm the observer after fixture writes. For a handle with a companion, require the companion timestamp to advance and the handle timestamp to stay at its armed value. For a missing companion, require refusal and the same unchanged handle timestamp. The control reads a readable synthetic handle, discards the bytes and must advance its timestamp. Check a fresh untouched file stays armed. Each observation brackets lookup and finishes before signing. |
| FR-002, SC-001 | For both resolvers, compare direct `.pub` and handle results against the expected `ssh-sk-ed25519` KeyId derived from the fixture public bytes and preserve `Passkey` assurance. Use a present readable orphan and check `AnchorError::InvalidPublicKey` at the anchor and the existing load diagnostic at the CLI wrapper. Retain the independent anchor integration checks and the fake runner’s signing arguments and payload checks. |
| FR-003, SC-002 | Replace `encode_base64` in anchor integration, `encode_b64_fixture` in CLI integration and `encode_test_b64` in the CLI resolver unit fixture with `handfest_core::base64::encode_standard`. Trace the new calls at public-line and SSHSIG armor construction. Reuse the core `rfc4648_vectors_and_all_byte_values_round_trip` assertions for `foo → Zm9v`, `fo → Zm8=` and `f → Zg==`. A shared import elsewhere in the unit file supplies no fixture evidence. |
| FR-004, SC-003 | Reuse a valid matching software key and UP+UV signature with signed flags `0x05`. Verify acceptance and then change only signed data, such as the encoded counter while preserving framing, flags and key. Require the precise `AnchorError::InvalidSignature` from cryptographic checking. Add a test-only source assertion tying the public verifier to `verify_sshsig_blob` and checking the live strict call on the constructed signed data, its error mapping and propagation before success. An in-memory ordinary-call substitution must fail this assertion. Identify the runtime and source evidence in the test record. |
| FR-005, SC-004, SC-005 | Write one short evidence entry per archived item. Cite member, original severity, historical locator and delivered source and test locations. Record the exact command, observed assertion and outcome, the passing control or what distinguishes the affected branch, limits and disposition. Preserve both attributions for the overlapping bare-CR cases. Use the inventory below. |
| FR-006, SC-006 | Preserve baseline acceptance, typed refusals and fake signing behavior. Run the locked workspace gates, core Base64 checks and CLI feature matrix in the quickstart. Check the delivered diff against the four manifest paths plus task completion marks permitted by the delivery gate. Report observed discrepancies upstream. Closure requires 13 accounted-for items with zero residuals. Every medium or higher residual blocks closure and keeps its archived severity. |

### Existing files to edit in implementation

| Path | Change |
| --- | --- |
| `crates/handfest-anchors/tests/ssh_sk_tests.rs` | Shared Base64 for `format_openssh_pub` and `wrap_sshsig_pem` and direct malformed-fixture calls. Keep the existing parser, key-path, signing and inner-framing controls. Scope the old readable-handle assertion to selection. Add the valid-key signature refusal and strict-call check. Assert the existing empty-payload guard precisely where a grouped check would mask it. |
| `crates/handfest-cli/src/main_tests.rs` | Use the shared encoder in the resolver fixture. Put the calibrated observation for both entry points here, reusing the crate’s existing anchor dependency. Preserve `cli_sign_flags_reject_conflict_or_missing_and_parse_keyid` and its typed errors. |
| `crates/handfest-cli/tests/cli_tests.rs` | Use the shared encoder in `build_ssh_sk_fixtures` for the public line and armor. Exercise both opaque comment file loading and the shell-quoted fake command, including a literal `$cache` path component. |

### Proposed file for delivered evidence

- `docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md` records the 13 dispositions and checked commands. Include observed outcomes and platform limitations on the delivered revision. The archived ruling stays an input.

### Existing source and tests to cite

- `crates/handfest-anchors/src/ssh_sk.rs` owns `SshSkSigner::from_key_path`, the byte loader `SshSkPublicKey::from_key_path`, `resolve_pub_key_path`, `validate_utf8_key_path`, `parse_openssh_pub_line_fields` and `decode_sshsig_pem`. `verify_ssh_sk_ed25519` calls `verify_sshsig_blob`, which validates the matching key and UP, builds signed data from the complete flags and counter, and calls `verify_strict`.
- `crates/handfest-cli/src/sign.rs` forwards `resolve_signer` to `handfest_approver::signer::resolve_signer`. `crates/handfest-approver/src/signer.rs` routes `SignerConfig::SshSk` through `SshSkAnySigner::from_key_path` in `crates/handfest-anchors/src/ssh_sk_p256.rs`. The unified loader reads the resolved public path as bytes and selects Ed25519 by its type field. `crates/handfest-cli/src/keyid.rs` uses the same unified public loader for `keyid --ssh-key`.
- `crates/handfest-anchors/src/lib.rs` supplies `parse_canonical_ed25519_verifying_key` for canonical encoding, point decompression and weak-key refusal. `crates/handfest-core/src/base64.rs` supplies the shared encoder, decoder and literal vectors.
- `crates/handfest-cli/src/main.rs` and `crates/handfest-cli/src/keyid.rs` define the Clap options. `crates/handfest-cli/src/main_tests.rs` already asserts typed conflict and missing-source errors. `install_fake_ssh_keygen` in CLI integration already quotes paths. The current temporary pathname does not specifically exercise a literal dollar sign followed by a name.

### Ruling 194 evidence inventory

| Archived item | Severity | Required assertion and control |
| --- | --- | --- |
| Correctness 1 · Opaque comment | medium | Anchor byte parser preserves the expected public bytes. CLI binary `keyid` and fake `sign` load a file with the same valid public fields and an opaque non-UTF-8 comment, then yield the expected identifier. |
| Correctness 2 · Bare CR between fields | medium | Replacing the first field separator with bare CR gives the control-character `InvalidPublicKey` diagnostic. The original separator and a valid CRLF line ending are passing controls. |
| Correctness 3 · Signed UP+UV | medium | Verify the existing `0x05` fixture with both flags included in the signed data. Preserve UP-only acceptance and missing-UP refusal. A full-flags fixture exposes an equality-only UP check or a preimage that masks UV. |
| Correctness 4 · Strict signature | medium | The valid-key positive and signed-data-only negative reach the same verifier. The scoped source assertion detects substitution of `verify` for `verify_strict` and loss of error propagation. |
| Correctness 5 · Discarded handle read | medium | Each measured resolver yields the expected KeyId, advances only the companion timestamp and leaves a missing-companion handle unread. The discarded-read and untouched controls establish sensitivity. |
| Correctness 6 · Duplicate Base64 | medium | Cite all three fixture construction paths and absence of their local encoders. Pin the three literal padding cases in the shared test. |
| Correctness 7 · Typed CLI options | medium | `Cli::try_parse_from` accepts a valid single source and checks `ArgumentConflict` and `MissingRequiredArgument` where applicable. Binary stderr remains supporting evidence for the CLI surface. |
| Correctness 8 · Fake command paths | low | Use a path component literally named `$cache` for the existing Unix end-to-end fake command and unset `cache` in the sign child so interpolation would change the path. Check argv and stdin through the fake, and verify the resulting envelope and audit output. |
| Adversarial 1 · Single-key control characters | high | Existing parser fixtures bind refusal of bare CR across two lines of key material joined into a single entry and form feed between fields. Keep NUL and multiple actual lines as separate refusals and the valid one-entry line as a passing control. |
| Adversarial 2 · Weak and non-canonical keys | medium | Valid canonical key succeeds. Existing weak and non-canonical fixtures each yield `InvalidPublicKey` with their distinct guard diagnostics. |
| Adversarial 3 · Invalid point and inner truncation | medium | An invalid point reaches the decompression refusal. The valid key plus correctly framed outer blob reaches distinct inner missing-flags and truncated-counter `InvalidSignature` errors. The valid complete signature is the passing control. |
| Adversarial 4 · Paths and dotfile | medium | Empty and NUL signing paths produce `InvalidPublicKey` with the respective path diagnostics. Direct `.pub` dotfile load returns the fixture public bytes. Retain the empty public path guard and Unix non-UTF-8 signing path test. |
| Adversarial 5 · Empty Base64 | low | Missing public-key token and empty SSHSIG armor are refused at the SSH boundaries without panic, backed by a valid public line and a successful fake SSHSIG. The shared core decoder returns an empty vector for an empty string. Cite the boundary guards and the literal empty vector test. |

## House rules

Keep the observation in test code using `std::fs` and the current `tempfile` dev dependency. A single measured test harness covers both resolvers without a new cross-crate dependency or a production file-I/O seam. Keep one Base64 codec, existing deterministic verification and typed errors wherever the boundary exposes them. Avoid production, dependency, lockfile, protocol, configuration or storage changes. No migration or backfill is needed. Use synthetic fixtures, local fake commands and the existing POSIX shell integration on Unix. Existing code limits, zero unsafe and the binding negative-test rules apply. [Handfest house rules](../../docs/house-rules.md)

## Verification

Run the exact local commands in the [quickstart](quickstart.md). Compare each result with the [interface contract](contracts/README.md) and complete the evidence inventory before claiming closure. An access-time control that fails makes the read result inconclusive. Keep the original residual open until both entry points pass on a supported local filesystem. Record the Unix boundary for the fake command and the access-time proof, and any unrun checks. Live hardware, external OpenSSH conformance and network checks are outside this correction. Use the delivery gate for scope verification after implementation. Independent analysis of all nine planning artifacts precedes implementation. [Artifact and gate contract](../../docs/guides/spec-delivery.md)

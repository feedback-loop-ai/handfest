# Replay HF-901 fixture evidence

## Setup

Run from the Handfest repository root on the implementation revision after the planning gate approves `124-hf-901`. Use the repository toolchain with locally cached locked dependencies. The measured tests require a Unix temporary filesystem that updates access times for content reads. If necessary, set `TMPDIR` to a writable local directory on such a filesystem when starting the commands. The CLI end-to-end fixture uses its local fake command through the child process `PATH` and creates a path with a literal `$cache` component. It removes `cache` from the sign child environment so shell interpolation would change that pathname. All fixture material is generated locally. [Implementation and proof paths](repos.yaml)

### Focused checks

```bash
export CARGO_NET_OFFLINE=true
cargo test -p handfest-core --locked --no-default-features base64::tests::rfc4648_vectors_and_all_byte_values_round_trip
cargo test -p handfest-anchors --locked --test ssh_sk_tests
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_ed25519_loads_public_file_with_opaque_comment
cargo test -p handfest-anchors --locked --test ssh_sk_tests ssh_sk_signer_uses_original_handle_for_signing
cargo test -p handfest-cli --locked --no-default-features --bin handfest resolve_signer_loads_ssh_sk_pub_and_companion_pub
cargo test -p handfest-cli --locked --no-default-features --bin handfest ssh_sk_companion_lookup_observes_reads_at_both_entry_points
cargo test -p handfest-cli --locked --no-default-features --bin handfest cli_sign_flags
cargo test -p handfest-cli --locked --no-default-features --test cli_tests ssh_sk_end_to_end_keyid_sign_verify_check_and_audit
rg -n 'encode_standard|fn format_openssh_pub|fn wrap_sshsig_pem|fn build_ssh_sk_fixtures|fn resolve_signer_loads_ssh_sk_pub_and_companion_pub' \
  crates/handfest-anchors/tests/ssh_sk_tests.rs \
  crates/handfest-cli/src/main_tests.rs \
  crates/handfest-cli/tests/cli_tests.rs
```

Read the displayed encoder calls in their enclosing fixture functions. A separate search for `encode_base64|encode_b64_fixture|encode_test_b64` in those three files must return no matches. A command scoped to one test must run that test. For a finding-specific record, use the same test target with the corresponding test-name filter and record its actual result. The anchor suite runs the strict-call proof and its in-memory sensitivity controls alongside the runtime signature fixture. It also executes the existing parser, stronger empty payload assertion, path and inner-framing cases listed in the plan.

### Locked gates and features

```bash
export CARGO_NET_OFFLINE=true
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p handfest-cli --locked --no-default-features
cargo test -p handfest-cli --locked --features witness-ots
```

The CLI’s default feature set is empty. The explicit no-default run verifies the same CLI configuration as workspace defaults. `witness-ots` activates the ledger’s optional witness feature. The anchor crate exposes no feature switch. Record the results of both CLI configurations and the workspace commands. No live witness is required for this fixture evidence. [CLI feature declarations](../../crates/handfest-cli/Cargo.toml) · [Ledger feature declarations](../../crates/handfest-ledger/Cargo.toml)

## Expected results

- Both measured entry points accept direct and companion public paths with the fixture KeyId. With a companion, the companion access time advances and the handle access time remains armed. With a readable orphan, the anchor returns `AnchorError::InvalidPublicKey` and the CLI returns `failed to load SSH security key`. Both diagnostics identify the absent `<handle>.pub`, and both orphan timestamps stay armed. For each resolver’s controls, a discarded read advances its own timestamp and the untouched file stays armed. If a control misses a read or a Unix-only test does not run, record the limit and keep the read finding open until a calibrated run succeeds at both entry points. Confirm the focused Unix-only filters each execute one test on that replay.
- Shared Base64 emits the three literal padding cases and the fixture builders call it directly. The UP+UV fixture succeeds and the signed-data-only change yields the signature error with the same valid key. The source assertion accepts the active strict call and detects in-memory substitutions that replace it or discard its error.
- The opaque-comment anchor test writes the raw comment byte to a real `.pub` file and returns the fixture KeyId through `SshSkPublicKey::from_key_path`. Record this separately from the unified loader evidence in the CLI binary test. The handle test records one exact six-argument signing call, including the original handle after `-f`, and checks the signed payload on stdin. Record the observed `-f` value and its distinction from the public companion.
- On Unix, the CLI fake checks that it received exactly six arguments before comparing their values, including the public pathname with literal `$cache`, and compares stdin before emitting armor. The signed output verifies and audits. The control with an extra seventh argument and the same stdin exits 42 and emits no armor. Record any Unix checks unavailable on the review platform. The tests require no real signing hardware, live OpenSSH interoperability run or network service.
- Replay commands, test locations, results and limits appear in the evidence record for each of the 13 findings. Use the analysis-approved revision and the delivered HEAD to check that the diff matches the manifest, with task completion marks where allowed. Keep original severities for any unresolved items and require zero for closure.

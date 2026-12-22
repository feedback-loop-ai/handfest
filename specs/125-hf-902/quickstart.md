# HF-902 verification quickstart

## Setup

Run these on the implementation branch `delivery/125-hf-902` after HF-107 has merged into main and the recheck rows in the [plan](plan.md) are closed. Use the repository toolchain and the local dependency cache. Keep archive trees, databases, coverage output and mutation copies in temporary directories outside the repository. No command here needs hardware, live signing or the network.

The design check needs a clean commit.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py design 125-hf-902
```

### Before any change

Record the prepared revision P, run the gates on it and save the test inventory. Report a failure here separately from HF-902 changes.

```bash
export CARGO_NET_OFFLINE=true
hf902_out=$(mktemp -d)
git rev-parse HEAD > "$hf902_out/prepared"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
cargo test --workspace --all-features --locked -- --list > "$hf902_out/tests-prepared"
```

Then search for a second definition. The pathspec needs `:(glob)` and `/**`: without them Git matches the wildcard against the whole file path, so `crates/*/src` selects no file and the search cannot fail. The block therefore requires hits in the canonical module, and requires the same searches to find the old ledger and anchor copies at `f49a673`.

```bash
(
set -e
labels='"(local_key|crypto_wallet|passkey|substantial_eidas|qualified_qes|human|org|agent|service)"'
hexrule="b'a'\.\.=b'f'|is_ascii_hexdigit"
src=':(glob)crates/*/src/**'
old=f49a673035cf1cc217d08e74ba1a41781357225f
git grep -nE "$labels" -- "$src" > "$hf902_out/labels"
git grep -nE "$hexrule" -- "$src" > "$hf902_out/hex"
grep -q '^crates/handfest-core/src/envelope.rs:' "$hf902_out/labels"
grep -q '^crates/handfest-core/src/envelope.rs:' "$hf902_out/hex"
git grep -nE "$labels" "$old" -- "$src" > "$hf902_out/labels-old"
git grep -nE "$hexrule" "$old" -- "$src" > "$hf902_out/hex-old"
grep -q "^$old:crates/handfest-anchors/src/lib.rs:.*=> \"local_key\"" "$hf902_out/labels-old"
grep -q "^$old:crates/handfest-ledger/src/revocations.rs:.*=> \"local_key\"" "$hf902_out/labels-old"
grep -q "^$old:crates/handfest-anchors/src/lower_hex.rs:6:" "$hf902_out/hex-old"
grep -q "^$old:crates/handfest-ledger/src/revocations.rs:123:" "$hf902_out/hex-old"
cat "$hf902_out/labels" "$hf902_out/hex"
echo 'search controls passed'
)
```

The block must end with `search controls passed`. Classify every printed hit as in [research](research.md#search-for-a-second-definition). Capture the 20 revocation IDs and entry hashes for the pair driver from P by running its write role with `--nocapture`, before any other edit, and keep that output.

### Focused tests

Each selection must run a nonzero number of tests.

```bash
cargo test --locked -p handfest-core --test hf902_encoding_tests
cargo test --locked -p handfest-anchors --test hf902_encoding_tests
cargo test --locked -p handfest-ledger --test hf902_encoding_tests
cargo test --locked -p handfest-ledger --test hf902_revocation_compat_tests
cargo test --locked -p handfest-cli --test hf902_revocation_compat_tests
cargo test --locked -p handfest-cli --test revocation_cli_tests hf902_
cargo test --locked -p handfest-cli --test revocation_cli_tests hf107_authenticated_writes
cargo test --locked -p handfest-core --lib hf107_
cargo test --locked -p handfest-core --test evidence_tests
cargo test --locked -p handfest-anchors --test verified_evidence_tests
cargo test --locked -p handfest-ledger --test revocation_tests
```

| Test | Proves |
| --- | --- |
| core `hf902_labels_match_literal_tables`, `hf902_labels_refuse_noncanonical`, `hf902_signature_syntax_classification` | The shared definition against literals and the refusal matrix. |
| anchors `hf902_envelope_labels_written_and_read`, `hf902_envelope_labels_refused`, `hf902_envelope_check_order` | Both acts, direct and registry paths; check order also at the two postcondition functions and the two evidence attachment functions. A non-`local_key` label read by the Ed25519 verifier is shown by `UnsupportedAssurance` carrying the parsed level. |
| anchors `hf902_exact_length_signature_schemes`, `hf902_variable_length_signature_schemes`, `hf902_signing_paths_produce_canonical_signature_text` | Every scheme on both acts, and both writers. P-256 schemes use the public NIST base point as a well-formed key; refusal occurs before any verification. |
| ledger `hf902_rows_refuse_noncanonical_labels`, `hf902_row_writes_refuse_signature_text`, `hf902_row_reloads_refuse_signature_text`, `hf902_row_check_order` | Exact messages, no records returned, corrupted row left as set, count and tip unchanged on refused writes, and no receipt from an evaluation over a corrupted row. |
| ledger `hf902_pairs_round_trip` | Literal column text, decoded proof, pinned IDs and entry hashes for 20 pairs. |
| CLI `hf902_public_record_round_trip` | Fixed values, all signed fields, actor identity, signing input, chain after reopening, unchanged database bytes on read, and duplicate and conflict outcomes on a copy. |
| CLI `hf902_by_kind_accepts_canonical_actor_kinds`, `hf902_by_kind_refuses_noncanonical_actor_kinds`, `hf902_inauthentic_row_loads_but_never_verifies` | The argument boundary and the separation of loading from verification. |

### Inputs the controls depend on

A control can fail only if its test supplies the input that separates the two behaviors. Each refusal asserts the exact message or variant.

| Test | Required inputs |
| --- | --- |
| Label refusals at core, anchors, ledger and CLI | The case variants include `Human` for actor kind and `LOCAL_KEY` for assurance. |
| `hf902_signature_syntax_classification` | An odd-length text holding a non-hex byte, `0G0`, classified as odd length; a text with two invalid bytes, classified at the first offset. |
| `hf902_exact_length_signature_schemes` | For `ed25519` and `piv-ed25519`, on a grant and a revocation: an uppercased copy of the envelope's valid signature, asserted to differ from the original, and that signature with one character replaced by `g`. Both are 128 characters and give `expected lowercase hexadecimal digits only`. A 126-character text holding `g` gives the length message. |
| `hf902_variable_length_signature_schemes` | For `fido2-ed25519` and `webauthn-p256`, on both acts: empty, odd, and within-limit uppercase and non-hex text; odd text over the limit, which reports odd length; even text over the limit holding `g`, which reports the limit. For `ssh-sk-ed25519`, `ssh-sk-p256` and `openpgp-ed25519`, on both acts: empty, odd, uppercase and non-hex text, each with its exact message, so that a private copy of the shared rule in the anchor decoder is detected. |
| `hf902_envelope_check_order` | Both labels invalid, on both acts, at three places. Direct verification reaches validation. `verify_verifier_postconditions` and `verify_revocation_verifier_postconditions` are called directly with the proof of the unaltered envelope, because verification would refuse first. `attach_mandate_evidence` and `attach_revocation_evidence` each take a fresh token from the unaltered envelope. All report the actor kind. |
| `hf902_row_check_order` | Two faults in each adjacent pair of the load order: assurance and actor kind, actor kind and signer key, signer key and signature text, then signature text with the now stale entry hash. |

### Cross-revision runs

Commit the tests first. Call that commit T. Build each older tree from an archive and copy only the named test files into it. Run the block from the repository root at the revision under test.

```bash
export CARGO_NET_OFFLINE=true
hf902_root=$PWD
hf902_x=$(mktemp -d)
hf902_p=$(cat "$hf902_out/prepared")
hf902_c=$(git rev-parse HEAD)
hf902_h=f49a673035cf1cc217d08e74ba1a41781357225f
for rev in "$hf902_p" "$hf902_h" "$hf902_c"; do
    mkdir "$hf902_x/$rev"
    git archive "$rev" | tar -xf - -C "$hf902_x/$rev"
done
cli=crates/handfest-cli/tests/hf902_revocation_compat_tests.rs
pairs=crates/handfest-ledger/tests/hf902_revocation_compat_tests.rs
cp "$cli" "$hf902_x/$hf902_p/$cli"
cp "$cli" "$hf902_x/$hf902_h/$cli"
cp "$pairs" "$hf902_x/$hf902_p/$pairs"
export HF902_FIXTURE=$hf902_root/crates/handfest-anchors/tests/fixtures/hf107-v1-revocation.json

run() { # tree, package, test name, variable, database
    (cd "$hf902_x/$1" && env "$4=$5" CARGO_TARGET_DIR="$hf902_x/target-$1" \
        cargo test --locked -p "$2" --test hf902_revocation_compat_tests "$3" -- --exact --nocapture)
}
for old in "$hf902_p" "$hf902_h"; do
    run "$old" handfest-cli hf902_public_record_round_trip HF902_WRITE_DB "$hf902_x/w-$old.sqlite"
    run "$hf902_c" handfest-cli hf902_public_record_round_trip HF902_READ_DB "$hf902_x/w-$old.sqlite"
    run "$hf902_c" handfest-cli hf902_public_record_round_trip HF902_WRITE_DB "$hf902_x/r-$old.sqlite"
    run "$old" handfest-cli hf902_public_record_round_trip HF902_READ_DB "$hf902_x/r-$old.sqlite"
done
run "$hf902_p" handfest-ledger hf902_pairs_round_trip HF902_PAIRS_WRITE_DB "$hf902_x/pw.sqlite"
run "$hf902_c" handfest-ledger hf902_pairs_round_trip HF902_PAIRS_READ_DB "$hf902_x/pw.sqlite"
run "$hf902_c" handfest-ledger hf902_pairs_round_trip HF902_PAIRS_WRITE_DB "$hf902_x/pr.sqlite"
run "$hf902_p" handfest-ledger hf902_pairs_round_trip HF902_PAIRS_READ_DB "$hf902_x/pr.sqlite"
```

Run it with `set -e`. Every invocation must print its role and path and report one passed test. The evidence document records P, T and these results. Repeat the block on the reviewed candidate and record its full commit in run notes, where a commit can be named after it exists. `git diff --name-only T HEAD` must list only the evidence document and task marks.

As a negative control, change one pinned value in a disposable copy of the reader and require the read run to fail. An expectation is never adjusted to an observed value.

### Scope and layering checks

The diff over shipping paths must be empty. An empty diff proves this only if its pathspecs select files, so the block first requires the source and fixture pathspecs to report the HF-107 changes since `f49a673`, and every pathspec to select tracked files. The control ends at the planning revision `3581cdd17`, or at the prepared revision, which contains HF-107, if the merge left that commit unavailable.

```bash
(
set -e
hf902_p=$(cat "$hf902_out/prepared")
hf902_h=f49a673035cf1cc217d08e74ba1a41781357225f
hf902_k=3581cdd17c04b903e9ad92de7793b7aff8d96f6c
git cat-file -e "$hf902_k^{commit}" || hf902_k=$hf902_p
src=':(glob)crates/*/src/**'
fixtures=':(glob)crates/*/tests/fixtures/**'
test -n "$(git diff --name-only "$hf902_h" "$hf902_k" -- "$src")"
test -n "$(git diff --name-only "$hf902_h" "$hf902_k" -- "$fixtures")"
for spec in "$src" "$fixtures" Cargo.toml 'crates/*/Cargo.toml' Cargo.lock deny.toml; do
    test -n "$(git ls-files -- "$spec")"
done
git diff --exit-code "$hf902_p" HEAD -- "$src" "$fixtures" Cargo.toml 'crates/*/Cargo.toml' Cargo.lock deny.toml
echo 'scope check passed'
)
```

The block must end with `scope check passed`. Then check layering and the test inventory.

```bash
cargo tree -p handfest-ledger -e normal,dev,build --all-features --locked
cargo test --workspace --all-features --locked -- --list > "$hf902_out/tests-candidate"
```

The tree lists no `handfest-anchors`. Every line naming a test in the prepared inventory appears in the candidate inventory. Rerun the four gate commands on the candidate. Check line counts of the changed test files against 2,000.

### Mutation controls

Use a disposable copy of the candidate. Show the named tests passing, apply one edit, record the diff and the assertion failure, then restore and show them passing. A compile error, an empty selection or an earlier refusal that hides the target check leaves the control open.

| Edit, one at a time | Must fail |
| --- | --- |
| Change one of the nine spellings in `format_actor_kind` or `format_assurance` | Core, anchor and ledger literal tests; for actor kinds also the CLI test |
| Make the core `parse_actor_kind` also accept `Human` | Core, anchor, ledger and CLI label refusal tests |
| Make the core `parse_assurance` also accept `LOCAL_KEY` | Core, anchor and ledger label refusal tests |
| Remove the empty guard of `validate_signature_hex` | Core classification and ledger write and reload tests; `hf902_variable_length_signature_schemes` for `ssh-sk-ed25519`, `ssh-sk-p256` and `openpgp-ed25519` |
| Remove the odd-length guard of `validate_signature_hex` | Core classification and ledger write and reload tests; `hf902_variable_length_signature_schemes` for `ssh-sk-ed25519`, `ssh-sk-p256` and `openpgp-ed25519` |
| Remove the digit check of `validate_signature_hex` | Core classification and ledger write and reload tests; `hf902_variable_length_signature_schemes` for `ssh-sk-ed25519`, `ssh-sk-p256` and `openpgp-ed25519` |
| Move the digit check of `validate_signature_hex` above its odd-length guard | `hf902_signature_syntax_classification` |
| Remove the length comparison of `validate_lower_hex_exact` | `hf902_exact_length_signature_schemes` |
| Remove the digit check of `validate_lower_hex_exact` | `hf902_exact_length_signature_schemes`: the uppercase copy now verifies and the `g` case reports the `hex` crate's text |
| Move that digit check above the length comparison | `hf902_exact_length_signature_schemes` |
| Remove the empty guard of `validate_lower_hex_bounded` | `hf902_variable_length_signature_schemes` |
| Remove the odd-length guard of `validate_lower_hex_bounded` | `hf902_variable_length_signature_schemes` |
| Remove the limit of `validate_lower_hex_bounded` | `hf902_variable_length_signature_schemes` |
| Remove the digit check of `validate_lower_hex_bounded` | `hf902_variable_length_signature_schemes` |
| Move the limit of `validate_lower_hex_bounded` above its odd-length guard | `hf902_variable_length_signature_schemes` |
| Move the digit check of `validate_lower_hex_bounded` above its limit | `hf902_variable_length_signature_schemes` |
| Remove the ledger's signature check on write | `hf902_row_writes_refuse_signature_text` |
| Remove the ledger's signature check on load | `hf902_row_reloads_refuse_signature_text` |
| Move the ledger's write signature check above `validate_verified_revocation` | CLI `hf107_authenticated_writes_fido2_and_claims_only` |
| Swap the ledger's assurance and actor-kind parsing on load | `hf902_row_check_order` |
| Move the ledger's signer-key parse above its actor-kind parse | `hf902_row_check_order` |
| Move the ledger's load signature check above the signer-key parse | `hf902_row_check_order` |
| Move the ledger's load signature check below the entry-hash comparison | `hf902_row_check_order` |
| Swap actor-kind and assurance parsing in `validate_revocation_metadata` | `hf902_envelope_check_order` |
| Swap them in `validate_envelope_metadata` | `hf902_envelope_check_order` |
| Swap them in `enforce_proof_identity_postconditions` | `hf902_envelope_check_order` |
| Swap them in `enforce_revocation_identity_postconditions` | `hf902_envelope_check_order` |
| Swap them in `parse_signed_header_fields` | `hf902_envelope_check_order` |
| Make `--by-kind` trim or lowercase its input | CLI refusal test |
| Remove the empty-output guard of `sign_mandate_with` | `hf902_signing_paths_produce_canonical_signature_text` |
| Remove the empty-output guard of `sign_revocation_with` | `hf902_signing_paths_produce_canonical_signature_text` |

### Coverage

Use a locally installed `cargo-llvm-cov` with a branch-instrumented toolchain and record the versions. Missing tooling leaves the evidence open.

```bash
cargo +nightly llvm-cov --branch --workspace --all-features --locked --json --output-path "$hf902_out/coverage.json"
```

Report line and branch counts separately for the label and hex functions in `core/src/envelope.rs`, the five wrappers and their call sites in `ledger/src/revocations.rs`, the three decoders in `anchors/src/lower_hex.rs`, the four label functions in `anchors/src/lib.rs` and their call sites in `lib.rs`, `revocation.rs` and `evidence.rs`, the empty-signature guards of both signing functions and the `--by-kind` arm in `cli/src/revoke.rs`. Justify only the arms listed in the [plan](plan.md#house-rules).

## Expected results

All focused tests and gates pass. The public record shows revocation ID `sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7`, entry hash `sha256:c86b5d08377fef7ae391e80344c8cfbbe8c164872e58aeddab71b3753a8c3cb0` and a 455-byte signing input with SHA-256 `3a9d4e47f9b8cee3cfb8943a1de2ab20274834cf73ddf90fdbf82af15fb5d85f` on every revision and direction. The shipping diff is empty, the ledger has no anchor dependency and each mutation control fails before restoration and passes after it.

The reference document holds the definition map, the A31 and C8 entries with their medium severity, the four acceptance criteria and the limitations: stored records are not authenticated by loading (HF-903), placeholder pairs show encoding alone, and the prepared and candidate revisions share their shipping code.

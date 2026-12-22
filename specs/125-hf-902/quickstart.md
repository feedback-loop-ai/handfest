# HF-902 verification quickstart

## Setup

Run these on the story branch of the delivery checkout, `planning/125-hf-902`, from a clean revision that contains the merged HF-107. The brief names `delivery/125-hf-902`, which this checkout does not have. Record the branch used and that difference in the evidence; the name alone stops nothing ([Q11](spec.md#questions-and-answers)). Close the recheck rows in the [plan](plan.md) on that revision before any test is written. Use the repository toolchain and the local dependency cache. No command here needs hardware, live signing or the network.

Run every block from the repository root. A `/tmp` directory made by one command can be gone in the next, and shell variables do not carry over. Keep the prepared revision, test inventories, captures, archive trees, databases, coverage output and mutation copies under `.brokkr/state/hf902`, and set that path again in each block that uses it. Git ignores `.brokkr/state`, so nothing there enters a diff or a commit. Never create `.brokkr/state/scratch`: the sandbox then refuses every command. A `git` command run inside an extracted tree acts on the outer repository.

A coding attempt can end before the work does. Commit after each group of tasks and mark each task once it is proven. A continued attempt keeps the recorded prepared revision, test inventory, captures and control logs, does not run the [Before any change](#before-any-change) blocks again and starts at the first unmarked task. If the recorded revision is lost, it is the parent of the first commit that touches a path in the [delivery manifest](repos.yaml); take a lost inventory or capture again from an archive of that revision.

The design check needs a clean commit.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py design 125-hf-902
```

### Before any change

Record the prepared revision P, run the gates on it and save the test inventory. Report a failure here separately from HF-902 changes. The first block writes P once and fails when HEAD is another commit. Remove a recorded value by hand only when delivery restarts from a new prepared revision.

```bash
(
set -e
hf902_out=$PWD/.brokkr/state/hf902
mkdir -p "$hf902_out"
test -e "$hf902_out/prepared" || git rev-parse HEAD > "$hf902_out/prepared"
test "$(git rev-parse HEAD)" = "$(cat "$hf902_out/prepared")"
echo 'prepared revision recorded'
)
```

Run the gates only after that block printed `prepared revision recorded`. Temporary test files go to a private directory in memory, as in the verification gate, because ledger tests can meet the HF-910 lock timeouts on a slow disk. `--no-fail-fast` lets every target run and be listed when one fails. Neither makes a failure acceptable: SC-009 still requires every test to pass, and each failure is reported by name.

```bash
export CARGO_NET_OFFLINE=true
hf902_out=$PWD/.brokkr/state/hf902
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
export TMPDIR=$(mktemp -d /dev/shm/hf902.XXXXXX)
cargo test --workspace --locked --no-fail-fast
cargo test --workspace --all-features --locked --no-fail-fast
cargo test --workspace --all-features --locked -- --list > "$hf902_out/tests-prepared"
```

Then search for a second definition. The pathspec needs `:(glob)` and `/**`: without them Git matches the wildcard against the whole file path, so `crates/*/src` selects no file and the search cannot fail. The block therefore requires hits in the canonical module, and requires the same searches to find the old ledger and anchor copies at `f49a673`.

```bash
(
set -e
hf902_out=$PWD/.brokkr/state/hf902
mkdir -p "$hf902_out"
labels='"(local_key|crypto_wallet|passkey|substantial_eidas|qualified_qes|human|org|agent|service)"'
hexrule="b?'a'[[:space:]]*\.\.=[[:space:]]*b?'f'|is_ascii_hexdigit|is_digit\(16\)"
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

The block must end with `search controls passed`. Classify every printed hit as in [research](research.md#search-for-a-second-definition).

### Capture the pair values

The 20 expected revocation IDs and entry hashes come from the prepared revision. Write the pair driver with placeholder pins, then run it in a disposable copy of P to which only that new source file is added. The driver prints `HF902_PAIR <index> <revocation_id> <entry_hash>` for all 20 rows before its first assertion, so this run is expected to fail at the pins. Take nothing from it but those lines, and never capture from the candidate.

```bash
(
set -e
hf902_out=$PWD/.brokkr/state/hf902
hf902_p=$(cat "$hf902_out/prepared")
cap=$(mktemp -d "$hf902_out/capture.XXXXXX")
mkdir "$cap/tree"
git archive "$hf902_p" | tar -xf - -C "$cap/tree"
pairs=crates/handfest-ledger/tests/hf902_revocation_compat_tests.rs
test ! -e "$cap/tree/$pairs"
cp "$pairs" "$cap/tree/$pairs"
(cd "$cap/tree" && HF902_PAIRS_WRITE_DB="$cap/pairs.sqlite" CARGO_TARGET_DIR="$cap/target" \
    cargo test --locked -p handfest-ledger --test hf902_revocation_compat_tests \
    hf902_pairs_round_trip -- --exact --nocapture) > "$hf902_out/pairs-capture" 2>&1 || true
test "$(grep -c '^HF902_PAIR ' "$hf902_out/pairs-capture")" -eq 20
)
```

### Focused tests

Each selection must run a nonzero number of tests.

```bash
cargo test --locked -p handfest-core --test hf902_encoding_tests
cargo test --locked -p handfest-anchors --test hf902_encoding_tests
cargo test --locked -p handfest-anchors --test hf902_check_order_tests
cargo test --locked -p handfest-ledger --test hf902_encoding_tests
cargo test --locked -p handfest-ledger --test hf902_revocation_compat_tests
cargo test --locked -p handfest-cli --test hf902_revocation_compat_tests
cargo test --locked -p handfest-cli --test hf902_revocation_cli_tests
cargo test --locked -p handfest-cli --test revocation_cli_tests hf107_
cargo test --locked -p handfest-cli --test revocation_cli_tests valid_file_cannot_hide
cargo test --locked -p handfest-core --lib hf107_
cargo test --locked -p handfest-core --test evidence_tests
cargo test --locked -p handfest-anchors --test verified_evidence_tests
cargo test --locked -p handfest-ledger --test revocation_tests
```

| Test | Proves |
| --- | --- |
| core `hf902_labels_match_literal_tables`, `hf902_labels_refuse_noncanonical`, `hf902_signature_syntax_classification` | The shared definition against literals and the refusal matrix. |
| anchors `hf902_envelope_labels_written_and_read`, `hf902_envelope_labels_refused` | Both acts, direct and registry paths. A non-`local_key` label read by the Ed25519 verifier is shown by `UnsupportedAssurance` carrying the parsed level. |
| anchors `hf902_envelope_check_order`, `hf902_scheme_fault_order` | Direct and registry orders; labels and signer key ahead of the signature for every scheme on both acts. |
| anchors `hf902_postcondition_check_order`, `hf902_attachment_check_order`, `hf902_binding_check_order` | Orders at the two postcondition functions, the two attachment functions and evidence binding. |
| anchors `hf902_exact_length_signature_schemes`, `hf902_variable_length_signature_schemes`, `hf902_signing_paths_produce_canonical_signature_text` | Every scheme on both acts, and both writers. P-256 schemes use the public NIST base point as a well-formed key; refusal occurs before any verification. |
| ledger `hf902_row_labels_written_and_read` | Literal column text on write, and the same typed values on reload, for every actor kind and assurance. |
| ledger `hf902_rows_refuse_noncanonical_labels`, `hf902_row_writes_refuse_signature_text`, `hf902_row_reloads_refuse_signature_text`, `hf902_row_check_order` | Exact messages, no records returned, corrupted row left as set, count and tip unchanged on refused writes, and no receipt from an evaluation over a corrupted row. |
| ledger `hf902_pairs_round_trip` | Literal column text, decoded proof, pinned IDs and entry hashes for 20 pairs. |
| CLI `hf902_public_record_round_trip` | Fixed values, all signed fields, actor identity, signing input, chain after reopening, unchanged database bytes on read, and duplicate and conflict outcomes on a copy. |
| CLI `hf902_revocation_cli_tests`: `hf902_by_kind_accepts_canonical_actor_kinds`, `hf902_by_kind_refuses_noncanonical_actor_kinds`, `hf902_stored_records_verify_through_binary`, `hf902_inauthentic_row_loads_but_never_verifies` | The argument boundary and the separation of loading from verification. |

### Inputs the controls depend on

A control can fail only if its test supplies the input that separates the two behaviors. Each refusal asserts the exact message or variant.

| Test | Required inputs |
| --- | --- |
| Label refusals at core, anchors, ledger and CLI | The case variants include `Human` for actor kind and `LOCAL_KEY` for assurance. |
| `hf902_signature_syntax_classification` | An odd-length text holding a non-hex byte, `0G0`, classified as odd length; a text with two invalid bytes, classified at the first offset. |
| `hf902_exact_length_signature_schemes` | For `ed25519` and `piv-ed25519`, on a grant and a revocation: an uppercased copy of the envelope's valid signature, asserted to differ from the original, and that signature with one character replaced by `g`. Both are 128 characters and give `expected lowercase hexadecimal digits only`. A 126-character text holding `g` gives the length message. |
| `hf902_variable_length_signature_schemes` | For `fido2-ed25519` and `webauthn-p256`, on both acts: empty, odd, and within-limit uppercase and non-hex text; odd text over the limit, which reports odd length and needs at least 33,423 characters for FIDO2 and 41,635 for WebAuthn so that the decoded byte count exceeds the limit; even text over the limit holding `g`, which reports the limit. For `ssh-sk-ed25519`, `ssh-sk-p256` and `openpgp-ed25519`, on both acts: empty, odd, uppercase and non-hex text, each with its exact message, so that a private copy of the shared rule in the anchor decoder is detected. |
| `hf902_envelope_check_order` | On both acts: both labels invalid; invalid assurance with `signer_key` `not-a-key`; through the registry, invalid actor kind with `not-a-key` (`InvalidPublicKey`) and with `nope:00` (`UnsupportedKeyScheme`). |
| `hf902_scheme_fault_order` | A table of all seven schemes on both acts with `signature_hex` `0G` and, in turn, an invalid actor kind, an invalid assurance, and a signer key `<scheme>:00` that the canonical words also name (`InvalidPublicKey`). Label rows expect the label error. The test evaluates every row, collects the mismatches and asserts once at the end that there are none, so that one failed row does not hide another. |
| `hf902_stored_records_verify_through_binary` | For each of the four actor kinds, a revocation of an unrelated key signed with a disposable Ed25519 key and recorded in a disposable ledger. `handfest verify` with `--ledger` on a valid grant exits 0. All four records are also loaded together from one ledger. |
| `hf902_inauthentic_row_loads_but_never_verifies` | The same command over a ledger that holds the inauthentic record fails with `stored revocation <id> failed cryptographic verification: ` and the verifier's text. |
| `hf902_postcondition_check_order` | The two postcondition functions, called directly with the result of the unaltered envelope, because verification would refuse first. Invalid actor kind with `not-a-key` (`InvalidPublicKey`); invalid actor kind with a second valid key in the envelope (`ProofSignerMismatch`, source `Envelope`); both labels invalid (actor kind). For both acts, also give the envelope's `signer_key` and the result's `proof.signer_key` that second key, leaving the words to name the first: with an invalid actor kind, and again with the valid one, assert `ProofSignerMismatch` with source `Mandate` or `Revocation`, the first key as expected and the second as actual. |
| `hf902_attachment_check_order` | Each attach function with a fresh token from the unaltered envelope: `not-a-key` with invalid actor kind; both labels invalid; invalid assurance with `0G` (assurance). |
| `hf902_binding_check_order` | Invalid assurance with `0G` reports assurance at `authenticate_mandate_evidence` and `authenticate_revocation_evidence`, whose callback returns the unattached result of the unaltered envelope, and at both postcondition functions with a result that carries one verified property. The same calls with `0G` alone report `EvidenceBinding(InvalidSignatureHex(InvalidDigit { offset: 1 }))`; the postconditions of an unattached result accept it. |
| `hf902_row_check_order` | Two faults in each adjacent pair of the load order: assurance and actor kind, actor kind and signer key, signer key and signature text, then signature text with the now stale entry hash. |

Every two-fault case above also asserts that its second fault alone yields its own error.

### Cross-revision runs

Commit the test files before these runs. T is the commit that holds the last change to any test file, and no test file has an uncommitted change when the block runs. Build each older tree from an archive and copy only the named test files into it. Run the block from the repository root at the revision under test.

```bash
(
set -e
export CARGO_NET_OFFLINE=true
hf902_root=$PWD
hf902_out=$PWD/.brokkr/state/hf902
hf902_x=$(mktemp -d "$hf902_out/cross.XXXXXX")
echo "$hf902_x" > "$hf902_out/cross-dir"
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
)
```

Every invocation must print its role and path and report one passed test. The evidence document records P, T and these results. Repeat the block on the reviewed candidate and record its full commit in run notes, where a commit can be named after it exists. `git diff --name-only T HEAD` must list only the evidence document and task marks.

As a negative control, change one pinned value in a disposable copy of the reader and require the read run to fail. A later command takes the run directory from `.brokkr/state/hf902/cross-dir` and sets `hf902_x`, `HF902_FIXTURE` and `run` again. An expectation is never adjusted to an observed value.

### Scope and layering checks

The diff over shipping paths must be empty, and the only change under `crates/` must be added files, so that no existing test file or in-source test module changes. An empty diff proves this only if its pathspecs select files, so the block first requires the source and fixture pathspecs to report the changes since `f49a673`, HF-107's among them, and every pathspec to select tracked files. The control ends at `77b81c18`, the main commit that holds the product tree of the planning revision and that every prepared revision contains.

```bash
(
set -e
hf902_out=$PWD/.brokkr/state/hf902
hf902_p=$(cat "$hf902_out/prepared")
hf902_h=f49a673035cf1cc217d08e74ba1a41781357225f
hf902_k=77b81c18d7a02b0979e6d5b4a2559ae901d36a36
git merge-base --is-ancestor "$hf902_k" "$hf902_p"
src=':(glob)crates/*/src/**'
fixtures=':(glob)crates/*/tests/fixtures/**'
test -n "$(git diff --name-only "$hf902_h" "$hf902_k" -- "$src")"
test -n "$(git diff --name-only "$hf902_h" "$hf902_k" -- "$fixtures")"
test -n "$(git diff --name-only --diff-filter=a "$hf902_h" "$hf902_k" -- ':(glob)crates/*/tests/**')"
for spec in "$src" "$fixtures" Cargo.toml 'crates/*/Cargo.toml' Cargo.lock deny.toml; do
    test -n "$(git ls-files -- "$spec")"
done
git diff --exit-code "$hf902_p" HEAD -- "$src" "$fixtures" Cargo.toml 'crates/*/Cargo.toml' Cargo.lock deny.toml
git diff --exit-code --diff-filter=a "$hf902_p" HEAD -- crates
echo 'scope check passed'
)
```

The block must end with `scope check passed`. Then check layering and the test inventory.

```bash
hf902_out=$PWD/.brokkr/state/hf902
cargo tree -p handfest-ledger -e normal,dev,build --all-features --locked
cargo test --workspace --all-features --locked -- --list > "$hf902_out/tests-candidate"
```

The tree lists no `handfest-anchors`. Every line naming a test in the prepared inventory appears in the candidate inventory. Rerun the four gate commands on the candidate. Check line counts of the new test files against 2,000.

### Mutation controls

Use a disposable copy of the candidate. The block takes HEAD and the new test files of the working tree. Give each copy its own name in place of `mutation-a`; an existing name makes the block fail.

```bash
(
set -e
hf902_out=$PWD/.brokkr/state/hf902
hf902_m=$hf902_out/mutation-a
mkdir "$hf902_m" "$hf902_m/pristine"
git archive HEAD | tar -xf - -C "$hf902_m/pristine"
for f in crates/*/tests/hf902_*.rs; do cp "$f" "$hf902_m/pristine/$f"; done
cp -a "$hf902_m/pristine" "$hf902_m/edited"
)
```

Edit and test in `edited`, with `CARGO_TARGET_DIR` set to the copy's own `target` directory beside it. Record each edit with `diff -ru pristine edited`, run from the copy's directory, because `git diff` does not see these files. Show the named tests passing, apply one edit, record the diff and the assertion failure, then restore and show them passing. A compile error, an empty selection or an earlier refusal that hides the target check leaves the control open. A row that names several functions is one control per function. Where an edit inserts a check, it uses that function's own decoder, parser or syntax rule with its own error mapping. No edit exists for the order of the empty and odd-length checks, which has no observable effect.

The table holds many controls. A script kept under `.brokkr/state/hf902` may drive them. It applies one edit, records the diff and the result, restores the copy, shows that `diff -ru pristine edited` is empty and logs each control by name, so a continued attempt starts at the first control with no complete entry. The restored pass of one control may serve as the initial pass of the next when both run the same selection in the same copy with nothing changed between them. A control cut off by the end of an attempt starts again from a restored copy. The script never reruns a failed test to get another result.

| Edit, one at a time | Must fail |
| --- | --- |
| Change one of the nine spellings in `format_actor_kind` or `format_assurance` | `hf902_labels_match_literal_tables`, `hf902_envelope_labels_written_and_read` and `hf902_row_labels_written_and_read`; for actor kinds also `hf902_by_kind_accepts_canonical_actor_kinds` |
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
| Swap them in `enforce_proof_identity_postconditions` | `hf902_postcondition_check_order` |
| Swap them in `enforce_revocation_identity_postconditions` | `hf902_postcondition_check_order` |
| Swap them in `parse_signed_header_fields` | `hf902_attachment_check_order` |
| Move the `KeyId` parse above the assurance parse in `validate_envelope_metadata`, then in `validate_revocation_metadata` | `hf902_envelope_check_order` |
| Parse the actor kind before the `KeyId` parse in `AnchorRegistry::verify`, then in `AnchorRegistry::verify_revocation` | `hf902_envelope_check_order` |
| Parse the actor kind before the `KeyId` parse in `verify_verifier_postconditions_header`, then in its revocation counterpart | `hf902_postcondition_check_order` |
| Move the actor-kind parse above the two signer checks in `enforce_proof_identity_postconditions`, then in the revocation counterpart | `hf902_postcondition_check_order` |
| Move the actor-kind parse between the two signer matches in `enforce_proof_identity_postconditions`, then in `enforce_revocation_identity_postconditions` | `hf902_postcondition_check_order`, on the input whose proof matches the envelope key alone |
| Move the actor-kind parse above the `KeyId` parse in `parse_signed_header_fields` | `hf902_attachment_check_order` |
| Check the signature syntax before `parse_signed_header_fields` in `attach_mandate_evidence`, then in `attach_revocation_evidence` | `hf902_attachment_check_order` |
| Check the signature syntax before the postconditions in `authenticate_mandate_evidence`, then in `authenticate_revocation_evidence` | `hf902_binding_check_order` |
| For an attached result, check the signature syntax before the identity postconditions in `verify_verifier_postconditions_header`, then in its revocation counterpart | `hf902_binding_check_order` |
| Decode the signature as the first statement of each verifier function, one at a time: `verify_ed25519_for_scheme`, `verify_revocation_ed25519_for_scheme`, `verify_openpgp_ed25519`, `verify_revocation_openpgp_ed25519`, `verify_ssh_sk_ed25519`, `verify_revocation_ssh_sk_ed25519`, `verify_ssh_sk_p256`, `verify_revocation_ssh_sk_p256`, `verify_fido2_ed25519`, `verify_revocation_fido2_ed25519`, and WebAuthn `verify` and `verify_revocation` | `hf902_scheme_fault_order`, on the two label rows and on the `00` key row of that scheme and act. The final assertion lists every mismatched row; record all three. |
| Move the signature decode above the P-256 key parse in `verify_ssh_sk_p256`, `verify_revocation_ssh_sk_p256` and WebAuthn `verify_envelope`, one at a time | `hf902_scheme_fault_order`, on the `00` key rows |
| Make `--by-kind` trim or lowercase its input | CLI refusal test |
| In `verify_stored_revocations_signatures`, write one actor kind with another spelling, one control for each of the four kinds | `hf902_stored_records_verify_through_binary` |
| In the same function, write `local_key` with another spelling | `hf902_stored_records_verify_through_binary` |
| In the same function, return the stored value without the verifier call | `hf902_inauthentic_row_loads_but_never_verifies` |
| Remove the empty-output guard of `sign_mandate_with` | `hf902_signing_paths_produce_canonical_signature_text` |
| Remove the empty-output guard of `sign_revocation_with` | `hf902_signing_paths_produce_canonical_signature_text` |

### Coverage

Use a locally installed `cargo-llvm-cov` with a branch-instrumented toolchain and record the versions. Missing tooling leaves the evidence open.

```bash
hf902_out=$PWD/.brokkr/state/hf902
export TMPDIR=$(mktemp -d /dev/shm/hf902.XXXXXX)
cargo +nightly llvm-cov --branch --workspace --all-features --locked --no-fail-fast --json --output-path "$hf902_out/coverage.json"
```

Report line and branch counts separately for the label and hex functions in `core/src/envelope.rs`, the five wrappers and their call sites in `ledger/src/revocations.rs`, the three decoders in `anchors/src/lower_hex.rs`, the four label functions in `anchors/src/lib.rs` and their call sites in `lib.rs`, `revocation.rs` and `evidence.rs`, the authenticate and attach functions in `anchors/src/evidence.rs`, the signature check of both envelope views in `core/src/evidence.rs`, the empty-signature guards of both signing functions and the `--by-kind` arm and `verify_stored_revocations_signatures` in `cli/src/revoke.rs`. No shipped verifier accepts an assurance other than `local_key` or `passkey`, so no valid stored record can exercise this function's reconstruction of the other three through a shipped verifier. Their spellings are covered by the core label tests; `passkey` is exercised by the existing `hf107_stored_signature_refusal`. Justify only the arms listed in the [plan](plan.md#house-rules).

## Expected results

All focused tests and gates pass. The public record shows revocation ID `sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7`, entry hash `sha256:c86b5d08377fef7ae391e80344c8cfbbe8c164872e58aeddab71b3753a8c3cb0` and a 455-byte signing input with SHA-256 `3a9d4e47f9b8cee3cfb8943a1de2ab20274834cf73ddf90fdbf82af15fb5d85f` on every revision and direction. The shipping diff is empty, `crates/` gains files and changes none, the ledger has no anchor dependency and each mutation control fails before restoration and passes after it.

The reference document holds the definition map, the A31 and C8 entries with their medium severity, the four acceptance criteria and the limitations: stored records are not authenticated by loading (HF-903), placeholder pairs show encoding alone, this delivery compared `f49a673` by run for `human` and `local_key` alone, the prepared and candidate revisions share their shipping code, and the check-order proof measures the listed steps: where one step makes several checks, no detection is claimed of another step moved between them, apart from an actor-kind read between the two signer matches.

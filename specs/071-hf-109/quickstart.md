# HF-109 verification quickstart

## Setup

This is the implementation proof procedure. Use the repository toolchain pin, the locked workspace and local temporary data. Run the proposed focused tests after fresh approval and implementation. Retain the 25 pinned cases and their exact inputs, typed expectations, frames and hashes. The added review controls exercise separate guards. Record the revision, commands and observed results.

### Approved starting point

After fresh independent Analyze approval of all nine renewed artifacts, verify and apply the 20-file candidate from the repository root. This is the review 694 candidate. Its use supersedes the older 17-file patch instruction alone. A hash mismatch or failed applicability check stops reuse. Capture each command and status. Reassess the candidate against the approved 21-path manifest and repeat the full proof on the corrected delivery. [Review 694](../../.brokkr/state/tasks/handfest-roadmap/HF-109-review-589/review.json)

```bash
set -euo pipefail
test -z "$(git status --porcelain)"
proof_root=$(mktemp -d)
candidate=.brokkr/state/tasks/handfest-roadmap/HF-109-review-589/candidate.patch
printf '%s  %s\n' 1de80ffb0767e56b21d62793b7e0995c9a5f3671ae94ade8614517037bc3ae6f "$candidate" |
    sha256sum --check | tee "$proof_root/candidate.hash"
git rev-parse HEAD > "$proof_root/approval.head"
git apply --check "$candidate"
GIT_INDEX_FILE="$proof_root/candidate.index" git read-tree HEAD
GIT_INDEX_FILE="$proof_root/candidate.index" git apply --index "$candidate"
GIT_INDEX_FILE="$proof_root/candidate.index" git write-tree > "$proof_root/candidate.tree"
```

### Candidate test preservation baseline

Run this block immediately after the verified candidate is applied, before any source edit, extraction, formatting or mutation. Use the same pinned compiler for this baseline and the corrected checkout and packages. Freeze the complete listed and passing names with multiplicity for the private codec unit suite, the four core integration targets and the ledger compatibility target. Record the approved commit, candidate tree, patch hash, compiler and command output. The temporary Git index captures the exact candidate source for the assertion review and leaves the normal index alone. Keep the same `proof_root` path through package testing and store its records in disposable delivery evidence. [Package checks and assertion review](#package-independence)

```bash
set -euo pipefail
cat > "$proof_root/focused.sh" <<'HF109_FOCUSED'
export LC_ALL=C
channel=$(python3 -I -c 'import tomllib; print(tomllib.load(open("rust-toolchain.toml", "rb"))["toolchain"]["channel"])')
test "$channel" = 1.98.0
export RUSTUP_TOOLCHAIN="$channel"
verify_compiler() {
    rustc -Vv | tee "$proof_root/$1.compiler"
    grep -Fx "release: $channel" "$proof_root/$1.compiler"
    cargo -V
}
inventory() {
    local group=$1 name=$2
    shift 2
    local output="$proof_dir/$name"
    local original="$proof_root/candidate/$name.names"
    "$@" -- --list --format pretty > "$output.list" 2> "$output.list.stderr"
    sed -n 's/^\(.*\): test$/\1/p' "$output.list" | sort > "$output.names"
    test -s "$output.names"
    "$@" -- --format pretty --show-output --test-threads=1 > "$output.run" 2> "$output.run.stderr"
    sed -n 's/^test \(.*\) \.\.\. ok$/\1/p' "$output.run" | sort > "$output.passed"
    diff -u "$output.names" "$output.passed"
    if test "$group" != candidate; then
        if test "$name" = codec_units; then
            diff -u "$original" "$output.names"
        else
            comm -23 "$original" "$output.names" > "$output.missing-original"
            cat "$output.missing-original"
            test ! -s "$output.missing-original"
        fi
    fi
    if test "$group" = package || test "$group" = trial; then
        diff -u "$proof_root/checkout/$name.names" "$output.names"
    fi
    printf '%s %s ' "$group" "$name"
    wc -l < "$output.passed"
    cat "$output.passed"
}
core_targets=(receipt_v2_gate_tests receipt_v2_evidence_tests receipt_v2_codec_tests receipt_v2_refusal_tests)
check_core() {
    local target
    inventory "$1" codec_units cargo test --locked -p handfest-core --lib receipt::codec::
    for target in "${core_targets[@]}"; do
        inventory "$1" "$target" cargo test --locked -p handfest-core --test "$target"
    done
}
HF109_FOCUSED
source "$proof_root/focused.sh"
verify_compiler candidate
export CARGO_TARGET_DIR="$proof_root/candidate-target"
proof_dir="$proof_root/candidate"
mkdir "$proof_dir"
check_core candidate
inventory candidate receipt_version_compatibility_tests cargo test --locked -p handfest-ledger --test receipt_version_compatibility_tests
git show "$(cat "$proof_root/approval.head"):specs/071-hf-109/quickstart.md" |
    sed -n '/^HF109-PREPARE /p' > "$proof_root/expected.rows"
test "$(wc -l < "$proof_root/expected.rows")" -eq 25
test "$(awk '{print $2}' "$proof_root/expected.rows" | sort -u | wc -l)" -eq 25
sha256sum "$proof_dir"/* \
    "$proof_root"/{approval.head,candidate.hash,candidate.tree,candidate.compiler,expected.rows} \
    > "$proof_root/candidate.sha256"
```

### Focused and workspace checks

Use the following commands on the restored implementation. Run the separate pre-package controls, pointer-width proof, documentation check and coverage procedure below as well.

```bash
cargo check -p handfest-core --no-default-features --locked --target thumbv7em-none-eabihf
cargo test --locked -p handfest-core --lib receipt::codec::
cargo test --locked -p handfest-core --test receipt_v2_gate_tests --test receipt_v2_evidence_tests --test receipt_v2_codec_tests --test receipt_v2_refusal_tests
cargo test --locked -p handfest-ledger --test receipt_version_compatibility_tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
```

The frozen legacy fixture retains its provenance at `85632cb3385dc49ca00e29d2e60a67e60c049edf`. To reproduce the rows, use a temporary detached checkout of the current Prepare revision `48dfb6678eabf387cda271547df1fe25555b5dd8` and compare the capture with the frozen values. Run a disposable test driver there against `SqliteLedger::evaluate_and_record` and the existing audited reader with a fixed clock, constructed verified mandate/proof values and exact decimal facts. Produce a permit with a sum and its chained denial. Retain the separate legacy empty-chain pre-gate denial captured through `SqliteLedger::record_denial`. From the baseline database export the receipt columns in sequence order and the matching call and sum counter rows. Retain the exact TEXT contents and nullable fields, including `chain_ids_json`, escaped action, resource components and denial reason. Verify the source database's audit succeeds before freezing those values. Record the prepared revision, exact evaluation inputs and capture recipe with the fixture. Use package-local helper functions to construct legacy grants and revocations from the public fields at the prepare revision. Keep their AST, proof metadata and expected bytes stable if the fixtures later switch to supported constructors on the HF-107 joined revision. The committed proof is a text fixture of logical SQL rows. Use a disposable database and capture driver.

In the compatibility test, seed those frozen rows into a disposable current-schema database and read them through `SqliteLedger::list_receipts`. Pin the two expected hashes from the fixture. Load the frozen v1 permit and denial into the public cursor in order and confirm its tip equals the second pinned v1 hash. Pass that exact hash as the predecessor to the public v2 permit gate with the valid asymmetric fixture below. Require Permit and compare the actual returned receipt and its decoded predecessor to the second pinned hash. Use the core reference encoder to frame the expected body with the present predecessor flag, frozen second hash, ordered IDs, the two distinct charge groups and the independently reconstructed evidence digest. Freeze that frame as `mixed_asymmetric_permit`. In ledger take the expected frame and independently computed final tip from this named record. Compare the gate's complete encoding with these frozen bytes. Append the actual gate bytes unchanged to the in-memory cursor holding the prefix, require success, assert that exact tip and verify the same sequence against it. Repeat with an absent predecessor using a fresh cursor holding the same prefix. Require a genesis permit with the same charges and evidence, a distinct hash and rejection of its bytes by that cursor without state change. Keep the independent decoder vectors as separate controls. Query the stored prefix again for exact equality. Compare every original TEXT cell byte-for-byte, typed INTEGER and NULL cells, and both hashes.

For the v2 codec vector, use a permit with predecessor byte `10` repeated 32 times, ordered chain IDs `22` then `11` each repeated 32 times, actor `ed25519:fixture`, action `repo.read`, resource `repo` / `sample` and timestamp `1800000000`. Both groups have one call. Group `11` has the sole sum `USD resource.amount = 0.0000000000000000000000000001`. Its group precedes `22` in the charge set. The synthetic codec-only evidence digest is byte `33` repeated 32 times. The pinned independent vector has a 416-byte body, a 448-byte frame and SHA-256 `1b8438b30c21ad9b6240fd5246d76bacea48a01773fff35211acf741829f7caa`. Confirm this with the shared independent encoder and freeze the complete frame hex in the codec test. Use the independent evidence builder in tests to encode the expected reached entries and call SHA-256 without the product key or value encoder. For each new verification guard, temporarily remove or invert it in a disposable checkout, run its exact negative fixture and record the failing assertion; restore it and rerun. Record the revision, commands and results in delivery evidence. [Wire and evidence tables](contracts/README.md)

## Expected results

- The core gate fixtures decode the expected per-mandate calls and exact 28-place deltas, distinguish zero from no sum, assert closed denial codes and prove every denied charge set is empty.
- The evidence fixtures reproduce the same digest and complete encoded bytes for equivalent observed sets. Consulted value or identity changes are detected. Unused and skipped inputs have no effect. Evaluated absent input is distinct from a present input. Denials with evaluation have one digest and the pre-gate denial has none. Public bytes and refusal text omit the confidential markers in the fixtures.
- The codec fixtures match the complete golden frame and its hash. Mutated original-hash frames, malformed frames with fresh hashes, wrong predecessors, version regressions and mismatched trusted tips are refused. Each tested guard has a specific failure assertion.
- The compatibility test verifies both frozen unversioned receipts and their v2 successor. Every historical row and hash remains byte-exact and historical unavailable detail is distinct from a verified empty v2 charge set.
- Default workspace format, lint and tests pass, along with workspace tests using the optional `witness-ots` feature. The witness tests are compatibility checks for the unchanged path. Live signing, remote witnesses, provenance checks and SQLite v2 migration are outside this run.

## Independent evaluation checks

1. Reuse an attenuated two-hop chain for two separate failures. Use a shared USD sum key, parent bound 10 and child bound 5 with zero prior consumption. Remove the shared amount for MissingSumFact at the root. Restore it to 6 for SumQuotaExceeded at the child after the successful root check. Require no committed charges on either denial and reproduce the distinct observed sets, including the first-hop sum observations in the second. Set the value to 5 to permit and charge both mandates.
2. With the same valid chain, actor, time, facts, usage and tip, compare implicit empty, explicit empty and disjoint-only snapshots. Independently frame all reached absent role queries and compare the entire evidence digest and public bytes in each case on permit and on a predicate denial. Separately force a runtime actor refusal. The independent preimage then has no role observations for any of the snapshots. Omitting scope 12 for only the empty snapshot or adding observations before the runtime check must fail.
3. Build a table from the 28 numeric refusal entries, enumerating each reachable source branch and the exact code independently of the mapping implementation. Use the actual authorize_v2 family for each reachable gate case, including separate malformed action, resource kind and resource ID, invalid root, proof and attenuation refusals, both revocation targets, actor and clock checks, request outside the permitted selectors and every predicate and quota category. For every row compare the historical first refusal, exact decoded numeric code, empty charge set, expected evidence state and independently reconstructed digest and receipt hash. Use the pre-gate builder only for its own row with no evidence. For any unreachable defensive site document its precise constructor or validation invariant and exercise the nearest reachable boundary. Mutating a mapping, including exchanging 12 and 13, must fail its matching row. Do not manufacture invalid internal values to claim gate reachability.

## Codec and history comparisons

T006 owns the synthetic v2 reader trials only. T017 owns every cursor or history trial involving a v1 fixture, including all mixed cases in the following sections. T014 uses the synthetic code rows from T006.

1. Reproduce the first codec vector above. For a second vector insert `EUR resource.total = 2.0` into the same group as USD, keeping everything else constant. EUR sorts before USD even though resource.total sorts after resource.amount. Independently encode the 460-byte body and freeze the full 492-byte frame with SHA-256 `0e4c4175c89121db42aac906bca52d733d406cbf369a55a1198e8dce27d413e4`. Check identical canonical output from both insertion orders and exact decoded values. Rehash a frame containing the opposite sum order and require the typed noncanonical order refusal. Substituting field-first sorting in either direction must fail.
2. Remove the predecessor from the two-sum vector, encoding the absent tag. This standalone 460-byte genesis frame has tip `a9ab0b08c00737638d6bf2b39d12784df317c6f382f972d2e760f17eb6128a59`. Use that digest in place of the predecessor in the first one-sum vector. The resulting 448-byte successor has tip `8730918ccbd731ce5c47b49b4f4c836554f574268e04b2bca8cbff892a314930`. Pin these constants independently of the reader. For an empty cursor require success with no expected tip and tip mismatch with the genesis hash. Reject the successor as a first record, recheck emptiness, then accept genesis. On that cursor check success with the first tip and tip mismatch with both an absent and a wrong tip. Reject a rehashed successor with an incorrect link, recheck the first tip, accept the correct successor and require the second exact tip. Require tip mismatch on the old tip or an absent tip. Repeat these checks across the frozen v1 prefix and two independently linked v2 successors with their own pinned hashes. Use the core encoder to freeze these successor frames and the incorrect-link controls for consumption by ledger. Build a valid v1 denial linked to the first v2 tip using the historical hash function and confirm its hash independently. Submit this exact v1 record twice on that same cursor. Require VersionRegression both times and the first v2 tip after each rejection. Then accept the correctly linked second v2 on the same cursor and compare its independent tip. Resetting just the stored version on the first failure must break the second refusal. A missing-tip wildcard, state advancement on failure or refusal of every second v2 must fail.
3. Independently frame and hash denials for every possible code byte, holding the body valid otherwise. Supply no charges and use an absent digest for 1 and a present synthetic aggregate digest for all other bytes. For each of 1 through 28 require the exact decoded name from the contract and identical re-encoding, including 2 and 22 with their immediate assigned neighbors. Require invalid refusal code for 0 and 29 through 255. Mutate the decoder to reject either defensive code, swap two assigned codes or accept a boundary hole. Each change must fail its matching row. This is separate from testing which refusals are reachable through the gate.

## Historical views and signed decimal values

- On the prepared revision retain the complete audited DecisionReceipt projections alongside the raw SQLite fixture. For both rows compare every returned v1 view with its own frozen projection before checking the next link. Check the version, ordered IDs, actor scheme and value, exact action and rendered resource, timestamp, verdict including complete historical denial reason, optional predecessor and receipt hash. Verify that sums and evidence are unavailable on each. Compare the current audited SQLite projections and the mixed reader independently to these constants. Also retain the raw-row preservation comparison. After verification, substituting a field on the returned view alone, including just its reason, predecessor or hash, must fail independently of database comparisons.
- Frame the original one-sum vector with absent predecessor and the USD amount `-1.0`. Its 390-byte frame has a newly computed SHA-256 `f2540a9632a7bab29221d0a9b44789948cded08979960a7f952436c16666e514`. This canonical decimal violates only the nonnegative charge rule. Require the precise invalid charge decimal error and no cursor advancement. Also substitute the 19 ASCII bytes `private decimal 109`. Rebuild the length and hash independently. Expect 405 bytes and trailer `044ec8eed13c3f6d01c205c078941ba6c0e04b2580f91cfbd798ccb588d186cc`. Prove `Decimal::parse` returns `AstError::InvalidDecimal` containing that exact marker because the point is missing. Require `ReceiptError::InvalidChargeDecimal` from both public decode and cursor append with the exact Display `invalid charge decimal`. Inspect Debug and Display and call `core::error::Error::source` on each returned error. Neither may retain the inner error or the marker. Require no source. If a separate cursor wrapper is used, check every layer through termination for the same redaction. Verify unchanged tip and version and a valid append on the same cursor. Require the same error for otherwise identical freshly hashed noncanonical `1.00` and `-0.0` spellings. Accept the independently hashed `0.0` and `1.0` variants on new cursors and compare the exact decoded charges. Omitting only the decoder sign guard, rejecting zero or permitting alternative spellings must each fail its own assertion.
- As a minimal observation control use an empty chain with the single-sum codec vector's request and timestamp but no predecessor, no chain IDs and no charge groups. The empty-chain denial observes only the absent chain at scope zero. Append hex `00000000000000010000` to the private domain including its NUL. Require digest `8cf1d3916975310809a80812d8726750d2c24b18660bb6708cf7163611b54aad` and a 185-byte frame with hash `81550ddda311f0ec71612b2680c14dcb8c5121bd8cb79e4e9dc980bd82736888`. Using the pre-gate builder instead gives a 153-byte frame with hash `51961cc9efcc96c0e4b66ec20adf89d970abde17beed8d7e1e13b44ea9eb959e` and no digest. Compare full bytes in both cases.

## Unequal-length keys

Keep the original one-sum vector's fields with absent predecessor and replace its USD row with three rows in group 11. The precise raw-byte tuple order is `(ALPHA, resource.amount, 3.0)`, `(ALPHA, resource.z, 4.0)`, `(USD, resource.a, 5.0)`. In both comparisons the lexically earlier key component is longer. Compare the entire independently framed 473-byte record with hash `9a3110a78293e2af787aa573f53815469c6ff94340ea998251bf6cca7b02942e` for all six insertion orders and require those exact decoded tuples. Independently frame all five other wire permutations and recompute each trailer. Require noncanonical charge order in every case. Separately sort by framed unit or framed field instead of the corresponding raw component in the encoder and in the decoder. Require each mutation to fail.

## Codec test boundaries

Use the [pre-edit candidate baseline](#candidate-test-preservation-baseline) for the private codec unit inventory and the frozen tree for the source of the original inline module. Move its entire body into `crates/handfest-core/src/receipt/codec_tests.rs`. Declare it from the codec using `#[cfg(test)]`, `#[path = "codec_tests.rs"]` and `mod tests;`. The module remains `receipt::codec::tests` and keeps the existing private oracle and access. Compare the dedented original body against the extracted body before formatting. Preserve every test and assertion.

After formatting, record both physical line counts and verify the private test inventory and successful execution in the checkout and extracted core package. Require the exact full names and multiplicities from the candidate inventory in each list and passing run. Confirm the packaged source matches the checkout. [Package procedure](#package-independence) · [Coverage procedure](#affected-production-coverage)

```bash
codec=crates/handfest-core/src/receipt/codec.rs
codec_tests=crates/handfest-core/src/receipt/codec_tests.rs
wc -l "$codec" "$codec_tests"
test "$(wc -l < "$codec")" -le 800
test "$(wc -l < "$codec_tests")" -le 2000
cargo test --locked -p handfest-core --lib receipt::codec::
```

Use the same private accumulator, canonical ordering, seal and encoder operations used by authorization. Construct the synthetic vectors at this internal seam from their actual fields, including artificial IDs and evidence commitment. Supply unsorted raw rows directly to the production accumulator. Never presort with the independent fixture builder. Exercise both group insertion orders, both orders of the two-sum vector and all six insertion orders of the unequal-length vector, and compare the resulting body, digest and full frame against the independently pinned bytes. Exercise equivalent decimal scales at the same seam. Do not expose a public receipt constructor for these tests.

Keep independent wire framing and public verify, decode, inspect and re-encode comparisons in the codec integration tests. Only canonical frames can reach the public encoder through the decoder. Independently rehash every wrong order for the public refusals. Use the gate only for real mandate IDs and evaluated inputs.

Using the genesis actor, action, resource and time, frame a permit with no predecessor, zero chain count, zero groups, a present synthetic digest and a fresh correct trailer. Require EmptyPermitChain with an unchanged empty cursor. On that same cursor require success and the independently computed tip for the corresponding one-hop and one-group permit with call increment one. Retain the legitimate empty-chain denial. Removing just the nonempty permit check must fail this comparison while group equality and trailer verification still pass.

## Pre-gate builder rustdoc

Use fully qualified intra-doc targets `crate::receipt::RefusalCode::PreGate` and `crate::receipt::EvidenceState::NotEvaluated` in the public builder. Build core rustdoc in a fresh temporary target directory with broken links denied. Record the command and inspect the builder page for both links and the destination pages for both variant anchors.

```bash
set -euo pipefail
hf109_doc_target=$(mktemp -d)
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
    cargo doc --locked --no-deps -p handfest-core --target-dir "$hf109_doc_target"
hf109_doc="$hf109_doc_target/doc/handfest_core"
builder_doc="$hf109_doc/gate/fn.build_denial_receipt_v2.html"
rg -o 'href="[^"]*enum\.RefusalCode\.html#variant\.PreGate"' "$builder_doc"
rg -o 'href="[^"]*enum\.EvidenceState\.html#variant\.NotEvaluated"' "$builder_doc"
rg -o 'id="variant\.PreGate"' "$hf109_doc/receipt/enum.RefusalCode.html"
rg -o 'id="variant\.NotEvaluated"' "$hf109_doc/receipt/enum.EvidenceState.html"
```

## Repeated sum limits

Use one mandate with two distinct bounds 5.0 and 10.0 for the same USD resource.amount key. Confirm both clauses survive canonicalization, in both source orders. At zero prior and 6.0 input require the historical refusal and v2 SumQuotaExceeded, empty charges and only the reached observations. At 5.0 require a permit, one call, exactly one USD delta of 5.0 and both reached quota ordinals in the independent evidence preimage. Check v1 and v2 outcomes in both orders. Remove just the tighter limit and require a permit with 6.0 charged once. Checking only the looser limit, stopping after the first passing limit or duplicating the charge must each break its own assertion.

## Cursor version and timestamp boundaries

- Immediately after the first frozen v1 append, try an otherwise valid v2 successor with an independently recomputed trailer and a predecessor unequal to the v1 hash. Require PredecessorMismatch, recheck the first v1 tip, then accept the second historical v1 row on the same cursor. Recheck that second tip before the normal v2 extension. Recording the attempted version on a failed append must break the next historical append. Also attempt a wrong-link v2 first on an empty cursor and continue with the valid v1 genesis.
- For both signed seconds −62167219201 and 253402300800 independently frame and rehash a one-hop PreGate denial with no charges or evidence. Require the precise InvalidReceiptField timestamp error and the original cursor state. At the identical time on the same cursor accept a freshly hashed evaluated InvalidTime denial with a present digest and check its exact signed timestamp, code, empty charges, evidence and pinned tip. Test the same out-of-range values on a well-shaped permit, requiring the timestamp error and unchanged cursor. Check successful PreGate and permit decoding exactly at −62167219200 and 253402300799. Use independent frame inputs, separate from the public builder tests. At both out-of-range instants also use a real valid chain through the gate and verify the resulting InvalidTime frame. Checking all denials alike or removing any one timestamp check must fail.

## Independent reader boundaries

- Repeat the 185-byte evaluated empty-chain example with just the public timestamp changed. At seconds -62167219201 and 253402300800 the new hashes are respectively `2961842f2b6dd401ee938f457fa37cf5544c83158142c9cd2db82cbe519e58a7` and `f966da8707eee96ff0ad6eebf07c139198405695f06d229cf30dae312e60fda0`. Compare both independent frames with actual v2 gate output on an empty chain. Decode and append each to a fresh cursor. Check exact EmptyChain code 3, signed time, no charges, unchanged absent-chain digest, full bytes and trusted tip. Repeat at signed i64 minimum and maximum. The first refusal precedes the clock check. Restricting out-of-range denials to InvalidTime or adding an unreached clock observation must fail.
- On a fresh cursor accept the first frozen v1 row, repeat that same valid genesis on the occupied cursor and require PredecessorMismatch. Confirm its first tip, accept the proper v1 successor, and check its second tip. Submit a valid predecessor-free v2 genesis to that v1 prefix and require the same mismatch, unchanged tip and subsequent success for its correctly linked v2 successor. Separately accept the pinned v2 genesis on an empty cursor, resubmit it unchanged on that cursor and require PredecessorMismatch. Confirm the original tip and accept the proper v2 successor. Never rebuild a cursor between the rejected record, state comparison and recovery. A missing-link wildcard in either adapter must fail.
- Start from a well-formed one-hop permit with one group and one sum. Independently vary one field and rehash every frame. For action use `repo.*` and an empty segment, for kind use `bad.kind`, for resource ID use an embedded U+0001 and then U+0085, for actor scheme use `9key` and for actor value use an empty string and a comma. Require the exact InvalidReceiptField discriminator in each case. Use `bad.unit` and `resource..amount` for independent InvalidChargeKey unit and field refusals. Compare with successful single-change repairs using `repo.read`, `repo`, a control-free UTF-8 ID, `ed25519`, `fixture`, `USD` and `resource.amount`. Require the initial empty tip after each refusal and the independently calculated tip after each repair. For both denial classes reject invalid actor grammar, yet accept each rejected action or resource string as exact UTF-8 on the corresponding evaluated denial (codes 11, 12 and 13) and on a pre-gate refusal with the correct evidence state. Keep valid control-free Unicode, quotes and backslashes byte-exact. Removing a single grammar check or unnecessarily validating rejected request text must fail.
- Check every positive and negative domain condition on a fresh correctly hashed body independently from stale-trailer cases. For groups distinguish duplicate IDs from unsorted unique groups, missing from extra IDs and the same count with a substituted ID. For sums include identical and conflicting amounts at a repeated key. Check both zero and two calls, empty versus nonempty deny charges, and each required or forbidden digest separately. Use the exact corresponding typed reason, unchanged state on refusal and successful corrected continuation in each row.

## Wrong links and same-size groups

1. Bypass the ledger reader for the negative inputs. Give the first frozen v1 projection a nonempty predecessor and rehash under the original v1 rules. Independently confirm the hash before submitting it directly to the empty mixed cursor. Require PredecessorMismatch, retain the absent tip, then accept the genuine first row. Give the second projection an incorrect present predecessor and a fresh independently checked v1 hash. Submit it on this occupied cursor. Require PredecessorMismatch and the unchanged first tip. Accept the genuine second row and verify the original second tip. Skipping either v1 link check must fail even though SQLite would reject these same bad inputs independently.
2. In the successful one-hop, one-group v2 frame leave the chain ID untouched. Replace only the group's mandate ID by another valid 32-byte value and rehash. Require PermitChargeSetMismatch with the cursor still empty. Restore just that ID and the correct hash, accept the permit on that cursor and match its independent tip. Also use a two-group case with one distinct substituted ID that preserves the raw order. Checking only counts or only the first matching ID must fail.

## Repeated chain IDs and isolated absence

1. In the two-sum v2 genesis vector repeat the first ordered ID as the third hop, so the exact chain is 22, 11, 22 with each byte repeated 32 times. Keep precisely the original two groups in sorted order 11 then 22. In this codec-only input require the 492-byte frame with SHA-256 `6af9b5e18d615227a0442470e5b615946c25dbc80177e32bec854500d3ec8d87`. Check the original three ordered IDs, both exact sums, exactly one call per group and unchanged aggregate evidence. Move the repetition to the second hop, keeping groups fixed. The resulting 22, 22, 11 frame has the same length and SHA-256 `33c7b31403c20afa27d92af0217ee21096630f4757473ba577cc15199d6f3e97`. Require precise private construction and public decode, append and re-encode comparisons on each vector. Add a duplicate group in sorted position and rehash. Require DuplicateChargeKey without advancing the cursor. Counting groups per hop, deduplicating the ordered chain or accepting duplicate groups must fail independently. This tests the format. No signed-chain reachability claim follows.
2. With a fixed real call-only mandate, a positive call bound and no sum row, compare a completely absent mandate row to a snapshot made with set_calls(id, 0). Require identical permits and charges. In the independent expected maps, exactly the scope 18 prior differs, from absent tag 0 to unsigned tag 6 and eight zero bytes.
3. Separately use one real mandate with a positive call limit and an affordable USD sum. Set the same call count explicitly on both existing rows. Leave the sum slot absent on one and use set_sum for an explicit zero on the other. Only scope 20 changes, from absent tag 0 to decimal tag 4 and length-framed `0.0`. Scope 18 remains present with identical bytes. Require identical permit and charges. In each comparison freeze both complete independent preimages, compare the exact differing key set and both expected digests and receipts, and require unequal commitments. Defaulting either absence to zero before observing it must fail the corresponding trial.

Run the named scope 20 fixture in checkout and exercise it again in the packaged core suite.

```bash
cargo test --locked -p handfest-core --test receipt_v2_evidence_tests -- \
    --exact t015_isolated_scope_20_sum_absence_vs_explicit_zero
```

Use the candidate fixture's call limit 5, prior calls 2, USD `resource.amount` sum limit `10.0` and amount `2.0`. Keep the request, evaluated chain, time and both existing rows identical except for the stored USD sum slot. The independent encoder produces both complete preimages from the fixed inputs. Compare the full ordered observation sequences and prove equal scope 18 bytes, equal scope 19 bytes and an unchanged scope 20 key. The only value-byte substitution is `00` versus `04 0000000000000003 302e30`. Compare both independently computed digests with the actual receipt states. Construct both complete expected permit frames from their respective commitments and the same expected group, one call and `USD resource.amount = 2.0`. Compare actual encoded bytes and trailers in each case, decode both and assert the exact permit verdict and equal charges. Keep the paired cases and independent comparisons in the existing named test. Check that the public reference describes both encodings and the distinction between absent prior, explicit zero and skipped lookup. [Scope and tags](contracts/README.md#private-evidence-preimage)

## Historical pre-gate denial

Keep the original two-row history. In a separate fresh SQLite database at the prepare revision use SqliteLedger::record_denial with an empty vector of IDs, the fixed test request, in-range time and a synthetic reason as on the [pre-gate path](../../crates/handfest-pep/src/engine.rs#L256). Audit and freeze the original logical row, projection, absent predecessor, original hash and empty counters alongside the existing fixture. In a separate mixed history accept this frozen v1 genesis, check its empty ID list, denial text, every other field, historical unavailable detail and pinned tip. Verify a correctly linked independently framed v2 successor against its own pinned tip and preserve the original row byte-for-byte. Separately change only the v1 verdict to permit and recompute its historical hash. Require the exact empty-permit refusal and unchanged cursor. Applying the permit-only restriction to all v1 receipts must fail the genuine denial trial.

## Asymmetric charges and type tags

Use an otherwise valid real two-hop permit. Rebuild the parent with only a USD sum limit of 10.0 over `resource.amount`. Update the child's parent ID after that change and give the child a USD limit of 5.0 on the same field and an EUR limit of 3.0 over `resource.fee`. Use valid proofs and a satisfying request, clock and predicate facts, no revocations, zero prior usage, amount 2.0 and fee 1.5. Call the public v2 gate. Decode its actual bytes and compare the complete charge set in canonical order by raw ID to independently constructed expectations. The parent charges one call and exactly USD 2.0 on amount. The child charges one call, EUR 1.5 on fee and USD 2.0 on amount. Require exactly two groups, both keyed by their actual mandate IDs. In particular there is no fee row on the parent. Copying, swapping or pooling the groups must fail the assertions.

In two more evaluations supply `Int(0)` and `Timestamp(0)` respectively as the amount, with identical inputs otherwise, including predecessor. Both must fail at the parent's first and only sum with `InvalidSumFactType` and no charges. Construct each entire expected observation set independently through the first failure. Include the wrong-type lookup and omit the unread prior sum and any later quota evaluation. Independently encode each complete evidence preimage. Exactly one byte changes. The 68-byte observation for scope 19 contains an eight-byte length of 51, the scope byte, zero hop and quota ordinals, framed USD and resource.amount, then value tag 2 or 3 at zero-based offset 59 within this observation and eight zero payload bytes. Compare each receipt's single digest to SHA-256 of its own complete preimage and require different digests. The field type, absent prior and later unconsulted data must stay distinguishable. Keep item framing private to the test.

## Pre-gate denial with an existing predecessor

Start a fresh public cursor and append the independently framed 460-byte two-sum genesis permit. Require the exact trusted tip `a9ab0b08c00737638d6bf2b39d12784df317c6f382f972d2e760f17eb6128a59`. Call `build_denial_receipt_v2` directly with that predecessor, ordered IDs `22` then `11` (each byte repeated 32 times), actor `ed25519:fixture`, action `repo.read`, resource `repo` / `sample` and timestamp `1800000000`. Use the actual returned receipt throughout.

Independently assemble the domain with NUL, present tag and exact tip, two IDs in input order with count, the five framed strings, signed timestamp, `01 01` for denial and PreGate, eight zero bytes for the empty charge count and `00` for absent evidence. Hash that 217-byte body independently. Compare the entire returned encoding, including the 32-byte trailer, with the 249-byte expected frame. Require `cb5f9d27f5dbc6599e4834fcd7802d97a56caba1dea668099fc526c4f8d47ce9` as the computed digest. Append those exact producer bytes to the cursor. Require successful verification against that new tip and inspect the typed refusal, predecessor, ordered IDs, empty groups and absent evaluation digest on both views.

Repeat from fresh copies of the same prefix. Reverse only the ID order to require a valid 249-byte successor with tip `ca299dca5719ce34659413ac51dde8b294183afa13ccf37085d059026ab361c5`. Independently omit only the predecessor in the builder call. Require a valid 217-byte standalone frame with tip `8da47cc27264d8f0c1a8ff5a346ba75406c04342077a1eb9cecc8e933d0ed524`, refusal on that existing prefix and no cursor movement. Separately dropping IDs, sorting IDs or resetting the link inside the public producer must fail these comparisons. Retain the empty genesis builder trial.

## Distinct priors on the same sum key

Use the valid two-hop request and verified pair with one sum per hop for `USD` and `resource.amount`. Set root and child limits to `10.0` and `5.0`. Update the parent ID, handoff and proofs consistently. Keep all other checks passing. Use `2.0` as the consulted decimal amount and supply separate prior totals of `4.0` for the root ID and `3.0` for the child ID. Require the public gate to permit at the exact child boundary. Compare the complete decoded charges to one call and a delta of `2.0` under each distinct ID. Independently enumerate the full reached set including both scope 19 observations and both scope 20 priors. Encode each prior as a present decimal with its own hop, canonical quota ordinal, unit and field. Decode the actual receipt and compare its sole digest to the independent hash of this complete preimage.

Change only the child's prior to `5.0`. The root still passes with 4.0 plus 2.0 against 10.0. The child reaches 7.0 against 5.0. Require these distinct scope 20 priors in the independently framed denial preimage. Require `SumQuotaExceeded` (28) at the child's check, empty charges, no exposed fact values and exactly one evaluation digest. Independently compute the entire reached-set hash with the changed prior and require it to match the denial and differ from the permit. Check the full receipt bytes, trailer and historical v1 verdict and reason in each case. Restore the original snapshot to recover identical permit bytes. Reading the root usage at both hops must fail the permit. In two disposable mutations substitute the root prior for the child's observation only, once on permit and separately only on denial, preserving arithmetic and verdicts. Require failure of the independent digest comparison in both trials. Restore each one separately.

## Pre-gate denial following a v1 prefix

In the compatibility test start a separate cursor at the two frozen v1 records. Use the verified second v1 tip as the predecessor in the [public denial trial](#pre-gate-denial-with-an-existing-predecessor) with both ordered IDs. Use the frozen second hash in the core reference input to frame and hash the expected bytes. In ledger compare all 249 actual bytes with that named golden record. Verify the actual producer output by appending it unchanged. Pin the new tip to the independently computed hash and verify the full mixed sequence. Assert PreGate, predecessor, ID order, no charges and absent digest. Never reuse the hash from the v2-only example here. Repeat with the predecessor reset to absent and require refusal with no cursor movement. Recheck that the stored prefix is unchanged.

## Linked evaluated denial

Use the [distinct priors](#distinct-priors-on-the-same-sum-key) with root 4.0 and child 5.0 and the same 2.0 charge. Run both `authorize_v2` and `authorize_v2_with_revocations` with equivalent empty snapshots. In the core trial start from the verified two-sum genesis. In the ledger compatibility trial start separately from the two verified frozen v1 rows. For each trial pass the real cursor tip to the producer. Independently frame the entire expected body using the corresponding fixed predecessor, original ordered IDs, request and time, denial tag 1, code 28, zero groups and one present digest of every reached observation. Use the independent preimage including both distinct priors. Compare both returned encodings and their SHA-256 trailers with those expected bytes and hash. In ledger read those expected bytes from the corresponding named golden records. Decode to the expected predecessor, precise refusal, empty charges and digest. Append each producer's original bytes unchanged to a fresh copy of the corresponding prefix. Check the exact independently computed new tip and the full sequence against that tip.

Repeat each production with no predecessor and separately with an incorrect present predecessor. Require unchanged evidence, verdict and charges and distinct independently computed frames and hashes. Each wrong link must yield PredecessorMismatch at the cursor with no change to the original tip. Follow with the correct linked denial on that cursor and verify success. Recheck every stored v1 field and counter unchanged. Dropping the predecessor only for evaluated denials must fail the positive comparison even if linked permits and pre-gate denials still pass.

## Exact rejected request text

Repeat the [linked public pre-gate call](#pre-gate-denial-with-an-existing-predecessor) with its same two ordered IDs, actor, time, resource and v2 predecessor. Change only the action by appending one LF byte to `repo.read`. Independently append the two literal bytes backslash and lowercase n instead. From separate copies of the original prefix, require these two producer frames.

| Suffix in hex | Action length | Total bytes | SHA-256 trailer |
| --- | --- | --- | --- |
| 0a | 10 | 250 | `8e804b68b1c16f12e9dd86703489cf8bd73f543f8e83efac2010988f6ae97d29` |
| 5c 6e | 11 | 251 | `7a71960c9d08822895079a93c6ab82eb0767df8d97de1e64b390282d39fab0bd` |

For each call independently frame the exact input bytes and byte lengths, compare the full body and trailer, append the original output and check the new tip. Require the exact distinct decoded actions on the returned and verified views with PreGate, no charges and no evidence digest. Restore the original action and repeat each suffix independently on the resource kind and then on the resource ID. Require the same byte-exact checks with fresh expected hashes. All six frames and the original differ. Applying legacy escaping to any one field inside this builder must fail the corresponding comparison.

## Actor scheme control

Start again from the standalone two-sum genesis permit in [codec and history comparisons](#codec-and-history-comparisons). Replace the scheme `ed25519` with `other`, retaining the value `fixture` and every other field. Confirm `KeyId::new("other", "fixture")` succeeds. Reframe the scheme using its five-byte length and calculate a fresh trailer independently. Require a 458-byte complete frame with tip `d371a76a1927ce097bccf12d8afbf3c322474cc2063fe380e427a49ed96a130c`. Verify on an empty cursor. Require the exact decoded key, byte-identical re-encoding and the new tip. A restriction to the original scheme must fail the successful decode.

## Three sum priors in one mandate

Reproduce the inputs from `fixture_chain_req_facts` in [the prepared gate tests](../../crates/handfest-core/tests/gate_tests.rs) in the scoped v2 test file, using public builders at Unix time 1795543290. Take its leaf as a standalone root with the same actor, signing proof fields and concrete request. Clear the parent and predicates. Use exactly three sum limits of `10.0` each and derive the fresh canonical ID `sha256:e7712d98fd035776eeca2553deb9018a2b7ed515ab6e974c6cba7e8947b43933`. Supply empty revocations, absent predecessor and no unrelated limits. Run the implicit and explicit snapshot APIs with identical initial state. Compare historical v1 and v2 outcomes.

| Canonical ordinal | Unit | Field | Present prior | Fact delta | Total when only this prior becomes 9.0 |
| --- | --- | --- | --- | --- | --- |
| 0 | EUR | resource.amount | 8.0 | 2.0 | 11.0 EUR |
| 1 | USD | resource.amount | 7.0 | 2.0 | 11.0 USD |
| 2 | USD | resource.fee | 5.0 | 1.5 | 10.5 USD |

The initial permit has one call and exactly the three listed deltas for that ID, with each delta in its own tuple. Independently raise each prior alone, starting from the permit each time. At each crossing require the precise v1 hop-zero reason with ID, field, total, unit and bound. Require `SumQuotaExceeded` (28) and zero decoded charge groups in v2. Restore the original snapshot to recover identical permit bytes and hashes. Verify no mutation of the supplied snapshots.

Build the observation preimage independently from the fixture, including all runtime, request and absent revocation queries. For hop zero include both scope 19 and 20 for each reached ordinal, with the exact unit, field and typed decimal from the table or its isolated change. Include ordinals 0 through the failure inclusive and omit all later observations. Reach all three on permit. Sort complete encoded keys before framing. Compare the independently computed single digest, entire public frame and trailer on every case. The receipt contains no item list. Substituting the other currency’s amount prior or the other USD field’s prior in either the lookup or just the observed value must break a corresponding crossing or digest assertion. Apply each substitution separately and restore the correct behavior.

## Request fields from evaluation

Use the single prepared root from `fixture_chain_req_facts` in [the gate tests](../../crates/handfest-core/tests/gate_tests.rs), with no predicates or limits and the root’s TO key as actor. Keep its `feedback-loop-ai/*` selector. Use `git.pr.merge`, `repo` and the literal ID `feedback-loop-ai/a"b\c` (one double quote and one backslash). With the fixed fixture clock, empty facts, usage and revocations, run each public v2 evaluation API. Require Permit and exactly one call with no sums under the fresh root ID. Next append a single LF independently to the action, the resource kind and the resource ID. Require respectively `InvalidAction` (11), `InvalidResourceKind` (12) and `InvalidResourceId` (13), zero charges and one present digest for each evaluated denial.

For all four inputs compare the raw UTF-8 bytes of each request field on both the returned and cursor-verified views, independently framing the original lengths and bytes, all reached observations through the first failing check, the single aggregate commitment, complete body, trailer and new tip. Start each trial on a fresh cursor. Preserve the historical escaped representation separately in v1. Substituting escaped strings on only the evaluated permit or on only one denial must break the corresponding trial. Keep the existing pre-gate comparisons.

For FR-004 start from the permitting control above. Run three further independent rejected requests. Replace just the action with `hf109action.private` plus LF, only the resource kind with `hf109kind` plus LF, or only the resource ID with `feedback-loop-ai/hf109id` plus LF. Keep the other fields valid. For each, compare both evaluation paths (empty revocations) against the exact first code above and one evaluated digest. Independently send the same marked request through `build_denial_receipt_v2` at that clock and require `PreGate`, zero groups and no evaluation. Compare each original length and UTF-8 byte string at its expected offset in the independently encoded frame and on every typed accessor. Compare the complete body and trailer. Require the marker stem (`hf109action`, `hf109kind` or `hf109id`) to be present in the field bytes while absent from ordinary and alternate Debug of each returned receipt, decoded receipt, cursor's `VerifiedReceipt` and its `as_v2` view. Checking just the LF would miss escaped disclosure. Keep all raw fixture strings out of diagnostics on failure.

## Current v1 emission

In addition to seeding the frozen database, use another empty disposable current database with no captured receipt or counter rows inserted. Replay the exact T001 input sequence through the current `SqliteLedger::evaluate_and_record`. Require the original mixed-quota permit followed by its linked denial. After each decision compare the returned projection and the complete ordered audited output, every receipt field, exact TEXT bytes, integer and null values, predecessor, independently checked original hash and both call and sum counter tables with the corresponding prepare capture. Preserve both checkpoints at capture time. Give the separate pre-gate sequence its own fresh database and replay through the original denial API. Changing only a field emitted on the mixed-quota permit must break this comparison even when the seeded historical read still passes.

## Per-hop call counts and proof kinds

Reuse the [prepared two-hop fixture](../../crates/handfest-core/tests/gate_tests.rs) with the five-call Human-issued root, one-call child, satisfying facts, original proof windows and signer keys. Keep the existing clock, request, empty revocation state and absent predecessor. Exercise both public authorization routes with matching legacy controls. Construct the complete reached observations and v2 frames independently, using only the contract and fixture inputs. Check exact verdict and first reason, immutable snapshots, one digest, charge groups, full returned bytes, hash and cursor tip for every row.

- Set both call counts explicitly. With (4, 0), require a permit, one call per mandate and no sums. With (4, 1), require the hop 1 call exhaustion reason including `(1/1)`, code 21 and zero charges, including no staged root charge. Restore (4, 0) and recover the same permit and bytes. For each comparison include scope 18 keys with hop 0 and hop 1 respectively and quota ordinal 0 on each. Encode each present value with tag 6 and the corresponding eight-byte unsigned count, including zero. The two maps must distinguish the two histories. Replacing the child observation with the root count must fail both digest checks even if accounting and verdicts are unchanged.
- Hold (4, 0) fixed. Change only the root proof actor kind. Use Human as the valid permit and require scope 4 at hop 0 to contain tag 9 and payload `00`. Run Org, Agent and Service separately, requiring payloads `01`, `02` and `03` respectively. Each must give the legacy hop 0 actor-kind mismatch naming that kind and Human, code 6 InvalidProof and zero charges. In each denial include only reached observations up through the mismatch. Check all three digests against independently framed maps and require pairwise differences. A swap of Org and Service must fail the exact digest assertions. Restore Human and recover the full original permit. The fixture's unchanged child on permit also exercises Agent at hop 1.

## Inclusive producer timestamps

For each endpoint start from a fresh genesis cursor and the exact two-ID arguments and predecessor in [the linked denial comparison](#pre-gate-denial-with-an-existing-predecessor). Vary only the timestamp supplied directly to `build_denial_receipt_v2`. Require success and compare all 249 actual bytes to independent framing, including timestamp and trailer. Require `1b911e661fd283e4cf2987c448febd2d1849cedc52e1e26a02767c855536dd45` at −62167219200 and `deb743ee41d3c526c7a0c325bd3c559fa6d70447debedd54881064da0cd399a9` at 253402300799. Append the actual bytes and check the exact new tip, timestamp, PreGate code 1, empty charges and absent digest. Separately supply −62167219201 and 253402300800 to the builder and require exactly `Err(ReceiptError::InvalidReceiptField(ReceiptField::Timestamp))` and `invalid receipt timestamp`. Confirm the original tip and version and append the corresponding valid boundary frame on that same cursor. Making either inclusive producer bound exclusive must fail its positive case. Retain the independent decoder-only checks.

## Repeated call limits and exact scalar coverage

Extend the preceding Int and Timestamp wrong-type pair at the same first consulted parent sum, holding every other input including predecessor fixed. Run false and true separately. Require the exact legacy type failure, v2 `InvalidSumFactType` code 24 and no charges. Include the full scope 19 key, its eight-byte length 51, value tag 5 and a single byte 00 or 01. Require the 61-byte observation, identical prefix and suffix with exactly one payload byte changed, independently hash each complete preimage and compare the two different receipt commitments. Exclude the prior sum and all later lookups. Each frame carries one digest for all evaluated evidence.

For five additional genesis vectors use the leaf from [the prepared core fixture](../../crates/handfest-core/tests/gate_tests.rs) as a single mandate. Remove its parent and all predicates, replace all limits as stated below and rebuild canonically. Keep its signer, Agent kind, test-anchor, proof window, request and 2026-11-24T18:01:30Z clock. No revocations. Start each evaluation with a fresh snapshot and cursor and no predecessor. Independently construct the entire expected evidence set in key order and the full expected frame from the contract. Compare the historical verdict, actual public v2 gate bytes, decoded values, evidence, trailer and verified cursor tip. Use the independent encoder for the expected values.

- In each input order supply Calls(1) and Calls(5), require canonical order 1 then 5 and ID `28cf6c673685425c79ef90f6e41ea94a7898e52d0529e1d948389db24e6d18c4`. At explicit prior zero require Permit, one call charged once, zero sums and both scope 18 observations at (hop 0, ordinal 0) and (0, 1), each with tag 6 and an eight-byte zero. At explicit prior one require the exact hop 0 exhaustion (1/1), `CallQuotaExhausted` code 21 and zero charges. Only ordinal 0 is reached, with tag 6 and eight-byte one. Neither input order changes the frame.
- For the other three rows use one USD sum limit on resource.amount equal to the scale-zero maximum `170141183460469231731687303715884105727.0`. Require ID `19e23515a374d7c96a6feb1e69451c727746c3830b71da2e3acbf21be4c5a242`. Set prior zero explicitly. First provide that maximum as a Decimal. Require permit, one call and exactly one sum with that amount. Require all 41 ASCII bytes of the literal after the eight-byte length in the charge and scope 19 decimal value, and `0.0` for the reached scope 20 prior. Verify the public reader reconstructs the full positive i128 maximum and scale zero. Separately supply Boolean false and true with the exact code, empty charge list, short circuit and whole-set proof as above.

| Input | Private bytes | Evidence SHA-256 | Frame bytes | Trailer SHA-256 |
| --- | ---: | --- | ---: | --- |
| Calls prior 0 | 620 | `0f52a01827fb83e7fd5ac882478764651da86efd08791efa17708cba02a386a1` | 287 | `a6ae910e0c93a2134ab9953964b39dd6c6a8afc3e4215a785f999d53d421a0d6` |
| Calls prior 1 | 586 | `925bd398d0883cc15287883cbd62875552a29a0cda133ecc19b853b05759c7a8` | 240 | `ff15bb3d451e5e5788603b341faf2fc262c55c4669df0cad4af287a01a1b9799` |
| Maximum amount | 732 | `f429eb4ba27754c34d8f1539edd2d3b4e60b84de3f8446ea75306e35a7fa43c8` | 370 | `5ee08bed9b930792c9221d94b2c99e91164f4138c17235a178546f1d475d61d6` |
| Boolean false | 613 | `d4654f6f9c916b4d7abed8b25032f8574dd0cb55309322b3735013d2f9f97f1b` | 240 | `ab2dbc3cdf7f7cb771e3183193dc2f7915422ab3e85d06e2392efda1dcce37a7` |
| Boolean true | 613 | `01d1c6d73eca761bb177896d9dc62f8149b28347887eb125ea0e9fed96db2f95` | 240 | `d74a5370ae7dc9f019542e3b96d90fe02c6973bdc5912251c90e55f64732dfa6` |

Each row uses a fresh chain. The private byte count includes the evidence domain and NUL. The full frame length includes the 32-byte trailer. Verify each component independently and compare both the intact frame and the public decode.

## Independent receipt comparisons

For each reachable gate denial independently derive the first v1 reason and v2 numeric code, the exact reached observations up to and including refusal, one digest of that set, no charge groups, the complete v2 bytes and their SHA-256 trailer. Use each applicable v1 and v2 pair and the verified reader. Only `authorize_with_revocations` paired with `authorize_v2_with_revocations` can produce codes 9 and 10. For these cases use otherwise-permitting inputs. Compare the same inputs through `authorize` and `authorize_v2` with each explicit empty-snapshot counterpart and require the complete permit in both versions. Compare all remaining reachable evaluated denials on both pairs with an empty snapshot. Include proof metadata and validity, hop overflow, ordered, prefix and IN type errors and every preceding quota example. Distinguish structural cases that the typed construction boundary makes unreachable. Confirm unreachable cases at the corresponding earlier boundary. Do not construct invalid values via unsafe code.

For issuer and grantee key revocations independently encode scopes 12 through 15 in the precise match and short-circuit order. Cover absent, future-effective, future-proof, unauthorized and authoritative candidates, including a skipped candidate before a winning one. Check the first matched refusal, the exact digest and the complete frame. On an active authoritative statement whose proof has expired after admission, require the same first revocation denial in both versions. Vary only the unread expiry in an independently admitted counterpart and prove unchanged v2 commitment. Preserve the historical v1 behavior.

Implement exactly one test-only encoder for expected frames and evidence, independent of production. Use explicit fixed inputs and observation lists. No encoding or hash inputs from the receipt under test. Include the reference module in core tests with a package-local source path. The private codec tests use the same package-local module or constants defined within core and checked against it. They must compile and run with the entire ledger tests directory absent. For ledger history tests freeze its complete outputs using stable unique case names, a single space, lowercase hex of the entire frame including trailer and a final LF per row. Sort by case name. Regenerate those rows from fixed expected inputs in a named core test, hf109_mixed_reference_frames, printing only these records with the prefix `HF109 `. Include every ledger v2 comparison, covering the published linked permits, denials, pre-gate denial and cursor inputs. Reject malformed, absent, extra and duplicate cases in ledger tests. Compare exact frames, trailer and expected decoded values in the ledger target. Preserve all original direct SQLite and cursor assertions. No second encoder or Rust source import from a sibling crate.

From the workspace root use a disposable directory and capture the exact regenerated rows without sorting or changing their bytes. The one named test must actually pass, and the fixture must be nonempty and identical. In separate disposable controls change one evidence value and one frame field in the reference inputs. Require the exact comparison to fail in each case, then restore and rerun. Also require a changed ledger fixture byte to fail its named ledger comparison.

```bash
set -euo pipefail
proof_dir=$(mktemp -d)
cargo test --locked -p handfest-core --test receipt_v2_gate_tests hf109_mixed_reference_frames -- --exact --nocapture --format terse > "$proof_dir/replay.log"
grep -Fq '1 passed' "$proof_dir/replay.log"
sed -n 's/^HF109 //p' "$proof_dir/replay.log" > "$proof_dir/reference.txt"
test -s "$proof_dir/reference.txt"
cmp "$proof_dir/reference.txt" crates/handfest-ledger/tests/fixtures/hf109_v2_reference.txt
```

### Complete first-refusal matrix

Use one fixture per listed branch or independently varied input. Enumerate reached observations from the contract and the fixture inputs. Pin the legacy reason text explicitly, including hop, formatted identifier, window or computed value where applicable. Derive expected strings from fixture constants. A production error's formatting or a receipt's returned fields cannot supply expected data. Assert the exact empty charge slice and compare the independent preimage digest, full v2 frame, trailer and verified tip. Include an earlier valid observation or hop before later failures to prove the reached prefix survived and staged charges were discarded.

| Site | Cases to pin | V2 code |
| --- | --- | --- |
| Runtime structure and clock | Empty chain before reading the clock. Invalid runtime time at both range neighbors. Root with parent. Separate attenuation failures for missing or wrong parent digest, incorrect handoff key or kind, delegation hop overflow after a valid handoff, widened action or resource, absent or insufficient predicate implication and widened calls or sums. Compare the exact legacy reason from each branch. | 3, 4, 5, 7 |
| Predicate attenuation | Each reachable legacy contradiction detail has a separate case in [the predicate contradiction matrix](#predicate-contradictions-at-attenuation). | 7 |
| Proof metadata and validity | Separate signer, actor kind, equal and inverted endpoints, empty and control-bearing anchor ID, out-of-range start and end, time before proof start and time at proof end. Compare legacy reason and reached scopes 3–7 independently. | 6 |
| Actor and revocations | Leaf actor mismatch, authoritative mandate match, issuer key match and grantee key match. Pin the exact first role, hop, key or mandate ID and winning revocation ID. | 8, 9, 10 |
| Request shape and selection | Invalid action, resource kind and resource ID separately. Valid action outside ALLOW and valid resource outside ON, separately and together. On the combined miss require the action refusal first. Stop evidence exactly at the reached validations for each malformed request. | 11–15 |
| Predicates | Missing fact, equality type mismatch, wrong type for ordered comparisons, Boolean ordered operand, non-string prefix fact, IN with no member of the fact's type, invalid timestamp and valid typed predicate failure. Use a valid single mandate for the Boolean ordered test. | 16–19 |
| Call quotas | `u64::MAX` prior triggers checked-add overflow. At the limit exercise distinct exhaustion, including the repeated-bound and child cases. | 20, 21 |
| Sum quotas | Missing, wrong type, negative fact, negative stored total, checked-add overflow and a total above the claimed bound. Include the late denial after a complete passing parent. | 23–28 |
| Pre-gate | In-range producer result, rejected producer timestamp and independently framed evaluated PreGate with a fresh valid hash. The reader reports inconsistent evidence for the evaluated form. | 1 |

A negative bound and empty IN set can be constructed only outside the validated AST. Require both the checked constructor and the public builder to reject a negative bound. Use `valentin_root()` from the gate tests and replace its builder limits with a single literal `Quota::Sum` with `max` parsed from `-1.0`, unit `USD` and field `resource.amount`. Call `build` directly, without invoking `Quota::sum` or validating the literal first. Require `AstError::InvalidQuota("sum quota bound must be non-negative".into())`. Independently require the same payload from the checked constructor. Change only the bound to `0.0`. Both routes must succeed, retain that exact quota and agree after a canonical AST round trip. Separately bind rejection of the empty set at `Predicate::in_set`. An empty ALLOW or ON list also fails `HandfestAstBuilder::build` before the attenuation path. Cover these construction boundaries with exact errors and check the independent wire rows for codes 2 and 22. Check a public revocation clock refusal, including with an empty snapshot, at both range neighbors. The checked private clock path has no second timestamp error. [Producer invariants](contracts/README.md#producer-invariants-and-defensive-wire-codes)

### Predicate contradictions at attenuation

For SC-006 and T014 use [the prepared two-hop fixture](../../crates/handfest-core/tests/gate_tests.rs#L79) at Unix time 1795543290, with its original request, proof metadata and facts, empty usage, no predecessor and no revocations. Start each row from the original child and append only the listed clauses on `resource.refusal_probe`. Assert both ASTs pass public construction and canonical round trips. The original parent ID is `e79fe64e6a6a34a1f433b91081b46e429d018f2cb8b54b28222271dd21c5fbfd`. Derive each child ID by hashing its independently written canonical mandate text, with the added clauses after `resource.pr_number` and before `LIMIT 1 call`. The unmodified pair must permit. The altered pair must reach predicate attenuation after proof, handoff, hop, ALLOW and ON checks pass. [Prepared lattice normalization](../../crates/handfest-core/src/lattice/domain.rs)

| Child clauses on the probe field | Exact legacy detail |
| --- | --- |
| `== 1` and `== 2` | `conflicting == values` |
| `IN {1}` and `IN {2}` | `disjoint IN sets` |
| `== 1` and `>= "a"` | `conflicting scalar types Int vs Str` |
| `PREFIX "a"` and `PREFIX "z"` | `incompatible PREFIX 'a' and 'z'` |
| `>= 2` and `<= 1`, separately `>= "b"` and `< "b"` | `empty numeric/timestamp interval` |
| `== 1` and `IN {2}` | `no element in IN set satisfies combined constraints` |
| Each of `>= true`, `> true`, `<= true` and `< true` on its own | `ordering operator is not valid on boolean values` |
| `> 9223372036854775807` | `integer > MAX is unsatisfiable` |
| `< -9223372036854775808` | `integer < MIN is unsatisfiable` |
| `> 9999-12-31T23:59:59Z` | `timestamp > MAX is unsatisfiable` |
| `< 0000-01-01T00:00:00Z` | `timestamp < MIN is unsatisfiable` |
| `> 170141183460469231731687303715884105727.0` | `decimal > MAX is unsatisfiable` |
| `< -170141183460469231731687303715884105728.0` | `decimal < MIN is unsatisfiable` |
| `< ""` | `string < "" is unsatisfiable` |

For each input compare the exact v1 reason by appending its literal detail to `hop 0 -> 1: attenuation check failed: contradictory predicates on 'resource.refusal_probe': `. Use both public version pairs, including the explicit empty snapshot. On v2 require `Attenuation` (7), zero charge groups and one digest. Give the independent oracle scope 0 Boolean true, scope 1 with the expected ID at each hop, scope 2 with the fixed clock, and scopes 3–7 at each hop with the prepared root and child signer keys, kinds, proof endpoints and anchor ID. The refusal precedes the leaf actor check, revocations and all request, predicate and quota observations. Build the expected complete frame from the fixed request, ordered IDs, absent predecessor, clock, code, zero group count and that independent digest. Compare every byte, the trailer and the public cursor tip with the independent results. Change each legacy detail in isolation in a disposable copy and require its own exact reason assertion to fail even though the v2 code is still 7. Restore the mutations and rerun.

The first two cases pin these independent results. Each has a 472-byte evidence preimage and a 272-byte frame.

| Case | Child mandate ID | Evidence SHA-256 | Frame trailer SHA-256 |
| --- | --- | --- | --- |
| Conflicting equalities | `4181e030654b1ef499a4ae79e171e2a1b3013f2245fa90acdc642c222fd5a196` | `29979e7bace87bfcd93ca0f7d0c75df9831160c501dc2ea9612bc3269a81bf02` | `46bc30e446bf253cb40400242c017e6fb94c68870430eb4e37edc8aa4f60365e` |
| Disjoint IN sets | `553b4ce88aea4191f59c95c0903a4e105444c35357f472f86d839c06301863d1` | `b3ce12ab55c4fa7b41c7e2d61d6e95a292f7ac32bf0b4c09d23667bd9b42f8ad` | `6a581f3323e0a5b06b9fbbdc76c3e96237a3a9df90b548703950dbcdb84a239e` |

For the empty IN boundary, require `Predicate::in_set` on the probe field with an empty set to return exactly `AstError::InvalidPredicate("IN set cannot be empty".into())`. A singleton with the same field must construct successfully. The prepared `FieldDomain::finalize` checks the combined interval before its three later PREFIX contradictions. Applying a prefix sets its closed lower bound and, where a lexicographic successor exists, its open upper bound. An upper bound excluding the prefix, a lower bound beyond all its matches, or an equality outside the prefix therefore fails the earlier interval check. If a prefix has no finite upper bound, every string above it starts with that prefix. Exercise these boundaries with separate probe clauses `PREFIX "a"` plus `<= "0"`, `>= "b"` or `== "z"`, respectively. Require the exact `empty numeric/timestamp interval` reason with the same independent v2 comparisons. These controls bind refusal order and justify the three shadowed details. [Interval and prefix check order](../../crates/handfest-core/src/lattice/domain.rs#L166)

### Exact key-revocation observations

Test issuer and grantee roles separately. Use the prepared valid runtime fixture. Target the root FROM key for the issuer trial and the leaf TO key for the grantee trial so an earlier query cannot consume that match. Use disposable target and issuer keys, fixed canonical statements and trusted test proof metadata. Hold the request, clock and charge inputs fixed. For each role include an absent-match control and an ordered run with three distinct earlier candidates before two independently authoritative matches for the same key. Pin the expected revocation IDs and assert their strict ascending order before evaluating. Use distinct fixed statement reason labels when choosing the fixture so the IDs make the desired order. Repeat insertion in reverse order and require identical frames.

| Candidate | Expected observation after scope 12 presence |
| --- | --- |
| Future-effective match | Scope 13 only for that ID. |
| Effective match whose proof starts in the future | Scopes 13 and 14 for that ID. |
| Effective, started match by an unauthorized key | Scopes 13–15 including that issuer, then continue. |
| First authoritative match | Scopes 13–15 including the winning issuer, then stop. |
| Second authoritative match | No scopes while the first is present. When the first is removed, require scopes 13–15 for this winner and stop. |
| Disjoint target or a candidate and role after the winner | No observation for that candidate or unreached role. |

For a no-match query record scope 12 absent. On a match scope 12 records true once. Include all earlier reached role queries, with their own role and subject bytes. Verify the complete denial with the literal historical pattern `hop {hop}: key {key_id} revoked by {revocation_id}`, typed v2 `RevokedKey` (10), empty charges and byte-exact independently derived digest and frame. Exercise self- and upstream-issuer authority and keep compensating permit controls for skipped candidates. Have the winning proof start before the effective time and end before the gate clock, with a well-formed admitted window. In a separate admitted input change only the end to after the same clock. Require exact first v1 reason and byte-identical v2 output in both runs. Removing or reading beyond any one reached guard must fail a matching fixture. [Revocation scope framing](contracts/README.md#private-evidence-preimage)

#### Middle issuer revoking the leaf key

For SC-007 and T016 also reconstruct [the prepared three-hop chain](../../crates/handfest-core/tests/revocation_tests.rs#L83) with unchanged grants, proof windows, anchor IDs and request actor. Use the Agent key, action `git.pr.merge`, kind `repo`, ID `feedback-loop-ai/handfest`, empty facts and usage, no predecessor and time 1795701600. Require these raw mandate IDs in chain order.

1. Alice → Bob, `1f54e1a54497df98e45d4db455cac9f7a1d719bd1194e9ca81b0d351536b0200`.
2. Bob → Carol, `5f292b6b63f5515d509a6349b252521353e33ceb7df0ba9b6d7d3a4e2df0297b`.
3. Carol → Agent, `7683e952715bc8993b5cc8eb640ed57f523ffaf4a7091e80f7826f4deb6479fd`.

Compare an empty snapshot with a single statement by Bob targeting the Agent key. Use no reason, effective time 1795701600 and Bob's matching local proof from 1795701600 through 1795701660. Require canonical revocation ID `sha256:127741e951b094880aa0836dc3b76bf0355058e1806391fa31dacf4883f8f704`. Bob is the issuer at hop 1. This case distinguishes the full ancestor range from an authority check limited to self, root and current issuer.

Construct both expectations with the T005 oracle before calling production. Include scopes 0 and 2, scopes 1 and 3–7 at each hop with signer kinds 0, 1, 3 respectively and scope 8 for the Agent. For scope 12 enumerate all nine queries in hop order and within each hop use roles 0, 1, 2 with the corresponding mandate ID, FROM key and TO key. In the empty control all nine are absent. Include request scopes 9–11 and no scopes 13–15. Require the v1 permit with the pinned hash and a v2 permit with one call and zero sums per mandate, sorted by raw ID.

In the matched case keep the first eight absent. Only (2, 2, Agent key) has Boolean true. Under that exact query identity and raw revocation ID include scopes 13 and 14 as timestamp 1795701600 and scope 15 as Bob's key. Stop before scopes 9–11. Encode the complete expected observation bytes in key order in the oracle. Compare its digest to the single public commitment. Require `DenyReason::KeyRevoked` at hop 2 with the Agent key and that ID on the public revocation check, exact v1 reason `hop 2: key ed25519:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd revoked by sha256:127741e951b094880aa0836dc3b76bf0355058e1806391fa31dacf4883f8f704`, and v2 denial `RevokedKey` (10) with zero charge groups. Verify both v1 hashes. Check the two oracle preimage sizes and digests against the table, then compare both production frames including trailers byte for byte with the independent construction.

| Snapshot | v1 hash | Observations | Preimage bytes | Evidence SHA-256 | Frame bytes | v2 trailer |
| --- | --- | ---: | ---: | --- | ---: | --- |
| Empty | `b6f7535989f27e063c08770301c883d1132063acbaa1792c80ff9c8b20f235a5` | 33 | 1834 | `f9fc9b49141182bef497a40f65246366bdab0985c7f812ced624556f60dce40a` | 503 | `a41b0f758cfce451a993da7e3abf67ba2241fe9fbe078f1b73b38ff85a2d632a` |
| Bob | `f6be090f20fa56ce5a54c229448b303e69ed3b62bdf5200760511b867c3b0099` | 33 | 2257 | `c425672dc17d5f1b572b3b2a42eef8e586b481e98f24f1960b6ff1d6d3aebce8` | 360 | `0eb6072f59ab282ad8130ae95de7e6da2b73e9dc00814ca578b28ae76baee31e` |

In a disposable copy restrict key authority to self, root and the current issuer. Require failure of the Bob denial assertions while the empty control still passes. Restore and rerun. Keep the candidate-order and cycle controls separate.

### Reader bounds and diagnostics

Start with valid golden bodies and a fresh trailer on each shortened input. Take the one-sum vector with absent predecessor (416 bytes) and with each of two present predecessors (448 bytes each), first the byte `10` repeated 32 times, then the byte `11` repeated 32 times. Retain the intact decode and reference comparisons. Enumerate every raw strict prefix from zero bytes to one byte short, including each header and trailer cut. Separately, for each vector of length L, take every prefix length in the half-open interval [20, L−32) and append the independently computed SHA-256 of that prefix. This includes the complete header alone plus its fresh trailer and every short fixed field or string payload. Run exactly 1,312 raw and 1,156 freshly hashed cases. At the public decoder and the cursor require `ReceiptError::MalformedFraming(FramingError::Truncated)` for each. Check the cursor state remains empty even for a present predecessor. Complete a proper genesis append on that same cursor and compare its trusted tip. Prove a reader that consumes trailer bytes as body fails the freshly hashed header-only case. The first checksum byte cannot serve as the option flag. For chain IDs, charge groups and sum rows separately set a representable count whose checked minimum byte requirement exceeds the remaining body. Include exact-fit positive controls and separately provoke checked size overflow. Assert `Truncated` for incomplete reads or insufficient remaining body and `LengthOverflow` for overflow. Exercise header and trailer truncation separately without supplying a newly valid frame. Call the same cursor with a proper successor after a refusal and require its expected tip. Assert at the private count-reading boundary that it refuses before returning a capacity. The reservation consumes only the checked capacity. Run the count-bound mutations below with small fixture counts.

Pin all five error and refusal displays using the fixed text contract. Cover each nested framing variant both alone and inside ReceiptError, both reader field discriminators and the builder timestamp result, with distinctive rejected strings proving redaction in diagnostic text. Check both receipt kinds for both version accessors and compare the v2 charge slice length and pointer with the groups on a nonempty verified v2 receipt. Separately verify an empty v2 charge slice and unavailable v1 detail. [Diagnostic contract](contracts/README.md#typed-diagnostics)

### Worked mixed chain

Document the two original v1 hashes from the prepared capture and the independently framed `mixed_asymmetric_permit` final tip. The example uses these checked-in constants rather than a tip supplied by the received v2 frame.

1. Audit and append the frozen v1 permit followed by its linked v1 denial. Check that the cursor tip equals the frozen second receipt's original hash and both receipts report unavailable sum and evidence detail.
2. With the asymmetric two-hop inputs, pass that frozen second hash to `authorize_v2_with_revocations`. Encode the returned permit and append those exact bytes. Check the predecessor, ordered IDs, independently expected groups and entire frame against `mixed_asymmetric_permit`.
3. Supply the distinct final tip pinned in the reference frame fixture to cursor completion. Re-read all original v1 row values and hashes and assert exact equality with the capture. Repeat with the old v1 tip as the expected final tip and require `TipMismatch` without changing the cursor. [Asymmetric permit inputs](#asymmetric-charges-and-type-tags)

### Package independence

Run in Bash from the clean committed implementation with rustup, Cargo, GNU tar and Python 3.11 or later. Use the actual contents of each Cargo package. Keep the unpacked core and ledger tests in separate temporary directories outside the checkout. The ledger uses only the packaged core manifest and production source for its local dependency. Verify that Cargo changed only the core registry source and checksum for that path substitution, and compare the checksum to the exact core archive. Carry the checkout's exact Rust pin into both isolated directories. Require identical compiler identity before testing, then use locked tests in each directory.

Check all six targets against the [pre-edit candidate baseline](#candidate-test-preservation-baseline) in both the corrected checkout and the packages. Require an exact sorted comparison with the candidate for the private codec unit suite. For the other five targets, require each candidate name with at least its original multiplicity and allow reviewed additions that pass in both locations. Sorting preserves duplicate entries. Each listed occurrence must pass, and the final checkout and package lists and pass records must agree exactly per target. A deleted, renamed, ignored or failed candidate test fails this check, including `raw_inputs_have_value_independent_debug_output` in the core codec integration suite even if all 25 receipt rows still match. Retain the raw lists, runs and stderr, the sorted lists and pass records per target, and the package checksums and compiler checks.

Review the candidate-to-final source diff alongside those inventories. Capture the full diff over the approved product and evidence paths, including test bodies, shared helpers, the independent oracle, fixtures and the inline-to-external codec module move. For each changed test or expectation trace any deleted or altered assertion to the final equivalent or stronger check. Check the exercised inputs, typed expectations, negative cases, exact bytes and hashes, and private seams. Review helper and fixture changes for weakened checks even where a test body is unchanged. Record the old and new paths and test names, the affected assertion or fixture and its disposition in the delivery evidence. An assertion with no equivalent or stronger check blocks completion, including either Debug-format comparison in `raw_inputs_have_value_independent_debug_output`. Preserve the dedented module-body comparison for the extraction and the existing coverage and mutation proofs. A passing inventory establishes execution. The source review establishes what was asserted.

```bash
set -euo pipefail
test -z "$(git status --porcelain)"
sha256sum --check "$proof_root/candidate.sha256"
git rev-parse HEAD > "$proof_root/final.head"
git diff --no-ext-diff --full-index --no-renames "$(cat "$proof_root/candidate.tree")" HEAD -- crates docs \
    > "$proof_root/candidate-to-final.diff"
```

Use the following independent release inventory for SC-009 and T020. Its source is `specs/071-hf-109/quickstart.md` at prepare `85632cb3385dc49ca00e29d2e60a67e60c049edf` with SHA-256 `ebce4446fbca51454def1fea1f7a9646ade2cf6eccc56b7f291ed267d295c66e`. Freeze it before implementation. Each row represents one distinct pinned complete frame and carries a stable case ID, byte length, expected typed outcome and full trailer. Keep all additional prepared observations and assertions, including the separate six evidence digests, three mandate IDs, cursor errors and other input orders. P05 describes public rejection of the rehashed malformed frame, P15 describes the decoded standalone denial and still requires the separate wrong-link refusal on a populated cursor.

Designate one primary test execution for each case in the core suite. Emit one line in the exact format below only after the actual row has completed all its original assertions. Report the ID from the executed case and derive length and lowercase trailer from the bytes exercised and the outcome from the actual typed result. Check the full bytes using the single independent oracle and the specified inputs first. No output generated by reading the expected inventory, by enumerating test names or from a loop over unexecuted fixtures. Other permutations and secondary tests must still pass without duplicating the primary line. Capture successful test output with `--show-output`. Compare sorted complete rows including multiplicity from the checkout before packaging, then from the isolated core package. Require exactly 25 distinct IDs in both and the same complete expected lines. Run the [checkout source controls](#checkout-source-controls) before packaging.

Also install the minimum Rust 1.88.0 toolchain locally if absent. Build both locked production libraries together and each extracted package with that compiler, keeping compiler and Cargo version output. These additional builds use isolated target directories. Retain all pinned 1.98.0 commands and package checks. Missing tools or failed builds leave compatibility unverified.

```text
HF109-PREPARE P01_one_sum 448 Permit 1b8438b30c21ad9b6240fd5246d76bacea48a01773fff35211acf741829f7caa
HF109-PREPARE P02_two_sums 492 Permit 0e4c4175c89121db42aac906bca52d733d406cbf369a55a1198e8dce27d413e4
HF109-PREPARE P03_two_sum_genesis 460 Permit a9ab0b08c00737638d6bf2b39d12784df317c6f382f972d2e760f17eb6128a59
HF109-PREPARE P04_linked_one_sum 448 Permit 8730918ccbd731ce5c47b49b4f4c836554f574268e04b2bca8cbff892a314930
HF109-PREPARE P05_negative_delta 390 InvalidChargeDecimal f2540a9632a7bab29221d0a9b44789948cded08979960a7f952436c16666e514
HF109-PREPARE P06_empty_chain 185 EmptyChain 81550ddda311f0ec71612b2680c14dcb8c5121bd8cb79e4e9dc980bd82736888
HF109-PREPARE P07_empty_pre_gate 153 PreGate 51961cc9efcc96c0e4b66ec20adf89d970abde17beed8d7e1e13b44ea9eb959e
HF109-PREPARE P08_unequal_keys 473 Permit 9a3110a78293e2af787aa573f53815469c6ff94340ea998251bf6cca7b02942e
HF109-PREPARE P09_empty_below_min 185 EmptyChain 2961842f2b6dd401ee938f457fa37cf5544c83158142c9cd2db82cbe519e58a7
HF109-PREPARE P10_empty_above_max 185 EmptyChain f966da8707eee96ff0ad6eebf07c139198405695f06d229cf30dae312e60fda0
HF109-PREPARE P11_ids_22_11_22 492 Permit 6af9b5e18d615227a0442470e5b615946c25dbc80177e32bec854500d3ec8d87
HF109-PREPARE P12_ids_22_22_11 492 Permit 33c7b31403c20afa27d92af0217ee21096630f4757473ba577cc15199d6f3e97
HF109-PREPARE P13_linked_pre_gate 249 PreGate cb5f9d27f5dbc6599e4834fcd7802d97a56caba1dea668099fc526c4f8d47ce9
HF109-PREPARE P14_reversed_ids 249 PreGate ca299dca5719ce34659413ac51dde8b294183afa13ccf37085d059026ab361c5
HF109-PREPARE P15_missing_link 217 PreGate 8da47cc27264d8f0c1a8ff5a346ba75406c04342077a1eb9cecc8e933d0ed524
HF109-PREPARE P16_action_lf 250 PreGate 8e804b68b1c16f12e9dd86703489cf8bd73f543f8e83efac2010988f6ae97d29
HF109-PREPARE P17_action_backslash_n 251 PreGate 7a71960c9d08822895079a93c6ab82eb0767df8d97de1e64b390282d39fab0bd
HF109-PREPARE P18_scheme_other 458 Permit d371a76a1927ce097bccf12d8afbf3c322474cc2063fe380e427a49ed96a130c
HF109-PREPARE P19_time_min 249 PreGate 1b911e661fd283e4cf2987c448febd2d1849cedc52e1e26a02767c855536dd45
HF109-PREPARE P20_time_max 249 PreGate deb743ee41d3c526c7a0c325bd3c559fa6d70447debedd54881064da0cd399a9
HF109-PREPARE P21_calls_prior_zero 287 Permit a6ae910e0c93a2134ab9953964b39dd6c6a8afc3e4215a785f999d53d421a0d6
HF109-PREPARE P22_calls_prior_one 240 CallQuotaExhausted ff15bb3d451e5e5788603b341faf2fc262c55c4669df0cad4af287a01a1b9799
HF109-PREPARE P23_maximum_amount 370 Permit 5ee08bed9b930792c9221d94b2c99e91164f4138c17235a178546f1d475d61d6
HF109-PREPARE P24_bool_false 240 InvalidSumFactType ab2dbc3cdf7f7cb771e3183193dc2f7915422ab3e85d06e2392efda1dcce37a7
HF109-PREPARE P25_bool_true 240 InvalidSumFactType d74a5370ae7dc9f019542e3b96d90fe02c6973bdc5912251c90e55f64732dfa6
```

```bash
set -euo pipefail
source "$proof_root/focused.sh"
compare_rows() {
    grep -h '^HF109-PREPARE ' "$proof_dir"/*.run |
        LC_ALL=C sort > "$proof_dir/actual.rows"
    diff -u "$proof_root/expected.rows" "$proof_dir/actual.rows"
}
minimum_build() {
    local role=$1
    shift
    rustc +1.88.0 -Vv | tee "$proof_root/$role.minimum.compiler"
    grep -Fx 'release: 1.88.0' "$proof_root/$role.minimum.compiler"
    cargo +1.88.0 -V
    CARGO_TARGET_DIR="$proof_root/minimum-$role" cargo +1.88.0 build --locked --lib "$@"
}
minimum_build checkout -p handfest-core -p handfest-ledger
verify_compiler checkout
cmp "$proof_root/candidate.compiler" "$proof_root/checkout.compiler"
export CARGO_TARGET_DIR="$proof_root/target"
proof_dir="$proof_root/checkout"
mkdir -p "$proof_dir"
check_core checkout
inventory checkout receipt_version_compatibility_tests cargo test --locked -p handfest-ledger --test receipt_version_compatibility_tests
compare_rows
```

Run the [checkout source controls](#checkout-source-controls) now. After the trials and their restorations pass, return to the clean committed implementation in the same shell. Keep the frozen candidate evidence and clean checkout inventories for the package comparisons.

```bash
sha256sum --check "$proof_root/candidate.sha256"
test -z "$(git status --porcelain)"
test "$(git rev-parse HEAD)" = "$(cat "$proof_root/final.head")"
proof_dir="$proof_root/package"
mkdir "$proof_dir"
cargo package --locked --no-verify -p handfest-core -p handfest-ledger
sha256sum "$CARGO_TARGET_DIR"/package/handfest-{core,ledger}-0.1.0.crate
core_root=$(mktemp -d)
ledger_root=$(mktemp -d)
mkdir "$ledger_root/dep"
for pkg in core ledger; do
    file="$CARGO_TARGET_DIR/package/handfest-$pkg-0.1.0.crate"
    destination="$core_root"
    if test "$pkg" = ledger; then destination="$ledger_root"; fi
    tar -xf "$file" --strip-components=1 -C "$destination"
done
cmp crates/handfest-core/src/receipt/codec_tests.rs "$core_root/src/receipt/codec_tests.rs"
cp -R "$core_root/src" "$core_root/Cargo.toml" "$ledger_root/dep/"
test ! -e "$ledger_root/dep/tests"
test ! -e "$ledger_root/dep/specs"
unset CARGO_TARGET_DIR
cd "$core_root"
verify_compiler core
cmp "$proof_root/checkout.compiler" "$proof_root/core.compiler"
minimum_build core -p handfest-core
check_core package
compare_rows
cd "$ledger_root"
verify_compiler ledger
cmp "$proof_root/checkout.compiler" "$proof_root/ledger.compiler"
ledger_patch="patch.crates-io.handfest-core.path='$ledger_root/dep'"
cp Cargo.lock "$proof_root/published.lock"
cargo tree --offline --config "$ledger_patch" -p handfest-ledger --depth 1
python3 -I - "$proof_root" <<'PY'
from pathlib import Path
import hashlib, sys, tomllib
base = Path(sys.argv[1])
before = tomllib.loads((base / "published.lock").read_text())
after = tomllib.loads(Path("Cargo.lock").read_text())
core, = [pkg for pkg in before["package"] if pkg["name"] == "handfest-core"]
assert core["version"] == "0.1.0"
assert core.pop("source") == "registry+https://github.com/rust-lang/crates.io-index"
archive = base / "target/package/handfest-core-0.1.0.crate"
assert core.pop("checksum") == hashlib.sha256(archive.read_bytes()).hexdigest()
assert before == after
PY
minimum_build ledger --config "$ledger_patch" -p handfest-ledger
inventory package receipt_version_compatibility_tests cargo test --config "$ledger_patch" --locked -p handfest-ledger --test receipt_version_compatibility_tests
```

### Checkout source controls

Perform these controls before packaging from a disposable copy of the corrected implementation. Use the checkout commands from `check_core checkout` through `compare_rows` for all six targets. Pass `trial` in place of the `checkout` group to `check_core` and the ledger `inventory` call so each list is compared to the clean checkout as well. Use a separate `proof_dir` for each trial and restoration with the same `proof_root` so they share the frozen candidate names and expected rows. Keep the clean checkout records for package comparison and require each trial and restoration to retain the same full listed and passing names as that checkout. Run the clean baseline first and require all 25 rows. Keep the captured output intact. [Review 694 control procedure](../../.brokkr/state/tasks/handfest-roadmap/HF-109-review-589/before.py) · [Historical checkout commands](../../.brokkr/state/tasks/handfest-roadmap/HF-109-review-589/checkout.sh)

| Trial | Only source edit in `crates/handfest-core/tests/receipt_v2_codec_tests.rs` | Required checkout comparison |
| --- | --- | --- |
| Omission | In `t005_t006_repeated_chain_ids_and_max_scale_zero_mantissa`, delete the P12-only construction, assertions and emission. The block starts at `let mut b2 = RawFrameBuilder::permit_two_sum(None);` in that test and ends before `let mut dup = RawFrameBuilder::permit_two_sum(None);`. Preserve the P11 case, named function and subsequent checks. Execute that named test through its checkout integration suite with this source edit in place. | The named test passes. P11 appears exactly once. Of 24 actual rows, the only missing row is `P12_ids_22_22_11`, with no extras. |
| Duplicate | Starting from restored source, add one copy of the P12 emit call at its original site. | The named test passes and the only extra row is one copy of P12, for 26 actual rows. |
| Changed value | Starting from restored source, change the P12 emit case ID from `P12_ids_22_22_11` to `P12_ids_22_11_22` in that call alone. | The named test passes. There are 25 actual rows, with exactly the original P12 row missing and the altered row extra. |

In every trial compare the complete sorted rows, including multiplicity. Confirm that the comparison itself fails and that each other full row, including P11, remains intact. For each trial retain the source diff, compile and execution commands, exact listed and passed test names, original captured output, actual rows and comparison result. Restore the source after each trial, verify the source is clean and rerun all focused checkout suites. Each restoration must match all 25 complete rows with no extras, omissions or count differences. Package only after the final restored checkout comparison passes. Compare the isolated core package to the same frozen inventory. [Historical comparison results](../../.brokkr/state/tasks/handfest-roadmap/HF-109-review-589/observations.json)

## Affected production coverage

For T020 and house rule 10, measure line and branch coverage after restoring all mutations. From the workspace checkout run an instrumented build using the exact Rust pin and its matching `llvm-tools` component. Keep the ordinary format, Clippy, locked default and all-feature checks and targeted mutation evidence. The coverage run includes the private codec unit tests, all four focused core integration suites, the ledger mixed-receipt suite and the existing workspace integration and binary tests. Keep the revision, tool versions, test log and per-file LLVM reports in disposable delivery evidence. [House rule 10](../../docs/house-rules.md#10-100-test-coverage-on-all-levels)

```bash
set -euo pipefail
hf109_cov=$(mktemp -d)
mkdir "$hf109_cov/raw"
hf109_host=$(rustc -vV | sed -n 's/^host: //p')
hf109_llvm="$(rustc --print sysroot)/lib/rustlib/$hf109_host/bin"
test -x "$hf109_llvm/llvm-profdata"
test -x "$hf109_llvm/llvm-cov"
git rev-parse HEAD > "$hf109_cov/revision.txt"
rustc -vV > "$hf109_cov/tools.txt"
cargo -V >> "$hf109_cov/tools.txt"
"$hf109_llvm/llvm-cov" --version >> "$hf109_cov/tools.txt"
"$hf109_llvm/llvm-profdata" --version >> "$hf109_cov/tools.txt"

(
    unset CARGO_ENCODED_RUSTFLAGS
    export CARGO_TARGET_DIR="$hf109_cov/target"
    export LLVM_PROFILE_FILE="$hf109_cov/raw/%m-%p.profraw"
    export RUSTC_BOOTSTRAP=1
    export RUSTFLAGS="-C instrument-coverage -Zcoverage-options=branch"
    cargo test --workspace --all-features --locked --target "$hf109_host" \
        --no-run --message-format=json > "$hf109_cov/artifacts.jsonl"
    cargo test --workspace --all-features --locked --target "$hf109_host" \
        2>&1 | tee "$hf109_cov/tests.log"
)

python3 -I - "$hf109_cov/artifacts.jsonl" <<'PY' > "$hf109_cov/executables.txt"
import json
from pathlib import Path
import sys

records = (json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines())
executables = sorted({
    record["executable"] for record in records
    if record.get("reason") == "compiler-artifact" and record.get("executable")
    and "custom-build" not in record["target"]["kind"]
})
assert executables, "no instrumented executables found"
print(*executables, sep="\n")
PY

"$hf109_llvm/llvm-profdata" merge -sparse "$hf109_cov"/raw/*.profraw \
    -o "$hf109_cov/merged.profdata"
mapfile -t hf109_bins < "$hf109_cov/executables.txt"
hf109_objects=("${hf109_bins[0]}")
for hf109_bin in "${hf109_bins[@]:1}"; do
    hf109_objects+=(-object "$hf109_bin")
done
hf109_profile="-instr-profile=$hf109_cov/merged.profdata"
"$hf109_llvm/llvm-cov" report "$hf109_profile" "${hf109_objects[@]}" \
    > "$hf109_cov/summary.txt"
"$hf109_llvm/llvm-cov" show -show-branches=count -show-line-counts-or-regions \
    "$hf109_profile" "${hf109_objects[@]}" > "$hf109_cov/locations.txt"
"$hf109_llvm/llvm-cov" export "$hf109_profile" "${hf109_objects[@]}" \
    > "$hf109_cov/coverage.json"
```

Record per-file covered and total executable production lines and branch outcomes for every Rust production path in `repos.yaml`, including unchanged and unvisited functions in those files. Reconcile the manifest against the report. For a file with no emitted locations, identify the declarations or compilation configuration that account for it. Verify the named suites passed under instrumentation and that the reports contain actual branch counts from the evaluator and decoder. Missing data or a filtered denominator does not satisfy the check. Classify `crates/handfest-core/src/receipt/codec_tests.rs` as a separate test-only source, retain its execution results and exclude its lines and branch outcomes from the production denominator. Report the codec's whole physical file length separately. Separate any other colocated test-only lines by their source ranges. Preserve the location and outcome counts, including zero counts. If a production configuration is absent from the host all-feature run, collect a matching report from that configuration and reconcile its locations too. The 32-bit decoder proof remains required.

For every uncovered production line or branch outcome record the file, line and branch arm, the targeted test that closes the gap and the rerun result. For a genuinely unreachable arm, give its enforcing type or prior invariant, identify the tested boundary and cite its exact assertion and observed result. Remove unnecessary defensive paths where the design allows it. Preserve raw counts alongside the reconciliation. Completion requires 100% of reachable production lines and branch outcomes covered and every remaining location justified. Where LLVM omits a source-level decision, identify the guard and record the targeted assertions and mutation result for its reachable outcomes.

Use disposable database, archive, capture, coverage and replay files. The eventual joined HF-107 verification and external witness checks remain outside this phase.

## Competing key revocations and reader precedence

For T016 use `fixture_chain_req_facts` from the prepared gate tests without changing either actor, either proof, the request, facts or clock. Use empty usage, no predecessor and the following fixed statements. Verify all IDs from canonical bytes before evaluating. The root target is the FROM key at hop 0. The leaf target is the TO key at hop 1. In each series number the rows 0 through 4 in table order. Use the complete target actor for BY on rows 0, 1 and 3. Row 2 uses Human `Other` with key `ed25519:deadbeef` and empty attributes. Row 4 uses the complete root FROM, an upstream issuer on the leaf trial and a self-revocation on the root trial. Use anchor `test-anchor`, LocalKey and the corresponding BY signer and kind. Relative to the fixed clock in seconds, effective time is −10 except +1 for row 0. Proof start is −30 except +1 for row 1. Proof end is +60 except −1 on rows 3 and 4.

| Target | Literal reason | Expected SHA-256 ID in hex |
| --- | --- | --- |
| root | `row-0-20` | `1df48be643adf2ee9b6cddf7d2453c209493eb4caf2f92d57bab1fde5433c7d8` |
| root | `row-1-0` | `46be4f53fdd265962585c71c4374fb295ad93184a819bc8ceb8f59223174a5a8` |
| root | `row-2-20` | `760f279a6794c790c34c8bec40ff937348d8f73b5e1a977e6555677eaa1d1868` |
| root | `row-3-23` | `a2c1de889a64beb9f4e13d41b86edf5db29f7943faeb1a071d384de2623d8422` |
| root | `row-4-6` | `dbb13ec2f4a7792e4d6d305f7a3ce2a1e808b30cd55e3a9b13336730b0d418ab` |
| leaf | `row-0-0` | `1c634565dccc2a6522c04d6502ff1ee662a23ca41135d782576d66f519425674` |
| leaf | `row-1-13` | `42079bfa593af7c39009b83128bc508d182c7aa1ce18c3e3ba09dfdcc2f4db10` |
| leaf | `row-2-13` | `73fa86768a8c140ca41f3483aeaa2a1dbc1c9c5f8543003d94895da041fdebb6` |
| leaf | `row-3-8` | `aab95c1ae5dfc69d32c55a093af4a52c33ab148c0ee0eb6b7b5d7045dbf88f53` |
| leaf | `row-4-16` | `d4eaa98fb780143b7bbef764567d718a07a204bbe838ce83bc1ad238b0605876` |

For each target retain rows 0–2, then try neither winner, row 3 alone, row 4 alone and both. Run both insertion orders and repeat with extended end +60 for the admitted winners. Also change one winner’s end at a time. Verify the complete v1 permit with the skipped rows alone. With both eligible, require exactly the first reason and the same v2 frame as with row 3 alone. Remove row 3 and require row 4’s reason and independently framed evidence. A given query has one presence observation. Check the exact reached observations for earlier rows, no observations for a later candidate after the first winner, and the complete v2 bytes and trusted tip for every case. The winning ID appears in v1’s reason, and in the identities of the reached observations in the private v2 preimage. Only one digest is disclosed.

For T006 build two freshly hashed well-framed inputs, altering only the actor scheme to `private scheme 109` and only the value to `private value 109` respectively. First prove `KeyId::new` rejects each and the inner `AstError` includes the exact marker. Require `InvalidReceiptField` with the respective actor discriminator from the public decoder. Check the exact fixed display, marker-free Debug and `core::error::Error::source`. Require no source for these field errors. Also check the returned cursor error and walk any wrapping sources to termination, checking Display and Debug at each level, with no marker or retained AstError. Confirm a subsequent proper append succeeds.

For T017 after a verified v2 append, choose a v1 receipt with a valid projection but a different, present predecessor. Recompute the v1 hash and require `verify_hash()`. Confirm the new predecessor differs from the accepted tip. Require `VersionRegression` on this combined fault, with unchanged tip and version. Pair it with a copy differing only in one bit of the stored v1 hash. Confirm `verify_hash()` fails for the copy. Starting each trial at the same verified v2 prefix, require `ReceiptError::HashMismatch` for the stale copy and `ReceiptError::VersionRegression` for the valid-hash original. Repeat that pair with the correctly linked predecessor, recomputing the original hash before flipping its copy. Assert the exact prefix tip and version after each error. After each individual refusal accept the correctly linked valid v2 successor on that same cursor and compare the independently trusted tip and version. In a disposable copy move the version check before legacy hash verification. The stale downgrade must break the hash-error assertion while the valid downgrade still reports version regression. Restore and rerun. Try the same mismatched predecessor on an otherwise valid v2 input and require `PredecessorMismatch`. Restore the properly linked v2 successor on that same cursor and compare the trusted tip. A swap of version and link checks must break the combined-fault assertion.

### Skipped candidates before a later denial

For T014 and T016 reuse the two target series above with neither winner and both insertion orders. Change only `resource.pr_number` to `Scalar::Int(41)` instead of 42 at time 1795543290. Keep empty usage and no predecessor. Verify the mandate IDs `e79fe64e6a6a34a1f433b91081b46e429d018f2cb8b54b28222271dd21c5fbfd` and `c33c2fc892dcea477b521cc3a9672e33e9ae35498b7fa203a9ae8c267f770e13` in that order. Require the exact v1 first reason `hop 1: predicate on 'resource.pr_number' failed for value 41` and hash `0d3a900d093a003a492feea0c41fccccad4c05e6c2cf9a05c4b8bd827f88ee93`. Require v2 `PredicateFailed` (19), zero groups, the complete independently encoded 272 bytes, the single digest and successful public cursor verification against the pinned trailer.

Build the expectation from fixed inputs in the shared oracle. Include scopes 0–11 as reached on the prepared permit and all six scope 12 queries. The empty control has six absences. With matching rows, change only the target presence to true, root (hop 0, issuer) or leaf (hop 1, grantee). Add scope 13 for rows 0, 1 and 2, scope 14 for 1 and 2 and scope 15 only for 2 with `ed25519:deadbeef`. Use the fixed row IDs and times above. At each hop include scope 17 clock at ordinals 0 and 1 and scope 16 lookups for author `valentin` and CI status `passing` at 2 and 3. Include the missing root call prior (scope 18, ordinal 0) and the failing child integer at predicate ordinal 4. Stop before child usage. Encode the private observation set in canonical order, including the domain and NUL in the byte counts. Keep all counts and observation lists test-only.

| Snapshot | Observations | Private bytes | Evidence SHA-256 | Frame trailer |
| --- | ---: | ---: | --- | --- |
| Implicit and explicit empty | 34 | 1476 | `cf84f4cd8d0c6741ea4d704085d55aa17d089efc93a440f95379bf8ed4c2b90d` | `6a77e41baf1eda5d9cb10aa64ea6f75a94e554063a58be99a2d3fa3ef0cd81c1` |
| Root rows 0–2 | 40 | 2040 | `d211141a179f7230af9884c876804605e5ae39a77c255fe6357f8e90e7aed3fb` | `0733a6eeb0020eb23e67f87cab09fc580be264e478b40f15fcc252dffc2227d5` |
| Leaf rows 0–2 | 40 | 2040 | `6544e6fbb03e7d708779121ab9c3df9b2aae216fe1042d3bc29e9e017166674e` | `4dbc8a68bb67a89398fb857764a75cd7ea69edc9b7cb27ec43f7a5bc91ee9fb6` |

Compare implicit and explicit empty on both gate versions. Restore 42 for each snapshot and require the complete permit. Removing any one of the six reached candidate reads, adding the unreached child prior or erasing match presence must change the expected digest and frame.

### Version and reservation checks

For T006 replace the complete version header on a valid v2 frame, retain the body after the header and independently recompute the trailer. Append each listed ASCII version to `HANDFEST-RECEIPT-v` and terminate with one NUL. Require `InvalidHeader` for the empty version, `02`, `2x` and `-2`. Require `UnsupportedVersion` for `0`, `1`, `3` and `18446744073709551616`, including the last case on 64-bit hosts. Separately supply only the prefix through `-v`, then only that prefix plus `2` without NUL. Require `MalformedFraming(Truncated)` for each. Next take those same unterminated bytes through `-v2` and append only `x`, still with no NUL or body. Require `ReceiptError::InvalidHeader` and `invalid receipt header`, distinct from the viable prefix's `ReceiptError::MalformedFraming(FramingError::Truncated)`. Repeat with `-v0` and `-v02` respectively to exercise the leading-zero boundary. Apply the decoder, both cursor states and recovery assertions below separately to each input. A complete valid v2 header alone also lacks a body and must truncate. For each malformed or unsupported header check the header alone as well. With version 2 and a valid body, replace the predecessor flag and evidence flag separately with byte 2 and rehash for `MalformedFraming(InvalidOptionFlag)`. Changing only verdict to byte 2 must give `MalformedFraming(InvalidVerdictFlag)`. For every case check the public decoder and the cursor from genesis and from a verified prefix. Assert exact typed errors, fixed display text, unchanged tip and version and acceptance of the original correctly linked frame on the same cursor. Never retry as legacy.

Before the version digits, compare exactly two 12-byte inputs with no terminator, body or trailer. `b"HANDFEST-REC"` is a proper prefix of the fixed ASCII domain. In `b"HANDXEST-REC"` byte offset 4 changes `F` to `X` and makes the domain impossible. On the public decoder and cursor append, require `ReceiptError::MalformedFraming(FramingError::Truncated)` and `malformed receipt framing: truncated receipt frame` for the first input. Require `ReceiptError::InvalidHeader` and `invalid receipt header` for the second. For each input use an empty cursor and a cursor holding a verified v2 prefix. Assert unchanged tip and version, then append the appropriate valid genesis or successor to the same cursor and compare its independent tip. In a disposable copy return `Truncated` on inputs shorter than the fixed domain before comparing the available bytes. The matching prefix must still truncate and the mismatch assertion must fail. Restore and rerun.

In codec unit tests run the actual decoding path with a private test observer at the operation that requests count-derived collection capacity. Route every such request through that operation. Record collection kind, occurrence and requested element count immediately at the reservation, separately from count validation. Use a local observer per decode, with no public hook or global allocator change. For chain IDs, groups and the first group's sums separately, choose a valid frame with a positive count at the selected site and require the exact matching reservation. In a separate rehashed input at that site use `floor(remaining_body_bytes / minimum_width) + 1` with widths 32, 48 and 24 respectively, excluding the trailer. Require `MalformedFraming(Truncated)` with zero attempts there and identical prior-site trace. Also require zero attempts there for checked size overflow. Preserve the private exact-fit controls. On disposable copies move the actual reservation ahead of the remaining-body guard at one site at a time, keeping the rejection intact and running only the bounded small-count case. Require the corresponding zero-attempt assertion to fail even though the same typed rejection was returned. Restore and rerun each targeted test. Check direct decoder and same-cursor recovery separately. Record the three failures and restored passes in the delivery evidence.

Extend the same local trace to the shared length-prefixed UTF-8 reader. Identify each field and occurrence. Record actual capacity requests or owned copies based on wire length immediately where the operation occurs, including implicit allocation by string conversion. Ensure every such operation uses the observed path. Read a bounded slice and check UTF-8 before obtaining owned text. From a valid vector keep the entire action length prefix, cut its nonempty action payload one byte short, discard all following body bytes and append a freshly computed trailer. Require Truncated, the identical earlier trace and no allocation for that action. Test an exact-length invalid UTF-8 action separately for InvalidUtf8 and zero copies. With the full vector, require the exact matching field, byte count and successful ownership. In a disposable copy request that small capacity before the bounds check. Require the same truncation but failure of the action trace assertion, then restore and rerun. Keep this fourth proof separate from the three collection checks. Also check each refusal through the public decoder and both cursor states with recovery.

### Skipped mandate revocations

For FR-003 and T016 reuse the [two-hop fixture, proof endpoints and insertion controls](#competing-key-revocations-and-reader-precedence). In this series target only the root mandate ID at hop 0, role 0. Use the complete root TO actor as BY on rows 0, 1 and 3, the same unrelated Human on row 2 and the complete root FROM actor on row 4. Keep `resource.pr_number` at 42. Use the following reasons verbatim, verify each canonical ID, then test both insertion orders and each expiry variant from the key series.

| Row | Reason | Expected revocation ID |
| --- | --- | --- |
| 0 | `row-0-20` | `1edead71df4634f2021d3e9bb73051e61008c9893a2542e5532d8e54dd0466c8` |
| 1 | `row-1-2` | `4ecbb307554eafdc9b0360d547d63514fcfb85052d6f6f67229ee918274eae8b` |
| 2 | `row-2-0` | `78daa594b8c877225f541d514138abada5a73743bccd7569e0154b9431902243` |
| 3 | `row-3-24` | `a0b0011be194f05864f691376fa332301df2f7d5f9acdc819d5497b79d22653a` |
| 4 | `row-4-13` | `dbb36b6f78fd92c0b13a6c16f1c48fa3a3a67086688e9d819ac0f3be61e29f27` |

For the root role-0 query use the raw 32-byte mandate ID. Record scope 12 once as present. Consult only scope 13 for row 0, scopes 13 and 14 for row 1 and scopes 13, 14 and 15 for row 2. With no winner, finish the other five absent queries and all reached request, predicate and quota observations. Require the same v1 permit as the empty snapshot but a distinct evaluated digest. Verify both call increments with no sums. With a winner, consult 13 through 15 for only the first eligible row, retain every earlier observation and stop there. Require the v1 reason `hop 0: mandate {mandate_id} revoked by {revocation_id}` using both complete `sha256:` identifiers. Require `RevokedMandate` (9) with no groups and no later key query, request field validation, predicate or quota observations. Compare against the empty controls and verify the entire frame and tip using the independent encoder and public cursor.

The private permit preimage has 41 observations in 2,072 bytes. Each winning refusal uses 25 in 1,430 bytes, including the domain and NUL. The public frames are 367 and 272 bytes respectively, each with a single aggregate digest. Require the following exact values.

| Eligible rows after rows 0–2 | v1 receipt hash | v2 evidence digest | v2 trailer |
| --- | --- | --- | --- |
| No winner | `b04c3f8af62b37dcfdf806dddf2b9ce3d248ac78d6d63b67e818fba24c34f747` | `ed08fc7d8da18498fb984f5f49faab40179616bb5a866a9968780f5482bff546` | `5094a46da73ddc79c79219e09705ac1e533cd046916445354ee888d7c2425c2b` |
| Row 3, with or without row 4 | `b75a58b985966c50d5f986a4ef96cfbd1c13fbc83c8e135eb0527f3a4214b453` | `0d2c629d7fb5325fe96d4098a53d97c91a0c138f8f6063a34b2642f4d7dc8cba` | `8c7bba5b2fa7b254c00ec09f20d798991cbad3b2ab24d49f810353b780e91ba4` |
| Row 4 alone | `da41216fbdf39257fb42a034ffced3dad3b9114ff07c08d04428ddde72c2ae0f` | `3e6da4c2dfc8640eae4f9b58cb5c8e3cc6b4f68c4d5ac1741b0ca1a8143421d5` | `b1d8cc5fc739cef88b76d8c01770676e6735a134ee5de63d21554596ba8f2d54` |

In disposable expected inputs omit each skipped row's reached reads in turn, add the unread start for row 0, then add the unread issuer for row 1 separately. With both winners, also include the later one in error. Each variation must change the expected digest and fail the complete frame comparison. Restore and rerun.

## Shared key and competing subjects

Use T016 with the same v1 and v2 gate calls and prepared two-hop fixture as the root and leaf cases, no predecessor and empty usage. Use `test-anchor`, LocalKey and the corresponding BY signer and kind. Try all listed sets independently in both insertion orders and check the same complete outcomes. Pin statement IDs before evaluation.

- S names the shared key `ed25519:3c8d19f2`. Use the complete TO actor at hop 0 as BY, literal reason `shared-first`, effective time now +1 and proof interval [now −30, now +60]. Expect ID `da64a86133d9e65a18eb4cfe14b9a49a1c13f9b7b157847370928e4762350f3f`.
- U names the same key. Use the Human Other actor with key `ed25519:deadbeef` and empty attributes as BY, reason `shared-other`, effective time now −10 and the same proof interval. Expect ID `f829a05475df22b3c3005e5c40d7961ae2424283f3c075fe03396357d892486f`.
- M is the root mandate row 4 alone (`row-4-13`). K is the root issuer key row 3 alone (`row-3-23`). Use their original expired proof ends. Omit every other statement, including rows 0 through 2.

For Empty, S, U and S plus U, require the v1 permit with hash `b04c3f8af62b37dcfdf806dddf2b9ce3d248ac78d6d63b67e818fba24c34f747` and v2 permit with one call, no sums for each of the two distinct mandates, and 367 bytes. The two visits to the shared key have different query identities (hop 0 role 2 and hop 1 role 1). In each visit, use one scope 12 presence indicating whether the set is nonempty. For S include only scope 13 after presence. For U include 13, 14 and 15 for that ID. Repeat those values for both query identities in the private expected observation set. Compare the complete independently encoded frames and trusted tips. Drop the second visit's metadata for S and for U separately in disposable comparisons. Each must fail.

With M and K, require M despite its larger ID. The first query ends the evaluation. The key has no observations. Removing K leaves identical v1 and v2 results. Removing M instead records an absent root mandate query before reaching K. For each winner record presence, effective time, proof start and the root BY key in scopes 12 through 15. Pin the exact v1 reasons and hashes. Substitute the fixture IDs with the canonical `sha256:` prefix for each hash ID.

| Winner | v1 reason template | v1 hash | v2 refusal |
| --- | --- | --- | --- |
| M | `hop 0: mandate {root mandate ID} revoked by {M ID}` | `da41216fbdf39257fb42a034ffced3dad3b9114ff07c08d04428ddde72c2ae0f` | 9 |
| K | `hop 0: key ed25519:9b1e44a0 revoked by {K ID}` | `07dba7ccb544498cf81e762dbbd86aa50f1c68b84a2da4e468ee1d0ec94574d7` | 10 |

Both denials have zero charge groups and 272 bytes. For each set check the full reference frame and cursor completion. Only a single aggregate digest appears in the receipt. The two counts below are private test data. The preimage length includes the domain and NUL.

| Set | Observations | Preimage bytes | Evidence SHA-256 | Trailer |
| --- | ---: | ---: | --- | --- |
| Empty | 35 | 1502 | `ee33df7312c25fbfc1531038d2bd33ec50e5d26aa7e4d810c9ab99aa8a99caee` | `aaa11f4af4697b81c862008fd0b1486eb3e1cbb21e4446ce806fca37c2e1ef75` |
| S | 37 | 1684 | `5b71d649b79da1ff4de728af93e6e8139d1808b688020e7a52d3796dc9a65482` | `5327bb04a9dfea46c722e41a76c031969bf178dc523ad8d0ce5e09cf85e7b934` |
| U | 41 | 2090 | `32abd15b874a6bc113f0229f724bb2e6e00b91c45f3fe9fa37e176be172d5a25` | `76b719be029cf05a25e252dd0d23b2bb063854bb0c8343ae0e84b2569fddb6f8` |
| S and U | 43 | 2270 | `02b770c45948286f453e1bf9400166cd58bb61494e77dde55c67991936ec96d5` | `cf94d73e878bc523ee42dd343c44af8a1ca19f29995fac4ab9b8bdddf28299ac` |
| M and K | 19 | 861 | `2a647ed67c38b8e8a3c90594c09c4b63549d086aaaa564e88c41ba4efb743402` | `a96d5ae4d1f75f68dba153261bdf18c3f4993cb056804c1ed4780ad1178fdc2c` |
| K | 20 | 908 | `5add2d597bab0a40ed4c91f29715bf8bd040f7b433820af0634538e2742a8240` | `e6b1a93c10def631275cb61b6d57083f2d18da779e5fb95fb3f21dbe7c9819e1` |
| M | 19 | 861 | `2a647ed67c38b8e8a3c90594c09c4b63549d086aaaa564e88c41ba4efb743402` | `a96d5ae4d1f75f68dba153261bdf18c3f4993cb056804c1ed4780ad1178fdc2c` |

### Wire count conversion on 32-bit targets (SC-008, T006)

Run the same named codec unit test on the 64-bit verification host and on an actual 32-bit target. Use the pinned compiler, the installed `i686-unknown-linux-musl` Rust target and a runner with a 32-bit linker and runtime. Record the target pointer width and require one passing named test in each run.

```bash
cargo test --locked -p handfest-core --lib wire_count_conversion_and_recovery
rustc --print cfg --target i686-unknown-linux-musl | rg '^target_pointer_width="32"$'
cargo test --locked -p handfest-core --target i686-unknown-linux-musl --lib wire_count_conversion_and_recovery
```

Independently frame an empty-chain `PreGate` denial with the request and timestamp of the one-sum vector, zero charge groups and absent evidence. Use the existing 153-byte genesis control and a 185-byte successor linked to its trailer. In each frame replace only the chain count of zero with big-endian `0000000100000000` (`4294967296`), at byte offset 21 for genesis and 53 for the successor. Leave the rest of the body intact and recompute each trailer with the independent encoder.

| Frame | Zero-count control trailer | Overflowing count trailer |
| --- | --- | --- |
| Genesis | `51961cc9efcc96c0e4b66ec20adf89d970abde17beed8d7e1e13b44ea9eb959e` | `8c408f6233a2a0d52cf4ee18f94a48ac361ccf3e038d38876b9fe3483687eb8a` |
| Linked | `254d5f0096e1221c8ba38b441bd4f307c9c20c5a9c11978555d9dc8210f4243c` | `13ea2a5e584efee4bbdc562bd2086b846e52a836b376025cb153985b0d97470c` |

On 32-bit the real decoder must return `ReceiptError::MalformedFraming(FramingError::LengthOverflow)` at the wire-to-`usize` conversion. At the actual conversion, record the raw chain count and the conversion result in the private per-decode trace. Record the subsequent minimum-size calculation, layout checks and reservation attempts at their own sites. On 32-bit require the failed conversion of `4294967296` and no later event for that count. On 64-bit require successful conversion and a minimum size of `137438953472` bytes before `ReceiptError::MalformedFraming(FramingError::Truncated)`. Require zero chain layout checks and reservation attempts at both widths. Assert the exact error on the public decoder and cursor append at each width. Submit the malformed genesis to an empty cursor and the malformed successor to a cursor holding the zero-count genesis. Assert the original tip and version after each refusal, then accept the corresponding zero-count control on that same cursor and compare its pinned tip. In a disposable 32-bit build replace the checked conversion of the wire count with a narrowing cast. The count would wrap to the valid zero and the exact conversion refusal must fail. Restore and rerun. Keep the separate arithmetic and destination layout proofs.

#### Group and sum count conversion

Use the same two intact controls and valid trailers as in the UTF-8 test below. For SC-008 and T006 run four separate cases. At the zero-based body offset from the first header byte, replace only the chosen eight-byte big-endian count with its original value plus 2^32, retaining all payload bytes. Rehash. The sum count belongs to the first group. Remaining bytes start just after the changed count and exclude the trailer.

| Frame | Site | Offset | Original | Wire count | Remaining bytes | Minimum bytes on 64-bit | Rehashed trailer |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Genesis | groups | 175 | 2 | 4294967298 | 245 | 206158430304 | `de0b79a01d36afedbc511113eee53afd684c2e1da3719e8d6ac0233f7752e20f` |
| Genesis | sums | 223 | 2 | 4294967298 | 197 | 103079215152 | `35b0624c09a606cb364159b1d1a6fa16c20474d0bffd135f9708c972e150b005` |
| Linked | groups | 207 | 2 | 4294967298 | 201 | 206158430304 | `f2b541a98c099063951f0e9fe9fb527d07dc603f3e0b19a7b53c0831f9722798` |
| Linked | sums | 255 | 1 | 4294967297 | 153 | 103079215128 | `b79efe777d2e1a50708b1e8e5b755f2d9c93c9e469b146864c050afb2a806450` |

Observe conversion, minimum-size multiplication, destination layout and reservation separately at the selected site on the real decoder path. Match all earlier events to the control, including the group reservation for each sum trial. On i686 require failed conversion and `ReceiptError::MalformedFraming(FramingError::LengthOverflow)` before multiplication. On 64-bit require successful conversion, the exact product using width 48 for groups or 24 for sums, then `ReceiptError::MalformedFraming(FramingError::Truncated)`. On both targets require zero layout checks and zero reservations at that site. Require those exact errors for public decode and cursor append. Begin empty for Genesis and with the verified intact two-sum genesis for Linked. After refusal assert unchanged tip and version, retry the corresponding intact frame on the same cursor and require v2 and the pinned valid trailer. In disposable i686 builds narrow only the group count, then only the sum count, restoring between trials. Each wraps to the valid count and must break its own conversion assertion. Restore and rerun both targets. Preserve the independent multiplication, remaining-body and layout controls.

#### UTF-8 length conversion

In the same test independently vary the action byte length on a nonempty chain. Use the existing two-sum genesis and the one-sum successor linked to that original genesis. Keep the nine bytes of `repo.read` and every other field intact. At the specified zero-based byte offset replace just the eight-byte big-endian prefix `0000000000000009` with `0000000100000009` (4294967305). Recompute the trailer.

| Frame | Length offset | Total bytes | Valid trailer | Oversized action trailer |
| --- | ---: | ---: | --- | --- |
| Genesis | 123 | 460 | `a9ab0b08c00737638d6bf2b39d12784df317c6f382f972d2e760f17eb6128a59` | `7c9ac8c2a46e33d7d2ff0f86d2ec818ac9884882e951580ca32d5ad7f0b1b0d1` |
| Linked | 155 | 448 | `8730918ccbd731ce5c47b49b4f4c836554f574268e04b2bca8cbff892a314930` | `38e46a9787315ee10289ddba53d7ad2e9a1711297c78a76a6b70496293e41407` |

Require `ReceiptError::MalformedFraming(FramingError::LengthOverflow)` for the failed UTF-8 length conversion on i686. On 64-bit require successful conversion followed by `ReceiptError::MalformedFraming(FramingError::Truncated)` on the remaining-body check. Trace that exact length at the string reader. Neither path attempts action allocation or copying. Prior fields may already have allocated. Check public decode and append for both frames, preserving the empty or valid genesis cursor respectively. Retry the original frame on that same cursor and compare the new tip to the valid trailer. In a separate disposable i686 trial narrow only the UTF-8 length to 32 bits. It wraps to nine and must fail the refusal assertion. Restore and repeat. Keep the independent count trial.

### Destination layout boundaries (SC-008, T003 and T006)

Exercise the decoder's actual private capacity check with synthetic remaining lengths. Use each production destination element type separately, including the typed copies, plus `u8`. For each nonzero-sized T, set `m = (isize::MAX as usize) / size_of::<T>()`. The layout check must accept m and refuse m + 1 as `LengthOverflow`. Call the check directly for each T so that a larger sibling layout cannot mask that boundary. No large input, allocation or forged slice is necessary.

For each wire count also test the shared preflight with the smallest m across its destinations. At m and m + 1 use checked multiplication by the wire minimum. Where representable, supply exactly that many synthetic remaining bytes and require acceptance at m and layout overflow at m + 1. One byte less requires `Truncated` before the layout decision. When the product overflows require `LengthOverflow` at multiplication. For a 32-byte ID the first invalid array needs only `isize::MAX as usize + 1` wire bytes, representable as a size. Require zero reservation events on every rejected path and preserve the cursor. Keep real positive small reservations in the decoder trace.

### Selector precedence (SC-006, T014)

Start each row from `fixture_chain_req_facts` at 1795543290 with empty usage, no predecessor and no revocations. Change only the indicated request fields. Use `git.pr.merge` and `feedback-loop-ai/handfest` for the control. A means substitute `git.pr.close` and R means substitute `external/handfest`. K means substitute only the valid resource kind `issue`, leaving the permitting action and repository ID unchanged. Keep kind `repo` in the other rows. Use both gate pairs, implicit and explicit empty snapshots, for all rows.

| Changes | Outcome or v2 code | v1 receipt SHA-256 | Observations | Digest input bytes | Single evidence digest | v2 bytes | v2 trailer |
| --- | --- | --- | ---: | ---: | --- | ---: | --- |
| None | Permit | `b04c3f8af62b37dcfdf806dddf2b9ce3d248ac78d6d63b67e818fba24c34f747` | 35 | 1502 | `ee33df7312c25fbfc1531038d2bd33ec50e5d26aa7e4d810c9ab99aa8a99caee` | 367 | `aaa11f4af4697b81c862008fd0b1486eb3e1cbb21e4446ce806fca37c2e1ef75` |
| A | 14 | `29d77bfbe40626b962d6c6154f510d384e8dee07343b22e696371370294474f3` | 24 | 910 | `d5417581485d1501ba5922efac5663da8b6c170ed977e480675feb650e850d6f` | 272 | `a026e20c422128824646391881801e531c2c39eeb5f3a2e00f189b115e1aa999` |
| R | 15 | `dc1587c3adb023f9cb8c09d3380a9df46f965702f18c54a5fd1d3dcec0d8f4f0` | 24 | 902 | `a66419b69ab3d57e70fa6a559f5087fc0709fbec259b8ea72381159a2ac54dbc` | 264 | `00ca941dec80f08456311b28645ec3189c72d8598f7c2ded290d574e1fde29e5` |
| A and R | 14 | `fa9537873bc01a67cc0415d7007fc14d607895458cd0e0bc2c4bfbdf425022b6` | 24 | 902 | `135b9e121b10989f2f80166435333d9efc7c74d0f6bd89eaf312484159dc9e02` | 264 | `c0f57cc9f05fde46c52d6cee3f06ea6cdff548b7a929b4726029af54a682ea17` |
| K | 15 | `fcc6fdac39327222739c64f10b978b96a943481813b42807477be35d2fe6b83e` | 24 | 911 | `fd9d88bfaa571f5e9ddff5ba37ca901e6de35630cb5398a519b8797a88965418` | 273 | `425a492a956949ce8921b469c54da34918968dc55b1816b61209b95afbc13f43` |

For K alone require `hop 0: resource 'issue "feedback-loop-ai/handfest"' not matched`. The only selector difference from Permit is the kind. In a separate disposable copy omit just the kind equality. Require the K assertion to fail, then restore and repeat. For A alone and A with R require exactly `hop 0: action 'git.pr.close' not allowed`. For R alone require `hop 0: resource 'repo "external/handfest"' not matched`. The four denials include the reached inputs at scopes 0 through 11 and all six absent revocation queries at scope 12. None reach predicates or quota reads. Encode the action, resource kind and ID even on the combined miss. Compare each complete frame from the independent encoder with production, verify the reader consumes just that frame and require zero groups for each denial. The control charges one call and no sums per mandate. In a disposable copy reverse only the action and resource selector checks. The double miss must fail the precedence assertion while the three isolated misses still pass. Restore and rerun.

### Layout checks during actual decoding (SC-008, T003 and T006)

Retain the synthetic size boundaries. Also decode a valid nonempty one-sum vector through the real reader with the private per-decode trace. Identify the actual layout calculation by destination kind, wire field and occurrence. Record the count and concrete element size immediately at the layout operation, and each actual reservation or copy separately. Build the expected site list independently from the vector and allocation design. Include IDs, raw and typed groups and sums, every length-prefixed string that becomes owned, and repeated allocation guards on later conversions. Assert exact trace order and values. For each count check all corresponding raw and typed layouts before its first allocation. Verify full successful decoding without injection and unchanged public behavior.

For each expected layout site in turn, use a test-only local override of that calculation's result. Substitute a real failing array layout result for its actual T, using the first invalid count for T. Keep the small count in the frame and at the reservation boundary. Check the real public error path through the same decoder with this private seam. Require precisely the targeted visit, `LengthOverflow`, no allocation or copy at the failed destination or beyond it, and no advance of the public cursor. Earlier valid allocations at other sites may already have occurred. Replay without the failure and require recovery on the same input. In disposable copies independently bypass each layout check or ignore its result, keeping ordinary sizes small. Require the corresponding injection assertion to fail before accepting the change. Restore between trials. No global mutable state or public testing API.

### Child selector refusal (SC-006, T014)

Repeat the unmodified selector control with only the repository ID changed to `feedback-loop-ai/other`. Both allow the action and the root's ON pattern accepts the repository. The child alone refuses it. Through both gate pairs require exactly `hop 1: resource 'repo "feedback-loop-ai/other"' not matched`, v1 hash `c5c39aa97ca7f50e6bbb5dffa0a7464b0254881bab9dcefa7650519789be8753`, code 15 and zero groups. Add only the root's two predicate clock reads, author, CI status and call prior to the 24 selector-denial observations with the changed request. The 29 observations yield 1173 input bytes and single digest `da4b36fe9677e5386c108c945e841b972a784cd2ca6a572124861762bd2df125`. Compare the entire independently encoded 269-byte frame and trailer `a8725c8fb6459dbdffd8c286055b50dd72a17cbe793fb3bc8730786fdbda36ce`, then verify the public read. Reusing the root resource selector at every hop must fail this case. Restore and rerun.

### Repeated key with a change in authority (SC-007, T016)

Reconstruct [the cyclic delegation fixture](../../crates/handfest-core/tests/revocation_tests.rs#L677) as test inputs. Alice grants to Bob, who grants to Alice. Keep the original proof endpoints, actor kinds and names, empty limits, one then zero remaining hops and `local-ed25519` anchor. Root and child IDs are `02bb8b493201f75dbaeac431b1480fd140c39e2fdb2d879d907f2d04a036ec0d` and `31c99e1ca1aed91b580b7b4f185d80f205dbc93aa35ac9db13047fe23034faa6`. Bob revokes Alice's key with no reason at E = 1795701600. Proof starts at E and ends at E + 60. The revocation ID is `3a68c344cdfead3ba5bf183292f2b2a438742d8cc5536fcd988dc95653fc50d4`. Use Alice's key as request actor, `git.pr.merge` on `repo` with ID `feedback-loop-ai/handfest`, empty facts and usage and no predecessor. Run the explicit-snapshot v1 and v2 gates.

Include the same matched key revocation at hop 0 issuer and hop 1 grantee. Keep the other four subject queries absent. At E − 1 both hits read only effective time after match presence. Both hops pass and charge one call each, no sums. At E and E + 60 each hit also reads proof start and the revoker key. Bob lacks authority at the first visit and wins at the second. Stop there before the action and resource validation reads. Require exactly `hop 1: key ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa revoked by sha256:3a68c344cdfead3ba5bf183292f2b2a438742d8cc5536fcd988dc95653fc50d4`, v2 code 10 and zero groups for both denials. Verify complete independently encoded bytes and public decoding in every row. Deleting either observed visit or treating authority as global to that key must break the comparisons.

| Time | v1 SHA-256 | Observations | Digest input bytes | Single evidence digest | v2 bytes | v2 trailer |
| --- | --- | ---: | ---: | --- | ---: | --- |
| E − 1 | `5af3fb827d777f49723f38337c81b4150fdfaa1123043a6af1b5ab5d4c18016f` | 26 | 1600 | `0a2ec52325caf37ec90b2daab93b2df044e33e7efe42694967e5aec9cf228510` | 423 | `be31d2fe8167fc7992a49b6e4921bf1870e80ad02f6854ead53985ce15e16358` |
| E | `91d5b30dbb4746dd105d1ef948cf1ad6f086fe75698426932f3e5b576f1df1da` | 27 | 2247 | `50bf22a83790f52e448ec301bdcc7b9e166906bf655a0aa3dc7267c297273790` | 328 | `9a02473d085f7637bfbea59785fa6182c2e169c6c064e9733a5cf739d1df399e` |
| E + 60 | `5427f55820dee26600e57858d251a40c81a1dfd01b1e4b7d20b1b0f8ecee62f1` | 27 | 2247 | `b6ed9e3b649933fe73dce18a240327d02734041b0ef6531a23874e8fe999d0c0` | 328 | `ab116da85ef1896c96f52b5d0c3b3f67508d2aaac92bd8e249c47cc5693ee88c` |

### Child action refusal (SC-006, T014)

Change only the root ALLOW to `git.pr.merge, git.pr.close` in the original successful selector pair. Rebuild the child with the new parent ID, keeping its merge-only ALLOW. Require root ID `636a854efc56e4f4f17355e5fde5ebd13d94c135a1d80f8f34990b285e385a9d` and child ID `a46906f04e1e6974800df458f6193a7838e345540abff9f654b56c869707cbde`. Request `git.pr.close` on `repo` with ID `feedback-loop-ai/handfest`. Keep the same facts, clock, proofs, no prior usage, no predecessor and empty revocations. Through both gate pairs require v1 `hop 1: action 'git.pr.close' not allowed` with hash `bfd6ed0a2f1a91f3fdbccf44bddde7a0b50ccda1459636444e2ef9ef07ea65a0` and v2 code 14 with no charge groups. Rebuild the same reached observations as for the child repository refusal with the two changed IDs everywhere and the new action and repository. Stop before child predicates or quota. The 29 observations yield 1,176 preimage bytes and one digest `039d57b82949e216b09ce1866cb01a4c7b6f5fa9a7f31a56ade51175ce9d7f9d`. Compare the entire independent 272-byte frame and tip `09a548e3cbfa03830726014dcb05c9ef012d2f5603c66a77d509cefa8bb32ea5` via the public reader and cursor.

Restore only the request action to merge. Require both permits, the two ordered charges, v1 hash `7dec93ab78aae6737f87bf25e74fed50a50f385f369478b917a14ef51571ff6c` and the independently built 367-byte v2 frame with tip `2db61f919a87d42d0ef24c61735b1d08c4ae81e338ac3e4974d1e8865d1291f1`. Show that consulting the root ALLOW for the child breaks the refusal. Restore and rerun.

### Body exhaustion and charge diagnostics (FR-004, FR-005, T006)

Take the 416-byte genesis vector and insert one 00 byte after the last body field, before the trailer. Replace the trailer with the independently calculated SHA-256 of the entire extended body, `6a4ea5a7365c2bc8c9006fc8f0af8971dc8f2e7bd7b7f4ada16b926b5d6eab5c`. Also test the extended body with the original trailer `e039f002e538473ad84ac0db33fe989a2e3b85cc9563b264397bc4f75cfc2f26`. For each of these 417-byte cases require `ReceiptError::MalformedFraming(FramingError::TrailingBytes)` on decode and cursor append. Pin `trailing bytes in receipt body` for the nested discriminator and `malformed receipt framing: trailing bytes in receipt body` for the returned error from each reader with each trailer. Check unchanged empty state, then append the unmodified genesis on that cursor and match its trusted tip. In separate disposable controls omit the exhaustion check or compare the checksum before testing exhaustion. Each must break one of these assertions. Restore and rerun.

In the one-sum grammar table add two separately rehashed rows, changing only the unit to `private.unit109` or the field to `resource..private_field109`. Test each through decode and append. Require `InvalidChargeKey` with the respective unit or field discriminator and exact display `invalid charge unit` or `invalid charge field`. Require no source on the receipt error. Check Display, Debug and the entire source chain, including any wrapper, for absence of the input, distinctive marker and nested validation output. Compare diagnostics to the earlier bad.unit or resource..amount case of the same kind. Keep the cursor empty and check successful recovery and tip with the valid original. For the other grammar refusals require no source on InvalidReceiptField and compare fixed diagnostics across two inputs per discriminator, keeping the refusal and permitted-denial cases distinct. Show that retaining or printing either input-bearing charge error breaks its own check, then restore.

### Matched child mandate

For SC-006 and T016 retain the [three-hop chain and complete request](#middle-issuer-revoking-the-leaf-key) at 1795701600. Require the exact empty-snapshot permit there first. As in [the prepared child case](../../crates/handfest-core/tests/revocation_tests.rs#L468), replace only the snapshot with a single statement from Alice targeting the mandate at hop 1. Use no reason, effective time 1795701600 and her matching local proof starting then and ending 3600 seconds later. Require canonical revocation ID `sha256:7d308f221a38a7269db43cbc08e25cfaa461e496c15d9746991e93ced6ccbc90`. Assert the public revocation check returns `DenyReason::MandateRevoked` at hop 1 with the child ID and that revocation ID. Require the complete v1 reason `hop 1: mandate sha256:5f292b6b63f5515d509a6349b252521353e33ceb7df0ba9b6d7d3a4e2df0297b revoked by sha256:7d308f221a38a7269db43cbc08e25cfaa461e496c15d9746991e93ced6ccbc90`, verified v1 hash `82f1c50e8beab96745889d90c9a992a5a75b15cba7851844f9faf2a25dec5d3c`, and v2 `RevokedMandate` code 9 with no groups.

Use the independent encoder to construct all 28 observations from those fixed inputs before evaluating. Keep scopes 0 and 2, scopes 1 and 3–7 at each of the three validated hops, and actor scope 8. Scope 12 is absent at hop 0 for each of roles 0, 1 and 2 under their specific subjects. Only the query (hop 1, role 0, raw child mandate ID) has Boolean true. Use those exact key bytes followed by the raw revocation ID for scopes 13 and 14 with timestamps 1795701600 and scope 15 with Alice's key. Stop before either child key query, every hop 2 query and request scopes 9–11. Require a 1617-byte preimage and digest `0342b63fd6481e9b3515cb8b51bd16d4603afb34d9a71a312089eecd144c70bb`. Compare all 360 frame bytes with the independent encoding, read the fields, append the verified genesis and compare the stored trailer and trusted tip to `7afcbf5dfd0b1baf1707448361f1d13ad847f87e659277db8c67fbeb0d70ef3d`. In a disposable copy encode only the matched role-0 hop as zero. The child digest and frame comparison must fail even with unchanged denial and passing matched-root controls. Restore and rerun.

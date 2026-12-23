# Verify HF-908 locally

## Setup

Run from the repository root on `delivery/131-hf-908`, after implementation, in one shell session. Use the toolchain in [rust-toolchain.toml](../../rust-toolchain.toml) and the locked dependencies. If either is unavailable, stop and report it.

```bash
set -eu
repo=$(git rev-parse --show-toplevel)
f=crates/handfest-core/tests/gate_tests.rs
t=gate_wide_integer_interval_attenuation
work=$(mktemp -d)                                  # disposable copies, outside the tracked tree
export TMPDIR=$(mktemp -d /dev/shm/hf908.XXXXXX)   # test files in memory, short socket paths
for pair in head:HEAD orig:4249a889408b9f2110709732e0317b3adf9f0322 \
    p104:552f6662922a54398e3e20124a4b0cbf60648f4e p107:d019384f8c525799eda24d2c3949e63fba760fce; do
  mkdir "$work/${pair%%:*}"
  git -C "$repo" archive "${pair#*:}" | tar -x -C "$work/${pair%%:*}"
done
in_copy() { name=$1; shift; (cd "$work/$name" && CARGO_TARGET_DIR="$work/$name.target" cargo "$@"); }
restore() { git -C "$repo" show "HEAD:$f" > "$work/head/$f"; }
```

Each copy has its own target directory. Cargo detects changes by modification time, so restore by writing content as `restore` does, never with `cp -p` or `mv`.

## Exact regression and named tests

```bash
for flags in "" --all-features --no-default-features; do
  out=$(cargo test -p handfest-core --locked $flags --test gate_tests "$t" -- --exact)
  printf '%s\n' "$out"
  printf '%s\n' "$out" | grep -q 'test result: ok\. 1 passed; 0 failed; 0 ignored'
done
cargo test -p handfest-core --locked --lib evidence::tests::hf107_          # 3
cargo test -p handfest-core --locked --test evidence_tests                  # 24
cargo test -p handfest-core --locked --lib interval_probe_counts            # 12
cargo test -p handfest-core --locked --lib discrete_count_contract          # 3
cargo test -p handfest-core --locked --test lattice_tests lattice_bounded_  # 4
```

## Original failure and parent tests

In `$work/head/$f`, replace the `bind` closure with the HF-104 literal:

```rust
    let bind = |ast: HandfestAst, assurance| VerifiedMandate {
        proof: proof_for(
            &ast,
            assurance,
            "2026-11-24T17:00:00Z",
            "2026-11-25T02:00:00Z",
        ),
        ast,
    };
```

```bash
if in_copy head test -p handfest-core --locked --test gate_tests --no-run; then exit 1; fi
restore
in_copy head test -p handfest-core --locked --test gate_tests   # 28 passed
in_copy p104 test -p handfest-core --locked --test gate_tests   # 28 passed
in_copy p107 test -p handfest-core --locked --test gate_tests   # 27 passed
```

## Comparison with the HF-104 definition

In both `$work/orig/$f` and `$work/head/$f`, insert these lines directly after the test's `let (verdict, receipt) = authorize(...)` line:

```rust
        let pairs: Vec<_> = chain.iter().map(|m| (&m.ast, &m.proof)).collect();
        println!("OBS {upper} {:?}", (&pairs, &req, &facts, &usage, now,
            verify_chain_runtime(&chain, &req.actor_key, now), &verdict, &receipt));
```

```bash
observe() {  # copy name, output file
  in_copy "$1" test -p handfest-core --locked --test gate_tests "$t" -- --exact --nocapture > "$work/run.log"
  grep -q '1 passed; 0 failed; 0 ignored' "$work/run.log"
  grep -o 'OBS .*' "$work/run.log" > "$work/$2"
  test "$(wc -l < "$work/$2")" -eq 2
}
observe orig orig.obs
observe head head.obs
diff "$work/orig.obs" "$work/head.obs"
```

Then, in `$work/head/$f` only, change this test's `"2026-11-25T02:00:00Z"` to `"2026-11-25T02:00:01Z"` and run:

```bash
observe head moved.obs
if diff -q "$work/orig.obs" "$work/moved.obs"; then exit 1; fi
restore
```

## Controls

Make one row's edit in `$work/head/$f`, inside this test only, run the command below, record the panic, then `restore` and run it again to a pass.

```bash
in_copy head test -p handfest-core --locked --test gate_tests "$t" -- --exact
```

| Control | Replace | With | Required failure |
| --- | --- | --- | --- |
| Wide outcome | `(1_000_000_000, Err(failure))` | `(1_000_000_000, Ok::<(), RuntimeChainError>(()))` | The `verify_chain_runtime` assertion. An unused-variable warning is expected. |
| Narrow verdict | `Ok(()) => Verdict::Permit,` | `Ok(()) => Verdict::Deny { reason: "control".into() },` | `assert_eq!(verdict, expected_verdict)` |
| Ordered identities | `[parent_id, child.mandate_id()]` | `[child.mandate_id(), parent_id]` | `assert_eq!(receipt.chain_ids, ids)` |
| Parent evidence | `bind(parent, AssuranceLevel::QualifiedQes)` | `attach(bind(parent, AssuranceLevel::QualifiedQes))` | Added assertion, `upper 1000000000`, left `[true, false]` |
| Wide-child evidence | `bind(child, AssuranceLevel::LocalKey)]` | `if upper == 2 { bind(child, AssuranceLevel::LocalKey) } else { attach(bind(child, AssuranceLevel::LocalKey)) }]` | Added assertion, `upper 1000000000`, left `[false, true]` |
| Narrow-child evidence | `bind(child, AssuranceLevel::LocalKey)]` | `if upper == 2 { attach(bind(child, AssuranceLevel::LocalKey)) } else { bind(child, AssuranceLevel::LocalKey) }]` | Added assertion, `upper 2`, left `[false, true]` |

For the three evidence rows also append this helper to the end of the copy:

```rust
fn attach(mandate: VerifiedMandate) -> VerifiedMandate {
    use handfest_core::evidence::{
        attach_mandate, seal_mandate_evidence, AuthenticatedClaims, CheckedMandateEnvelopeView,
        EnvelopeProofView, VerifiedProperties,
    };
    let words = render_canonical(&mandate.ast);
    let proof = mandate.proof.clone();
    let view =
        CheckedMandateEnvelopeView::new(&words, EnvelopeProofView::from_proof(&proof), "aa")
            .unwrap();
    let verified = VerifiedProperties {
        user_presence: Some(mandate.ast.from().clone()),
        ..VerifiedProperties::default()
    };
    let claims = AuthenticatedClaims::default();
    let token = seal_mandate_evidence(&view, mandate.clone(), verified, claims).unwrap();
    let attached = attach_mandate(&view, token).unwrap();
    assert!(attached.has_evidence_attachment());
    assert_eq!(attached, mandate);
    attached
}
```

Each panic must name `gate_tests.rs` at the line where the required assertion starts, with no compile error. Repeat the three evidence rows after also deleting the added five-line assertion from the copy: each must pass. Finish with `restore` and a passing run.

## Test inventory

Save this outside the copies as `$repo/.brokkr/state/hf908/list.py`.

```python
import json, os, subprocess, sys

root = os.path.realpath(sys.argv[1])
env = dict(os.environ, CARGO_TARGET_DIR=root + ".target")
build = ["cargo", "test", "--workspace", "--locked", *sys.argv[2:], "--no-run", "--message-format=json"]
for line in subprocess.check_output(build, cwd=root, env=env, text=True).splitlines():
    item = json.loads(line)
    if item.get("reason") == "compiler-artifact" and item.get("executable") and item["profile"]["test"]:
        source = os.path.relpath(item["target"]["src_path"], root)
        listing = subprocess.check_output([item["executable"], "--list", "--format", "terse"], text=True)
        for name in listing.splitlines():
            if name.endswith(": test"):
                print(source, name[: -len(": test")], sep="\t")
```

```bash
export LC_ALL=C
for flags in "" --all-features; do
  for c in p104 p107 head; do
    python3 -I "$repo/.brokkr/state/hf908/list.py" "$work/$c" $flags > "$work/list.raw"
    sort -u "$work/list.raw" > "$work/$c$flags.list"
    in_copy "$c" test --workspace --locked $flags --doc -- --list > "$work/doc.raw"
    sed -n 's/ - \(.*\) (line [0-9]*).*: test$/ \1/p' "$work/doc.raw" | sort -u > "$work/$c$flags.doc"
  done
  for kind in list doc; do
    sort -u "$work/p104$flags.$kind" "$work/p107$flags.$kind" > "$work/union"
    echo "== $kind $flags: parents only"; comm -23 "$work/union" "$work/head$flags.$kind"
    echo "== $kind $flags: delivered only"; comm -13 "$work/union" "$work/head$flags.$kind"
  done
done
```

Several documentation examples can share one file and item, so also record each revision's passed count from a `--doc` run.

## Scope and gates

Set `approved` to the commit the analysis gate recorded.

```bash
git diff --numstat "$approved" HEAD -- . ':!specs/131-hf-908/tasks/handfest.md'
test "$(grep -c '^#\[test\]' "$f")" -eq 28
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
cargo check -p handfest-core --no-default-features --locked
cargo clippy -p handfest-core --no-default-features --all-targets --locked -- -D warnings
cargo test -p handfest-core --no-default-features --locked
git status --porcelain
```

## Expected results

- The exact-name run passes once in each feature mode, and the named groups report 3, 24, 12, 3 and 4 passes.
- The restored literal yields one compiler error at `gate_tests.rs:1780` about a private field, and no test runs. Restored source passes 28, and the parents pass 28 and 27.
- `diff` of the HF-104 and delivered observations prints nothing. The moved bound is detected while the test still passes.
- All six controls fail only as their row says. The three evidence edits pass without the added assertion.
- Listing differences are named. From source reading, expect these: two SSH-SK tests in `ssh_sk_tests.rs` and `main_tests.rs` exist only on the `d019384f` side because their replacements were already on main, and `ssh_sk_companion_lookup_observes_reads_at_both_entry_points` moved from `main_tests.rs` to `ssh_sk_read_observer_tests.rs`. Source counts are 968 at `552f6662`, 933 at `d019384f`, 1106 in their union and 1104 delivered. Explain any other difference before claiming completion.
- `git diff --numstat` prints only `5	0	crates/handfest-core/tests/gate_tests.rs`, every gate exits zero and the tree is clean.

# HF-909 quickstart

Run from the repository root with a populated Cargo cache and the toolchain in `rust-toolchain.toml`. Everything is offline. Record each command, its exit status and the named results.

## Setup

```bash
set -uo pipefail
export CARGO_NET_OFFLINE=true
export TMPDIR="$(mktemp -d /dev/shm/hf909.XXXXXX)"   # temporary test files stay in memory
tools="$(mktemp -d /tmp/hf909-tools.XXXXXXXX)"
logs="$(mktemp -d /tmp/hf909-logs.XXXXXXXX)"
approval="${HF909_APPROVAL:?full approval commit}"
rev="$(git rev-parse HEAD)"
strict=ssh_sk_mandate_propagates_strict_verification_errors
revocation=ssh_sk_revocation_propagates_strict_verification_errors
tests=crates/handfest-anchors/tests/ssh_sk_tests.rs
copy() { d="$(mktemp -d /tmp/hf909-copy.XXXXXXXX)"; git archive "$1" | tar -x -C "$d"; printf '%s' "$d"; }
run() { log="$logs/$1"; d="$2"; shift 2; (cd "$d" && "$@") >"$log" 2>&1; echo "$log exit $?"; }
cat >"$tools/mutate.py" <<'PY'
"""Apply one HF-909 trial defect to a disposable copy: mutate.py CASE COPY [CONTROL_TEST_FILE]."""
import re
import sys
from pathlib import Path

SRC = "crates/handfest-anchors/src/ssh_sk.rs"
TEST = "crates/handfest-anchors/tests/ssh_sk_tests.rs"
IMPORT = "use ed25519_dalek::{Signature, VerifyingKey};"
ORDINARY_IMPORT = "use ed25519_dalek::{Signature, Verifier, VerifyingKey};"
CALL = "    let parsed = verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload)?;\n"
GRANT = "    let payload = signing_payload(signed);\n"
REVOCATION = "    let payload = revocation_signing_payload(signed);\n"


def early(kind, condition):
    return f"""    if {condition} {{
        return Ok({kind}::legacy(
            header.ast,
            VerifiedAnchorProof {{
                anchor_id: signed.anchor_id.clone(),
                assurance: header.assurance,
                signer_key: header.signer_key,
                actor_kind: header.actor_kind,
                valid_from: signed.valid_from,
                valid_until: signed.valid_until,
            }},
        ));
    }}
"""


def swallow(arm):
    return f"""    let parsed = match verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload) {{
        Ok(parsed) => parsed,
        {arm}
    }};
"""


ONLY_WITH_PRESENCE = """Err(error) => {
            let parsed = parse_sshsig_blob(&sshsig_bytes).map_err(AnchorError::InvalidSignature)?;
            if (parsed.flags & SSH_SK_USER_PRESENCE_FLAG) == 0 {
                return Err(error);
            }
            parsed
        }"""
EVERY_ERROR = "Err(_) => parse_sshsig_blob(&sshsig_bytes).map_err(AnchorError::InvalidSignature)?,"
MATCHING = 'signed.anchor_id == "yubikey-ssh-sk"'


def once(text, old, new):
    if text.count(old) != 1:
        sys.exit(f"expected one match, found {text.count(old)}: {old!r}")
    return text.replace(old, new)


def unescape(literal):
    literal = re.sub(r"\\\n\s*", "", literal)
    return re.sub(r"\\(.)", lambda m: {"n": "\n"}.get(m[1], m[1]), literal)


def control(text, name):
    found = re.search(rf'let {name} = source\.replace\(\s*"((?:\\.|[^"\\])*)",\s*"((?:\\.|[^"\\])*)",?\s*\);', text)
    if not found:
        sys.exit(f"no control named {name}")
    return unescape(found[1]), unescape(found[2])


def ordinary(source, payload_line):
    start = source.index("fn verify_sshsig_blob(")
    end = source.index("\n}\n", start) + 3
    helper = source[start:end].replace("fn verify_sshsig_blob(", "fn verify_sshsig_blob_ordinary(")
    helper = once(helper, ".verify_strict(", ".verify(")
    source = once(source, payload_line + CALL,
                  payload_line + CALL.replace("verify_sshsig_blob(", "verify_sshsig_blob_ordinary("))
    return once(source, IMPORT, ORDINARY_IMPORT) + "\n" + helper


def mutate(case, source, controls):
    if case in ("normal", "suppressed", "uv_early_ordinary", "entry_early_bypass"):
        source = once(source, *control(controls, case))
        return once(source, IMPORT, ORDINARY_IMPORT) if case == "normal" else source
    act, _, defect = case.partition("-")
    line, kind = {"g": (GRANT, "VerifiedMandate"), "r": (REVOCATION, "VerifiedRevocation")}[act]
    if defect == "ordinary":
        return ordinary(source, line)
    if defect in ("early", "early-all"):
        return once(source, line, early(kind, MATCHING if defect == "early" else "true") + line)
    arm = {"swallow": ONLY_WITH_PRESENCE, "swallow-all": EVERY_ERROR}[defect]
    return once(source, line + CALL, line + swallow(arm))


REPORT_OLD = "    compact(entry) == compact(EXPECTED_ENTRY) && compact(verifier) == compact(EXPECTED_VERIFIER)\n"
REPORT_NEW = """    let entry = compact(entry) == compact(EXPECTED_ENTRY);
    let verifier = compact(verifier) == compact(EXPECTED_VERIFIER);
    eprintln!("guard grant_entry={entry} verifier={verifier}");
    entry && verifier
"""
PROBE = """
#[test]
fn hf909_probe_invalid_signature() {
    use handfest_core::evidence::EvidenceRequirement::UserPresence;
    fn bump(hex_text: &str) -> String {
        let mut bytes = hex::decode(hex_text).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        hex::encode(bytes)
    }
    let sk = SigningKey::from_bytes(&[0x71; 32]);
    let mut grant = make_signed_mandate(&sk, |spec| spec.flags = 0x05);
    grant.signature_hex = bump(&grant.signature_hex);
    let result = verify_ssh_sk_ed25519(&grant).map(|v| v.inspect(UserPresence));
    println!("probe grant {result:?}");
    let mut revocation = make_signed_revocation(&sk, |spec| spec.flags = 0x05);
    revocation.signature_hex = bump(&revocation.signature_hex);
    let result = handfest_anchors::verify_revocation_ssh_sk_ed25519(&revocation)
        .map(|v| v.inspect(UserPresence));
    println!("probe revocation {result:?}");
}
"""

if __name__ == "__main__":
    case, root = sys.argv[1], Path(sys.argv[2])
    test = root / TEST
    if case == "report":
        test.write_text(once(test.read_text(), REPORT_OLD, REPORT_NEW))
    elif case == "probe":
        test.write_text(test.read_text() + PROBE)
    else:
        controls = Path(sys.argv[3]) if len(sys.argv) > 3 else test
        source = root / SRC
        source.write_text(mutate(case, source.read_text(), controls.read_text()))
PY
```

Each trial uses its own copy and target directory. Before running, record `diff -ru` between the copy and a fresh one. Delete copies after their logs are saved.

## Baseline trials on the approval commit

The pre-join guard against the joined sources, then the unaltered pair and the four existing controls. `report` only makes the guard print its two comparisons.

```bash
d="$(copy "$approval")"; git show "552f666:$tests" >"$d/$tests"
run b0 "$d" cargo test -p handfest-anchors --locked --test ssh_sk_tests "$strict" -- --exact

for case in original normal suppressed uv_early_ordinary entry_early_bypass; do
  d="$(copy "$approval")"
  [ "$case" = original ] || python3 -I "$tools/mutate.py" "$case" "$d"
  python3 -I "$tools/mutate.py" report "$d"
  run "c-$case" "$d" cargo test -p handfest-anchors --locked --test ssh_sk_tests "$strict" -- --exact --nocapture
done

# c5: the control as it was before the join no longer builds.
git show "552f666:$tests" >"$tools/old_tests.rs"
d="$(copy "$approval")"; python3 -I "$tools/mutate.py" entry_early_bypass "$d" "$tools/old_tests.rs"
run c5 "$d" cargo build -p handfest-anchors --locked
```

The revocation gap, against every existing check:

```bash
for case in original r-ordinary r-early r-swallow r-early-all r-swallow-all; do
  d="$(copy "$approval")"
  [ "$case" = original ] || python3 -I "$tools/mutate.py" "$case" "$d"
  run "gap-$case" "$d" cargo test --workspace --all-features --locked --no-fail-fast
done
```

## Matrix and attachment probe on the delivered revision

`entry_early_bypass` is the grant early-success cell.

```bash
for case in original normal suppressed g-ordinary entry_early_bypass g-swallow r-ordinary r-early r-swallow; do
  d="$(copy "$rev")"
  [ "$case" = original ] || python3 -I "$tools/mutate.py" "$case" "$d"
  for name in "$strict" "$revocation"; do
    run "m-$case-$name" "$d" cargo test -p handfest-anchors --locked --test ssh_sk_tests "$name" -- --exact
  done
done

for case in original g-swallow r-swallow; do
  d="$(copy "$rev")"
  [ "$case" = original ] || python3 -I "$tools/mutate.py" "$case" "$d"
  python3 -I "$tools/mutate.py" probe "$d"
  run "p-$case" "$d" cargo test -p handfest-anchors --locked --test ssh_sk_tests hf909_probe -- --nocapture
done
```

## Inventories

```bash
for r in 552f666 d019384 "$rev"; do
  d="$(copy "$r")"
  for features in default all; do
    flag=""; [ "$features" = all ] && flag=--all-features
    : >"$logs/inventory-$r-$features"
    for p in core anchors ledger pep exec mcp http approver cli; do
      (cd "$d" && cargo test -p "handfest-$p" --locked $flag --color never -- --list) >"$logs/list" 2>&1 \
        || echo "LIST FAILED $r $p $features"
      awk -v p="$p" '$1=="Running"{w=$2" "$3} $1=="Doc-tests"{w="doc"}
        /: test$/{sub(/: test$/,""); print p" | "w" | "$0}' "$logs/list" \
        | sed -E 's/ \(target[^)]*\)//' >>"$logs/inventory-$r-$features"
    done
    sort -o "$logs/inventory-$r-$features" "$logs/inventory-$r-$features"
    echo "$r $features $(wc -l <"$logs/inventory-$r-$features")"
  done
done
for r in 552f666 d019384; do
  for features in default all; do
    echo "== $r to delivered, $features"
    diff "$logs/inventory-$r-$features" "$logs/inventory-$rev-$features"
  done
done
```

Name every differing line in the record with the commit responsible (`git log -S'fn NAME'`). List the SSH test file rows separately too.

## Named checks and gates

```bash
set -e
test -z "$(git status --porcelain --untracked-files=normal)"
for name in "$strict" "$revocation" \
    ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation \
    ssh_sk_signer_signs_and_verifies_revocation_via_registry; do
  cargo test -p handfest-anchors --locked --test ssh_sk_tests "$name" -- --exact
done
cargo test -p handfest-anchors --locked --test ssh_sk_tests          # HF-901 anchor fixtures
cargo test -p handfest-cli --locked                                  # HF-901 CLI fixtures and read observer
cargo test -p handfest-core --locked --no-default-features base64::tests
cargo test --workspace --locked hf107_                               # HF-107 grants and revocations
cargo test -p handfest-anchors --locked --lib --test p256_conformance p256_conformance_ \
  -- --nocapture --test-threads=1 --color never >"$logs/records" 2>&1
grep -o 'HF105 {.*' "$logs/records" | wc -l                          # 297
grep -o 'HF105 {.*' "$logs/records" | grep -c '"counts"'             # 5
cargo test -p handfest-mcp --locked --test p256_revocation_conformance

# The independently pinned HF-105 reconciliation and isolated package blocks, unchanged.
python3 - "$tools" <<'PY'
import re, sys
text = open("specs/067-hf-105/quickstart.md").read()
for heading, name in (("### Offline verifier replay", "replay"), ("### Isolated anchors package", "package")):
    block = re.search(r"```bash\n(.*?)\n```", text[text.index(heading):], re.S)[1]
    open(f"{sys.argv[1]}/{name}.sh", "w").write(block + "\n")
PY
HF105_TEST_SHA="$rev" bash "$tools/replay.sh"
HF105_TEST_SHA="$rev" bash "$tools/package.sh"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
./scripts/test-packaging.sh
git diff --numstat "$approval" "$rev" -- "$tests"                     # second column 0
git diff --name-only "$approval" "$rev"                               # only declared paths and task marks
awk 'END { print NR; exit (NR > 2000) }' "$tests"
```

The replay serializes its own record capture, as HF-105 pinned it. The suite gates keep the default parallel runner. If a command fails, run the same command in copies of `552f666` and `d019384` and record the three results separately. Do not retry to obtain a pass. If a tool is missing, record the claim as unproven. A product defect stops the delivery.

## Expected results

These are predictions until run.

| Trial | Expected |
| --- | --- |
| `b0` | Fails at the first assertion of the strict test. |
| `c-original` | Passes and prints `grant_entry=true verifier=true`. |
| `c-normal`, `c-suppressed`, `c-uv_early_ordinary` | Fail at the first assertion with `grant_entry=true verifier=false`. |
| `c-entry_early_bypass` | Fails at the first assertion with `grant_entry=false verifier=true`. |
| `c5` | Does not build: the struct literal cannot name the private evidence field. |
| `gap-original` | Passes. |
| `gap-r-ordinary`, `gap-r-early`, `gap-r-swallow` | Pass, which confirms the gap. |
| `gap-r-early-all` | Fails in `hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces` at the first revocation binding assertion of a valid fixture, with `Err(Unattached)` where `Ok(())` is expected. It stops there, before the missing-presence cases. Also fails in `hf107_revocation_adapters_refuse_header_text_and_packet`, which sees the decodable assertion `00` accepted. |
| `gap-r-swallow-all` | Fails in the HF-107 missing-presence assertions. |
| `m-original` | Both tests pass. |
| `m-normal`, `m-suppressed` | The strict test fails. With `suppressed` the revocation test also fails in its runtime assertion. |
| `m-g-ordinary`, `m-entry_early_bypass`, `m-g-swallow` | The strict test fails and the revocation test passes. |
| `m-r-ordinary`, `m-r-early` | The revocation test fails at its pin and the strict test passes. |
| `m-r-swallow` | The revocation test fails at its runtime assertion and the strict test passes. |
| `p-original` | Both acts print `Err(InvalidSignature(..))`. |
| `p-g-swallow`, `p-r-swallow` | The altered act prints `Ok(Ok(Verified))`, so attachment does not refuse it. The other act still refuses. |

If a gap trial fails where a pass is predicted, record the existing check that caught it and claim no gap for that cell. If none of the three gap cells is confirmed, leave the test file unchanged and record that the guard suffices. All gates pass with zero failed and zero newly ignored tests.

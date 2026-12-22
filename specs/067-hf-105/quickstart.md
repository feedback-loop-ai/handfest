# HF-105 verification quickstart

## Setup

After fresh independent approval, use the checkout's pinned Rust toolchain, local Cargo registry/cache and Python 3 (3.11 or newer for package checks). Run the blocks from the repository root, offline. The planned report pins the full final test SHA as its default replay input. Set `HF105_TEST_SHA` to that full SHA and run from a clean checkout at exactly that commit. During implementation, a candidate SHA used for development runs carries provisional evidence. Only a complete replay on the final test SHA qualifies. [Pinned toolchain](../../rust-toolchain.toml) · [Planned evidence record](../../docs/reference/p256-conformance.md)

Only the ten-path tests-only patch is eligible for selective reuse. Use its archive as data and run this read-only check after approval. Review the content before reusing verified fixture bytes or tests. The older candidate and preview pins remain historical references. Build the public signed specimen inventory first, including its provenance and exact signed bytes, from the [committed specimens](contracts/README.md#committed-specimens). Any missing specimen or incompatible patch hunk leaves the corresponding work pending until reviewed. [Reuse decision](spec.md#clarifications)

```bash
set -euo pipefail
export GIT_NO_LAZY_FETCH=1
patch=.brokkr/state/tasks/handfest-roadmap/HF-105-review-825/tests-only.patch
printf '%s  %s\n' 94b77708312b8d9c7a954212ac24b5690558074c0aef482532a9138d3a12b50c "$patch" | sha256sum --check
git apply --numstat "$patch" | python3 -c '
import json
from pathlib import Path
import sys
manifest = json.loads(Path("specs/067-hf-105/repos.yaml").read_bytes())
allowed = set(manifest["repos"][0]["paths"]) - {"docs/reference/p256-conformance.md"}
actual = [line.rstrip("\n").split("\t", 2)[2] for line in sys.stdin]
if len(actual) != 10 or set(actual) != allowed:
    raise SystemExit(f"unexpected reuse paths: {actual}")
print("exact ten test and fixture paths")
'
git apply --check "$patch"
```

### Replay authorization

After fresh independent approval, DSH Flash High reviews the ten-path patch and uses the approved public pre-signed specimens for new HF-105 cases. Keep verification and policy active in every trial. Run the required inherited suites unchanged, with the isolated synthetic signing and local mocks already in those tests. This scope covers the isolated anchors library, inherited SSH and CLI checks, full workspace tests and full `witness-ots` CLI suite. Record an unavailable public specimen by case ID, missing input and dependent proof. A filtered, compile-only or historical result leaves the corresponding full-suite proof open. [Recorded clarification](spec.md#clarifications) · [Affected commands and evidence](plan.md#approved-scope-for-inherited-offline-replay)

### Pre-retention provenance

Run the staged-byte check from the repository root before retaining any upstream file. It reads the story's offline input package and checks both named members directly against the NIST archive. Define the shell function and run it without arguments for this step. Keep the function available in the same shell for the later provenance replay. The successful ZIP read supplies the name for each comparison. In a disposable copy at the final test SHA, try one member at a time. Change only its manifest name and require the corresponding `provenance mismatch`. Restore, then try the incorrect path in the staged source record alone and in both records together. Require `staged archive name mismatch` in both cases. Create a fresh private, writable file for each trial copy of `sources.json`. Leave the original read-only inputs untouched. Keep the actual archive, fixture bytes and all digests fixed. Use a separate input copy for each trial, retain the exact diagnostic and restore both records for the passing check. These metadata trials are separate from the committed blob control.

```bash
check_source_bytes() {
GIT_NO_LAZY_FETCH=1 HF105_TEST_SHA="${HF105_TEST_SHA:-}" python3 - "${1:-originals}" "${2:-}" <<'PY'
from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile
import json
import os
import subprocess
import sys

stage, control_sha = sys.argv[1:]
if stage not in ("originals", "retained", "blob-control"):
    raise SystemExit(f"unknown source check stage {stage}")

source = Path(".brokkr/state/tasks/handfest-roadmap/HF-105-inputs")
dest = Path("crates/handfest-anchors/tests/fixtures/p256")
pin = json.loads((source / "sources.json").read_text())
expected = {
    "186-4ecdsatestvectors.zip": "fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752",
    "LICENSE.wycheproof": "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",
    "NIST-source.txt": "3d128acec102e41972e236d5be041cd8db49cb1be9cea17cc1b0d86a60d4e519",
    "NIST-terms.txt": "ddd140b4ee0b1ed0e12bb163e99a16c5b910c682282156a28041fcd683249acd",
    "Readme.txt": "4f82fd967392f327e29db9318643379cedb760dfea73c249b4f9a1ffd09bb0c8",
    "SigVer.rsp": "e9841c3d12e323042751460d0b8ef4bc59c2640105ec7da4852775f80ab10191",
    "ecdsa_secp256r1_sha256_p1363_test.json": "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986"
}
if pin["wycheproof_commit"] != "c0cfeee0654850a5f407628a00381e6e685227cd" or pin["sha256"] != expected:
    raise SystemExit("source pin mismatch")
for name, digest in expected.items():
    if sha256((source / name).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"input mismatch {name}")
opened = {}
with ZipFile(source / "186-4ecdsatestvectors.zip") as archive:
    for name in ("SigVer.rsp", "Readme.txt"):
        exact = f"186-4ecdsatestvectors/{name}"
        matches = [item for item in archive.infolist() if item.filename == exact]
        if len(matches) != 1:
            raise SystemExit(f"expected exactly one archive member {exact}")
        entry = matches[0]
        if archive.read(entry) != (source / name).read_bytes():
            raise SystemExit(f"archive member mismatch {name}")
        opened[name] = entry.filename
        if pin["sources"][name] != opened[name]:
            raise SystemExit(f"staged archive name mismatch {name}")
        print(f"verified {opened[name]}")
print("matched seven staged files and both NIST archive members")
if stage == "originals":
    sys.exit(0)


def git(*args):
    return subprocess.check_output(["git", *args])


test_sha = os.environ["HF105_TEST_SHA"]
head = git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
if stage == "blob-control":
    if head != control_sha or head == test_sha:
        raise SystemExit(f"expected distinct disposable revision {control_sha}, observed {head}")
    if git("rev-list", "--parents", "-n", "1", head).decode("ascii").split() != [head, test_sha]:
        raise SystemExit("disposable blob control must be a direct child of the final test revision")
    changed = git("diff", "--no-renames", "--name-only", "-z", test_sha, head)
    fixture = dest / "nist-cavp-fips186-4-sigver.rsp"
    if changed != os.fsencode(fixture) + b"\0":
        raise SystemExit("disposable blob control must change only the committed NIST fixture")
    print(f"Disposable blob-control revision {head}, base {test_sha}", flush=True)
elif head != test_sha:
    raise SystemExit(f"expected HF105_TEST_SHA, observed {head}")


def committed(path):
    return git("cat-file", "blob", f"{head}:{path.as_posix()}")


def unique_object(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise SystemExit(f"duplicate manifest key {key!r}")
        record[key] = value
    return record


def same(label, actual, wanted):
    if actual != wanted:
        raise SystemExit(f"provenance mismatch for {label}")


manifest = dest / "manifest.json"
manifest_bytes = manifest.read_bytes()
suites = json.loads(manifest_bytes, object_pairs_hook=unique_object)["suites"]
nist = suites["nist_sigver"]["source"]
wycheproof = suites["wycheproof_p1363"]["source"]
same("nist_sigver.source.archive_sha256", nist["archive_sha256"], expected["186-4ecdsatestvectors.zip"])
same("nist_sigver.source.readme_sha256", nist["readme_sha256"], expected["Readme.txt"])
same("nist_sigver.source.member", nist["member"], opened["SigVer.rsp"])
same("nist_sigver.source.readme_member", nist["readme_member"], opened["Readme.txt"])
same("wycheproof_p1363.source.revision", wycheproof["revision"], pin["wycheproof_commit"])
corpus = "ecdsa_secp256r1_sha256_p1363_test.json"
same("Wycheproof corpus path", wycheproof["corpus_path"], f"testvectors_v1/{corpus}")
same("Wycheproof corpus blob", wycheproof["corpus_blob_id"], "d5c41c1d498a69f81e9ddf49bc217217e1ccc2b8")
same("Wycheproof license path", wycheproof["license_path"], "LICENSE")
same("Wycheproof license blob", wycheproof["license_blob_id"], "7a4a3ea2424c09fbe48d455aed1eaa94d9124835")
verified = []
for suite_id, name, filename, prefix in (
    ("nist_sigver", "SigVer.rsp", "nist-cavp-fips186-4-sigver.rsp", ""),
    ("wycheproof_p1363", corpus, corpus, ""),
    ("wycheproof_p1363", "LICENSE.wycheproof", "LICENSE.wycheproof", "license_"),
):
    meta = suites[suite_id]["source"]
    same(f"{suite_id}.source.{prefix}file", meta[prefix + "file"], filename)
    original = (source / name).read_bytes()
    retained = dest / filename
    data = retained.read_bytes()
    if data != original or sha256(data).hexdigest() != expected[name]:
        raise SystemExit(f"retained file mismatch {name}")
    blob = committed(retained)
    if blob != original or sha256(blob).hexdigest() != expected[name]:
        raise SystemExit(f"retained Git blob mismatch {name}")
    for field in (prefix + "sha256", "upstream_" + prefix + "sha256"):
        same(f"{suite_id}.source.{field} ({name})", meta[field], expected[name])
    verified.append((name, expected[name]))
same("manifest at checked revision", manifest_bytes, committed(manifest))
if stage == "blob-control":
    raise SystemExit("disposable blob control unexpectedly passed")
print("Final test revision", head)
for name, digest in verified:
    print(name, digest, "working copy and raw Git blob match")
PY
}
check_source_bytes
```

For NIST, inspect the staged source extract, the verified archive readme, the `SigVer.rsp` header and the terms extract. Record the source attribution, the applicable non-SRD notice including the foreign copyright caveat, and any third-party terms before retaining the member. For Wycheproof, set `HF105_WYCHEPROOF_CHECKOUT` to independently held offline Git material containing the pinned commit. The supplied bare repository `.brokkr/state/tasks/handfest-roadmap/HF-105-inputs/wycheproof.git` is that material. Resolve the corpus and license as paths in that commit and compare their raw bytes with the staged originals before copying or reusing either file. Inspect the pinned license, attribution and any applicable notices before copying. The Git tree listing helps locate notices. Record the specific commit, blob, byte-comparison or attribution evidence that is unavailable and keep the affected retention pending and the suite open. [Research](research.md)

```bash
set -euo pipefail
export GIT_NO_LAZY_FETCH=1
pin=c0cfeee0654850a5f407628a00381e6e685227cd
corpus=ecdsa_secp256r1_sha256_p1363_test.json
inputs=.brokkr/state/tasks/handfest-roadmap/HF-105-inputs
git -C "$HF105_WYCHEPROOF_CHECKOUT" cat-file -t "$pin" | grep -Fx commit
test "$(git -C "$HF105_WYCHEPROOF_CHECKOUT" rev-parse --verify "$pin:testvectors_v1/$corpus")" \
  = d5c41c1d498a69f81e9ddf49bc217217e1ccc2b8
test "$(git -C "$HF105_WYCHEPROOF_CHECKOUT" rev-parse --verify "$pin:LICENSE")" \
  = 7a4a3ea2424c09fbe48d455aed1eaa94d9124835
git -C "$HF105_WYCHEPROOF_CHECKOUT" show "$pin:testvectors_v1/$corpus" | cmp - "$inputs/$corpus"
git -C "$HF105_WYCHEPROOF_CHECKOUT" show "$pin:LICENSE" | cmp - "$inputs/LICENSE.wycheproof"
git -C "$HF105_WYCHEPROOF_CHECKOUT" ls-tree --name-only "$pin"
git -C "$HF105_WYCHEPROOF_CHECKOUT" ls-tree -r --name-only "$pin" |
  awk 'tolower($0) ~ /(^|\/)(license|notice|copying|copyright)([.]|$)/'
```

With fixture-local Git byte preservation in place, retain each source after its original-byte and attribution checks pass. The NIST copy is byte-identical to the inspected archive member. The Wycheproof copy retains the corpus and license from the same commit.

```bash
set -euo pipefail
inputs=.brokkr/state/tasks/handfest-roadmap/HF-105-inputs
fixtures=crates/handfest-anchors/tests/fixtures/p256
cp "$inputs/SigVer.rsp" "$fixtures/nist-cavp-fips186-4-sigver.rsp"
cp "$inputs/ecdsa_secp256r1_sha256_p1363_test.json" "$inputs/LICENSE.wycheproof" "$fixtures/"
```

### Final provenance replay

From the clean final test-code commit, run `check_source_bytes retained`, the pinned Git comparisons, and the attribution and terms inspection. These steps read the checkout and raw committed blobs directly. Run the earlier copy commands only for initial retention. Match the printed full SHA to the recorded test revision and retain all three checksum lines. Independently enumerate the source IDs and reconcile source order, case expectations, per-ID exclusions and both count equations. [Planned evidence record](../../docs/reference/p256-conformance.md)

In disposable copies, remove one retained file, change a byte in another, and substitute an incorrect `upstream_license_sha256` while keeping the retained license digest and bytes intact. Require the exact input or source field from the replay and the focused Rust integrity check. Confirm the replay leaves each changed or missing input as found, then restore it and prove success. Preserve source, terms, hashes, local companion provenance and unavailable evidence in the reference record.

For the raw-blob control, start at the clean final test revision with the staged originals available. The local clone receives explicit copies of the verified inputs that Git omits. Keep `HF105_TEST_SHA` at the final test revision throughout. Record the disposable child SHA with the exact blob refusal, then retain the restored pass at the final SHA. Only the clone's NIST Git blob changes during the trial. The scratch directory may be on a different mount from the checkout, so the clone copies objects with `--no-hardlinks`. `git clone --local` hard-links them and fails with `Invalid cross-device link` there. Every disposable Git control runs under `set -euo pipefail` and confirms that its top level is the scratch clone before its first Git write.

```bash
(
set -euo pipefail
export GIT_NO_LAZY_FETCH=1 HF105_TEST_SHA
test "$(git rev-parse --verify HEAD)" = "$HF105_TEST_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
check_source_bytes retained
inputs=.brokkr/state/tasks/handfest-roadmap/HF-105-inputs
fixture=crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp
trial=$(mktemp -d)
trap 'rm -rf -- "$trial"' EXIT
git clone --no-hardlinks --no-checkout -- "$PWD" "$trial/checkout"
mkdir -p "$trial/checkout/$inputs"
for file in sources.json 186-4ecdsatestvectors.zip LICENSE.wycheproof \
    NIST-source.txt NIST-terms.txt Readme.txt SigVer.rsp \
    ecdsa_secp256r1_sha256_p1363_test.json; do
  cp "$inputs/$file" "$trial/checkout/$inputs/"
done

cd "$trial/checkout"
test "$(git rev-parse --show-toplevel)" = "$(pwd -P)"
git switch --detach "$HF105_TEST_SHA"
cmp "$fixture" "$inputs/SigVer.rsp"
python3 - "$inputs/SigVer.rsp" "$trial/normalized.rsp" <<'PY'
from pathlib import Path
import sys

original = Path(sys.argv[1]).read_bytes()
normalized = original.replace(b"\r\n", b"\n")
if normalized == original:
    raise SystemExit("NIST source has no CRLF to normalize")
Path(sys.argv[2]).write_bytes(normalized)
PY
mode=$(git ls-tree --format='%(objectmode)' HEAD -- "$fixture")
blob=$(git hash-object -w --stdin < "$trial/normalized.rsp")
git update-index --cacheinfo "$mode,$blob,$fixture"
tree=$(git write-tree)
control_sha=$(GIT_AUTHOR_NAME='HF-105 fixture control' GIT_AUTHOR_EMAIL='fixture@example.invalid' \
  GIT_COMMITTER_NAME='HF-105 fixture control' GIT_COMMITTER_EMAIL='fixture@example.invalid' \
  git commit-tree "$tree" -p "$HF105_TEST_SHA" -m 'Normalize only the disposable NIST fixture blob')
git update-ref --no-deref HEAD "$control_sha" "$HF105_TEST_SHA"
cmp "$fixture" "$inputs/SigVer.rsp"
if check_source_bytes blob-control "$control_sha" > "$trial/blob-check.log" 2>&1; then
  exit 1
fi
cat "$trial/blob-check.log"
grep -Fxq "Disposable blob-control revision $control_sha, base $HF105_TEST_SHA" "$trial/blob-check.log"
grep -Fxq 'retained Git blob mismatch SigVer.rsp' "$trial/blob-check.log"
cmp "$fixture" "$inputs/SigVer.rsp"
test "$(git rev-parse --verify HEAD)" = "$control_sha"

git switch --discard-changes --detach "$HF105_TEST_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
check_source_bytes retained
)
```

### Offline verifier replay

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
test -z "$(git status --porcelain --untracked-files=normal)"
test "$(git rev-parse HEAD)" = "$HF105_TEST_SHA"
printf 'Final test revision %s\n' "$HF105_TEST_SHA"
checks=$(mktemp -d)
trap 'rm -rf -- "$checks"' EXIT

for pass in 1 2; do
  cargo test --offline --locked -p handfest-anchors --lib --test p256_conformance p256_conformance_ \
    -- --nocapture --test-threads=1 --color never 2>&1 | tee "$checks/run-$pass"
done

python3 - "$checks" <<'PY'
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SystemExit(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


runs = Path(sys.argv[1])
fixtures = Path("crates/handfest-anchors/tests/fixtures/p256")
suites = json.loads((fixtures / "manifest.json").read_bytes(), object_pairs_hook=unique_object)["suites"]
sources = {
    "p256_conformance_nist_sigver": suites["nist_sigver"],
    "p256_conformance_wycheproof_p1363": suites["wycheproof_p1363"],
}
fixed = {
    "p256_conformance_fixture_integrity": {
        "nist-member-sha256": ("accept", "sha256-match"),
        "wycheproof-vectors-sha256": ("accept", "sha256-match"),
        "wycheproof-license-sha256": ("accept", "sha256-match"),
        "nist-accounting": ("accept", "accounting-match"),
        "wycheproof-accounting": ("accept", "accounting-match"),
    },
    "p256_conformance_ssh_sk": {
        "low-s": ("accept", "VerifiedMandate"),
        "high-s": ("accept", "VerifiedMandate"),
        "redundant-r": ("refuse", "InvalidSignature:redundant-r-mpint"),
        "redundant-s": ("refuse", "InvalidSignature:redundant-s-mpint"),
    },
    "p256_conformance_webauthn": {
        "low-s": ("accept", "VerifiedMandate"),
        "high-s": ("refuse", "InvalidSignature:high-s"),
        "redundant-r": ("refuse", "InvalidSignature:redundant-r-der-integer"),
        "redundant-s": ("refuse", "InvalidSignature:redundant-s-der-integer"),
        "trailing-outside": ("refuse", "InvalidSignature:der-sequence-length"),
        "trailing-inside": ("refuse", "InvalidSignature:der-trailing-bytes"),
    },
}
verdict_fields = ("status", "outcome")
denominators = {
    "p256_conformance_nist_sigver": 15,
    "p256_conformance_wycheproof_p1363": 262,
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def source_inventory():
    nist_text = (fixtures / "nist-cavp-fips186-4-sigver.rsp").read_text(encoding="ascii")
    groups = re.split(r"^\[([^\]\n]+)\][ \t]*$", nist_text, flags=re.MULTILINE)
    nist = []
    occurrence = 0
    for name, body in zip(groups[1::2], groups[2::2], strict=True):
        if name != "P-256,SHA-256":
            continue
        occurrence += 1
        labels = re.findall(r"^Result = ([PF])\b", body, flags=re.MULTILINE)
        require(len(labels) == len(re.findall(r"^Msg = ", body, flags=re.MULTILINE)),
                "independent NIST message and result inventory differs")
        nist.extend(
            (f"[{name}]/{occurrence}/{row}", "accept" if label == "P" else "refuse", None)
            for row, label in enumerate(labels, 1)
        )

    corpus = fixtures / "ecdsa_secp256r1_sha256_p1363_test.json"
    wycheproof = json.loads(corpus.read_bytes(), object_pairs_hook=unique_object)
    cases = []
    for group in wycheproof["testGroups"]:
        for row in group["tests"]:
            case_id = str(row["tcId"])
            label = row["result"]
            width = len(bytes.fromhex(row["sig"]))
            require(label in {"valid", "invalid"}, f"Wycheproof {case_id}: review source label {label}")
            if width != 64:
                require(label == "invalid", f"Wycheproof {case_id}: ineligible width exclusion")
                cases.append((case_id, "unsupported", width))
            else:
                cases.append((case_id, "accept" if label == "valid" else "refuse", None))
    require(len(cases) == wycheproof["numberOfTests"], "Wycheproof source size disagrees with enumeration")
    return {
        "p256_conformance_nist_sigver": nist,
        "p256_conformance_wycheproof_p1363": cases,
    }


source_cases = source_inventory()
count_fields = ("declared", "executed", "accepted", "refused", "unsupported")


def exclusion_reason(actual_width):
    return (f"{actual_width}-byte P1363 signature does not match the required "
            "64-byte width (two 32-byte scalars) without altering the input.")


def source_expectations(check, source):
    ids = source["case_ids"]
    inventory = source_cases[check]
    require(len(inventory) == denominators[check], f"{check} wrong independent source denominator")
    require(ids == [case_id for case_id, _, _ in inventory], f"{check} manifest differs from source order")
    for field in count_fields:
        require(field in source["counts"], f"{check} manifest counts missing field {field}")
    require(source["status"] == "verified" and not source["missing_evidence"],
            f"{check} suite remains open: {source['missing_evidence']}")
    executed = source["expectations"]
    unsupported = source["unsupported"]
    require(len(set(ids)) == len(ids) and not (executed.keys() & unsupported.keys())
            and set(ids) == executed.keys() | unsupported.keys(),
            f"{check} manifest expectation inventory mismatch")
    expected = {}
    for case_id, source_status, width in inventory:
        if case_id in unsupported:
            reason = unsupported[case_id]
            require(isinstance(reason, str) and reason.strip(),
                    f"{check} case {case_id}: missing exclusion reason")
            require(source_status == "unsupported", f"{check} case {case_id}: ineligible exclusion")
            wanted = exclusion_reason(width)
            require(reason == wanted,
                    f"{check} case {case_id}: exclusion reason expected {wanted!r}, observed {reason!r}")
            expected[case_id] = ("unsupported", wanted)
        else:
            entry = executed[case_id]
            fields = set(verdict_fields)
            require(set(entry) in (fields, fields | {"rationale"})
                    and entry["status"] in ("accept", "refuse")
                    and isinstance(entry["outcome"], str) and entry["outcome"].strip(),
                    f"{check} case {case_id}: malformed manifest expectation")
            if "rationale" in entry:
                require(isinstance(entry["rationale"], str) and entry["rationale"].strip(),
                        f"{check} case {case_id}: blank or malformed policy rationale")
            require(entry["status"] == source_status, f"{check} case {case_id}: source label disagrees with decision")
            expected[case_id] = tuple(entry[field] for field in verdict_fields)
    return expected


def replay_expectations(reviewed_sources):
    expected = {check: source_expectations(check, source)
                for check, source in reviewed_sources.items()}
    return {**expected, **fixed}


expectations = replay_expectations(sources)
for check, inventory in source_cases.items():
    for case_id, status, width in inventory:
        if status == "unsupported":
            print(f"{check} case {case_id}: source invalid, actual {width} bytes, required 64")


def verdict_mismatch(label, case_id, wanted, observed):
    return f"{label} case {case_id}: expected {wanted!r}, observed {observed!r}"


def validate_run(lines, run_label, reviewed_sources=sources):
    expected_records = replay_expectations(reviewed_sources)
    records = defaultdict(list)
    for line in lines:
        _, marker, payload = line.partition("HF105 ")
        if marker:
            row = json.loads(payload, object_pairs_hook=unique_object)
            records[row["check"]].append((row, payload))

    expected_checks = expected_records.keys()
    require(records.keys() == expected_checks,
            f"{run_label} missing checks {sorted(expected_checks - records.keys())}, "
            f"unexpected checks {sorted(records.keys() - expected_checks)}")

    validated = []
    for check, expected in expected_records.items():
        label = f"{run_label} {check}"
        rows = [row for row, _ in records[check]]
        *cases, summary = rows
        require(set(summary) == {"check", "counts"}, f"{label} missing final summary")
        require(all(set(case) == {"check", "case", "status", "outcome"}
                    and isinstance(case["case"], str) for case in cases),
                f"{label} malformed case record or duplicate summary")

        actual_ids = [case["case"] for case in cases]
        expected_ids = list(expected)
        require(actual_ids == expected_ids,
                f"{label} case inventory mismatch\nexpected {expected_ids}\nobserved {actual_ids}")

        for case in cases:
            case_id = case["case"]
            observed = tuple(case[field] for field in verdict_fields)
            require(observed == expected[case_id],
                    verdict_mismatch(label, case_id, expected[case_id], observed))

        totals = Counter(case["status"] for case in cases)
        counts = {
            "declared": len(cases),
            "executed": totals["accept"] + totals["refuse"],
            "accepted": totals["accept"],
            "refused": totals["refuse"],
            "unsupported": totals["unsupported"],
        }
        reported = summary["counts"]
        require(type(reported) is dict, f"{label} summary counts must be an object")
        for field in count_fields:
            require(field in reported, f"{label} summary counts missing field {field}")
        require(reported == counts and all(type(value) is int for value in reported.values()),
                f"{label} summary disagrees with case records")
        if check in sources:
            raw = source_cases[check]
            require(len(cases) == len(raw), f"{label} emitted count differs from raw source inventory")
            require(totals == Counter(status for _, status, _ in raw),
                    f"{label} measured dispositions differ from raw source inventory")
            require(counts == sources[check]["counts"], f"{label} manifest counts mismatch")
            require(counts["accepted"] and counts["refused"], f"{label} missing accept or refuse")
        validated.extend(payload for _, payload in records[check])

    return validated


def probe_same_count_swap(validated, check, run_label, fields):
    rows = [json.loads(payload) for payload in validated]
    left, right = sorted(
        next(index for index, row in enumerate(rows)
             if row["check"] == check and row.get("status") == status)
        for status in ("accept", "refuse")
    )
    for field in fields:
        rows[left][field], rows[right][field] = rows[right][field], rows[left][field]
    case_id = rows[left]["case"]
    observed = tuple(rows[left][field] for field in verdict_fields)
    label = f"{run_label} swap {'+'.join(fields)}"
    wanted_error = verdict_mismatch(
        f"{label} {check}", case_id, expectations[check][case_id], observed
    )
    try:
        validate_run(("HF105 " + json.dumps(row) for row in rows), label)
    except SystemExit as error:
        require(str(error) == wanted_error, f"{label}: wrong refusal: {error}")
        print(wanted_error)
    else:
        raise SystemExit(f"{label} {check} case {case_id}: same-count swap was accepted")


def probe_missing_records(validated, run_label):
    check = "p256_conformance_nist_sigver"
    rows = [json.loads(payload) for payload in validated]
    without_check = [row for row in rows if row["check"] != check]
    case_index = next(i for i, row in enumerate(rows) if row["check"] == check and "case" in row)
    without_case = rows[:case_index] + rows[case_index + 1:]
    for label, probe, expected_prefix in (
        ("missing check", without_check, f"missing checks ['{check}']"),
        ("missing case", without_case, f"{check} case inventory mismatch"),
    ):
        trial = f"{run_label} {label}"
        try:
            validate_run(("HF105 " + json.dumps(row) for row in probe), trial)
        except SystemExit as error:
            require(str(error).startswith(f"{trial} {expected_prefix}"),
                    f"{trial}: wrong refusal: {error}")
            print(str(error).splitlines()[0])
        else:
            raise SystemExit(f"{trial}: deletion went undetected")


def probe_missing_count_field(validated, run_label):
    check = "p256_conformance_wycheproof_p1363"
    rows = [json.loads(payload) for payload in validated]
    counts = next(row["counts"] for row in rows if row["check"] == check and "counts" in row)
    field_count = len(counts)
    counts["unexpected"] = counts.pop("unsupported")
    require(len(counts) == field_count, "missing-field probe must preserve count object size")
    label = f"{run_label} count replacement"
    wanted_error = f"{label} {check} summary counts missing field unsupported"
    try:
        validate_run(("HF105 " + json.dumps(row) for row in rows), label)
    except SystemExit as error:
        require(str(error) == wanted_error, f"{label}: wrong refusal: {error}")
        print(wanted_error)
    else:
        raise SystemExit(f"{label}: same-size field replacement went undetected")


def probe_exclusion_width(validated, run_label):
    check = "p256_conformance_wycheproof_p1363"
    case_id = "2"
    source = sources[check]
    original = expectations[check][case_id][1]
    require(original == exclusion_reason(66), f"{check} case {case_id}: expected 66-byte original")
    wrong = exclusion_reason(68)
    modified = {**sources, check: {**source, "unsupported": {**source["unsupported"], case_id: wrong}}}
    rows = [json.loads(payload) for payload in validated]
    row = next(row for row in rows if row["check"] == check and row.get("case") == case_id)
    row["outcome"] = wrong
    label = f"{run_label} exclusion width"
    for manifest, wanted_error in (
        (modified, f"{check} case {case_id}: exclusion reason expected {original!r}, observed {wrong!r}"),
        (sources, verdict_mismatch(f"{label} {check}", case_id,
                                   ("unsupported", original), ("unsupported", wrong))),
    ):
        try:
            validate_run(("HF105 " + json.dumps(row) for row in rows), label, manifest)
        except SystemExit as error:
            require(str(error) == wanted_error, f"{label}: wrong refusal: {error}")
            print(f"{label}: {error}")
        else:
            raise SystemExit(f"{label} {check} case {case_id}: incorrect width was accepted")
    validate_run(("HF105 " + payload for payload in validated), f"{label} restored")


for run in (1, 2):
    run_label = f"run {run}"
    lines = (runs / f"run-{run}").read_text(encoding="utf-8").splitlines()
    validated = validate_run(lines, run_label)
    probe_missing_records(validated, run_label)
    probe_missing_count_field(validated, run_label)
    probe_exclusion_width(validated, run_label)
    for check in sources:
        probe_same_count_swap(validated, check, run_label, verdict_fields)
        probe_same_count_swap(validated, check, run_label, ("outcome",))
    (runs / f"cases-{run}").write_text("\n".join(validated) + "\n", encoding="utf-8")
PY

diff -u "$checks/cases-1" "$checks/cases-2"

cargo test --offline --locked -p handfest-anchors --test p256_conformance \
  fixture_validation_ -- --test-threads=1 --format pretty --color never 2>&1 | tee "$checks/fixture-validation"
for test_name in \
    fixture_validation_rejects_wycheproof_source_metadata \
    fixture_validation_rejects_duplicate_case_id \
    fixture_validation_rejects_unknown_verdict_label \
    fixture_validation_rejects_unmatched_decision \
    fixture_validation_rejects_missing_decision \
    fixture_validation_rejects_missing_conditional_rationale \
    fixture_validation_rejects_ineligible_wycheproof_exclusion \
    fixture_validation_rejects_duplicate_raw_disposition \
    fixture_validation_rejects_invalid_suite_evidence \
    fixture_validation_rejects_inconsistent_counts \
    fixture_validation_rejects_duplicate_manifest_keys \
    fixture_validation_rejects_invalid_expected_outcome \
    fixture_validation_rejects_mismatched_source_file_identity \
    fixture_validation_binds_source_digests \
    fixture_validation_preserves_wycheproof_context \
    fixture_validation_preserves_nist_source_location_and_reason \
    fixture_validation_attributes_malformed_manifest_suite \
    fixture_validation_rejects_reordered_inventory \
    fixture_validation_rejects_label_status_mismatch; do
  grep -Fx "test $test_name ... ok" "$checks/fixture-validation"
done

digest_test=nist_explicit_digest_passes_verbatim
cargo test --offline --locked -p handfest-anchors --test p256_conformance "$digest_test" \
  -- --exact --format pretty --color never 2>&1 | tee "$checks/digest"
grep -Fx "test $digest_test ... ok" "$checks/digest"
```

The two adapter checks live in the existing adapter unit-test modules. The other three run in the conformance integration target. That target also contains the focused fixture-validation tests as top-level tests. The replay extracts the entire payload after the marker, including when libtest prefixes the first record with a test name. It verifies all five checks, their ordered inventories and the exact status and outcome by case before comparing complete payloads. Independently enumerate raw source IDs, upstream labels and Wycheproof lengths from the checksum-bound retained files. Match both ordered ID lists and independently measured lengths to the manifest and emitted records. Present the two count equations as arithmetic. The `expectations` map supplies reviewed outcomes for executed cases. The validator derives each canonical unsupported reason from the independently measured width and the required 64 bytes, and compares both the manifest reason and emitted outcome to it. In each replay an in-memory probe substitutes 68 for 66 bytes for Wycheproof case `2` in both the manifest and emitted record, then in only the emitted record. Require the exact case `2` mismatch in each trial and a passing original. Those comparisons exercise replay validation and supplement the independent Rust loader refusals. The quickstart fixes the integrity and adapter expectations. The embedded probes swap one acceptance and one refusal in each suite in each run, leaving all summaries unchanged. They also swap only the outcome values while preserving each case's status. Both swap probes must detect the incorrect verdict at an identified case. The deletion probes require the missing check or the ordered inventory mismatch. [Data model](data-model.md) · [Output contract](contracts/README.md#replay-records)

### Binding controls

Use disposable fixture inputs at the exact test commit. Record the base SHA, changed input or expected assertion, command, selected test and exact result, with passing original and restored controls. Keep every loader and verifier enabled. An exact-selector run must select the named test. A negative fixture may pass its Rust test by returning the asserted refusal. A deliberately wrong expected result must fail the comparison at the identified case. Give those observations distinct report entries. For the focused fixture checks run `cargo test --offline --locked -p handfest-anchors --test p256_conformance "$test_name" -- --exact` with the selector in the [fixture-validation contract](contracts/README.md#fixture-validation).

| Changed input or expectation | Required observation |
| --- | --- |
| Missing file, changed byte, retained or upstream digest inconsistency | `p256_conformance_fixture_integrity` names the affected file or source field. Compare read-only provenance and restore the original. |
| M03 changes the expectation for NIST case `[P-256,SHA-256]/1/4` at the Rust comparison | Run `cargo test --offline --locked -p handfest-anchors --test p256_conformance p256_conformance_nist_sigver -- --exact`. After preflight, pair the case with expected `VerifyRefuse(SignatureMismatch)` and require the exact assertion failure showing the case ID and actual `Accept`. Preserve preflight and verifier checks. Record the exact test-only assertion input change and the base SHA. Restore the original expectation and confirm acceptance. |
| Explicit digest carrying an already rehashed 32-byte value | `nist_explicit_digest_passes_verbatim` exercises both the passing original and the exact verification refusal for the changed digest. Require exact fixture errors for dual, missing or malformed digest inputs. |
| Raw duplicate key, manifest overlap, blank evidence name, missing rationale and changed source metadata | Run each focused selector with the exact source or manifest input and diagnostic in the contract. Confirm that each passing baseline uses the same loader and intact controls. |
| Same-size count field replacement | In an otherwise valid count object, replace `unsupported` with an extra field and preserve field count. Under `fixture_validation_rejects_inconsistent_counts` require the exact missing-field diagnostic naming `unsupported` at the count validation boundary and verify the restored original. The replay runs a separate recorder control against an emitted summary. Record both scopes. |
| Wycheproof cases 2 and 4 | Run `fixture_validation_rejects_ineligible_wycheproof_exclusion`. Refuse the changed label for 66-byte case 2 and the size exclusion for invalid 64-byte case 4 with the exact typed labels and lengths. Show the original decisions succeed. Omit case 2's unsupported decision and, separately, give it the wrong size reason. Require `MissingDecision` with case ID `2` and its suite in both trials. |
| Empty selected NIST group | Under `nist_explicit_digest_passes_verbatim`, require `Malformed("nist_sigver", "line 2")` for a one-line selected group with no row and separately for a next group header on line 2. Run the restored complete group. Exercise the twelve started-row cases separately. |
| All ten adapter fixtures | Assert exact verified mandate and proof field values or fully typed refusal with the production adapter intact. Archive the actual result separately from any recorder-only change. Record the public specimen, signed transcript binding and the precise tested input. |
| Changed recorder log | Require the exact missing-check, missing-case or outcome mismatch for each deletion or swap in the replay block. Those runs establish the corresponding recorder check. |

Record any part of a historical trial whose result would require changing a check as an evidence limitation. Attach fresh passing and refused fixture observations to the corresponding historical row.

### Workspace revocation proof

Run the unchanged inherited signer test and the new pre-signed emitter by separate exact selectors. The inherited test sets the fake runner to UP+UV and checks `uv_runner.calls.borrow()[0].args[5]` against `SSHSIG_REVOCATION_NAMESPACE` before verifying the revocation. The emitter verifies the [committed public revocation](contracts/README.md#committed-specimens), whose signed actor is `Valentin`, and emits the complete envelope. Compute and pin the revocation ID using SHA-256 of the UTF-8 bytes of the exact canonical text, including its final newline. Record the calculation independently of the snapshot result. Compare the emitter's object with the fixture before running MCP. The comparison uses all signed fields, including the signature bytes. Store the fixture as one public envelope. [Interface contract](contracts/README.md#workspace-and-package-revocation-proof)

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
logs=$(mktemp -d)
trap 'rm -rf -- "$logs"' EXIT
signer_case=ssh_sk_p256::tests::ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace
ssh_case=ssh_sk_p256::tests::ssh_sk_p256_presigned_revocation_emits_envelope
cargo test --offline --locked -p handfest-anchors --lib "$signer_case" \
  -- --exact --format pretty --color never 2>&1 | tee "$logs/signer"
grep -Fx "test $signer_case ... ok" "$logs/signer"
mcp_case=ssh_sk_p256_revocation_reaches_mcp_snapshot
cargo test --offline --locked -p handfest-anchors --lib "$ssh_case" \
  -- --exact --show-output --format pretty --color never 2>&1 | tee "$logs/anchor"
grep -Fx "test $ssh_case ... ok" "$logs/anchor"
python3 - "$logs/anchor" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SystemExit(f"duplicate signed object key {key!r}")
        result[key] = value
    return result


log = Path(sys.argv[1]).read_text(encoding="utf-8")
marker = "HF105-REVOCATION "
rows = [line.partition(marker)[2] for line in log.splitlines() if marker in line]
if len(rows) != 1:
    raise SystemExit(f"expected one anchor revocation, observed {len(rows)}")
fixture = Path("crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json")
actual = json.loads(rows[0], object_pairs_hook=unique_object)
expected = json.loads(fixture.read_bytes(), object_pairs_hook=unique_object)
if (type(actual) is not dict or type(expected) is not dict
        or json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True)):
    raise SystemExit("anchor and MCP signed revocations differ")
words = expected["canonical_words"]
target = "sha256:47641d53dd56806a770430f7e3af5f2d755fcc132ca20994af191486eb351207"
revocation_id = "sha256:d594a48ecde02fbe6b07f4f25286b60b37c634f2c520f2b5a276c1fcfcd4c9e9"
if ("sha256:" + sha256(words.encode("utf-8")).hexdigest() != revocation_id
        or words.splitlines()[2] != f"TARGET mandate {target}"):
    raise SystemExit("revocation text differs from the pinned ID or target")
print("revocation ID and target match the pinned canonical text")
print("anchor and MCP signed revocations match")
PY
cargo test --offline --locked -p handfest-mcp --test p256_revocation_conformance "$mcp_case" \
  -- --exact --format pretty --color never 2>&1 | tee "$logs/mcp"
grep -Fx "test $mcp_case ... ok" "$logs/mcp"
```

Record the exact ID and target from the verified snapshot and the precise cryptographic refusal for the well-framed one-byte scalar change. Check the comparison with a missing emit and a changed field in disposable inputs. Record this distinct regression outside corpus and adapter counts.

### Isolated anchors package

After independent approval, run the full extracted library suite with its existing isolated synthetic fixtures. Use the same final test SHA and a locally installed rustup toolchain matching `rust-toolchain.toml`. Build genuine Cargo archives, extract them outside the checkout and resolve the same first-party core crate from its archive through a disposable Cargo path override. Resolve the disposable lock with offline Cargo metadata and check the selected dependencies against the workspace lock before compiling. Then run the full locked library suite. Use Python 3.11 or newer for TOML inspection. The block runs in a subshell so the remaining commands start in the checkout. Capture the archive names, Cargo and rustc versions inside the extracted anchors crate, the lockfile comparison and the library test summary with a passing line for each of the two exact revocation unit tests.

```bash
(
set -euo pipefail
export CARGO_NET_OFFLINE=true
test "$(git rev-parse --verify HEAD)" = "$HF105_TEST_SHA"
workspace_lock=$PWD/Cargo.lock
toolchain=$(python3 - <<'PY'
import tomllib

with open("rust-toolchain.toml", "rb") as config:
    print(tomllib.load(config)["toolchain"]["channel"])
PY
)
package_dir=$(mktemp -d /tmp/hf105-package.XXXXXXXX)
trap 'rm -rf -- "$package_dir"' EXIT
CARGO_TARGET_DIR="$package_dir/build" rustup run "$toolchain" cargo package \
  --offline --locked --no-verify -p handfest-core -p handfest-anchors
mkdir "$package_dir/extracted"
for archive in handfest-core-0.1.0.crate handfest-anchors-0.1.0.crate; do
  printf '%s\n' "$archive"
  tar -xzf "$package_dir/build/package/$archive" -C "$package_dir/extracted"
done
find "$package_dir/extracted" -mindepth 1 -maxdepth 1 -type d -print
test -z "$(find "$package_dir/extracted" -name 'handfest-mcp*' -print)"
cd "$package_dir/extracted/handfest-anchors-0.1.0"
rustup run "$toolchain" cargo --version
rustup run "$toolchain" rustc --version
python3 - "$package_dir" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
core = root / "extracted/handfest-core-0.1.0"
(root / "package-config.toml").write_text(
    "[patch.crates-io]\nhandfest-core = { path = " + json.dumps(str(core)) + " }\n",
    encoding="utf-8",
)
PY
config="$package_dir/package-config.toml"
# Resolve the local core override in the disposable lock without compiling.
rustup run "$toolchain" cargo metadata --offline --format-version 1 --config "$config" \
  > "$package_dir/metadata.json"
python3 - "$workspace_lock" "$package_dir" <<'PY'
import json
from pathlib import Path
import sys
import tomllib

workspace = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["package"]
packaged = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))["package"]
core = [p for p in packaged if p["name"] == "handfest-core"]
package_dir = Path(sys.argv[2])
metadata = json.loads((package_dir / "metadata.json").read_bytes())
core_manifests = [Path(p["manifest_path"]) for p in metadata["packages"] if p["name"] == "handfest-core"]
expected_core = package_dir / "extracted/handfest-core-0.1.0/Cargo.toml"
if len(core) != 1 or "source" in core[0] or core_manifests != [expected_core]:
    raise SystemExit("standalone dependency did not resolve to packaged core")


def registry_rows(packages):
    return {(p["name"], p["version"], p["source"], p.get("checksum"))
            for p in packages if "source" in p}


resolved = registry_rows(packaged)
locked = registry_rows(workspace)
if any(not source.startswith("registry+") or not checksum
       for _, _, source, checksum in resolved) or not resolved <= locked:
    raise SystemExit(f"standalone package has an unapproved registry resolution: {sorted(resolved - locked, key=repr)}")
print("packaged core is local and registry dependencies match the workspace lock")
PY
rustup run "$toolchain" cargo test --offline --locked --config "$config" --lib \
  -- --format pretty --color never 2>&1 | tee "$package_dir/anchors-lib"
grep -Fx 'test ssh_sk_p256::tests::ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace ... ok' \
  "$package_dir/anchors-lib"
grep -Fx 'test ssh_sk_p256::tests::ssh_sk_p256_presigned_revocation_emits_envelope ... ok' \
  "$package_dir/anchors-lib"
)
```

### Inherited SSH checks and restored P-256 regressions

After independent approval, run the inherited tests with their existing synthetic fixtures and local mocks. Use a Unix temporary filesystem with observable access times for the read-observer command. These named selectors must pass on the same SHA as the P-256 replay. The full inherited SSH target also covers the other ruling 194 anchor cases. Before running this replay, restore or implement the two prior-candidate refusal tests in `crates/handfest-anchors/src/ssh_sk_p256_tests.rs`. The earlier inventory identifies both selectors. Check for them in the approved ten-path input or supply them within the existing test module using recorded public bytes and the fake runner.

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
logs=$(mktemp -d)
trap 'rm -rf -- "$logs"' EXIT

exact() {
  local name=$1
  shift
  cargo test --offline --locked "$@" "$name" -- --exact --format pretty --color never \
    2>&1 | tee "$logs/$name"
  grep -Fx "test $name ... ok" "$logs/$name"
}

for name in \
    parse_openssh_pub_rejects_malformed_inputs_and_trailing_bytes \
    ssh_sk_ed25519_loads_public_file_with_opaque_comment \
    ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv \
    ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation \
    ssh_sk_mandate_propagates_strict_verification_errors \
    ssh_sk_signer_uses_original_handle_for_signing; do
  exact "$name" -p handfest-anchors --test ssh_sk_tests
done
cargo test --offline --locked -p handfest-anchors --test ssh_sk_tests

for name in \
    pub_parsing_hardening_and_dotfile_support \
    remaining_error_branches_and_any_signer_dispatch_coverage \
    signer_fails_closed_on_unknown_prefix_and_mismatched_application \
    adversarial_wrong_curve_domain_replay_assurance_and_signer_mismatch_fail_closed; do
  exact "ssh_sk_p256::tests::$name" -p handfest-anchors --lib
done

# HF-105 restores these two prior-candidate tests before the historical replay.
exact ssh_sk_p256::tests::ssh_p256_signer_checks_software_runner_results \
  -p handfest-anchors --lib
exact ssh_sk_p256::tests::ssh_p256_checks_revocation_fields_before_verification \
  -p handfest-anchors --lib

exact p256::tests::affine_x_greater_than_n_reduces_modulo_n -p handfest-anchors --lib
exact tests::ssh_sk_read_observer::ssh_sk_companion_lookup_observes_reads_at_both_entry_points \
  -p handfest-cli --no-default-features --bin handfest
exact tests::resolve_signer_loads_ssh_sk_pub_and_companion_pub \
  -p handfest-cli --no-default-features --bin handfest
exact tests::cli_sign_flags_reject_conflict_or_missing_and_parse_keyid \
  -p handfest-cli --no-default-features --bin handfest
exact ssh_sk_end_to_end_keyid_sign_verify_check_and_audit \
  -p handfest-cli --no-default-features --test cli_tests
exact cli_ssh_sk_p256_end_to_end_sign_verify_check_revoke_and_audit \
  -p handfest-cli --no-default-features --test ssh_sk_p256_cli_tests
exact base64::tests::rfc4648_vectors_and_all_byte_values_round_trip \
  -p handfest-core --no-default-features

builders=(
  crates/handfest-anchors/tests/ssh_sk_tests.rs
  crates/handfest-cli/src/main_tests.rs
  crates/handfest-cli/tests/cli_tests.rs
)
rg -n 'encode_standard|fn format_openssh_pub|fn wrap_sshsig_pem|fn build_ssh_sk_fixtures|fn ssh_sk_public_fixture' "${builders[@]}"
if rg -n 'encode_base64|encode_b64_fixture|encode_test_b64' "${builders[@]}"; then
  exit 1
else
  test "$?" -eq 1
fi
```

For the restored signer test, record the valid software runner output and the exact typed refusals for command failure, malformed armor, missing user presence and signature mismatch. For the restored revocation test, record acceptance of the original envelope and the exact typed refusals for truncated SSHSIG fields, malformed lowercase hex, wrong key length and wrong scheme. Keep these assertions with the two relevant ruling 190 findings. [SSH-SK P-256 signer and revocation verifier](../../crates/handfest-anchors/src/ssh_sk_p256.rs)

Record two checks for strict verification. The UP+UV test calls `assert_counter_is_authenticated`, which accepts the signed counter with the original valid key and asserts the exact invalid-signature result after changing only that counter. The separate strict-verification test pins both complete function bodies on the executed path and runs its inherited in-memory source comparison controls without changing the verifier on disk. The valid-key runtime case demonstrates authentication and error propagation. The structural check distinguishes the strict verifier call.

For the read-observer test, record the companion's access-time advance, the readable dummy handle and orphan staying armed, the deliberate discarded read advancing its control file, and the idle peer staying armed in each resolver's temporary directory. The calibration detects content reads that advance access time. Filesystem suppression or a skipped observer leaves the item open. The portable selection test has a narrower claim. For Base64, inspect the fixture builders and their encoder calls across the three files, check for renamed local padding copies as well as the old names, and record the passing literal assertions `foo → Zm9v`, `fo → Zm8=` and `f → Zg==`. [HF-901 test record](../../docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md)

Use the local archive of ruling 190 for the 11 original identifiers and ruling 194 for the five adversarial and eight correctness items. Preserve both attributions when the archive lists both reviewers. Keep all eight review 1590 rows. The prior candidate and HF-901 record locate the corresponding code and test leads. Before verification, provide each row with observed exact commands, test assertions or source inspections, an implementer disposition and the final HF-105 test SHA. Include the CAVP and MCP proofs for their ruling 190 findings, the CLI reason assertions, and the source inspections for module size and accessor reuse. Keep any unsupported or unverified item at original severity. [Archived findings](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-evidence.json) · [Review 1590](../../.brokkr/state/tasks/handfest-roadmap/HF-105.md)

### Final workspace gates

After independent approval, include the unfiltered workspace and full feature-enabled CLI suites with their existing synthetic fixtures. Run the gates after the final corpus, parser, adapter, MCP, package and SSH verification. Set `HF105_APPROVAL` to the full approval commit from this run. Check the approval-to-test-commit diff against the eleven allowed paths. At close-out compare the actual verified delivery directly to approval for path scope and the 23 completion marks. Record that both adapters compile by default and the anchors and MCP manifests declare no optional features. Replay the full CLI suite with the existing `witness-ots` feature in addition to the default-empty checks above. Record the passing inherited CLI tests from that feature-enabled run on the same SHA. [Anchors manifest](../../crates/handfest-anchors/Cargo.toml) · [MCP manifest](../../crates/handfest-mcp/Cargo.toml) · [CLI manifest](../../crates/handfest-cli/Cargo.toml)

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
test -z "$(git status --porcelain --untracked-files=normal)"
test_sha=$(git rev-parse HEAD)
test "$test_sha" = "$HF105_TEST_SHA"
printf '%s\n' "$test_sha"
git merge-base --is-ancestor "$HF105_APPROVAL" "$test_sha"
git diff --name-status --no-renames "$HF105_APPROVAL" "$test_sha"
git diff "$HF105_APPROVAL" "$test_sha" -- specs/067-hf-105/tasks/handfest.md
for source in \
  crates/handfest-anchors/tests/p256_conformance.rs \
  crates/handfest-anchors/src/ssh_sk_p256_tests.rs \
  crates/handfest-anchors/src/webauthn_p256_tests.rs \
  crates/handfest-mcp/tests/p256_revocation_conformance.rs; do
  awk 'END { print FILENAME, NR; exit (NR > 2000) }' "$source"
done
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

witness_log=$(mktemp)
trap 'rm -f -- "$witness_log"' EXIT
cargo test --offline --locked -p handfest-cli --features witness-ots \
  -- --format pretty --color never 2>&1 | tee "$witness_log"
for name in \
    tests::ssh_sk_read_observer::ssh_sk_companion_lookup_observes_reads_at_both_entry_points \
    tests::resolve_signer_loads_ssh_sk_pub_and_companion_pub \
    tests::cli_sign_flags_reject_conflict_or_missing_and_parse_keyid \
    ssh_sk_end_to_end_keyid_sign_verify_check_and_audit \
    cli_ssh_sk_p256_end_to_end_sign_verify_check_revoke_and_audit; do
  grep -Fx "test $name ... ok" "$witness_log"
done
```

## Expected results

The replays account for all 15 NIST and 262 Wycheproof source cases in order. Each suite has an acceptance and a refusal, with identical outcomes across the two runs and zero unexpected verdicts. The 21 non-64-byte Wycheproof inputs are labeled `invalid` and have named size-based exclusions. Exact expected status and outcome, the two count equations, and the case-level exclusion evidence all agree. An ineligible exclusion, a conditional decision with a missing rationale, a missing input, a blank evidence name even after a valid one, a named open suite or a changed expected result fails its specified check. The local digest case passes with the supplied digest and fails if it is hashed again.

SSH-SK reports two accepts and two encoding refusals. WebAuthn reports one accept and five policy or encoding refusals. The single workspace MCP envelope matches the anchor output, yields the pinned snapshot ID and exact target, and gives the typed refusal for the well-framed changed signature. The extracted anchors library tests pass with packaged core and include the anchor revocation test.

The expected source totals are NIST 15 declared and executed, 3 accepted and 12 refused, and Wycheproof 262 declared, 241 executed, 173 accepted, 68 refused and 21 unsupported. Validate all 277 case records against the independent source enumeration. The replay has 297 records per run when corpus, adapter and integrity case records and the five summaries are included. These are expected counts pending observation.

On the final test SHA, require passing observations for the inherited SSH selectors, both restored P-256 refusal regressions, calibrated read observer, shared encoder, strict verification, isolated package, feature-enabled CLI and workspace checks. Record each command and status. Bind the report’s replay default and every proof to that SHA. Finish all 32 historical rows, the 37 linked observations and the implementation task marks before verification. Review 1590 contributes eight shared entries. Protected review supplies independent dispositions after verification. A missing test, an earlier SHA or an unverified claim leaves its affected item open at its original severity. Protected review compares the current approval with the latest verified descendant and checks the final test SHA referenced by each proof. Close-out requires resolution of every finding. Inspect every intervening commit. Each may change only evidence text and earned task completion marks. An edit and subsequent revert of a tested path requires the full approved replay on the new test SHA. [Planned evidence record](../../docs/reference/p256-conformance.md)

### Review 1198 controls

Use the exact selectors below for the malformed and restored inputs. Require the named test to pass by asserting the precise refusal and restored result specified in the table. Use disposable input data and bind the observations to the final test SHA.

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
test "$(git rev-parse HEAD)" = "$HF105_TEST_SHA"
printf 'Final test revision %s\n' "$HF105_TEST_SHA"
for name in fixture_validation_rejects_duplicate_raw_disposition nist_explicit_digest_passes_verbatim; do
  log=$(mktemp)
  cargo test --offline --locked -p handfest-anchors --test p256_conformance "$name" \
    -- --exact --format pretty --color never 2>&1 | tee "$log"
  grep -Fx "test $name ... ok" "$log"
  rm -f -- "$log"
done
```

| Finding | Required observations |
| --- | --- |
| `cross-suite-disposition-collision` | Inject a cross-map conflict in NIST case `[P-256,SHA-256]/1/1` and read each suite from the full manifest, then read the owning suite directly. Repeat for Wycheproof case `1`. Every one of the six calls returns `DuplicateDisposition` with that owner, exact case ID and `Both`. Each restored single-disposition control loads. Record the two other-owner refusals as their own observations. Retain the duplicate raw-key and metadata controls. |
| `incomplete-nist-row-case-id` | End a started selected row at EOF and before another group header. At each boundary exercise the first row, the row after one complete case and the first row of a repeated selected group. Run both namespaces and assert `Malformed("nist_sigver", id)` for the six IDs below at both boundaries. Record each exact case ID and boundary. Keep the loader intact. Exercise an empty selected group separately and retain its location error. Assert the original start lines, labels and reasons in restored complete controls. |

| Case position | Upstream ID | Local ID |
| --- | --- | --- |
| First row | `[P-256,SHA-256]/1/1` | `local-digest/1/1` |
| Later row | `[P-256,SHA-256]/1/2` | `local-digest/1/2` |
| Repeated group | `[P-256,SHA-256]/2/1` | `local-digest/2/1` |

### Final evidence reconciliation

Run all required fixture, manifest and conformance checks on the final test commit. Keep M01–M27b and all later fixture observations traceable to their exact commands, assertions and original results. Include the M03 Rust comparison, the same-size count-field replacement, the 66-byte Wycheproof case 2 `MissingDecision` controls and the empty NIST group’s exact location-based refusal. For each archived review observation record the ID, wording, attribution, severity, fresh evidence, limitations and disposition. Distinguish the embedded review 1911 archive hash from the supplied export digest. Record exact line counts, review 630 and all reports from entry 825. Earlier holds remain historical. [Historical rulings](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-evidence.json) · [Linked observations](../../.brokkr/state/tasks/handfest-roadmap/HF-105-prior/rulings.json) · [Review 1911 export](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-1911.json)

For each of A01r, A01s, A02, A03r, A03s, A04 and A05, recompute its four archived artifact digests from the recorded paths. Read those artifacts as data. Record the selector, the original and restored comparisons, the changed expectation and the persistent typed refusal at the archived revision. For A01r and A01s retain the recorder file in the index as well as the actual SSH-SK selector. Pin `13fe9e7` as the historical report revision and `9c07b0c` as the recorded comparison base. Record the seven withdrawals individually, followed by the ten newly observed adapter outcomes at `HF105_TEST_SHA`. Preserve the adversarial clean position and the chief’s adoption of both correctness findings. Preserve the historical failed workspace attempts, accepted and completed stop events, and the counts scoped to verification event 17. [Recorded outcomes](spec.md#review-825-corrections-and-acceptance) · [Observation artifact index](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-825/observations/records.json)

Use the same Bash block at T022, T023 and after verification. Set `HF105_APPROVAL` and `HF105_TEST_SHA` to this run’s full revisions. In T022, run `export HF105_STAGE=pre-test` and `unset HF105_DELIVERY`. Run the block on the clean test revision before final delivery. A draft report may already contain the evidence from T014, T015 and T020. Commit any such draft within the approved paths as part of the test history. T022 works with or without a draft. It requires neither a final report nor completed marks. Retain the checked edge count and output. This stage accepts open tasks. It reads no delivery revision and cannot establish delivery.

In T023 finalize and commit the report with the current approval and test SHAs and complete the task marks. Set `export HF105_STAGE=delivery` and `export HF105_DELIVERY="$(git rev-parse --verify HEAD)"`. Rerun the same block with the original approval and test SHAs. Compare the repeated pre-test results with T022. Require the exact final path set, the complete task list and both history ranges in this second invocation. Missing or unknown stages must fail. Compare every commit with every parent in the ranges for that invocation. Before and through the test SHA limit changes to the eleven approved paths and completion marks. After that SHA allow only the report and completion marks. Include every side of a merge. Use a complete local history. For a separate, disposable Git control, made in a `git clone --no-hardlinks` copy, use an inert marker file outside the manifest. Add it and revert it between approval and test, then repeat between test and delivery. Keep all endpoints identical in tree content to their original versions. Require rejection on the first offending edge in each range and a clean replay of the actual revisions. Keep the control revisions and their results separate from the delivery and its evidence of product behavior. Compare raw task blobs and Git entry modes at approval, test and delivery and across each audited edge. Require forward-only checkbox changes across each edge and compare the actual delivery directly with the approval. A reverted test edit still fails the per-commit check. Retain the prior approval and the `fe2daff7` mark transition as historical findings.

```bash
set -euo pipefail
export GIT_NO_LAZY_FETCH=1
revisions=("$HF105_APPROVAL" "$HF105_TEST_SHA")
case "${HF105_STAGE-}" in
  pre-test) ;;
  delivery|verified)
    if [[ -z "${HF105_DELIVERY-}" ]]; then
      printf '%s\n' 'T023 requires HF105_DELIVERY' >&2
      exit 1
    fi
    revisions+=("$HF105_DELIVERY")
    if [[ "$HF105_STAGE" == verified ]]; then
      if [[ -z "${HF105_VERIFIED-}" ]]; then
        printf '%s\n' 'post-verification requires HF105_VERIFIED' >&2
        exit 1
      fi
      revisions+=("$HF105_VERIFIED")
    fi
    ;;
  *)
    printf '%s\n' 'set HF105_STAGE to pre-test, delivery or verified' >&2
    exit 1
    ;;
esac
for revision in "${revisions[@]}"; do
  test "$(git rev-parse --verify --end-of-options "$revision^{commit}")" = "$revision"
done
git merge-base --is-ancestor "$HF105_APPROVAL" "$HF105_TEST_SHA"
if [[ "$HF105_STAGE" != pre-test ]]; then
  git merge-base --is-ancestor "$HF105_TEST_SHA" "$HF105_DELIVERY"
fi
if [[ "$HF105_STAGE" == verified ]]; then
  git merge-base --is-ancestor "$HF105_DELIVERY" "$HF105_VERIFIED" || {
    printf '%s\n' 'verified revision must descend from the recorded delivery' >&2
    exit 1
  }
fi
python3 -I - "${revisions[@]}" <<'PYTHON'
import json
import re
import subprocess
import sys

approval, tested, *final = sys.argv[1:]
manifest_path = "specs/067-hf-105/repos.yaml"
task_path = "specs/067-hf-105/tasks/handfest.md"
report_path = "docs/reference/p256-conformance.md"


def git(*args):
    return subprocess.check_output(["git", *args])


def changed(base, head):
    paths = git("diff", "--no-renames", "--name-only", "-z", base, head)
    return {path.decode("utf-8") for path in paths.split(b"\0") if path}


def task_entry(revision):
    entry = git("ls-tree", "-z", revision, "--", task_path)
    pattern = rb"(100644|100755) blob ([0-9a-f]+)\t" + re.escape(task_path.encode()) + rb"\0"
    match = re.fullmatch(pattern, entry)
    if not match:
        raise SystemExit(f"{revision}: expected a regular task-list blob")
    mode, oid = match.groups()
    return mode, git("cat-file", "blob", oid.decode("ascii"))


paths = set(json.loads(git("show", f"{approval}:{manifest_path}"))["repos"][0]["paths"])
if git("rev-parse", "--is-shallow-repository").strip() != b"false":
    raise SystemExit("complete Git history required")
if len(paths) != 11 or report_path not in paths:
    raise SystemExit("approval must declare eleven paths including the report")
before_mode, before = task_entry(approval)
open_mark = rb"(?m)^- \[ \] (T\d{3}\b)"
done_mark = rb"(?m)^- \[X\] (T\d{3}\b)"
expected, marks = re.subn(open_mark, rb"- [X] \1", before)
if marks != 23 or len(set(re.findall(open_mark, before))) != 23 or re.search(done_mark, before):
    raise SystemExit("approval must contain exactly 23 distinct open task marks")


def checked_tasks(revision):
    mode, blob = task_entry(revision)
    if mode != before_mode:
        raise SystemExit(f"{revision}: task-list Git mode differs from approval")
    if re.sub(done_mark, rb"- [ ] \1", blob) != before:
        raise SystemExit(f"{revision}: task-list bytes differ beyond the approval-relative marks")
    return blob


checked_tasks(tested)


def audit_edges(start, end, allowed, phase):
    complete = {start}
    count = 0
    history = git("rev-list", "--topo-order", "--reverse", "--parents", f"{start}..{end}")
    for entry in history.decode("ascii").splitlines():
        commit, *parents = entry.split()
        if not parents or not set(parents) <= complete:
            raise SystemExit(f"{commit}: {phase} history extends outside the audited base")
        commit_tasks = checked_tasks(commit)
        for parent in parents:
            paths_at_edge = changed(parent, commit)
            if outside := paths_at_edge - allowed:
                raise SystemExit(f"{parent} -> {commit}: {phase} paths {sorted(outside)}")
            parent_tasks = checked_tasks(parent)
            if not set(re.findall(done_mark, parent_tasks)) <= set(re.findall(done_mark, commit_tasks)):
                raise SystemExit(f"{parent} -> {commit}: expected only forward completion marks")
            count += 1
            print(f"{phase} {parent} -> {commit} {sorted(paths_at_edge)}")
        complete.add(commit)
    if end not in complete:
        raise SystemExit(f"{phase} end revision absent from audited history")
    print(f"{phase} checked {count} parent edges")


audit_edges(approval, tested, paths | {task_path}, "pre-test")
if not final:
    print(f"{approval} → {tested}: T022 scope and forward marks checked")
    raise SystemExit(0)

delivery, *review = final
if changed(approval, delivery) != paths | {task_path}:
    raise SystemExit("delivery paths differ from approval")
if checked_tasks(delivery) != expected:
    raise SystemExit("delivery must complete exactly the 23 approval-relative task marks")
audit_edges(tested, delivery, {report_path, task_path}, "post-test")
print(f"{approval} → {tested} → {delivery}: 11 delivery paths, checked history and 23 task marks")

if review:
    verified, = review
    audit_edges(delivery, verified, {report_path, task_path}, "post-delivery")
    if changed(approval, verified) != paths | {task_path}:
        raise SystemExit("verified paths differ from approval")
    if checked_tasks(verified) != expected:
        raise SystemExit("verified task marks differ from completed delivery")
    print(f"{approval} → {tested} → {delivery} → {verified}: verified history and approval comparison")
PYTHON
```

Match every mark to its proof in the report. Record command, exit status, selected targets, exact passing and failing observations, toolchain and platform limits at the final test SHA. Repeat all approved checks after any test revision change. In the implementation result notes, record three lines with full SHAs from the successful T023 run: `HF105_APPROVAL=`, `HF105_TEST_SHA=` and `HF105_DELIVERY=`. The engine seals those notes into the run journal.

### Post-verification history check

| Question | Answer |
| --- | --- |
| Who runs it | The review gate seat whose result the engine rules on: the review chief, or the single reviewer in a recipe without a panel. No other actor's output stands in for it. |
| When | In the review phase that follows a passing verification, before that seat issues its ruling. It runs on every visit to review, even if delivery and verified SHAs match. |
| Where it is recorded | In that seat's result `notes`, which the engine seals into the run journal: the four full SHAs with the source of each, the command's exit status and its complete output. |
| What a missing result does | A check that was not run, lacks an input, failed or printed no `verified history and approval comparison` line rules out a `clean` result. The seat reports SC-006 as open at medium severity or higher and names what is missing. |

| Input | Source |
| --- | --- |
| `HF105_APPROVAL` | `context.results.analyze.inputs.change` of this run, the revision the consistent analysis returned. |
| `HF105_TEST_SHA` | The `HF105_TEST_SHA=` line of the latest successful implementation result. It must equal the final test SHA that the report names at the delivery revision. |
| `HF105_DELIVERY` | The `HF105_DELIVERY=` line of the same result. Never take it from the checkout or substitute the verified SHA. |
| `HF105_VERIFIED` | The revision covered by the latest passing verification event. Where the seat is shown no covered revision, use the `HEAD` of its clean checkout, only if `VERIFY-PASS` is the transition that entered this review. Record which source was used. |

Before the block, require an empty `git status --porcelain` and `HEAD` equal to `HF105_VERIFIED`. Then set `export HF105_STAGE=verified`, export the four inputs and run the block above. It only reads Git objects, so the seat stays read-only. A match between delivery and verified means zero additional parent edges. Otherwise the verified revision must descend from the actual delivery, every extra edge must stay in the report and task paths, and the direct comparison with approval is repeated. Confirm that the report still binds the same tested revision and evidence. A repair that returns to implementation produces new result lines and a new check. This journal step does not earn T023.

The engine does not enforce this check. It rests on the review seat reading this approved plan. The seat needs Bash, Python 3 and read-only Git, and must be shown the implementation result. A seat that lacks either cannot complete the check and rules as for a missing result. No build or run has shown which seats of this run's recipe meet those needs.

### Refusal controls for the fourth revision

The implementer exercises these after creating the T023 delivery commit, using the block above with `HF105_STAGE=verified` in a disposable clone made with `git clone --no-hardlinks`, and records the outputs in the same result notes. Committing them to the report would move the delivery. Keep the same approved paths, completed marks and tree as the recorded delivery in a different commit parented only by the tested revision. Use it as the verified input with the real delivery input intact. Require the explicit ancestry refusal. Then check an unchanged child of delivery and delivery itself. Require success with one and zero additional edges respectively. Check an inert marker followed by its removal between delivery and verified and require rejection at the first changed edge. Restore the original inputs and require success. These control revisions are not verification events and prove nothing about the real verified revision.

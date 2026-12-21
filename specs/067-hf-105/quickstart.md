# HF-105 verification quickstart

## Setup

After fresh independent approval, verify the historical patch pins as provenance and check the ten test and fixture paths from 9c07b0c. Inspect them before any selective reuse. The historical documentation is excluded. Keep the complete production verifier, adapters and dependencies unchanged at all times. Bind original test runs and all approved checks to the exact final test revision, followed only by evidence and task marks.

Use the checkout's pinned Rust toolchain, a local Cargo registry/cache and Python 3 (3.11 or newer for package checks). The normal verifier replay uses retained fixtures and disposable software test data. Provenance replay also uses the supplied offline source materials. [Pinned toolchain](../../rust-toolchain.toml)

For reuse after approval, run the archive checks from the repository root.

```bash
set -euo pipefail
prior=.brokkr/state/tasks/handfest-roadmap/HF-105-prior
sha256sum --check <<EOF
6679166169d46cded09e893942c83c30a676105cdc4127c7247dadeaa40bfad9  $prior/candidate.patch
d674f2e4f97a4fa237558469b6772a3e5a0479f07014251de5eed41ed09869bd  $prior/preview.diff
EOF
git apply --check "$prior/candidate.patch"
actual=.brokkr/state/tasks/handfest-roadmap/HF-105-review-825/tests-only.patch
printf '%s  %s\n' 94b77708312b8d9c7a954212ac24b5690558074c0aef482532a9138d3a12b50c "$actual" | sha256sum --check
git apply --check "$actual"
```

### Pre-retention provenance

Run the staged-byte check from the repository root before retaining any upstream file. It reads the story's offline input package and checks both named members directly against the NIST archive. Use the default `originals` stage for this step.

```bash
python3 - "${HF105_SOURCE_CHECK:-originals}" <<'PY'
from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile
import json
import subprocess
import sys

stage = sys.argv[1]
if stage not in ("originals", "retained"):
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
with ZipFile(source / "186-4ecdsatestvectors.zip") as archive:
    for name in ("SigVer.rsp", "Readme.txt"):
        if archive.read(f"186-4ecdsatestvectors/{name}") != (source / name).read_bytes():
            raise SystemExit(f"archive member mismatch {name}")
print("matched seven staged files and both NIST archive members")
if stage == "originals":
    sys.exit(0)
test_sha = subprocess.check_output(
    ["git", "rev-parse", "--verify", "HEAD^{commit}"], text=True
).strip()


def committed(path):
    return subprocess.check_output(["git", "cat-file", "blob", f"{test_sha}:{path.as_posix()}"])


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
same("nist_sigver.source.member", nist["member"], pin["sources"]["SigVer.rsp"])
same("nist_sigver.source.readme_member", nist["readme_member"], pin["sources"]["Readme.txt"])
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
same("manifest at final test revision", manifest_bytes, committed(manifest))
print("Final test revision", test_sha)
for name, digest in verified:
    print(name, digest, "working copy and raw Git blob match")
PY
```

For NIST, inspect the staged source extract, the verified archive readme, the `SigVer.rsp` header and the terms extract. Record the source attribution, the applicable non-SRD notice including the foreign copyright caveat, and any third-party terms before retaining the member. For Wycheproof, set `HF105_WYCHEPROOF_CHECKOUT` to independently held offline Git material containing the pinned commit. Resolve the corpus and license as paths in that commit and compare their raw bytes with the staged originals before copying or reusing either file. Inspect the pinned license, attribution and any applicable notices before copying. The Git tree listing helps locate notices. Record the specific commit, blob, byte-comparison or attribution evidence that is unavailable and keep the affected retention pending and the suite open. [Research](research.md)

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

From the clean final test-code commit, rerun the staged-byte block with `HF105_SOURCE_CHECK=retained`, the pinned Git comparisons, and the attribution and terms inspection. These steps read the checkout and raw committed blobs directly. Run the earlier copy commands only for initial retention. Match the printed full SHA to the recorded test revision and retain all three checksum lines. Independently enumerate the source IDs and reconcile source order, case expectations, per-ID exclusions and both count equations. [Planned evidence record](../../docs/reference/p256-conformance.md)

In disposable copies, remove one retained file, change a byte in another, and substitute an incorrect `upstream_license_sha256` while keeping the retained license digest and bytes intact. Require the exact input or source field from the replay and the focused Rust integrity check. Confirm the replay leaves each changed or missing input as found, then restore it and prove success. In a separate disposable clone, normalize only the committed NIST member to LF and keep the original working file. Require `retained Git blob mismatch SigVer.rsp`, then restore the original test revision and prove success. Preserve source, terms, hashes, local companion provenance and unavailable evidence in the reference record.

### Offline verifier replay

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
test -z "$(git status --porcelain --untracked-files=normal)"
git rev-parse HEAD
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


def source_expectations(check, source):
    ids = source["case_ids"]
    require(len(ids) == denominators[check], f"{check} wrong source denominator")
    require(source["status"] == "verified" and not source["missing_evidence"],
            f"{check} suite remains open: {source['missing_evidence']}")
    executed = source["expectations"]
    unsupported = source["unsupported"]
    require(len(set(ids)) == len(ids) and not (executed.keys() & unsupported.keys())
            and set(ids) == executed.keys() | unsupported.keys(),
            f"{check} manifest expectation inventory mismatch")
    expected = {}
    for case_id in ids:
        if case_id in unsupported:
            reason = unsupported[case_id]
            require(isinstance(reason, str) and reason.strip(),
                    f"{check} case {case_id}: missing exclusion reason")
            expected[case_id] = ("unsupported", reason)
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
            expected[case_id] = tuple(entry[field] for field in verdict_fields)
    return expected


expectations = {check: source_expectations(check, source) for check, source in sources.items()}
expectations.update(fixed)


def verdict_mismatch(label, case_id, wanted, observed):
    return f"{label} case {case_id}: expected {wanted!r}, observed {observed!r}"


def validate_run(lines, run_label):
    records = defaultdict(list)
    for line in lines:
        _, marker, payload = line.partition("HF105 ")
        if marker:
            row = json.loads(payload, object_pairs_hook=unique_object)
            records[row["check"]].append((row, payload))

    expected_checks = expectations.keys()
    require(records.keys() == expected_checks,
            f"{run_label} missing checks {sorted(expected_checks - records.keys())}, "
            f"unexpected checks {sorted(records.keys() - expected_checks)}")

    validated = []
    for check, expected in expectations.items():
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
        require(reported == counts and all(type(value) is int for value in reported.values()),
                f"{label} summary disagrees with case records")
        if check in sources:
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


for run in (1, 2):
    run_label = f"run {run}"
    lines = (runs / f"run-{run}").read_text(encoding="utf-8").splitlines()
    validated = validate_run(lines, run_label)
    probe_missing_records(validated, run_label)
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

The two adapter checks live in the existing adapter unit-test modules. The other three run in the conformance integration target. That target also contains the focused fixture-validation tests as top-level tests. The replay extracts the entire payload after the marker, including when libtest prefixes the first record with a test name. It verifies all five checks, their ordered inventories and the exact status and outcome by case before comparing complete payloads. The manifest's `case_ids` arrays are the source inventory. The `expectations` and `unsupported` maps provide independent expectations, including exclusion reasons. The quickstart fixes the integrity and adapter expectations. The embedded probes swap one acceptance and one refusal in each suite in each run, leaving all summaries unchanged. They also swap only the outcome values while preserving each case's status. Both swap probes must detect the incorrect verdict at an identified case. The deletion probes require the missing check or the ordered inventory mismatch. [Data model](data-model.md) · [Output contract](contracts/README.md#replay-records)

### Binding controls

Use a disposable copy of the test commit for each fixture or evidence control. Record the command, selected test and specific failed assertion before restoring the copy. Start each control from its passing original input. For the fixture-validation mutations, set `test_name` to the named selector and run `cargo test --offline --locked -p handfest-anchors --test p256_conformance "$test_name" -- --exact` before and after the change.

| Trial | Required observation |
| --- | --- |
| Remove a retained file, then separately change a byte in another | The exact `p256_conformance_fixture_integrity` test names the missing or changed file before semantic loading. |
| Change a known passing expected result at the Rust verifier comparison | The named corpus test fails with the selected ID, expected result and actual result. Change the expectation only after normal manifest validation so preflight cannot mask the assertion. Replay the passing original. |
| Hash an explicit digest again | `nist_explicit_digest_passes_verbatim` fails its verifier acceptance assertion. Confirm the original row carries a named 32-byte digest, and the dual, missing and malformed inputs fail as fixture errors. |
| Remove duplicate-key detection | The raw case `1` with a correct last value must fail loading before the mutation. The single-entry control passes. Deleting the guard makes the targeted exact test fail. |
| Remove the requirement for a nonblank rationale on a present conditional decision | Keep the local conditional decision and expected result, and remove only the rationale or replace it with whitespace in separate trials. The unchanged helper requires a typed refusal with the suite and case ID in both trials. The stated-rationale control passes. Removing the guard must fail `fixture_validation_rejects_missing_conditional_rationale`. |
| Remove the upstream `invalid` prerequisite for a Wycheproof size exclusion | In memory relabel the 66-byte case `2` from `invalid` to `valid`. Keep the raw signature, reviewed exclusion and counts. Check the original exclusion passes. Before accounting, require an ineligible-exclusion refusal with `wycheproof_p1363`, case `2`, `valid`, 66 bytes and required length 64. Deleting the label guard must fail `fixture_validation_rejects_ineligible_wycheproof_exclusion`. |
| Remove only the unequal-width prerequisite for a Wycheproof size exclusion | In the same focused test, independently keep case `4` labeled `invalid` with its unmodified 64-byte signature. First verify its ordinary refusal. In memory move it from the expectations map to unsupported with a nonblank size rationale. Keep all other cases fixed and the counts balanced at 262 declared, 240 executed, 173 accepted, 67 refused and 22 unsupported. Require ineligible exclusion for `wycheproof_p1363`, `4`, `invalid`, actual 64 and required 64 before accounting. A later count failure cannot satisfy the assertion. Removing only the width guard must break this case. Restore its original decision and counts and verify acceptance of the manifest. |
| Replace checking every open evidence name with checking for any nonblank name | The raw loader must reject a valid name followed by a whitespace-only entry, with the exact suite, field and index 1. The singleton blank list fails at index 0. The named open suite loads and reaches the completeness refusal with the missing item. Changing the guard must fail the mixed-list assertion in `fixture_validation_rejects_invalid_suite_evidence`. |
| Change schema, curve, hash or `numberOfTests` in separate in-memory trials | The loader identifies the specific metadata field before manifest accounting. Exercise the other fixture-validation guards against their focused cases. |
| Exercise all ten fixed adapter cases under their original policies | Compare the exact verified object or typed refusal payload and record the actual case ID and result. Keep the seven original refusal cases separately identifiable. If a distinct recorder control changes only the expected message, classify its failure as a recorder comparison. Leave production and all cryptographic checks unchanged in every environment. |
| Remove one entire represented check or one case record in a copy of the log | The replay reports the missing check or the ordered inventory mismatch. This proof complements the same-count and outcome-only swap probes. |

### Workspace revocation proof

Use the deterministic software revocation example rooted in `ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace`, with a synthetic actor name. Compute and pin the revocation ID using SHA-256 of the UTF-8 bytes of the exact canonical text, including its final newline. Record the calculation independently of the snapshot result. Run the exact anchor test and compare the emitted object with the fixture before running MCP. The comparison uses all signed fields, including the signature bytes. Store the fixture as one public envelope. [Interface contract](contracts/README.md#workspace-and-package-revocation-proof)

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
logs=$(mktemp -d)
trap 'rm -rf -- "$logs"' EXIT
ssh_case=ssh_sk_p256::tests::ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace
mcp_case=ssh_sk_p256_revocation_reaches_mcp_snapshot
cargo test --offline --locked -p handfest-anchors --lib "$ssh_case" \
  -- --exact --show-output --format pretty --color never 2>&1 | tee "$logs/anchor"
grep -Fx "test $ssh_case ... ok" "$logs/anchor"
python3 - "$logs/anchor" <<'PY'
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
print("anchor and MCP signed revocations match")
PY
cargo test --offline --locked -p handfest-mcp --test p256_revocation_conformance "$mcp_case" \
  -- --exact --format pretty --color never 2>&1 | tee "$logs/mcp"
grep -Fx "test $mcp_case ... ok" "$logs/mcp"
```

Record the exact ID and target from the verified snapshot and the precise cryptographic refusal for the well-framed one-byte scalar change. Check the comparison with a missing emit and a changed field in disposable inputs. Record this distinct regression outside corpus and adapter counts.

### Isolated anchors package

Use the same final test SHA and a locally installed rustup toolchain matching `rust-toolchain.toml`. Build genuine Cargo archives, extract them outside the checkout and supply packaged core through a disposable Cargo patch. Use Python 3.11 or newer for TOML inspection. The block runs in a subshell so the remaining commands start in the checkout. Capture the archive names, Cargo and rustc versions inside the extracted anchors crate, the lockfile comparison and the library test summary with the exact revocation unit test.

```bash
(
set -euo pipefail
export CARGO_NET_OFFLINE=true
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
tar -xzf "$package_dir/build/package/handfest-core-0.1.0.crate" -C "$package_dir/extracted"
tar -xzf "$package_dir/build/package/handfest-anchors-0.1.0.crate" -C "$package_dir/extracted"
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
# Resolve the local core override in the disposable package lock.
rustup run "$toolchain" cargo test --offline --config "$config" --lib --no-run
python3 - "$workspace_lock" <<'PY'
from pathlib import Path
import sys
import tomllib

workspace = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["package"]
packaged = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))["package"]
core = [p for p in packaged if p["name"] == "handfest-core"]
if len(core) != 1 or "source" in core[0]:
    raise SystemExit("standalone dependency did not resolve to packaged core")


def registry_rows(packages):
    return {(p["name"], p["version"], p["source"], p.get("checksum"))
            for p in packages if "source" in p}


if not registry_rows(packaged) <= registry_rows(workspace):
    raise SystemExit("standalone package changed a locked registry dependency")
print("packaged core is local and registry dependencies match the workspace lock")
PY
rustup run "$toolchain" cargo test --offline --locked --config "$config" --lib \
  -- --format pretty --color never 2>&1 | tee "$package_dir/anchors-lib"
grep -Fx 'test ssh_sk_p256::tests::ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace ... ok' \
  "$package_dir/anchors-lib"
)
```

### Inherited SSH checks and restored P-256 regressions

Use a Unix temporary filesystem with observable access times for the read-observer command. These named selectors must pass on the same SHA as the P-256 replay. The full inherited SSH target also covers the other ruling 194 anchor cases. Before running this replay, restore or implement the two prior-candidate refusal tests in `crates/handfest-anchors/src/ssh_sk_p256_tests.rs`. The pinned candidate patch contains both selectors as proposed HF-105 edits.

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

Record two checks for strict verification. The UP+UV test calls `assert_counter_is_authenticated`, which accepts the signed counter with the original valid key and asserts the exact invalid-signature result after changing only that counter. The separate strict-verification test pins both complete function bodies on the executed path and requires the inherited in-memory controls to fail the structural assertion. The valid-key runtime case demonstrates authentication and error propagation. The structural check distinguishes the strict verifier call.

For the read-observer test, record the companion's access-time advance, the readable dummy handle and orphan staying armed, the deliberate discarded read advancing its control file, and the idle peer staying armed in each resolver's temporary directory. The calibration detects content reads that advance access time. Filesystem suppression or a skipped observer leaves the item open. The portable selection test has a narrower claim. For Base64, inspect the fixture builders and their encoder calls across the three files, check for renamed local padding copies as well as the old names, and record the passing literal assertions `foo → Zm9v`, `fo → Zm8=` and `f → Zg==`. [HF-901 test record](../../docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md)

Use the local archive of ruling 190 for the 11 original identifiers and ruling 194 for the five adversarial and eight correctness items. Preserve both attributions when the archive lists both reviewers. Keep all eight review 1590 rows. The prior candidate and HF-901 record locate the corresponding code and test leads. Before verification, provide each row with observed exact commands, test assertions or source inspections, an implementer disposition and the final HF-105 test SHA. Include the CAVP and MCP proofs for their ruling 190 findings, the CLI reason assertions, and the source inspections for module size and accessor reuse. Keep any unsupported or unverified item at original severity. [Archived findings](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-evidence.json) · [Review 1590](../../.brokkr/state/tasks/handfest-roadmap/HF-105.md)

### Final workspace gates

Run the gates after the final corpus, parser, adapter, MCP, package and SSH verification. Set `HF105_APPROVAL` to the full approval commit from this run. Check the approval-to-test-commit diff against the eleven allowed paths and confirm any task changes consist solely of completion marks. Record that both adapters compile by default and the anchors and MCP manifests declare no optional features. Replay the full CLI suite with the existing `witness-ots` feature in addition to the default-empty checks above. Record the passing inherited CLI tests from that feature-enabled run on the same SHA. [Anchors manifest](../../crates/handfest-anchors/Cargo.toml) · [MCP manifest](../../crates/handfest-mcp/Cargo.toml) · [CLI manifest](../../crates/handfest-cli/Cargo.toml)

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
test -z "$(git status --porcelain --untracked-files=normal)"
test_sha=$(git rev-parse HEAD)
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

On the final test SHA, the inherited SSH selectors and both restored P-256 refusal regressions pass, the observer calibrates, and the shared-encoder, strict-verification, feature-enabled CLI and workspace checks pass. Finish all 32 historical rows, the 37 linked observations and the implementation task marks before verification. Review 1590 contributes eight shared entries. Protected review supplies independent dispositions after verification. A missing test, an earlier SHA or an unverified claim leaves its affected item open at its original severity. Protected review compares the current approval with the latest verified descendant and checks the final test SHA referenced by each proof. Close-out requires resolution of every finding. Only evidence text and approved task completion marks may follow the test commit without replay. [Planned evidence record](../../docs/reference/p256-conformance.md)

### Review 1198 controls

Use the exact selectors below for the original and restored checks. For each mutation run its affected selector separately, require a nonzero result and record the targeted assertion before restoring the passing original. Use disposable copies of the final test commit and bind the observations to its SHA.

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
git rev-parse --verify HEAD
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
| `cross-suite-disposition-collision` | Inject a cross-map conflict in NIST case `[P-256,SHA-256]/1/1` and read each suite from the full manifest, then read the owning suite directly. Repeat for Wycheproof case `1`. Every one of the six calls returns `DuplicateDisposition` with that owner, exact case ID and `Both`. Each restored single-disposition control loads. Mutate the implementation to check only the requested suite and show an other-owner call fails its assertion despite the direct raw-suite refusal. In a separate mutation remove the overlap check and show the targeted assertion fail. Preserve the duplicate-key checks. |
| `incomplete-nist-row-case-id` | End a started selected row at EOF and before another group header. At each boundary exercise the first row, the row after one complete case and the first row of a repeated selected group. Run both namespaces and assert `Malformed("nist_sigver", id)` for the six IDs below at both boundaries. Mutate the branch to return the boundary's line-only error on a started row and show the exact assertion fail. Exercise an empty selected group separately and retain its location error. Assert the original start lines, labels and reasons in restored complete controls. |

| Case position | Upstream ID | Local ID |
| --- | --- | --- |
| First row | `[P-256,SHA-256]/1/1` | `local-digest/1/1` |
| Later row | `[P-256,SHA-256]/1/2` | `local-digest/1/2` |
| Repeated group | `[P-256,SHA-256]/2/1` | `local-digest/2/1` |

### Final evidence reconciliation

Run all required fixture, manifest and conformance checks on the final test commit. Keep M01–M27b and all later fixture observations traceable to their exact commands, assertions and original results. Reconcile A01r, A01s, A02, A03r, A03s, A04 and A05 individually. Withdraw the unsupported adapter claims from 13fe9e7. Label the historical recorder comparisons accurately. Preserve the ten actual outcomes of the current unchanged adapters separately. For each archived review observation record the ID, wording, attribution, severity, fresh evidence, limitations and disposition. Distinguish the embedded review 1911 archive hash from the supplied export digest. Record exact line counts, review 630 and all reports from entry 825. Earlier holds remain historical. [Historical rulings](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-evidence.json) · [Linked observations](../../.brokkr/state/tasks/handfest-roadmap/HF-105-prior/rulings.json) · [Review 1911 export](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-1911.json)

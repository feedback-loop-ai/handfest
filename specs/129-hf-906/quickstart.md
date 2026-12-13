# HF-906 verification quickstart

## Setup

Use the repository root on `delivery/129-hf-906`. The design is based on `f49a673` and the planning-only prepare pin `6bfe787`. Python 3 and Git run the local checks. Post-implementation verification also needs Brokkr and the pinned Rust toolchain. These commands start no workers.

Verify the committed design and its scope.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py design 129-hf-906
git show --format=short --name-only HEAD
git diff --name-status f49a673 HEAD
git diff --check f49a673 HEAD
```

Complete the new tasks and requirements checklist under the clarified spec. Run the tasks and analyze structural checks once all nine artifacts are committed, alongside fresh independent analysis. The engine's analysis approval must record the commit before implementation. A passing structural check alone leaves approval pending.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py tasks 129-hf-906
python3 .brokkr/recipes/spec/scripts/spec-gate.py analyze 129-hf-906
```

At the exact later delivery candidate run the suites below in a clean checkout. Use `python3` with the standard library. Verify the byte-reader and fixture behavior on Python 3.10 as well as the current delivery interpreter because earlier tests failed on older supported versions. The existing delivery suite runs `brokkr library compile --bundle <directory>` for the root and all eight named recipes when the CLI is present. It also checks the seven compiled chief bindings.

```bash
git rev-parse HEAD
python3 scripts/test-spec-delivery.py -v
python3 scripts/test-retrospec.py
python3 scripts/check-retrospec.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

With the actual new analysis SHA in `approval_pin`, inspect the candidate diff and compare the amended charter with prepared main.

```bash
git diff --name-status "$approval_pin" HEAD
git diff "$approval_pin" HEAD -- specs/129-hf-906/tasks/handfest.md
git diff --check "$approval_pin" HEAD
git diff f49a673 HEAD -- .brokkr/agents/charters/review-chief.md
```

### Local review replay

1. Read the brief and both member reports, the chief ruling, the finding map and prior observations. Verify the archived charter's whole SHA-256 and the independently reviewed prefix and suffix in the contract. Inspect its diff against `f49a673` and the exact candidate wording against the brief. Source the expected bytes from the reviewed reference. [Brief and evidence folder](../../.brokkr/state/tasks/handfest-roadmap/HF-906.md) · [Reviewed instructions](contracts/README.md#reviewed-instructions-and-payload-framing)
2. Rebuild each `cases.json` entry from the original charter decoded as UTF-8 without newline conversion. Indices `at` and `end` are Python character offsets. Concatenate the original text before `at`, the literal `insert` and the original text from `end` onward. Write each re-encoded case to a disposable file and match its SHA-256 against both `cases.json` and `record.json`. Cross-check all 139 names, all 29 mismatch IDs and the 13 finding-to-case links. [Cases](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/cases.json) · [Index](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/record.json) · [Finding map](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/findings.json)
3. Run each disposable file through the same delivery-test checker. In local run notes record candidate SHA, case ID and digest, historical expected and actual outcomes, applicable finding IDs or earlier regression family, and the new reference and payload outcomes against the contract. Include both historical successes and mismatches. Resolve any difference from the new contract, keep the old records intact, and run the additional positive and negative controls that exercise the designated payload itself. The checked-in suite uses its own fixtures and runs without the ignored evidence folder. [Control matrix](contracts/README.md#acceptance-and-refusal-checks) · [Review 982 controls](contracts/README.md#review-982-controls)

## Expected results

- The committed design passes the design gate and its commit changes only the six named design artifacts. The full diff from `f49a673` through the planning approval stays within the nine approved files.
- The delivery suite passes with the real charter and rejects each disposable fixture at its expected condition. Equivalent JSON layouts and key order pass. Reference drift and payload failures appear independently. Replay accounts for 139 cases and 29 historical mismatches, with preserved old outcomes and candidate-specific new observations.
- The root and eight named bundles compile. The seven effective bindings select five Astra and two Qwen chiefs and resolve to the shared charter. The design box lacks Brokkr, so record the missing compiler evidence explicitly. If a delivery box also lacks it, obtain separate operator verification before closure at the identical delivery commit, recording the CLI version, all nine outcomes and the seven actual chief/charter bindings. Continue to run the four source and text/payload checks in either environment. An installed compiler failure or mismatch fails verification.
- Both retrospec checks and formatting, locked Clippy and locked workspace tests pass. The design box also lacks Cargo, so those Rust commands still require candidate evidence. The diff after approval consists of the two declared paths and approved task completion marks. Clean independent review resolves every finding under the existing policy. Keep all commits local.

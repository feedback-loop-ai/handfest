# HF-906 verification quickstart

## Setup

Use the repository root on `delivery/129-hf-906`. The design compares prepared main at `f49a673` with the planning-only prepare pin `6bfe787` and follows the recorded clarification at `8344068`. Python 3 and Git run the artifact checks directly. Delivery verification also requires Brokkr and the Rust toolchain pinned in `rust-toolchain.toml`.

Verify the committed specification, clarification, design and scope. Inspect `cf7be74` for the original six-file design revision. Inspect the latest commit that changed `plan.md` for the design correction. Both commands show the entire commit, so edits outside the authorized paths are visible.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py specify 129-hf-906
python3 .brokkr/recipes/spec/scripts/spec-gate.py clarify 129-hf-906
python3 .brokkr/recipes/spec/scripts/spec-gate.py design 129-hf-906
git show --format=short --name-only cf7be74
design_revision=$(git log -1 --format=%H HEAD -- specs/129-hf-906/plan.md)
git show --format=short --name-only "$design_revision"
git diff --name-status f49a673..HEAD
git diff --check f49a673..HEAD
```

The tasks phase reassesses the open task list and requirements checklist under this design. Once all nine artifacts are committed, run the tasks and analyze structural checks and obtain fresh independent analysis. The recorded approval must cover that exact commit before implementation.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py tasks 129-hf-906
python3 .brokkr/recipes/spec/scripts/spec-gate.py analyze 129-hf-906
```

At the delivery candidate run the suites in a clean checkout without the ignored evidence folder. Verify the byte reader and fixtures on Python 3.10 and the current delivery interpreter. The delivery suite uses `brokkr library compile --bundle <directory>` for the root and all eight named recipes when the CLI is present and must assert the seven effective chief bindings.

```bash
git rev-parse HEAD
python3 scripts/test-spec-delivery.py -v
python3.10 scripts/test-spec-delivery.py -v
python3 scripts/test-retrospec.py
python3 scripts/check-retrospec.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

With Brokkr available, record the CLI version, candidate SHA and exit status for `.brokkr` and the eight `.brokkr/recipes/` bundles. Those are the seven consumers in the bindings table and `arxiv-paper-verify`. Record the actual chief and charter evidence from each of the seven compiled manifests. If the boxed CLI is missing, record the gap and require separate operator verification on the identical delivery commit before closure. The independent Python checks still run in either environment, including the valid manifest control and the single-field wrong-agent, wrong-digest and missing-identity controls through the same assertion as the real compiler checks. [Recipe bindings](contracts/README.md#recipe-bindings)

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
3. Run each disposable file through the same delivery-test checker. In local run notes record candidate SHA, case ID and digest, historical expected and actual outcomes, applicable finding IDs or earlier regression family, and the new reference and payload outcomes against the contract. Include both historical successes and mismatches. Resolve any difference from the new contract, preserve the original records and run the additional controls that exercise edits inside the designated payload. The checked-in suite uses its own fixtures and runs without the ignored evidence folder. [Control matrix](contracts/README.md#acceptance-and-refusal-checks) · [Review 982 controls](contracts/README.md#review-982-controls)

## Expected results

- The committed design passes the design gate. `cf7be74` changes the six named design artifacts, and the correction stays within those six paths. The full diff from `f49a673` through the planning approval contains exactly the nine artifacts.
- The delivery suite passes with the real charter and rejects each disposable fixture at its expected condition. Equivalent JSON layouts and key order pass. Reference drift and payload failures appear independently. Replay accounts for 139 cases and 29 historical mismatches, with preserved old outcomes and candidate-specific new observations.
- The root and eight named bundles compile. The seven effective bindings select five Astra and two Qwen chiefs and resolve to the shared charter. The valid manifest control passes and each single-field mutation reports its exact failure in either CLI environment. Brokkr is absent in this design box. An absent delivery CLI leaves separate operator compilation and binding verification due before closure. An installed compiler error, unknown output or binding mismatch fails verification.
- Both retrospec checks and formatting, locked Clippy and locked workspace tests pass. Cargo is absent in this design box, so the Rust gates require evidence at the delivery candidate. The diff after approval consists of the two declared paths and approved task completion marks. Clean independent review resolves every finding under the existing policy. Keep all commits local.

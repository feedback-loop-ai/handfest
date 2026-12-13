# HF-906 verification quickstart

## Setup

Use the repository root on `delivery/129-hf-906`. Python 3 and Git run the local checks. The compiled checks use an installed Brokkr CLI and the Rust gates use the checked-in toolchain and locked dependencies. These commands do not start a worker or dispatch a workflow.

On the committed design, verify the six artifacts and their coverage of the clarified requirements. Review the return commit against the six design paths.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py design 129-hf-906
git show --format=short --name-only HEAD
```

The later tasks and independent-analysis phases complete and approve the planning record before implementation. After implementation, run the delivery and retrospec checks. The delivery suite compiles the root bundle and all eight named recipes when Brokkr is available, including the seven shared-chief checks. The existing CLI test invokes `brokkr library compile --bundle` separately for every directory.

```bash
python3 scripts/test-spec-delivery.py -v
python3 scripts/test-retrospec.py
python3 scripts/check-retrospec.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Compare the product diff and task marks to the approved independent-analysis commit using its actual SHA as `approval_pin`.

```bash
git diff --name-status "$approval_pin" HEAD
git diff "$approval_pin" HEAD -- specs/129-hf-906/tasks/handfest.md
git diff --check "$approval_pin" HEAD
```

## Expected results

- The design gate reports `129-hf-906 passed design`. The return commit changes only designated design artifacts.
- The delivery suite accepts the real JSON example and covers every disposable rejection case. The T006 fixtures keep the valid link and block alongside an inline or wrapped one-field instruction and fail specifically at the outgoing binding check. The seven effective bindings select five Astra and two Qwen chiefs, all on the same charter. A CLI skip leaves the all-recipe compile and resolved bindings unverified. Run those checks in the delivery environment with Brokkr installed.
- Both retrospec checks exit successfully and the three Rust commands pass. An unavailable tool leaves its check pending.
- The diff after approval contains the two implementation paths and the approved task completion marks. Independent review concludes clean with all findings resolved and no waiver. Commits stay local.


## Review replay

Inspect the complete charter diff from the prepared source. Recompute the prefix hash on the bytes through the LF preceding the one-line clean payload, and verify the exact suffix in the [contract](contracts/README.md). Independently compare both seals against the actual wording. Run the positive, negative, harmless wording and restoration cases from that contract. Check actual agent and charter identities for all seven shared consumers. The CLI-backed check belongs in an isolated clean checkout with no generated worker directory. Record an unavailable CLI explicitly. The operator must supply the compiled proof at the exact candidate before shipment.

For the additional local comparison, the briefing folder contains `HF-906-prior/cases.json`. Every edit uses Python string indices on the unchanged UTF-8 text in the sibling `charter.md`. Rebuild each case from the prefix ending just before `at`, the literal `insert` and the suffix starting at `end`. Match its SHA-256. These 139 earlier controls include 29 observations at the last attempt. Review all earlier classifications against the new separate payload and reference expectations. Keep the missing or competing examples refused and demonstrate the distinct successful payload result on legitimate prose. An earlier diagnostic is historical evidence. Only the original and restored bytes can be assumed to have the original reference. No product test depends on these files.

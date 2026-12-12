# HF-901 · Close SSH-SK Ed25519 fixture evidence gaps

## Scope

A Handfest reviewer can decide whether to close ruling 194 by replaying local software tests for the SSH-SK Ed25519 anchor and CLI and tracing each finding to its evidence. This correction holds HF-105 close-out and can proceed independently of its P-256 conformance work. [HF-901 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-901.md) · [Archived ruling, entry ending in f4dd625f](../../.brokkr/state/tasks/handfest-roadmap/HF-105-review-evidence.json)

Delivery covers test fixtures, tests and a short evidence record. Non-goals include production or dependency changes, new vulnerability research, exploit construction, real credentials or signing hardware, network access, installation, publication and remote writes. A product discrepancy goes upstream. The separate ruling 190 and the 61 proposed milestone stories have their own scope.

## Assumptions

The synchronized baseline at `f49a673035cf1cc217d08e74ba1a41781357225f` supplies the software fixtures and dependencies. An existing assertion can close an item if a reviewer can reproduce what it observes. Archived line numbers identify historical findings. The evidence record must identify the corresponding location in the delivered revision.

## User scenarios

### US1 Verify companion selection at both entry points (P1)

Given a disposable directory containing a readable synthetic handle and its valid public companion, when the anchor or CLI resolves the handle, then the reviewer observes a companion read, zero handle reads and the expected public KeyId. A fake command runner stands in for signing. Given the same observation setup, when a control reads the handle and discards the bytes, then the observer detects that read. A silent control makes the result inconclusive.

### US2 Verify signatures and fixture encoding (P1)

Given a valid software signature with both user presence (UP) and user verification (UV), when the SSH-SK verifier checks it, then verification succeeds with the full signed flags. Given a valid public key and a signature invalid for the signed data, when verification runs, then it refuses the signature. A reviewer can independently tell whether the signature path uses strict Ed25519 verification.

Given the fixture inputs `foo`, `fo` and `f`, when the shared standard Base64 encoder processes them, then the literal outputs are `Zm9v`, `Zm8=` and `Zg==`, respectively.

### US3 Decide whether ruling 194 can close (P1)

Given both archived member notes, when a reviewer follows the test record, then each finding leads to a local command, its asserted outcome and its disposition. Given an outstanding medium or higher finding, when the record is reviewed, then it retains its original severity and blocks closure.

## Functional requirements

- **FR-001** (US1) Exercise handle resolution through the anchor and CLI using disposable local fixtures, standard-library test infrastructure and a fake command runner wherever signing is invoked. Observe file reads during resolution, including reads whose contents are discarded. Calibrate the observation with a separate deliberate handle read.
- **FR-002** (US1) Direct public-file and companion lookup must yield the expected KeyId. A missing companion must cause refusal even when the handle is present.
- **FR-003** (US2) The anchor integration, CLI integration and CLI unit SSH-SK fixtures must all use `handfest_core::base64::encode_standard`. Retire their local encoder copies and check all three padding cases against literal expectations.
- **FR-004** (US2) Bind signature acceptance and refusal to the SSH-SK Ed25519 verifier with existing offline fixtures. Establish strict verification independently of public-key validation. If the public fixtures cannot distinguish strict from ordinary verification, require a reproducible check of the actual signature-verification call and record that limitation.
- **FR-005** (US3) Reconcile each member's findings separately, retaining member attribution and original severity. Each entry must give the current source and test locations, exact local command, observed assertion, relevant passing control, evidence that the assertion detects the condition, disposition and any limitations.
- **FR-006** (US3) Preserve the existing acceptance and refusal behavior identified below. Use the existing dependencies and report a product discrepancy upstream. Resolve every finding for close-out and retain the original severity of any residual.

## Success criteria

- **SC-001** (US1) Each of the two entry points produces the expected KeyId for both supported path forms and refuses the missing companion. For each handle-resolution run the observation shows a companion read and zero handle reads. A separate control under the same conditions detects a discarded handle read. A missing, invalid or unreadable handle alone cannot satisfy this criterion.
- **SC-002** (US2) Evidence traces all three SSH-SK fixture paths to the shared encoder, with zero local encoder copies in those paths. Literal checks pass for zero, one and two padding characters.
- **SC-003** (US2) A valid UP+UV signature (flags `0x05`) verifies, and the valid-key negative control reaches signature verification and returns its expected failure. A reviewer can distinguish a strict call from an ordinary call on that path even when those two fixture outcomes coincide.
- **SC-004** (US3) The record accounts for all eight correctness findings. Seven medium entries cover an opaque non-UTF-8 comment, bare CR between public-key fields, signed UP+UV flags, strict signature checking, discarded handle reads, duplicate Base64 encoding and typed CLI key-option errors (including `ArgumentConflict` for conflicting options). The low entry covers a fake command whose temporary path contains a literal dollar sign followed by a name.
- **SC-005** (US3) The record accounts for all five adversarial findings. The high entry covers bare CR and other control-character refusals for a single public key. The three medium entries cover weak and non-canonical key refusal, invalid point decoding and truncation of inner signature flags/counter fields, and empty/NUL paths plus direct `.pub` dotfile lookup. The low entry accounts for empty Base64 input at the SSH parsing boundary and its panic-free handling.
- **SC-006** (US3) The delivered record reports results for `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` and the affected feature combinations. It identifies external or unavailable platform checks explicitly. Closure requires reproducible evidence for all 13 findings, zero outstanding findings and a delivery diff confined to tests, fixtures and their evidence.

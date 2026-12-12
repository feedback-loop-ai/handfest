# How to read the verification evidence

[Catalog](README.md) · [File coverage](coverage.md) · [Handfest house rules](../docs/house-rules.md)

## Reconstruction method

The baseline is `8c38fc6dd618f344cd368b6985a2b1b50fd7fb3c` on local `main`, before this catalog. It includes the Codex-heavy recipe. The inventory uses the tracked tree, excluding local edits, ignored task briefs, live queue state and untracked recipes. Numbered specs use their own sequence. A backlog item with the same number has no implied relationship.

This backfill follows the single-repository route of the Retrospec workflow in the local `alkem-io/agents-hq` clone at `774a1fc24`. The reference instructions are in `.claude/skills/speckit-retrospec/SKILL.md` there. Three isolated worktrees were used for protocol and storage, signing and approval, and enforcement. A separate pass covered integrations, release engineering, measurements and delivery tooling. The passes traced entry points, implementation files, failure behavior, test cases and Git history. A temporary renderer assembled the nine artifacts from per-capability records. The tracked Markdown and manifests are the editable sources for future changes.

A testable outcome defines a responsibility. For example, signing issues an envelope, verification checks a chain, and an action check accounts for use. They interact with the same CLI and can share test files. A repair to a parser belongs to the parser’s contract. Reconstructed priorities, rationale and alternatives are editorial judgments. They do not establish original author intent, approval dates or a historical design phase.

Each `repos.yaml` uses the JSON subset of YAML to stay readable with Python’s standard library. The implementation pin is an ancestor that changed at least one scoped file. The snapshot fixes the combined behavior. The quickstart records the last change of each file as of that snapshot. Relative links follow the current checkout. To inspect an older version run `git show 8c38fc6:path/to/file` with the recorded path.

## Checks run on 2026-12-12

| Check | Result and scope |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed |
| `cargo test --workspace --locked` | 792 passed |
| `cargo test --workspace --locked --all-features` | 804 passed, including all 240 distinct Rust tests cited in the checklists |
| Core with `--no-default-features --locked` | 81 host tests passed. Host build, Clippy and the `thumbv7em-none-eabihf` build passed. |
| Rust quickstarts | Each of the 46 focused commands selected at least one passing test. |
| `bash plugins/tests/test-hooks.sh` | 34 checks passed |
| `bash scripts/test-packaging.sh` | 14 checks passed with a standard 022 umask. A first run under 077 stopped during the package fixture. |
| `bash scripts/run-paper2-benchmarks.sh --out FILE` | Generated 20 component entries, five end-to-end series and the bootstrap total |
| Brokkr compilation and composition | Starter, Neon, Hydrogen, Codex-heavy, landing and paper configurations resolved. Each policy sweep reported zero unruled cases. The starter emitted an advisory for the residual rule described below. |

The default, focused and all-feature runs overlap. Their counts cannot be added to measure distinct tests. Rust links locate exact test functions. Shell links locate fixture cases or assertions, and workflow links identify commands, settings and transition rules. The latter are inspection evidence. They do not demonstrate a hosted run.

## House rules

This is a scoped review against the [eleven principles](../docs/house-rules.md#architectural-principles). PASS refers to the stated observation. OPEN means the broader obligation lacks proof here. Local exceptions are carried in the affected plans.

| Principle | Finding | Basis |
| --- | --- | --- |
| 1 · Single responsibility and extension | PASS for the decomposition | The [registry](015-anchor-dispatch/plan.md), [policy decision](004-runtime-authorization/plan.md) and [storage](009-atomic-decision-storage/plan.md) have independently testable boundaries. |
| 2 · Configuration | PASS for the mapped inputs | [Tool mappings](006-tool-policy-mapping/contracts/README.md), [command rules](036-command-mapping/contracts/README.md) and [routes](038-http-route-mapping/contracts/README.md) are supplied at the boundary. |
| 3 · Composition | PASS for the selected seams | [Witnessing](013-witness-checkpoints/plan.md) and [signing](015-anchor-dispatch/plan.md) compose providers with callers. |
| 4 · Shared invariants | PASS for the sampled paths | [Exact values](002-exact-json/plan.md) and [shared enforcement](034-shared-authorization/plan.md) provide reusable policy behavior. |
| 5 · Justified scope | PASS for this inventory | Every entry names a caller, implementation and evidence. Planned features are excluded. This does not constitute a dead-code audit. |
| 6 · Complexity | FAIL on two file size guidelines | [cnl.rs](../crates/handfest-core/src/cnl.rs) has 824 lines against 800. [mcp_tests.rs](../crates/handfest-mcp/tests/mcp_tests.rs) has 2,011 against 2,000. Linting passed. Mutation testing remains open. |
| 7 · Pure core and refusal behavior | PASS for checked targets and examples | The reduced-feature core builds on Thumb. [Runtime checks](004-runtime-authorization/checklists/requirements.md) and [ledger opening](010-ledger-opening/checklists/requirements.md) include refusal cases. |
| 8 · Agent interfaces | PASS for selected results | [Request decisions](031-request-check/contracts/README.md) and [MCP responses](044-mcp-invocation/contracts/README.md) expose machine-readable outcomes. |
| 9 · Determinism | PASS for decision boundaries | The [engine](034-shared-authorization/plan.md) supplies time and facts to the decision. Worker model choices belong to [delivery](059-story-delivery/plan.md). |
| 10 · Complete test coverage | OPEN | Named acceptance cases and passing suites establish examples. No complete branch, line or mutation report was produced. |
| 11 · Dependencies | OPEN for the full dependency audit | The [workspace](057-workspace-checks/plan.md) has a lockfile and dependency policy. This pass did not review every dependency justification or run a license audit. The catalog checker adds no library dependency. |

## Limits

- [WebAuthn](023-webauthn-bridge/spec.md) uses an operator-provided helper. This pass exercised fixtures without a live device or personal keys. The same limitation applies to smartcard and hardware-key evidence.
- [Audit](012-ledger-audit/spec.md) has structural limits on amount reconstruction. Joint rollback detection requires an independent [checkpoint](033-audit-cli/spec.md). Tests used simulated witness infrastructure.
- [Distribution](051-build-release-artifacts/spec.md) covers automation and local fixtures. There was no hosted release, channel publication, external pull request or live manuscript submission.
- [Brokkr intake](058-task-intake/plan.md) has an advisory about `REVIEW-RESIDUAL-OK` omitting fields used by harder rules. The preceding rules in the starter table handle security findings and residuals above medium. The other recipes have their own policies. No worker was dispatched and no queue entry was edited during this backfill.
- Roadmap items, eIDAS qualified signing and external certifications need independent delivery evidence. Model-assisted approval, a local signing method or a verified signature alone cannot establish those outcomes.

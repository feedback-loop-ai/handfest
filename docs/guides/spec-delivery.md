# Plan and deliver one Handfest change

Use the same brief for planning, implementation and review. A change lives in `specs/NNN-kebab-name/`. The [catalog](../../specs/README.md) distinguishes new delivery records from the retrospective baseline. [062](../../specs/062-spec-delivery/spec.md) is a completed example.

## Choose a route

| Route | Entry and outcome |
| --- | --- |
| Starter `.brokkr` | Intake records a short brief, then the common planning phases run before the starter implementer and reviewer. |
| `spec` | Deliver a reviewed specification, plan and open tasks. The recipe has no implementer and no product release step. |
| `story-deliver-core` | Default for new stories. Opus implements and Astra reviews adversarially. |
| `story-deliver` | Sonnet implements and Astra reviews adversarially. |
| `story-deliver-core-claude56` | Opus implements and a separate Opus session reviews adversarially. |
| `story-fix-fast` | Helium implements and Astra reviews adversarially. The same verification and review rules apply. |
| `story-codex-heavy` | Plan, implement with Codex Sol at high effort, verify, review and close locally. |
| `story-astrachief-neon-advcarbon-v2h-keep` | Same flow with Neon implementing. |
| `story-astrachief-hydrogen-advcarbon-v2h-keep` | Same flow with Hydrogen implementing. |
| `story-claude-dsh-qwen4chief` | Same flow with Fable implementing, Fable and Opus reviewing and Qwen 4.0-max judging via dsh. |
| `landing-claude-dsh-qwen4chief` | Classify a prepared branch and use the Claude and Qwen review panel. |
| `landing-story-astrachief-advcarbon-v2h-keep` | Classify a prepared branch. Code goes through verification and documentation goes to review. A repair that exceeds the prepared scope enters planning. |
| `arxiv-paper-verify` | The manuscript workflow retains its own revision, tooling, panel and close-out rules. |

### Story models

Use `--recipe story-deliver-core` for a new roadmap story. Bare `brokkr run` selects the intake starter. A resumed run keeps the library pinned when it started.

Each row lists the candidates in fallback order. Every candidate in these four recipes runs at high effort. The two reviewers work in separate sessions and the chief evaluates both reports.

| Recipe | Implementation | Adversarial review | Correctness review | Review chief |
| --- | --- | --- | --- | --- |
| `story-deliver-core` | Opus → Neon → Sol → Flash | Astra → Opus | Sonnet → Sol | Qwen → Opus → Astra |
| `story-deliver` | Sonnet → Opus → Helium → Flash | Astra → Opus | Sonnet → Sol | Qwen → Opus → Astra |
| `story-deliver-core-claude56` | Opus → Neon → Sol → Flash | Opus → Astra | Sonnet → Sol | Qwen → Opus → Astra |
| `story-fix-fast` | Helium → Sonnet → Sol → Flash | Astra → Opus | Sonnet → Sol | Qwen → Opus → Astra |

The [Claude adapter](../../.brokkr/adapters/claude.json) pins `claude-opus-5-6` and `claude-sonnet-5-6`. The other models are Codex Astra 6.3 and Sol 6.2, Gemini 4 Neon and Helium through Antigravity, and Qwen 4 Max and DeepSeek Flash through DSH. The DashScope overlay applies only to the Qwen route.

### Running a recipe

Brokkr 0.17 reads the [project dialect](../../.brokkr/dialects/speckit.json) for SpecKit 0.8.7. Git and Python 3 run the project checks. The recipe does not initialize a new workspace or run an external authoring workflow. The reference patterns are Brokkr's `recipes/triage` and the Alkemio agents-hq `.brokkr/recipes/spec` workflow. Handfest requires planning on every new story and keeps the design and tasks in one repository.

Inspect a recipe without running a worker.

```bash
brokkr library recipes show spec
brokkr library recipes list
brokkr library recipes show story-deliver-core
brokkr library compile --bundle .brokkr
python3 scripts/test-spec-delivery.py
```

For an actual run use a clean, dedicated branch in the intended repository. Supply the complete brief or a path readable from that checkout. A separate worktree does not share ignored task files. Each command below starts workers. Use one route per run.

```bash
brokkr run --recipe spec --feature "Plan a single outcome described in the attached task brief"
brokkr run --recipe story-deliver-core --feature "Implement the agreed outcome in specs/NNN-kebab-name"
```

For parallel roadmap runs, use a separate checkout and reserve a unique prospective directory in each brief. Copy the ignored roadmap brief and its referenced index into the checkout. Start dependent work on a revision containing all prerequisite deliveries.

Replace the description or example ID with a real task. An existing prospective change named in the commission is rechecked through all phases. A new story can run straight through planning and implementation in one run. Do not select an implemented retrospective directory as an editable plan. A scope change after delivery receives a new ID and a link to the earlier behavior.

## Gates and return paths

1. **Prepare** records a clean Git revision. A dirty checkout parks before authoring.
2. **Specify** uses Sonnet 5.6 with Astra 6.3 as fallback to select a unique number, read the source story and commit its observable outcomes. A missing brief or inseparable multi-outcome commission goes to the operator.
3. **Clarify** uses Sonnet 5.6 with Astra 6.3 as fallback to resolve supported answers. Consequential unknowns remain marked `[NEEDS CLARIFICATION]` and park. Record the decision on the branch and resume with the operator's ruling or commission the same change again.
4. **Design** uses Sonnet 5.6 with Sol 6.2 as fallback to compare alternatives, name exact affected paths and establish data, compatibility and verification contracts. The plan cites every FR and SC.
5. **Tasks** uses Sonnet 5.6 with Sol 6.2 as fallback to order work and proof tasks. The checklist covers every requirement and success criterion. Each author receives one validation retry. An earlier defect returns to the preceding author with bounded visits.
6. **Analyze** runs the structural check and an independent read-only judgment by Opus 5.6 with Astra 6.3 as fallback. The final gate requires both outcomes, one consistent directory and a planning diff confined to the nine artifacts. A finding returns to specify, design or tasks. A third analysis with findings parks. A passing result records the approved commit for verification.
7. **Deliver** sends spec-only runs to review. Stories implement the plan, commit the completed tasks and run the existing Rust gates. Verification compares the approval commit with HEAD. Only declared paths and task completion marks may change. The independent panel and chief retain the protected review. A security hold stops delivery. A defective approved plan parks the implementation. Medium or higher residuals block shipment. Story runs return to implementation for up to two repairs. An exhausted medium finding parks the run and a higher one stops it. Only low or informational findings can ship as flagged debt. A queued dependency on `shipped` requires a clean ending. Operators own pushes and merges.

The engine supplies the role instructions, earlier results and return context. Deterministic checks establish structure, traceability and scope. The judge and panel assess the meaning, feasibility and evidence of the work.

The engine forwards typed inputs across phases. The prepare and analyze gates each supply a Git revision in their own `inputs.change`. Authoring phases carry the directory name in `inputs.change`. Use `context.results.specify.inputs.change` for the directory throughout delivery. Free-text notes remain available in the journal and on a return.

## Artifact contract

Each planning phase commits only its assigned files. Use the exact headings and ID forms below. Use repository-relative filenames without globs.

| Artifact | Required content |
| --- | --- |
| `spec.md` | `## Scope`, `## User scenarios`, `### US1 Outcome (P1)` and a Given/When/Then example for each story. Use `## Functional requirements` with `- **FR-001** (US1) ...` and `## Success criteria` with `- **SC-001** (US1) ...`. Cite the brief. Add `## Clarifications` with sourced answers before design. |
| `plan.md` | `## Approach`, `## House rules` and `## Verification`, including the FR and SC IDs. |
| `research.md` | `## Decision` and `## Alternatives` with tradeoffs. |
| `data-model.md` | `## State and constraints` for persisted or transient state. |
| `contracts/README.md` | `## Interface` and `## Compatibility` with inputs, outputs and refusal behavior. |
| `quickstart.md` | `## Setup`, a fenced bash or sh command and `## Expected results`. |
| `repos.yaml` | JSON subset of YAML. See the example below. Include all planned product, documentation and proof paths. |
| `tasks/handfest.md` | One line per task and `## Dependencies`. Cite earlier task IDs for prerequisites. Use inline code only for the exact target paths. Include every planned path. |
| `checklists/requirements.md` | Checked quality items for every FR and SC. Keep implementation progress in the task list. |

```json
{
  "feature": "123-example",
  "route": "delivery",
  "repos": [{"name": "handfest", "base": "main", "paths": ["src/example.rs", "tests/example.rs"]}]
}
```

```markdown
- [ ] T001 [US1] Implement FR-001 in `src/example.rs`
- [ ] T002 [US1] Prove SC-001 after T001 in `tests/example.rs`
```

Set `[X]` on completed tasks without editing the remaining text. Record commands and proof in run notes. The plan remains the original decision record. The delivery ledger carries the run evidence. For a run on a shared store it carries only the repository head and the commits, because the ship step cannot reach that store. Read the checks and review findings of such a run with `brokkr runs inspect --store <store> --run <run>`. Keep `repos.yaml` in the delivery format. The separate `retrospec` route uses historical Git pins and checked evidence links.

## Queue compatibility

The realm now declares `speckit`. A waiting entry pinned to the earlier map can show a dialect change. Review the map difference before re-pinning affected entries with Brokkr. A recipe reuses its name. Re-pinning preserves the entry and its dependencies. Running or completed runs keep their original history.

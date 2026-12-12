---
name: speckit-retrospec
description: Reverse engineer implemented Handfest capabilities from a Git revision, change range or path into single-responsibility specs with evidence, contracts and completed tasks. Use for spec backfills, coverage audits and updates after delivery.
---

# Handfest Retrospec

Use the single-repository version of the agents-hq workflow here. Read [the catalog](../../../specs/README.md) and [house rules](../../../docs/house-rules.md). Start with `$speckit-retrospec HEAD`, a range such as `BASE..HEAD`, or a path. Treat a request for coverage or a preview as read-only.

## Establish evidence

1. Resolve the requested commit with `git rev-parse --verify <ref>^{commit}` and record the actual base and branch. For a full inventory use `git ls-tree -r --name-only <sha>`. For a range inspect `git diff --name-status -M <base> <sha>` and the diff. Follow renames and removed behavior into compatibility notes. Report local changes separately. Uncommitted work can inform a draft, but cannot supply an implementation pin.
2. Read the actual artifacts with `git show <sha>:<path>`. Trace each public command, API, policy transition or integration from its caller through the implementation into positive and refusal tests. Include feature flags, generated defaults and fixtures. Check relevant history with `git log -- <path>`. Compare older prose and roadmap claims with executable behavior. Treat release wiring, local fixtures and live deployments as distinct evidence.
3. Group by independently testable outcome. A signature check and its CLI caller can share files. A separate approval transport or an audit replay has its own contract and failure conditions. Keep fixes, tests and docs with the behavior they protect. Map shared paths to every relevant concern. Account for ancillary files explicitly. Never infer delivery from a task brief or issue alone.

## Reconcile and write

- Look up existing IDs by both behavior and evidence in the catalog and coverage map. Update a matching feature in place. Keep unrelated specs and earlier historical pins intact. For a new responsibility use the next unused three-digit prefix across numbered directories and branch names, followed by a short kebab-case name.
- Show a proposed split and any ambiguous ownership during discovery. If the user asked for the backfill, proceed with clear concerns. For a preview, stop at the mapping and gaps. Isolate parallel writers by concern when using worktrees, then reconcile in one catalog. Keep the Git history of delivered work intact.
- Use [001](../../../specs/001-mandate-language/spec.md) and its sibling artifacts as a concrete example. Write the following files under `specs/NNN-name/`.

| File | Required content |
| --- | --- |
| `spec.md` | One outcome, implemented status, real scope and assumptions, prioritized US stories, Given/When/Then examples, boundary cases, testable FR requirements, measurable SC criteria. Keep design choices in the plan. |
| `plan.md` | Technical flow, actual components and files, dependency links, house-rule review with specific gaps and complexity exceptions. |
| `repos.yaml` | Use the JSON subset of YAML shown in the example. Set the actual snapshot and an ancestral implementation commit touching the feature. List all scoped source and evidence paths. |
| `tasks/handfest.md` | Completed `- [X] T001 [US1]` tasks with repository paths, grouping by story, verification evidence and dependencies. Keep future proposals out. |
| `research.md` | Observed choice, inferred rationale, alternative and tradeoff. Attribute historical intent only if documented. |
| `data-model.md` | Field types, constraints, relationships, transitions and transient state where appropriate. |
| `contracts/README.md` | Caller inputs, outputs, failure behavior, earlier behavior and compatibility. Use the actual interface, including for internal features. |
| `quickstart.md` | Prerequisites, exact safe check, expected results, limits and file inventory. |
| `checklists/requirements.md` | Link stories to FR, SC, completed task IDs and exact evidence. Use relative Markdown links with a code-formatted test name or literal marker and a pinned line number. Check only supported claims. |

## Verify and report

Run the smallest meaningful local checks and confirm tests actually ran. Use disposable fixtures. Avoid personal keys, live signing, publication and worker dispatch. Read [the verification notes](../../../specs/assurance.md) for what the baseline established.

Update the catalog. Run `python3 scripts/check-retrospec.py` from the repository root. For a new full inventory, review `python3 scripts/check-retrospec.py --map <sha>` before replacing the coverage map. For a partial update, preserve the earlier map as a snapshot and account for every changed path in the report. Investigate stale evidence and duplicate ownership by reading the actual behavior.

Report the revision, added and updated responsibilities, mapped paths, omissions, unverified claims and commands run. Follow the repository's commit rules for requested edits. The workflow never changes Brokkr routing or moves backlog items on its own.

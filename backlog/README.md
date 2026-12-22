# Handfest backlog

Handfest lets a principal delegate bounded authority to an agent and lets a resource owner verify what the agent may do. The first release focuses on trustworthy enforcement and accounting. The second takes that contract into applications.

[Browse the backlog by milestone and epic](index.md) · [GitHub project](https://github.com/orgs/feedback-loop-ai/projects/1) · [Specification catalog](../specs/README.md)

| Milestone | Outcome | Product stories | Supporting corrections |
| --- | --- | ---: | ---: |
| [v0.1](milestones/v0.1.md) | Rehearse a release with verified trust and accounting behavior | 11 | 9 |
| [v0.2](milestones/v0.2.md) | Exercise embedded enforcement, mail and broker pilots, and offline replay | 12 | 0 |

HF-9xx corrections belong to the v0.1 epics for planning. Brokkr retains their separate correction identities. The 38 stories for v0.3 storage and integrations, v0.4 European identity and v0.5 organizational governance remain deferred in Brokkr.

## How to make a change

1. Edit the milestone, epic or story Markdown here first. [roadmap.json](roadmap.json) records ownership, priority, dependencies, reserved specification directories and GitHub numbers. Keep identifiers stable across retries. The retrospective catalog has its own numbering.
2. Run `python3 backlog/manage.py --generate` and review the [index](index.md). Run `python3 backlog/manage.py` for the offline consistency check. Commit the reviewed files together.
3. Run `python3 backlog/manage.py --github` to compare with GitHub. With repository write access, `python3 backlog/manage.py --apply` updates mapped issue titles and bodies from Git. Preserve discussion in comments. Recheck after changes. For new items, create the matching milestone or issue, assign its parent and milestone, add it to the project and record its number. Structural mismatches are reported for explicit reconciliation.
4. Use the [delivery workflow](../docs/guides/spec-delivery.md) to plan changes with Brokkr. Carry approved scope changes into the delivery brief before starting a new run. Brokkr owns execution, detailed verification and review evidence. The index lists planned spec directories, including work that has yet to land.

Git defines scope and acceptance. GitHub tracks discussion and integration. A local shipment can still be awaiting integration, so keep its issue open until the change lands and its acceptance evidence is available. The mirror leaves issue state, comments and project status alone.

## Reading dependencies

Higher numbers indicate higher scheduling priority. A shipment prerequisite requires a clean shipment unless explicitly marked `shipped-flagged`. That exception lets HF-905 verify the correction for HF-102. Integration prerequisites require testing the combined changes. Parallel work can cross milestone boundaries when its own prerequisites are met.

# Design record · Classify an existing branch for landing

## Observed decision

The classifier checks the merge base against origin/main or main, reads path patterns from the repository definition and compares the diff. The landing table prepends this decision to the inherited story gates. Remediation can still enter implementation.

## Inferred rationale

A repository-owned class definition keeps classification tied to the files the project considers safe to skip building.

## Alternative and tradeoff

Hard-coding Markdown extensions would bypass the project’s own classification and treat missing configuration as permission.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

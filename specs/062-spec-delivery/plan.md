# Plan for specification-driven delivery

## Approach

For FR-001 and FR-002 use a project SpecKit dialect, Codex authors, deterministic checks and an independent analysis judge. The spec-only recipe owns the planning seats, panel and close-out. The Neon story adds implementation and verification. Hydrogen and Codex-heavy change only the implementer. Share the phase definitions with the standalone starter and test them for parity.

For FR-003 return drift to the earliest defective artifact, with at most three analysis visits. For FR-004 check the delta from the approved commit before the Rust suite. Keep the approved task text and allow only completion marks. Preserve the retrospective catalog as historical evidence.

## House rules

One validator owns the artifact grammar. Configuration controls the model roles and transitions. All checks use local Python, Git and Brokkr. Unresolved decisions park and the existing protected review and security hold remain mandatory. No change to Rust dependencies or authorization decisions. Complete branch coverage remains unmeasured.

## Verification

For SC-001 compile the committed recipes, inspect the resolved order and exercise the real engine using local fixture seats. For SC-002 run focused mutation tests against temporary Git history. Check the original retrospective corpus and run formatting, lint and locked Rust tests.

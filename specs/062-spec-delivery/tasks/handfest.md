# Handfest delivery tasks

- [X] T001 [US1] Define the spec authors and their instructions (FR-001) `.brokkr/agents/README.md`, `.brokkr/agents/analyze.json`, `.brokkr/agents/charters/analyze.md`, `.brokkr/agents/charters/clarify.md`, `.brokkr/agents/charters/design.md`, `.brokkr/agents/charters/specify.md`, `.brokkr/agents/charters/tasks.md`, `.brokkr/agents/clarify.json`, `.brokkr/agents/design.json`, `.brokkr/agents/specify.json`, `.brokkr/agents/tasks.json`
- [X] T002 [US1] Declare the dialect and its checks after T001 (FR-002) `.brokkr/dialects/speckit.json`, `.brokkr/dialects/speckit/analyze.md`, `.brokkr/dialects/speckit/clarify.md`, `.brokkr/dialects/speckit/design.md`, `.brokkr/dialects/speckit/return.md`, `.brokkr/dialects/speckit/specify.md`, `.brokkr/dialects/speckit/tasks.md`, `.brokkr/realms.json`
- [X] T003 [US1] Compose the planning and implementation seats after T002 (FR-001) `.brokkr/bundle.json`, `.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/bundle.json`, `.brokkr/recipes/spec/bundle.json`, `.brokkr/recipes/story-astrachief-hydrogen-advcarbon-v2h-keep/bundle.json`, `.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/bundle.json`, `.brokkr/recipes/story-codex-heavy/bundle.json`
- [X] T004 [US1] Document and check the same entry paths after T003 (SC-001) `.brokkr/agents/README.md`, `docs/guides/spec-delivery.md`, `scripts/test-spec-delivery.py`, `specs/README.md`
- [X] T005 [US2] Bound upstream corrections and protect review after T004 (FR-003) `.brokkr/policy.json`, `.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json`, `.brokkr/recipes/spec/policy.json`, `.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json`
- [X] T006 [US2] Bind implementation and review to approved artifacts after T005 (FR-004) `.brokkr/agents/charters/implementer.md`, `.brokkr/agents/charters/review-adversarial.md`, `.brokkr/agents/charters/review-chief.md`, `.brokkr/agents/charters/review-correctness.md`, `.brokkr/agents/charters/reviewer.md`
- [X] T007 [US2] Check the approved scope and move shared ship handling to the spec parent after T006 (FR-004) `.brokkr/recipes/spec/scripts/ship-seat.sh`, `.brokkr/recipes/spec/scripts/spec-gate.py`, `.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/scripts/ship-seat.sh`, `.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/scripts/verify-seat.sh`, `.brokkr/scripts/ship-seat.sh`, `.brokkr/scripts/verify-seat.sh`
- [X] T008 [US2] Prove negative cases and preserve historic checks after T007 (SC-002) `scripts/check-retrospec.py`, `scripts/test-spec-delivery.py`

## Dependencies

Apply the changes in task order. Policy and charter reviews can proceed independently after the graph compiles.

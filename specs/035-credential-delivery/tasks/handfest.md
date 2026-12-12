# Handfest tasks · Load operator credentials after authorization

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Supply a credential on permit

- [X] T001 [US1] Supply a credential on permit in [`crates/handfest-pep/src/secret.rs`](../../../crates/handfest-pep/src/secret.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-pep/tests/pep_tests.rs`](../../../crates/handfest-pep/tests/pep_tests.rs) with `credential_source_file_and_env_enforce_security_invariants`.

## US2 · Stop unsafe delivery

- [X] T003 [US2] Stop unsafe delivery in [`crates/handfest-pep/src/secret.rs`](../../../crates/handfest-pep/src/secret.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs) with `deny_and_pre_gate_refusals_never_load_secrets_never_exec_and_preserve_quota`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

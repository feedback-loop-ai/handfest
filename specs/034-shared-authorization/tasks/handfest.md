# Handfest tasks · Shared authorization for a verified mandate chain

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Enforce a shared allowance

- [X] T001 [US1] Enforce a shared allowance in [`crates/handfest-pep/src/engine.rs`](../../../crates/handfest-pep/src/engine.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-pep/tests/pep_tests.rs`](../../../crates/handfest-pep/tests/pep_tests.rs) with `gate_engine_authorizes_enforces_quotas_and_records_pre_gate_denial`.

## US2 · Attribute refused requests

- [X] T003 [US2] Attribute refused requests in [`crates/handfest-pep/src/engine.rs`](../../../crates/handfest-pep/src/engine.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-pep/tests/pep_tests.rs`](../../../crates/handfest-pep/tests/pep_tests.rs) with `gate_engine_authorize_at_rejects_mismatched_request_actor_key_on_valid_chain_without_consuming_quota`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).

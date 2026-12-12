# Quickstart · Install the review skills and local templates

## Setup

Use Bash and Python 3.11 or later for the test fixtures. The test creates temporary home directories to exercise first and repeated installs.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash plugins/tests/test-hooks.sh
```

## Expected results

- All three skill copies match their sources and both private directories have mode 0700.
- The active policy is byte-identical across reinstall and the service command retains the intended path.

The selected local command passed. The hook suite reported 34 checks.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`plugins/install.sh`](../../plugins/install.sh) | Implementation | `38cb248` |
| [`plugins/agy/SKILL.md`](../../plugins/agy/SKILL.md) | Reference | `bf60f45` |
| [`plugins/claude-code/SKILL.md`](../../plugins/claude-code/SKILL.md) | Reference | `bf60f45` |
| [`plugins/README.md`](../../plugins/README.md) | Reference | `fe3438c` |
| [`plugins/systemd/handfest-approver.service.example`](../../plugins/systemd/handfest-approver.service.example) | Implementation | `bf60f45` |
| [`plugins/tests/test-hooks.sh`](../../plugins/tests/test-hooks.sh) | Verification | `38cb248` |

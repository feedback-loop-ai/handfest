# Check planning locally

## Setup

Use Python 3, Git, Brokkr 0.17 and the repository toolchain. The test suite creates disposable repositories.

```bash
python3 scripts/test-spec-delivery.py
python3 scripts/check-retrospec.py
brokkr library recipes show story-codex-heavy
```

## Expected results

The planning tests accept a complete proposal and reject inconsistent scope and evidence. The historical catalog still has 61 retrospective specifications. The composed story starts with a clean baseline and requires analysis before implementation.

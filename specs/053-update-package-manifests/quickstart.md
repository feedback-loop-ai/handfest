# Quickstart · Bind package channels to stable release checksums

## Setup

The test suite operates on copies with synthetic versions and checksums, leaving real package definitions untouched.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash scripts/test-packaging.sh
```

## Expected results

- Four platform archive digests are matched to the applicable channel blocks by the fixture checks.
- Failure fixtures show no partial manifest change and preserve the tested 0600 mode.

The selected local command passed. The packaging suite reported 14 checks using local fixtures.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`packaging/bump-from-sums.sh`](../../packaging/bump-from-sums.sh) | Implementation | `1208316` |
| [`packaging/lib/checksums.sh`](../../packaging/lib/checksums.sh) | Implementation | `1208316` |
| [`packaging/homebrew/handfest.rb`](../../packaging/homebrew/handfest.rb) | Implementation | `1208316` |
| [`packaging/aur/PKGBUILD`](../../packaging/aur/PKGBUILD) | Implementation | `1208316` |
| [`flake.nix`](../../flake.nix) | Implementation | `1208316` |
| [`scripts/test-packaging.sh`](../../scripts/test-packaging.sh) | Verification | `1208316` |

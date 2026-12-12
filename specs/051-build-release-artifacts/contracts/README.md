# Contract · Build and attest versioned distribution artifacts

## Inputs, outputs and failures

The workflow listens to `v*` pushes. It produces release assets and `SHA256SUMS`. A stable version gates package repository and tap jobs. The local verification command checks packaging definitions without publishing.

## Examples

- **Match the intended version** · Given a candidate version and workspace manifest, when the release job checks the tag, then only a matching supported version reaches packaging.
- **Reuse the verified build** · Given a verified platform build, when the distribution job creates an archive and supported native packages, then the formats use the same five binaries.

## Compatibility

Earlier consumers can still compile the workspace. A prerelease exposes release assets while leaving the stable channels untouched.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

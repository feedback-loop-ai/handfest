# Contract · Bind package channels to stable release checksums

## Inputs, outputs and failures

`packaging/bump-from-sums.sh --version X.Y.Z --sums PATH` edits local channel manifests. It rejects prerelease inputs, incomplete sets and conflicting digests. Downstream publication is separate.

## Examples

- **Update platform checksums** · Given a stable version and one release digest per required platform, when I render the three channel definitions, then each architecture selects its own archive digest.
- **Retain a usable previous revision** · Given duplicate or missing checksum entries, when I attempt to update the manifests, then the update fails and preserves their previous contents.

## Compatibility

Clients retain their native manifest formats. Prepublication values are placeholders until verified sums are installed.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

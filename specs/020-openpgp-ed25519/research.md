# Design record · Issue grants with an OpenPGP signing key

## Observed decision

OpenPgpEd25519Signer obtains the public packets through `gpg --batch --export` and delegates signing to GnuPG. OpenPgpEd25519Verifier reconstructs the packet digest from the statement, hashed signature fields and trailer before verifying Ed25519.

## Inferred rationale

Separating the GnuPG integration from packet verification keeps a keyring off recipient hosts. The verifier consequently supports a specific packet subset.

## Alternative and tradeoff

Using a local trust database for verification would make the outcome depend on each recipient’s GnuPG configuration.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

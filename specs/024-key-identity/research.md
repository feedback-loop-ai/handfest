# Design record · Create a local identity or resolve its public identifier

## Observed decision

`cmd_keygen` creates an Ed25519 keypair and serializes its key file. The file branch writes with restricted permissions and prints the public ID. `run_keyid_cli` resolves the selected signing source and prints its identifier.

## Inferred rationale

A printable public identifier allows an author to prepare terms without keeping private signing material in a draft.

## Alternative and tradeoff

Creating a new key at each profile lookup would invalidate references to an existing identity.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

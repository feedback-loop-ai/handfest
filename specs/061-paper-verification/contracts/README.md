# Contract · Review manuscript evidence through publication gates

## Inputs, outputs and failures

Compile `arxiv-paper-verify` to inspect the gates. `PAPER_TEX`, `PAPER_BIB` and `PAPER_PDF` select the inputs. A clean judgment still requires the shared drift and working-tree checks at ship.

## Examples

- **Check one selected manuscript** · Given the default target or explicit target overrides, when the revision passes the bibliography, links, hygiene, PDF and reproduction gates, then four disciplines can assess the checked manuscript.
- **Require a clean panel result** · Given a panel with an unresolved concern, when the chief rules on the evidence, then the concern prevents shipping until resolved.

## Compatibility

The target file changes the default from the first paper to the second. Explicit paths can still select the earlier manuscript without duplicating the recipe.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

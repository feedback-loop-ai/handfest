# Contract · Install the review skills and local templates

## Inputs, outputs and failures

`plugins/install.sh [--handfest-home DIR]` uses `HANDFEST_HOME` or `$HOME/.handfest`. The client skill locations remain under HOME. Unknown arguments exit 2. Invalid target characters or absent HOME stop installation.

## Examples

- **Prepare a private configuration area** · Given a new absolute configuration directory, when I install the integration files, then each template refers to the same selected location.
- **Keep local policy on upgrade** · Given an edited policy and a path containing punctuation, when I run the installer again, then the active policy survives and the example is refreshed.

## Compatibility

Earlier hand configuration remains usable. A localized example is a candidate for operator review, and the installer leaves an existing policy in place.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

# Design record · Install the review skills and local templates

## Observed decision

The Bash installer localizes JSON, TOML, shell command and systemd strings separately. It writes templates via temporary files and uses the Antigravity skill source for the Codex copy. The user service example is staged alongside the client templates.

## Inferred rationale

Generating a separate example tree keeps configuration changes visible and allows a policy to evolve independently of installed defaults.

## Alternative and tradeoff

Overwriting each client’s live configuration would couple a routine upgrade to an unreviewed policy change.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

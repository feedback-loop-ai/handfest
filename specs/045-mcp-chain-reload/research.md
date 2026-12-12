# Design record · Refresh MCP mandate files during a session

## Observed decision

`ChainReloader::load_initial` reads regular files and ties each opened handle to the watched path. `reload_if_changed` compares fingerprints and rechecks file identity after verification. `refresh_chain_if_changed` replaces the engine chain on success and records a reload error on failure.

## Inferred rationale

Checking files at use time avoids an always-running watcher. An idle session observes changes only upon a later operation.

## Alternative and tradeoff

Retaining the last working chain through a failed reload could extend a withdrawn delegation.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

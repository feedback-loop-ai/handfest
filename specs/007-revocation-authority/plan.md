# Implementation plan · Authority and timing for mandate and key revocation

**Handfest** · Rust 2021 · `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`parse_canonical_revocation` checks the text and `RevocationSnapshot::insert` validates the verified statement. `check_chain_revocations` walks root to leaf, checking the mandate, grantor key and grantee key at each hop. Within each check it visits statements in ID order.

## Project structure

- [`crates/handfest-core/src/revocation.rs`](../../crates/handfest-core/src/revocation.rs)
- [`crates/handfest-core/src/gate.rs`](../../crates/handfest-core/src/gate.rs)
- [`specs/grammar.ebnf`](../../specs/grammar.ebnf)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [001 · Canonical mandate text and identifiers](../001-mandate-language/spec.md)
- [011 · Durable revocation records and enforcement](../011-persisted-revocations/spec.md)
- [032 · Issue and record a signed withdrawal from the CLI](../032-revoke-cli/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Let principals withdraw a grant or key across its descendants while ignoring withdrawals from unrelated parties. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`ea58445` · feat(protocol,cli,mcp): implement HANDFEST REVOKE v1 cryptographic grant revocation

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.

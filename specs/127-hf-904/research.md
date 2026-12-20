# HF-904 design decision

## Decision

Stamp the installer’s selected spelling and independently captured physical root identity into the three skills and the operator handoff. Keep format-specific escaping and one common reader maintained as inert installer source. The operator’s protected confirmation carries the independently selected executable into later shells. Read the selected public fields at use, compare the root portion of supported aliases by identity and keep exact, nonfollowing managed-child checks. Resolve the physical bootstrap directory before passing it to the CLI’s lexical component walk. [Installer](../../plugins/install.sh) · [CLI initialization](../../crates/handfest-cli/src/init.rs) · [Reader contract](contracts/README.md#one-reader-for-the-selected-public-file)

Use one checked publication procedure and explicit success ordering in the published instructions. A standalone audit and the hook exports sit inside their applicable guards. The support cost is extra operator checks, refusal on ambiguous filesystem state and more demanding fixture proof. In return, the procedure can show why a specific file, ledger or consumer is safe to hand over in a fresh ordinary shell. A successful intermediate command with stale state around it cannot authorize the next operation. The existing direct MCP command preserves consumer compatibility and limits this assurance to the operator handoff. [Publication](contracts/README.md#mandate-outputs) · [Audit](contracts/README.md#ordinary-ledger-use) · [Direct server handoff](contracts/README.md#direct-server-handoff)

## Alternatives

| Alternative | Tradeoff |
| --- | --- |
| Use `${HANDFEST_HOME:-$HOME/.handfest}` in prose and commands | Smallest edit. A later shell loses a flag-only selection, resolves a relative value against a different directory or picks the populated default. The real historical installer offers the direct comparison. |
| Normalize every template and profile operand to a physical spelling | Makes string equality simple and changes the existing template representation for supported aliases. Keep literal renderer contracts and compare root identity separately from exact managed suffixes. Use physical paths where bootstrap and socket semantics require them. |
| Trust `set -e`, a successful request or the existence of the old final file | Shortens guide snippets. Ordinary Bash and compound command contexts require explicit guards. A success with empty output, a late destination collision or a writer failure with a valid old target can still reach adoption without the independent checks. |
| Add a runtime wrapper around the direct server | Can extend checking to automatic starts. Changes the packaged command line and startup boundary and requires separate commissioning. |
| Assert separately computed expected paths in tests | Gives a small fixture but misses a mutated published source or dropped guard. Compare independently established expected facts with operands and observed transitions obtained from the actual published procedure. |

## Evidence

Review 04c55403 found three installed guidance mismatches while fifteen template and command path comparisons passed. Review 352 found four high, nine medium and one low remaining findings on the refused candidate. The operator’s inert traces isolate unconstrained publication, shell fallthrough and reader errors including missing policy, root alias refusal and unbound-variable failure. Review 6398 supplies the earlier positive and refusal controls. These records guide the design and define regressions for fresh fixture evidence on the eventual delivery revision. [Original review register](../../.brokkr/state/tasks/handfest-roadmap/RELEASE-REVIEW.md) · [Review 352](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review.json) · [Diagnostics and trace index](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/DIAGNOSTICS.md) · [Review 6398 adversarial](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review-6398-adversarial.md) · [Review 6398 correctness](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review-6398-correctness.md)

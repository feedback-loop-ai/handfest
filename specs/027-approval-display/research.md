# Design record · Review the exact terms in a terminal or desktop prompt

## Observed decision

`WysiwysPromptView` validates canonical round trips, display characters, signer and mandate ID, then formats the full review. TtyPrompt reads a bounded answer from the controlling terminal. DesktopPrompt runs a platform dialog with the display supplied as data.

## Inferred rationale

A single validated display keeps metadata aligned across prompts. Exact input reduces accidental confirmation at the cost of rejecting otherwise familiar affirmative variants.

## Alternative and tradeoff

A summary-only dialog would obscure canonical clauses and make it harder to compare the grant with the signed artifact.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

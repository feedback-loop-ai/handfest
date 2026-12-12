# Design record · Route approvals to the active desktop or tmux session

## Observed decision

AutoPrompt chooses a desktop when a display is available and otherwise queries tmux. TmuxPrompt writes the review into a private directory and invokes the internal popup. The popup checks for trailing input before creating a confirmation and the parent validates the result.

## Inferred rationale

Rechecking clients per request follows session changes. The extra command and popup startup consume part of the approval deadline.

## Alternative and tradeoff

Caching the first selected client for the daemon lifetime could send later prompts to an inactive terminal.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

# Contract · Review the exact terms in a terminal or desktop prompt

## Inputs, outputs and failures

`handfest-approver --prompt tty` reads from `/dev/tty`. `--prompt desktop` uses Zenity or macOS osascript. A valid approval proceeds to the configured signer. An unsuccessful dialog or invalid view never authorizes signing.

## Implementation entry points

[`TtyPrompt`](../../../crates/handfest-approver/src/prompt.rs#L256) · [`DesktopPrompt`](../../../crates/handfest-approver/src/prompt.rs#L463)

## Compatibility

The desktop and terminal backends share one display format. Current terminal behavior requires a complete affirmative line and rejects extra buffered replies.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)

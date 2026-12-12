# Design record · Frame and correlate MCP requests over stdio

## Observed decision

`read_bounded_line` accepts UTF-8 lines terminated by LF or CRLF and rejects bare CR. `McpProxy::run` uses exact JSON, classifies envelopes and admits frames into `SessionState`. It routes `initialize`, `ping`, `tools/list` and `tools/call` and tracks the expected response kind.

## Inferred rationale

Retaining identifier spelling and numeric value enables exact correlation while bounding accepted identifiers. This excludes some numeric spellings on input.

## Alternative and tradeoff

Matching raw text alone would discard numerically equivalent upstream replies.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

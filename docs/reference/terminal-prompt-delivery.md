# Terminal prompt delivery record

HF-911 makes the standalone terminal prompt (`--prompt tty`) sign only after one exact `yes` line that it read for the request on screen. The [CLI reference](cli.md#terminal-prompt) describes its use and the [security model](../security-model.md) its limits. This record holds what was left alone, what has to be corrected on another tree, and what was and was not tested.

Base: main `01a31c31e047548413c3145f2795ee7e1412881e`. Every result was observed on Linux on 23 December 2026 and is the implementer's.

## Statements left alone

### Product brief

These lines of `docs/product-brief.md` still describe the terminal prompt or the popup as uncorrected. The operator keeps that file.

| Line | Content |
| --- | --- |
| 35 | The limit on the answer given at the prompt, for the popup and the terminal |
| 72 | The open-limit row of the terminal prompt |
| 116 | The HF-103 row, which waits for HF-907 and HF-911 |
| 218 | The HF-907 row, not delivered |
| 227 | The HF-911 row, not delivered |
| 249 | The owner question of the terminal prompt |
| 279 | The `handfest-approver` row, for the popup and the terminal |

### P-256 review packet

`docs/reference/p256-review-packet.md` says nothing about the terminal prompt, and this story edits none of the files that it pins. Five of its digests already differ at the base: `crates/handfest-anchors/src/lib.rs` and, in `crates/handfest-core/src`, `lib.rs`, `gate.rs`, `gate/evaluation.rs` and `gate_errors.rs`. The same five differ on the delivered tree.

### Paper

`docs/paper2/handfest-systems-ceremony.tex` and its PDF describe commit `33e9605`, including a terminal read without a time limit. They are a dated account and stay.

## Corrected with HF-904, HF-907 and HF-205

The delivered tree also holds HF-904, HF-907 and HF-205. `docs/guides/quickstart.md` and `docs/security-model.md` were merged by hand: the structure is HF-904's, and the popup and terminal sentences are those of HF-907 and this story. The older open-defect sentences remain only in the product brief, as listed above.

## Other callers

These were read for the same fault:

- The `tmux` popup keeps its messages and all its tests, and its behavior but for [one closing read](#differences-from-the-approved-design). It shares the reply rule, the quiet window and the restoration with the terminal prompt.
- The desktop dialogs return a button and read no terminal input. `auto` selects a dialog or the popup and never the terminal prompt.
- `TtyPrompt::new` reads streams that a library caller supplies. No Handfest program uses it. Its documentation now says that it gives no terminal guarantee.

## Tests

The guard tests are in `crates/handfest-approver/src/tty_exchange_tests.rs` and `tty_exchange_ending_tests.rs`, and those of the built approver in `crates/handfest-approver/tests/tty_prompt_binary_tests.rs`. All use real pseudoterminals. Each guard was removed alone on a disposable copy, in 60 runs, and each run failed its named test on an assertion. The restored copy passed. In four runs the exchange or the approver no longer ends or answers, and the assertion that fails is the test's 120-second guard.

The reviews added five guards to those of the design. The last two were bound on the tree that is merged with HF-203:

| Guard | Observation | Removal that fails it |
| --- | --- | --- |
| Bound of the not-approved line | With output stopped, the line still waits 249 ms after the restoration and is given up at 250 ms. The denial is unchanged and the terminal is free. Seen after a `no` and after the deadline | Give it no bound, the request's limit, the later of both, or no time at all |
| Fresh read at the end of the quiet window | A stall at any clock sample of the window's first rounds carries the clock past its end while a second line arrives. The request is refused as ambiguous | Close the window on the time taken after a read that began before its end |
| One terminal slot for the process | While the slot of the process is held, the public prompt refuses as already in use and the terminal is untouched. Its earlier refusal had given that slot back | Give each public call a slot of its own, or keep the slot after a refusal |
| Settings between the takeover and the ending | A setting is changed in the hold and put back when the question text shows, or changed when the whole question shows and put back once the answer is read. Both are a prompt failure, in `tty_settings_changed_for_a_moment_refuse_the_answer` | Remove the check before a written text, the check after it, or both |
| Public call without a time | Denied as timed out after 60 seconds of its clock, in `tty_public_call_without_a_time_ends_after_a_minute` | Pass 30 seconds or an hour |

### Differences from the approved design

- The second guard is in the code shared with the popup, so the popup changes too. When its reader stalls near the end of the quiet window, it now reads once more before it accepts an answer, and input that arrived in the stall is refused. The HF-907 design already asks for a closing read at or after the end. The popup's messages and tests are unchanged. The [specification](../../specs/134-hf-911/spec.md#scope) and the [design](../../specs/134-hf-911/plan.md#shared-code) first excluded any change of the popup. Both now name this stricter refusal as the one exception.
- The design puts the name in the write failure into `Surface`. The code passes that name to the bounded writer instead, and `Surface` holds the noun and the framing rule. The messages are those of the design.

No test, assertion or timeout that existed before this story changed.

### Workspace gates

Observed at `47cfeb17ae19a6b5cc9d231ab60e832b5b7083b1`. The story was then merged with HF-203, HF-205, HF-904 and HF-907. The last two guards of the table above were added there, with a function in `TerminalChannel` that builds the exchange of a call and that only a test can replace, and the same gates and the hook and packaging suites ran again. The table holds the earlier run.

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, with default and with all features | Exit 0 both |
| `cargo test --workspace --locked`, first run | 2084 passed, 1 [failed](#failures-outside-this-story) |
| The same command, second run | 2085 passed, 0 failed |
| `cargo test --workspace --all-features --locked` | 2108 passed, 0 failed |
| `cargo clippy -p handfest-approver --locked -- -D warnings` for `x86_64-pc-windows-gnu` and `aarch64-apple-darwin` | Exit 0 both |
| `python3 scripts/check-hf202-documents.py` | Exit 0 |

Cargo ran with `--offline`. Every production file of the story is under 800 lines and every test file under 2,000.

### Coverage

`cargo llvm-cov` 0.9.1 measured the approver's tests, and its report was compared with the lines that this story adds or changes. No test reaches these branches:

| Branch | Reason |
| --- | --- |
| Failed `fstat` in `admit_terminal`, `tty_exchange.rs` | The descriptor is open and owned, and the kernel offers no way to make this call fail for it |
| The other-host side of the Linux check in `take_snapshot`, `tty_exchange.rs` | Taken only on hosts other than Linux |
| No attributes in `enabled_code`, `tmux_modes.rs` | Both callers have a terminal, and a terminal always has attributes |

Code that is compiled only for other hosts is not in the report.

### Failures outside this story

This story changes none of these four tests. Nothing was repaired here.

`tmux::attempt_tests::tmux_handed_off_attempt_stays_charged` failed once, in a coverage run on a loaded machine:

```text
panicked at crates/handfest-approver/src/tmux_attempt_tests.rs:497:5:
failed_wait: the publication tree must be disposed, found ["handfest-tmux-v1-5212050111417368-4127-42.ownership", "handfest-tmux-v1-5212050111417368-4127-42.retired"]
```

This story does not change the attempt code that it checks. The attempt stops waiting for its disposal at a cutoff, and the test reads the directory directly afterwards, so a slow disposal can fail it. That cause comes from reading the code: 300 further runs under load on the base and 300 on this tree did not fail. HF-103 owns timing-sensitive test fixtures.

Two more failed in the first of two all-features runs at `5adc06ff5460f1c9a98cf7e4d78ab14f4478cf99` and passed in the second:

```text
tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent
panicked at crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs:427:5:
  left: Ok(Denied { reason: "tmux approval prompt timed out" })
 right: Ok(Approved)

mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons
panicked at crates/handfest-mcp/tests/denial_receipt_tests.rs:595:5:
  left: 4
 right: 5
```

The first gives a popup approval 250 ms of real time, so a loaded machine can miss it. HF-103 owns the timing of the `tmux` deadline tests. The second belongs to `handfest-mcp`, which this story does not change. One of five responses was missing. Its cause was not established, and HF-103 owns the timing of that crate's session tests as far as its story names them.

One failed in the first default run at `47cfeb17ae19a6b5cc9d231ab60e832b5b7083b1` and passed in the second and in the all-features run:

```text
pending_request_observes_cancellation_and_client_eof_on_silent_upstream
panicked at crates/handfest-mcp/tests/mcp_tests.rs:1241:9:
pending request hung shutdown on silent child: 6.912869885s
```

It gives a started `handfest-mcp` 5 seconds of real time to end, and the machine was loaded. The process ended with success, but late. It belongs to `handfest-mcp`, which this story does not change. HF-103 owns timing-sensitive test fixtures, but its story does not name this test yet.

## Not exercised

- macOS and every other host than Linux. The shared code has branches for them that were checked by Clippy for Windows and macOS, but never run.
- A virtual console, a serial line and a terminal emulator. Every test used a pseudoterminal.
- A person at the prompt, the desktop dialogs on a real display, and hardware or production keys. All keys were disposable.

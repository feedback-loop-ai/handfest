# HF-101 design plan

## Approach

The brief `docs/product-brief.md`, edition 1, and the page corrections already exist from the earlier run. Keep what is right and change what is wrong or missing. The run starts at `45fa51ff0d00e4049351d048dce47ffcb3e0571f`. Product claims are checked against main `874c7a7547d9f02f287d8737d0e2ba544aa1bf7b`, the evidence revision, which replaces `da3579c7eb8f700b513bb7a7286756432deb276b`. Since then main gained HF-908, two dependency updates, minimum Rust 1.89 and a popup test correction, with no product behavior change ([research](research.md#recheck-against-the-evidence-revision)). The local index describes proposals against its own baseline, `f49a673`.

All tasks are open. Each is checked against the delivered files before it is marked. The document check keeps the form the operator decided on 23 December 2026: raw HTML is refused and it stays near its present size. It gains the NUL rule, the story-link rule and one control each.

The standalone terminal prompt (`--prompt tty`) has an open input-handling defect (HF-911); give exactly one answer to each request and do not paste or type ahead. No file in this change says more about it.

| Requirement | Design |
| --- | --- |
| FR-001 | Keep the README link under Read Next and the brief's one-call walkthrough: canonical approval, a committed permit and stub reply, a refused repeat on the same ledger and a read-only audit of both decisions. Move the brief's evidence revision. |
| FR-002 | Keep the trust boundaries and non-goals. Open limits gain HF-911 beside HF-907, HF-910, HF-903, HF-108 and HF-110, and lose the sentence that offers other prompts. The MCP paragraph lists all six forwarded messages ([contract](contracts/README.md#interface)). |
| FR-003 | Keep five milestone sections, 61 rows and the five delivered marks. Mark HF-908 delivered with evidence and limit and add HF-206 to its effect. Add HF-911 to the second supplement table without a link. HF-103 and HF-111 wait for it. State HF-111's ten prerequisites as recorded on 13 December, their present status (HF-104 of the six, HF-908 of the four) and, separately, the 23 December ordering decision. |
| FR-004 | Keep the nine-row matrix, the Topic table and the two issue links. The approver row gains the HF-911 note. Move the SQLite line links. |
| FR-005 | Correct what the new main made stale: the revision on each page and the SQLite line links. Fix the `revoke --ledger` order in the CLI reference. The corrections of the [research table](research.md#recheck-against-the-evidence-revision) stay in place. |
| FR-006 | Reuse existing fixtures and suites, keep temporary test files in memory and record each acceptance check with command or inspected source, result and limit. |
| FR-007 | Unchanged rules. `REVISION` moves to the evidence revision. |
| FR-008 | Refuse U+FFFD in headings, table headers and identity cells, which is what a NUL becomes. Refuse a brief link whose label is a story ID and whose target is not that story's page. |
| FR-009 | Each section that describes or recommends an affected prompt carries its [note](#prompt-defect-notes). Remove every sentence that says a prompt does not run the popup helper. |
| FR-010 | One fixed sentence carries the HF-911 note. HF-910 and HF-911 take no link. The HF-907 wording in the research record stays at the recorded claim. |

### Review findings

| Finding | Severity | Correction | Proof |
| --- | --- | --- | --- |
| 1. Pages point to the terminal prompt without saying it has an open defect | high, security | [Prompt defect notes](#prompt-defect-notes), removed wording and the [section check](quickstart.md#setup) | SC-007 |
| 2. HF-908 is also an integration prerequisite of HF-206 | low | Brief supplement row, with the [tracked index](../../backlog/index.md) | SC-002 reading |
| 3. `revoke --ledger` order | low | CLI reference: without `--out` it records first and prints only after success. Only the `--out` file is written before the ledger | [`cmd_revoke`](../../crates/handfest-cli/src/revoke.rs#L121-L149) |
| 4. Forwarded MCP traffic is incomplete | low | Brief lists `initialize`, `ping`, `tools/list`, `notifications/initialized`, `notifications/roots/list_changed` and a cancellation of the active request | [Session](../../crates/handfest-mcp/src/session.rs#L759-L781) |
| 5. Specification still describes the old reader and pin | low | Settled by the specify phase of this run. Design brings the other artifacts to it | [Specification](spec.md) |
| 6. A NUL in a heading passes the check | low | One refusal and one control | SC-005 |
| 7. Linux helper cases unnamed; a row label linking another story passes | info | Name the six cases that ran and passed in the WebAuthn entry. Refuse the crossed link, with one control | SC-003, SC-005 |

No finding is carried as debt. The earlier findings on the sixth milestone heading, per-channel release evidence, witness scope, refusal ordering, installer ordering and the `0077` packaging run stay covered by the unchanged requirements and checks.

### Proposed demonstration criteria

Running these belongs to the indexed stories. The brief states them as proposed. [Local roadmap index](../../.brokkr/state/tasks/handfest-roadmap/README.md) · [HF-111](../../backlog/stories/HF-111.md) · [Case 8b](../../scripts/test-install-release.sh#L29-L42)

| Milestone | Input and observable pass condition |
| --- | --- |
| v0.1 · Release readiness and trust policy (HF-111) | A synthetic release tarball and its SHA-256 checksum. The offline installer verifies and exits 0, and `handfest`, `handfest-approver`, `handfest-mcp`, `handfest-exec` and `handfest-http` are in a disposable directory with mode `0755`, byte-identical to the fixtures. Channel sign-offs are recorded separately. |
| v0.2 · Embedded authorization and pilots (HF-209) | An allowed restricted mailbox read and a forbidden read in local REST and MCP fixtures. Both expose exactly the specified fields on permit and the expected reason on denial. A Swarmail decision stays unverified. |
| v0.3 · Storage, witnessing and integrations (HF-305) | Two connected hosts and one shared call: the second is refused. A disconnected second host is refused with zero dispatches, and after reconnection the unused call is consumed exactly once. |
| v0.4 · EU identity and qualified evidence (HF-410) | A fixture report validated offline against identity, authorization basis and verification snapshot. Missing required evidence cannot pass as qualified, and indeterminate results are recorded. |
| v0.5 · Lifecycle, organizations and interoperability (HF-512) | Identical fixtures for the Rust and reference clients give identical canonical bytes, decisions and receipt hashes. |

### Prompt defect notes

The [note rule](contracts/README.md#prompt-defect-notes) fixes the wording. "Popup" means the HF-907 note and "terminal" the HF-911 note.

| Page | Section | Notes |
| --- | --- | --- |
| `README.md` | How it works | popup, terminal |
| `docs/guides/folder.md` | 2. Start the approver | popup, terminal |
| `docs/guides/folder.md` | 3. Check two requests | popup, terminal |
| `docs/guides/quickstart.md` | Prompt Modes; 6.1 macOS | popup, terminal |
| `docs/guides/quickstart.md` | `systemd --user` service; 4.2 approval request; Mode 3a; 6.4 WSL2 | popup |
| `docs/reference/cli.md` | `handfest-approver`, in the `--prompt` flag row | popup, terminal |
| `ARCHITECTURE.md` | Section 6, prompt modes item | popup, terminal |
| `docs/status.md` | Approver and prompt backends: the `tmux` row and the `tty` row | popup, terminal |
| `docs/security-model.md` | Deployment topologies | popup |
| `docs/security-model.md` | Core Security Guarantees; Non-Goals and Remaining Assumptions | popup, terminal |
| `docs/product-brief.md` | Trust boundaries; Open limits; Corrections outside the counts; Capabilities and gaps | popup, terminal |

README's and the folder walkthrough's "approval window or terminal" name both prompts. A note on the terminal alone would offer the window as the safe choice, so both notes go there. For the same reason every section that mentions both carries both.

Remove these sentences and keep the commands around them: "The desktop modal and `--prompt tty` do not run the popup helper" (quickstart Prompt Modes), "`--prompt tty` does not run the popup helper" (6.1), "Mode 3b below uses the desktop modal, which does not run the popup helper" (Mode 3a), "The desktop modal below does not run the popup helper" (WSL2), and the same statement in the folder guide and the brief's open limits. The WSL2 `tmux` option stays without the word Recommended. The advice to isolate the key and approval path by OS user, container or machine stays, as a trust boundary, and is not worded as a way around either defect.

Names that neither describe nor recommend a prompt take no note:

1. `ARCHITECTURE.md`, the diagram under "From signed text to a decision".
2. `ARCHITECTURE.md`, the approver row of the workspace table.
3. `docs/guides/quickstart.md`, the introduction to section 6, a pointer to the security model.
4. `docs/reference/cli.md`, the approver row of Binaries Overview.
5. `docs/security-model.md`, the threat-model diagram in section 1.
6. `docs/status.md`, the approver row of the crate table.
7. `docs/product-brief.md`, rows and sentences that name HF-907 or HF-911 only as corrections in an ordering (the HF-103 row and the release rehearsal).

Signing with `handfest sign` in one's own terminal is not the approver's prompt. `docs/guides/README.md` and the harness service example are outside the ten paths. The installer's printed guidance in `packaging/install-release.sh` is product code, stays as it is and is recorded in the delivery notes.

| Section check option | Tradeoff |
| --- | --- |
| One warning at the top of each page | Smallest edit. A reader who arrives by anchor never sees it, and FR-009 asks per section |
| A fixed list of sections only | Simple, but a new section that names a prompt passes |
| A fixed list plus the words `tmux`, `popup`, `tty` and "terminal prompt" (chosen) | About 85 lines of disposable Python. The list covers sections that describe a prompt without naming it today; the words catch new ones. A future section that does neither needs a reviewer |

The HF-911 note is required as one whole sentence, so the check also holds its wording inside the disclosure limit where it sits. Elsewhere the limit is established by reading the diff.

### Document check design

The important tradeoff is unchanged: the check refuses what it would otherwise have to interpret. A legitimate `<br>`, comment or `<details>` block in the brief or index is rejected and needs a new decision. In return the validator has no model of browsers to get wrong, and it judges no layout or visibility.

| Added rule | Chosen | Simpler or other option |
| --- | --- | --- |
| NUL | Refuse U+FFFD where identity is read. One `require` line | Scan the source for NUL bytes and `&#0;`: misses `&#x0;` and other spellings |
| Story link | Compare each `HF-<n>` link label in the brief with `backlog/stories/<ID>.md`, six lines | State it as undetected, which FR-008 no longer allows once a few lines suffice |

The [check contract](contracts/README.md#document-check) gives the rules and diagnostics. The script is the [document check block](quickstart.md#document-check): 442 lines with its controls, run in 22 seconds in design on the starting revision's documents and all seven editions. Keeping it embedded, not under `scripts/`, adds no delivery path or lasting maintenance for a check the story needs once.

### Order of work

1. Record the pre-edit revision.
2. Apply the notes, removals and the other corrections to the brief and pages.
3. Run the helper cases, then name in the brief the cases that passed.
4. Move the evidence revision in the brief and pages and refresh line links.
5. Run the document check, section check, Rust gates, focused tests, packaging suite and scope check on the same completed tree.

### Planned paths

| Path | State | Change in this run |
| --- | --- | --- |
| `docs/product-brief.md` | Existing | Evidence revision, MCP list, notes, HF-908 delivered, HF-911, HF-206, orderings, helper case names, SQLite links |
| `README.md` | Existing | Two notes under How it works. Raw HTML unchanged |
| `specs/architecture.md` | Existing | SQLite line link |
| `docs/status.md` | Existing | Evidence revision, HF-911 note on the `tty` row |
| `docs/security-model.md` | Existing | Evidence revision, notes in sections 2 and 4 |
| `ARCHITECTURE.md` | Existing | Evidence revision, HF-911 note |
| `docs/reference/cli.md` | Existing | Evidence revision, `revoke --ledger` order, HF-911 note |
| `docs/guides/quickstart.md` | Existing | HF-911 notes, removed sentences |
| `docs/guides/folder.md` | Existing | Notes in sections 2 and 3, removed sentence |
| `packaging/README.md` | Existing | No change expected. Recheck the channel evidence rule |

The [delivery manifest](repos.yaml) lists these ten paths. No new product path is proposed. Read-only evidence paths are in [research](research.md#baseline-evidence).

## House rules

The change is documentation and two disposable checks. It adds no dependency, Rust code or format, and changes no interface, so no migration is needed. Claims stay at the operation boundary. Use synthetic keys, disposable ledgers and local stubs. No product test, assertion or timeout is removed, relaxed, ignored, serialized or retried. No live signing, publication or external change.

No ceiling is exceeded and no exception is needed. The validator has 27 functions; a local syntax-tree measure found at most 10 paths, 29 lines and four parameters per function, and no line over 100 characters. Both checks are embedded in the quickstart, so Cargo gates and Rust coverage do not exercise them. Their controls do.

## Integration rechecks

HF-908 has merged and its row is worked through in [research](research.md#hf-908-integration-recheck). None of these is merged at the evidence revision. The [specification table](spec.md#integration-rechecks) lists the statements by requirement; the plan adds what to rerun.

| When this merges | Recheck in this plan |
| --- | --- |
| HF-110 | Walkthrough receipts and audit output, the charges limit, status rows, checkpoint coverage, `sqlite.rs` links and ledger test names |
| HF-910 | The slow-storage limit and the note that memory-backed temporary files say nothing about slow disks |
| HF-907 | The popup limit, every HF-907 note, the WSL2 option, the [section check](quickstart.md#setup) and the HF-103 and HF-911 ordering |
| HF-911 | The terminal limit, every HF-911 note and its guidance, the section check, the disclosure limit and the HF-103 and HF-111 ordering |
| HF-103 | Its delivery state, the v0.1 row, the HF-111 status, approval and HTTP startup fixtures and their line links |
| HF-904 | Custom-home install guidance in the guides and the HF-111 status |
| HF-106 | Dependency and review decisions and issue 19 wording |
| HF-108 | The statement that no gate requires evidence, chain checks in the walkthrough and the `handfest-pep` row |
| HF-201 | Grant vocabulary, the walkthrough mandate and the v0.2 row |
| HF-902, then HF-903 | Revocation encoding, identical retry and the [audit and enforcement boundaries](contracts/README.md#audit-and-enforcement-boundaries) |
| Any other change on main | Workspace members (a changed set needs a new matrix plan), fixture names, line links, installer order, packaging results, WSL2 commands, README raw HTML and the ten planned paths |

When a statement moves, move the brief's evidence revision. The check holds the revision as `REVISION`; run a disposable copy with the new value and record both. A changed README raw HTML token refuses until a new decision is recorded. A needed edit outside the ten planned paths goes upstream. The dated index editions, triples and counts read local files, so merged code leaves them unchanged.

## Verification

| Criterion | Observable pass condition | Evidence |
| --- | --- | --- |
| SC-001 | README opens the brief. The MCP fixture forwards only request 2, returns `merged: true` and denies request 3 before dispatch, leaving one permit and one denial. The quota reason comes from the CLI fixture. Limits, forwarded MCP traffic, witness scope, version 1 persistence, the `revoke --ledger` order and the three revocation cases match source. Every section of SC-007 has its notes. | `crates/handfest-mcp/tests/session_transport_tests.rs`, `crates/handfest-mcp/src/session.rs`, `crates/handfest-approver/tests/daemon_tests.rs`, `crates/handfest-cli/tests/cli_tests.rs`, `crates/handfest-cli/tests/revocation_cli_tests.rs`, `crates/handfest-cli/tests/witness_cli_tests.rs`, `crates/handfest-ledger/tests/witness_tests.rs`, `crates/handfest-cli/src/revoke.rs` |
| SC-002 | The document check passes on all seven checksum-matched editions: five headings, one Story table each, counts 11, 12, 16, 10 and 12, 61 distinct IDs, identity links and dated triples. Supplements, HF-908, HF-911, dependencies and delivery marks match their records by inspection. | [Quickstart](quickstart.md#document-check), [research](research.md#hf-107-entry-history-for-sc-002), `backlog/index.md`, `backlog/stories/` |
| SC-003 | Nine matrix rows with tracked source links, one `Member` table, historical slices, SQLite and the open JSONL decision, the WebAuthn identifiers and limits, the named Linux helper cases that passed and both issue URLs. | `Cargo.toml`, `crates/handfest-approver/src/signer.rs`, `crates/handfest-anchors/tests/webauthn_p256_tests.rs`, `crates/handfest-cli/tests/webauthn_p256_cli_tests.rs`, `crates/handfest-approver/tests/webauthn_p256_tests.rs` |
| SC-004 | No stale claim or old revision remains, links and README entries survive, the paper diff is empty, the packaging run passes from a `0077` parent with cases 6b, 8b and 8h, channels without both kinds of evidence are unverified and the HF-908 recheck is recorded. | `crates/handfest-ledger/src/sqlite.rs`, `crates/handfest-core/tests/gate_tests.rs`, `scripts/test-packaging.sh`, `scripts/test-install-release.sh`, `packaging/install-release.sh`, `.github/workflows/release.yml`, Git diff |
| SC-005 | Each rule's control alters one input and fails by its own diagnostic, the intact inputs passing before and after. Each of the 19 `require` calls and the unreadable-input refusal is bound: disabled one at a time, the run fails. | [Quickstart](quickstart.md#document-check), [research](research.md#document-check-rehearsal) |
| SC-006 | The delivery records the block's line count and run time: about 500 lines and about a minute. | 442 lines, 22 seconds in design |
| SC-007 | The section check fails on the starting revision for the missing HF-911 notes and passes on the delivered tree. Removing any one note fails for that section and note alone. A reader confirms FR-009, the disclosure limit on the diff and that every local link resolves. | [Quickstart](quickstart.md#setup), [research](research.md#section-check-rehearsal) |

Errors are the check diagnostics in the [contract](contracts/README.md#document-check). Test commands are in the [quickstart](quickstart.md#setup): format, Clippy, `cargo test --workspace --locked`, the focused fixtures, the `--all-features` witness target, both checks, packaging and the scope commands. Report skips and failures with command and cause. Design had no Cargo, so no Rust gate or fixture ran. Hardware, OpenTimestamps confirmations, channel publication, partner acceptance, cross-host use, EU validation and client interoperability stay outside this story.

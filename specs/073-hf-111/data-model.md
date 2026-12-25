# Data model: 073-hf-111

No persisted product state, ledger schema, wire format or signed text changes. The records below belong to the release checks and documents.

## State and constraints

### Matrix result

One for each item of a run, written to `results.json` in an output directory outside the tracked tree.

| Field | Constraint |
| --- | --- |
| `id` | unique in the item table |
| `revision` | the 40-hex commit of the clone that ran it |
| `command` | the argv as run, with the environment the driver sets for it |
| `outcome` | `passed`, `failed` or `not run`; no other value |
| `reason` | required for `not run` (the missing tool, target or database) and for `failed` |
| `notes` | stand-ins, findings met, the file system of `TMPDIR` for suite items, the advisory database revision for advisory items and, for `repro-packages`, the `nfpm` version, the SHA-256 of the program used and of every package built |
| `log` | file in the output directory |

Each item runs once. The run also records the umask, tool versions, the digests of `Cargo.lock` and `deny.toml`, and whether it was complete or a selection.

The record copies one result row for every matrix item: identifier, outcome, command, revision and, unless `passed`, the reason. No RPM build host name is copied into it.

### Observation tables

`scripts/release-observations.json` holds 23 core rows and 16 release rows: identifier, ruling or run, original severity, concern, check (test names, item id, or `read` with the paths to read) and, for renamed tests, both names. Identifiers and severities are copied from the brief and the register and are not edited. A row is `open` at its original severity unless every check of it passed at the stated revision. A check that covers part of a concern leaves it open.

### Left-over statement

One row in the record for each statement that an earlier delivery record or specification left for the refresh of the product brief or the review packet: source file, statement, answer (`corrected` or `kept`) and, for `kept`, the reason. No other answer value. A source that names no statement is listed with none.

### Finding and verdict

A finding has an identifier, severity (`none`, `info`, `low`, `medium`, `high`, `critical`), evidence (command or path and what was seen), revision and state. The verdict is `ready` or `blocked`. It is `blocked` if a finding of `medium` or higher is open, or if a local check that the commission lists has no result at the measured revision. A later pass does not remove a failure that was seen.

### Release run

| Value | Producer | Values |
| --- | --- | --- |
| `needs.verify.outputs.is_stable` | existing | `true`, `false` |
| `needs.signing-key.outputs.present` | new | `true`, `false` |

`pages` runs only for a stable tag with `present == 'true'`. An unset or empty secret is absent. Any other value is a key that must import and sign. The new job writes the secret to no output, log or file.

### Archive

Members in this order: the five programs (mode `0755`), `LICENSE-MIT` and `LICENSE-APACHE` (mode `0644`). Regular files only, USTAR, uid and gid 0, empty owner and group names, every time equal to the commit time of the source revision, gzip header without name and with time 0.

### Pins and policy

`scripts/cargo-deny-pin.txt` holds one line: version and 64-hex SHA-256 of that version's `.crate`. `deny.toml` gains one `skip` (`syn@2.0.119`, with reason) and an `[advisories]` section with one ignored identifier (`RUSTSEC-2026-0620`, with reason and owner). `Cargo.lock` does not change.

### Migration

No data migration. For the operator, `HANDFEST_APT_SIGNING_KEY` becomes optional. A repository published by an earlier release stays as it is when a later run has no key.

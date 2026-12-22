# HF-902 design plan

## Approach

Deliver proof and records. Change no shipping source, manifest, schema or fixture. At the planning revision `3581cdd17c04b903e9ad92de7793b7aff8d96f6c`, HF-107 has already placed the three field encodings in one core module, and both consumers delegate to it. What is missing is evidence that pins the spellings independently, exercises the refusals at every boundary, compares revisions and reconciles the two review findings. [Brief](../../.brokkr/state/tasks/handfest-roadmap/HF-902.md) · [Requirements](spec.md) · [Alternatives](research.md)

The tradeoff: consistency stays proven by tests and mutation controls rather than enforced by new types. The ledger keeps two one-line formatter wrappers, and the two signing functions keep their own `hex::encode` calls. In return there is no new public surface, no change to any signed or stored byte and no added conflict with the pending HF-107 merge. A second consequence must be stated in the evidence: the prepared revision and the candidate carry identical shipping code, so their round trip checks stability. The `f49a673` control is the run that compares two independent implementations of the spellings.

This design rests on source reading and Git queries. No compiler was available in the planning environment, so nothing here was built or tested. The searches and the diff controls of the [quickstart](quickstart.md) were run at the planning revision.

### Existing source

| Subject | Existing path and symbols at `3581cdd17` |
| --- | --- |
| Canonical definitions | [`envelope.rs`](../../crates/handfest-core/src/envelope.rs): `format_actor_kind`, `parse_actor_kind`, `format_assurance`, `parse_assurance`, `validate_signature_hex`. Scheme rules in the same module: `validate_lower_hex_exact`, `validate_lower_hex_bounded`, sharing `decode_lower_hex_nibble`. |
| Ledger consumer | [`revocations.rs`](../../crates/handfest-ledger/src/revocations.rs): private wrappers of the same five names, used by `record_revocation_tx` and `reconstruct_and_verify_revocation_row`. |
| Anchor codecs | [`lib.rs`](../../crates/handfest-anchors/src/lib.rs): public `parse_actor_kind`, `format_actor_kind`, `parse_assurance`, `format_assurance`, used by grant and revocation validation and postconditions. [`revocation.rs`](../../crates/handfest-anchors/src/revocation.rs) and [`evidence.rs`](../../crates/handfest-anchors/src/evidence.rs) import them; `parse_signed_header_fields` in the latter reads both labels for the two evidence attachment functions. |
| Signature decoders | [`lower_hex.rs`](../../crates/handfest-anchors/src/lower_hex.rs): `decode_lower_hex_fixed`, `decode_lower_hex_vec`, `decode_lower_hex_var`, each validating through core before decoding. |
| Signature writers | [`signer.rs`](../../crates/handfest-anchors/src/signer.rs) `sign_mandate_with` and [`revocation.rs`](../../crates/handfest-anchors/src/revocation.rs) `sign_revocation_with`. |
| Other consumers | [CLI revoke](../../crates/handfest-cli/src/revoke.rs) (`--by-kind`, stored-record reconstruction), [approver daemon](../../crates/handfest-approver/src/daemon.rs) (response size probe), [core CNL](../../crates/handfest-core/src/cnl.rs) and [core evidence views](../../crates/handfest-core/src/evidence.rs). |

A search of shipping code found the nine label literals in `envelope.rs` alone. Other occurrences sit in test code or name something else. [Search and classification](research.md)

### Proposed and changed paths

| Path | Status | Content |
| --- | --- | --- |
| `crates/handfest-core/tests/hf902_encoding_tests.rs` | New | Literal label tables, label refusals and signature syntax classification at the shared definition. |
| `crates/handfest-anchors/tests/hf902_encoding_tests.rs` | New | Envelope writes and reads, refusals, check order at validation, postconditions and attachment, exact and variable length schemes, both signing paths. |
| `crates/handfest-ledger/tests/hf902_encoding_tests.rs` | New | Row label refusals, signature write and reload refusals, check order, unchanged rows and tip. |
| `crates/handfest-ledger/tests/hf902_revocation_compat_tests.rs` | New | Cross-revision driver for the 20 actor and assurance pairs, with literal column text and pinned IDs and hashes. |
| `crates/handfest-cli/tests/hf902_revocation_compat_tests.rs` | New | Cross-revision driver for the public signed record, portable to `f49a673`. |
| [`crates/handfest-cli/tests/revocation_cli_tests.rs`](../../crates/handfest-cli/tests/revocation_cli_tests.rs) | Existing, extended | `--by-kind` acceptance and refusal, and the inauthentic stored record. |
| `docs/reference/revocation-field-encoding.md` | New | Definition and consumer map, A31 and C8 reconciliation, acceptance evidence, limitations and reproduction commands. |

These seven paths form the [delivery manifest](repos.yaml). Existing tests and assertions stay as they are. The existing public fixtures are read and left unchanged.

### Requirement coverage

| Requirement | Design decision |
| --- | --- |
| FR-001 | Keep the one definition in core. Show delegation by changing one spelling or guard in a disposable copy and observing failures at core, anchor, ledger and CLI boundaries. The exact and bounded validators stay scheme rules. No encoder or signing-time check is added. Search shipping sources for a second definition, requiring hits in the canonical module and, as a control, the old copies at `f49a673`. |
| FR-002 | Literal tables written by hand in the tests, never produced by a formatter, fix the four actor kinds and five assurance labels in both directions. |
| FR-003 | Assert `SignatureHexError` variants and offsets in core, the single ledger message and each decoder message in anchors. |
| FR-004 | Assert exact variants and messages, plus multi-fault inputs for anchor order (actor kind first, at validation, postconditions and evidence attachment), ledger load order (each adjacent pair, assurance first) and decoder order (length or bound before digits). The existing HF-107 CLI test binds the ledger write order. Each order has a reordering control. |
| FR-005 | Shipping sources and manifests are identical between the prepared revision and the candidate, shown by an empty diff whose pathspecs first report the HF-107 changes since `f49a673`. Fixed values and cross-revision runs cover bytes, hashes, codecs, duplicate and conflict outcomes. No migration. |
| FR-006 | No dependency edge changes. The ledger tests use no anchor crate. Record the ledger dependency tree and the empty manifest diff. |
| FR-007 | Two environment-driven test drivers write on one revision and read on another. The evidence names the prepared revision, the tested code revision and, in run notes, the reviewed candidate. |
| FR-008 | An inauthentic well-shaped record loads structurally, reports every evidence property as absent and is refused by the verifier. HF-107 evidence tests run unchanged. |
| FR-009 | One reconciliation entry each for A31 and C8 in the new reference document, quoting the observation, since the review file is not tracked by Git. |
| FR-010 | The same document maps the four acceptance criteria to tests and commands. Run the house-rule gates and compare test inventories. |

### Boundaries and interfaces

Untrusted input enters as envelope JSON, stored SQLite rows and process arguments. Spelling checks and row integrity give structure alone; a verifier call is the only step that authenticates. The affected interfaces, refusals and compatibility rules are in [contracts](contracts/README.md), and state is in the [data model](data-model.md). No persisted state changes, so no migration or rollback step exists.

### Assumptions tied to the planning revision

The `RD-01` to `RD-10` rows of the [specification](spec.md) apply to this design. The design adds these assumptions from `3581cdd17`. All are rechecked after HF-107 merges into main and before implementation starts.

| ID | Assumption | Recheck on merged main | If it changed |
| --- | --- | --- | --- |
| DA-01 | No shipping code holds a second label or signature-text definition. | Repeat the searches in [quickstart](quickstart.md). | Return to design: the manifest needs a product path. |
| DA-02 | The public APIs used by the drivers exist with these signatures, including `VerifiedRevocation::legacy`, `inspect` and the ledger read methods. | Compile both drivers on the prepared revision and the public driver on `f49a673`. | Return to design for the affected driver. |
| DA-03 | The public driver builds on `f49a673` with that tree's own manifests, and a ledger written by the candidate opens there. Manifests, lockfile and schema DDL are identical at `f49a673` and `3581cdd17`, and the [baseline](../../.brokkr/state/tasks/handfest-roadmap/HF-902-BASELINE.md) read across pending HF-109 work. | Diff `schema.rs` and ledger opening checks against `f49a673`, then run both historical directions. | Report upstream: the historical control of SC-005 cannot then be met as written. |
| DA-04 | The 20 pinned IDs and entry hashes are captured from the prepared revision. | Capture there, never from a candidate. | Stop: a changed value is an HF-902 failure or a merge change to explain first. |
| DA-05 | The seven planned paths are free or extendable within size limits; the CLI test file has 1,352 lines here. | Check names and line counts. | Return to design. |
| DA-06 | Refusal texts and check order are as listed in [contracts](contracts/README.md). | Compare with merged sources. | Return to the phase owning the changed row. |

## House rules

Core keeps `no_std` and gains no code. No production file, public item, dependency or lint suppression is added. Tests assert exact variants, values and messages, stay under 100 lines per function and 2,000 lines per file, and use disposable local data and software test signers only. No live signing, hardware, network or publication occurs. [House rules](../../docs/house-rules.md)

Coverage follows rule 10 on the functions that implement these fields, listed in [quickstart](quickstart.md#coverage), with line and branch counts reported separately. Exceptions to justify rather than cover, each a defensive arm the preceding validator or a constant makes unreachable:

| Arm | Invariant |
| --- | --- |
| The three `hex` crate `map_err` closures in `lower_hex.rs` | The core validator has already required an even number of lowercase digits, and the fixed decoder has required the exact length. |
| `ExactHexError::LengthNotRepresentable` in `decode_lower_hex_fixed` | Its callers use small constant sizes, so doubling cannot overflow. |

No other exception is planned. Missing branch data leaves the coverage evidence open.

## Verification

Commands, mutation controls and the cross-revision procedure are in [quickstart](quickstart.md).

| Criterion | Measurable check |
| --- | --- |
| SC-001 | 4 actor kinds and 5 assurance labels against literals in core, in anchor envelopes written and read for both acts, and in the stored column text and reload. 4 accepted `--by-kind` runs. Each of 9 single-spelling edits fails a named test. |
| SC-002 | For each label field and consumer, at least empty, case variant, leading and trailing whitespace, embedded NUL, hyphen or truncated variant, non-ASCII lookalike and other-category label, each with exact variant and input. CLI cases without NUL produce `error: invalid --by-kind: unknown actor kind '<raw>'`, empty stdout and neither output file nor ledger. |
| SC-003 | Core classification table; ledger write and reload refusals with unchanged count and tip; 126, 127, 129 and 130 characters for `ed25519` and `piv-ed25519`, and for both schemes on both acts an uppercased copy of a valid signature and a 128-character non-hex text, each with the exact digit message; one removal control for each guard of the three validators; refusals for the five variable-length schemes on both acts; 16,710 and 16,711 bytes for FIDO2 and 20,816 and 20,817 for WebAuthn; both signing functions' output and empty-signature refusal. |
| SC-004 | The public driver asserts every fixed value as a literal, including the 455-byte signing input and its SHA-256. |
| SC-005 | Public record written and read across prepared and candidate revisions, and across `f49a673` and candidate, in both directions, with database bytes unchanged by reads and full commit IDs recorded. |
| SC-006 | 20 pairs across prepared and candidate revisions in both directions, against literal column text and pinned IDs and hashes, labelled as encoding evidence alone. |
| SC-007 | Inauthentic record loads, inspects as absent for all six requirements and fails verification with `AnchorError::InvalidSignature`; the valid record verifies through the verifier call; existing HF-107 evidence tests pass unchanged. |
| SC-008 | Each A31 and C8 entry has severity, observation, definitions, both uses, test names, revision and limitation, and its commands reproduce on the candidate. |
| SC-009 | Format, Clippy, default and all-feature tests pass; ledger dependency tree shows no anchor crate; shipping and manifest diff is empty and its source and fixture controls report differences; every prepared-revision test is present; line and branch coverage recorded; files within limits; all four brief criteria mapped. |

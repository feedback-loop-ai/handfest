# HF-201 design research

## Decision

Bind a profile ID and SHA-256 of the full definition to the canonical grant. Hash the exact UTF-8 definition bytes as distributed, including the schema tag and whitespace. The pin lets a verifier detect a substituted definition even when it has only that one file. The cost is byte stability for the issuer and verifier. An editorial change creates a new digest, so existing chains keep using the old artifact until independently reissued. A display label such as `mail-v1` helps operators identify the artifact. Its digest selects the revision. [Clarifications](spec.md#clarifications) · [Data model](data-model.md)

The grant's cryptographic proof and its vocabulary are independent inputs to semantic verification. The signer already signs canonical words and metadata. The entry points with legacy fact inputs can deny a profile-bound grant without granting effects to data whose units and provenance they cannot establish. An embedding can make offline decisions with trustworthy local inputs now. Approval of an external fact provider and a transactional application of such decisions are follow-on work. [Signature payload](../../crates/handfest-anchors/src/lib.rs) · [PEP chain verification](../../crates/handfest-pep/src/chain.rs) · [HF-202](../../.brokkr/state/tasks/handfest-roadmap/HF-202.md) · [HF-203](../../.brokkr/state/tasks/handfest-roadmap/HF-203.md)

## Alternatives

| Alternative | Cost and consequence |
| --- | --- |
| Sign a name and version such as `mail@1` and resolve by local label | The clause and lookup are simple, but a verifier with only a substituted file cannot detect replacement. A second authenticated manifest or externally governed immutable name service would be needed. That exceeds the scope of the local-profile contract. |
| Digest a canonicalized definition | Operators could reformat JSON without reissuing. Every producer and verifier would also have to agree on a canonical serialization, including duplicate handling, string encoding and collection order. Byte hashing reuses existing cryptographic and JSON validation seams and makes the evidence independently reproducible with a file hash. |
| Add the reference to envelope metadata or infer it from existing action names | Envelope metadata requires a signature format change and moves the binding outside the reviewed mandate text. Inference can silently give a legacy grant new meanings and cannot prove issuer selection. |
| Replace the grant header for profiled grants | A new header creates a second wire format. With an optional fixed-position line, the old parser already refuses the extended text when expecting `PARENT` or `FROM`, and existing v1 records keep their bytes. [Current parser](../../crates/handfest-core/src/cnl.rs) |

The clarify decision leaves the pin representation to design and fixes legacy adoption, exact-hop pinning and the producer trust boundary. The prepared draft retains separate checks for typed decoder failures, exact replay executable bytes and workspace-wide coverage. The owner ruling of 2026-12-23 later limited this story's coverage proof to changed code. The two event 5676 reports supply concrete historical regressions. Use the current prepare pin and clarified specification as the decision record for this run. [Clarifications](spec.md#clarifications) · [Verification](quickstart.md)

## Migration inputs and same-target evidence

The [static core check](../../crates/handfest-core/src/gate.rs) reads the ASTs to check the root, compute canonical IDs and traverse links. Share that work with unsigned draft preflight. [Anchor verification](../../crates/handfest-anchors/src/lib.rs) authenticates fields outside the canonical words, including the anchor and validity endpoints. Successful authentication also allows an otherwise valid child with a different cap, so the migration example compares the authenticated policy and ID after verifying the whole chain. The child-only substitution required by event 5676 is the planned independent proof of this comparison. [Migration cases](quickstart.md#migration-comparisons-by-hop)

`keyid` returns the derived public KeyId for a valid local fixture. Its unchecked failure may echo the fixture's claimed ID through `AnchorError::KeyIdMismatch`. The example uses fixed hop-specific reports and one distinct private capture per signing hop, even when two hops reuse a signer source. It checks signed legacy text for the same display hazards as replacements, covering the legacy paths cited in event 5676. [Key identification](../../crates/handfest-cli/src/keyid.rs) · [Anchor error](../../crates/handfest-anchors/src/error.rs) · [Review predicate](../../crates/handfest-approver/src/protocol.rs)

For local release, use exclusive creation with an owner-only mode and keep the original read/write handles open. The existing `cmd_sign` writes to the precreated file in place. The walkthrough can authenticate through the held handle using standard Unix file APIs and compare named metadata at admission and again before renaming the whole set. This design assumes exclusive access to the private parent for the operator and its trusted CLI. [Existing output write](../../crates/handfest-cli/src/sign.rs) in `cmd_sign` · [Release contract](contracts/README.md#release-directory-membership)

## Compatibility and repeated revocation evidence

The verified base `fb754e0f003d5d3eb3245dfddefac0175f2a6125` contains the HF-102 shared snapshot selection and the HF-905 denial-only checkpoint. `RevocationSnapshot::insert` and `extend_from` both use `select_admitted`. The first record at the minimum of `max(effective_at, valid_from)` wins. The window end constrains admission and an effective revocation continues to deny beyond it. Distinct signed IDs for the same target survive for the authority check. Both SQLite decision paths use the same merge inside their transactions. For equal cutoffs the actual source order matters. `cmd_verify` inserts argument-order file proofs before listing and reauthenticating stored proofs. `cmd_check` authenticates its files before opening SQLite, then `evaluate_and_record_atomic` uses the stored snapshot as the merge receiver. `record_denial_with_revocations_atomic` uses the same receiver order. A tie can produce identical denial receipts with different proof endpoints, so acceptance compares the selected record at each consuming path independently of the receipt. [Core snapshot and authority](../../crates/handfest-core/src/revocation.rs) · [SQLite decisions](../../crates/handfest-ledger/src/sqlite.rs) · [HF-905 verification cases](../128-hf-905/quickstart.md)

Use the existing validated snapshot as the profile-aware evaluator input. A second collection would repeat its validation and selection seam. The CLI continues authenticating every occurrence. Keep file admission before opening a ledger in `verify`, and keep the baseline transaction order in `check`. CLI `verify` reads ledger records and checks their signatures. Ledger-backed `check` relies on cryptographic admission at write time and verifies stored integrity, canonical form and proof bindings at read time. [CLI file and stored signature helpers](../../crates/handfest-cli/src/revoke.rs) · [Stored row reconstruction](../../crates/handfest-ledger/src/revocations.rs)

Inspecting the baseline source establishes the available behavior and controls. The older external replay is unverified. The local base-and-candidate run must record both the existing denial-only checkpoint and the new counter measurements after a permit. An integrity count can detect unexpected rows with zero permits. After a permit, the inherited `Case::assert_usage` checks the expected sum field. A second valid row can survive that check. Query and compare the complete ordered tables immediately around every denial in the primed regression, and use an extra row under a different field to demonstrate sensitivity. Keep the baseline observer in a disposable copy. The clean HF-905 filter and the observer run provide distinct evidence. [Shared snapshot regression](quickstart.md#shared-snapshot-regression)

## Additional baseline checks at a37780d

At verified HF-905 `fb754e0f003d5d3eb3245dfddefac0175f2a6125` a disposable observation after the [ordinary SQLite merge](../../crates/handfest-ledger/src/sqlite_eval.rs#L78) compared the sole retained ID and full record with an independent fixture expectation. Eight unequal-start observations, eight equal-start observations and an independent fresh-database repeat of the eight unequal-start cases matched. They included both targets, both file orders and both assignments to SQLite. Each stored projection and signature survived reopening. Each denial produced one matching hash-valid receipt and left call and spend tables empty. T028 and T029 must still provide full comparisons on the pinned base and final candidate.

In 18 private file setup trials over two filesystems, direct replacement of the only name reduced the original link count to zero. Moving the original aside on the same filesystem before installing the copy preserved one link on each while changing the identity at the child name. This isolates the intended condition. T036 must still observe the actual three-hop walkthrough.

The baseline passed the pinned [workspace checks](../128-hf-905/quickstart.md#setup) for default and all features. T037 repeats all four gates on the final candidate and records nightly coverage separately.

## Decision and name observations at 3fc7c5c

On a disposable copy of HF-905 at fb754e0 the exact primed ledger filter produced five row events on permit and one receipt event on each denial. Four isolated same-value updates preserved the complete observed usage rows and each failed the extra-event assertion for the expected table and route. The initial and restored runs agreed. This establishes the baseline observer only. Repeat against both pinned revisions at delivery.

An inert metadata exercise on two local filesystems kept the original open through a move. A distinct named regular copy differed from that handle under both metadata lookups. A symlink to the retained original differed only under the nonfollowing lookup. No authenticated guide read or publication is claimed by this exercise.

## Additional baseline observations at 80745c0

On the verified HF-905 baseline an isolated direct signed caller ran eight unequal-start, eight equal-start and eight repeated unequal-start decisions. Each combined the real ordinary or early decision with an authenticated transient envelope and an independently retained stored signature. Every observed winner, denial, receipt, reopened projection and signature matched. The first reporting script expected labels from a different CLI trial. Repeating with the exact direct-case inventory confirmed all 24 observations. The candidate and profiled cases remain delivery obligations.

The earlier clean planning checkout at 31b9262 and its own recorded executable passed their original metadata and digest checks. A separate expected commit rejected that pair. Inert regular files on two filesystems showed that the same device and inode can supply bytes on another simultaneously opened descriptor. The descriptor comparison detected both substitutions while the bytes and rename stayed unchanged. Four simulated pre-publication cleanup failures made zero rename attempts. These are calibration cases only.

## Distinguishing superficially identical observations

A disposable observation on the HF-905 base exercised both signed decision routes for each target, proof start family and split storage assignment. With primed call rows, one extra same-value update after return and before ending the observation window emitted a quota update and raised the change count from one to two. The row values stayed identical. The restored signed trials showed one receipt insert. This calibration covers the legacy fixture on that base only. Repeat against both pinned revisions and applicable grants.

Real disposable files on two filesystems produced the same descriptor number, inode, bytes and metadata after close and reopen. A retained creation handle and a lifecycle trace expose the interruption. Successful removal also left the publication decision unresolved in a simulated lookup failure. The [delivery replay](quickstart.md#observe-the-envelope-reader) must exercise both properties in the actual procedure.

The ordinary SQLite evaluator lacks profile context. Its pre-cutoff denial cannot establish quota rows. A distinct permitted legacy chain can establish them in the same database while leaving the profiled request unchanged. The legacy fixture rehearsal at `fb754e0` established disjoint receipt and quota attribution for two legacy chains only. The profiled cases require fresh candidate observations. The file controls independently measure continuity after the last read and entry presence when the named target is missing.

The HF-905 [ordinary CLI path](../../crates/handfest-cli/src/witness.rs) owns the ledger through return from the decision method. A disposable offline rehearsal of 16 unprimed and 16 primed legacy CLI denials, covering both start families, observed a single receipt insert per denial. Updating one occupied call row to its current value in each primed control preserved the receipts and rows but produced 16 extra update events. All 32 restored comparisons passed. These observations concern the ancestor alone. Repeat them on independently pinned inputs. A separate empty-file exercise observed ten final descriptors still live despite successful removal and confirmed absence. The guide proof must use its actual private capture lifecycle.

## Source check at d94ca60

This design pass read the sources and ran no build, because no Cargo toolchain was available to it. Both quota tables and the receipt table are ordinary rowid tables, and quota writes are upserts in [quotas.rs](../../crates/handfest-ledger/src/quotas.rs#L104), so a same-value write takes the update branch that the hook observes. The no-witness arm of [evaluate_with_witness](../../crates/handfest-cli/src/witness.rs) decides on the ledger's own connection. [handfest-cli](../../crates/handfest-cli/Cargo.toml) has no `rusqlite` dependency, which places the temporary observer helper in the ledger copy. [cmd_sign](../../crates/handfest-cli/src/sign.rs) writes the named file in place. Whether the locked `rusqlite` offers a change-counter method was not checked, so the procedure reads the SQL function.

Three gaps were closed. The draft did not say how child diagnostics are held, and SC-006 needs names that can be removed and descriptors that can be observed apart from them. It did not order the legacy-source check against structural validation, so a profiled child could have been reported as an attenuation failure. It declared one test file per crate surface for matrices that are unlikely to fit the 2,000-line ceiling.

| Choice | Simpler alternative | Why the alternative was not taken |
| --- | --- | --- |
| Named `0600` files for child streams | Capture through pipes | It is simpler and leaves no plaintext on disk, but leaves nothing for the removal and absence checks in SC-006, and the delayed-close control could not be run on a diagnostic. |
| Declared test submodules and a `capture.rs` owner | One test file per crate and capture code in the orchestrator | It risks the file ceilings, and verification refuses a split into undeclared paths. |
| One `domain_profile_migration` test target | Several targets that each include the walkthrough by path | Items unused in one inclusion would fail the warning-free Clippy gate. |

## Decisions after the merge

The design of the binding does not change. These choices cover what the merges and the coverage ruling added. Each was made from a source read at `e09360b`.

| Choice | Simpler alternative | Why it was or was not taken |
| --- | --- | --- |
| Version 2 refuses a profiled chain with the existing `InvalidMandate` | A dedicated refusal code now | Taken. The version 2 refusal table is closed and a new code changes the receipt contract, which HF-202 owns. The cost is that a consumer cannot tell a missing context from an invalid mandate. |
| One refusal trial per entry point | Prove the shared core and PEP refusals once and argue that every consumer goes through them | Not taken. SC-007 asks for an observation per entry point, and "nothing forwarded, run, prompted or signed" is a property of the consumer. The MCP binary, for one, opens its ledger before it loads the chain. |
| CLI `check --witness ots` control with no `ots` program on `PATH` | A stub `ots` fixture | The missing program is enough. A permit fails at anchoring and a denial never gets there. A stub would add an executable fixture and no evidence. |
| A tracked delivery record | Run notes and local logs only | Taken. The uncovered-line reasons and recheck rows have to be readable after the run's untracked files are gone. |
| Two replays through one driver that accepts two named base revisions | A copy of the driver for `dbc2824` | One home for the comparison. A free base argument was rejected because it would let a candidate be compared with itself or with an arbitrary build. |

## Coverage of changed code

The ruling counts changed lines only. The `48ec459` measurement named thirteen lines and seven arms against another base, so the new measurement decides the list. From the source, these are the expected cases.

| Place | Can a test reach it | Treatment |
| --- | --- | --- |
| Empty `IN` set in `evaluation/predicate.rs` and negative sum limit in `evaluation/quota.rs` | No. The AST constructors refuse both | A reason each. |
| `RevocationError::StoredProof` mapping in `verify.rs` | No. The ledger read already admits each stored record through `RevocationSnapshot::insert`, over the same words and proof fields | A reason. |
| `Display` and `code` of `StoredProof` in `revoke.rs` | Yes, by constructing the variant | Extend the typed failure test in `profile_dispatch_tests.rs`. |
| Attribute comparison in `PrivateFile::check`, signer identity in `capture_signer`, parent ownership in `release.rs` | Not on the present code, without a concurrent writer or a second user | Extract each comparison into a function over values already read: the two metadata results and the expected attributes, the opened file and the earlier metadata, and the owner and mode. Local tests pass different values. |
| The `is_named` results inside `PrivateDir::create` and `Destination::open` | Only a rename between two system calls | A reason each. The walkthrough assumes exclusive access to its parent. |

The extraction changes three lines of control flow in an approved example. It is chosen over writing reasons alone because these are security guards, and [house rule 6](../../docs/house-rules.md) wants a test that fails when such a guard is removed. It adds no hook, trait or injected delay, and behavior stays the same. Their mutations are rerun. Injecting a race through a test hook was rejected because it would add a path to the production code that exists only for the test.

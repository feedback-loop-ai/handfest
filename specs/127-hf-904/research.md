# HF-904 design decision

## Decision

Stamp the installer’s selected spelling and independently captured physical root identity into the three skills and the operator handoff. Keep format-specific escaping and one common reader maintained as inert installer source. The operator’s protected confirmation carries the independently selected executable into later shells. Read the selected public fields at use, compare the root portion of supported aliases by identity and keep exact, nonfollowing managed-child checks. Emit checked suffixes under the trusted physical installation root. Use that root for bootstrap so the CLI’s lexical component walk preserves the selected directory. An independent profile alias serves only as evidence at lookup. [Installer](../../plugins/install.sh) · [CLI initialization](../../crates/handfest-cli/src/init.rs) · [Reader contract](contracts/README.md#one-reader-for-the-selected-public-file)

Use one checked publication procedure and explicit success ordering in the published instructions. A standalone audit and the hook exports sit inside their applicable guards. The support cost is extra operator checks, refusal on ambiguous filesystem state and more demanding fixture proof. In return, the procedure can show why a specific file, ledger or consumer is safe to hand over in a fresh ordinary shell. The expected signed kind comes from the requested operation. The two envelopes share their JSON shape, so the exact canonical version line carries the kind. Capture the old target’s bytes as well as identity when seeking replacement consent. Both matter when the same inode survives an edit. The existing direct MCP command preserves consumer compatibility and limits this assurance to the operator handoff. [Publication](contracts/README.md#mandate-outputs) · [Audit](contracts/README.md#ordinary-ledger-use) · [Direct server handoff](contracts/README.md#direct-server-handoff)

Keep a single procedure body in the operator guide and pin its exact reviewed bytes in the installer after the body is final. A pinned body makes accidental interior omissions detectable even when delimiters, slots and the final LF are present. The pin must be updated with reviewed body edits. The release installer already selects the GNU or macOS system checksum utility. Adopting that selection for stdin preserves the Bash installer path, including hosts without Python. [Release installer](../../packaging/install-release.sh#L139) · [Exact-byte contract](contracts/README.md#installed-operator-procedure) · [Install and refusal evidence](quickstart.md#installed-procedure-and-validity-observations)

## Alternatives

| Alternative | Tradeoff |
| --- | --- |
| Use `${HANDFEST_HOME:-$HOME/.handfest}` in prose and commands | Smallest edit. A later shell loses a flag-only selection, resolves a relative value against a different directory or picks the populated default. The real historical installer offers the direct comparison. |
| Normalize every template when installing | Makes comparisons simpler and changes the templates’ existing representation for supported aliases. Preserve format-specific rendering. Eliminate independent aliases at the public reader output by reconstructing verified operands under the physical installation root. |
| Use `set -e` and replace after a successful writer exit | Shortens guide snippets. Ordinary Bash and compound command contexts require explicit guards. A success with empty output, a late destination collision or a writer failure with a valid old target can still reach adoption without the independent checks. |
| Add a runtime wrapper around the direct server | Can extend checking to automatic starts. Changes the packaged command line and startup boundary and requires separate commissioning. |
| Check only the guide delimiters and the template slots | Simpler preflight accepts a nonempty block after an interior approval instruction has been deleted. A trusted pin detects the deletion even with all template slots intact. |
| Assert separately computed expected paths in tests | Gives a small fixture but misses a mutated published source or dropped guard. Compare independently established expected facts with operands and observed transitions obtained from the actual published procedure. |

## Evidence

Review 04c55403 found three installed guidance mismatches while fifteen template and command path comparisons passed. Review 352 found four high, nine medium and one low remaining findings on the refused candidate. The operator’s inert traces isolate unconstrained publication, shell fallthrough and reader errors including missing policy, root alias refusal and unbound-variable failure. Review 6398 supplies the earlier positive and refusal controls. Both #689 analyses identified the same five planning gaps. The renewed clarification allows synthetic software signing in the existing offline regression gates and keeps the handoff trials inert. The retained controls pair that decision with distinct missing-leaf modes, wrong-kind and truncated output, equal-length edits and independent-alias retargeting. These records guide the design and define regressions for fresh fixture evidence on the eventual delivery revision. [Original review register](../../.brokkr/state/tasks/handfest-roadmap/RELEASE-REVIEW.md) · [Review 352](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review.json) · [Diagnostics and trace index](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/DIAGNOSTICS.md) · [Review 6398 adversarial](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review-6398-adversarial.md) · [Review 6398 correctness](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review-6398-correctness.md) · [Analysis 1](../../.brokkr/state/tasks/handfest-roadmap/HF-904-analysis-689/analysis-1.json) · [Analysis 2](../../.brokkr/state/tasks/handfest-roadmap/HF-904-analysis-689/analysis-2.json)

## Analysis of the 52f5709 draft

The offline [packaging suite](../../scripts/test-packaging.sh#L1853) invokes conditional repository-builder tests and the [bootstrap benchmark](../../scripts/test-packaging.sh#L1955). Include their disposable software fixtures in the regression evidence. Keep inert handoff trials separate.

The same existing profile and missing operating leaf previously implied three different reader results from four identical inputs. The literal operation supplies the missing choice. Keep the executable identity at position four. [Operation records](contracts/README.md#reader-operation-and-result)

The existing [init procedure](../../crates/handfest-cli/src/init.rs#L173) can handle an agent key and write the profile. A path-only recorder cannot model it. For genuine first use the [CLI check](../../crates/handfest-cli/src/main.rs#L588) can open a fresh ordinary ledger, evaluate an approved request and return a decision with a receipt. The independent first-use procedure records all public inputs and the possible accounting effects. It leaves the existing profile alone. [Initial ledger evaluation](contracts/README.md#initial-ledger-evaluation)

The mandate’s approved-word comparison can reject a complete revocation even if the kind guard is missing. Check the kind decision independently and test equality with changed valid mandate words. Single-field parseable envelope controls isolate the schema rules from JSON syntax failures. [Publication proof](quickstart.md#output-validation-and-consent)

## Existing-profile evidence after 12e1e28

An ordinary lookup cannot supply the actor when the ordinary ledger is absent. The restricted reader can compare an independent public argument without releasing profile fields. The installed template at [the installer copy step](../../plugins/install.sh#L156) provides a precise source for an explicitly reviewed initial active policy. A recorder for the destination alone cannot show where the bytes came from. A fresh SQLite basename can retain journal state even with the database and checkpoint absent. Finally, a printable alias can resolve to bytes that cannot be carried in a line. Test each of these conditions independently and restore the successful operation.

## Existing setup and first use

The [installer](../../plugins/install.sh#L153) copies a policy example when the destination is missing. A guided upgrade must therefore refuse a lost policy before invoking that installer. A selected external path can contain a literal tab even though the installation home cannot. Validation follows the origin of each field. The [hook clock](../../plugins/claude-code/hooks/pre-tool-use.sh#L236) accepts an explicit UTC value. A live handoff checks its absence separately after clearing it. Direct practice execution tests the recorder independently. A checkpoint beside a missing ordinary database is evidence to reconcile before first use, even when the ordinary command would ignore it.

## Reference inputs for the operator checks

The [canonical renderer](../../crates/handfest-core/src/revocation.rs#L204) emits all mandatory clauses, a reason when supplied and the terminal newline. Compare the entire approved body before publication. Keep the existing authority checks at consumption. The [packaging suite](../../scripts/test-packaging.sh#L1943) sets its own fixture binary for each leak probe. Its final benchmark inherits the selected executable. The [benchmark](../../scripts/bootstrap-bench.sh#L27) otherwise prefers conventional release and debug locations even when Cargo writes elsewhere.

## Operator inputs before recording

The [verify command](../../crates/handfest-cli/src/main.rs#L500) reports ordered mandate IDs after verification. The [writer](../../crates/handfest-cli/src/revoke.rs#L57) resolves or infers actor fields and prepares its own body. An operator can instead name the actor and choose one explicit [effective second](../../crates/handfest-cli/src/revoke.rs#L196) for review. The [actor and quotation rules](../../crates/handfest-core/src/cnl.rs#L149) and [canonical renderer](../../crates/handfest-core/src/revocation.rs#L210) determine the public preview.

An earlier experimental Python preview on `90620ec` compared 128 synthetic inputs across both target forms and modeled recording modes with the unchanged Rust renderer and canonical parser. All 128 matched, including the final LF. There were 1,234 refusals of invalid inputs, stale or absent approvals and inconsistent arguments. It used no signer or writer. T016 must still exercise the actual published procedure after approval.

The [installer](../../plugins/install.sh#L153) may populate the policy. Deleting it after a successful ordinary operation demonstrates loss. Only an independently established never-published installation can demonstrate genuine first publication.

## Renderer ownership and reachability after review 1779

The earlier Python prototype imposed a narrower domain for actor names and calendar years. Retire that prototype. Its observations do not prove the new command. Keep actor, target and date parsing in Rust and canonical text with the [existing owner](../../crates/handfest-core/src/revocation.rs#L205). On the unchanged base a private harness exercised 32 distinct public renderings under 96 modeled selector and recording combinations. UTF-8 bytes round-tripped through the array representation even with U+200C in a name and a valid leap day in year 0000. These trials observed the core renderer only. The actual command and the full operator procedure still require tests.

The [normal installer](../../plugins/install.sh#L153) and [profile initialization](../../crates/handfest-cli/src/init.rs#L182) establish the active files before ordinary use. A lost leaf is evidence for a recovery trial. Label independently constructed never-created cases as models. The additional offline workflow trial on the planning base ran all 15 spec-delivery tests, including recipe compilation. Native and embedded core checks, strict core Clippy and 81 no-default-feature core tests passed. Repeat on the delivery revision.

## Public name and replay calibration at 3145aeb

Nine synthetic names across three selectors and two calendar seconds produced 54 matching pairs through the existing core renderer. Passing the reader token as if it were the raw name changed every BY line. A second valid body with a different reason left that line intact and changed the complete bytes in every pair. The token exercise rejected 81 malformed or noncanonical inputs. These are isolated renderer observations. T016 must demonstrate the actual operator and installed CLI calls on the approved delivery.

## Public time conversion and independent observations

The [direct writer](../../crates/handfest-cli/src/sign.rs#L57) and [request writer](../../crates/handfest-cli/src/request.rs#L58) parse both supplied timestamps. The [revocation writer](../../crates/handfest-cli/src/revoke.rs#L77) resolves each omitted bound independently. A local comparison used the existing core parser for the last day and the following invalid day of all 120,000 months in years 0000 through 9999 plus eleven boundary examples. All 240,011 matched integer civil-time conversion, including the 400-year shift for year 0000.

A disposable check with public renderer output verified that identical stdout can accompany either status failure or unexpected stderr. Independent inert comparisons covered changed endpoints with unchanged words and distinct histories with the same observed absence. These establish fixture feasibility only. Repeat against the actual installed procedure and the approved candidate.

The existing direct, request and revocation writers use [parse_timestamp_arg](../../crates/handfest-cli/src/main.rs#L671). The public preview can expose the same conversion for the installed procedure without adding a calendar implementation to that procedure. Keep the earlier calendar exercise as an independent test oracle only. The [mandate writer](../../crates/handfest-anchors/src/signer.rs#L59) takes the kind from FROM and the [revocation writer](../../crates/handfest-anchors/src/revocation.rs#L93) takes it from BY. Each emits the actual signer KeyId. Well-formed strings alone cannot establish that these values agree with the approval. A count and matching leaf also leave the earlier chain positions unchecked.

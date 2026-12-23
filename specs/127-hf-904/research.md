# HF-904 design decision

## Decision

Stamp the installer’s selected spelling and independently captured physical root identity into the three skills and the operator handoff. Keep format-specific escaping and one common reader maintained as inert installer source. The operator’s protected confirmation carries the independently selected executable into later shells. Read the selected public fields at use, compare the root portion of supported aliases by identity and keep exact, nonfollowing managed-child checks. Emit checked suffixes under the trusted physical installation root. Use that root for bootstrap so the CLI’s lexical component walk preserves the selected directory. An independent profile alias serves only as evidence at lookup. [Installer](../../plugins/install.sh) · [CLI initialization](../../crates/handfest-cli/src/init.rs) · [Reader contract](contracts/README.md#one-reader-for-the-selected-public-file)

Use one checked publication procedure and explicit success ordering in the published instructions. A standalone audit and the hook exports sit inside their applicable guards. The support cost is extra operator checks, refusal on ambiguous filesystem state and more demanding fixture proof. In return, the procedure can show why a specific file, ledger or consumer is safe to hand over in a fresh ordinary shell. The expected signed kind comes from the requested operation. The two envelopes share their JSON shape, so the exact canonical version line carries the kind. Capture the old target’s bytes as well as identity when seeking replacement consent. Both matter when the same inode survives an edit. The existing direct MCP command preserves consumer compatibility and limits this assurance to the operator handoff. [Publication](contracts/README.md#mandate-outputs) · [Audit](contracts/README.md#ordinary-ledger-use) · [Direct server handoff](contracts/README.md#direct-server-handoff)

Keep a single procedure body in the operator guide and pin its exact reviewed bytes in the installer after the body is final. A pinned body makes accidental interior omissions detectable even when delimiters, slots and the final LF are present. The pin must be updated with reviewed body edits. The release installer already selects the GNU or macOS system checksum utility. Adopting that selection for stdin preserves the Bash installer path, including hosts without Python. [Release installer](../../packaging/install-release.sh#L139) · [Exact-byte contract](contracts/README.md#installed-operator-procedure) · [Install and refusal evidence](quickstart.md#installed-procedure-and-validity-observations)

The reader’s record name may already be taken in a legacy home, since [initialization](../../crates/handfest-cli/src/init.rs#L151) accepts an agent key there. The metadata checks of the lookup would admit a private key file and then read it. Refuse the entry before the reader is published, and remember a passed check with an empty file whose name carries the home’s identity. The important tradeoff is repeat installation against simplicity. Refusing every existing entry needs no new state but breaks the idempotent refresh that the brief requires. The evidence file keeps refresh working, at the cost of one more persisted public file and a refusal after a copy or restore that changes the directory identity. The check also precedes the existing mode repair, so an unsearchable or unlisted home that the installer used to fix is now refused unless it is an evidenced repeat installation. Repairing first would be friendlier and would change a home before knowing whether the reserved name is in use. [Reservation contract](contracts/README.md#reserved-reader-record-name)

Add the preview to the [CLI reference](../../docs/reference/cli.md) as a fifteenth delivery path and compare that entry with the built binary. The tradeoff is a wider approved path list against a reference that claims to cover every subcommand and would otherwise be wrong on delivery. The comparison sits in the Rust preview tests, which already have the built binary. Every preview value is a string parsed at run time, so status 2 means a wrong argument shape and status 1 a refused value. [Reference entry](contracts/README.md#cli-reference-entry)

## Alternatives

| Alternative | Tradeoff |
| --- | --- |
| Use `${HANDFEST_HOME:-$HOME/.handfest}` in prose and commands | Smallest edit. A later shell loses a flag-only selection, resolves a relative value against a different directory or picks the populated default. The real historical installer offers the direct comparison. |
| Normalize every template when installing | Makes comparisons simpler and changes the templates’ existing representation for supported aliases. Preserve format-specific rendering. Eliminate independent aliases at the public reader output by reconstructing verified operands under the physical installation root. |
| Use `set -e` and replace after a successful writer exit | Shortens guide snippets. Ordinary Bash and compound command contexts require explicit guards. A success with empty output, a late destination collision or a writer failure with a valid old target can still reach adoption without the independent checks. |
| Add a runtime wrapper around the direct server | Can extend checking to automatic starts. Changes the packaged command line and startup boundary and requires separate commissioning. |
| Check only the guide delimiters and the template slots | Simpler preflight accepts a nonempty block after an interior approval instruction has been deleted. A trusted pin detects the deletion even with all template slots intact. |
| Assert separately computed expected paths in tests | Gives a small fixture but misses a mutated published source or dropped guard. Compare independently established expected facts with operands and observed transitions obtained from the actual published procedure. |
| Refuse every installation while anything holds the reader record name | Smallest rule, no evidence file. Every refresh after provisioning would need the operator to retire the record first, which changes the brief’s guarantee and needs an operator decision. |
| Tell a record from a key by reading the entry | No new state. It opens the file the rule exists to protect. |
| Infer earlier publication from the installed skills or templates | No new file. Selecting another installation rewrites the skills, so the evidence is lost, and reading file contents at another name can reach an operator file as well. |
| Store a digest or marker text inside the evidence file | Could record the reader version. Checking it means opening an entry at a second name that could itself hold private data. A name and metadata suffice for the question asked. |
| Check again just before publication | Narrows but cannot close the window, and a late refusal would follow managed writes. The stated limitation covers it. |
| Leave the CLI reference out and record a follow-up | Keeps fourteen paths. The delivery gate then forbids correcting the reference in this story, and the repository ships an incomplete one. |
| Check the reference entry by review only | No test code. A later flag or status change would leave the entry stale without a failing check. |
| Treat a selected home that fails `-e` as absent | Simplest reading of a new installation. `legacy/missing/..` fails `-e`, yet `mkdir -p` then reaches `legacy` with whatever it holds. |
| Work out where `..` below a missing directory will lead and check there | Keeps those selections working. It duplicates the traversal of `mkdir` in Bash for a spelling with no evident use. Refusing is smaller and fails closed. |
| Create the home first and check presence afterwards | Uses the real traversal. A refusal would then follow a managed write, against FR-012. |
| Record opens with `strace` | Attributes processes and sees failed attempts. It needs an extra tool and ptrace permission, and resolving relative paths and descriptors in its output is fragile. `inotify` is available to the standard library on the Linux checks and watches the object through any spelling. |

## Evidence

Review 04c55403 found three installed guidance mismatches while fifteen template and command path comparisons passed. Review 352 found four high, nine medium and one low remaining findings on the refused candidate. The operator’s inert traces isolate unconstrained publication, shell fallthrough and reader errors including missing policy, root alias refusal and unbound-variable failure. Review 6398 supplies the earlier positive and refusal controls. Both #689 analyses identified the same five planning gaps. The renewed clarification allows synthetic software signing in the existing offline regression gates and keeps the handoff trials inert. The retained controls pair that decision with distinct missing-leaf modes, wrong-kind and truncated output, equal-length edits and independent-alias retargeting. These records guide the design and define regressions for fresh fixture evidence on the eventual delivery revision. [Original review register](../../.brokkr/state/tasks/handfest-roadmap/RELEASE-REVIEW.md) · [Review 352](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review.json) · [Diagnostics and trace index](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/DIAGNOSTICS.md) · [Review 6398 adversarial](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review-6398-adversarial.md) · [Review 6398 correctness](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review-6398-correctness.md) · [Analysis 1](../../.brokkr/state/tasks/handfest-roadmap/HF-904-analysis-689/analysis-1.json) · [Analysis 2](../../.brokkr/state/tasks/handfest-roadmap/HF-904-analysis-689/analysis-2.json)

## Analysis of the 52f5709 draft

The offline [packaging suite](../../scripts/test-packaging.sh#L1853) invokes conditional repository-builder tests and the [bootstrap benchmark](../../scripts/test-packaging.sh#L1955). Include their disposable software fixtures in the regression evidence. Keep inert handoff trials separate.

The same existing profile and missing operating leaf previously implied three different reader results from four identical inputs. The literal operation supplies the missing choice. Keep the executable identity at position four. [Operation records](contracts/README.md#reader-operation-and-result)

The existing [init procedure](../../crates/handfest-cli/src/init.rs#L173) can handle an agent key and write the profile. A path-only recorder cannot model it. For genuine first use the [CLI check](../../crates/handfest-cli/src/check.rs#L219) can open a fresh ordinary ledger, evaluate an approved request and return a decision with a receipt. The independent first-use procedure records all public inputs and the possible accounting effects. It leaves the existing profile alone. [Initial ledger evaluation](contracts/README.md#initial-ledger-evaluation)

The mandate’s approved-word comparison can reject a complete revocation even if the kind guard is missing. Check the kind decision independently and test equality with changed valid mandate words. Single-field parseable envelope controls isolate the schema rules from JSON syntax failures. [Publication proof](quickstart.md#output-validation-and-consent)

## Existing-profile evidence after 12e1e28

An ordinary lookup cannot supply the actor when the ordinary ledger is absent. The restricted reader can compare an independent public argument without releasing profile fields. The installed template at [the installer copy step](../../plugins/install.sh#L540) provides a precise source for an explicitly reviewed initial active policy. A recorder for the destination alone cannot show where the bytes came from. A fresh SQLite basename can retain journal state even with the database and checkpoint absent. Finally, a printable alias can resolve to bytes that cannot be carried in a line. Test each of these conditions independently and restore the successful operation.

## Existing setup and first use

The [installer](../../plugins/install.sh#L537) copies a policy example when the destination is missing. A guided upgrade must therefore refuse a lost policy before invoking that installer. A selected external path can contain a literal tab even though the installation home cannot. Validation follows the origin of each field. The [hook clock](../../plugins/claude-code/hooks/pre-tool-use.sh#L249) accepts an explicit UTC value. A live handoff checks its absence separately after clearing it. Direct practice execution tests the recorder independently. A checkpoint beside a missing ordinary database is evidence to reconcile before first use, even when the ordinary command would ignore it.

## Reference inputs for the operator checks

The [canonical renderer](../../crates/handfest-core/src/revocation.rs#L205) emits all mandatory clauses, a reason when supplied and the terminal newline. Compare the entire approved body before publication. Keep the existing authority checks at consumption. The [packaging suite](../../scripts/test-packaging.sh#L1943) sets its own fixture binary for each leak probe. Its final benchmark inherits the selected executable. The [benchmark](../../scripts/bootstrap-bench.sh#L27) otherwise prefers conventional release and debug locations even when Cargo writes elsewhere.

## Operator inputs before recording

The [verify command](../../crates/handfest-cli/src/main.rs#L377) reports ordered mandate IDs after verification. The [writer](../../crates/handfest-cli/src/revoke.rs#L57) resolves or infers actor fields and prepares its own body. An operator can instead name the actor and choose one explicit [effective second](../../crates/handfest-cli/src/revoke.rs#L196) for review. The [actor and quotation rules](../../crates/handfest-core/src/cnl.rs#L149) and [canonical renderer](../../crates/handfest-core/src/revocation.rs#L211) determine the public preview.

An earlier experimental Python preview on `90620ec` compared 128 synthetic inputs across both target forms and modeled recording modes with the unchanged Rust renderer and canonical parser. All 128 matched, including the final LF. There were 1,234 refusals of invalid inputs, stale or absent approvals and inconsistent arguments. It used no signer or writer. T016 must still exercise the actual published procedure after approval.

The [installer](../../plugins/install.sh#L537) may populate the policy. Deleting it after a successful ordinary operation demonstrates loss. Only an independently established never-published installation can demonstrate genuine first publication.

## Renderer ownership and reachability after review 1779

The earlier Python prototype imposed a narrower domain for actor names and calendar years. Retire that prototype. Its observations do not prove the new command. Keep actor, target and date parsing in Rust and canonical text with the [existing owner](../../crates/handfest-core/src/revocation.rs#L206). On the unchanged base a private harness exercised 32 distinct public renderings under 96 modeled selector and recording combinations. UTF-8 bytes round-tripped through the array representation even with U+200C in a name and a valid leap day in year 0000. These trials observed the core renderer only. The actual command and the full operator procedure still require tests.

The [normal installer](../../plugins/install.sh#L537) and [profile initialization](../../crates/handfest-cli/src/init.rs#L182) establish the active files before ordinary use. A lost leaf is evidence for a recovery trial. Label independently constructed never-created cases as models. The additional offline workflow trial on the planning base ran all 15 spec-delivery tests, including recipe compilation. Native and embedded core checks, strict core Clippy and 81 no-default-feature core tests passed. Repeat on the delivery revision.

## Public name and replay calibration at 3145aeb

Nine synthetic names across three selectors and two calendar seconds produced 54 matching pairs through the existing core renderer. Passing the reader token as if it were the raw name changed every BY line. A second valid body with a different reason left that line intact and changed the complete bytes in every pair. The token exercise rejected 81 malformed or noncanonical inputs. These are isolated renderer observations. T016 must demonstrate the actual operator and installed CLI calls on the approved delivery.

## Public time conversion and independent observations

The [direct writer](../../crates/handfest-cli/src/sign.rs#L57) and [request writer](../../crates/handfest-cli/src/request.rs#L58) parse both supplied timestamps. The [revocation writer](../../crates/handfest-cli/src/revoke.rs#L77) resolves each omitted bound independently. A local comparison used the existing core parser for the last day and the following invalid day of all 120,000 months in years 0000 through 9999 plus eleven boundary examples. All 240,011 matched integer civil-time conversion, including the 400-year shift for year 0000.

A disposable check with public renderer output verified that identical stdout can accompany either status failure or unexpected stderr. Independent inert comparisons covered changed endpoints with unchanged words and distinct histories with the same observed absence. These establish fixture feasibility only. Repeat against the actual installed procedure and the approved candidate.

The existing direct, request and revocation writers use [parse_timestamp_arg](../../crates/handfest-cli/src/main.rs#L422). The public preview can expose the same conversion for the installed procedure without adding a calendar implementation to that procedure. Keep the earlier calendar exercise as an independent test oracle only. The [mandate writer](../../crates/handfest-anchors/src/signer.rs#L59) takes the kind from FROM and the [revocation writer](../../crates/handfest-anchors/src/revocation.rs#L94) takes it from BY. Each emits the actual signer KeyId. Well-formed strings alone cannot establish that these values agree with the approval. A count and matching leaf also leave the earlier chain positions unchecked.

An offline test of the existing [argument parser](../../crates/handfest-cli/src/main.rs#L44) used the three typed commands and both ledger choices for revocation. Across default and all features, 20 equals-form or omission combinations parsed successfully and 24 individually separated negative operands produced the expected UnknownArgument. No command was dispatched. An independent binary comparison of an inert guide retained trailing LFs and rejected NULs before Bash line reads with each checksum utility. These are preparation checks. Repeat with the actual installer, procedure and captured argument lists.

## Reserved name and recorder calibration

On Linux, disposable probes ran the proposed Bash presence test against a regular file, FIFO, directory, symbolic link, dangling link and second hard link at the reserved name, and against an absent name. It reported each entry present and the absent name absent, with no `inotify` open or access event on any entry. An unlistable home failed the chain, which the installer must treat as indeterminate by checking status. In a separate probe a `cat` of the name, and of a second hard link to it, produced open and access events, while a listing and `stat` produced none on the entry. These observations support the mechanism only. SC-010 must repeat them with the real installer and lookup on the delivered revision. No installer change exists yet.

A further probe on Linux found that `inotify_add_watch` returns `EACCES` for a directory once its read permission is removed, and for a file inside it once search permission is removed. Watches added before the mode change stayed live: they reported the open and read of a marker in a mode 0300 home. The permission trials therefore add their watches first.

A further probe on the planning host made a home with a marker at the reserved name and tested `<parent>/missing/../<home>` and `<home>/missing/..`. Both failed `-e`, on the selection and on the name below it, and after `mkdir -p` both reached the marker. A dangling link with a trailing slash failed `-L`. The earlier presence rule, which looked only at the nearest existing ancestor, would have published the reader over such a home. This is a probe of the shell and `mkdir`, not of an installer change.

## Residual correction decisions

These decisions serve the nine [findings of the review at `3bcc72d`](spec.md#findings-of-the-review-at-3bcc72d) and the four [findings of the plan check at `df7b22a`](spec.md#findings-of-the-plan-check-at-df7b22a). The important tradeoff is in placement and staging: both now refuse setups they accepted before, and placement asks the operator for two more inputs, the client's search path and the private file list. A key kept directly in `$HOME` now has to move. In return an adoption refuses where a route to the home or a program passes through an entry that the agent can write at the check, whatever spelling the operator kept, a bind mount of part of a home cannot pass as a shared directory or writable root, and the published statements claim no more than the check establishes. [Contracts](contracts/README.md#residual-correction-interfaces) · [Proof](quickstart.md#residual-correction-proof)

**Placement.** Walk every traversed entry of the spelled home and programs with the reader's existing metadata walk, made into one generator, and refuse by the identity of each entry's holding directory.

| Alternative | Tradeoff |
| --- | --- |
| Put only physical paths into the adopted text | Smallest change. The ruling allows it only in addition to the refusal. It does nothing for `handfest-mcp` or `python3`, which clients find by name, and it would drop the operator's own spelling from templates. |
| Refuse every link in any spelled path | Short code. It breaks a linked home directory, merged `/usr` systems, temporary directories that are links on macOS and the required accepted control. |
| Compare only the resolved directory of each link and of the final target | Misses a link in the middle of a chain, a linked parent reached through `..` and a missing name in an earlier search directory. |
| Read the search path inside the check instead of taking it as an operand | One operand fewer. A client started by another process has another search path, and the check would report on the wrong one without saying so. |
| Write a second walk inside the adoption block | Leaves the reader source untouched. Two path walks would have to agree on links, `..` and limits, which the house rules forbid for a security invariant. |

**Protected directories.** Compute one set for staging and placement: both homes with their managed and `public` directories, the user unit directory, the directories of listed private files and every entry below the homes and the unit directory. Refuse by identity.

| Alternative | Tradeoff |
| --- | --- |
| Name only `state`, `mandates`, `hooks` and `templates` | The ruling's minimum and the smallest change. A mount of a subdirectory of `mandates`, or a hard link to the ledger inside the shared directory, would still pass. |
| Walk the homes but name no directory | Shorter. A managed directory that is a link, as a legacy default home may have, would not be followed to its target. |
| Walk the key directories as well | Catches a mount of any part of a key directory. A key listed directly in `$HOME` would walk the whole home directory and refuse on any unreadable entry, so these directories are compared by identity only and the rest is not checked. |
| Refuse every file with a second link inside the shared directory | No walk of the homes is needed for links. It refuses ordinary projects, such as a local Git clone, and catches no mount. |
| Read which part of a filesystem each mount shows from the fourth mount table field | The ruling allows it in addition. It would reach a mount of an unlisted part of a key directory, on Linux only, and needs path mapping inside each filesystem, which differs for subvolumes. Identity comparison is required in any case, so this is not adopted and the case is not checked. |
| Give placement the list through a Bash array it reads by name | One operand fewer. A forgotten or misspelled array would silently narrow the check. The list is an operand after a second `--`, and an empty one refuses. |

**Mounts.** On Linux keep the kernel's mount table.

| Alternative | Tradeoff |
| --- | --- |
| Identity comparison only | Portable. It misses a mount inside the shared directory of a directory that matches nothing. |
| Mount table only | Misses a private file or home that is the shared directory's own entry under another name, and does nothing outside Linux. |
| Refuse staging on systems without a mount table | Closes the gap outright and removes a supported platform. The requirement asks for refusal where mounts can be detected and a plain statement where they cannot. |
| Leave mounts below a writable root to the operator's list alone | The guide already asks for every mount. The table is at hand for staging, so placement compares those points too, at the cost of one more row of trials. It refuses a point it cannot inspect. The [mount device rule](#mount-device-rule-decision) now judges them by filesystem as well. |

**Other directories the guide protects.** Design read the guide, the plugin READMEs and the adoption block for further ones.

| Directory or file | Treatment |
| --- | --- |
| `public` below a home (Section 6.3) and `~/.config/systemd/user` (Section 3) | Protected areas |
| The private key directory of Option A, SSH, PIV and OpenPGP handle directories and the agent file's directory | Holders of listed files |
| The ledger, socket, reader record, publication evidence, policy maps, biometric descriptor and profile | Inside a home, found by the walk |
| A private client configuration with a credential (Section 5) | The guide protects the file, not a directory. Not checked unless the operator lists the file |
| Temporary working copies for client, unit and settings edits | No fixed location. Their complete text is shown before publication. Not checked |
| Trusted executables | Placement already compares each walked program. Staging adds the confirmed executable |
| Installed skill directories and the trusted checkout | The guide asks no protection for them and they are not private. The agent often works in the checkout |

**Codex comparison.** Name exactly what is compared. `tomllib` would compare the whole file and would raise the Python floor from 3.10 to 3.11 for every adoption. A hand-written TOML reader would be a second parser for a format the project does not own. The operator already reviews the complete text before publication.

**Proof layout.** The hook suite starts each test module in turn and each module keeps its own pool. One runner module that loads all others would keep a single entry point and would again tie every trial's names into one namespace and one process. Running the modules in parallel would be faster and would add a scheduling change to a move that must not change results.

**Hook settings order.** Run the existing `handfest_prepare_hook` on the edited private copy before publishing it, and again on the published file before the start. It already holds every settings refusal, so nothing is added but the order.

| Alternative | Tradeoff |
| --- | --- |
| Refuse `PATH` only at the start | One call fewer. The live settings file then already holds the setting that was refused, which contradicts a refusal before every edit. |
| Give placement the settings file as an operand | One refusal identifier for both. Placement would become a second settings parser beside the `hook` step. |

**Split proof.** Compare the syntax tree text of every function, class, table and top-level statement. The earlier design listed names, assertions and four result calls only. The analysis of `809940f` removed one helper call at a time in 63 runs and that list never changed. The full comparison prints more, and each difference needs a reason, which is the price of seeing a lost control. Design ran it on copies of the two modules and the hook suite: equal copies gave no difference, and removing one `refuses` call, one `staging` call and one case row each gave a new difference.

**CLI ceiling.** Move the secret file writer. It is one subject with one caller and no test reference. Moving the ledger error classification would free more lines and would change what `main_tests.rs` imports.

**Product brief.** Leave it out of the delivery paths. Its claims are pinned to an evidence revision where HF-904 is not delivered. Including it would mean renewing that pin from unverified work inside the story being verified.

### Observations behind these decisions

The observations on the merged tree are recorded with each [integration recheck](plan.md#integration-rechecks). For this design:

- `git diff b42b2d8 186f17c` outside `specs/` shows one approver test and the four HF-106 files, so no plugin, guide or product source changed. The review packet names none of the twenty-seven manifest paths, the tree holds no committed symbolic link and the pinned procedure digest equals the guide's block. There is no Rust toolchain here, and design built nothing.
- A scratch prototype of the two identity sets, not product code, refused supplied identities of each managed and `public` directory, both homes, the unit directory, a key directory and a deeper `mandates` directory in the shared directory, above it, inside it and as a writable root. It also refused a hard link to a ledger, a linked `hooks` target and a shared directory holding the program. It accepted an ordinary directory and root. The prototype and its output are untracked under `.brokkr/state/hf904/design-8759012e/`.
- This sandbox has a real bind mount of `/usr/bin` at `/bin` with one identity for both. With `/usr` taken as the home, the home overlap rule alone accepted `/bin`, and the protected directory rule with `/usr/bin` protected refused it. No Handfest home was mounted.
- `unshare --map-root-user --mount` fails here, so design made no mount of its own. Design ran no new reproduction of the placement or revocation findings and no trial of a product block.

## Mount device rule decision

This corrects the [finding of the plan check at `678c726`](spec.md#findings-of-the-plan-check-at-678c726). Placement compared mount points with a list of identities, and three checks in a row found a mount that no listed identity matched. The device of a filesystem needs no list of places. Refuse, on Linux, every mount at or below a writable root, and every mount above one that no compared path passes through, when it is of a filesystem that holds anything compared, told by the mount table's third field and by the mount point's device number. [Rule](contracts/README.md#mount-device-rule)

The important tradeoff is refusing harmless mounts to close the class. A project bind-mounted from the disk that holds the home shows nothing protected and is refused. On the other side the rule reads two fields, takes no new input and does not depend on knowing which directory a mount shows.

| Alternative | Tradeoff |
| --- | --- |
| Add program holders, program files and link holders to the identity comparisons of mount points | The smallest change. It closes the reported route only. A mount of a subdirectory, a subvolume top or anything listed later needs another identity. The operator ruled for the class. |
| Compare only the mount point's device number | The ruled wording. Btrfs reports a number for each subvolume, so a second mount of its top would pass. |
| Compare only the table's third field | It covers the number on ordinary filesystems, but drops the comparison the ruling names. The mount point is inspected anyway, so keeping both costs one test and one trial. |
| Judge only mounts below a root, and leave a root that is or lies in a second mount unchecked | The ruled minimum, and fewer refusals. It leaves a writable root that can change the home through a mount no identity matches, which is the class being closed. |
| Refuse every guarded mount above a root, without the exemption for compared paths | Shorter to state. The mount of `/` is above every root, so every root would refuse. |
| Refuse every mount below a root, whatever its device | Simplest. It refuses a separate data or cache disk mounted in a project, which gives no access to anything protected. |
| Map each protected thing and root to its place inside the filesystem by the table's fourth field | More precise, and it would see a root holding the source of a mount. It accepts mounts that the ruled rule refuses, so it could only be added to it, and it needs the mount that is on top at each path. Not adopted. The source case stays listed. |
| Read each compared item's mount ID from `/proc/self/fdinfo` | Exact under overmounts. It needs an `O_PATH` open of every compared item, the reserved record included, and more code. Taking every mount on the way is a superset by construction and can only add refusals. |
| Apply the rule to the staging shared directory too | Staging walks the whole shared directory and refuses every mount inside it, and placement judges the directory as a writable root. The one staging cell it would add, a shared directory that is itself a view of part of a key directory, is not checked and is example E3. The finding is placement's. |

No comparison of mount points with program or link holders is added beside the rule. An equal identity is an equal device number, so such a comparison could not refuse anything the rule accepts.

**The closed table.** It lives in the contract, once. The trials hold its refusing cells as cases, so a cell without a trial is visible. Writing it out found one more fact and no new guard: staging already refuses a shared directory in which a link of a route is visible, because its walk refuses every link it meets. A view of its holder or of a directory above it that does not show the link is [not refused by that walk](#decisions-on-the-findings-at-30e66aa).

Design observed the rule with a scratch prototype, not product code, in `.brokkr/state/hf904/design-fbe75216/`, against this sandbox's real mount table of 43 lines and supplied lines appended to it. It accepted an ordinary root, refused the reported `work/bin` case by each comparison alone, refused a listed point that does not exist, refused the real second mount of `/usr/bin` at `/bin` and the real mount point `/tmp` as roots, and refused a root inside the worktree mount only while no compared path passed through that mount. `/bin` and `/tmp` being mounts here is why trials of other rules substitute the table. No mount was made and no published block was run.

## Decisions on the findings at `30c1722`

These serve the five [findings of the plan check at `30c1722`](spec.md#findings-of-the-plan-check-at-30c1722) and the operator's ruling on the form of the claims. Three of the five are ruled stated limits and take no design choice beyond their wording. [Interfaces](contracts/README.md#closed-table) · [Proof](quickstart.md#closed-table-trials)

**Filesystem below a holder.** Add the third field of every table line below a holder to the guarded filesystems of the one mount device rule. The holders are those the finding and the table name: of a listed private file, of a link on a route and of a program file, except `/`.

| Alternative | Tradeoff |
| --- | --- |
| Name the case as not checked | No new refusal. The operator ruled that it be refused. |
| Count every directory that holds a route component as a holder | Wider. `/` holds the first component of every route and `/home` often the second, so nearly every filesystem would be guarded and no accepted control could exist. |
| Walk the holder directories and compare what they contain | Also sees a second hard link and a deeper bind mount. A holder can be `$HOME`, so the walk is unbounded and refuses on any unreadable entry. It is a further mechanism, which the ruling excludes. |
| Add the identities of mount points below holders to Inside | Also refuses the source of a bind mount below a key directory. It changes what the identity checks protect and is a further mechanism. The source stays example E6. |

**Absent area.** Add the existing directories above the name of an absent area to Above. Adding them to Inside instead would refuse everything below `$HOME` or `$HOME/.config`. Comparing only the nearest existing directory would let the one above it replace that directory. Following the name as far as it exists is what the mount rule already does for its compared paths.

**Form of the claims.** The important tradeoff is precision against length and proof cost. A cell now names forms, so a reader can see that a part or a view is left out, where the earlier cell of guard letters read as covering it. It also gives the trials their keys.

| Alternative | Tradeoff |
| --- | --- |
| Keep guard letters in the cells and footnote the exceptions | Shorter. A footnote is where the last three findings hid: the cell still claimed the whole case. |
| Split the rows until every cell is all or nothing | Simple cells. The operator fixed the rows and columns. |
| Claim less in the guide, only the directory itself | Far fewer trials. It would drop refusals that exist and that the requirements ask the guide to state. |
| Keep the unseen list and match it with unrefused cells | It reads as complete, which the operator ruled out. Examples keep every known limit without that claim. |

**Proof layout.** Trials per form are data rows over a builder for each form. The SC-011 matrix moves to the adoption module, so the placement module keeps one subject and its ceiling, and no manifest path is added. If the builders and cases still do not fit, the change returns to planning.

**Observation.** A scratch prototype, not product code, in `.brokkr/state/hf904/design-15247fa8/` ran both refusals on supplied tables and disposable directories. A filesystem below each of the three kinds of holder refused a second mount below a root and as the root, and each was accepted with the holder source removed. A link held by `/` left an unrelated mount accepted. With the unit directory absent, the existing directories above its name were refused with the addition and accepted without it, and a sibling stayed accepted. No mount was made and no published block was run.

## Decisions on the findings at `30e66aa`

These serve the four [findings of the plan check at `30e66aa`](spec.md#findings-of-the-plan-check-at-30e66aa). No refusal is added or removed. [Interfaces](contracts/README.md#closed-table) · [Proof](quickstart.md#closed-table-trials)

**Link holder views.** The operator ruled that the claim narrows. L claims a shared directory or walked entry in which the link is visible, its cases use a real link, and the view without the link is example E13 with an accepted case.

The important tradeoff is a smaller claim against a further mechanism. A second mount that shows a directory above a disk without the disk passes staging, although the home is reached through a link there. Nothing below it can be changed through that view, but the check does not say so and does not refuse.

| Alternative | Tradeoff |
| --- | --- |
| Put link holders and the directories above them in Above for staging | Refuses the view. It also refuses every directory above the home's link as a shared directory, adds a second walk of the home and programs to staging and is a mechanism the ruling excludes. |
| Claim the view and read the mount table for it | Linux only, needs the fourth field of the table and is the more precise rule that the mount decision did not adopt. |

**Views above a writable root.** The table says what the mount rule already refuses. Exempting link and program holders from the rule to keep the old cells would remove refusals that the guide states.

**One guard per removal.** A case gives an ordinary directory or entry the identity of what it stands for, so the walk, the path comparison and the other identity guards stay silent. Where that cannot isolate, the pair is recorded and run three times.

| Alternative | Tradeoff |
| --- | --- |
| Remove every guard that refuses a physical placement | Short. A case then counts for guards whose removal alone changes nothing, which is the finding. |
| Keep one identifier for K and W and tell them apart by a line of output | Adds output and a new format for the same purpose that an identifier serves. |
| A distinct identifier for every guard of placement as well | Clearer removals. `adoption.placement.exposed` is the released refusal of FR-013 and the guide documents it, so B, A, R and G keep it and are proven as pairs. |

K keeps `adoption.staging.private` and the walked entry comparison prints `adoption.staging.entry`. Neither is released, since no protected directory refusal is coded yet.

**Ancestor comparison.** Placement compared each holder and every directory above it with the writable roots. The walk starts at `/` and descends one component at a time, so each of those directories is already a holder of an earlier step. The rule compares the holder alone. Keeping the comparison would leave a guard that no trial can fail, which the [house rules](../../docs/house-rules.md) do not allow.

**Sentences without a cell.** Each gets a named trial. Dropping the sentences would hide real refusals from the operator. Adding table rows for devices, names and tables would change the rows that the operator fixed.

**Observation.** The model in `.brokkr/state/hf904/design-0691a16b/`, not product code, holds the designed rules with supplied identities, device numbers and tables on disposable directories, and makes no mount. `cases.py` reads both tables from the contract and evaluated 3170 placements in the 76 cells that have any, with no difference, and verified the recorded pairs. `trials.py`, `mounts.py` and `sentences.py` run the listed removals of the protected directory, mount device, placement matrix and sentence trials, with no difference. Run against the table of the starting revision, `cases.py` reports the link holder views of L and the missing D cells that the plan check found. The model encodes the design and not an implementation, so a fault shared by its rules and the table would not show.

## Decisions on the findings at `d2cc1ed`

These serve the two [findings of the plan check at `d2cc1ed`](plan.md#findings-of-the-plan-check-at-d2cc1ed). [Interfaces](contracts/README.md#closed-table) · [Proof](quickstart.md#closed-table-trials)

**Mounted parts of a holder.** Name D in the four cells for `p` and keep `not checked` for a part that no judged mount is or holds. The cost is eight more data cases in the placement module and a longer cell. The check is unchanged.

| Alternative | Tradeoff |
| --- | --- |
| Keep the cells and state the refusal in one sentence under the table, as for `/` | Shorter. The cells would still mark as not checked a form that D refuses, which FR-020 forbids. |
| Exempt the parts of a holder from D to keep the old cells | Removes a refusal that the guide states and reopens the filesystem-below-a-holder finding. |

**Names that cannot be displayed.** Narrow the sentence to the two operands that the published check tests. Testing every entry name would be a new refusal that no finding or requirement asks for.

## Decisions on the findings at `29b5b0a`

These serve the [findings of the plan check at `29b5b0a`](plan.md#findings-of-the-plan-check-at-29b5b0a). [Interfaces](contracts/README.md#closed-table) · [Proof](quickstart.md#closed-table-trials)

**A mounted root directly below a holder.** Name D for `t` in the two cells and define the unchecked words by the rule once. The cost is a longer definition and a further data case per holder in the placement module. The check is unchanged.

| Alternative | Tradeoff and decision |
| --- | --- |
| Keep `t` unchecked and judge no mount at a root directly below a holder | Keeps the shorter cell by refusing less. A disk mounted there could hold a part of a program's directory, so this opens a path that the rule now closes. Rejected. |
| Drop the two qualified clauses and let D's rule speak alone | Shortest table. The closed table would then say nothing of a root without a mount, which FR-020 forbids. |

**A hard link into a home.** A named trial beside the two that exist. Adding a hard link form to the closed table would add a form to every row for a case that only the walked entry comparison of S3 meets.

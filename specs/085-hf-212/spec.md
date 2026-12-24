# HF-212 · Replay recorded decisions with verifiable evidence

## Scope

An operator can have each decision's inputs recorded, and an auditor can later repeat the recorded decisions offline and learn, for each one, whether it was reproduced exactly or why it was not. [HF-212 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-212.md) · [Public story](../../backlog/stories/HF-212.md)

In scope: one versioned record of the inputs of a decision; opt-in capture by the shipped programs that record decisions; where records are kept and what happens when one cannot be written; an offline replay command that checks records against the audited ledger; the same replay for a profiled decision through the library; the result of every shortfall; the redaction, confidentiality and retention boundaries; and the documents that state what replay does not show.

The planning base is `30965c255a88e464cb2a617bd68793737eaaa050`. HF-108, HF-110 and HF-202, the prerequisites named or relied on, are on it: shipped writers record [version 2 receipts](../../docs/reference/decision-receipts.md) with exact charges and one evidence digest, `handfest audit` reconciles the counters with them, stored revocations are authenticated, and a [profiled decision replays from recorded inputs in a test](../075-hf-202/contracts/README.md). Nothing keeps the inputs of a decision today.

Non-goals:

* A second gate. Replay calls the existing pure evaluators.
* Any ledger schema change, new receipt field, new receipt version, change to a ruling, a charge or an existing byte. If design finds that one is needed, it stops and reports it.
* The embedded server contract and a ledger write path for profiled grants (HF-203), the choice among several chains (HF-205), time windows (HF-206) and operation receipts (HF-207). The record can grow for them through its version.
* A hosted service, network access, a new dependency, encryption of records, automatic retention or deletion, and a command that redacts records.
* Showing that a history is the only or the true one. That needs evidence kept outside the ledger and the records.

## Assumptions

* The operator controls the records directory as they control the ledger. One records directory belongs to one ledger.
* The programs that record decisions verify signatures with the default anchor registry and have no option to change it. It derives the trust evidence of a grant from the signed envelope alone.
* Times are whole UTC seconds. All tests use synthetic data, disposable keys and fixed clocks.

## User scenarios

### US1 Record what a decision read (P1)

Given a two-hop grant with a call limit and a sum limit and an operator who names a records directory, when the holder is permitted once and then denied, then the ledger holds the same receipts and charges as without capture, and the directory holds one private record for each of the two decisions.

Given no records directory is named, when the same requests are decided, then no record is written and nothing else differs from today.

Given the records directory stops accepting files, when a request that the grants allow is decided, then the action does not run and the caller receives an error that says the decision is recorded and charged but not captured; a request that the grants refuse is still refused.

### US2 Reproduce recorded decisions offline (P1)

Given a ledger and its records, when an auditor replays a recorded permit and a recorded denial on a machine with no network, then each is reported as reproduced: the receipt rebuilt from the record is byte for byte the one in the ledger, its position and predecessor agree, and the prior usage in the record equals the running totals that the ledger's earlier receipts give.

Given a record of a refusal by a trust policy and the auditor who states that policy, when it is replayed, then the denial, the policy identity, the tenant and the cause are reproduced.

Given a host's record of a profiled permit and the receipt the host kept, when the library replays it, then the receipt bytes and the evidence digest are identical, and the result says that no ledger was checked.

### US3 Tell every shortfall apart (P1)

Given a ledger with a decision made before capture was on, when the ledger is replayed, then that decision is reported as incomplete and not as a mismatch, and the run does not succeed.

Given a record in which one consulted fact was changed, when it is replayed, then it is reported as a mismatch.

Given a record from which a fact value was removed, when it is replayed, then it is reported as lacking sufficient commitments, never as reproduced.

### US4 Keep records confidential and know the limits (P2)

Given facts and a blinding value that hold synthetic canary values, when decisions are captured and replayed with every kind of failure, then the canaries appear in the records and in no replay report and no error or log that capture or replay adds; the output of each decision is what it is without capture.

Given an operator who reads the replay reference, when they ask what a successful replay proves, then they find what it does not prove, who could rewrite a ledger together with its records, and that only a checkpoint kept elsewhere can show that.

## Failure cases

Each entry of a replay has exactly one result, and a record without an entry is one too. Where several conditions hold, the first one in this order decides it: the entry can never be replayed (incomplete without a record, a mismatch where a record names it); no record; unreadable record; unsupported version; redacted input; a comparison that fails; unproven carried total.

| Condition | Result |
| --- | --- |
| Version 1 receipt, or a pre-gate denial, with no record | incomplete |
| A record that names a version 1 receipt or a pre-gate denial, which capture never writes | mismatch |
| Version 2 evaluated decision with no record | incomplete |
| Record that is not a regular file, is over a bound, or is not the one canonical encoding, with unknown, missing or repeated members included | unreadable |
| Record of a version this program does not know | unsupported version |
| Record with any input replaced by the redaction marker | insufficient commitments |
| Record whose receipt hash differs from its file name, or whose inputs rebuild a different receipt, reason, predecessor or prior usage | mismatch |
| A grant or revocation in the record fails signature verification | mismatch |
| Record made under a trust choice the auditor did not accept | mismatch |
| Record with no entry in the ledger: the named one, or any when the whole ledger is replayed | mismatch |
| The ledger fails its audit; a stored revocation that does not authenticate and a database without a valid ledger schema included, a ledger from before revocation history excepted | mismatch |
| The ledger or the records directory cannot be read; a ledger that is missing, busy, not a database file or waiting for recovery after a crashed writer included | unreadable |
| A ledger from before revocation history, a layout that audit does not read | unreadable |
| A decision that read a sum total, present or absent, of a mandate with a version 1 permit, everything else agreeing | incomplete |
| Nothing was replayed | incomplete |

A crash or a write failure between the ledger commit and the record leaves a recorded decision without a record, which replay reports as incomplete. It never leaves a record of a decision that was not committed.

## Functional requirements

- **FR-001** (US1) There must be one versioned record format with one canonical byte encoding and stated bounds on size and counts, which admit a trust policy of the largest accepted size. A version 1 record must hold the receipt hash it belongs to and everything its evaluation read: the signed envelopes of the chain in order; the four request members; the decision time; the previous receipt hash; the signed revocations that can apply to the chain, in the order in which the evaluation took them; the prior usage of each chain mandate; the trust choice, which is unpinned or the exact policy bytes and the tenant (a profiled decision takes no policy); and either the facts, or, for a profiled decision, the definition bytes, every supplied item and the blinding value. The signed envelopes are the trust evidence: the verifier derives it from them again. Facts and supplied items must keep their presence, type, exact value and order, and prior usage must keep an absent row or sum apart from an explicit zero.
- **FR-002** (US1) Reading a record must refuse unknown members, repeated members, missing members, trailing bytes and every other encoding of the same content, and must never read past the stated size.
- **FR-003** (US1) Capture must be off unless the operator names a records directory with `--capture <DIR>` on `handfest check`, `handfest-exec`, `handfest-mcp` or `handfest-http`, or a library host installs it. With capture off, behaviour must be unchanged. With capture on, verdicts, reasons, receipts, charges, ledger rows and their order must be what they would be without it.
- **FR-004** (US1) Every evaluated decision that a ledger call returns with capture on must be captured, trust policy refusals and profile refusals of the ordinary evaluator included, with and without a checkpoint witness. The record must hold what the deciding transaction itself read, never a later reading, and the chain that was in force for that decision, also after a reload. Pre-gate denials are not captured.
- **FR-005** (US1) The deciding process must write one file for each decision, named by its receipt hash, after the ledger commit and durably before the decision takes effect: before a permit is printed or an action is dispatched. An existing file must never be overwritten; finding the identical bytes there counts as written.
- **FR-006** (US1) A records directory that does not meet FR-016 must refuse the start before a ledger is opened or created. If a record cannot be written or would exceed a bound, a permit must not take effect: the caller receives an error with a stable code and the receipt hash, and the ledger keeps the permit and its charges. A denial must be delivered unchanged and the failure reported. After it has answered a permit that it withheld because the write failed, `handfest-mcp` or `handfest-http` must exit with a failure; a failed record of a denial and a record over a bound do not stop it. No option turns this off.
- **FR-007** (US1) A library host must be able to produce a record of a profiled decision from exactly what it gave to and received from the evaluation, its signed envelopes and definition bytes. No shipped command captures or enforces a profiled grant.
- **FR-008** (US2) `handfest replay` must take a ledger, a records directory and the trust choices the auditor accepts, and optionally one receipt hash. It must first audit the ledger in one consistent snapshot, as `handfest audit` does with stored revocations authenticated, then replay every entry in ledger order, or the named one. It must change no file, use no network and no clock, call the existing evaluators, and verify signatures with the default registry, never with a verifier or setting taken from a record. A decision captured while the replay runs must not be reported as a record without an entry; one that is committed and not yet written may be reported as incomplete. `--accept-trust-policy <PATH>` and `--tenant <ID>` are repeatable, each multi-tenant policy is accepted under each named tenant, and at least one `--accept-trust-policy` or `--accept-unpinned` is required.
- **FR-009** (US2) An entry is reproduced only if all of these hold: the record's signatures verify; the receipt built from the record is byte for byte the ledger's frame; the reason equals the stored one; the previous receipt hash is that of the predecessor; the prior usage equals, presence included, the totals that the carried amounts and earlier receipts give; and the record's trust choice is one the auditor accepted. A profiled record counts as unpinned.
- **FR-010** (US2) A replay must verify the order of the receipts, each entry's charges and the running call and sum totals against the ledger, and state in its report whether each of the three was verified. Totals carried from a version 1 ledger that the receipts cannot reconstruct must be reported as such, and the report must say that no checkpoint was checked. With one named receipt, what the report says of totals and of carried sums must cover only the mandates of that entry's chain.
- **FR-011** (US2) The library must replay one record against a receipt the caller holds, with the verifier and the accepted trust choices that the caller states, and return the results of the command that need no ledger. Its success must be distinguishable by type from a ledger replay: it checks no order, total or ledger entry.
- **FR-012** (US3) Results must be a closed set with its own code and exit status: `reproduced` 0, `mismatch` 10, `incomplete` 11, `insufficient_commitments` 12, `unsupported_version` 13, `unreadable` 14. A run that cannot start because its own arguments or trust files are unusable exits 1, and a usage error 2. The run's result is the most severe of its entries, in the order mismatch, unreadable, unsupported version, insufficient commitments, incomplete, reproduced. The JSON report must give the run's result, and for each entry its position where it has one, receipt hash, result, a stable cause code and, when reproduced, the trust choice it was rebuilt under (the policy identity or unpinned). Only a run in which every replayed entry is reproduced may exit 0 or call itself reproduced.
- **FR-013** (US3) Replay must report, for history: version 1 receipts, evaluated decisions without a record, pre-gate denials and decisions that rest on unreconstructed carried sums as incomplete, each with its own cause; trust policy refusals (code 29) and ordinary profile refusals (code 30) as replayable from their records; codes 31 to 47 as replayable only from a profiled record. A ledger from before revocation history must be reported as unreadable as a whole and never as a mismatch.
- **FR-014** (US3) A record may replace the value of a fact or observation, the blinding value, a signed envelope, the policy bytes or the definition bytes by one explicit redaction marker. Any marker makes the result insufficient commitments, whatever else the record shows. Version 1 has no per-value commitment: what remains committed is what the ledger entry holds.
- **FR-015** (US3) A record is bound to exactly one ledger entry by its receipt hash, which covers the predecessor. A record whose name and content disagree, and a record without an entry that is named or met on a whole-ledger replay, must be reported as a mismatch. Only a file with a record's name is a record; other files in the directory are counted in the report and change no result.
- **FR-016** (US4) On a platform with owner and mode permissions, the records directory must exist, be a directory and not a link, and give no access to group or others; record files must be readable and writable by their owner only from their creation. Where this cannot be established, capture must be refused. A record must hold only the inputs of FR-001: no private key, credential, environment value or unmapped argument. No replay report and no error or log line that this story adds may show a fact, observation, blinding value, mandate text, policy content or stored reason. The output of a decision is unchanged, a denial reason that quotes a value included. Handfest must never delete or rotate a record.
- **FR-017** (US4) A replay reference, the CLI reference, the receipt reference, the security model and the status page must be true at the delivered revision and state: the format and its versioning; which programs capture and that the Claude Code hook does not; the failure rule, the charges it can spend and what a crash leaves; what binds a record to an entry and what it does not bind; what an editor of the record, the ledger or both can achieve and what only an independent checkpoint shows; redaction and guessing; permissions, growth, retention and deletion as the operator's duties. The [architecture overview](../../ARCHITECTURE.md), the [architecture summary](../architecture.md), the [packaging page](../../packaging/README.md) and the [plugins page](../../plugins/README.md) must also be true at the delivered revision: every list of `handfest` commands in them, and in the CLI reference and status page, includes `replay`; both architecture pages replace the sentence that calls the binding of inputs a proposal with what is delivered and that nothing is kept unless capture is on, linking to the replay reference; the crate table of the overview covers what this story adds; and their line links into files this story edits still point at the linked lines. [Stale documents](#stale-documents) are listed and left unchanged, and the [recheck list](#integration-rechecks) is carried into the delivery record.

## Success criteria

- **SC-001** (US1) The same request sequence, with permits, denials and a trust refusal, run with capture off and on gives byte-identical output, receipts, ledger rows and counters. With capture off no file is created anywhere. Existing tests of every command and library pass unchanged.
- **SC-002** (US1) Through each of the four programs, one permit and one denial leave exactly their records, and each replays as reproduced. The same holds for `check` with a witness in the all-feature build, for a chain that was reloaded between two `handfest-mcp` calls, and for stored and supplied revocations together.
- **SC-003** (US1) A frozen record fixes the encoding. Each of an unknown, repeated, missing or reordered member, added white space, another spelling of a number or string, a trailing byte and a size or count one above its bound is refused as unreadable; the size and counts at their bounds are read. Two decisions that differ only in an absent row against an explicit zero give different records, and each record reproduces only its own receipt.
- **SC-004** (US1) With record writing made to fail after the commit, through each program a permit runs nothing and reaches no upstream, returns the stable code, and leaves the permit, its charges and no record; `handfest-mcp` and `handfest-http` then exit with a failure; a denial is answered as without capture and stops neither. Each refused kind of records directory stops the start and leaves no ledger file. A record interrupted before it is complete is never taken for a record. Two writers ordered by a barrier leave two whole records.
- **SC-005** (US2) Through the command, a history of permits and denials on a two-hop grant with exact decimal sums, a revocation denial, a trust refusal and a code 30 denial replays as reproduced and exits 0, with order, charges and totals reported as verified. A named single receipt replays in a ledger that also holds entries that cannot be.
- **SC-006** (US2) One change at a time to each consulted input of a reproduced record and to its file name gives a mismatch. So does a change of its trust choice to one the auditor did not accept and, for a policy refusal, to any other choice; a permit moved between two accepted choices that both admit it stays reproduced and reports the choice the record states. So do a ledger with an altered counter, a rewritten reason or frame with its hashes recomputed, a removed last entry whose record remains, and a stored revocation that does not authenticate. A named receipt with a record and no entry is a mismatch too. Removing the comparison that catches a case makes its test fail. A decision captured between the replay's reading of the directory and of the ledger, held there by a barrier, is not a mismatch.
- **SC-007** (US2) A profiled permit and a profiled denial from the embedding call replay through the library against the retained receipts; a changed item, definition or blinding value does not. No clock or source is read.
- **SC-008** (US3) Each result has a test that fixes its code, cause and exit status, and each adjacent pair of the precedence in [Failure cases](#failure-cases) that can hold together is tested, as is each adjacent pair of the run's severity order. No output of a run that is not reproduced carries the run result `reproduced` or exits 0.
- **SC-009** (US3) A ledger from before revocation history, a version 1 ledger, a transitioned ledger with a carried sum, an entry from before capture, a pre-gate denial, a code 29, a code 30 and a code from 31 to 47 without a record each give the stated result and cause. An empty ledger is incomplete.
- **SC-010** (US3) Each removable input replaced by the marker gives `insufficient_commitments` and exit 12, and restoring the original bytes reproduces again.
- **SC-011** (US4) Canaries in every value position, in the blinding value and in a signing key file and a credential given to the programs appear in no replay report and in no error or log line that this story adds, raw or hex encoded, and the key and credential canaries in no record. Record files have owner-only permission under a permissive process mask.
- **SC-012** (US4) A reproducible document check fails when any statement required by FR-017, `replay` in each command list and the replay sentence of each architecture page included, is removed from its document on a disposable copy, and no tracked file added or changed here describes how an open prompt defect works.
- **SC-013** (US4) Format, lint and tests pass for default and all features. Line and branch coverage counts only code this story adds or changes, with a written reason for anything unreached. Each criterion above has a deterministic test that fails when its guard is removed on a disposable copy that uses its own `CARGO_TARGET_DIR` outside this checkout's target directory and is deleted afterwards. Concurrent tests are ordered by barriers or observed state. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. A failure of a test outside the story is recorded with its output and owner. Production and test files stay within the house-rule limits and every medium or higher finding is resolved.

## Integration rechecks

HF-904 and HF-907 were read at `refs/operator` (`cc90a34`, `09dfeb0`) and are not merged. HF-203 and HF-205 are being built from the same base and cannot be read. No code of another story is copied. This story adds modules and entry points beside the existing ones. Each row is checked on the tree that holds both changes, whichever merges first.

| Story | Recheck |
| --- | --- |
| HF-203 | A ledger write path for profiled grants must hand capture the profiled inputs it read and write a profiled record under FR-005 and FR-006. Codes 31 to 47 then appear in ledgers and must replay against them. Overlaps: the ledger record path (`write.rs`, `lib.rs`), core `gate.rs` and `gate/evaluation.rs`, pep `engine.rs`, the security model, status page, CLI reference, receipt reference and both architecture pages. The embedding example states the capture rule. |
| HF-205 | A version 1 record holds one chain. A choice among several chains depends on every candidate and its usage, so it needs a new record version, and until then capture must refuse a decision with more than one candidate: replaying the chosen chain alone must not count as reproducing the choice. Recheck core `gate.rs` and `gate/evaluation.rs`, pep `engine.rs`, the record path with ledger `lib.rs`, the security model, status page, CLI reference, receipt reference and both architecture pages. |
| HF-907 | No code overlap. Keep both sets of statements in the security model, status page, CLI reference and `ARCHITECTURE.md`, where it changes the prompt modes and this story the command list, crate table and replay sentence. |
| HF-904 | Both change CLI `main.rs` and the CLI reference, its opening sentences on exit codes and list of commands included. Both also add a command to the lists in `ARCHITECTURE.md`, `packaging/README.md` and `plugins/README.md`: each merged list names both `preview-revocation` and `replay`. HF-904 moves the owner-only file writer to `secret_file.rs`; on the merged tree, check whether record writing should share it without weakening either. No installed guidance claims capture or replay that it does not set up. |
| HF-911 | Not started. This story changes no prompt code. Keep its statements in the security model, status page, CLI reference and `ARCHITECTURE.md` as they are. |
| HF-103 | It owns the load-sensitive `hf903_http_tests` of `handfest-http`. The HTTP tests added here must not depend on time or order, and a failure of the older ones is recorded under HF-103. |

HF-206 and HF-207 are later: windowed quotas and operation identity change what a decision reads. HF-206 was joined before the first release, so its usage is an optional member of version 1. HF-207 needs a new record version. Both need a recheck of the running totals.

## Stale documents

These are refreshed once before the release rehearsal and are not edited by this story.

* [Product brief](../../docs/product-brief.md): the limit in the HF-109 roadmap row; the HF-212 roadmap row; the sentence on which stories HF-212 needs and the evidence decision row that leaves replay to HF-212; the `handfest-core` and `handfest-cli` member rows' "inputs" and "offline replay" gaps; the "Repeating a decision offline" gap row; the HF-410 sentence that waits for HF-212; and every line link into a source file that this story moves.
* [P-256 review packet](../../docs/reference/p256-review-packet.md): the digest row and expected result for each listed file that this story edits, such as core `lib.rs`. Its check fails for them until it is reissued. Its scope statements stay true.

Dated delivery and research records describe their own revisions, their line links included. They are not on this list and are not updated.

## Clarifications

Answers to the commission's eight design questions. Where more than one answer is defensible and users would see the difference, the safer one is chosen and the other recorded.

### 1. What is the record of inputs?

One canonical JSON document for each decision, version 1, as in FR-001 and FR-002. Design fixes the member names and bounds in the contract. JSON lets an operator read what is held about them; one canonical encoding leaves no second spelling to smuggle content through. The alternative, a binary frame like the receipt's, is compact and opaque.

It records the [signed revocations](../../crates/handfest-core/src/revocation.rs) that target a mandate ID or key of the chain. The evaluator asks about no other target, so others cannot change the ruling or the digest, and copying them into every record would disclose unrelated revocations and grow without bound. Order matters: of two proofs of one revocation with the same cutoff the first stays, and the digest covers its proof window.

Prior usage is recorded although the ledger's history gives it too, because replay must compare the two and a profiled host has no ledger. A missing row and an explicit zero give the same verdict and [different evidence digests](../../docs/reference/decision-receipts.md#3-private-evaluated-evidence-commitment-handfest-receipt-evidence-v10), so both stay as they were read.

A change to the evaluators that makes the same inputs give another receipt or reason must raise the record version, so that old records are reported as unsupported or replayed by their own rules and not as a mismatch.

The trust evidence of the shipped programs comes from the envelopes: the default registry attaches only what a signature itself shows. A library host can attach claims from elsewhere through its own verifier. The record does not hold those, so such a host replays with a verifier that still has them; evidence kept in the record would need a new version.

The record holds no verification setting, such as a WebAuthn relying party or origin. A setting read from the record would let its editor relax the check. The command uses the default registry, as the shipped programs do; a library host replays with the verifier it decided with (FR-008, FR-011).

Today a ledger call takes verified values without their signatures and returns only the verdict and receipt. Capture therefore keeps the signed envelopes and policy bytes beside what each program verified, and needs an added ledger entry point that hands out the prior usage, revocations and previous hash its transaction read. Neither needs a schema change or a new receipt field.

Sources: the commission, question 1; [evidence framing](../../docs/reference/decision-receipts.md#3-private-evaluated-evidence-commitment-handfest-receipt-evidence-v10); [revocation evaluation](../../crates/handfest-core/src/revocation.rs); [anchor registry](../../crates/handfest-anchors/src/lib.rs); [ledger write path](../../crates/handfest-ledger/src/write.rs).

### 2. Where is it stored, who writes it and when?

A separate file for each decision in a directory the operator names, not an append-only file beside the ledger. One file can be deleted for retention without rewriting others, needs no lock shared between processes, cannot be left half appended over earlier records, and is found by its receipt hash. The cost is many small files. The ledger schema is unchanged.

The process that decides writes it, after the commit and before the decision takes effect (FR-005). A crash or failure in between leaves a ledger entry without a record, which replay reports honestly; a record without an entry therefore means that the ledger lost one, or that the directory belongs to another ledger. A write whose ledger result is an error, a checkpoint that could not be published included, leaves no record even if the entry is there.

When the record cannot be written, a permit is withheld and its charges stay (FR-006), as when a [witnessed write cannot publish its checkpoint](../../docs/reference/cli.md#handfest-repair-checkpoint---ledger-path---set-aside-unconfirmed). This is the only behaviour: an operator who asked for evidence gets no action without it, and a full disk stops permits, not refusals.

The cost is that each withheld permit uses quota. `check` and `handfest-exec` decide once for each run, so a caller that retries is charged again. `handfest-mcp` and `handfest-http` exit after the first write failure, as they do after a failed ledger write, which limits the loss to one charge for each start. The alternative, serving on, keeps refusals flowing but can use up a quota without one action running. A record over a bound stops only its own request, so that one large request cannot stop a proxy. Other alternatives: writing before the commit and rolling the decision back, which spends no quota but removes refusals from the audit trail when the disk is full and makes capture change what the ledger holds; or a best-effort option that lets actions run unrecorded.

Sources: the commission, question 2; [ledger write path](../../crates/handfest-ledger/src/write.rs); the exit of [`handfest-mcp`](../../crates/handfest-mcp/src/proxy.rs) and [`handfest-http`](../../crates/handfest-http/src/proxy.rs) on a ledger error.

### 3. What binds a record to a ledger entry, and what can an attacker do?

The receipt hash, which covers the predecessor, chooses the one entry. The record is bound by rebuilding the whole receipt from it and comparing bytes, then the stored reason, the predecessor and the running totals (FR-009). The receipt commits the mandate IDs, request, time, verdict, charges and one digest over everything the evaluation read.

Three things are not committed by the ledger:

* **The trust choice of any decision but a policy refusal.** A [trust policy rules only on what the grants permit](../../crates/handfest-core/src/trust.rs) and can only turn that into a denial. A permit therefore rebuilds with any policy that admits it, or with none, and a denial by the grants themselves rebuilds with any policy that binds, or with none. A policy refusal is bound by the policy identity, tenant and cause in the stored reason. The auditor therefore states which trust choices they accept (`--accept-trust-policy <PATH>`, repeatable, with `--tenant <ID>` for a multi-tenant policy, and `--accept-unpinned`), and at least one is required. A record under another choice is a mismatch. For a permit this shows that an accepted policy admits it, not that the policy was in force; for a denial by the grants it shows nothing about the policy. `--tenant` is repeatable because one ledger can hold decisions of two tenants. A profiled decision takes no policy and so establishes no owner binding: it needs `--accept-unpinned`. The alternative, accepting it without a statement, would hide that. The alternative, believing the record, lets an editor claim any policy. Committing the trust choice of these decisions would need a new receipt field, which this story must not add.
* **Inputs the evaluation never read**, such as a fact no grant mentions or anything after the first failing check. Changing them changes no byte of the receipt. Replay reproduces the decision, not every member of the record.
* **Who supplied a fact or the time.** Nothing signs them.

| Attacker can edit | Can achieve | Cannot achieve |
| --- | --- | --- |
| Records only | Delete them, so entries become incomplete; change unread inputs; swap the trust choice of a permit, or of a denial by the grants, among those the auditor accepts | Make a changed read input reproduce; forge a grant or revocation |
| Ledger only | Remove or rewrite entries and recompute its unkeyed hashes; remove a stored revocation, which replay does not notice | Keep the changed or removed captured entries reproducing against their records |
| Both | Rewrite, drop or invent decisions with any facts and times, using genuine signed grants, so that audit and replay both pass; drop revocations from the history | Forge a signature |

Only a checkpoint or a receipt hash kept where the attacker cannot write shows that last case: `handfest audit --verify-witness --expected-checkpoint`, run on the same copy. A checkpoint covers nothing after the last witnessed permit or revocation. Replay does not check checkpoints and its report says so.

Sources: the commission, question 3; the [trust policy rule](../../crates/handfest-core/src/trust.rs); [what a trust refusal receipt shows](../../docs/reference/decision-receipts.md#what-a-trustpolicy-receipt-shows); [ledger hashes](../../crates/handfest-ledger/src/history.rs).

### 4. Which results are there?

The six of FR-012, each with its own exit status, so that neither a script nor a reader can take a shortfall for success. A broken ledger is a mismatch, because order or amounts do not agree; one that is refused before its content is checked, as a busy or missing one or one that a crashed writer left for recovery, is unreadable, so that a crash is never reported as altered history. A record without an entry is a mismatch because it is evidence of a lost entry. A ledger that holds any pre-gate denial or older decision does not replay as a whole; the auditor replays single receipts. The alternative, leaving such entries out of the run's result, would let a run succeed over a history it did not check. The report is JSON, like that of `audit`; no second text format is added.

Only a file with a record's name is a record. Any other file in the directory, a leftover of an interrupted write included, is counted in the report and changes no result: it can make nothing look reproduced, and the entry it might belong to is still incomplete. The alternative, failing the run, would keep it failing until the file is removed.

A replay beside a running writer looks for each record after it has read the ledger. A decision still being written can show as incomplete, so a final answer needs a ledger and records that no writer is changing.

Sources: the commission, question 4; [audit reconciliation](../../crates/handfest-ledger/src/reconcile.rs).

### 5. What may be redacted?

The values of facts and observations, the blinding value, signed envelopes, policy bytes and definition bytes, each replaced by one marker (FR-014). What stands in for a removed value is the commitment the ledger already holds: the receipt's evidence digest over everything read, the mandate IDs for grant text and the profile digest that a grant pins. None of them checks one value on its own, so a redacted record is never reproduced. Restoring the original bytes and replaying is how the content is checked. The alternative, a salted commitment for each value, is anchored in nothing the ledger holds: whoever edits the record can replace it.

A digest over a value from a small set is no protection by itself, because anyone can hash each candidate and compare. The evidence digest of an unprofiled decision has no key, so someone who holds the redacted record and the receipt can guess a removed low-entropy value: only access control and deletion protect it. For a profiled decision, removing the [blinding value](../../docs/reference/decision-receipts.md#4-disclosure-privacy--trust-limitations) with the values prevents that; keeping it does not. Redaction of a record changes nothing in the ledger, whose stored reason can quote a rejected value of an unprofiled grant, and whose receipts publish summed amounts.

Sources: the commission, question 5; [disclosure and limits](../../docs/reference/decision-receipts.md#4-disclosure-privacy--trust-limitations); [predicate reasons](../../crates/handfest-core/src/gate/evaluation/predicate.rs).

### 6. How are confidential records stored?

Owner-only files in a directory closed to group and others, or capture is refused (FR-016). Handfest does not create the directory or change its permissions. Records hold facts, mandate text, policy and blinding values, so they are as sensitive as all of those together. Signing keys and credentials are not inputs of a decision and never enter. A fact that a tool policy map takes from an argument is an input and is recorded, so a secret must not be mapped as a fact. Retention, backup and deletion are the operator's duty; deleting a record makes its decision incomplete for good. Replay does not require these permissions, because an auditor works on a copy.

Sources: the commission, question 6; the owner-only secret writer of [CLI `main.rs`](../../crates/handfest-cli/src/main.rs).

### 7. What about history?

| Ledger entry | Replay reports |
| --- | --- |
| Any entry of a ledger from before revocation history | none; the run is unreadable, because audit does not read that layout |
| Version 1 receipt, in either ledger format | incomplete: no evidence was committed |
| Version 2 decision from before capture, or whose record is missing | incomplete: no record |
| Pre-gate denial | incomplete: nothing was evaluated; no record is written for one |
| Code 29, trust policy refusal | reproduced, or a mismatch, from its record and the accepted policy |
| Code 30, profiled chain at an evaluator without definitions | reproduced, or a mismatch, from its record |
| Codes 31 to 47 | from a profiled record only. No shipped writer puts one in a ledger; HF-203 owns that path |
| Decision that read a carried version 1 sum | incomplete: the amount it rests on is not proven |

A carried sum could instead count as reproduced with a warning. The decision does rebuild, but its limit was judged against a number that no receipt shows. An absent total of such a mandate is treated the same way, because nothing shows that a version 1 row was not lost. Whether a total was read follows from the evaluator: changing a read total changes the evidence digest.

Sources: the commission, question 7; [audit coverage](../../crates/handfest-ledger/src/reconcile.rs); [refusal codes](../../docs/reference/decision-receipts.md#closed-refusal-code-table); [quota evaluation](../../crates/handfest-core/src/gate/evaluation/quota.rs).

### 8. How are order and amounts verified?

The ledger is audited first, then walked in its own order. For each entry the running totals are rebuilt from the carried amounts and the receipts before it, with absent kept absent, and compared with the record; the rebuilt receipt carries the charges and must equal the stored one (FR-009, FR-010). Records are never the source of the order.

Sources: the commission, question 8; [quota loading and updates](../../crates/handfest-ledger/src/quotas.rs); [audit reconciliation](../../crates/handfest-ledger/src/reconcile.rs).

### Which programs capture and which replays?

All four programs that record decisions capture with `--capture <DIR>`, so that an operator does not find that the decisions of a proxy cannot be replayed. `handfest replay` is the one command that replays. Profiled records are produced and replayed by library hosts.

The [Claude Code hook](../../plugins/claude-code/hooks/pre-tool-use.sh) runs `handfest check` without a records directory, so its decisions are not captured and replay as incomplete. This story leaves the hook and installed guidance alone. The alternative, a hook variable that names a records directory, belongs to a later change after HF-904.

Sources: the commission; [`check`](../../crates/handfest-cli/src/check.rs); the hook.

### What else was checked

| Area | Finding and source |
| --- | --- |
| Actor and authority | The operator turns capture on and names what an auditor accepts; no tool argument, request or grant sets either. [Trust policy reference](../../docs/reference/trust-policy.md) |
| Prerequisites | The planning base holds version 2 writes, the trust policy, authenticated stored revocations and the profiled evaluators. [Ledger write path](../../crates/handfest-ledger/src/write.rs) · [Profiled replay test](../../crates/handfest-pep/tests/profiled_replay_tests.rs) |
| Compatibility | No ledger, receipt or existing output byte changes; replay and capture are additions. FR-003 and SC-001 measure it. |
| Documents | Four pages outside the references name the commands or call offline replay a proposal, so FR-017 covers them. The CLI reference and status page list the commands too, so their lists include `replay`. The embedding guide's statement that Handfest does not store a host's inputs stays true, because nothing captures a profiled decision by itself. [Overview](../../ARCHITECTURE.md) · [Summary](../architecture.md) · [Packaging](../../packaging/README.md) · [Plugins](../../plugins/README.md) · [CLI reference](../../docs/reference/cli.md) · [Status](../../docs/status.md) · [Embedding guide](../../docs/guides/embedding-facts.md) |
| Trust inputs | A record is trusted for nothing until the rebuilt receipt equals the ledger's; verification settings come from the program or host and the accepted trust choices from the auditor, never from the record (FR-008, FR-009, FR-011). |
| Normal and refusal paths, boundaries | Permit, denial, unwritable directory and each shortfall have a scenario or a row in [Failure cases](#failure-cases); size and count bounds are tested at the bound and one above (FR-002, SC-003, SC-004, SC-008). |
| Concurrency | Two writers, a chain reload between calls and a replay beside a running writer are covered by FR-004, FR-005, FR-008, SC-002, SC-004 and SC-006. |
| Measurable success | Every requirement has a criterion with an observable result, and SC-013 ties each criterion to a test that fails without its guard. |
| Other stories | HF-904 and HF-907 were compared with `main`; their overlap is in [Integration rechecks](#integration-rechecks). |
| Gates | The P-256 packet check is not part of CI or the workspace tests, so its stale digests fail no gate of this story. [CI workflow](../../.github/workflows/ci.yml) |

No question is left open. None of these answers is an operator ruling: they follow from the commission and the repository, and the operator can overrule any of them before design.

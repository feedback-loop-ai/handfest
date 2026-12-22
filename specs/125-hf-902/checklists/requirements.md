# HF-902 requirements quality checklist

These items judge the written requirements against the brief and the source at the planning revision `379b2ac76dbca0d1c0b8dc67ebb93bf40dd015e2`, whose product tree is main `77b81c18d7a02b0979e6d5b4a2559ae901d36a36` with HF-107 merged. They were first judged on the unmerged HF-107 revision `3581cdd17c04b903e9ad92de7793b7aff8d96f6c` and rechecked after the merge. A checked box is not implementation or test evidence: no gate was run, and the planning authors built and tested nothing. The seat that last judged these items has no Rust toolchain; that limits the seat, not the workspace. One planning review compiled the affected crates offline on the unmerged revision, and the review of `befb953`, whose product tree is that of the planning revision, reports an offline build with cargo 1.98.0 in one of its seats that records no command or result here. Neither is gate evidence. The quickstart search and scope blocks passed again at head `251bf2ddb3fd2d7b8b28a1e43a4a264efb4c443e`, which differs from the planning revision by planning files alone, so the scope block's final comparison proves nothing yet. Delivery progress stays in the [task list](../tasks/handfest.md).

On the delivery run, at head `afe36da013894f4d3a8168b2d40c0c84add8e811`, shipping sources, manifests and fixtures showed no difference from the planning revision, and the quickstart search commands and scope controls passed again, with throwaway outputs and no prepared revision recorded. The items that depend on the three test files changed by main `da3579c7eb8f700b513bb7a7286756432deb276b` were rechecked by reading: CHK011, where still no CLI test passes `--by-kind`; CHK019, whose inventory and preservation outcomes cover the four new guard tests as existing tests; and CHK021, which now names HF-908. Nothing was built or tested. Source-dependent items are rechecked on the implementation's prepared revision.

## Functional requirements

- [X] CHK001 FR-001 is bounded: it separates the canonical definitions from the scheme validators, and the ledger wrappers, anchor codecs and decoders read in source delegate as it describes, and the controlled searches run and show the nine label spellings defined in core. The HF-109 receipt commitment, found by reading, tags a typed actor kind and reads or writes no label, assurance or signature text.
- [X] CHK002 FR-002 lists every accepted spelling, and the lists match the core formatter for all four actor kinds and five assurance labels.
- [X] CHK003 FR-003 states the syntax and fault order unambiguously, matching the core signature check.
- [X] CHK004 FR-004 and its table name an order for each consumer that matches anchor validation, registry lookup, both postcondition and attachment paths, evidence binding, ledger write, stored-row decoding, all twelve scheme verifier functions and the three validators.
- [X] CHK005 FR-005 names each preserved value and interface, each observable through fixed values, cross-revision runs or a shipping diff whose pathspecs are first shown to select changed files.
- [X] CHK006 FR-006 is checkable from manifests and the dependency tree; the ledger manifest read has no anchor dependency.
- [X] CHK007 FR-007 identifies both sides of the comparison and requires their revisions in evidence, as brief criterion 3 asks.
- [X] CHK008 FR-008 keeps spelling, loading and verification distinct, matching brief criterion 4 and the evidence-free decoded record.
- [X] CHK009 FR-009 names both findings and every entry item; the text preserved under Review observations matches the A31 and C8 rows of the review file, both medium.
- [X] CHK010 FR-010 traces to the four acceptance criteria and the delivery section of the brief.

## Success criteria

- [X] CHK011 SC-001 is countable in both directions at each boundary, and a search of CLI tests confirms that none passes --by-kind today.
- [X] CHK012 SC-002 lists the minimum refusal cases, exact expected outcomes and the one case a process argument cannot carry.
- [X] CHK013 SC-003 gives numeric boundaries; 128 characters and the FIDO2 and WebAuthn limits of 16710 and 20816 bytes agree with source, and 33423 and 41635 characters are the shortest odd texts whose halved length exceeds those limits.
- [X] CHK014 SC-004 values were recomputed from the public fixture: revocation ID, entry hash, signing-input length and digest all match.
- [X] CHK015 SC-005 is feasible as written on source reading: the historical revision exports the needed verify, sign-payload, record and read APIs, has the CLI test dependencies and shows no manifest or schema difference. The delivery's own run claim is limited to human and local_key, and the baseline's earlier codec probes are cited as such.
- [X] CHK016 SC-006 is countable at 20 pairs with four compared values and states that the pairs are encoding evidence alone.
- [X] CHK017 SC-007 has distinct pass and refusal outcomes that the decoded record and verifier interfaces can express.
- [X] CHK018 SC-008 is complete or not per finding entry, with reproducible commands.
- [X] CHK019 SC-009 gives gate, dependency, coverage, inventory, preservation and size outcomes that a reviewer can check, with preservation shown by one diff that admits added files alone; whether the toolchain can produce branch coverage is left to delivery.
- [X] CHK022 SC-010 is countable by adjacent pair and deciding place; its one exemption holds in source, since empty text has even length in both affected validators. Its signer-match input can be given on both acts: each identity postcondition makes the two matches before it reads the actor kind, and the functions reaching it and the result's proof fields are public. The criterion states what else inside one step it does not measure.

## Coverage of the set

- [X] CHK020 Every user story has functional requirements, success criteria, implementation tasks and proof tasks.
- [X] CHK021 Refusal cases, compatibility regressions, out-of-scope work, revision-dependent assumptions and the statements that depend on the unmerged HF-110, HF-910, HF-907, HF-904 and HF-908 are stated, with no unresolved question.

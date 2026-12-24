# HF-210 requirements quality

Checked in the tasks phase at `c15fa282`, the design as corrected after the second analysis, by reading the specification, the design and the named sources. `cargo` and `rustc` were not found, so nothing here is a build or test result. A checked item says that the requirement is clear, testable and reachable from the present source. It does not prove that the plan's table of false sentences is complete. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## Approve one exact draft and hand off only that draft

- [X] FR-001 names every bound item and its equality, and the data model gives each field's encoding and order. An operation identity gives out no text, so the draft keeps its own and checks it with the one constructor of core.
- [X] FR-002 is reachable: core renders the one canonical text from typed values, the chain verifier and the policy's judgment are public and record nothing, and a validity window refuses from its end on, so a judgment at its start refuses only an empty one. The design names the signature refusal for that. [Contracts](../contracts/README.md#refusals-and-failures)
- [X] FR-003 is checkable from the review text alone. Every label is fixed text that ends with a colon, which no address can hold, the canonical writer escapes backslashes and quotes of a name, and core gives the RFC 3339 form of both times with a formatter that refuses a time outside that form, which the contracts name as the window refusal with no screen. [Review screen](../data-model.md#review-screen)
- [X] FR-004 lists its places, and each is observable in a test. The debug forms of the record, authorization, payload and commitment key of the present sources show no reason text, secret or digest of a payload.
- [X] SC-001 separates the behavior from a send without the owner's approval. Its refusals differ from the accepted case in one thing each.
- [X] SC-002 is falsifiable by markers, by hostile text and a long mailbox in the review and by two blinding values.

## Every edit needs a fresh approval

- [X] FR-005 is a closed list of refusals with bounds as numbers. The least address is 5 bytes and its length is judged before its form, so 5 is accepted and 4 refused with the length fault. [Bounds](../data-model.md#bounds)
- [X] FR-006 holds in three ways that can fail apart: the verification of every content against the bytes at admission, the byte comparison of the text and the signed condition, which is a valid dot path on a string fact.
- [X] FR-007 is reachable: the authority of a check gives the bound payload, and one comparison over one read can be called directly for each of its four parts.
- [X] SC-003 names what stays unchanged and the two edits that are no edits. Its cases include other content beside the approved bytes, which the digest of the text alone does not notice.
- [X] SC-004 names each stage of a change. The step observer gives each stage without a sleep.
- [X] SC-005 gives an exact cause for each refused input and a case at and beyond each highest bound.

## Retries give one intent, one charge and at most one handoff

- [X] FR-008 is reachable: the identified call replays for an equal commitment and records once, and the commitment binds no signature or window, so only the host can keep the first approval. The key is read from the file that the intent names, so a retry does not depend on a changed configuration. Admission answers with a refusal or a store failure as two types.
- [X] FR-009 rests on an exclusive file creation, which the present outbox fixture uses for its claim.
- [X] SC-006 orders its cases by barriers and the observer. A child process that aborts is a practice of the present outbox proofs. Each fault case is reachable from outside: an absent identity, a removed directory, a directory at the outcome and a key file of another length.
- [X] SC-007 separates the guards: the identity inside the draft, the intent comparison, the call limit and the kept approval each stop a different case.

## A revoked, expired or no longer admitted intent is not dispatched

- [X] FR-010 is reachable: the fresh check takes the recorded permit, which the committing call also holds, judges it with the current revocations and policy without the operation's own charge, and returns a typed refusal code and policy cause. The policy and the extra revocations are two inputs of each call and two readings of the example's own source, so each can be made to fail alone.
- [X] FR-011 is checkable: the resource gate refuses a chain that pins no profile, and the wait gate uses that gate.
- [X] SC-008 names the withdrawals, the points and the window that stays. A check can be made to fail by a read snapshot that another handle holds, which the present sources offer, and an unreadable source by a test implementation of the example's trait.
- [X] SC-009 is measurable on the ledger of each case.

## Report honestly what a provider did

- [X] FR-012 names five behaviors and two key modes.
- [X] FR-013 gives types that a stored line can give back: refusal codes convert to and from a byte and the causes of the policy are a closed public set.
- [X] SC-010 asks for numbers of calls and effects, and a forced second handoff shows what only a provider can prevent.

## Read what is portable and what only a provider can give

- [X] FR-014 lists the guide's content and forbids any claim of support by a service.
- [X] FR-015 forbids library, manifest and evidence changes and ties corrections to searches and one table. The tree outside the change directory equals the base. There the comment pass of the plan's three searches gives the counts that the plan states, and the unchanged library check passes and fails for a changed and for an added source. The judgment of the hits is the plan's: it was not repeated for every line and is no proof. The planned additions to the status page, the embedding guide, the operations reference and the guide index were tried in shortened wording on a discarded copy, where the HF-202, HF-203, HF-205, HF-206, HF-207, HF-208 and HF-212 document checks and self-tests passed. HF-207's check failed while the addition stood between the two sentences of the bullet that it requires as one, and passed with the addition after it. The implementation repeats all this on the finished text. The one incomplete source comment is named and left for its owner. [Table](../plan.md#sentences-and-comments-that-this-story-makes-false)
- [X] SC-011 names the document check, the feature sets, the counted code and the rule against weakening any test; the quickstart adds the unchanged library check for FR-015. [Manifest](../repos.yaml)

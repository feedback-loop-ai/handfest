# HF-906 design decision

## Decision

Use the prospective charter confirmed at review 982. Its UTF-8 bytes match the brief's SHA-256 `65de1c89d5ff7a18b7c5ae0570ae4ad6102ee1105d9fec833d810eede0297001`. The diff against `f49a673` replaces the one-field outgoing bullet with a link to the fenced example, spells out what evidence permits clean, and preserves both panel decisions and finding attribution. The historical ruling is evidence for adopting this wording. Fresh independent analysis supplies the only planning approval for this run. [Original brief](../../.brokkr/state/tasks/handfest-roadmap/HF-906.md) · [Prospective charter](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/charter.md) · [Chief ruling](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/chief.json)

Keep the reviewed prefix hash and exact suffix bytes in the delivery test file. Source them from the independently reviewed charter. Decode the designated JSON interior independently and compare its key set against both actual source declarations. Because the reference excludes JSON bytes, reordering or wrapping members avoids a reference change. A harmless prose or layout edit does require deliberate reference maintenance in the same review. This is the cost of making every instruction edit visible without inferring intent or reproducing Markdown rendering. [Contract](contracts/README.md) · [Correctness report](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/positions-correctness.json) · [Adversarial report](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/positions-adversarial.json)

Review 982 reproduced false acceptances of competing clean instructions and false rejections of attribution and hidden labels. The indexed last checker had 1,989 lines and 29 of 139 indexed outcomes mismatched. All 139 edit digests were reproduced against the archived charter during design. The digest check establishes the replay inputs. The later proof measures the replacement's separate reference and payload outcomes. [Case edits](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/cases.json) · [Replay index](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/record.json) · [Earlier observations](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/prior.json)

Run source checks for the seven known consumers by following their existing `extends` pointers to the expected review seat declarations. Reuse the compiled test for effective resolution in Brokkr. Source inspection is useful in a Python-only checkout and the compiler supplies separate evidence before closure. [Delivery test suite](../../scripts/test-spec-delivery.py)

## Alternatives

| Alternative | Tradeoff |
| --- | --- |
| Amend the charter and test the linked JSON alone | Smallest automated check. The legacy one-field instruction can still coexist with a valid linked block, and instructions elsewhere can contradict it. |
| Pin the entire charter digest | Smallest exact comparison. It ties acceptance to one JSON serialization, so equivalent key order or multiline JSON whitespace would need a pin update and the expected payload types would have no direct proof. |
| Parse and classify all surrounding prose and markup | Attempts to allow harmless edits without a pin update. The earlier attempts show the cost in competing instructions missed, harmless text misclassified and large parser branches with weak coverage. |
| Add defaults or a live validator | Changes result handling at the trust boundary. The brief requires the existing Brokkr result validation and refusal. |

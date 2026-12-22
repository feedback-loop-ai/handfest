# Delivery index

[How to update this backlog](README.md)

## [v0.1 — Release readiness and trust policy](milestones/v0.1.md)

Give operators a reproducible way to verify who can authorize an action, what it costs and how to distribute Handfest.

[GitHub milestone](https://github.com/feedback-loop-ai/handfest/milestone/1)

### [E01 — Product and release readiness](epics/E01.md) · [#21](https://github.com/feedback-loop-ai/handfest/issues/21)

Give operators an accurate product brief, installation guidance and release checklist.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-101 — Consolidate Handfest's product brief and delivery milestones](stories/HF-101.md) | 99 | — | — | `063-hf-101` | [#31](https://github.com/feedback-loop-ai/handfest/issues/31) |
| [HF-111 — Rehearse the first tagged release and package channels](stories/HF-111.md) | 96 | HF-104, HF-103, HF-101, HF-108, HF-110, HF-106 | HF-903, HF-904, HF-908, HF-909 | `073-hf-111` | [#32](https://github.com/feedback-loop-ai/handfest/issues/32) |
| [HF-904 — Keep installed Handfest guidance aligned with the selected home](stories/HF-904.md) | 99 | — | — | `127-hf-904` | [#33](https://github.com/feedback-loop-ai/handfest/issues/33) |
| [HF-906 — State every required input in the clean review example](stories/HF-906.md) | 99 | — | — | `129-hf-906` | [#34](https://github.com/feedback-loop-ai/handfest/issues/34) |

### [E02 — Authorization correctness](epics/E02.md) · [#22](https://github.com/feedback-loop-ai/handfest/issues/22)

Make revocation, numeric constraints and approval outcomes predictable across entry points.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-102 — Unify revocation precedence across verify and enforcement](stories/HF-102.md) | 99 | — | — | `064-hf-102` | [#35](https://github.com/feedback-loop-ai/handfest/issues/35) |
| [HF-103 — Make approval deadlines and HTTP startup tests deterministic](stories/HF-103.md) | 98 | HF-907 | — | `065-hf-103` | [#36](https://github.com/feedback-loop-ai/handfest/issues/36) |
| [HF-104 — Close the wide-interval and decimal counting review notes](stories/HF-104.md) | 97 | — | — | `066-hf-104` | [#37](https://github.com/feedback-loop-ai/handfest/issues/37) |
| [HF-902 — Use one canonical encoding for signed and stored revocation fields](stories/HF-902.md) | 99 | HF-107 | — | `125-hf-902` | [#38](https://github.com/feedback-loop-ai/handfest/issues/38) |
| [HF-903 — Authenticate stored revocations at the enforcement boundary](stories/HF-903.md) | 99 | HF-905, HF-902 | — | `126-hf-903` | [#39](https://github.com/feedback-loop-ai/handfest/issues/39) |
| [HF-905 — Prove that revocation denials leave the initial quotas intact before rewind](stories/HF-905.md) | 99 | HF-102 (shipped-flagged) | — | `128-hf-905` | [#40](https://github.com/feedback-loop-ai/handfest/issues/40) |
| [HF-907 — Require an unambiguous popup confirmation before approval](stories/HF-907.md) | 100 | — | — | `130-hf-907` | [#41](https://github.com/feedback-loop-ai/handfest/issues/41) |

### [E03 — Cryptographic assurance](epics/E03.md) · [#23](https://github.com/feedback-loop-ai/handfest/issues/23)

Give maintainers reproducible evidence for the verifier dependency decision.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-105 — Add standard P-256 conformance fixtures](stories/HF-105.md) | 99 | — | HF-901 | `067-hf-105` | [#42](https://github.com/feedback-loop-ai/handfest/issues/42) |
| [HF-106 — Prepare the cryptographic dependency decision and independent review](stories/HF-106.md) | 97 | HF-105 | HF-901 | `068-hf-106` | [#43](https://github.com/feedback-loop-ai/handfest/issues/43) |
| [HF-901 — Close SSH-SK Ed25519 fixture evidence gaps](stories/HF-901.md) | 99 | — | — | `124-hf-901` | [#44](https://github.com/feedback-loop-ai/handfest/issues/44) |

### [E04 — Trust and evidence policy](epics/E04.md) · [#24](https://github.com/feedback-loop-ai/handfest/issues/24)

Let resource owners express which authorities and evidence they accept for an action.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-107 — Separate identity, signature, seal and authenticator evidence](stories/HF-107.md) | 98 | — | — | `069-hf-107` | [#45](https://github.com/feedback-loop-ai/handfest/issues/45) |
| [HF-108 — Pin trusted roots per resource and require evidence per action](stories/HF-108.md) | 98 | HF-107 | — | `070-hf-108` | [#46](https://github.com/feedback-loop-ai/handfest/issues/46) |
| [HF-908 — Keep wide-interval quota tests compatible with verified evidence](stories/HF-908.md) | 99 | HF-104, HF-107 | — | `131-hf-908` | [#47](https://github.com/feedback-loop-ai/handfest/issues/47) |
| [HF-909 — Preserve the strict SSH verification regression through evidence integration](stories/HF-909.md) | 99 | HF-107, HF-105 | — | `132-hf-909` | [#48](https://github.com/feedback-loop-ai/handfest/issues/48) |

### [E05 — Accounting and audit integrity](epics/E05.md) · [#25](https://github.com/feedback-loop-ai/handfest/issues/25)

Let auditors explain exact quota charges from durable receipts.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-109 — Version decision receipts and commit exact quota charges](stories/HF-109.md) | 98 | — | — | `071-hf-109` | [#49](https://github.com/feedback-loop-ai/handfest/issues/49) |
| [HF-110 — Reconcile SQLite totals from receipts and checkpoints](stories/HF-110.md) | 98 | HF-905, HF-109 | — | `072-hf-110` | [#50](https://github.com/feedback-loop-ai/handfest/issues/50) |

## [v0.2 — Embedded authorization and pilots](milestones/v0.2.md)

Let application owners enforce delegated authority on their own resources and explain each decision.

[GitHub milestone](https://github.com/feedback-loop-ai/handfest/milestone/2)

### [E06 — Domain authorization](epics/E06.md) · [#26](https://github.com/feedback-loop-ai/handfest/issues/26)

Give integrators stable action meanings and trustworthy inputs.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-201 — Bind a versioned domain vocabulary to signed grants](stories/HF-201.md) | 89 | — | — | `074-hf-201` | [#51](https://github.com/feedback-loop-ai/handfest/issues/51) |
| [HF-202 — Introduce trusted resource facts and evidence provenance](stories/HF-202.md) | 89 | HF-201, HF-109 | — | `075-hf-202` | [#52](https://github.com/feedback-loop-ai/handfest/issues/52) |

### [E07 — Embedded enforcement](epics/E07.md) · [#27](https://github.com/feedback-loop-ai/handfest/issues/27)

Let a resource server protect individual reads, collections and long-running operations.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-203 — Specify the embedded resource-server authorization contract](stories/HF-203.md) | 88 | HF-108, HF-202, HF-110 | HF-903 | `076-hf-203` | [#53](https://github.com/feedback-loop-ai/handfest/issues/53) |
| [HF-204 — Define list and search authorization with per-row filtering](stories/HF-204.md) | 87 | HF-203 | — | `077-hf-204` | [#54](https://github.com/feedback-loop-ai/handfest/issues/54) |
| [HF-208 — Recheck revocation for waits, streams and final handoff](stories/HF-208.md) | 88 | HF-203 | — | `081-hf-208` | [#55](https://github.com/feedback-loop-ai/handfest/issues/55) |

### [E08 — Grant selection and transaction integrity](epics/E08.md) · [#28](https://github.com/feedback-loop-ai/handfest/issues/28)

Keep retries and overlapping grants from changing the cost of one authorized operation.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-205 — Choose one eligible grant deterministically](stories/HF-205.md) | 89 | HF-108, HF-110 | HF-903 | `078-hf-205` | [#56](https://github.com/feedback-loop-ai/handfest/issues/56) |
| [HF-206 — Define windowed call and spend quotas](stories/HF-206.md) | 86 | HF-104, HF-205 | HF-908 | `079-hf-206` | [#57](https://github.com/feedback-loop-ai/handfest/issues/57) |
| [HF-207 — Provide idempotent authorization and durable operation receipts](stories/HF-207.md) | 89 | HF-205 | — | `080-hf-207` | [#58](https://github.com/feedback-loop-ai/handfest/issues/58) |

### [E09 — Application pilots](epics/E09.md) · [#29](https://github.com/feedback-loop-ai/handfest/issues/29)

Give Swarmail and Brokkr maintainers executable examples of integration contracts.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-209 — Publish the read and wait conformance suite for Swarmail](stories/HF-209.md) | 86 | HF-204, HF-208 | — | `082-hf-209` | [#59](https://github.com/feedback-loop-ai/handfest/issues/59) |
| [HF-210 — Prove exact-draft approval and send-intent semantics](stories/HF-210.md) | 86 | HF-207, HF-208 | — | `083-hf-210` | [#60](https://github.com/feedback-loop-ai/handfest/issues/60) |
| [HF-211 — Integrate the Brokkr capability broker](stories/HF-211.md) | 85 | HF-203 | — | `084-hf-211` | [#61](https://github.com/feedback-loop-ai/handfest/issues/61) |

### [E10 — Decision replay](epics/E10.md) · [#30](https://github.com/feedback-loop-ai/handfest/issues/30)

Let an auditor reproduce a decision without calling a live service.

| Story | Priority | Shipment | Integration | Spec directory | GitHub |
| --- | ---: | --- | --- | --- | --- |
| [HF-212 — Replay recorded decisions with verifiable evidence](stories/HF-212.md) | 85 | HF-108, HF-202, HF-110 | HF-903 | `085-hf-212` | [#62](https://github.com/feedback-loop-ai/handfest/issues/62) |

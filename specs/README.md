# Handfest capability catalog

**61 responsibilities · 122 stories · 244 functional requirements** at [`8c38fc6`](coverage.md). This is a retrospective of the local `main` tree on 2026-12-12. Its numbers are independent of backlog IDs.

[File-to-spec map](coverage.md) · [Verification record and limits](assurance.md) · [Grammar](grammar.ebnf) · [Original architecture notes](architecture.md) · [Retrospec skill](../.agents/skills/speckit-retrospec/SKILL.md)

## Follow a decision

1. A principal [prepares a profile](025-profile-bootstrap/spec.md) and [reviews the exact terms](027-approval-display/spec.md). The [signer](029-sign-mandate/spec.md) binds the grant to the selected identity.
2. A recipient [checks the ordered chain](030-verify-chain/spec.md). The [decision rule](004-runtime-authorization/spec.md) also considers the attempted action, current facts, time and [limits](005-quota-evaluation/spec.md).
3. [Command](037-process-execution/spec.md), [HTTP](040-http-forwarding/spec.md) and [MCP](044-mcp-invocation/spec.md) enforcement use those decisions. The [ledger](009-atomic-decision-storage/spec.md) records usage and receipts together.
4. The grantor can [withdraw authority](032-revoke-cli/spec.md). An auditor can [replay history](012-ledger-audit/spec.md) and [check a retained checkpoint](033-audit-cli/spec.md).

## What the entries mean

Each specification describes one observable outcome. Open its plan for the implementation and adjacent responsibilities, or its checklist for acceptance evidence. The nine artifacts include a repository pin, completed Handfest tasks, research, data model, contract and runnable quickstart. The implementation commit identifies a relevant change. The snapshot pins the complete behavior including subsequent repairs.

The scope includes nine Rust crates, harness integrations, packaging automation, measurement tools and the committed Brokkr workflows. Repository files shared by several capabilities appear in each relevant entry. A file assignment alone cannot establish that every behavior or every branch was tested.

**Outside this snapshot** are proposed capabilities such as eIDAS qualified signing, a distributed ledger and per-receipt sum-charge commitments. Packaging entries cover the automation. WebAuthn signing uses an external helper. See [verification limits](assurance.md#limits) before interpreting these entries as deployed capabilities.

## New work and Brokkr phases

The [delivery guide](../docs/guides/spec-delivery.md) and [062 · Plan a Handfest change before implementation](062-spec-delivery/spec.md) describe the workflow introduced after the snapshot. New changes have a `delivery` manifest and an initially open task list. The 61 retrospective records below retain their original meaning and evidence.

| Committed configuration | Normal path | Where scope comes from |
| --- | --- | --- |
| Starter | intake → planning → implement → verify → review → ship | A short run-local brief |
| Spec only | planning → panel and chief review → ship | A single outcome or an existing prospective spec |
| Neon, Hydrogen and Codex-heavy stories | planning → implement → verify → panel and chief review → ship | Supplied task description and named brief |
| [Landing](060-branch-landing/spec.md) | classify → verify for code → review → ship | Existing branch and diff |
| [Paper](061-paper-verification/spec.md) | revise → parse bibliography → check links → check hygiene → build PDF → verify reproduction → review → ship | Selected manuscript and venue |

Planning runs **prepare → specify → clarify → design → tasks → analyze**. Only consistent analysis admits implementation. Retrospec remains available on demand for earlier work. The original [starter](058-task-intake/spec.md) and [story](059-story-delivery/spec.md) entries describe the pre-planning snapshot.

## Find a responsibility

### Mandates and decisions

| Responsibility | Verification | History |
| --- | --- | --- |
| [001 · Canonical mandate text and identifiers](001-mandate-language/spec.md) | [Run](001-mandate-language/quickstart.md) · [Evidence](001-mandate-language/checklists/requirements.md) | `e473738` |
| [002 · Exact JSON values for policy facts](002-exact-json/spec.md) | [Run](002-exact-json/quickstart.md) · [Evidence](002-exact-json/checklists/requirements.md) | `344df89` |
| [003 · Limits on delegated authority](003-delegation-attenuation/spec.md) | [Run](003-delegation-attenuation/quickstart.md) · [Evidence](003-delegation-attenuation/checklists/requirements.md) | `f63caea` |
| [004 · Authorization of a concrete action](004-runtime-authorization/spec.md) | [Run](004-runtime-authorization/quickstart.md) · [Evidence](004-runtime-authorization/checklists/requirements.md) | `e473738` |
| [005 · Call and amount limits across a chain](005-quota-evaluation/spec.md) | [Run](005-quota-evaluation/quickstart.md) · [Evidence](005-quota-evaluation/checklists/requirements.md) | `e473738` |
| [006 · Mapping tool calls to requests and typed facts](006-tool-policy-mapping/spec.md) | [Run](006-tool-policy-mapping/quickstart.md) · [Evidence](006-tool-policy-mapping/checklists/requirements.md) | `631936b` |
| [007 · Authority and timing for mandate and key revocation](007-revocation-authority/spec.md) | [Run](007-revocation-authority/quickstart.md) · [Evidence](007-revocation-authority/checklists/requirements.md) | `ea58445` |
| [008 · Reproducible hashes for decision receipts](008-decision-receipts/spec.md) | [Run](008-decision-receipts/quickstart.md) · [Evidence](008-decision-receipts/checklists/requirements.md) | `60f105e` |

### Durable records and witnessing

| Responsibility | Verification | History |
| --- | --- | --- |
| [009 · Atomic SQLite receipts and quota charges](009-atomic-decision-storage/spec.md) | [Run](009-atomic-decision-storage/quickstart.md) · [Evidence](009-atomic-decision-storage/checklists/requirements.md) | `60f105e` |
| [010 · SQLite ledger creation, access modes and schema checks](010-ledger-opening/spec.md) | [Run](010-ledger-opening/quickstart.md) · [Evidence](010-ledger-opening/checklists/requirements.md) | `631936b` |
| [011 · Durable revocation records and enforcement](011-persisted-revocations/spec.md) | [Run](011-persisted-revocations/quickstart.md) · [Evidence](011-persisted-revocations/checklists/requirements.md) | `ea58445` |
| [012 · Verified ledger replay and actor track records](012-ledger-audit/spec.md) | [Run](012-ledger-audit/quickstart.md) · [Evidence](012-ledger-audit/checklists/requirements.md) | `04f08b8` |
| [013 · Checkpoint policies and verification of ledger history](013-witness-checkpoints/spec.md) | [Run](013-witness-checkpoints/quickstart.md) · [Evidence](013-witness-checkpoints/checklists/requirements.md) | `a34c665` |
| [014 · OpenTimestamps checkpoint adapter](014-opentimestamps-witness/spec.md) | [Run](014-opentimestamps-witness/quickstart.md) · [Evidence](014-opentimestamps-witness/checklists/requirements.md) | `a34c665` |

### Signing and verification schemes

| Responsibility | Verification | History |
| --- | --- | --- |
| [015 · Verify chains across signing schemes](015-anchor-dispatch/spec.md) | [Run](015-anchor-dispatch/quickstart.md) · [Evidence](015-anchor-dispatch/checklists/requirements.md) | `a3698af` |
| [016 · Sign mandates with a local Ed25519 identity](016-local-ed25519/spec.md) | [Run](016-local-ed25519/quickstart.md) · [Evidence](016-local-ed25519/checklists/requirements.md) | `04f08b8` |
| [017 · Approve grants through OpenSSH Ed25519 security keys](017-ssh-ed25519/spec.md) | [Run](017-ssh-ed25519/quickstart.md) · [Evidence](017-ssh-ed25519/checklists/requirements.md) | `a3698af` |
| [018 · Approve grants through OpenSSH P-256 security keys](018-ssh-p256/spec.md) | [Run](018-ssh-p256/quickstart.md) · [Evidence](018-ssh-p256/checklists/requirements.md) | `ce157ab` |
| [019 · Approve grants with a FIDO2 Ed25519 credential](019-fido2-ed25519/spec.md) | [Run](019-fido2-ed25519/quickstart.md) · [Evidence](019-fido2-ed25519/checklists/requirements.md) | `e218fb7` |
| [020 · Issue grants with an OpenPGP signing key](020-openpgp-ed25519/spec.md) | [Run](020-openpgp-ed25519/quickstart.md) · [Evidence](020-openpgp-ed25519/checklists/requirements.md) | `e218fb7` |
| [021 · Approve statements with a PIV Ed25519 key](021-piv-ed25519/spec.md) | [Run](021-piv-ed25519/quickstart.md) · [Evidence](021-piv-ed25519/checklists/requirements.md) | `e218fb7` |
| [022 · Verify WebAuthn P-256 approvals offline](022-webauthn-verification/spec.md) | [Run](022-webauthn-verification/quickstart.md) · [Evidence](022-webauthn-verification/checklists/requirements.md) | `bf60f45` |
| [023 · Request approval through a platform authenticator](023-webauthn-bridge/spec.md) | [Run](023-webauthn-bridge/quickstart.md) · [Evidence](023-webauthn-bridge/checklists/requirements.md) | `bf60f45` |

### Identities, approval and operator commands

| Responsibility | Verification | History |
| --- | --- | --- |
| [024 · Create a local identity or resolve its public identifier](024-key-identity/spec.md) | [Run](024-key-identity/quickstart.md) · [Evidence](024-key-identity/checklists/requirements.md) | `fe3438c` |
| [025 · Initialize a Handfest profile and identify principals](025-profile-bootstrap/spec.md) | [Run](025-profile-bootstrap/quickstart.md) · [Evidence](025-profile-bootstrap/checklists/requirements.md) | `fe3438c` |
| [026 · Request a verified signature through a Unix socket](026-approval-transport/spec.md) | [Run](026-approval-transport/quickstart.md) · [Evidence](026-approval-transport/checklists/requirements.md) | `044f72c` |
| [027 · Review the exact terms in a terminal or desktop prompt](027-approval-display/spec.md) | [Run](027-approval-display/quickstart.md) · [Evidence](027-approval-display/checklists/requirements.md) | `044f72c` |
| [028 · Route approvals to the active desktop or tmux session](028-tmux-approval/spec.md) | [Run](028-tmux-approval/quickstart.md) · [Evidence](028-tmux-approval/checklists/requirements.md) | `38cb248` |
| [029 · Prepare and sign canonical terms from the CLI](029-sign-mandate/spec.md) | [Run](029-sign-mandate/quickstart.md) · [Evidence](029-sign-mandate/checklists/requirements.md) | `04f08b8` |
| [030 · Verify an ordered delegation from the CLI](030-verify-chain/spec.md) | [Run](030-verify-chain/quickstart.md) · [Evidence](030-verify-chain/checklists/requirements.md) | `ea58445` |
| [031 · Evaluate a direct action or mapped tool call](031-request-check/spec.md) | [Run](031-request-check/quickstart.md) · [Evidence](031-request-check/checklists/requirements.md) | `631936b` |
| [032 · Issue and record a signed withdrawal from the CLI](032-revoke-cli/spec.md) | [Run](032-revoke-cli/quickstart.md) · [Evidence](032-revoke-cli/checklists/requirements.md) | `ea58445` |
| [033 · Audit retained history from the CLI](033-audit-cli/spec.md) | [Run](033-audit-cli/quickstart.md) · [Evidence](033-audit-cli/checklists/requirements.md) | `a34c665` |

### Shared enforcement

| Responsibility | Verification | History |
| --- | --- | --- |
| [034 · Shared authorization for a verified mandate chain](034-shared-authorization/spec.md) | [Run](034-shared-authorization/quickstart.md) · [Evidence](034-shared-authorization/checklists/requirements.md) | `4400ae3` |
| [035 · Load operator credentials after authorization](035-credential-delivery/spec.md) | [Run](035-credential-delivery/quickstart.md) · [Evidence](035-credential-delivery/checklists/requirements.md) | `4400ae3` |

### Command execution

| Responsibility | Verification | History |
| --- | --- | --- |
| [036 · Map command flags to actions and facts](036-command-mapping/spec.md) | [Run](036-command-mapping/quickstart.md) · [Evidence](036-command-mapping/checklists/requirements.md) | `4400ae3` |
| [037 · Run a permitted process with a controlled environment](037-process-execution/spec.md) | [Run](037-process-execution/quickstart.md) · [Evidence](037-process-execution/checklists/requirements.md) | `4400ae3` |

### HTTP mediation

| Responsibility | Verification | History |
| --- | --- | --- |
| [038 · Resolve HTTP routes and extract policy facts](038-http-route-mapping/spec.md) | [Run](038-http-route-mapping/quickstart.md) · [Evidence](038-http-route-mapping/checklists/requirements.md) | `4400ae3` |
| [039 · Receive bounded HTTP requests on loopback](039-http-loopback/spec.md) | [Run](039-http-loopback/quickstart.md) · [Evidence](039-http-loopback/checklists/requirements.md) | `4400ae3` |
| [040 · Authorize and forward an HTTP request](040-http-forwarding/spec.md) | [Run](040-http-forwarding/quickstart.md) · [Evidence](040-http-forwarding/checklists/requirements.md) | `4400ae3` |
| [041 · Send HTTP and HTTPS requests and validate responses](041-http-upstream/spec.md) | [Run](041-http-upstream/quickstart.md) · [Evidence](041-http-upstream/checklists/requirements.md) | `4400ae3` |

### MCP mediation

| Responsibility | Verification | History |
| --- | --- | --- |
| [042 · Frame and correlate MCP requests over stdio](042-mcp-session/spec.md) | [Run](042-mcp-session/quickstart.md) · [Evidence](042-mcp-session/checklists/requirements.md) | `344df89` |
| [043 · Filter MCP tool discovery by the active chain](043-mcp-discovery/spec.md) | [Run](043-mcp-discovery/quickstart.md) · [Evidence](043-mcp-discovery/checklists/requirements.md) | `344df89` |
| [044 · Authorize MCP tool calls and record refusals](044-mcp-invocation/spec.md) | [Run](044-mcp-invocation/quickstart.md) · [Evidence](044-mcp-invocation/checklists/requirements.md) | `344df89` |
| [045 · Refresh MCP mandate files during a session](045-mcp-chain-reload/spec.md) | [Run](045-mcp-chain-reload/quickstart.md) · [Evidence](045-mcp-chain-reload/checklists/requirements.md) | `38cb248` |
| [046 · Manage the upstream MCP process and its streams](046-mcp-upstream/spec.md) | [Run](046-mcp-upstream/quickstart.md) · [Evidence](046-mcp-upstream/checklists/requirements.md) | `344df89` |

### Harness integrations

| Responsibility | Verification | History |
| --- | --- | --- |
| [047 · Install the review skills and local templates](047-install-harness-skills/spec.md) | [Run](047-install-harness-skills/quickstart.md) · [Evidence](047-install-harness-skills/checklists/requirements.md) | `fe3438c` |
| [048 · Route harness tool calls through Handfest](048-mcp-client-templates/spec.md) | [Run](048-mcp-client-templates/quickstart.md) · [Evidence](048-mcp-client-templates/checklists/requirements.md) | `631936b` |
| [049 · Check non-MCP tool calls before execution](049-claude-tool-hook/spec.md) | [Run](049-claude-tool-hook/quickstart.md) · [Evidence](049-claude-tool-hook/checklists/requirements.md) | `631936b` |

### Release and distribution

| Responsibility | Verification | History |
| --- | --- | --- |
| [050 · Install a verified release archive](050-install-binaries/spec.md) | [Run](050-install-binaries/quickstart.md) · [Evidence](050-install-binaries/checklists/requirements.md) | `1208316` |
| [051 · Build and attest versioned distribution artifacts](051-build-release-artifacts/spec.md) | [Run](051-build-release-artifacts/quickstart.md) · [Evidence](051-build-release-artifacts/checklists/requirements.md) | `1208316` |
| [052 · Prepare signed Linux package indexes](052-publish-linux-indexes/spec.md) | [Run](052-publish-linux-indexes/quickstart.md) · [Evidence](052-publish-linux-indexes/checklists/requirements.md) | `1208316` |
| [053 · Bind package channels to stable release checksums](053-update-package-manifests/spec.md) | [Run](053-update-package-manifests/quickstart.md) · [Evidence](053-update-package-manifests/checklists/requirements.md) | `1208316` |
| [054 · Prepare a reviewable downstream channel update](054-channel-pull-request/spec.md) | [Run](054-channel-pull-request/quickstart.md) · [Evidence](054-channel-pull-request/checklists/requirements.md) | `1208316` |

### Reproducibility and workspace checks

| Responsibility | Verification | History |
| --- | --- | --- |
| [055 · Verify a first run against a time budget](055-bootstrap-benchmark/spec.md) | [Run](055-bootstrap-benchmark/quickstart.md) · [Evidence](055-bootstrap-benchmark/checklists/requirements.md) | `1208316` |
| [056 · Reproduce the systems latency measurements](056-latency-report/spec.md) | [Run](056-latency-report/quickstart.md) · [Evidence](056-latency-report/checklists/requirements.md) | `33e9605` |
| [057 · Check the locked workspace and embedded core](057-workspace-checks/spec.md) | [Run](057-workspace-checks/quickstart.md) · [Evidence](057-workspace-checks/checklists/requirements.md) | `631936b` |

### Delivery and publication workflows

| Responsibility | Verification | History |
| --- | --- | --- |
| [058 · Frame and deliver a task through the starter bundle](058-task-intake/spec.md) | [Run](058-task-intake/quickstart.md) · [Evidence](058-task-intake/checklists/requirements.md) | `ccf25d5` |
| [059 · Deliver a prepared story with independent reviews](059-story-delivery/spec.md) | [Run](059-story-delivery/quickstart.md) · [Evidence](059-story-delivery/checklists/requirements.md) | `8c38fc6` |
| [060 · Classify an existing branch for landing](060-branch-landing/spec.md) | [Run](060-branch-landing/quickstart.md) · [Evidence](060-branch-landing/checklists/requirements.md) | `4863e13` |
| [061 · Review manuscript evidence through publication gates](061-paper-verification/spec.md) | [Run](061-paper-verification/quickstart.md) · [Evidence](061-paper-verification/checklists/requirements.md) | `dbda42e` |

## Maintain the catalog

For a later delivery use `$speckit-retrospec BASE..HEAD` with the actual base revision. Review the matching responsibilities first. For a read-only audit ask for a preview. The [workflow](../.agents/skills/speckit-retrospec/SKILL.md) explains the layout, evidence format and scope choices.

Run `python3 scripts/check-retrospec.py` from the repository root with the pinned Git objects available. This checks the manifests, artifacts, links, story and task references, cited evidence lines and snapshot file map. It does not execute the product tests. Run `python3 scripts/test-retrospec.py` to exercise the checker with intentionally broken references, incomplete tasks and missing paths.

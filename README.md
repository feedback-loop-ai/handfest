<p align="center"><img src="assets/hero.svg" width="100%" alt="Handfest — Signed permission slips for AI."></p>

You decide what your AI assistant can do and sign those rules. Handfest checks each request before it reaches a connected tool. Your assistant can’t raise its own limits.

## You gave your AI $100. What happens at $100.01?

You sign off on a **$100 total budget**. In this test, your assistant sends three requests through Handfest.

| AI asks for | Result | Budget left |
| ---: | :--- | ---: |
| $60.00 | **Allowed** | $40.00 |
| $40.00 | **Allowed** | $0.00 |
| $0.01 | **Blocked** | $0.00 |

Only the first two requests reach the simulated payment service. Handfest records all three decisions.

[Rules](#what-a-handfest-looks-like) · [Folder demo](#try-it-with-a-folder) · [Test](https://github.com/feedback-loop-ai/handfest/blob/f49a673035cf1cc217d08e74ba1a41781357225f/crates/handfest-http/tests/proxy_e2e_tests.rs#L393-L455) · [Papers](#research)

## What a Handfest looks like

A permission slip, called a *mandate*, names who gives permission, who receives it and what they can do. You sign the exact text that Handfest checks. The budget in the example above comes from a single line.

`LIMIT 100.00 USD sum(payment.amount)`

You can also limit **which files** an assistant can read, **how many times** it can act and **when** permission expires. If the assistant delegates work, it can only pass on the same or narrower permissions. Delegating doesn’t reset the budget. [See a complete mandate](#for-developers).

## How it works

1. **Review and sign.** Read the proposed rules in a separate approval window or terminal. Sign with a local key or a hardware key such as a YubiKey.
2. **Check each request.** Handfest runs outside the AI. It checks the signed rules and remaining budget before forwarding a request.
3. **Review or revoke.** Inspect the record of approvals and denials with `handfest audit`. [Revoke permission](docs/guides/quickstart.md#44-revoke-immediately-handfest-revoke) if the work ends early.

The `tmux` popup approves only on one clear answer and denies ambiguous input. The standalone terminal prompt (`--prompt tty`) approves only on one exact `yes` line that it reads for the request on screen, and it refuses extra input. Wait for its complete question; what you type is not shown ([terminal prompt](docs/reference/cli.md#terminal-prompt)).

Handfest checks only requests routed through it. If an assistant can reach the same tool another way, that access needs its own controls. See the [security model](docs/security-model.md).

A [trust policy](docs/reference/trust-policy.md) names whose signature counts for each resource. You can choose to run without one (`--unpinned`), and Handfest then checks neither who owns a resource nor what evidence a signature carries.

## Try it with a folder

Let your assistant read files in one test folder up to five times over eight hours. Check a file inside the folder, then one outside it. You’ll see one approval and one denial in the log.

[Folder walkthrough](docs/guides/folder.md) · [Connect an assistant](plugins/README.md)

## Install

Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. [Back up the ledger first](docs/reference/cli.md#handfest-transition-ledger---ledger-path), and record revocations signed meanwhile before work resumes.

On Linux, macOS or Windows with WSL2, install [Rust](rust-toolchain.toml) and run `cargo build --release --locked` from the repository root. Add the `target/release` directory to your `PATH` to use all five programs.

The [quickstart](docs/guides/quickstart.md) covers installation with Cargo, hardware keys and remote setups. Check [distribution status](docs/status.md#6-distribution--packaging-channels) for other installation options.

## For developers

Use [`handfest-mcp`](docs/reference/cli.md#3-handfest-mcp) for MCP tools, [`handfest-exec`](docs/reference/cli.md#4-handfest-exec) for commands or [`handfest-http`](docs/reference/cli.md#5-handfest-http) for HTTP services. All three use the same permission rules and store decisions in a tamper-evident SQLite log.

<details>
<summary>See a complete mandate and how to cancel it</summary>

This example lets a coding assistant merge up to five proposed changes in an eight-hour window. The changes must come from the named author and pass automated checks.

```text
HANDFEST v1
FROM human "valentin" (key: ed25519:20878a2280cb1c42f1f68a3d8e03e82f077101ea40598d9db31f40af9129ffec)
TO agent "brokkr:dispatcher" (key: ed25519:30895b578c396ce8b2d642325df51159875e1c8270cf2194bf8ebbc5a85a11c1)
DELEGATION max 1 hop
ALLOW git.pr.merge
ON repo "feedback-loop-ai/*"
WHERE context.time >= 2026-11-28T08:00:00Z
  AND context.time < 2026-11-28T16:00:00Z
  AND resource.author == "valentin"
  AND resource.ci_status == "passing"
LIMIT 5 calls
```

To end that permission early, the signer identifies the mandate and sets a cutoff time.

```text
HANDFEST REVOKE v1
BY human "valentin" (key: ed25519:20878a2280cb1c42f1f68a3d8e03e82f077101ea40598d9db31f40af9129ffec)
TARGET mandate sha256:86e8d2d0ccf2e1dfe0a1e8647c52bb0ac67ab5b351f2a42e62da91b198fa46bd
EFFECTIVE 2026-11-28T09:15:00Z
REASON "Agent session ended early"
```

</details>

---

## Read Next

* **[Product brief](docs/product-brief.md)** — what works today, what you have to trust, open limits and the five milestones
* **[Product backlog](backlog/README.md)** — v0.1 and v0.2 milestones, epics, stories and [GitHub project](https://github.com/orgs/feedback-loop-ai/projects/1)
* **Guides:** [`docs/guides/README.md`](docs/guides/README.md) — task map, and [`docs/guides/quickstart.md`](docs/guides/quickstart.md) — full 60-second setup (YubiKey, `handfest-approver` `systemd --user` service, revocation, witnessing, and harness wiring)
* [CLI reference](docs/reference/cli.md) · [Trust policy](docs/reference/trust-policy.md) · [Architecture](ARCHITECTURE.md) · [Supported features](docs/status.md)
* [Specifications](specs/README.md) · [Test evidence](specs/assurance.md) · [Formal grammar](specs/grammar.ebnf) · [Engineering standards](docs/house-rules.md)

## Research

**We’re looking for an arXiv endorser.** These two manuscripts by Valentin Yanakiev are not yet on arXiv. If you’re [eligible to endorse](https://info.arxiv.org/help/endorsement.html) an author in Cryptography and Security (`cs.CR`) and would like to help, please [let us know on GitHub](https://github.com/feedback-loop-ai/handfest/issues/new?title=Handfest%20arXiv%20endorsement).

- [**Executable Ricardian Mandates**](docs/paper/handfest-ricardian-mandates.pdf) explains how the rules a person signs become the rules the software enforces. [Source and build instructions](docs/paper/README.md)
- [**From Ricardian Mandates to Hardware-Backed Enforcement**](docs/paper2/handfest-systems-ceremony.pdf) covers hardware keys, revocation and ways to verify the decision history. [Source and benchmarks](docs/paper2/README.md)

[Related research](docs/research/README.md) · [Bibliography](docs/paper/references.bib)

## License

Choose either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE).

---

<p align="center"><sub>Part of <a href="https://github.com/feedback-loop-ai">Feedback Loop AI</a></sub></p>

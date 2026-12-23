# HF-106 interfaces

## Interface

### Packet blocks

The packet is Markdown. A fence starts at column 0 with three backticks and ends with a line of exactly three backticks. These three info strings are the whole set.

| Info string | Content |
| --- | --- |
| `sh packet:<id> tools:<name>,<name>` with an optional final `network` | Commands run as one `bash` script from the repository root |
| `expect:<id>` | One rule per line: `<count> <prefix>`. Exactly `count` output lines start with `prefix` |
| `text` | Prose or a template. Never run |

An `<id>` matches `[a-z0-9-]+` and is unique. `count` is a positive integer. An offline command needs exactly one `expect` block with at least one rule. A network command may have one. It documents what the reviewer should see.

Illustrative shape:

````text
```sh packet:corpora tools:cargo,cc
cargo test --offline --locked -p handfest-anchors --test p256_conformance -- --show-output
```

```expect:corpora
1 HF105 {"check":"p256_conformance_nist_sigver","counts":{"accepted":3,"declared":15,"executed":15,"refused":12,"unsupported":0}}
```
````

### Required commands

| ID | Command | Expected | Rules |
| --- | --- | --- | --- |
| `fetch` (network) | `cargo fetch --locked` | exit 0 | optional |
| `reviewed-files` | `sha256sum --check --strict` over one here-document of the [reviewed files](../data-model.md#reviewed-files), with no second operand | one `<path>: OK` per file | 42 |
| `toolchain` | `cargo --version`, `rustc --version` | `cargo 1.98.0 ` and `rustc 1.98.0 ` | 2 |
| `corpora` | `cargo test --offline --locked -p handfest-anchors --test p256_conformance -- --show-output` | the NIST line above; `p256_conformance_wycheproof_p1363` with 173, 262, 241, 68, 21 and `p256_conformance_fixture_integrity` with 5, 5, 5, 0, 0 (accepted, declared, executed, refused, unsupported); `test result: ok. 28 passed; 0 failed; 0 ignored;` | 4 |
| `primitive` | `cargo test --offline --locked -p handfest-anchors --lib -- --exact` with the five `p256::tests::` names | `test result: ok. 5 passed; 0 failed; 0 ignored;` | 1 |
| `adapter-ssh-sk` | the same package with `--lib ssh_sk_p256::tests::p256_conformance_ssh_sk -- --exact --show-output` | summary 2, 4, 4, 2, 0 and `test result: ok. 1 passed; 0 failed; 0 ignored;` | 2 |
| `adapter-webauthn` | the same with `webauthn_p256::tests::p256_conformance_webauthn` | summary 1, 6, 6, 5, 0 and one passed | 2 |
| `evidence` | `cargo test --offline --locked -p handfest-anchors --lib -- --exact ssh_sk_p256::tests::hf107_ssh_sk_p256::hf107_ssh_sk_p256_human_org_attributed_flags_binding_and_namespaces webauthn_p256::tests::hf107_webauthn_p256::hf107_webauthn_human_org_attributed_pinned_custom_origin_and_flags` | `test result: ok. 2 passed; 0 failed; 0 ignored;` | 1 |
| `mcp-revocation` | `cargo test --offline --locked -p handfest-mcp --test p256_revocation_conformance` | one passed | 1 |
| `duplicate-versions` | `awk -F'"' '/^name = /{print $2}' Cargo.lock \| sort \| uniq -d \| paste -sd, -` | `getrandom,syn` | 1 |
| `owner-decision` | `grep -Fx` for each of the three [decision lines](../data-model.md#owner-decision-lines) in the record, then `awk` to count the lines starting `Owner decision` | the start of each line once, and `decision-lines 1` | 4 |
| `nist-upstream` (network) | Download the CAVP archive into a `mktemp -d` directory, check SHA-256, and `cmp` the `186-4ecdsatestvectors/SigVer.rsp` member read with `python3 -I` | exit 0 | optional |
| `wycheproof-upstream` (network) | `curl` the corpus and `LICENSE` at commit `c0cfeee0654850a5f407628a00381e6e685227cd` and `cmp` | exit 0 | optional |
| `upstream-statements` (network) | `curl` the `p256` `README.md` and `Cargo.toml` at commit `27e62fdf973ef5f1b0a81d4577bec0aa323cde5f` and check the two copy digests that the packet lists under its public sources | exit 0. A mismatch withdraws the statements drawn from the copy | optional |
| `crate-archives` (network) | `curl` the 0.14.0 and 0.13.2 archives from `https://static.crates.io/crates/p256/` and check the index checksums | exit 0 | optional |

Ten commands are offline and five are network. `Rules` is the number of lines in an offline command's `expect` block.

The NIST archive URL and every fixture digest are in the [HF-105 sources](../../../docs/reference/p256-conformance.md#sources). The packet repeats the values, so it stands alone. Downloads use `curl --fail --location --proto '=https'`, are never executed and are written only to a new temporary directory.

The packet also states: clone and checkout steps, the revision from `git log -1 --format=%H -- docs/reference/p256-review-packet.md scripts/check-review-packet.py`, the base commit `0be4a6717802d36d081f94afcf433a07ac9ec063`, review scope and open questions, Rust 1.98.0 and the declared minimum 1.89, no crate features selected, Linux x86_64 as the only internally tested platform, what the commands do not cover, and the report fields.

The open questions are at least: arithmetic carries, reductions and constants; exceptional cases of point addition and doubling; `x_R` at or above `n`; SEC1 and scalar validation; SSH mpint and DER strictness; the two S forms accepted by SSH-SK; the constant-time comment; the signed transcript each adapter builds, and the returned evidence: does each adapter record only what its signature check established, and does the binding digest tie it to the exact envelope and assertion? The attach functions trust the verifier callback they are given.

The packet names the excluded called code and the excluded tests exactly as the [data model](../data-model.md#reviewed-files) does. It says that the commands run only part of the tests in the reviewed set, and that none of them runs `crates/handfest-anchors/tests/webauthn_p256_tests.rs` or the signer tests. It says that `owner-decision` checks the project's record and tells a reviewer nothing about the verifier, and that the review it asks for is still open under the v0.1 decision.

### Runner

`python3 scripts/check-review-packet.py [--repo DIR]`, where `DIR` defaults to the repository holding the script. The packet path is fixed at `docs/reference/p256-review-packet.md`.

#### Execution

Clone `HEAD` of `DIR` with `--no-hardlinks` into a new temporary directory and read the packet from the clone. Git runs with `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=/dev/null`. Each block runs as `bash --noprofile --norc -e -u -o pipefail -c <block>` with standard output and error merged, `LC_ALL=C`, `CARGO_NET_OFFLINE=true`, `CARGO_TERM_COLOR=never`, `RUSTUP_AUTO_INSTALL=0` and `CARGO_TARGET_DIR` inside the temporary directory. The runner inherits the umask. Every block is attempted, so one failure does not hide another.

#### Output

One line per command in packet order, then a summary.

```text
PASS <id>
FAIL <id>: exit status <n>
FAIL <id>: expected <count> line(s) starting '<prefix>', found <m>
NOT-VERIFIED <id>: needs network
NOT-VERIFIED <id>: tool '<name>' not available
SUMMARY passed=<n> failed=<n> not_verified=<n> revision=<sha> umask=<four octal digits>
```

On the delivered packet with every tool present the counts are `passed=10 failed=0 not_verified=5`.

The last 40 output lines of a failed command go to standard error. A digest failure names the file there.

| Exit | Meaning |
| --- | --- |
| 0 | Every offline command ran and passed. Network commands are listed as not verified |
| 1 | A command failed, or the packet or repository was refused |
| 2 | Nothing failed, and at least one offline command lacked a tool |

#### Refusals

Each prints `REFUSED: <reason>` and exits 1 without running a command: not a Git repository or clone failure; packet absent from committed content; any committed symbolic link, anywhere in the tree; unterminated, indented or tilde fence; unknown info string, including an untagged or plain `sh` fence; malformed or duplicate id; missing `tools`; duplicate or orphan `expect`; offline command without rules; malformed rule or count below 1; no offline command.

The link refusal reads the clone's index (`git ls-files --stage -z`) and prints `REFUSED: <path> is a committed symbolic link` for the first entry of mode `120000`. It runs after the existing packet check, whose message `REFUSED: <packet path> is not a committed file` is unchanged for a packet that is itself a link, and before the packet is read.

#### Trust boundary

The runner executes the shell blocks of committed content. The filtered environment is not a sandbox: a block runs as the caller, with the caller's `HOME`. Run it only on a revision you are willing to execute.

### Runner tests

`python3 scripts/test-review-packet.py` uses `unittest`.

- Temporary repositories cover each exit code, each output line form and each refusal with its exact message; a committed file altered under `sha256sum`; an uncommitted edit that must not reach the clone; a network block that would leave a marker and must not run; a missing tool; a canary variable that must not reach a command.
- One inventory check reads a packet with the runner's parser and requires exactly the ten offline ids and five network ids of [Required commands](#required-commands), the number of rules of each offline id, and the 42 paths of the [reviewed files](../data-model.md#reviewed-files) in the `reviewed-files` here-document. The expected lists are written out in the test file and are read from neither the packet nor `specs/`. A difference names the id or path. A test applies the check to the real packet.
- Symbolic links: a committed `docs/reference` and a committed `docs`, each a link to a directory outside the repository that holds a passing packet; a link to a directory inside it; and a linked file that a block reads. Each must be refused with the link's path and run nothing. Without the refusal these runs pass, so the tests fail.
- Dropped reviewed file: the real `reviewed-files` block and its rules, taken from the packet, run in a temporary repository holding copies of the 42 files. For each path in turn its digest line is removed and its rule kept. The run must fail with `expected 1 line(s) starting '<path>: OK', found 0`.
- Owner decision: the real `owner-decision` block run the same way against copies of the record. The unchanged copy passes. A removed or altered decision line, another date, another scope, altered quoted text, a removed limits sentence and a second `Owner decision` line each fail with `FAIL owner-decision`.
- Network blocks: each one other than `fetch` is run with plain `bash`, a stub `curl` that returns wrong downloads, and must exit 1 naming the mismatch. This test exists and stays.
- `PacketControls` clones this repository and commits one damage at a time. It runs the whole packet on four, each of which must exit 1 and name the item: the `primitive` command replaced by `false`; a line added to `p256.rs`; a line added to `json_num.rs`; and `"accepted":3,` changed to `"accepted":4,`. It applies the inventory check to eight, each of which must fail and name the item: the `corpora` block and its `expect` removed; the same two turned into `text` fences; one rule removed from `corpora`; the `p256.rs` digest line removed with its rule; the `p256.rs` digest line renamed to `p256_tests.rs`; the `json_num.rs` digest line removed with its rule kept; the `fetch` block removed; and the `fetch` block renamed. The restored clone must pass the inventory check and exit 0. The `json_num.rs` case is the earlier case that removed the separate line: it now removes the line in the list and expects the same message. The four full runs and the restored run need Cargo and the populated cache, and fail without them.

Test commits use `user.name=packet-test` and `user.email=none`.

## Compatibility

No product interface, wire format, error, receipt, configuration or ledger schema changes, and nothing migrates. The two scripts and two documents are this story's own and are not on `main`. They do not join CI, the release workflow or `cargo test`. The revised packet replaces the one at `eea207e`, whose digests no longer match. The runner now refuses a repository that holds any committed symbolic link. There is none today.

The runner needs Linux with Python 3, `git`, `bash`, GNU coreutils, `awk`, `grep`, the pinned toolchain and a C compiler and linker, which the bundled SQLite of the MCP check needs. Each Cargo command therefore declares `tools:cargo,cc`. A build environment that depends on a variable outside the list above fails rather than passes. Other platforms are not tested. A reviewer without the runner can execute each block by hand and compare the rules.

The expected lines depend on the `HF105` output format of the existing tests and on libtest's summary line. A change to either, or to a reviewed file, fails the runner and calls for a new packet revision.

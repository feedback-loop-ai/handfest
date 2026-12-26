# Release checklist

For the operator who tags a v0.1 release. It says what the release run does by itself, what a machine tested before, and what only a person can do. The [rehearsal record](release-rehearsal.md) holds the results and the verdict. It is about `v0.1.0`; [what was repeated for `v0.1.1`](#checks-for-v011) is below. The [release notes](../releases/v0.1.1.md) hold the known limits.

**Do not set `HANDFEST_APT_SIGNING_KEY` for a v0.1 release.** The key is the switch: with it, the run publishes APT and DNF repositories, and these releases ship without them.

## What a pushed tag does

A pushed `v*` tag starts [release.yml](../../.github/workflows/release.yml). Its six jobs run in this order. The last two do not wait for each other.

### `verify`

Checks that the tag is `vX.Y.Z` or `vX.Y.Z-suffix` and equals the workspace version. Then it runs format, Clippy, the workspace tests with all features, the hook tests and the packaging suite.

- Published: nothing.
- Half done: nothing. The tag exists.
- To do: if a test failed on a busy runner, read the log before you start the job again. For a real defect, delete the tag, correct `main` and tag the new commit.

### `build`

Runs once for each of Linux x86-64, Linux arm64, macOS arm64 and macOS x86-64. It builds the five programs, writes the archive and, on Linux, the `.deb` and `.rpm` files, which come from no signed repository. It then attests the archive and the packages, and uploads all files as a workflow artifact.

- Published: provenance attestations of the platforms that finished. There is no release yet.
- Half done: if one platform fails, the others still finish. Their artifacts and attestations exist, and `publish` does not start.
- To do: start only the failed job again. If the cause is in the source, delete the tag and tag a corrected commit. The attestations of the old commit stay and do no harm.

### `publish`

Checks out the tagged tree, collects the files, compares every checksum, writes `SHA256SUMS` and creates the public GitHub release with the notes `docs/releases/<tag>.md`. Without such a file GitHub generates the notes. A tag with a suffix gives a pre-release, and the run ends here.

- Published: the release with all files, for everyone, from this moment.
- Half done: if the upload breaks off, a release can exist without all files. `signing-key`, `pages` and `tap` do not start.
- To do: compare the files of the release with `SHA256SUMS`. A repeated job fails at `gh release create` when the release exists. Delete the incomplete release, keep the tag, and start the job again.

### `signing-key`

For a stable tag it looks whether the repository secret `HANDFEST_APT_SIGNING_KEY` is set. It has no permission and runs one step.

- Published: nothing.
- Half done: nothing. The release is public and complete.
- To do: for a v0.1 release expect the notice that the signed APT and DNF repositories are left out. The run still ends green.

### `pages`

Runs only when the key is set. It builds and signs the APT and DNF repositories and deploys them with the pages index of the tagged tree.

- Published: without the key, nothing: the job is skipped. With the key, the site is replaced at its last step.
- Half done: with a key that cannot be imported or cannot sign, with Pages switched off, or with an environment `github-pages` that admits no tags, this job and the run are red **although the release is already public**. Nothing unsigned is published, and an earlier site stays as it was.
- To do: the release needs no repair. Correct the key, the Pages setting or the environment and start only this job again. Or remove the key and start `signing-key` again, and `pages` is left out.

### `tap`

For a stable tag it writes the checksums of the release into the Homebrew formula and opens a pull request in the tap repository, if `HANDFEST_TAP_TOKEN` is set.

- Published: with the token, a pull request. Nobody gets the formula before it is merged. Without the token, nothing: the job warns and ends green.
- Half done: if it fails, the release is public and Homebrew does not offer it. A branch can exist in the tap without a pull request.
- To do: correct the token and start only this job again, or run `packaging/bump-from-sums.sh` and open the pull request by hand. This also applies when the token was absent.

### Cases after the release is public

| Case | Run | What is missing | What to do |
| --- | --- | --- | --- |
| No signing key (planned for v0.1) | green, with a notice | APT and DNF, as decided | nothing |
| Signing key set, but unusable | red at `pages` | the repositories | remove or correct the key, start again |
| Signing key only in the `github-pages` environment | green, with the notice | the repositories | make it a repository secret |
| No tap token | green, with a warning | the Homebrew pull request | open it by hand |
| Unusable tap token | red at `tap` | the Homebrew pull request | correct the token, start `tap` again |
| Earlier repositories exist, and the key is gone | green, with the notice | the new version in them | they stay as they were; tell their users |

In each case the release itself is complete.

## The three groups

Every check stands in one group.

### Tested by a machine here

`python3 scripts/release-matrix.py --out <directory> --tmpdir /dev/shm --tmpdir <directory on disk>` runs all of these once. The record says which passed. **An item that it reports as `not run` was tested by nothing.**

| Item | What it shows |
| --- | --- |
| `test` | The workspace tests with default features, with temporary files in memory and on disk |
| `test-all` | The same with all features |
| `fmt` | Format |
| `clippy` | Clippy with default features |
| `clippy-all` | Clippy with all features |
| `core-host` | Core builds without default features |
| `core-thumb` | Core builds for a bare-metal target |
| `core-clippy` | Clippy on core without default features |
| `core-test` | Core tests without default features |
| `rustdoc` | The documentation of all nine crates has no warning |
| `repro-programs` | Two builds in separate directories give equal programs |
| `repro-archives` | Equal programs give equal archives |
| `repro-packages` | Unsigned `.deb` and `.rpm` files for amd64: equal builds, contents and local indexes |
| `hooks` | Hook and plugin tests, except the rows with real mounts |
| `hooks-mounts` | The placement tests with real mounts. Not run where the machine refuses them |
| `installed-guidance` | Installed instructions under a short and a long temporary path |
| `packaging-022-plain` | The packaging suite with umask 022 |
| `packaging-022-signing` | The same with a git configuration that signs commits |
| `packaging-077-plain` | The packaging suite with umask 077 |
| `packaging-077-signing` | The same with a git configuration that signs commits |
| `channels` | One result for each of the six channels, with synthetic files |
| `workflow` | The workflow's own steps: tags, archive, checksums, notes, signing key and tap token |
| `bootstrap` | Installation and first use in a default and in a chosen home |
| `release-concerns` | Git work trees, conflicts, paths and parallel `init` calls |
| `package-core` | The extracted Cargo package of core builds and passes its tests |
| `package-anchors` | The same for anchors, with the packaged core |
| `observations` | The 23 core and 16 release observations, and the tests of the observations that earlier records left for this story |
| `sizes` | File size limits |
| `deny` | Licences, duplicate versions, sources and advisories |
| `dependency-policy` | The dependency check fails when it must |
| `retrospec` | The retrospective records |
| `packet` | The P-256 review packet |
| `documents` | This checklist, the release notes and what the documents offer |
| `brief` | The product brief |
| `spec-delivery` | The delivery specifications |
| `story-documents` | The document checks of the v0.2 stories |
| `matrix-rules` | The matrix fails when it must |

About `repro-packages`: the real `build` job builds the packages, but it does not build them twice, and without the signing key nothing indexes them. If the record says `not run`, run `python3 scripts/release-matrix.py --only repro-packages` on a machine that has the named tools.

### Shown only by the real run

| Check | Where to look |
| --- | --- |
| Build and tests on GitHub's runners | `verify` and `build` are green |
| macOS on both processors | The two macOS builds are green |
| Linux on arm64 | The arm64 build is green |
| Download of the packaging tool | The Linux builds are green |
| Provenance attestation | `gh attestation verify <file> -R feedback-loop-ai/handfest` for each archive and package. `SHA256SUMS` has no attestation |
| Public release with its notes | The release page shows the known limits |
| Notice about the missing key | `signing-key` shows it, and `pages` is skipped |
| GitHub Pages | Not for v0.1. Later, the deployed site |
| Homebrew pull request | `tap` opened it, or warned |
| Installation of the CI dependency tool | The `Dependency policy` job of `main` is green |

### Done by a person

| Duty | When |
| --- | --- |
| Read the verdict and the open findings of the [record](release-rehearsal.md) and decide | before the tag |
| Choose the commit on `main`, and confirm that both CI jobs are green for exactly this commit | before the tag |
| Compare each machine label of `release.yml` with [GitHub's list](https://github.com/actions/runner-images#available-images). A build for a retired label never starts, and then nothing is published | before the tag |
| Repeat `cargo-deny --locked --all-features check licenses bans sources advisories` with fresh advisory data | before the tag |
| Confirm that `HANDFEST_APT_SIGNING_KEY` is not set: not as a repository secret, not as an organization secret shared with this repository, and not in the `github-pages` environment | before the tag |
| Try the terminal prompt once, as described below | before the tag |
| Create and push the tag | the release |
| Run `packaging/bump-from-sums.sh` with the published `SHA256SUMS` and merge the new checksums | after the release |
| Publish the package definition in the AUR | after the checksums |
| Merge the Homebrew pull request | after `tap` |
| Install from each channel on a real machine of each platform, and record both kinds of evidence | after publication |
| Decide on an independent review of the P-256 verifier | after v0.1 |

## Checks for v0.1.1

Performed on 26 December 2026 at `b945fb7f3fc4db8a1b993caed312f60302d00463` on one Linux x86-64 machine. After it only documents changed.

| Check | Result |
| --- | --- |
| Complete release matrix | 37 of 39 items passed at once. `hooks-mounts` was not run, because this machine refuses real mounts |
| `repro-packages` | Failed first: the RPM tool had no database directory and wrote that into its output, as in the [first rehearsal](release-rehearsal.md). It passed with one, at the same commit |
| Terminal prompt | An agent ran the steps below in tmux, and every expected result came |

The duties under [Done by a person](#done-by-a-person) that come before the tag have to be repeated for each release.

## Trying the terminal prompt

**State: performed for `v0.1.0` on 26 December 2026, by an agent and not by a person.** At the request of the operator, the agent ran the steps below in two tmux panes at `6217ff6b31a104f92788c91844d51e7c56ecb4d4`, and every expected result came. The trial uses synthetic keys only.

1. Build the programs in the checkout and open two terminals in it. In the first one run:

   ```bash
   cargo build --release --locked --all-features --bins
   export PATH="$PWD/target/release:$PATH"
   export T="$(mktemp -d)"
   export HANDFEST_HOME="$T/home"
   principal="$(handfest keygen --out "$T/principal.json")"
   agent="$(handfest keygen --out "$T/agent.json")"
   printf 'HANDFEST v1\nFROM human "Trial Person" (key: %s)\nTO agent "trial-agent" (key: %s)\nDELEGATION max 0 hops\nALLOW note.read\nON note "trial"\nLIMIT 1 call\n' "$principal" "$agent" > "$T/draft.hf"
   echo "$T"
   handfest-approver --prompt tty --key "$T/principal.json" --socket "$T/approver.sock"
   ```

   Expected: the directory, then one line that begins with `handfest-approver listening on`.

2. In the second terminal, set `T` to the directory that the first one printed, and ask:

   ```bash
   export T=<printed directory>
   export HANDFEST_HOME="$T/home" PATH="$PWD/target/release:$PATH"
   handfest request --socket "$T/approver.sock" --mandate "$T/draft.hf" --valid-from 2026-12-01T00:00:00Z --valid-until 2027-12-31T00:00:00Z --out "$T/signed.json"; echo "exit $?"
   ```

3. The first terminal shows the mandate and `Typing is not shown. Only one answer is read, and only yes approves.` About one second later it asks `Approve and sign this mandate? [yes/N]:`. Wait for the complete question, type `yes` and press Enter. What you type is not shown.

   | Terminal | Expected for `yes` |
   | --- | --- |
   | First | `Accepted. The mandate above is approved for signing.` |
   | Second | One line `sha256:...` and `exit 0`. `$T/signed.json` exists |

4. Delete `$T/signed.json`, run the request again and answer `n`.

   | Terminal | Expected for `n` |
   | --- | --- |
   | First | `Not approved: operator denied request. Nothing was signed.` |
   | Second | `error: signing request denied: operator denied request` and `exit 1`. `$T/signed.json` does not exist |

5. End the approver with the interrupt key. Type something in that terminal: it must be shown again. Then run `rm -rf "$T"` and close both terminals.

Any other result means that the release is not ready. Write down what each terminal showed. The [terminal prompt reference](cli.md#terminal-prompt) lists the other answers.

## Switching APT and DNF on

For a release after v0.1, follow [the steps of the packaging page](../../packaging/README.md#switching-apt-and-dnf-on). The key has to be a repository secret.

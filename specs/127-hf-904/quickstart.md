# HF-904 verification quickstart

## Setup

Use the approved implementation checkout, Bash, Python 3.11 or newer and the Rust toolchain pinned in `rust-toolchain.toml`, with dependencies already cached for local runs. The focused test creates and removes its own disposable homes. Execute the real installer and only the explicitly reviewed, byte-verified fixture blocks defined in [what runs in tests](#what-runs-in-tests). Inspect all generated command vectors as decoded data with an independent test parser. Never start a harness or execute a generated action. The separate fixed parser and read-only audit probes invoke the fixture binary directly with synthetic inputs. It uses a decoy default home and a distinct selected home, including a fixture where a symlink followed by a parent component resolves physically to a different directory from the CLI's lexical interpretation. The test exercises the documented JSON validator on synthetic profiles, decodes configuration and checks the Bash input primitive in isolation. It uses no existing home configuration, production ledger, signer or network service. Run it from the repository root. The installer trials also need `find` and `stat` on the restricted PATH, and the [reserved record trials](#reserved-reader-record-trials) need Linux `inotify`.

The installation trials live in four modules of the [proof layout](contracts/README.md#proof-modules). The hook suite starts these and the operator modules.

```bash
for module in test-installed-guidance test-installed-reader test-installer-refusals test-reserved-record; do
  python3 -I "plugins/tests/$module.py" || break
done
```

For the historical negative control use the prior attempt’s installer pin `f49a673035cf1cc217d08e74ba1a41781357225f`. It includes the old installer and both old skill sources. The current prepare pin identifies the amended planning draft. Extract the baseline plugin tree outside the checkout. The optional argument of `test-installed-guidance.py` and `test-reserved-record.py` asks each to run the same selection comparison on that actual older installation after the current cases. It requires the expected legacy mismatches before returning success. Without the argument the reserved record module still runs every [reserved record trial](#reserved-reader-record-trials) on a constructed home, and reports the historical variant and the 5403C11 legacy control as not run. It never prints a passing line for a control that did not run.

```bash
(
  set -euo pipefail
  legacy_tree="$(mktemp -d)"
  trap 'rm -rf -- "$legacy_tree"' EXIT
  git archive f49a673035cf1cc217d08e74ba1a41781357225f plugins |
    tar -xf - -C "$legacy_tree"
  python3 -I plugins/tests/test-installed-guidance.py "$legacy_tree"
  python3 -I plugins/tests/test-reserved-record.py "$legacy_tree"
)
```

Run the hook, packaging and Rust regressions at the repository root in an isolated offline build environment. Start with a trusted Bash and system tools, a preinstalled pinned compiler with Clippy, rustfmt and the thumbv7em-none-eabihf standard library, a trusted existing Brokkr executable compatible with the repository recipes, and the locked public crates.io sparse registry index and archive cache already available. Prepare that cache from public dependencies only. The block copies just those two directories into each gate, including packaging because its bootstrap builds the CLI. Keep private registries, Cargo configuration, credentials, agents, services and real home data outside the fixtures. Record the compiler and cache provenance, private environment, commands, revision, status and any skipped host prerequisite per gate. These regressions may generate disposable software keys for their synthetic fixtures. They run separately from the inert handoff trials. The [hook suite](../../plugins/tests/test-hooks.sh) builds the two binaries from this checkout. The [packaging suite](../../scripts/test-packaging.sh) uses synthetic releases and stub downloads. Repeat in Bash from the same directory if any stage must be rerun.

```bash
(
  set -euo pipefail
  compiler="$(rustup which rustc)"
  bin_dir="${compiler%/*}"
  registry="${CARGO_HOME:-$HOME/.cargo}/registry"
  for tool in cargo rustc clippy-driver cargo-clippy rustfmt cargo-fmt; do
    test -x "$bin_dir/$tool"
  done
  "$compiler" --version | grep -q '^rustc 1\.98\.0 '
  suite="$(mktemp -d /tmp/h.XXXXXXXX)"
  trap 'rm -rf -- "$suite"' EXIT
  umask 022
  brokkr_bin="$(type -P brokkr)"
  test -n "$brokkr_bin" && test -x "$brokkr_bin" || exit 1
  brokkr_bin="$(realpath -e -- "$brokkr_bin")"
  test -f "$brokkr_bin" && test -x "$brokkr_bin" || exit 1
  mkdir "$suite/tools"
  ln -s -- "$brokkr_bin" "$suite/tools/brokkr"
  for gate in hook package rust; do
    base="$suite/$gate"
    mkdir -p "$base/home" "$base/cargo/registry" "$base/t"
    for kind in cache index; do
      source_dir="$registry/$kind/index.crates.io-1949cf8c6b5b557f"
      test -d "$source_dir" && test ! -L "$source_dir" || exit 1
      links="$(find "$source_dir" -type l -print -quit)"
      test -z "$links"
      mkdir "$base/cargo/registry/$kind"
      cp -R "$source_dir" "$base/cargo/registry/$kind/"
    done
    printf 'Private offline gate %s\n' "$gate"
    env -i HOME="$base/home" TMPDIR="$base/t" LANG=C.UTF-8 \
      CARGO_HOME="$base/cargo" CARGO_TARGET_DIR="$base/target" \
      CARGO_NET_OFFLINE=true PATH="$bin_dir:$suite/tools:/usr/bin:/bin" \
      /bin/bash --noprofile --norc -seu -o pipefail -- "$gate" <<'GATE'
case "$1" in
  hook)
    bash -n plugins/install.sh
    bash -n plugins/profile-reader.bash
    bash -n plugins/tests/test-hooks.sh
    bash plugins/tests/test-hooks.sh
    ;;
  package)
    messages="$TMPDIR/build.jsonl"
    cargo build --locked --offline --bin handfest \
      --message-format=json-render-diagnostics >"$messages"
    binary="$(python3 -I - "$messages" "$CARGO_TARGET_DIR" <<'PY_BIN'
import json, os, stat, sys
from pathlib import Path
with Path(sys.argv[1]).open(encoding="utf-8") as stream:
    artifacts = [obj for obj in map(json.loads, stream)
                 if obj.get("reason") == "compiler-artifact"
                 and obj["target"]["name"] == "handfest"
                 and "bin" in obj["target"]["kind"]]
if len(artifacts) != 1 or not artifacts[0].get("executable"):
    raise SystemExit("missing or ambiguous CLI")
binary = Path(artifacts[0]["executable"])
target = Path(sys.argv[2]).resolve(strict=True)
if (not binary.is_absolute() or binary.name != "handfest"
        or binary.resolve(strict=True) != binary or target not in binary.parents
        or not stat.S_ISREG(binary.stat().st_mode) or not os.access(binary, os.X_OK)):
    raise SystemExit("invalid CLI location")
print(binary)
PY_BIN
)"
    test -n "$binary" && test -x "$binary" || exit 1
    sha256sum -- "$binary" >"$TMPDIR/cli.sha256"
    cat "$TMPDIR/cli.sha256"
    HANDFEST_BIN="$binary" bash scripts/test-packaging.sh
    sha256sum --check -- "$TMPDIR/cli.sha256"
    ;;
  rust)
    brokkr --version
    python3 -I scripts/test-spec-delivery.py -v >"$TMPDIR/workflow.log" 2>&1 || {
      cat "$TMPDIR/workflow.log" >&2
      exit 1
    }
    cat "$TMPDIR/workflow.log"
    if grep -F 'skipped' "$TMPDIR/workflow.log"; then exit 1; fi
    grep -Fxq 'OK' "$TMPDIR/workflow.log"
    grep -Eq 'test_resolved_recipes_compile .* ok$' "$TMPDIR/workflow.log"
    cargo check -p handfest-core --no-default-features --locked
    cargo check -p handfest-core --no-default-features --locked --target thumbv7em-none-eabihf
    cargo clippy -p handfest-core --all-targets --no-default-features --locked -- -D warnings
    cargo test -p handfest-core --no-default-features --locked
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo test --workspace --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    cargo test --workspace --all-features --locked
    ;;
  *) exit 1 ;;
esac
GATE
  done
)
```

Record the packaging build revision, executable path, SHA-256 and final comparison. As a provenance control use a clean disposable checkout of that revision. Place inert sentinel executables at the otherwise absent `target/release/handfest` and `target/debug/handfest`. Each records only its own invocation and exits with a distinct failure. Verify that neither ran during the intact packaging gate. In a separate control omit only the benchmark binary selection and require the release sentinel to trip the real benchmark, then remove that sentinel and require the debug sentinel to trip it. Preserve the test suite’s explicit leak-check stubs. Repeat the intact check with both sentinels. Missing, ambiguous or out-of-tree Cargo evidence must stop before packaging.

## First-use and publication controls

Use the installed reader and the documented publisher in the disposable homes. Observe the actual operations through test recorders. Keep the keys, consumer processes, and external services inert. A consumer handoff, a read-only formatter call and a file write are three distinct observations. Do not count a parser call as an evaluation.

- Run all the tab trials for the external signer hint through actual reader output. Compare the exact input and output bytes. Separately put a tab in the physical home behind a printable alias. Require empty stdout, the fixed path error, zero formatter calls and zero consumer calls. Restore the eligible physical home without changing the external hint.
- For first-ledger, vary arity, whole-value framing, physical paths and hint validity one at a time. Expect no parser calls on any such early refusal. With framing intact, independently fail the principal, profile agent and reviewed actor parser. Require one, two and three formatter calls respectively and no evaluation. Use a valid mismatching actor, require three successful parser calls, then the actor diagnostic with empty stdout and no evaluation or write. For the restored actor compare the three calls and their inputs on each validation pass, then the single permitted evaluation vector.
- At missing-profile bootstrap keep the ordinary database absent and place exactly one transaction companion or checkpoint in its checked state directory. Include a regular file, a dangling link, uncertainty and a late occupant after the initial checks. Require zero init arguments and zero writes, preserving all occupants. Repeat with the ordinary profile present for initial inspection and confirmed first use. Check the same lone and late checkpoint cases for the witnessed path with the ordinary inputs intact. Preserve every file on refusal. Restore freshness and require the exact handoff after fresh confirmation.
- For guided refresh and legacy upgrade start from valid established homes with known policy bytes. Remove only the active policy, including immediately before the installer handoff. Require zero installer calls, no replacement from the template, no changes to any other installed file, no operator setup and no fallback. Restore the same policy and verify its preservation through both successful procedures. Also verify the separate initial distribution installation on a genuinely new selection.
- In each independently established never-published fixture invoke the actual first-policy publisher using test-only I/O observations after exclusive creation. A positive short first write followed by completion must produce the exact reviewed bytes and successful close and readback. Separately force zero progress, failure after a prefix, a close error and a readback failure or mismatch. Check the private destination and exact observed bytes, including incomplete and apparently complete states. Require a reconciliation instruction, zero adoption, zero automatic retries, no second close and no second create, truncation or cleanup of the destination. Retain the file for explicit recovery. Use a new disposable home and confirmation for the restored success and verify one complete publication.
- For each example compare the operator’s draft destination with the derived signed final name. Use identical names under the same checked parent, an alternate spelling of that parent and an existing common inode. Include two absent names designating the same location. Require refusal before any write, formatter, request or adoption and verify the whole directory remains unchanged. Restore distinct names, inspect each private sibling and compare both published byte sequences independently.

## Expected results

- Every corrected installation points all three independently installed skills and the handoff to the selected home, even after changing working directory and clearing the override. Profile, public identity and decoded paths agree. Check each description and the body profile-selection prose independently of the fenced assignment and the rendered-source comparison. A description-only reversion fails in every custom-home destination. The prior installation yields three independently identified mismatches even with valid selected-home templates in that trial.
- With the selected profile removed and the default profile still present, inspect the installer and skill setup handoffs. In the eligible outside-worktree symlink/parent fixture, the documented `--dir` operand's CLI-resolved destination is the directory the installer created. A control that substitutes the raw selected spelling reaches the distinct lexical destination. A failed physical lookup prevents bootstrap. Compare paths before template adoption without running `handfest init` or creating keys and ledgers.
- The documented JSON validation runs before any decoded value is displayed or reaches Bash. Test separate JSON-escaped embedded LF and NUL values with nonempty prefixes and suffixes. Each yields a validation failure, zero bytes of value output, no Bash transfer and no command operand. Removing either check fails its corresponding test. Validated values containing both quote kinds, leading and trailing spaces, backslashes and shell metacharacters survive literal entry byte for byte. Require one intended argument per path and the complete selected KeyId per actor slot in adopted Codex and dsh configurations and applicable audit, revoke and hook examples. Inspect signing, verification and the human signer's authority at the affected hop.
- In the two-home trial, the three operator quickstart service-copy examples each name the selected installer-generated unit and the expected user-unit destination. Keep the default unit present and require the default-source control to fail.
- In Section 5, separately check Antigravity MCP, Claude Code MCP, Claude Code PreToolUse, Codex MCP and dsh MCP. Verify the selected generated template for each, its selected-profile actor source and its related mandate, ledger and policy inputs, including the shared live setup and the Claude hook path. With the default templates and profile still present, reverting the template or profile reference independently for each consumer must fail the corresponding comparison. Decode commands without running them, activating a service, launching an MCP tool or calling a signer.
- A repeat install preserves the active policy byte for byte and produces equal guidance and template bytes with the specified modes. Invalid installer inputs keep their original diagnostics and statuses. Full hook, packaging, formatting, Clippy and test commands pass on the verification revision.
- Record the revision, commands and observed results by acceptance criterion and original review finding, including the negative control for `5403C11`. Static checks establish argument identity and scope wording. The existing runtime suites cover enforcement behavior. The result is local fixture evidence and carries no live hardware or release-platform sign-off. [Traceability](plan.md#verification)

In the same isolated two-home test, run the [additional handoff trials](contracts/README.md#additional-handoff-trials). Record results for conflicting and escaped duplicate names and schema failures before output. Record hook refusal before export for each colon case, successful MCP decoding on the same home, and the separately decoded Qoder example with its five independent decoy controls, including the physical upstream directory.

Apply the [public profile trials](contracts/README.md#public-profile-conformance) with synthetic data. Report exact-field, both ID and import-isolation controls independently. Exercise both [GitHub configuration formats](contracts/README.md#github-examples-in-section-5) with the decoy and selected home present. Require independently decoded operands and rejection of either restored duplicate example.

For the canonical parsing check pass the fresh HANDFEST_BIN built by the hook suite, or locate the executable from the Cargo JSON artifact of a locked offline build of the handfest binary in this checkout when running the focused suite alone. Invoke only fmt on synthetic drafts under the temporary home. Verify all [refresh controls](contracts/README.md#adoption-from-a-new-shell) and [actor round trips](contracts/README.md#names-in-live-examples).

## Fresh shells and separate hosts

Use the [complete invocation](contracts/README.md#trusted-installer-in-a-later-shell) in a new unrelated working directory for both existing-installation paths. Decode all [Mode 3b](contracts/README.md#two-hosts-in-section-63) examples with synthetic host records and compare each operand independently. Require failures for every substituted host or default and success for the restored selection. Run no remote command.

## Foreground guidance

From a fresh later directory inspect the actual [macOS and WSL procedures](contracts/README.md#foreground-approvers) with default and custom selections. Compare the selected public inputs, state path and both endpoints for every branch. Retain each individual failing default substitution, a restored pass and the absence of real service or hardware activity. Treat this as a check of the documented commands. Record unsupported live platforms as unverified.

## Renderer and argument trials

- In addition to the three service copies decode the [manual Section 3 example](contracts/README.md#foreground-approvers) and compare the selected signer, state and socket with the Section 4 workflow for all override branches. Replacing just one operand at a time with the default must fail.
- Run the actual installer in temporary homes whose selected paths separately contain form feed, backspace, vertical tab, DEL and the remaining accepted C0 bytes. Include a literal backslash-u000c control, both quotes, a following hex digit and a non-ASCII character. Parse every real JSON and TOML output, including the settings command after both layers, and compare the exact original path in every operand. Decode the generated unit, assignment and handoff independently and check the same selection. Leave the optional service inactive. Repeat the three existing refusal trials. Omitting control escaping in JSON or TOML, double-escaping the inserted sequences or changing an untouched literal must fail independently.
- For every [human path operand](contracts/README.md#human-path-operands) use `-`, `--help`, `-draft file`, a leading-dash signer override, a leading-dash path with quotes, a path already beginning `./-` and an absolute control. Read each as literal test data and inspect the documented argument list with a fixed local option parser. Require the exact intended flag and operand, including the added prefix only when needed. Remove just the prefix guard and require rejection or wrong binding of the leading-dash case. Do not execute the displayed commands.

## Two-home staging and signer hints

- Follow [staging isolation](contracts/README.md#staging-isolation) against each installation independently. Require the previous default to remain outside every shared staging tree, including both existing and planned paths under aliases. Compare harmless directory markers before and after each refusal and retain a common-prefix sibling pass.
- For each [file-backed signer](contracts/README.md#stored-signer-hints) use an absolute synthetic path as the positive control. Replace just the hint with equivalent relative text. Require nonzero reader status, empty stdout and no transfer or command argument both inside the selected home and in an unrelated directory. Keep an independent OpenPGP fingerprint unchanged and a separate relative override in the literal-input trial. Accepting a relative hint for any one kind must fail. Use no real keys.

## Unix path bytes

Before each malformed trial run the actual installer for a separate valid selection under a disposable user home. Edit the fixture policy, then snapshot file names, modes and contents including all skills and generated templates. Supply a raw 0xff byte independently through the explicit directory, winning environment override, default home and the invocation directory of a relative selection. Exercise the invalid sequence classes in the [encoding rules](contracts/README.md#path-encoding-before-installation) and valid two-, three- and four-byte characters, in both C and available UTF-8 locales. Use byte operands and a byte-valued working directory. Assert the exact refusal before any write, the original snapshot unchanged and no partial target. Compare the entire disposable parent tree to catch new destinations. Separately prove valid explicit selection wins over an invalid unused override. A filesystem unable to create an invalid working directory must report that host case as unverified. Require this control on Linux where supported. Removing validation or checking only the unanchored option must fail.

- Check every public reader with mixed-case 16 and 40 digit fingerprints, each plain and with one terminal exclamation mark. Compare exact spelling. Reject a path, 15, 17, 39 or 41 digits, nonhex or non-ASCII text, extra whitespace and doubled punctuation separately with nonzero status, empty stdout and no transfer, adoption or use. Validate independent operator fingerprint inputs before command construction as well.
- For each [service adoption](contracts/README.md#signers-in-the-adopted-unit), use separate operator and service directories containing same-named empty fixture paths. In both service states decode the actual effective flag, operand and socket before the recorded initial start or restart. Expect the reviewed absolute file under the operator directory for relative overrides including a leading dash and an alias followed by a parent, preserve absolute input and valid fingerprints and cover the no-override fallback. Independently substitute a bare relative operand, a service-directory absolute decoy, the wrong flag or a damaged fingerprint. Require detection before any service change. Test failed directory capture and invalid prefix encoding as refusals. Use synthetic paths and command inspection only.

## Physical bootstrap controls

In all three installed skills and the installer handoff, check the [physical path procedure](contracts/README.md#bootstrap-path-validation) before rendering bootstrap. Use synthetic paths only. Decode the documented invocation as data and exercise its fixed path checks separately. Keep the parent shell's directory unchanged and the selected profile absent.

- Create a valid alias to an existing physical directory containing a lone byte FF. The alias lookup succeeds. A strict check of the resolved bytes must fail, yield a diagnostic with no raw path, and provide no init command or argument. Repeat for an invalid-byte principal file parent, an invalid-byte final name and physical directory names containing CR or trailing LF. Separately require refusal of a selected physical home with a tab. For a printable alias resolving to a physical directory containing form feed, run the real installer with the supported alias and no profile. Keep the rendered assignments exact. In every installed skill and the installer handoff, pass that same selection through the fixed bootstrap checks. Require the managed-path refusal, no path disclosure, zero init operands, no key creation or reuse and no profile change. Repeat with an additional control character and a printable sibling. Keep a valid external signer hint with its permitted tab separate. With valid sibling targets require the exact validated argument. Checking only the selected alias or silently replacing bytes must fail.
- Put distinct empty principal.pub fixtures in caller and other. Point caller/link to other/child and enter link/../principal.pub from caller. Exercise relative and absolute spellings for each file-backed bootstrap option, including a leading dash in a separate final filename. Compare the decoded argument, its file identity and the independent CLI component walk against the intended other/principal.pub. The resulting hint must leave the later no-override service choice on that exact file. An unconverted operand or early lexical collapse must select the caller decoy or fail the exact-path assertion. Compare the simulated stored hint in synthetic profiles, without opening the fixture or invoking init. Include plain relative, absolute, missing parent, empty final component, dot and dot-dot controls. Keep the OpenPGP fingerprint unchanged.

- In each file-backed bootstrap trial create an empty `-/principal.pub` under the caller and a distinct empty `principal.pub` under OLDPWD. Give CDPATH a decoy. Confirm a literal dash parent resolves to the caller's `./-`, produces a single absolute operand and preserves the intended identity in the decoded stored hint and no-override reuse from both working directories. Omitting the substitution must fail the exact operand check. Repeat with a literal tab independently in the external principal parent, its final name and both. Match every byte through simulated storage and the documented reader. A shared tab ban, trimming, field splitting or escaping the tab as two characters must fail these positive trials. Keep the selected-home tab refusal and no real signer access.

## Terminal and path regression checks

Run the actual documented encoder, reader, preview and invocation in a canonical pseudo-terminal with bounded waits and cleanup. Use only disposable directories and empty public-path fixtures. In an absolute legacy home include U+0015 followed by the absolute spelling of another disposable installation. Give both installations distinct profiles and markers. Show that a direct literal line can lose the prefix under canonical editing, without executing the installer on that result. Enter the ASCII record through the actual terminal, wait for the escaped preview, check its role and decoded bytes, and inspect both trees before sending CONFIRM on a fresh line. Repeat for the checkout. Verify that only the chosen installation is refreshed. Require zero invocations or writes after denial, truncated data, malformed hex, mismatched byte count, surplus input, missing terminator, failed directory or executable check and EOF. A replacement path supplied directly by the harness cannot stand in for this trial.

Include a valid home containing U+009B followed by a hex digit, U+0080 and U+009F, plus a literal escape-looking string and printable multibyte text. Capture every published assignment and installer display. Reject raw C0, DEL or C1 characters in printed paths, and decode each representation back to the exact selected UTF-8 bytes. Passing a raw C1 through the renderer and escaping just its second byte must each fail independently.

For each file-backed bootstrap option, add a physical parent with exactly two leading slashes and a symlinked version. Observe physical traversal first, then normalization and identity. Compare the exact final operand with the single-root representation from the independent CLI component walk, the synthetic stored hint and the selected file identity. A double-root form retained by Bash must fail the equality control even when it designates the same file. On a host that normalizes both spellings during traversal also inject a doubled result into the post-traversal helper. Distinct directory identity or failed validation must stop before use.

## Confirmation and file controls

- For each of legacy home, checkout, trusted Handfest executable, signer and draft, send one terminal write containing a complete printable path record through its dot line immediately followed by `CONFIRM` and LF. Include the other valid roles in the fixture. Observe the preview and the separate post-flush prompt, then deliver terminal EOF without a new response. Require no released value for that role, no invocation of the operation and no writes. Repeat the test with a partial response already queued. Positive trials send a new line only after the post-flush prompt. Removing the flush or accepting buffered data must break a refusal. For the executable, exercise the actual program selection prompt with an inert call recorder. Test a complete queued response and a queued prefix separately, with the other roles intact. Require neither an identity binding nor a parser call before fresh confirmation in either trial. In a separate positive run send a fresh confirmation after the preview, flush and prompt. Verify the selected identity and the two expected parser calls to that recorder alone.
- Exercise the actual signer and draft prompts with separate disposable paths containing U+0015 followed by the spelling of an existing different file. Include relative paths, tabs in both parent and filename, quotes and leading dash. Compare the preview, captured bytes, decoded argument and selected identity to the intended fixture. No unencoded terminal entry. Inspect the inert command’s exact option and argument. Use distinct empty SSH fixtures for companion-only handle (the handle itself is absent), explicit `.pub`, missing companion with an empty handle present, and a mismatched public file. Check both identities and the preserved anchored hint without reading any key.
- Run the exact fixed parser probe from the common reader against a locally built fixture binary on synthetic public text. Check both ID slots including an unused one. Accept `_id-1:v:a` and literal shell metacharacters allowed by the actual parser. Reject empty value, digit-first scheme, delimiter injection and internal spaces. Cover missing parser, timeout, error exit, nonempty stderr and changed canonical output. A recording test double for the probe must see the fixed argument vector, exact stdin bytes for each role and no other invocation. Force a refusal for an otherwise valid ID to show the installed reader consumes the parser result. Confirm the same documented reader block reaches all three installed skills. Keep all generated product operations inert.

## Operator transition checks

- Use two synthetic profiles and a conflicting nonempty override for Section 2. Capture all six inert init calls, profile reads, setup paths and the Section 3 transition. Require the same explicit directory, inspected profile and service source after changing directory and override. Remove the option or restore a default-only inspection independently and require each comparison to fail. Test the default selection too.
- From the checkout install into an outside sibling with spaces via a relative path, then separately into an in-tree directory. Check selection and localization in both. Require an init operand only for the outside location. Test .git file and directory cases, a symlink ancestor, failed checks and mismatched single-root identity. Exercise the exact documented validator with controlled samefile outcomes for a host with distinct roots. Check zero bootstrap operations on every refusal.
- For refresh and upgrade use two disposable plugin trees with different inert markers on skills and templates. Use an absolute checkout alias followed by parent traversal where logical cd and physical traversal select different trees. Execute the decoded installer from elsewhere and verify every installed marker comes from the confirmed physical tree. Exercise installer asset discovery separately with that spelling and a nonempty CDPATH. Verify the unrelated installation stays unchanged.
- Under a disposable HOME put the locked offline fixture binary only in a custom spaced release binary directory. Bind that absolute executable explicitly using the documented procedure. Repeat for a trusted source build at target/release/handfest. Transfer the selected binding into a second shell without a PATH lookup in either shell. Run each actual installed reader in a later directory with a distinct inert handfest on PATH. Require only the chosen absolute program and both fixed arguments, observed public input and expected results. Add a different installed program at a standard location. Keep a third inert PATH candidate in the later shell. Bind the custom binary, then independently bind the other trusted executable. Check exactly the selected invocation in each case. Refuse missing, empty, relative, invalid and non-executable selections, an absent selected file with a usable alternative, and a failed probe. Never fall back. Use a recording double or intercept process creation to avoid consulting any host Handfest when simulating absence. Check that the installer can still emit guidance without running the reader.
- Decode Mode 3b copy operands for both a handle and an explicitly suffixed public file. Include a distinct doubly suffixed decoy. Check the selected original public input, the checked public-only transfer bytes and the corresponding installation-specific remote operand. Require equal principal IDs for both fresh and reused remote profiles. Mutate either ID, remove the public file or double its suffix and require refusal or a failing comparison. Keep remote operations inert.

## Public bootstrap controls

Exercise the exact installed and guide procedures. Use two disposable remote installations and two distinct synthetic SSH public records, a third suffixed decoy and a recorder instead of network transport. Require zero transfer calls for missing, mislabeled, malformed, multiline and unsupported input, a valid record for another principal, a failed parser and a mismatched reported KeyId. Exercise handle and explicitly suffixed public path selection. For a matching valid record with a comment, compare the one recorded byte sequence to the independently expected comment-free record. Change the original after successful local checking and assert the checked bytes are the sole payload. Check staging cleanup.

Prepopulate the default installation and its hinted public file. Record both byte strings. Initialize the separate remote installation from the checked public record with its own destination. Require exactly one installation, an exact stored hint, matching remote file and selected principals, and unchanged default profile and hinted file. Repeat with an identical destination, a differing regular file, a nonregular entry and an aliased child directory. Require safe reuse only when identical. Verify that every conflict leaves prior bytes intact and issues no init or endpoint command. A changed record at the receiver must fail validation before installation. For a reused profile require zero sends and zero init calls. Repeat the two-home check with the roles reversed.

## External software signer controls

Use only disposable empty markers and metadata checks. Place the selected external software signing marker below an export disjoint from both homes. Require refusal before staging writes, grant preparation or server adoption. Repeat with a symlinked ancestor, a final alias from outside the export, an export alias, a hard-linked marker, a missing path and an explicit override. Reject an internal alias into the external file. Record no marker opens and zero grants or server starts. Pair with a single-link marker in a common-prefix sibling under the same disjoint conditions. Require that control to reach the inert grant preparation recorder. Recheck before each linked adoption. Disable the external-file check alone in a disposable copy and require failure of the early-refusal assertion.

## Paired installation checks

Use the exact published procedures on synthetic inputs and inert recorders. No networking, signing, actual secret files or live grants.

1. For the later shell carry the complete initial executable identity separately from the executable file. For each installed instruction and the installer handoff, check the literal invocation and quoted here-document against the full approved invocation and fixed reader source before testing the fixed copy. Use the same Bash argument order, the independently retained six-field record as argument four after the dash and fresh inert executables in a new working directory. Intercept both parser calls in a test-owned recorder. Never execute generated text. Check the first and later sessions positively, replace the path with an equal-byte file of a different inode and require zero calls, then restore the original. Each dropped or recomputed expected operand must break a trial. Keep its absolute path unchanged, replacing the disposable file by a different regular executable with an inert marker. Require refusal with zero parser calls and no marker invocation. Separately change bytes of a disposable copy in place without changing length, device or inode. Require the same refusal. Reject a missing identity and an incomplete identity. With the original unchanged installation in both shells require both fixed parser calls. Include an explicit upgrade and fresh independent confirmation as a separate success.
2. Use two supported synthetic SSH public records with identical key bytes and different application strings. Establish that each independently parses, that both produce the same public KeyId and that the canonical records and digests differ. With the sender's digest held fixed by a separate operator fixture, present the second record to the receiver. Require zero installs, zero init calls and unchanged prior public files and profiles. Check an existing mismatched record at reuse too. Refuse a missing or malformed digest and extra received bytes independently. Restore the first exact record and require the expected exclusive installation and unchanged second installation.
3. Keep the stored signer_hint and effective override as distinct empty markers. Place the stored marker inside the export with the override outside, then reverse them. Include aliases on either side. Require refusal before any write, transfer, grant preparation or adoption. A missing marker on either side also refuses. With both markers in disjoint sibling directories, require the inert preparation recorder. Check the original no-override case and coincident paths. Record zero marker opens in every case. Repeat immediately before each applicable export transition. Retain the high severity of the stored-file finding until independently verified.

## Existing directory modes

On a disposable filesystem supporting these bits, independently prepare both the chosen home and state at `02755` and confirm those exact initial modes. Run the actual plugin installer, then compare both full permission modes including special bits to `0700` using `stat.S_IMODE`. Repeat with `07755` and an already corrected `0700`, both for a custom selection and the isolated default. Preserve profile and policy bytes and unrelated installations across reinstall. A filesystem unable to set the initial bits cannot supply this proof. In a separate disposable control the two prepare chmod calls on GNU left both `02755` directories at `02700`. Explicitly clearing special bits yielded `0700` for all six selections and starting modes.

## Selected installation checks

1. Exercise the missing-profile handoff from every installed skill and the installer in an eligible location and an in-tree one. Check zero init operands, retained localization and a new explicit choice on refusal. Verify the default decoy stays untouched.
2. Use two disposable homes. Test each managed child independently with an existing directory link to a second disposable installation, a dangling link and a regular-file obstruction. Install and refresh must stop before writes or chmod. Compare all existing paths, file bytes and directory modes in both homes before and after each refusal, including the existing installed skills. Cover linked managed output destinations and pre-existing temporary names without writing through them. Restore genuine directories and files. Repeat through a supported root alias and check exact modes, preserved profile and policy and all seven localized outputs.
3. Exercise the documented Claude adoption with distinct inert recorders for the approved program, stale override and PATH. Use a disposable two-element chain and public actor. In a fresh process with the documented exports invoke only the local hook fixture. Require exactly one invocation of the selected recorder, with its exact absolute path, `check`, both chain operands in order, actor, policy and ledger. No other recorder may run. Test internal spaces and restore the successful selection. Reject a trailing ASCII space and a trailing U+2002 separately before any export or invocation, even if the trimmed path would run. Check the installer handoff, skill and operator text agree. No real ledger or approval is involved.
4. Use only empty, test-owned file markers and metadata for [agent placement](contracts/README.md#agent-location). Vary the agent independently with all principal checks valid. Cover generated and separately chosen agent files, including a hardware principal and a public-only principal on the remote. On each host check an outside marker, one inside the proposed shared directory, an unknown location, an unresolved path, an alias and a multiply linked marker. Recheck before every handoff. Require zero file opens of the markers and no setup of a share on refusal. Ensure a safe agent never masks an unsafe principal and vice versa. Restore the outside choices to complete only the metadata checks. Do not invoke live grants, signers or transfers.

## Existing public files and staging scope

- Extend the empty-marker placement checks to stored and effective private SSH handles independently, including an override. With two safe homes and an outside agent marker, move only one handle marker inside the proposed staging directory. Reverse roles. Each case must stop before any grant, sharing, transfer or activation, with zero marker opens. Restore all disjoint markers. Require the remote public-only case to succeed with a confirmed absence of a private principal handle and an outside agent marker. An unknown location fails.
- For Qoder parse and reparse the exact five substitutions. Replace only the fifth with an existing disjoint decoy directory and require rejection before adoption, then restore it. Exercise the [additional handoff trials](contracts/README.md#additional-handoff-trials). Do not run any upstream.
- For the old mode 3b public-only profile compare a matching synthetic public record containing a trailing comment in place, record original and final byte digests, and require equality. Change the application only using the same-KeyId pair. Show principal ID equality and canonical digest inequality, then require refusal. Restore the commented input. Record zero sends, destination writes and init invocations for all legacy cases. The new-transfer comparison must continue to reject a commented wire record.

## Handoff and service controls

1. After installation in a disposable outside directory with the selected profile absent, place a `.git` directory, regular file or dangling link in one otherwise real managed child. Exercise all twelve combinations, including changes made between installation and handoff. The parent stays outside a worktree. Require every applicable bootstrap snippet to produce zero init operands, no default fallback and unchanged localized paths. Remove only the test marker and require exactly the selected physical directory in the same handoff. Include a missing child, linked child, nondirectory and simulated lookup failure. Check all four locations independently. Keep the pre-install checks separate. No real init or operator service is run.
2. Model the [availability decision](contracts/README.md#ssh-availability-on-the-daemon-host) using only synthetic public IDs and explicit human-answer fixtures with an inert recorder. Keep the selected SSH identity and valid public record constant. For the stored hint and separately for an override, test foreground and service instructions. With only a public file and no confirmed capability, require public-ID comparison to succeed and zero launch, adoption, enable or restart actions. Repeat for a different identity, a laptop-only identity on a different daemon host, a terminal-only agent when the daemon runs as a service, and an unavailable confirmation at restart. Pair with a confirmed matching handle and a confirmed matching agent identity using its public filename. Require one intended activation with the exact selected operand, flag, principal and host for each eligible case. Preserve the remote public-only handoff without activating a remote signer. Inspect decoded instructions only. No agent queries, hardware, real service, handle access, signing or network calls. Separately test direct human sign and revoke each with the hint and an explicit choice, using only inert recorders. Hold the valid public identity fixed. Require no command handoff with only a public file, a daemon-only answer, a different principal, a different operand, an agent answer for a stem without the explicit public filename, or uncertain capability. In the actual terminal model require exactly one intended handoff with the matching usable handle and companion and separately with the matching confirmed agent and explicit public filename. Check operation, host, user, selected operand and principal. No backend probes.

## Existing-profile reader controls

For each of two selections keep real installed recovery trials separate from [modeled initial setup](#fixture-origins). Never classify a deletion as first use. Run the actual published reader from a later shell. Use a valid selected profile and matching template throughout, with no installation or refresh between checks. Preserve the supported root alias. Use disjoint disposable histories. Start the established deployment with all inputs present and observe ordinary selected-home success. Remove exactly one active leaf at a time there to model loss. In a separate genuine first-use fixture the corresponding leaf never existed. Reproduce the same binding checks with fresh model identities, equivalent required inputs, identical reviewed example bytes and matching missing-leaf occupancy. Use a third fixture with unknown history. Keep setup history independent of the current file state and the consent response. No deletion in the established installation can manufacture a successful first use. At every installed destination in ordinary and strict Bash, run these cases with no refresh between checks.

| Fixture and documented operation | Required result |
| --- | --- |
| Inspect initial ledger setup with only `state/handfest-ledger.sqlite` absent in each history | Report only the missing ledger and zero writes. Only the verified fresh setup with separate fresh consent can pass the complete first evaluation vector to the inert recorder. Compare every argument with the independent expectations below. Known loss and unknown history require recovery with zero evaluation calls and zero writes, even with identical confirmation. |
| Inspect active policy setup with only `policy-map.json` absent in each history | Report only the missing policy and zero writes. Drive the same documented history decision, consent and publication path with the same reviewed template and affirmative response. Only verified first use releases the first-policy operation and makes one exclusive creation with the exact selected bytes. For known loss or unknown history require recovery, zero publisher calls, zero creations, unchanged peers and continued absence. Observe each decision before any file effect. |
| Same missing-leaf fixtures, invoking ordinary audit, revocation and adoption | Refuse with empty stdout, cleared stale operands, zero handoffs and zero writes. In a separate restoration control restore just the missing leaf from a known good fixture and require ordinary success. For each genuine first write also withhold confirmation, change the independent history to unknown, populate the destination before the final check and remove the other required leaf in separate trials. Require refusal in each case. |
| Section 4.5 witnessed setup with all ordinary inputs present | With the separate witnessed ledger and its sidecar both absent, observe only `state/witnessed-ledger.sqlite` and the implied `state/witnessed-ledger.sqlite.checkpoints.jsonl` at the inert handoff. Occupy each and the three transaction companions independently and observe zero witnessed handoffs. Check the ordinary ledger and state remain intact. With all five names absent, repeat the [independent history controls](#witnessed-history) before making any claim of first use. |

For all three installed skills and the installer handoff, in both shell modes, execute the actual [entry points](contracts/README.md#reader-operation-and-result) with the same four trusted bindings and each of the seven literal fifth arguments, appending only the separately reviewed sixth actor argument for first-ledger. Check exact argument count, order, reader status and raw stdout, including every LF. Seed stale output before every run. On a fixed missing-leaf fixture vary the selector with its exact required arguments. Also change only the selector with the rest of the vector held fixed and require refusal on arity mismatch. Test correct decoding by the published grouped reads, including the sentinel and EOF, and compare the results visible to consumers. Across modes exercise absent, blank, unknown, extra and conflicting selectors, inherited or profile-supplied mode substitutions, absent confirmation, wrong tag, crossed restricted records, full records offered to restricted decoders, restricted records offered to ordinary decoders, wrong leaf, missing final LF, a second sentinel, trailing bytes, premature EOF and a nonzero status with plausible output. Require empty public output, clearing, no status-3 fallback on refusal and zero downstream calls. For definite profile absence require status 3 only at bootstrap lookup. Restore the matching success after each control.

Exercise the [first-use controls](contracts/README.md#first-use-controls) for every installed copy and handoff in both shell modes. Keep both synthetic homes populated with distinguishable valid values. Use only disposable test homes and inert CLI consumers. Before each refusal seed stale data, count reads and handoffs separately, capture raw stdout and stderr independently, and compare the fixture snapshots including bytes, identities and link counts. Require nonzero other than 3, empty raw stdout, only the specified safe diagnostic, cleared variables, zero consumer calls, no changes or fallback. Restore and repeat the successful operation after each refusal.

1. In the independent first-use fixture with only the ordinary ledger missing, verify the exact fifth and sixth arguments of first-ledger and the unchanged actor in the final check vector. Change only the selected profile’s agent_key_id to a different canonical public ID. Keep the separately reviewed vector, selected principal and peer unchanged. Require `reader.actor.invalid` and zero check calls. Separately change the reviewed argument alone to the other valid actor. Try missing, empty, malformed and extra actor operands, offer an actor to each other operation, and change the vector between validation and handoff. Require status 1 and the exact operation diagnostic for wrong counts before probing files or invoking a parser. A present but empty first-ledger actor triggers the actor diagnostic before any formatter call. Check that the ordinary missing-ledger refusal stays separate.
2. For a new instance of the independently established first-use fixture with only the selected active policy missing, put distinguishable reviewed example bytes in the selected and default templates. Record the expected selected template identity and bytes independently. Run the exact published first-policy procedure including the source check and exclusive create on the disposable home. Compare the newly created file byte for byte with the selected example. Require the complete default home, both examples and every other selected entry unchanged. Recreate the genuine never-published fixture for each trial. Never reuse a formerly populated destination as first use. Keep the destination fixed. At the source check boundary supply the default operand, then in a separate trial substitute an identical copy from the wrong root. Independently supply only the wrong payload at the final byte check. Exercise these checks through disposable copies of the published procedure. Never add a user source override or fixture switch. Independently replace the selected source identity with equal bytes and change the bytes in place after confirmation. Require refusal before creation in each case. Test a late destination collision and preserve its bytes. Restore the selected path and bytes, verify the restored source identity and obtain fresh confirmation before each successful repeat. Checking an inert destination recorder alone is insufficient.
3. For each of the two first-use database basenames preoccupy exactly one of `-journal`, `-wal` and `-shm` in separate trials. Keep the requested database and its checkpoint absent. For witnessed use keep every ordinary input present. Repeat with a dangling link and a late appearance immediately before handoff. Preserve each entry and all peers, require zero evaluation or init calls and record any permitted read-only parser calls independently. Remove the fixture occupant and observe the exact intended handoff once after fresh confirmation.
4. Use an existing valid profile whose entire contents and confirmed installation spelling use a printable alias. Point that alias at the same selected physical tree under an ancestor with a raw FF byte and separately CR, LF and tab. Record correct independent bindings for each case. Use ordinary and valid-profile bootstrap with all inputs, and every inspection and first-write mode with exactly its prescribed occupancy and arguments. Put the bad byte in the physical name only. Require status 1, exactly `reader.path.invalid` and LF on stderr, zero stdout bytes even before the sentinel, no partial values, no consumer or publisher calls and no changes. Recover under a printable physical ancestor with fresh bindings. Demonstrate that exposing the tag before validation fails the raw-output comparison.

At [initial ledger evaluation](contracts/README.md#initial-ledger-evaluation) compare every argument and the absolute executable with independently recorded selected-home expectations. Exercise a multi-file chain and separate zero and multiple revocation inputs. Keep name, JSON, actor, policy, timestamp, witness setting and ordering exact. Reject a path-only recorder, wrong root or role, an init call, missing review or uncertain first use, occupied companions and lost continuity. Model a permit, a denial with a receipt, failure before creation and interruption after file creation. Check the distinct human dispositions and require no automatic retry, adoption, grant or fallback. Compare both homes' profile, policy, chain and inert agent markers byte for byte and by identity. No real ledger or writer is opened for mutation.

In each profile path field independently, use an alias distinct from the installed traversal. After successful lookup capture the operands, retarget only that alias to the second populated home, then let inert consumers open or inspect the captured mandate, ledger and policy operands. Keep the installation binding unchanged. Require success against the selected identities and sentinel bytes and zero access to the second home. In a separate run retarget the trusted installation traversal itself and require refusal before consumer use. Retain the successful installer ancestor, parent, dot and repeated-separator trials.

Test each managed path component independently under the [operating path checks](contracts/README.md#operating-path-checks), including directories and final files linked to the other installation and dangling links. In particular keep both field and template spellings unchanged when checking state and mandates. Require refusal with empty stdout, no handoff, no writes and unchanged markers in both installations. Restore each component and require selected-home success. Check nonfollowing metadata calls as well as output.

Independently embed each of the 14 code points forbidden by the approver in each of the two names, keeping ordinary characters on either side. Require all 28 cases to stop before output, draft creation, parser calls or either signing handoff. Retain the successful quoted non-ASCII pair and exact decoded names. Compare the tested set to the Rust helper. Formatting alone gives no display verdict.

## Ordinary use after installation

Use two disposable homes and only empty markers, inert recorders and synthetic inputs. Exercise the exact documented checks before each operation without rerunning installation. Record the selected paths, effective arguments and counts. Keep both homes' original bytes available for comparison.

1. For [mandate outputs](contracts/README.md#mandate-outputs) check the ordinary new and explicitly approved existing single-link destinations. Check both direct and request examples and the revocation output. Require zero writer calls and unchanged marker bytes for linked, dangling, multiply linked or nonregular destinations. Check the live target and temporary operand separately. Verify a fresh exclusive sibling, correct mode and the same identity at handoff and publication. A failed operation or a changed identity must have zero publication calls. Make the inert recorder emit a complete structurally valid synthetic document of the expected kind. Check the entire document at its published destination. Do not execute a real writer or use an operator key. Use a recording substitute for publication.
2. For [installed sources](contracts/README.md#installed-sources-at-adoption) start from a successful disposable install. Keep settings, actor, operands and home choice fixed. Require separate parent and leaf checks for the hook script and for each template used in the published instructions, including all three service copy examples. The linked or missing component controls require zero copy, export, adoption and execution calls. Also reject an ordinary nonexecutable hook. Restore each original and confirm exactly the selected copy or recorded call. Keep the valid root alias trial.
3. Start the ordinary hook trial with `HANDFEST_ALLOW_CREATE_LEDGER=1` inherited from setup. Check that the documented success branch replaces it with `0` before the consumer starts. Observe the actual selected script using only the inert CLI recorder. Require exactly one `--require-existing-ledger` argument and the independently expected ledger and chain arguments. Also model an absent ledger with the recorder. No ledger may be created. Separately require the documented operator to stop before adoption if initialization is missing. Keep initial setup distinct from ordinary use. Also seed `HANDFEST_NOW` with a stale, valid UTC timestamp in the parent and run the installed hook with the checked live handoff and inert CLI recorder. Require the child variable absent and one `--now=` argument with a valid UTC second between independent host UTC samples immediately before and after the call, rounded down to seconds. Verify the selected arguments and existing-ledger switch at the same time. Refuse an unset failure and a reintroduced client override before activation. Omit just the unset in a separate negative control while keeping the receiver check. Require refusal with no child or recorder call. Separately keep the unset and supply a stale value only through the modeled client environment. Require the same refusal. To calibrate the recorder, invoke the [existing hook directly](../../plugins/claude-code/hooks/pre-tool-use.sh#L249) in an isolated practice child with the stale fixture timestamp and the inert recorder. Expect that exact timestamp in its single time argument. This direct calibration never goes through the guarded handoff. Restore the live handoff and repeat. Keep the fixed-time practice trial in a separate process.
4. Exercise the [resource display rule](contracts/README.md#resource-display) for both filesystem and Write using otherwise disjoint staging paths. Test each of the 14 forbidden characters in turn, including U+202E in a resolved parent reached via a printable alias and in the final resource. Require zero staging creation, chmod, writes, draft output, parser calls and approval handoffs. Restore a printable path containing `данни 朱` and compare the exact decoded resource on both successful drafts.

## Selected file and ledger controls

Run these in both disposable home selections with identical operand spelling before and after each restoration. Use inert handoff recorders, synthetic public data and empty markers. No real signing, init, revocation, service startup or production data. Validate the actual documented checks and their order. Independently removing each check must break the matching refusal trial. Restore and repeat.

1. For [default agent preflight](contracts/README.md#default-agent-preflight), with the profile absent link an empty marker in the other home to the selected default name as a second hard link. Require zero init arguments, unchanged identities, modes and contents on both names. Also reject a symbolic link and unconfirmed reuse. Pair with a genuinely absent leaf and confirmed ordinary single-link marker. Record the expected human operands only.
2. For [policy files and signed inputs](contracts/README.md#policy-files-and-signed-inputs), replace each dedicated policy output with a link to a different home’s marker before the write and again before consumption. Check both phases independently for each name. Include hard links, symbolic links, missing inputs and an ordinary restored file. Require unchanged markers, no writes through aliases and zero adoption on refusal. Confirm a fresh sibling is used and only the intended policy changes on a positive write. Repeat the input trials on the active policy. For each chain member and specifically `root.signed.json` in the mandate-target handoff, keep the same selected argument but link the leaf to the other home. Check zero verify, hook, MCP or revoke handoffs, unchanged markers and one correct recording for each restored valid command.
3. For [ordinary ledger use](contracts/README.md#ordinary-ledger-use), use distinct missing, zero-byte, unrelated SQLite schema and initialized synthetic databases. At operator handoff for ordinary MCP adoption, hook adoption and each human ledger-backed revocation handoff, confirm the verified audit executable and exact selected argument. A missing leaf must stop before audit. Use the fixed read-only audit probe on disposable databases separately from launch and handoff recorders. Construct a clean empty database using the five canonical CREATE statements in the [ledger schema](../../crates/handfest-ledger/src/schema.rs#L10). Test the CLI built from this checkout on those fixtures only. Require failure for empty or unrelated databases and success with zero receipts on the initialized one. Compare all names, modes, identities and bytes before and after. No side files. Check the procedure with a recorder returning each outcome plus nonzero exit with plausible output, malformed output, duplicate keys, wrong status, Boolean or negative count and changed identity. Require zero ordinary adoption approvals, exports or handoffs for failures and one expected recording per successful consumer. Preserve the existing hook argument trial and set no setup override.

## Handoff and destination controls

Use the documented checks and exact decoded argument lists with inert recorders only. Cover default and custom selections, with an independent default decoy present. Keep the unrelated installation intact. No real service, signer, helper, credential, mode change on an input or witnessed write.

1. For [explicit agent file selection](contracts/README.md#explicit-agent-location), use distinct empty ordinary markers at the physical and lexical locations of a path containing a directory alias followed by `..`. Confirm the intended physical parent independently. Only the exact absolute physical spelling may reach the recorder. Require the initial and lexically simplified recorded operands to designate that same inode. Check both modes and identities unchanged. Refuse a linked or absent final leaf, extra link, unconfirmed reuse, changed parent and a lexical path substituted after confirmation. Assert zero init operands on failure.
2. For [setup and adoption](contracts/README.md#setup-and-adoption-destinations), exercise absent, present and confirmed, present and unconfirmed, symbolic link to the other installation, dangling link, second hard link and wrong type independently for the biometric descriptor and every service destination. Retain a harmless nonempty marker in the other home. Check unchanged bytes, modes and identities and no writer or follow-up calls on refusal. Verify new descriptor creation is exclusive, and reuse preserves the existing inode and bytes with zero writes. Simulate an entry appearing just before exclusive creation. For units also check linked parents, no copy or edit through a linked destination, and zero service actions on failure. Pair with a real directory, ordinary file and successful staged update in the disposable home. Record the correct sequence for a first start and a previously active unit.
3. Apply the [read-only ledger trials](contracts/README.md#ordinary-ledger-use) also to Section 4.3. Require no verify or check commands on missing, zero-byte, unrelated schema or failed audit, with no files created. On initialized success record the selected audit first, verify with the signed demo root and selected ledger, then the ordinary check with exactly one `--require-existing-ledger`, the same ledger and chain, complete selected actor ID, `git.pr.merge`, `repo`, `feedback-loop-ai/handfest`, the exact staging fact and `2026-11-28T09:00:00Z`. Compare the entire argv. Removing only the flag must break this comparison. For the separate Section 4.5 first write require a different fresh selected ledger, `--witness ots`, `2026-11-28T09:05:00Z` and no ordinary creation restriction. Reject either occupied ledger or sidecar. Restore each fixture and compare both intended argument lists again.

## Installation and publication controls

Use disposable fixtures throughout. Keep hooks, harnesses, private signing, service activation and network access disabled. Decode the documented invocations and run only the designated read-only checks or inert substitutes.

### Two sessions

Exercise the [installation identity](contracts/README.md#installation-identity) through each skill and the installer handoff. Select A via a directory alias during real installation. Independently record A's device and inode. Check both rendered assignments and the full reader argv. Populate A and B with distinct valid synthetic profiles, corresponding templates and initialized test ledgers. Repoint the alias at B between installation and a fresh shell. Prove a new comparison of B with its own profile, ledger and templates would agree. Require refusal against the retained A identity before any profile lookup, template read, audit, output, init, refresh installer or write. Check unchanged destination inventories, bytes and modes in both homes. Repeat with no B profile. Exercise a missing or malformed pin and each incorrect field separately, including a different device with the same inode. A changed stored pin may never be repaired by reading the current alias target. Restore A and rerun. An unchanged alias must pass, including after recreating the alias to the same A. Check both ordinary use and refresh. Compare a repeat install on A to the initial output. Keep the explicit legacy upgrade separate. Then remove and recreate the disposable installation directory between sessions. In a separate controlled human-operation fixture inject the same reported device and inode and supply negative and unknown lifetime answers, including a restore from backup. Require refusal before looking up children or handing off any operation in every case. A stat-only comparison must fail this test. Require independent reselection and installation for recovery. Keep the primary positive case on a continuously existing directory. For all three real installed skills exercise the [preprovisioned lookup](contracts/README.md#installation-identity) in a fresh noninteractive process, with a different working directory, no controlling terminal, no inherited home override or confirmation variables and no supplied answers. Use only the two trusted installed constants. Derive the other reader operands entirely from the [installed provisioning and consumption path](contracts/README.md#provisioning-the-installed-reader). The fixture may not inject a saved executable record, path, parser argument or confirmation into a fresh shell. Use the fixed reviewed reader fixture after comparing each installed block and argv. Assert exactly the selected public prefill, both fixed parser calls, no prompt, no adoption and no writes. Keep the populated decoy. Repoint the alias to that different valid installation and require failure before child lookup, parser or output. Also refuse missing or invalidated bindings. Restore the original and require unattended success. Independently adding an unconditional prompt or skipping the identity comparison must break the respective check. Keep the human recovery controls separate.

### Writer and publisher

For each [mandate output](contracts/README.md#mandate-outputs), including direct, request, demo, live, remote and revocation examples, record the writer argv separately from the publication operands. Require an exclusive mode-0600 sibling distinct from the final path. Compare its checked identity to the writer output and publication source. Validate the final destination and all downstream reader paths against the named example. With a confirmed existing file, have the inert writer write a nonempty partial marker to its actual operand and return failure. Require unchanged original bytes, mode and identity, no publication or consumer calls and cleanup of the owned sibling. Passing the final name directly must fail this preservation control. Separately test successful writing, empty output, sibling substitution, destination change, first-write collision and publication failure before replacement. Assert that an unowned substitute is never removed. Require one publication on success, a single-link final file with the exact complete synthetic document and no residual sibling. With an absent destination use no-clobber publication. With an existing file require explicit intent first. For the combined revocation example simulate a recorded event followed by a publication failure. Require separate reporting of the unchanged destination and the simulated ledger effect, no second recording and no assertion of a rollback.

### Harness configuration merges

On [each Section 5 destination](contracts/README.md#section-5-configuration-destinations), retain a valid selected source, template, profile and argument vector while independently changing the receiving path. Include both Codex paths, the Claude project and hook files and each operator-named client file. Use a link to a populated peer, a dangling link, an extra hard link, a linked parent, a directory at the leaf, unconfirmed replacement and a change after checking. Record zero writes through a refused path and no publication or follow-up. Check unchanged peer and original identities, bytes and modes except for the injected fixture change. Restore between cases. Refuse invalid syntax, duplicate keys and unapproved conflicts. With ordinary JSON and TOML respectively merge into a file containing an unrelated server and nested unrelated settings. Parse the published result, verify those values unchanged and compare the selected fields, complete actor and all relevant operands. Test explicit new-file creation and a failed private write with cleanup. Removing only the destination check must break the peer-link trial even if source and argv assertions still pass.

## Fresh sessions and saved client controls

1. Exercise the [direct server handoff](contracts/README.md#direct-server-handoff) in each applicable client with its actual saved command and arguments. Run the [saved Codex command trial](#saved-codex-command-trial). Keep all existing ledger, source and destination controls.
2. Run the [GitHub configuration comparison](contracts/README.md#github-server-settings) with a fixed harmless sentinel in a private disposable fixture only. Inspect the on-disk Claude project JSON, other project files, TOML and raw installer and preview output. Require no sentinel in bytes or decoded values, no JSON credential value and only the permitted name forwarding on Codex. Independently confirm the private JSON variant retains the exact synthetic mapping within the intended server in a private file. Reject a deliberate private entry substituted at the project destination before saving. Require no writes there. Keep unrelated client settings unchanged and check the independent filesystem example. No actual credentials, ambient lookup, GitHub call or live server.
3. For [both enrollment examples](contracts/README.md#existing-public-companions) exercise the real documented decision with a recording substitute only. With just an ordinary public companion, assert zero creation calls, unchanged public bytes, inode and mode, and selection of that same confirmed public path. Repeat with both present. Refuse handle-only, linked, multiply linked, wrong-type, indeterminate and changed entries without creation or use. With both absent require zero calls without explicit fresh intent. With explicit intent record one inert request. Independently introduce each destination before the final check and require zero requests. Leave private content and live tools out of the trial.
4. In a disposable home alias the existing Claude and Codex skill parents to the same directory while preserving distinct requested paths. Also alias the two destinations with the same source, and alias ancestors above an absent common final directory. For each pair invoke the [real installer](contracts/README.md#distinct-skill-destinations) with separate snapshots of the skill roots, selected home, active policy and template outputs. Require failure before any change, including permissions and creation of a new output. Restore three distinct parents and require ordinary installation, byte comparison against each correctly rendered source and a stable second run. Keep earlier managed-child controls.

## Saved Codex command trial

For both default and selected homes use the real installed Codex template and both disposable destinations separately. Apply the reviewed changes in the two-home merge. Retain an unrelated server and nested settings. Parse the saved bytes independently and require the direct packaged `handfest-mcp` command, exact selected chain, ledger, public actor and policy, separator and entire upstream tail in order. Include literal special characters in operands. Check the three JSON entries in the same way. Test the original default-only guidance on the custom case and require a mismatch. A prefixed launcher, different ledger, extra argument or missing argument must fail independently. Never execute the generated vector.

With the saved bytes unchanged start a later operator handoff without the override. Remove only the selected disposable ledger with the default decoy still populated. Require refusal before audit, no creation, no adoption advice and no changes. Restore the selected initialized ledger. Require its successful read-only check followed by the exact direct handoff. Refuse a failed or malformed audit, changed home identity or differing decoded entry. Repeat default and custom passing controls. The recorder observes only operator decisions. There is no client-start or reconnect assertion.

## Publication and loaded unit trials

- Exercise the [local file decision](contracts/README.md#exclusive-local-publication) with ordinary inert markers and a writer that renames onto its supplied name. Require only private staging, an exclusive successful publication with the same identity and one remaining link, and no staging residue. Introduce another regular marker at the final name just before publication. Require failure, identical existing bytes, identity and mode, no reuse or further action. A direct rename at the final name must fail that comparison in a disposable control. Confirmed existing-file reuse must record zero writer calls and no changes. No real key generation or material.
- At both Codex destinations exercise the [configuration comparison](contracts/README.md#codex-configuration-inspection) with fixture responses and an independent full TOML parse of every version. Cover absent and present entries, malformed and duplicate tables, ambiguous effective entries, an unrelated setting changed, reader failure and exact restoration. Require no adoption or destination edit on pre-publication refusal. Keep the deployed command independent of Python. Verify that operator instructions require no Python 3.11 import or launcher. Reserve the standard-library TOML parser for developer tests.
- In the [manager recorder](contracts/README.md#loaded-service-command) model each of the three selected base units as correct. After reload apply a simulated overriding drop-in changing only the effective socket, then only the signer. Also model an unreadable or stale loaded property. Require zero activation actions in active and inactive cases and leave any running process alone. Remove the override, reload, repeat the comparison and require only the appropriate restart or first enable with start. Skipping the readback or reading just the copied file must fail the override controls.

## Ledger before bootstrap

After the real isolated install leave the profile absent. Under the checked state directory place a second hard link to an independently initialized disposable peer ledger. Confirm the peer passes read-only audit. At each missing-profile entry point require no init operand, fallback or write, including no profile or agent creation. Compare both directory inventories, file identities, modes and bytes. Repeat with a symlink, dangling link, directory, unreadable metadata and invalid database. Remove only the test link and exercise the absent leaf, absent state directory and independent initialized single-link ledger as separate controls. For each allow exactly the expected selected init operand in the inert recorder. Drop only the link-count test and require the peer trial to catch it. Restore and repeat. Keep the existing-profile controls separate.

## Placement at adoption

For [enforcement file placement](contracts/README.md#enforcement-file-placement) retain a valid selected installation with an initialized synthetic ledger, matching public profile, policy, inert hook and signed-input stand-ins. Exercise hook and MCP decisions separately. Keep the installation identical while varying only the declared writable roots for this client. Give the fixture an ordinary non-Git writable directory containing the selected home and separately a disjoint root. Require equal matching paths and successful audit controls in isolation. For the contained case require zero adoption, exports, edits, commands and activation advice. For the disjoint case require the selected handoff after all other checks. Confirm no writes to protected inputs. Repeat with a second root covering only one of the chain, ledger directory, live policy or hook, a writable mount alias, missing placement information and a similarly prefixed but disjoint sibling. Recheck the disjoint positive case. A Git-only test, first-root-only check or prefix comparison must break its own control. Use disposable fixtures and synthetic operator answers only.

## Installed confirmation and setup access

For installer and reader proof run the real installer in a disposable tree and establish the exact published home constants, three installed blocks and handoff, with the original two assignments and unique reader. Exercise the reviewed, byte-matched provisioning instructions with an explicit human fixture selection and independent six-field confirmation. Require success only after matching file readback, equality with the expected ten fields and correct owner, mode, link count and location. Verify the installer itself neither creates nor updates that record. Run each installed consumer in its own new noninteractive process with only the resulting artifacts, an unrelated working directory and clean environment as in the [lookup trial](contracts/README.md#installation-identity). Require both real harmless parser calls and exact selected public metadata. Test default, custom including spaces and quotes, and a distinct default decoy with a misleading PATH. Run the fixed reviewed blocks only after byte comparisons and keep generated command templates inert.

Before provisioning and after retirement require no parser, metadata, prompt or fallback. Check refusal of altered confirmation, preoccupied destination, failed close and readback. Change each field independently to a malformed value or one inconsistent with independent evidence, substitute an absolute path for another installation, change the executable under its path, alter the mode, owner, link count, type or framing, substitute a link, force a short or oversized record and change the root identity. Exercise missing and unreadable inputs. Require no disclosure, fallback or unexpected writes. Restore the original and check all three successes again. Omit only the publication step and require the fresh-shell success assertions to fail. Omit the record binding in a separate disposable variant and require the cross-installation refusal to fail. Restore each before continuing.

For bootstrap access proof use an actual unprivileged operator with a verified missing profile, otherwise eligible installation and a disposable initialized single-link ledger. Demonstrate that this identity cannot write an existing 0444 ledger while the real selected read-only audit succeeds. Retain the writable state directory. Require zero init arguments, no agent, no creation or mode change and byte-identical ledger. Restore write access and require the exact selected setup operand. Separately use a writable initialized file in a searchable, non-writable state directory. Require audit success and the same refusal. Also test the absent leaf in that directory and the missing state under an unwritable home. Restore the relevant access in each case and require the eligible operand. Check both file and parent identities and all directory contents. Omit the respective access guard in isolation and require the applicable refusal to fail. Restore and repeat. No real init, signing, permission repair or privileged simulation.

## What runs in tests

For installer and public handoff proof execute the real checked-out installer in disposable homes. For every installed skill and the handoff extract the reviewed literal provisioning, consumption and operation-specific public-reader blocks by unique boundaries. Compare the complete bytes against the independently reviewed reference before any invocation. Validate the two rendered assignments separately against the independent selected directory and identity. Reject missing, repeated, changed or unexpected executable material before running anything. Execute the actual matching extracted blocks with fixed test inputs through the documented interpreters. Run only these blocks, the separately specified isolated input, parser, installed public preview and read-only audit probes, the actual first-policy procedure including the history gate and publisher, and the isolated public revocation preparation and consent logic ending at an inert argument recorder under the same unique extraction and byte check. Supply fixed public data and an inert verified-chain result at the documented input boundary. Never execute the operational signing or revocation writer, a signer or a real confirmation. For the first-policy publisher use only the disposable verified directory, reviewed template and absent fixture leaf. Restrict its file operations to those paths. Observe short writes, completion, close failures and readback failures on the actual procedure. Refuse altered, missing or duplicate publisher blocks before execution. Keep operational consumers inert. An imitation lookup, parser-only execution or source scan cannot establish the positive installed-reader result.

The embedded action examples and generated command vectors remain data. Decode and inspect the complete argv for setup, signing, revocation, templates, hooks, service activation, SSH and adoption without executing them. Never source a skill or configuration. Keep all fixture data separate from user files. Record no real metadata or key material.

## Installation and upgrade handoffs

For the normal and legacy installation trials begin with distinct existing synthetic public profiles and no saved confirmation. For each default, absolute custom and relative-with-spaces selection, complete a normal first install and a separate real legacy upgrade. Test each with an unrelated fresh working directory and no inherited override. Preserve profile bytes. Show the real installer states that the operator step is pending. Before that step require no metadata, parser, fallback or ready statement. Perform the handoff from the installed block with an independently selected disposable executable and matching capture. Verify exclusive publication, readback and readiness in order. With no executable operand from the test, run each of the three installed readers in a separate fresh shell. Require the exact selected public fields, two correct parser calls, and the same selected mandate and ledger paths as the rendered templates. Repeat after an unchanged refresh and require unchanged record and profile bytes. Withhold the handoff in separate first-install and legacy-upgrade trials and prove the same readiness and fresh-prefill assertions now fail.

In an additional controlled trial insert only an interior `/./` in the selected spelling. Keep the resolved file, device, inode, length and digest identical. Require literal mismatch refusal when only one of the independently confirmed provisioning operands changes. Independently provision each equivalent spelling in a fresh trusted fixture. After fresh-shell consumption, observe all five data arguments at ordinary reader entry. Require in order the checked profile path, exact chosen executable spelling, trusted root identity, independent six-field executable record and literal `ordinary`. Require `len(sys.argv) == 6` including the script name. In each spelling omit only the fifth operand and require status 1 before parsing with empty stdout, zero formatter calls, cleared operands and zero handoffs. Restore it and require both checks to succeed. Require the exact chosen spelling from that fixture as the second argument, including any interior `/./`, and its independently captured six-field record as the fourth. In each fixture observe both `fmt` calls and require the same strictly resolved absolute executable path for all four calls. Confirm the two parsed keys independently. As a sensitivity check, pass the unresolved chosen spelling only to the parser calls in a disposable copy. The `/./` trial must fail the call-path assertion even when both parses succeed. Restore the calls and require both trials to pass. A protected record differing only by this equivalent spelling supplies that spelling on unattended lookup. A different path operand supplied to the reader with the original record must fail before either parser runs. Also retain refusals for a changed physical path, a replacement executable and every malformed field.

## Effective access before revocation

For the revocation access trials use the same unprivileged human identity, real initialized disposable ledger and selected paths as the bootstrap trials. Require the ordinary audit to succeed. With the verified parent writable, make only the ledger 0444. In a separate fresh trial use a 0600 writable ledger and make only its state directory 0500. In each case prove successful read-only audit, zero generated ledger-backed revoke handoffs, no file creation, no output, no signing and no writes to the ledger. Repeat for every documented ledger-backed target and host. Restore only the obstacle, require exactly the reviewed selected revoke argv as data and check unchanged contents and no side effects. Omit just the file or directory check in separate disposable variants. Each must lose its refusal while the other still holds. Restore and repeat. No invocation of revoke is permitted.

## Follow-up verification for review 352

Run both focused invocations above, including the actual historical installer and the separate real legacy upgrade. Each invocation must include the new isolated operator handoff module. Check that removing or changing the reader source, omitting the module or returning a failed module status fails the appropriate boundary. The reader cases must include all three destinations in ordinary Bash and with errexit, nounset and pipefail. Run capture and printable transfer before any assignment, then remove or change each bound input independently.

Take the sequence and operands from the actual published procedure. Compare them against independent fixture identities, bytes and expected argument arrays. A bounded non-operational block can execute only after byte verification against the reviewed fixed source, with actual effects confined to the fixture and operational calls represented by fixed inert recorders. Otherwise decode the published procedure and follow its guards and references with an allowlisted checker. Reject unknown syntax and unexpected content. Keep generated commands and modified instructions inert. For a mutation control, require the intended behavioral refusal or operand mismatch on the decoded handoff. A byte mismatch alone proves source integrity. It cannot prove the altered operand or missing guard would be detected at the consumer.

For each row record the exact guard or operand changed, the specific failure and observed absence of downstream actions, then restore and repeat. Keep positive and negative outcomes distinct. Use the reviewed fixture boundary throughout.

| Review 352 ID | Observation and independent control |
| --- | --- |
| `signed-output-publication` | In each filesystem, GitHub and Claude example exercise exclusive first publication and confirmed replacement. Introduce a late regular target, directory target, substituted sibling, success with empty output, partial output followed by failure, changed approved target and failed final readback. Observe prior bytes, exact file identity, mode and links as applicable, and zero consumers or retries on failure. |
| `hook-export-after-failure` | Seed a usable prior Claude output. Refuse the request and separately fail publication. Observe zero live exports and zero adoption in both cases. Cover draft, format and audit failure as upstream gates. |
| `audit-before-ordinary-check` | Feed the actual standalone sequence missing, empty, wrong-schema and initialized disposable ledgers. Exercise nonzero exit with plausible output, incomplete/duplicate/wrong status or boolean/negative count, changed identity and zero-count success. Observe verify and check independently and withhold check after failed verify. |
| `draft-destination-publication` | Run absent, approved and unapproved existing, late collision, unwritable, directory, substituted sibling, empty successful output and partial failed output cases on the actual three draft paths. Require exact successful bytes and identity and zero formatter and requester calls on draft refusal. Fail format separately and require zero requests. |
| `reader-required-policy` | Remove and restore only the active policy for ordinary audit and revocation at all three destinations in both shells. Keep other valid inputs and require empty fields on refusal. Confirm the explicit setup cases independently. |
| `reader-selected-root-spelling` | Try each field with a root dot, redundant separator and a supported symlink ancestor with parent traversal. Install with a trailing slash in HOME. Exercise the independent alias through consumption after retargeting. Separately refuse wrong trusted root, inexact suffix and linked children. |
| `transfer-before-bindings` | Run the documented capture and legacy transfer before either binding exists in both shells. Exercise failure and restoration for missing or changed bindings on bound uses. |
| `foreground-signer-option` | Compare the actual foreground option and matching operand for each signer including software. Refuse missing matching SSH capability on the chosen host, user or daemon context. |
| `remote-public-record-readback` | Fresh setup and reuse each withhold both endpoint handoffs on separately changed principal, hint or installed bytes. Include same-KeyId different canonical bytes and approved legacy commented reuse. Verify restoration after each. |
| `consumer-and-placement-test-sensitivity` | Change each actual template/profile source to the populated default in a separate run. Observe the specific missing or wrong input in all five handoffs and linked READMEs. Exercise each Qoder slot, staging/private signer and agent separation, enforcement placement, Section 2A exclusive publication and omitted Mode 3b or WSL guidance. |
| `hook-test-published-environment` | Send the actual published hook environment to an inert recorder. Compare executable, chain, ledger, actor, policy and creation guard. Seed and clear a fixed clock, then insert a later stale export and require the receiving environment check to fail. |
| `service-and-saved-client-controls` | Send decoys through the published saved-command and loaded-settings comparisons. Change executable, ordered argv and each selected value independently, inject an effective drop-in override, and simulate failed publication or reload. Compare the candidate and the saved entry separately, and check loaded settings after reload. Observe withheld adoption or activation. Keep active restart and inactive first-start success distinct. |
| `bootstrap-shell-and-path-coverage` | Use the exact copied sequence from each installed skill in ordinary and strict Bash. Exercise an alias to an invalid-byte physical directory and actual in-tree localization. Count init operands independently and require zero in both cases. |
| `reader-failure-diagnostics` | Withhold confirmation and separately change the profile schema. Check distinct fixed diagnostic IDs, empty stdout and no private values. |

For a revocation that records a ledger event, pass separate synthetic writer and recording observations through the published procedure. Cover successful recording followed by file publication uncertainty and an uncertain recording after output creation. Require the exact separate states, no automatic retry and no consumer before reconciliation. No signing or ledger mutation is needed for either control. [Review 352](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review.json) · [Diagnostics and trace index](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/DIAGNOSTICS.md)

## Earlier review controls

Keep the rows below individually in the evidence record. Each row needs its command and revision, passing baseline, failure under the corresponding change, restored pass and limitations. Preserve the controls described in the preceding sections and exact reasons for any platform-dependent case. The standards apply to proof on the delivered revision.

| Review 6398 item | Control to retain |
| --- | --- |
| A1 | Plain-shell copied bootstrap rejects lookup failure, reaches setup only on status 3 and always verifies the executable even with no ledger leaf. |
| A2 | Anchored nonfollowing child checks refuse outside or substituted managed directories and inexact leaf suffixes with no fields. |
| A3 | No default agent reuse without fresh confirmation after the preview. Exercise explicit reuse and refusal without reading the file. |
| A4 | Bounded executable descriptor checks refuse FIFO and changed identity, test no-follow flags and effective execute access. |
| A5 | Physical source/destination separation protects the installer source tree and all three distinct skill destinations before any writes. |
| A6 | Path and signer-hint refusal precede parser calls. Human provisioning remains separate from the unattended reader. |
| A7 | Suppress path and traceback leaks. Check failed provisioning and readback clean only the owned record and permit a restored attempt. |
| A8 | Exercise inherited errexit behavior, equivalent root spellings, and invalid HOME encoding or controls under explicit selection. |
| A9 | Copy the actual six-field executable capture and canonical PTY printable transfer with fresh confirmation. Exercise pre-binding legacy upgrade. |
| A10 | Bind individual guard mutations to actual procedures, including lone surrogate, descriptor substitution, recreated directory under claimed identical stat fields and each selected consumer source. |
| A11 | Verify one shared executable validation source and exact installed bytes. Measure functions and changed files against house ceilings. |
| C1 | Copied Bash lookup/setup statuses gate all outputs in both shells, with no stale operands after failure. |
| C2 | Exercise the published independent capture and printable transfer with spaces, explicit confirmation and real legacy install inputs. |
| C3 | Use staged and checked unit publication, reload and effective command comparison. Withhold activity on each failure. |
| C4 | Compare the actual saved Codex entry after actor substitution and reparse, including wrong actor and ledger controls. |
| C5 | Observe selected source and guard sensitivity for actual client and hook handoffs and effective service command. |
| C6 | Successful read-only audit with independent file or directory write-access loss still withholds ledger-backed revocation. |
| C7 | Removing the flag with a nonempty inherited override selects that override. Separate unset and empty default controls. |
| C8 | Preserve cohesive proof functions within the house ceilings and one executable validation definition. |

[Review 6398 adversarial](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review-6398-adversarial.md) · [Review 6398 correctness](../../.brokkr/state/tasks/handfest-roadmap/HF-904-review-624/review-6398-correctness.md)

## Reserved reader record trials

These trials supply SC-010 for FR-012 and the carried finding `legacy-reader-record-read`. They run in `plugins/tests/test-reserved-record.py` against the [reservation contract](contracts/README.md#reserved-reader-record-name).

### Recorder

Use Linux `inotify` through Python’s standard library `ctypes`, with no added dependency or privilege. Watch the selected home for open and access events that name the reserved entry, and watch the object itself: the marker file, the target of a symbolic link, the FIFO, or the directory and the file inside it. An inode watch also reports access through another hard link. A queue overflow or a failed watch fails the trial. All fixtures live in a private directory that no other process uses, so every event in the recorded window comes from the installer, the lookup or their children.

Linux refuses a new watch on an object the caller cannot read, so a watch cannot be added after a fixture’s access is restricted. Add and calibrate every watch while the fixture still has its ordinary mode, apply the restrictive mode, drain, run, drain, then restore the mode and calibrate the same watch again. The mode changes produce no open or access event.

Before each recorded run prove that the watch is live with one deliberate open of the watched object by the test driver, require the event and drain it. Also run one metadata-only probe, a listing and `stat`, and require no event on the entry. Create fixtures, calibrate and compare bytes outside the recorded window.

Limits to record with the evidence: `inotify` reports successful opens and reads, so a failed open attempt, such as on a dangling link, produces no event. A blocked FIFO open produces none either, which is why that trial has a timeout and requires the refusal. Events carry no process identity. Other platforms have no `inotify`. There the module still asserts statuses, diagnostics and snapshots, and reports every open and read observation, trial 4’s among them, as not run with that reason. It prints no passing line for SC-010, and a skipped observation is not evidence. On Linux a recorder that cannot start or watch is a failure, never a skip, so the standing gate cannot go quiet. Delivery evidence needs a Linux run.

### Trials

1. Make two kinds of legacy-shaped home. Every invocation constructs one with the standard library: the skills, templates, hook, policy and modes that the historical installer leaves, a synthetic public profile as `init` would add, no evidence file and no published reader. An invocation with the legacy tree also makes one with the pinned historical installer from the [historical control](#setup), compares the entry names, types and modes that installer leaves with the constructed ones so they cannot drift, and adds the same profile. Run trials 2 to 9 on the constructed home in every invocation, and again on the installed one when the tree is supplied. Without the tree report that variant as not run. In each home write a harmless non-key marker line, ending in LF, at the reserved name as a single-link regular file of mode 0600 owned by the trial user. Snapshot the skills, templates, hook, policy, profile, marker and every mode, and the absence of an evidence file.
2. Run the corrected upgrade. Require status 1, `installer.reader-name.occupied`, no reader or handoff on either output stream, zero open and zero access events on the marker, an unchanged snapshot and no new file anywhere under the home or the skill directories.
3. Repeat with a symbolic link to a marker, a dangling link, a directory holding a marker, a FIFO and a second hard link, one fixture each, with the same expectations. Bound the FIFO run by a timeout. Then run the permission trials under an unprivileged identity. With effective UID 0 the modes do not restrict anything, so report these trials as not run.

   | Selected home | Mode | Entry at the reserved name | Required diagnostic |
   | --- | --- | --- | --- |
   | Cannot be searched | 0600, and separately 0000 | None, and separately the marker | `installer.reader-name.indeterminate` |
   | Searchable, cannot be listed | 0300 | None | `installer.reader-name.indeterminate` |
   | Searchable, cannot be listed | 0300 | The marker | `installer.reader-name.occupied` |

   Each row requires status 1, no reader or handoff, zero managed writes with the mode unchanged, and zero open or access events on any entry at the reserved name. Restore the mode, remove any marker and require a successful installation.

   Then bind the two neighbors of that table. Install successfully, provision a synthetic record, set the home to 0300 and repeat the installation. Require success, zero open or access events on the record, unchanged record and evidence bytes and mode 0700 afterwards. In a second such fixture remove only the record before setting 0300 and keep the evidence. Require `installer.reader-name.indeterminate`, status 1, no handoff, zero managed writes and the mode unchanged. A refusal of every unlisted home breaks the first trial, and evidence that overrides an undetermined result breaks the second.

4. Failing control, in every invocation. In a disposable copy of the installer remove only the reservation refusal. Upgrade the same legacy fixture, do not provision, and run the byte-matched installed unattended lookup in a fresh shell. The recorder must report open and access events on the marker while the lookup exits with a confirmation format refusal. Restore the refusal, remove the fixture marker and require a successful installation with one valid evidence file.
5. With the reader published and no record, run the installed lookup and require the missing confirmation diagnostic with no profile open. Provision a synthetic record through the reviewed step. Repeat the installation, then install a second home, then repeat the first again. Require success each time, zero installer open or access events on the record, unchanged record bytes and an unchanged evidence file.
6. Keep a legacy home with a marker and copy into it the evidence file of the other installation. Require the occupied refusal. Separately give the legacy home an evidence name for its own identity that is nonempty, linked, multiply linked or of another mode. Require refusal with no open of either entry. With the reserved name free, an unexpected entry at the evidence name refuses as `installer.reader-name.evidence`.
7. Fail one skill publication and require no evidence file. In separate disposable copies write the evidence before publication, drop the identity from its name, and accept any evidence without the metadata rule. Each must break its own trial. Omitting the evidence write must break trial 5. Restore each.
8. At the setup handoff offer the reserved name as an agent location and as a signer location: the literal path, a symbolic link to it, a chain through it, a dot and parent traversal through a linked ancestor, another hard link to an existing record, a case variant, a new destination at the name and a location under a directory at the name. Require `setup.reader-name.reserved`, no init operand, no write and no open of the entry. A sibling name and the same basename in an unrelated directory pass. Remove the check in a disposable copy and require the init operand assertion to fail.
9. Select a home that does not exist yet but that `mkdir -p` would route to the legacy fixture: `<legacy>/missing/..` and `<parent>/missing/../<legacy name>`, by flag and by environment, absolute and relative. Separately select `<parent>/dangling/home` through a dangling intermediate link. Require status 1, `installer.reader-name.indeterminate`, no reader or handoff, `missing` still absent, an unchanged snapshot and zero open or access events on the marker. As the failing control omit only the `..` rule in a disposable copy: the upgrade of `<legacy>/missing/..` then succeeds, and the installed unattended lookup is recorded reading the marker. Restore it. A new home several missing levels deep, with a trailing slash, and a new home reached by `..` through an existing linked ancestor both install.
10. Bind the standing gate, on Linux. The delivery verification runs this one, never the focused proof, which the hook suite itself invokes. Copy the checkout’s files to a disposable directory, remove only the reservation refusal from that copy’s installer and run its `plugins/tests/test-hooks.sh`, without a legacy tree, with the built binaries supplied as `HANDFEST_BIN` and `HANDFEST_MCP_BIN`. Require a nonzero exit attributed to trial 2. Run the unchanged copy and require success.

## Delivery evidence

Record all four brief acceptance criteria separately. Give `legacy-reader-record-read` from run `5c8d04f4`, event 5893, its own entry with the SC-010 command, the recorded event counts, the failing control, the restored result, the recorder limits and the reservation window that stays open. Give `cli-reference-preview-scope` and `unreadable-home-trial-fixture`, both from the analysis of `177a0c5`, their own entries: the first with the reference comparison and its failing controls under FR-007 and SC-005, the second with the three permission rows of [trial 3](#trials), their controls and restored results under SC-010. Give `reservation-proof-default-run`, a security finding, its own entry under FR-012 and SC-010: the hook suite command run without a legacy tree, the [trial 10](#trials) failing control, the restored result and the printed not-run lines. Give `subcommand-inventories-outside-scope` its own entry: compare the subcommand names in the built `handfest --help`, leaving out `help`, with the CLI row of `ARCHITECTURE.md` and the `handfest` line of `packaging/README.md`. The planning-base text is the failing control, lacking only `preview-revocation`. Require equal sets afterwards, a change of that one name in each file and an unchanged `docs/status.md`. List every trial or control that did not run with its reason. Record the result of each [integration recheck](plan.md#integration-rechecks). Keep the 5403C11 legacy failures and corrected outcomes for all three skills, and the 5403C15, 5403C17 and 5403A11 observations about complete actor IDs and authority. Include original historical and upgrade controls, fresh command statuses and local proof logs with revision, digest and accessible locations for independent review. Historical diagnosed defects and successful controls inform the review. Publication, live signing, real service activation, network and platform sign-off remain outside the proof. Fresh independent analysis approves the nine artifacts before implementation or patch reuse. The delivered revision and fresh evidence then require independent review, with every finding reconciled before close-out. [Original review register](../../.brokkr/state/tasks/handfest-roadmap/RELEASE-REVIEW.md) · [Brief](../../.brokkr/state/tasks/handfest-roadmap/HF-904.md)

## Entry 689 proof

Use a separate evidence entry for each source below, even though the two analyses agree. Run changed and restored controls against the delivered revision and retain the exact observation and scope limit for each.

| Finding in both analyses | Requirement and proof |
| --- | --- |
| `verification-signing-scope` | SC-004 and SC-009. Record commands and disposable software fixture signing for the existing hook, packaging and Rust suites. Include the bootstrap benchmark and conditional APT and RPM trials. Record unavailable tools and skipped cases explicitly. Record zero real writer, signer or service calls in the separate handoff proofs. |
| `reader-absence-mode-proof` | FR-009 and SC-007. Exercise each named setup and first-write mode and run ordinary use with the identical absent leaf before restoring it. Occupy the witnessed ledger and sidecar one at a time. [Reader controls](#existing-profile-reader-controls) |
| `writer-output-kind-control` | FR-007 and SC-005. Retain valid synthetic envelopes for both kinds. Independently feed malformed, truncated and wrong-kind output with status zero and observe zero publications and downstream calls. [Output trials](#output-validation-and-consent) |
| `approved-replacement-same-inode` | FR-007 and SC-005. Change only bytes at equal length after consent and require preservation of the intervening edit with zero renames or consumers. Obtain fresh consent in the restored positive. [Consent trials](#output-validation-and-consent) |
| `reader-root-alias-handoff` | FR-009 and SC-007. With the alias retargeted after lookup, observe the consumer receiving the selected bytes and identities. Changing the trusted binding independently withholds the handoff. [Reader controls](#existing-profile-reader-controls) |

[Analysis 1](../../.brokkr/state/tasks/handfest-roadmap/HF-904-analysis-689/analysis-1.json) · [Analysis 2](../../.brokkr/state/tasks/handfest-roadmap/HF-904-analysis-689/analysis-2.json)

### Output validation and consent

Keep writer and consumer substitutes inert. For each signed handoff use a complete synthetic envelope with the existing eight fields, representative canonical words and dummy signature bytes. In the complete wrong-kind case preserve the writer exit status and JSON shape, with the other kind’s valid canonical words. Check structure independently of the real verification required at use. Return status zero with a nonempty truncated document, a malformed document and the other complete kind in separate trials. Require zero publication, readback adoption and consumer calls, unchanged previous bytes and identity or continued absence, and cleanup of the owned sibling. Restore successful publication after each trial. For each expected kind independently use a valid same-kind baseline and one parseable JSON fault per trial. Duplicate, remove and add keys separately, including escaped duplicate spellings. Alter one required field at a time to an inadmissible type. Exercise booleans, fractional values and both signed 64-bit overflows independently for each timestamp. Include an empty string in each required string position, especially the signature. Test malformed field encodings and invalid canonical headers separately. The complete wrong-kind end-to-end refusals remain required on both routes. A changed set of valid same-kind mandate words must expose removal of the approved-byte comparison with kind checking intact. For each kind separately exercise the actual shared kind predicate before either approved-byte comparison with a complete otherwise valid envelope of the other kind. Require the exact kind refusal. Removing that decision alone must change this isolated observation. Never infer kind coverage from publication counts already protected by byte comparison. For revocation obtain the approved bytes from the [actual public preparation and consent path](#revocation-preview-and-consent). Use an independently checked inert canonical fixture only as the comparison oracle, including the exact terminal LF. Exercise both presence and absence of a reason. Keep the right kind, writer success and all other JSON fields fixed. Omit only BY, only TARGET or only EFFECTIVE in separate trials. Independently change a valid complete target, add or remove a reason against approval and omit only the final LF. Exercise both ledger modes with inert recording observations. Require the exact body comparison refusal before publication, earlier target bytes and identity intact or continued absence, cleanup of the owned sibling and zero consumer calls. Record any simulated earlier ledger effect separately and require reconciliation. Absent independent approval stops before the writer. Demonstrate a comparison-only fault with the right version and a different complete canonical body. Restore the intact procedure after each trial. For each end-to-end fault preserve the previous bytes and identity or continued absence, clean owned temporary files and count zero publications and downstream calls. Restore successful publication after each trial.

For both draft and signed replacements, intervene after consent and before final comparison. Overwrite the prior target in place with different bytes of the same length and keep inode, owner, mode and link count unchanged. Require no publication or consumer calls, exact edited bytes and identity retained, and cleanup of the owned sibling. Omitting only the final byte comparison must fail. Restore the check and exercise fresh consent for the new version. Exercise the same cases for revocation destinations and retain independent recording evidence.

Record publication refusal independently of cleanup. For a known late collision keep the newly occupied target byte for byte. For uncertain publication observe the final name and private sibling without a retry. If the operation records a revocation, reconcile the file observation with the separate ledger observation before permitting another recording.

## Revocation preview and consent

Use the [reviewed preparation](contracts/README.md#public-revocation-preview) from the installed guidance. Invoke the actual selected CLI’s read-only preview under the trusted executable binding. Compare captured bytes with a separate expected fixture. Keep the public preview separate from the inert writer. Extract its exact public steps with the same checks as the other inert handoffs, including consent and the final vector transfer. Keep the signer, actual writer, ledger and external interaction inert. For the selected signed target, compare the complete verification argument vector independently and provide a controlled verified-chain result. Refuse missing, failed, malformed, duplicate or wrong-target results and changed chain identity before the recorder. For a key use the checked public profile operand. Do not feed approved bytes to the step under test.

Use at least three reviewed signed-file hops with distinct public IDs and identical checked files for each run. Retain the successful process status, exact verification vector, reviewed final target, array length, integer count and all unrelated output fields. In separate inert results replace only one nonterminal ID by another valid fixture ID, then exchange only two nonterminal IDs. Independently restore the complete array and change only the integer hop count. Test a boolean in place of that count as a separate type refusal. In each ledger mode require a specific ordered-ID or count refusal before any writer, no recording and zero consumers. Restore the exact result between trials and require the one successful inert handoff. The ordinary reader must have its existing selected ledger in both modes.

In each recording mode and for each of the three writer selectors (signed file, direct reviewed mandate digest, complete key), try both an absent and a present reason. Include quotes, backslashes, non-ASCII text, a leading dash and a path containing spaces. Freeze the reviewed second at `2028-02-29T23:59:59Z`. Compare the full preview with independent expected UTF-8 bytes including the last LF. Assert the decision occurs before any recorder call. Advance modeled UTC into March before releasing consent. Require exactly one inert call on success. Compare every operand, target, explicit actor, exact original timestamp, reason presence and value, checked temporary path and ledger presence or absence. Check all published examples for the same behavior. The saved approved text and vector stay unchanged across the clock rollover.

From the successful fixture independently withhold approval, cancel, supply EOF, lose the snapshot, change one public field, change only the approved context, alter the vector or time, replace the target and substitute relative time. Require zero writer calls, zero publication, zero consumer calls and unchanged prior state or continued absence. Restore each fixture before the next trial. Run the existing independent post-writer validation cases separately. A changed complete body after a simulated recording still requires reconciliation.

## Fixture origins

Retain the real installer checks on each deployment, including all three installed skills, handoff and generated templates. On normal completed setup the [installer](../../plugins/install.sh#L537) creates or preserves the policy before copying its example. [Init](../../crates/handfest-cli/src/init.rs#L182) creates or checks the database before exposing the profile. Record those facts separately from modeled histories. No ordinary first-write success is claimed after a completed install and init.

1. For the real recovery trials use the actual checked installer and installed bytes with the established harmless fixture profile and ordinary ledger. Observe successful ordinary access. Remove exactly one active leaf in the private fixture and retain the prior identity and bytes as independent history. Run the exact history and confirmation handoff. Require recovery with zero creations and no automatic refresh, even with the reviewed template and affirmative response. Repeat with history unavailable and prove the same refusal. Restore from the saved private fixture to check ordinary use. Never perform these removals on an operator installation.
2. Exercise each restricted first-write success under a separately constructed model. Start in a new empty private directory with no installer or init run there. Record pristine creation and every fixture operation in the harness, including the never-present destination. Reproduce the selected layout and permissions, install only the exact byte-checked public reader and handoff from the real run with the two separately assigned fixture bindings, and provide the checked executable record for this identity. Validate the assignments independently and compare every other byte with the extracted reader. Supply an inert public profile with paths for this physical root, other required operating files, checked template source and trusted paths. For the policy model provision an initialized disposable ledger and never create the active policy. For the ordinary ledger model supply a policy and never create the ledger, its companions or checkpoint. Confirm the full creation trace and lstat observations before any decision. Keep the example and other inputs unchanged across comparison runs.
3. In the model drive the actual extracted decision and publication logic using independent known-new history and fresh fixture consent. Count each call and its effect as specified above. Separately withhold the trace, indicate prior use, change the bound root or supply only a generic yes. Require recovery and no initial call. The model establishes control behavior under the stated preconditions only. Record the real installed loss cases and modeled preconditions separately. Never distribute fixture history as operator evidence or add state to the profile.

## Public preview checks

Run the new focused CLI tests in the same pinned offline environment. Compare raw stdout and successful status against independent UTF-8 byte fixtures. Use ordinary dates and the valid year-0000 leap day in the full inert handoff, with the original second unchanged at review and release. Use the last second of year 9999 for a preview-only domain boundary. A real writer still requires a valid later end. Test a valid U+200C within the actor name through ordinary profile lookup, preview, displayed review and recorded arguments. Keep all existing prohibited characters as refusal cases before display. Check missing or multiple selectors, a malformed ID, invalid date, relative time, invalid kind, malformed name or reason, output failure and prohibited writer flags. Require no file creation, ledger access, signer or external calls. Assert exact core output bytes and that rejected input never reaches the writer.

In the operator block independently exercise missing preview capability, nonzero status, unexpected stderr, absent or malformed output, a boolean, a fraction, negative and oversized integers, invalid UTF-8, an extra document, a missing transport LF, a missing body LF, [a changed second preview](#observe-both-preview-calls) and mismatched approval. Require zero writer calls and zero consumer calls in all these cases. Also exercise the full digest route through a proper preview and one inert writer. Omit only the digest alternative in the guidance trial and require a named coverage failure. Restore the original and require all three selectors to pass. Use the shared publication rules and independent consent in both recording modes.

Run the [reference entry comparison](contracts/README.md#cli-reference-entry) in the same focused tests. Record the flag sets, each case's status and framing, and the four in-memory failing controls: a removed flag, an added flag, a changed status and a changed framing. Run the [argument parse harness](contracts/README.md#argument-parse-harness) on its literals and again on the captured vectors.

Record the workflow and no-default-feature core, Clippy and thumb checks in the host matrix. A missing compiler target, unavailable recipe compiler or skipped workflow trial is an unmet check. Measure each changed production function, published Python block and test helper against the house ceilings including at most seven parameters. Record coverage and focused refusal checks for every new CLI branch.

## Observe both preview calls

For T006 and T016 exercise the published procedure on independent synthetic profiles for both names. Include a name containing an embedded double quote, a backslash and U+200C together, spaces, a leading dash, non-ASCII letters, shell punctuation and a literal backslash followed by u0041. For each [single checked decoding](contracts/README.md#profile-name-operands) compare the raw argument to the exact original profile string obtained independently of the reader. Compare the draft literal and the entire BY line against an independently encoded expectation from that original name. Record the exact single argument including `--by-name=` at both preview entries and at the inert writer. A quoted-token argument, second decode, extra argument or changed scalar sequence fails even if the commands agree with one another. Keep a raw name containing literal quotes as a passing case. Reject malformed, truncated, non-string, extra-document and noncanonical transfers before preview or writer handoff.

On each of the three target routes in each ledger mode, use a recording adapter at the installed command boundary. Keep the real preview for both successful baseline renders and keep the writer and consumers inert. Observe exactly one successful public call, the independent human review fixture and its affirmative decision on the first complete result, then exactly one second public call with the same executable identity and identical argument bytes. Keep operands, approved bytes, time, target, binding, workspace and writer fixture fixed. Compare each actual output with the same independent canonical body and with each other. Require one inert writer invocation only after all post-consent checks pass. An absent second call, an uncounted retry or a second call before consent fails even if the first response is reused and the writer receives the right body.

Next change only the returned octets of the second call in that recording adapter. Keep successful status, empty stderr, framing, UTF-8 and body termination valid. Use different complete canonical words with an independently prepared alternate reason. Keep the first render and affirmative consent exactly as recorded. Require two calls with unchanged arguments, refusal at the post-consent comparison, zero writer, publication, ledger handoff and consumer calls, unchanged previous targets or continued absence and complete private cleanup. Restore only the second response and require two matching calls and one inert writer in order. Withhold consent separately and require one preview and no writer. Preserve independent end-to-end refusals in both kind directions. Each isolated wrong-kind trial must report the kind refusal before any approved-word comparison. Keep the same-kind byte checks separate. In two additional trials retain the exact approved stdout on both calls. Change only the second exit status to a nonzero value with empty stderr, then separately keep status zero and add unexpected stderr on only the second call. Require the distinct post-consent status or stderr refusal before body comparison, exactly two identical argument vectors in order with affirmative approval between them and zero writer, publication, recording and consumer calls. Check the previous target or its continued absence, ledger preservation and private cleanup. Restore only that failure and require the complete successful trace and one inert writer. Repeat for each target selector and recording mode. A refusal by the first call does not count.

## Witnessed history

For the real Section 4.5 instructions run the inert handoff with ordinary inputs and ordinary history fixed. Keep all five witnessed names absent, all other checks successful and consent affirmative. Supply independent operator history tied to that exact witnessed destination. Require one inert handoff for known first use and zero for known loss of a prior database, unknown history, a custody gap or history for another installation, identity or leaf. Also keep ordinary history known and offer only that history as proof of witnessed first use. Refuse. Withhold consent separately on valid history. Repeat with a companion appearing before handoff and with lost continuity after consent. Restore each fixture independently. Verify the ordinary ledger, companions, configuration and surrounding state unchanged. Never create an actual witnessed ledger.

## Installed procedure and validity observations

After the final body is reviewed and its digest is pinned in the installer, run the real installer with a disposable HOME and an allowlisted PATH containing Bash and the ordinary install utilities but no Python executable. Start the fixture driver outside that environment. Exercise `sha256sum` and, on hosts with the system `shasum`, the fallback with `sha256sum` unavailable. Observe the actual selected checksum utility and compare all three installed bodies and the printed handoff against an independent extraction of the reviewed body, including every interior blank line and the final LF. Repeat installation with the same restricted PATH. In each exercised checksum path also run the interior-deletion refusal and restoration with Python unavailable. Exercise missing utilities, failed checksum status, malformed checksum output and a missing or malformed trusted pin independently. Each must refuse before any managed change or handoff.

In the existing installer tests preflight the [new protected guide input](contracts/README.md#installed-operator-procedure) alongside all prior sources. Independently break its location, readability, type, link count, parent identity, physical separation, delimiters, complete body and each original slot. Include an interior deletion of one approval instruction with both delimiters, nonempty valid UTF-8, terminal LF and every template slot intact. Use the actual installer, unchanged trusted installer digest and a fresh snapshot of all managed locations. Require the procedure completeness refusal before any change, including absent destinations. No handoff may be produced. Restore the exact procedure bytes, require success and compare all four rendered copies with the complete reviewed body. Require failure before managed changes and success on restoration. Exercise fresh and repeated installations from complete isolated copies of the source tree. Freeze the expected procedure by an independent extraction before installation. After installation make the disposable source tree unavailable, enter a fresh unrelated directory with the isolated installed tools only and follow the actual localized reference starting at each installed skill and the installer handoff. Match exactly one complete block including delimiters and final LF against the frozen bytes. Reuse its real local definitions and bindings and run the checked public previews through that block under the inert writer and consumer observer. Require the same ordered calls, explicit review and exact single successful inert handoff. Do not execute unverified text. Independently remove, duplicate or alter the installed block or misdirect its reference in each copy. Require the local lookup or byte check to fail before execution and the restored procedure to succeed.

For T016 compare both [resolved approved seconds](contracts/README.md#approved-validity) with the actual checked artifacts. Use precomputed UTC and Unix pairs, year 0000 including leap day, the epoch, negative seconds and the maximum, valid boundaries, reversed or equal intervals and invalid dates. Keep direct and request writers separate. Exercise revocation with each selector and ledger mode, both arguments explicit, each omitted independently and both omitted. Preserve the exact approved arguments, decoded seconds and all preview calls. Change each operand after consent separately while keeping the words fixed. Require refusal before the writer. Then, on the controlled writer boundary, use complete correct-kind outputs with the same approved words, successful writer status and otherwise identical valid fields. Change only `valid_from` to another admissible second. Restore it and change only `valid_until`. Keep a strict nonempty interval in each trial and isolate the failure at the changed endpoint. Require one inert writer, zero publication, zero consumers, preservation of a prior target and of an absent target in separate fixtures, and complete private cleanup. For a potential ledger write demonstrate the separate reconciliation stop even on successful writer status. For successful nonrecording revocation keep the existing selected ledger present and checked by the ordinary reader. Require no `--ledger` operand at the writer and no recording. Remove only the selected ledger and require the installed ordinary procedure to stop before handing off any writer, with zero consumers and no recreation. Restore the selected ledger and require the original success. In the recording case require the single checked ledger operand and keep the independent reconciliation check for any possible write. Restore both seconds and require successful checked publication before use. Keep the malformed-field, wrong-kind, canonical text and status tests separate.

### Independent validity and actor observations

Exercise the [two operations of the checked preview](contracts/README.md#installed-preview-interface) separately with the actual CLI. Check the single timestamp argument, negative seconds, the documented extremes and year 0000, leap dates and malformed calendar values against an independent fixture oracle. Run with only public inputs. Refuse mixed or duplicated modes and observe no render or writer activity in timestamp mode. For each endpoint separately, before consent and after consent, substitute failed status with plausible bytes, successful status with stderr, malformed output, or a different valid second in the repeated check. Require the matching stop with zero writer or consumer calls. Restore the checked arguments and pair independently. Keep the isolated precomputed endpoint comparisons against the checked artifacts. Only the fixtures calculate calendar expectations independently.

For each mandate path and the revocation path, preserve the successful inert writer, canonical text, expected kind, complete structure and approved endpoints. Replace only the returned signer KeyId with another complete public fixture ID. Restore it and then change only the actor kind to another permitted spelling. For each wrong field require the precise metadata refusal, one inert writer, zero publication, zero consumers, private cleanup and preservation of both initially occupied and initially absent destinations in separate trials. Exercise recording and nonrecording where applicable, with the selected ledger present for ordinary reading. A possible write requires separate reconciliation. Restore each field alone and require the checked publication and one inert consumer. Never invoke a real signer.

### Raw source and actual argument checks

For T004 and T011 compare the normal, fresh-shell and refresh prerequisites to each real installer trial. The checkout must include the complete reviewed `docs/guides/quickstart.md`, installer and plugin sources. State the actual Bash and utility requirements including private capture, `find`, `stat`, `tr`, `cmp` and one of `sha256sum -b` or system `shasum -a 256 -b`. Correct the minimum-tool statements in both `plugins/README.md` and the header of `plugins/install.sh`. Keep the separately required Python versions for running the installed procedure and the later tests. Install without Python on the allowed PATH. Remove only the guide, then each required byte tool, then both checksum choices, restoring between cases. Confirm the documented fallback when only the primary checksum utility is absent. Repeat each removal with a selected home that does not exist and require it still absent afterwards. For `find` and `stat` require [`installer.tool.missing`](contracts/README.md#diagnostics) and status 1. Moving that check after home creation in a disposable copy must fail the absent-home assertion. On every refusal require the specified preflight status and diagnostic, no handoff, unchanged managed snapshots and removal of private captures.

For each checksum selection repeat the real T011 comparison with a correct guide and trusted pin. Then place a single raw NUL between two printable bytes inside the otherwise unchanged protected body. Make the edit with the external fixture driver and independently verify the one-byte delta, intact delimiters, slots, UTF-8 bytes and final LF. Deleting that one byte must yield the exact approved body. Keep the checksum pin fixed. Observe the actual raw check before shell text conversion. Require a preflight refusal with no managed write, no new destination, no handoff and private cleanup. Exercise fresh and occupied destinations. Remove only the inserted NUL, rerun successfully on both available utilities and compare each of the four rendered copies. Retain the distinct interior deletion control. Preserve trailing spaces, tabs, backslashes, multibyte text and terminal blank lines in byte-copy fixtures. Record only the checked public inputs and outcomes.

For T016 capture each actual installed procedure's complete handoff arguments in an inert recorder before any writer action. Use a valid negative interval, `--valid-from=-4` and `--valid-until=-1`, with the approved instant at `1969-12-31T23:59:57Z`, and the matching fixture clock for tests that require one. Check direct sign, request and each revocation target in both ordinary recording modes. Include revocation with each endpoint omitted and both omitted. Require precisely one equals-form argument for each supplied endpoint, none for an omission and the original vector in exact order. Keep the reviewed effective second and default final second calculations separate from the observed options.

Feed the exact captured vectors, including the program name, into the real `Cli::try_parse_from` in the [argument parse harness](contracts/README.md#argument-parse-harness). Assert the exact typed command, endpoint strings, omission flags, ledger choice and integer results through `parse_timestamp_arg`. Do not execute dispatch, open a key, contact a socket or use a real signer. Change only one supplied negative argument at a time into two arguments, for example `--valid-from` and `-4`. Require the exact Clap `UnknownArgument` refusal. Restore its original spelling and require the typed parse to pass. Retain separate recorder, consent, computed interval, approval and publication assertions.

## Residual correction proof

These trials supply SC-011 to SC-022, with the four findings of the plan check at `df7b22a`, the one of the check at `678c726`, the five of the check at `30c1722` and the four of the check at `30e66aa`, against the [residual correction interfaces](contracts/README.md#residual-correction-interfaces). All run offline on disposable homes with synthetic profiles and generated software keys, the published blocks byte for byte, and stub clients, signers and CLIs that record each call. No trial starts a harness, a real service or a live action. A control that cannot run prints not run with its reason, and is not evidence.

A removed guard means one change in a disposable copy of the published block or script, asserted to apply exactly once. The trial must then fail on the named observation, and pass again with the copy restored.

### Split inventory

Split before changing behavior, and commit the move alone. A list of names, assertions and result calls is not enough, because most controls are single calls to asserting helpers such as `refuses`, `refused`, `stopped`, `expect`, `staging` and `succeeds`, and many are rows of case tables. The comparison therefore covers the complete text of every top-level function, class and table, and every other top-level statement, as Python's syntax tree prints it:

```python
import ast, collections, difflib, re, sys
from pathlib import Path

def units(folder):
    found = collections.defaultdict(collections.Counter)
    for path in sorted(Path(folder).iterdir()):
        if path.suffix not in (".py", ".sh"):
            continue
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".sh":
            text = "".join(re.findall(r"<<'PY_ADOPTION'\n(.*?)^PY_ADOPTION$", text, re.M | re.S))
        for node in ast.parse(text).body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                key = node.name
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = getattr(node, "targets", None) or [node.target]
                key = " ".join(ast.unparse(target) for target in targets)
            else:
                key = "<module>"
            found[key][ast.unparse(node)] += 1
    return found

before, after = units(sys.argv[1]), units(sys.argv[2])
changed = 0
for key in sorted(before.keys() | after.keys()):
    if before[key] != after[key]:
        changed = 1
        old, new = ("\n".join(sorted(side[key].elements())).splitlines() for side in (before, after))
        print(f"== {key}: {sum(before[key].values())} before, {sum(after[key].values())} after")
        print("\n".join(difflib.unified_diff(old, new, "before", "after", lineterm="", n=1)))
sys.exit(changed)
```

The script takes two directories. Fill one new directory with `test-installed-guidance.py`, `test-operator-handoffs.py` and `test-hooks.sh` from the starting commit `186f17c57a0f4ae107eb074f54ddc610d47794bb`, and another with every `plugins/tests/*.py` file and `test-hooks.sh` of the move commit. Keep the script in a third. Run it with `python3 -I`, with the same interpreter for every run, and keep its output as `split-differences.txt`.

A move keeps function bodies and tables unchanged by binding the loaded names at the top of each module. Every printed difference is listed with its reason. The only reasons are module loading, one entry point per module, copies of small helpers that two modules need, and a statement that must change its text to reach a moved name, listed old beside new with the same checked values. A removed or changed trial, control or case row is not an allowed reason. `git diff` of `test-hooks.sh` at the move must only remove the embedded block and add the module starts.

Prove that the comparison sees a loss. In three disposable copies of the moved tree remove one `refuses` call, one `staging` call and one row of a case table. Each run must print a difference that the reviewed listing does not hold, so `cmp` of its output with `split-differences.txt` fails. Restore and require equal bytes.

Run the hook suite at the starting revision and after the move and compare the multisets of its passed and not-run lines, with digits normalized. Run the same script again from the move commit to the delivered revision, and list each difference with its reason, such as a new trial, the new placement operands or a [moved fixture file](#fixture-layout-for-the-protected-directories). No assertion, control or row of the move commit may be missing there. Run `wc -l` and `awk 'length > 160'` over every module.

### Placement matrix

Each case starts from a passing adoption with every link and search directory outside the writable roots, then places one entry and runs the published blocks. A placement refusal prints `adoption.placement.exposed` with a nonzero status, starts no client, leaves `handfest_hook_env` or `expected_proxy` unset and leaves the bytes of every client setting and configuration file unchanged. The `PATH` rows are [observed separately](#search-path-settings). `agy` and Claude Code use the guide's Section 5 blocks. Codex and dsh use their README blocks.

| Case | Hook | agy, Claude Code | Codex, dsh |
| --- | --- | --- | --- |
| Home spelled through a link in a writable root | Run | Run | Run |
| `HANDFEST_BIN` chosen as a link in a writable root | Run | Run | Run |
| `handfest-mcp` found as a link in a writable root | Not applicable: the hook starts none | Run | Run |
| Link in the middle of a path, in a subdirectory of a root | Run | Run | Run |
| Chain of links with only an intermediate one in a root | Run | Run | Run |
| Relative link | Run | Run | Run |
| Linked search-path directory | `python3`'s | `handfest-mcp`'s | `handfest-mcp`'s |
| Writable directory ahead in the search path, present and missing | Run | Run | Run |
| Empty entry and relative entry ahead | Run | Run | Run |
| `python3` behind a link, and behind a directory, in a writable root | Run | Not applicable: templates start no `python3` | Not applicable |
| Installed hook script linked into a writable root | Run by a direct call of `handfest_check_placement` with the kind `hook`, acceptance included. The published block refuses the linked script earlier with `adoption.source.invalid`, which the same trial records | Not applicable: templates use no hook | Not applicable |
| `/bin/bash` under a declared root | Run | Not applicable | Not applicable |
| Control: link whose entry and whole route lie outside every root | Accepted | Accepted | Accepted |

Every row that is not about a mount runs with the table [substituted](#mount-device-trials) by one that holds only the host's line for `/`, so that a mount of the host cannot refuse in place of the guard under test. The accepted controls also run with the real table. For `/bin/bash`, declare its directory writable and pass a `CLIENT_PATH` holding a stand-in `python3` elsewhere, so no other walked entry can cause the refusal. Also require refusal for the earlier `-- PROGRAM` form, an unknown kind, no command on the search path and a stated program that is a different file from the one found. For the linked home, repeat the review's reproduction: the refused adoption leaves no hook command that a replaced link could redirect.

Removed guards, each breaking its own rows:

- the exposure test on yielded entries: every linked row is accepted;
- every yield but the last: the middle and chain rows are accepted;
- the walk of search directories before the holder: the writable directory ahead is accepted;
- the absolute-entry requirement: the empty and relative rows are accepted;
- the walk of `/bin/bash`: its row is accepted.

No removal compares the ancestors of a holder, because the rule makes no such comparison: every directory above a holder is the holder of an earlier step of the same walk. The subdirectory row is bound by the exposure test, and a root that is a view of a directory above a holder by the [closed table cases](#closed-table-trials) of guard R.

The [protected directory trials](#protected-directory-trials) add the rows for writable roots that show a protected directory.

The reader's reserved record trials and the key setup location trials must still pass unchanged, which binds the shared walk for its other users.

#### Search path settings

Run the published blocks with `env` holding `PATH` in the edited copy, for a new and an existing destination.

| Case | Required observation |
| --- | --- |
| Claude hook settings | The publication block prints `adoption.hook.settings`, the live settings file keeps its bytes or stays absent, no consent is asked, `claude_settings` is not set, `handfest_hook_env` is unset and no client starts. |
| Published settings changed to add `PATH` | The start block prints `adoption.hook.settings`, `handfest_hook_env` is unset and no client starts. |
| Private entry of agy, Claude Code and, where its entry is private, dsh | The first `handfest_check_client` prints `adoption.client.command`, the destination keeps its bytes, nothing is published and no client starts. `expected_proxy` stays set. |
| Project entry and Codex entry with `PATH` | The existing environment refusal, with the destination unchanged. |

Removing the `PATH` condition of either step accepts its rows. Removing `handfest_prepare_hook` from the publication block changes the live settings file in the first row, which must fail the trial.

### Protected directory trials

These bind the [protected directories](contracts/README.md#protected-directories) for staging and placement, with both a selected home elsewhere and an existing default home. Build each fixture home with all five managed directories, a subdirectory of `mandates`, a ledger, the user unit directory, a key directory of mode 0700 and a shared directory at `outer/shared`, so that `outer` belongs to nothing else.

Supply identities by giving one chosen inode the identity of one member in a disposable copy of the block, by overriding `ident`. For each member run four positions:

| Position of the supplied identity | Observation |
| --- | --- |
| The shared directory | `adoption.staging.private`, no outputs. For a home, `adoption.staging.shared` from the earlier home rule. |
| `outer`, above the shared directory | `adoption.staging.private`. For a home, `adoption.staging.shared`. |
| A directory walked inside the shared directory | `adoption.staging.entry` |
| A writable root, in `handfest_check_placement` | `adoption.placement.exposed`, with no client start, export or changed destination |

The members are:

- for the selected home and again for the default home: the home, `state`, `mandates`, `hooks`, `templates`, `public` and the subdirectory of `mandates`;
- the user unit directory;
- the directory of a listed private file, and the directory of a listed name that links to a file elsewhere.

A listed file itself and a directory higher above it are run inside the shared directory and as the shared directory. A writable root also gets the identity of the directory above a listed file.

Further rows, without a supplied identity:

| Case | Observation |
| --- | --- |
| Ordinary shared directory with a subdirectory and a file, and an ordinary writable root | Accepted |
| A second hard link to the ledger of each home, inside the shared directory | `adoption.staging.entry` |
| `hooks` of a fixture home replaced by a link, with the shared directory or the writable root at its target | Refused |
| The shared directory holds the confirmed executable | `adoption.staging.private` |
| Default home, unit directory and `public` all absent | Ordinary directories accepted |
| The metadata of a home or area cannot be read, or a subdirectory of an area cannot be listed | Refused |
| Placement with an empty private file list, a missing listed file or a call without the second `--` | `adoption.placement.exposed` |
| A supplied mount table lists a point below a writable root whose supplied identity is a protected one, as a directory and as a file | `adoption.placement.exposed`, naming the point, also with the mount device rule removed from the copy |
| A supplied table lists a point below a writable root on a filesystem and device number that nothing compared has | Accepted |
| The table is missing, empty or has a short line in placement | `adoption.placement.exposed` |

**Absent protected directories** (SC-012). The existing directories above an absent area are often above something else that is compared, and then they refuse without the addition. Each of these trials therefore tries a directory below which no other compared thing lies, with the substituted table, first as a writable root and then as the shared directory.

| Fixture | Tried directory |
| --- | --- |
| The user unit directory is absent | `$HOME/.config`, which holds no home, listed file or program |
| The default home and the user unit directory are absent, and the selected home, listed files and programs lie outside `$HOME` | `$HOME` |

Require `adoption.placement.exposed` and `adoption.staging.private` with zero writes, client starts and exports. Remove the addition of the directories above absent areas and require acceptance of all four. Accept a sibling of the tried directory's content, such as `$HOME/.config/other`, with the addition in place. A supplied mount point below a writable root with the identity of `$HOME/.config` is refused by the identity comparison, with the mount device rule removed from the copy.

For a writable root that gets the identity of the selected home, run the placement kind `mcp`. Removed guards, each breaking its own rows: the areas walk (the mandates subdirectory and hard link rows are accepted), the managed names (the linked `hooks` row), the user unit directory, the default home, the holders, the holder of the listed name alone, the confirmed executable, the Above comparison of the shared directory or root, the Inside comparison of the directories above it, the walked entry comparison, the empty list refusal and the identity comparison of mount points below roots, which runs with the mount device rule removed from the copy. Removing the areas walk and the managed names together must accept the `state`, `mandates`, `hooks`, `templates` and `public` rows of a fixture without links. That one paired change is recorded because either of the two alone already refuses an unlinked managed directory.

Run the sandbox's own bind mount as an extra observation where one exists: require two different paths with one identity, list the one as protected and require the other refused. Report it as not run where the host has none.

#### Fixture layout for the protected directories

The fixtures at the starting commit keep the signer file and the agent file directly in the directory above the shared directory and the writable roots. The new rule refuses that layout. Move those files into a private directory of their own below the fixture base and pass the list to placement. No assertion, control or case row changes its meaning, and each moved file is listed with the [split differences](#split-inventory).

### Staging trials

| Case | Expected |
| --- | --- |
| Every row of the [protected directory trials](#protected-directory-trials) | As listed there, then success restored |
| A supplied mount table lists a point inside, including an escaped name with a space | `adoption.staging.shared`, then success restored |
| The table lists the shared directory itself or a sibling sharing its text prefix | Accepted when its identities are ordinary |
| The table is missing, empty, has a short line or lacks the line of `/` | `adoption.staging.shared` |
| The platform is substituted | The table is not read and the identity cases still refuse |
| A real `mount --bind` under `unshare --map-root-user --mount`: a private directory inside the shared directory, and the `state` and `mandates` directory of a fixture home as the shared directory itself | Refused by the unmodified block, or not run where the host forbids the namespace |

Supply the table by substituting its path in a disposable copy. Removing the mount check inside the shared directory must fail its row. Also give an entry inside the shared directory another device number through the identity helper, require `adoption.staging.shared` and remove that comparison. The design sandbox refused `unshare`, so the real mounts are expected to be not run there.

### Mount device trials

These bind the [mount device rule](contracts/README.md#mount-device-rule) (SC-020). Run the published adoption blocks for the hook and for the template clients. Substitute the table path in a disposable copy with a file that holds the host's table and the supplied lines. Supply a device number or identity by overriding `ident` in the copy. The writable root `work` holds ordinary directories and files that serve as mount points.

Every refusal prints `adoption.placement.exposed` and one line that names exactly the refused point, with zero edits, exports and client starts, and the adoption succeeds once the input is restored.

| Trial | Supplied | Removal that must accept it |
| --- | --- | --- |
| Reported case: the directory of `HANDFEST_BIN` at `work/bin` | A line for `work/bin` on the fixture's filesystem, and the identity of that directory | The rule |
| The same for the directory of `handfest-mcp`, of `python3` and of a link on the home's route, and a program file as the mount point | As above | The rule |
| One per member: the selected home, the default home, a protected directory, a traversed entry, the holder of a traversed entry, a trusted executable and its holder | The member gets a device number and a filesystem of its own, by override and by a line at its path. The mount point gets both and an identity that matches nothing | The rule |
| One per source of the compared things: an area with the entries below it, a listed file's directory and the file, a walk step, and a line below an area that no entry shows | A member that only this source holds, as above. The area entry gets a device number only and no line, since a line below an area is itself a source | That source |
| Device number only | A line with a filesystem that nothing compared has, and the mount point's own guarded number | The number comparison |
| Filesystem only, as for another subvolume | A guarded filesystem in the line, and a device number for the mount point that nothing compared has | The filesystem comparison |
| Root that is a mount point | A line for `work` with a guarded filesystem | The clause for mounts at a root |
| Root inside a second view | A line for a directory above `work` that no compared path passes through | The clause for mounts above a root |

**Filesystem mounted below a holder** (SC-020). The added lines are one for a point below the holder, with a filesystem of its own, and one for `work/usb` with that filesystem. The identity and device number of `work/usb` match nothing compared. Run each with the root `work` and again with the root `work/usb`:

| Holder | Point below it | Removal that must accept it |
| --- | --- | --- |
| The directory of a listed private file | `keys/backup` | Listed file holders in the holder source |
| The directory of a link on the home's route | A directory beside the link | Link holders |
| The directory of a program file: in turn that of the confirmed CLI and, for the hook, that of an installed hook script linked out of the home, this one by a direct call of `handfest_check_placement` with the kind `hook`, acceptance included, because the published block refuses it earlier with `adoption.source.invalid` | A directory beside the program or the linked file | Program holders |

Each refuses and names `work/usb`, with zero edits, exports and client starts. The control for the excluded filesystem root wraps the walk generator in a disposable copy, so that it first yields a link step held by `/`, and adds an accepted line for a filesystem mounted below no other holder. It stays accepted. Removing the exception for `/` must refuse it. This supplied step stands for merged `/usr`, so the control does not depend on the host's `/bin`.

Controls, each accepted: a mount point below, at and above `work` with a filesystem and device number that nothing compared has, mounted below no holder, and a mount above `work` that compared paths pass through, on a guarded filesystem. The first is the control of SC-020. Removing the exemption for compared paths must refuse the last one.

Further refusals: a table that is missing, empty, holds a short line or lacks the line of `/` names no point. A listed point below a root that does not exist is refused and named. A point holding an escape byte is printed as `\u001b` with no raw control byte on standard error. Two refused points are both named, once each, in byte order. A point refused by identity is still named when a root is refused in the same run.

With the platform substituted the table is not read and the reported case is accepted, which is [example E1](contracts/README.md#guide-statements-and-examples).

Run the reported case, and a root that is a bind mount of an ordinary directory, with a real `mount --bind` under `unshare --map-root-user --mount` and the unmodified blocks. Report them as not run where the host forbids the namespace. A second mount that the host already has, such as a sandbox's, may be declared a root as an extra observation. It is no evidence for the reported case.

### Closed table trials

These bind the [closed table](contracts/README.md#closed-table) (SC-021). `plugins/tests/test-operator-placement.py` holds at least one case for every form that a `refused by` names, keyed by platform, row, column and form, and one for each member of a row: the selected and the default home, each managed directory of both, the user unit directory and the two kinds of listed file directory, both listed files, the link holders of the home, the CLI, `python3` and `handfest-mcp`, and each program and its holder. The hook script linked out of the home is one such program for the kind `hook`, and its cases call the staging and placement checks directly. The fixture builders are in `plugins/tests/proof-operator.py`. A case is data: the column says where to put the thing, the form says how, and the row says which thing.

A case is built by supplied identity on an otherwise ordinary directory or entry, so that as few guards as possible refuse it:

| Form | How a case builds it |
| --- | --- |
| `t` | The ordinary directory or entry at the column's place is given the identity of the thing |
| `p` | A directory is made inside the thing and its identity supplied in the same way. The thing is placed physically for the home, another protected directory and a link holder, where identity does not show what the guard reads |
| `a` | The identity of a directory above the thing, or above the name of an absent protected directory |
| `v` | The identity of the thing, and in S1 and P1 also of a directory above it, on a directory elsewhere. For D, a supplied table line with a guarded filesystem and a device number and identity that match nothing |
| `w` | The same for a directory made inside the thing |

The rows `t`, `p`, `a`, `v` and `w` do not reach the mounted parts of a link holder and a program holder, or a root that is a mount point directly below one. The `p` cases of D for those two rows, in P1 and P2, make a directory inside the holder and supply a table line at it. In one the line has a filesystem of its own and the directory and what is below it get its device number. In the other the line has the holder's filesystem and no identity or number is supplied, as for a bind mount. Run each with the mount at the root and with it above the root. In P1 the point is the directory made in the holder, and the root is that directory or one inside it. In P2 the root lies inside the directory made in the holder, and the point is the root or that directory above it. D alone refuses them and names the point, and each is accepted with D removed and without the line.

The `t` cases of D for those two rows, in P2, make a directory directly below the holder the writable root and supply a table line at that root: once with a filesystem of its own, whose device number the root and what is below it get, and once with the holder's filesystem. D alone refuses them and names the root, and each is accepted with D removed and without the line. As a control, a line at the holder itself with a root below it stays accepted, since compared paths pass through that mount.

The cases of L are built with a real link and no supplied identity for the physical forms: the link holder itself and a directory physically above it, holding nothing else protected. Its view forms use a directory that holds a real link for `that shows the link`, and one without any link for `that does not show the link`, each with the holder's identity or that of a directory above it. A mount point cell (S3 by T, P3) takes a supplied table line. A case without a mount table substitutes the platform. A writable root case runs the `mcp` kind unless its member exists only for the hook, because the hook's script makes directories of the selected home holders.

For each case require the identifier and the named points of the guards that refuse it. A case counts for a guard only if removing that guard alone, in a disposable copy, changes what the case observes: acceptance, another identifier or other named points. K, W, T, L, H, R, A and D each have a case that counts for it. Every case is accepted once all the guards that refuse it are removed.

#### Recorded pairs

Where no case isolates a guard, or two guards really refuse one physical placement, both are recorded and proven by three runs: with the first side removed the case still refuses, with the second removed it still refuses, and with both removed it is accepted.

| Pair | Case | Removing the first side | Removing the second side |
| --- | --- | --- | --- |
| H with K | An empty directory physically inside the selected home as the shared directory | `adoption.staging.private` | `adoption.staging.shared` |
| K with W | The directory physically above the confirmed CLI's holder as the shared directory | `adoption.staging.entry` | `adoption.staging.private` |
| B with A | An empty directory physically inside the selected home as a writable root | still refused | still refused |
| B and A with R | A writable root given the identity of the directory above the selected home | still refused, by R | still refused, by B and A |
| G with R | The confirmed CLI's holder as a writable root | still refused | still refused |
| L with T | A mount point inside the shared directory that shows a link holder with its link | `adoption.staging.shared` | `adoption.staging.shared` |
| T with W | A mount point inside the shared directory that shows the selected home | `adoption.staging.entry` | `adoption.staging.shared` |
| M with D | A mount point below a writable root that shows the selected home | still refused, naming the point | still refused, naming the point |
| N with W | A second hard link to a listed private file inside the shared directory | `adoption.staging.entry` | `adoption.staging.private` |

B refuses nothing that A does not, and G no directory root that R does not, so B and G are proven through their pairs only. M is proven through its pair and through the protected directory trials that run with D removed. H counts through its identifier, which differs from K's. A guard set that a case meets and this table does not hold is a failure of the trial.

Print the case keys and compare them with the contract's cells by a script that reads the two tables, expands the forms of every `refused by` with the words that narrow them and reports each form without a case, each case without a cell and each case whose refusing guards the cell and this pair table do not name. No difference is allowed.

The planning model of these rules in `.brokkr/state/hf904/design-0691a16b-3/` evaluates every cell and every listed removal and pair on disposable directories with supplied identities and tables. It repeats every writable root placement with a further mount of a guarded filesystem at the root, below it and between it and the thing, and builds a root that is an ordinary part of a holder with a mount below it, which column P3 names. It is no product code and no evidence for the implementation.

### Guide statement trials

These bind the [guide statements and examples](contracts/README.md#guide-statements-and-examples) (SC-022).

- Read every sentence about what staging and placement establish in `docs/guides/quickstart.md`, the installed and printed copies, `plugins/README.md`, the Codex and dsh READMEs and the planning artifacts. Record each with the cells that bind it or, where no cell applies, with its named trial below. A sentence with neither, one that says or implies that the examples are complete or that passing proves isolation, and one that refuses a form without a trial, each fail.
- Each numbered sentence of the first statement lists its guards. Every refusing cell is covered by one of those sentences, and every sentence by cells with trials, in both directions.

| Named trial | Sentence it binds | Observation | Removal that must change it |
| --- | --- | --- | --- |
| `sentence.statements` | The second statement, every example, and what is no view | Both statements and the word examples beside the checks, and every example E1 to E13 in the guide, compared with the [known limits](spec.md#known-limits-that-stay-examples), none dropped, with the accepted cases below | Removing one example or one statement from a disposable copy of the guide |
| `sentence.protected-list` | The list of protected directories | The member rows of the [protected directory trials](#protected-directory-trials) | The removals listed there |
| `sentence.staging-device` | An entry on another device | An entry inside the shared directory given another device number: `adoption.staging.shared` | The device comparison of the walk |
| `sentence.staging-display` | A shared directory path or a given file name that the approver cannot display safely | Each in turn rejected by the display rules: `adoption.staging.display` | The display rule |
| `sentence.private-list` | No private file listed, or one that does not resolve | Staging with an empty list returns nonzero with no output set, staging with a missing file prints `adoption.staging.private`, placement with either prints `adoption.placement.exposed` | The empty list refusal and the resolution refusal, each for both checks, with the staging wrapper's operand count as below |
| `sentence.mount-table` | A mount table that cannot be read | Both checks refuse a missing, empty and short table | The table check |
| `sentence.unrelated-mount` | A mount that shows nothing protected | A supplied mount below a root on the home's filesystem, showing an ordinary directory: refused and named | D |
| `sentence.route-entry` | A directory in the middle of a route, or a missing name earlier on the search path | The [placement matrix](#placement-matrix) rows of the middle link, the chain, `python3` behind a directory and the missing writable directory ahead | The exposure test and the walk of search directories |
| `sentence.home-hard-link` | A second hard link to a file of a home or of the user unit directory | In turn the ledger of the selected home, the ledger of the default home and a file of the user unit directory, each linked inside the shared directory: `adoption.staging.entry` | W |
| `sentence.program-hard-link` | A second hard link to the confirmed program | The link inside the shared directory: `adoption.staging.entry` | W |
| `sentence.listed-hard-link` | A second hard link to a listed private file | The link inside the shared directory: `adoption.staging.private`, the pair N with W. The link inside a writable root: `adoption.placement.exposed` | In staging the three runs of the pair, in placement the single-link rule alone |

The single-link rule of the published blocks already refuses a listed file with a second hard link. These cases bind it for the claim.

An empty list meets two guards in staging: the wrapper's operand count, which returns with no identifier, and the empty list refusal behind it. Without the count the check prints `adoption.staging.private`, without the refusal the count still returns, and without both the check accepts.

- Accepted cases, each with a control that the same fixture refuses when the thing is put where a cell covers it:

| Case | With a mount table | Table taken away |
| --- | --- | --- |
| E8: a second hard link to an unlisted file of a listed file's directory, such as a recovery key, inside the shared directory | Accepted | Accepted |
| E8: the same link inside a writable root | Accepted | Accepted |
| E10: a link in the middle of the route of a listed file, held in a writable root, such as `work/k` from `names/key` to `keys/agent.key.json` | Accepted by placement | Accepted by placement |
| E6: a writable root that holds the source of a mount below a listed file's directory, on the filesystem of a compared path | Accepted | Not applicable |
| E13: the shared directory given the identity of a directory above a link holder, holding no link, and on Linux listed in the table as a mount point | Accepted | Accepted |
| E13: a directory inside the shared directory given that identity | Not applicable: T refuses the mount point | Accepted |

The control of each E13 case puts a real link into that directory and requires `adoption.staging.shared`, which fails without L.

- Also accept, where a fixture can build it, E1, E2, E3 and E11. E4, E7, E9 and E12 need no case, and E5 is stated without one. A part of a link holder or program holder that holds neither, is no mount point, lies below none inside the holder and has none below it is accepted as a writable root.

### Revocation, comparison and loading trials

- SC-013: run the procedure block and both README blocks with a stub that refuses the first revocation. Require no later handoff and no prompt for the agent key. In the successful control the README blocks reach both, and the procedure block reaches its second command, which the occupied name refuses before the retirement. Remove each `&&` in turn and require failure. Require the choice rule and warning text in all three places.
- SC-015: for `project` and `private`, change one other top-level setting for a new and an existing file and require refusal. For `codex`, change a field outside the compared records, require acceptance and require the guide to name it. Changed command, argument and unrelated server refuse for each. Remove the new-file comparison and require failure.
- SC-016, definitions: run `plugins/README.md` step 6, and setup steps 4 and 5 and the kill-switch block of each of the Codex and dsh READMEs, each in a clean shell. The trial derives what to load from the names and links in the text itself, step 3 for the two consumer READMEs, and requires every `handfest_*` function the block calls to be defined. Remove each named source from a disposable copy of the text in turn and require failure.
- SC-016, key ID reads: for Options A, B, C, D, E and F of the guide and for each command block of `plugins/README.md` step 3, run the published block with a stub whose `keyid` fails. Require a nonzero status and zero `init` calls. Then run the control, which calls `init` once with the expected vector. For each of them remove the `&&` before `init` in a disposable copy and require failure. Options A and F keep their earlier gates before the key ID read, which the control passes.

### Link, section and line checks

```bash
python3 -I - ARCHITECTURE.md docs/guides/quickstart.md docs/reference/cli.md plugins/README.md \
  plugins/codex/README.md plugins/dsh/README.md packaging/README.md specs/127-hf-904/*.md \
  specs/127-hf-904/contracts/README.md specs/127-hf-904/tasks/*.md <<'PY_LINKS'
import re, sys
from pathlib import Path

def anchors(path):
    seen, found, fenced = {}, set(), False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        heading = None if fenced else re.match(r"^#{1,6} +(.*)$", line)
        if heading:
            text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading[1].strip()).replace("`", "").lower()
            slug = re.sub(r"[^\w\- ]", "", text).replace(" ", "-")
            count = seen.get(slug, 0)
            seen[slug] = count + 1
            found.add(f"{slug}-{count}" if count else slug)
    return found

bad = 0
for name in sys.argv[1:]:
    source = Path(name)
    for target in re.findall(r"\]\(([^)\s]+)\)", source.read_text(encoding="utf-8")):
        path, _, part = target.partition("#")
        if re.match(r"[a-z]+:", target):
            continue
        goal = (source.parent / path).resolve() if path else source.resolve()
        if not goal.exists() or part and goal.suffix == ".md" and not re.fullmatch(r"L\d+(-L\d+)?", part) and part not in anchors(goal):
            bad = 1
            print(f"{name}: {target}")
sys.exit(bad)
PY_LINKS
wc -l crates/handfest-cli/src/main.rs
```

Require no output from the link check and at most 800 lines. Line fragments are checked by opening the symbol named beside them. Then run the section check of [the HF-101 quickstart](../063-hf-101/quickstart.md#setup) with its `python3` block: it must report exactly the Adoption checks, Checked operator procedure and First provisioning or deliberate upgrade sections of the guide, for the HF-911 note. Count the note sentences and compare their bytes with `186f17c`, and read every changed line against the [note rule](../063-hf-101/contracts/README.md#prompt-defect-notes).

### Residual evidence record

Keep the record at `.brokkr/state/hf904/residual/EVIDENCE.md`, untracked, with the outputs beside it and their digests in `SHA256SUMS`. It names the delivered revision, the tools and their versions, and each command with its status. It holds:

- one entry for each of the three findings of the [plan check at `29b5b0a`](plan.md#findings-of-the-plan-check-at-29b5b0a): the D cases of a mounted root directly below a holder with their removal and control, the second hard link to a home ledger and to a unit file with W removed, and the narrowed known limit on an accepted entry as a changed sentence;
- one entry for each of the two findings of the [plan check at `d2cc1ed`](plan.md#findings-of-the-plan-check-at-d2cc1ed): the D cases of the mounted holder parts with their removal and control, and the narrowed sentence on names that cannot be displayed with its trial;
- one entry for each of the four [findings of the plan check at `30e66aa`](spec.md#findings-of-the-plan-check-at-30e66aa): the link holder cases with a real link and the accepted view without it, the views above a writable root, the removals and recorded pairs with the identifier of the walked entry comparison, and the named sentence trials with both hard link cases;
- one entry for each of the five [findings of the plan check at `30c1722`](spec.md#findings-of-the-plan-check-at-30c1722): the filesystem mounted below a holder and the absent directory with their trials and removed guards, and the three stated limits with their accepted cases and the guide's sentence;
- one entry for the [finding of the plan check at `678c726`](spec.md#findings-of-the-plan-check-at-678c726), with the mount device trials, the closed table trials, their removed guards, the real mount or its not-run reason, the comparison of the case keys with the table and the record of the guide statement trials;
- one entry for each of the four [findings of the plan check at `df7b22a`](spec.md#findings-of-the-plan-check-at-df7b22a) and for each of the nine [findings of the review at `3bcc72d`](spec.md#findings-of-the-review-at-3bcc72d), with the trial, the removed guard, the restored result and what is not checked. The stale manifest count is a text correction and names the changed sentence;
- one entry for each of the twelve [findings of the review at `df3a162`](spec.md#findings-of-the-review-at-df3a162), naming its confirming trial and that trial's module after the split, and the earlier entries listed under [delivery evidence](#delivery-evidence);
- the split comparison, its reviewed listing and its three removal proofs;
- the [trial 10](#trials) run on the delivered revision;
- both historical trials on `git archive f49a673035cf1cc217d08e74ba1a41781357225f plugins`, extracted into a new empty directory, with every line passed and none skipped;
- formatting, Clippy, the whole workspace, the hook and packaging suites and the recipe's workflow run with `python3 scripts/test-spec-delivery.py`, reported as not run when the `brokkr` tool is missing;
- the [integration rechecks](plan.md#integration-rechecks), each with its observation, and the list of unmerged stories. The review packet checks of HF-106 are recorded as not required unless a changed file is one that the packet lists.

A test outside this story that fails is recorded with its output and owning story, and is not edited, skipped or retried. The gate keeps temporary files in memory, so the record makes no claim about slow disks.

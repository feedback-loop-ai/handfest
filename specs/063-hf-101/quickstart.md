# Verify the HF-101 delivery

## Setup

Run from the root of the local implementation checkout with the toolchain in `rust-toolchain.toml`, locked dependencies available offline, Git, Bash, Python 3.11 or newer and markdown-it-py 3.x for that Python (the Debian package is `python3-markdown-it`). Local fixtures use disposable data and mock signers or generated fixture keys. Keep temporary test files in memory, as the verification gate does, by pointing `TMPDIR` at a memory-backed directory, and record what was used. Such a run says nothing about slow disks. Scratch files stay under `.brokkr/state/hf101`. Never create `.brokkr/state/scratch`.

Run the workspace gates and focused tests. The witness target runs with the default and all-features builds so the missing-ledger assertion is exercised under both.

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p handfest-approver --locked --test daemon_tests
cargo test -p handfest-exec --locked --test exec_proxy_and_cli_tests
transport=upstream_eof_before_tools_call_returns_32603_without_consuming_quota
transport_output="$(cargo test -p handfest-mcp --locked --test session_transport_tests "$transport" -- --exact)"
printf '%s\n' "$transport_output"
grep -Fxq "test $transport ... ok" <<< "$transport_output"
cargo test -p handfest-ledger --locked --test ledger_tests
cargo test -p handfest-ledger --locked --test revocation_tests persisted_revocation_enforces_atomically_without_consuming_quota -- --exact
exclusive=atomic_write_acquires_begin_exclusive_before_running_before_commit_hook
rollback=record_revocation_pre_insert_rejects_single_row_rollback_and_identical_replay
rollback_output="$(cargo test -p handfest-ledger --locked --test witness_rollback_tests)"
printf '%s\n' "$rollback_output"
for case_name in "$exclusive" "$rollback"; do
  grep -Fxq "test $case_name ... ok" <<< "$rollback_output"
done

retry=idempotent_revocation_replay_performs_zero_redundant_witness_calls
retry_output="$(cargo test -p handfest-ledger --locked --test witness_tests "$retry" -- --exact)"
printf '%s\n' "$retry_output"
grep -Fxq "test $retry ... ok" <<< "$retry_output"
cli_case=end_to_end_keygen_fmt_sign_verify_check_and_audit
cli_output="$(cargo test -p handfest-cli --locked --test cli_tests)"
printf '%s\n' "$cli_output"
grep -Fxq "test $cli_case ... ok" <<< "$cli_output"
cargo test -p handfest-cli --locked --test revocation_cli_tests
missing_ledger=default_witness_none_creates_no_sidecar_and_verify_witness_fails_closed_when_missing
default_witness_output="$(cargo test -p handfest-cli --locked --test witness_cli_tests)"
printf '%s\n' "$default_witness_output"
grep -Fxq "test $missing_ledger ... ok" <<< "$default_witness_output"

all_witness_output="$(cargo test -p handfest-cli --locked --all-features --test witness_cli_tests)"
printf '%s\n' "$all_witness_output"
for case_name in "$missing_ledger" \
    ots_cli_end_to_end_anchor_verify_and_detect_sqlite_rollback \
    audit_verify_witness_expected_checkpoint_defeats_joint_rollback_and_reports_proof_failure_json \
    audit_verify_witness_rejects_forged_revocation_signature_as_json; do
  grep -Fxq "test $case_name ... ok" <<< "$all_witness_output"
done
```

Run the WebAuthn fixture target and collect named helper execution evidence on Linux. Use a native Linux test target. The brief's WebAuthn entry names each case that ran and passed. If a helper case is filtered, skipped or unavailable, record it and name it in the brief as unverified. A passing Cargo invocation alone supplies no execution evidence for an individual case.

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
cargo test -p handfest-anchors --locked --test webauthn_p256_tests

check_helper_cases() {
  local package="$1" target="$2" output test_case
  shift 2
  output="$(cargo test -p "$package" --locked --test "$target")"
  printf '%s\n' "$output"
  for test_case in "$@"; do
    if ! grep -Fxq "test $test_case ... ok" <<< "$output"; then
      printf 'Unverified Linux helper case: %s\n' "$test_case" >&2
      return 1
    fi
  done
}

if [[ "$(uname -s)" == Linux ]]; then
  check_helper_cases handfest-approver webauthn_p256_tests \
    daemon_signs_with_the_biometric_bridge_only_after_operator_approval \
    daemon_fails_closed_when_the_biometric_bridge_refuses_or_skips_verification \
    signer_resolution_fails_closed_on_bad_credentials_and_unsupported_hosts
  check_helper_cases handfest-cli webauthn_p256_cli_tests \
    cli_webauthn_p256_end_to_end_sign_delegate_check_revoke_and_audit \
    cli_refuses_touch_only_assertions_replays_and_helper_failures \
    cli_touch_id_bridge_fails_closed_off_macos_before_running_any_helper
else
  printf '%s\n' 'Linux-only CLI and approver helper cases remain unverified.'
fi
```

Run the full offline packaging suite for SC-004. Use `gpg`, `dpkg-deb` and `dpkg-scanpackages` so APT case 6b runs. Bootstrap needs a Handfest CLI built from this checkout or Cargo and the locked dependencies available offline. If using a prebuilt CLI, set `HANDFEST_BIN` to the absolute path of that checkout’s executable. The suite uses disposable signing fixtures, synthetic tarballs and stub downloads. The outer shell sets a restrictive test umask. The packaging child uses `0022` so `dpkg-deb` receives an APT control directory of mode `0755`.

```bash
(
  set -euo pipefail
  umask 0077
  before=$(umask)
  [[ "$before" == 0077 ]]
  for tool in gpg dpkg-deb dpkg-scanpackages; do
    command -v "$tool" >/dev/null || {
      printf 'Required APT fixture tool unavailable: %s\n' "$tool" >&2
      exit 1
    }
  done

  log=$(mktemp)
  trap 'rm -f -- "$log"' EXIT
  status=0
  (umask 0022 && bash scripts/test-packaging.sh) >"$log" 2>&1 || status=$?
  after=$(umask)
  cat "$log"
  printf 'Packaging exit=%s; parent umask before=%s after=%s\n' "$status" "$before" "$after"
  [[ "$after" == "$before" && "$status" -eq 0 ]]
  grep -Fq 'PASS: apt/build-repo.sh signed repo generation,' "$log"
  grep -Fq 'PASS: packaging/install-release.sh doctor, stub-curl downloads,' "$log"
  tail -n 1 "$log" | grep -Ex 'ALL PACKAGING TESTS PASSED \([0-9]+ checks\)'
)
```

The installer group runs after bootstrap. Its pass line covers cases 8b and 8h in `scripts/test-install-release.sh`. Case 8b requires exit 0 and checks all five files for mode `0755` and byte equality. Case 8h requires a nonzero exit with `SHA-256 checksum mismatch` and verifies that neither the binary directory nor the Handfest home exists at exit. Establish ordering by inspecting the mismatch exit in `verify_tarball_checksum` and tracing its call before `extract_verified_binaries`, `setup_handfest_home` and `install_staged_binaries`. [Case 8b assertions](../../scripts/test-install-release.sh#L29-L42) · [Case 8h assertions](../../scripts/test-install-release.sh#L186-L203) · [Checksum mismatch exit](../../packaging/install-release.sh#L165-L184) · [Installer call order](../../packaging/install-release.sh#L447-L450)

Record the three pass lines, suite exit status, parent umask before and after, and host- or tool-dependent skips such as the non-root permission fixtures when running as root. Record where an interrupted suite stopped and leave unreached cases unverified for this acceptance check.

Check whitespace and paper scope against the evidence revision, and run the section check. The delivery scope check compares the implementation with the independent analysis approval revision and permits only the `repos.yaml` paths and the completion marks in the task list.

```bash
set -euo pipefail
evidence=0be4a6717802d36d081f94afcf433a07ac9ec063
git diff --check "$evidence"
git diff --exit-code "$evidence" -- docs/paper docs/paper2
grep -Fq "$evidence" docs/product-brief.md
pages=(ARCHITECTURE.md README.md docs/guides/folder.md docs/guides/quickstart.md
  docs/product-brief.md docs/reference/cli.md docs/security-model.md docs/status.md
  packaging/README.md specs/architecture.md)
if grep -nE 'da3579c|38cb248' "${pages[@]}"; then exit 1; fi
grep -Eo 'https://github\.com/feedback-loop-ai/handfest/issues/(19|20)\b' docs/product-brief.md | sort -u
grep -Fq 'DEFAULT_WEBAUTHN_P256_ANCHOR_ID: &str = "biometric-webauthn";' crates/handfest-approver/src/signer.rs
grep -Fq '| `webauthn-p256` | `biometric-webauthn` |' ARCHITECTURE.md
```

The `grep -Eo` command must print both issue URLs. Inspect the repository and issue numbers by eye.

The section check below reads every delivery page by heading section. A section in `REQUIRED` must hold the listed notes. Any other section that uses a word naming a prompt must hold that prompt's note unless it is in `NAME_ONLY`. The HF-907 note is present when the section names the story. The HF-911 note is present when the section holds its whole sentence, so the wording cannot drift past the [disclosure limit](contracts/README.md#prompt-defect-notes) there. It prints each missing note and exits nonzero.

```bash
set -euo pipefail
python3 -I - <<'PY'
import re
import sys
from pathlib import Path

PAGES = ("ARCHITECTURE.md", "README.md", "docs/guides/folder.md", "docs/guides/quickstart.md",
         "docs/product-brief.md", "docs/reference/cli.md", "docs/security-model.md",
         "docs/status.md", "packaging/README.md", "specs/architecture.md")
TTY_NOTE = ("The standalone terminal prompt (`--prompt tty`) has an open input-handling defect "
            "(HF-911); give exactly one answer to each request and do not paste or type ahead.")
NOTES = {"HF-907": "HF-907", "HF-911": TTY_NOTE}
WORDS = {"HF-907": re.compile(r"tmux|popup", re.I),
         "HF-911": re.compile(r"\btty\b|terminal prompt", re.I)}
BOTH, POPUP = ("HF-907", "HF-911"), ("HF-907",)
REQUIRED = {
    "README.md": {"## How it works": BOTH},
    "docs/guides/folder.md": {
        "## 2. Start the approver in a second terminal": BOTH,
        "## 3. Check two requests and review the decisions": BOTH},
    "docs/guides/quickstart.md": {
        "### Prompt Modes (`--prompt`)": BOTH,
        "### Run as a `systemd --user` Background Service (Linux)": POPUP,
        "### 4.2 Request Out-of-Band Approval (`handfest request`) or Sign Directly (`handfest sign`)": POPUP,
        "### 6.1 Physical YubiKey on macOS": BOTH,
        "#### Mode 3a — SSH + `tmux` Popup (Approver on Remote Host)": POPUP,
        "### 6.4 Windows via WSL2": POPUP},
    "docs/reference/cli.md": {"## 2. `handfest-approver`": BOTH},
    "ARCHITECTURE.md": {"## 6. Out-of-Band Approver Daemon (`handfest-approver`)": BOTH},
    "docs/status.md": {"## 3. Out-of-Band Approver & Prompt Backends": BOTH},
    "docs/security-model.md": {
        "### Deployment Topology Trust Boundaries": POPUP,
        "## 2. Core Security Guarantees": BOTH,
        "## 4. Explicit Non-Goals & Remaining Assumptions": BOTH},
    "docs/product-brief.md": {
        "## Trust boundaries": BOTH,
        "## Open limits": BOTH,
        "## Corrections outside the milestone counts": BOTH,
        "## Capabilities and gaps": BOTH},
}
# Sections that only name a prompt in a diagram, an inventory table or a pointer sentence.
NAME_ONLY = {
    ("ARCHITECTURE.md", "## From signed text to a decision"),
    ("ARCHITECTURE.md", "## Workspace Overview (9 Crates, 5 Binaries)"),
    ("docs/guides/quickstart.md", "## 6. YubiKey & Deployment Topologies"),
    ("docs/reference/cli.md", "## Binaries Overview"),
    ("docs/security-model.md", "## 1. Threat Model & Trust Boundaries"),
    ("docs/status.md", "## 1. Workspace Crates & Binaries"),
}
# Wording the delivery removes: it offers one prompt as the way around another's defect.
REFUSED = ("does not run the popup helper", "do not run the popup helper",
           "**Recommended — inside an attached", "HF-910.md", "HF-911.md")


def flat(lines):
    return " ".join(" ".join(re.sub(r"^(\s*>)+", "", line) for line in lines).split())


def sections_of(text):
    title, fenced, sections = "", False, {}
    for line in text.split("\n"):
        fenced ^= line.lstrip().startswith("```")
        if not fenced and re.match(r"#{1,6} ", line):
            title = line.strip()
        sections.setdefault(title, []).append(line)
    return sections


failures = []
for name in PAGES:
    if not Path(name).exists():
        failures.append(f"{name}: absent")
        continue
    text = Path(name).read_text(encoding="utf-8")
    sections = sections_of(text)
    required = REQUIRED.get(name, {})
    failures += [f"{name}: no section {title}" for title in required if title not in sections]
    for title, lines in sections.items():
        body, wanted = flat(lines), set(required.get(title, ()))
        if (name, title) not in NAME_ONLY:
            wanted |= {story for story, words in WORDS.items() if words.search(body)}
        failures += [f"{name}: {title}: no {story} note"
                     for story in sorted(wanted) if NOTES[story] not in body]
    failures += [f"{name}: refused wording: {phrase}" for phrase in REFUSED if phrase in flat(text.split("\n"))]
for line in failures:
    print(line)
sys.exit(bool(failures))
PY
```

On the starting revision `45fa51ff0d00e4049351d048dce47ffcb3e0571f` the check fails for the missing HF-911 notes and the removed wording. On the delivered tree it exits 0. It does not judge the wording of the HF-907 note, where a note sits, or text outside the listed words and sections, so a reviewer reads every page against the [note rule](contracts/README.md#prompt-defect-notes).

## Document check

The block below is the whole validator with its controls. It reads the brief and README, then each index edition named on its command line. Run it once with the seven recorded editions. In a clean checkout without the local index, run the same script with no arguments: the matrix, README and unreadable-input checks still run and SC-002 stays unverified. The [interface contract](contracts/README.md#document-check) states each rule and what it does not detect.

```bash
set -euo pipefail
roadmap=.brokkr/state/tasks/handfest-roadmap
prior=$roadmap/HF-101-prior
python3 -I - "$roadmap/README.md" \
  "$prior/20261213-1153/board.txt" \
  "$prior/20261213-reassignments/board-109.txt" \
  "$prior/20261213-reassignments/board-105.txt" \
  "$prior/20261213-2159/board.txt" \
  "$prior/20261213-2356/board.txt" \
  "$prior/20261215-1640/board.txt" <<'PY'
import posixpath
import re
import subprocess
import sys
import tomllib
import unicodedata
from dataclasses import dataclass, field
from functools import partial
from hashlib import sha256
from pathlib import Path
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt

REVISION = "0be4a6717802d36d081f94afcf433a07ac9ec063"
BRIEF = "docs/product-brief.md"
MILESTONES = (
    ("v0.1 · Release readiness and trust policy", 11),
    ("v0.2 · Embedded authorization and pilots", 12),
    ("v0.3 · Storage, witnessing and integrations", 16),
    ("v0.4 · EU identity and qualified evidence", 10),
    ("v0.5 · Lifecycle, organizations and interoperability", 12),
)
VERSION = re.compile(r"[vV][0-9]+\.[0-9]+")
STORY = re.compile(r"HF-[0-9]+")
INLINE = {"text", "code_inline", "em_open", "em_close", "strong_open", "strong_close",
          "link_open", "link_close"}
INVISIBLE = {"Cc", "Cf", "Mn", "Mc", "Me"}
REPLACED_NUL = "\ufffd"  # the parser puts this where the input held a NUL
# Each recorded index edition, by checksum, with the entries of the four reassigned stories.
REASSIGNED = ("HF-107", "HF-109", "HF-105", "HF-201")
EDITIONS = {
    "8d0afaa92dc82d11351735d1a71afb22fdeb5c20b18884cf7cb5390c1dbb2f8f": "#207 #209 #326 #212",
    "371eb6d1b2a4b2b5c3b5bbbfbb7856d83dd9722eec216676fed6fb4833a75a9d": "#340 #209 #326 #212",
    "5aac684375d65f51e2542b4052f3f781a8a699885b78895e006f0c5cab6c6d53": "#340 #392 #326 #212",
    "7de2bd83a6328a8d9ecb16e0fd783a88aeb3782868e92b6218708deb8ed683a9": "#340 #392 #428 #212",
    "9816d8f2c1de3edf4c26c401969a152e11cde2b143f364737d22783886640559": "#340 #392 #440 #212",
    "7e0a70195014127845a6a6deae9cc9efddd61da7ef46b3c9da0eeacaaf62a2e8": "#340 #392 #440 #452",
    "c41583c608e0c669df75d264e056f51c8d16df488921531596a9101d2dbb0b6d": "#340 #392 #479 #452",
}
STARTING = (
    ("HF-101", "#336", "Consolidate Handfest's product brief and delivery milestones"),
    ("HF-102", "#202", "Unify revocation precedence across verify and enforcement"),
    ("HF-105", "#326", "Add standard P-256 conformance fixtures"),
    ("HF-907", "#317", "Require an unambiguous popup confirmation before approval"),
    ("HF-107", "#207", "Separate identity, signature, seal and authenticator evidence"),
    ("HF-109", "#209", "Version decision receipts and commit exact quota charges"),
    ("HF-104", "#204", "Close the wide-interval and decimal counting review notes"),
    ("HF-201", "#212", "Bind a versioned domain vocabulary to signed grants"),
)


class Refused(ValueError):
    """An input the document check refuses. The message names the rule."""


@dataclass
class Table:
    owner: str | None
    level: int
    lines: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    head: list = field(default_factory=list)


def require(passed, diagnostic):
    if not passed:
        raise Refused(diagnostic)


def read_text(path):
    try:
        return Path(path).read_bytes().decode("utf-8")
    except (OSError, UnicodeError):
        raise Refused(f"{path}: unreadable") from None


def parse(text):
    # The preset stops at 20 levels and drops deeper blocks.
    return MarkdownIt("commonmark", {"maxNesting": len(text) + 1}).enable("table").parse(text)


def raw_html(tokens):
    found = []
    for token in tokens:
        if token.type in ("html_block", "html_inline"):
            found.append((token.type, token.content))
        found += raw_html(token.children or [])
    return found


def label(inline):
    words = (c.content for c in inline.children or [] if c.type in ("text", "code_inline"))
    return "".join(words).strip()


def checked(inline, where):
    for child in inline.children or []:
        require(child.type in INLINE, f"{where}: disallowed token {child.type}")
        for char in child.content:
            require(char != REPLACED_NUL, f"{where}: disallowed character, NUL or U+FFFD")
            require(unicodedata.category(char) not in INVISIBLE,
                    f"{where}: disallowed character U+{ord(char):04X}")
    return label(inline)


def links(inline):
    """Destination and label of each link with visible text. Image text is not searched."""
    found, href, words = [], None, ""
    for child in inline.children or []:
        if child.type == "link_open":
            href, words = child.attrGet("href"), ""
        elif child.type == "link_close" and words.strip():
            found.append((href, words.strip()))
        elif child.type in ("text", "code_inline"):
            words += child.content
    return found


def read(name, text):
    """Headings and tables of one document, after the raw HTML and token rules."""
    tokens = parse(text)
    require(not raw_html(tokens), f"{name}: raw HTML")
    headings, tables, owner = [], [], None
    for number, token in enumerate(tokens):
        if token.type == "heading_open":
            title = checked(tokens[number + 1], f"{name}: heading")
            headings.append((token.tag, token.level, title))
            if token.tag in ("h1", "h2"):
                owner = title
        elif token.type == "table_open":
            tables.append(Table(owner, token.level))
        elif token.type == "tr_open":
            tables[-1].lines.append(token.map[0])
            tables[-1].rows.append([])
        elif token.type in ("th_open", "td_open"):
            tables[-1].rows[-1].append(tokens[number + 1])
    for table in tables:
        check_cells(name, table)
    return headings, tables


def check_cells(name, table):
    table.head = [checked(cell, f"{name}: table header").casefold() for cell in table.rows[0]]
    identity = {"story", "entry"} if "story" in table.head else set()
    columns = {number for number, title in enumerate(table.head) if title in identity}
    if table.head[0] == "member":
        columns.add(0)
    for row in table.rows[1:]:
        for number in columns:
            checked(row[number], f"{name}: identity cell")


def column(table, title):
    number = table.head.index(title)
    return [row[number] for row in table.rows[1:]]


def story_tables(name, text, titles, before):
    headings, tables = read(name, text)
    versions = [heading for heading in headings if VERSION.search(heading[2])]
    require(versions == [("h2", 0, title) for title in titles], f"{name}: version headings differ")
    found = [table for table in tables if "story" in table.head]
    owners = [(table.owner, table.level) for table in found]
    require(owners == [(title, 0) for title in before + titles], f"{name}: Story tables differ")
    return found


def edition_of(text):
    edition = EDITIONS.get(sha256(text.encode("utf-8")).hexdigest())
    require(edition, "index: unknown edition")
    return dict(zip(REASSIGNED, edition.split()))


def check_index(text, assigned):
    titles = [f"{title} ({count})" for title, count in MILESTONES]
    summary, *tables = story_tables("index", text, titles, ["Starting points"])
    members, entries, requires = [], {}, {}
    for table, (_, count) in zip(tables, MILESTONES):
        ids = []
        cells = zip(column(table, "entry"), column(table, "story"), column(table, "requires"))
        for entry, story, needs in cells:
            found = links(story)
            require(len(found) == 1 and found[0][0] == f"{found[0][1]}.md",
                    "index: story identity link")
            ids.append(found[0][1])
            entries[ids[-1]], requires[ids[-1]] = label(entry), label(needs)
        require(len(ids) == count, "index: milestone count")
        members.append(sorted(ids))
    require(len(set(sum(members, []))) == 61, "index: story IDs are not distinct")
    supplemental = assigned["HF-201"] == "#452"
    require(all(entries.get(story) == entry for story, entry in assigned.items())
            and requires.get("HF-201") == ("#266" if supplemental else "—"),
            "index: entry set differs")
    check_summary(summary, assigned, supplemental)
    return members


def check_summary(summary, assigned, supplemental):
    expected = sorted((assigned.get(story, entry), f"{story}.md", title)
                      for story, entry, title in STARTING
                      if not (supplemental and story == "HF-201"))
    found = sorted((label(entry), *(href for href, _ in links(entry)), label(title))
                   for entry, title in zip(column(summary, "entry"), column(summary, "story")))
    require(found == expected, "index: Starting points differ")


def check_inventory(brief, index, assigned):
    members = check_index(index, assigned)
    tables = story_tables("brief", brief, [title for title, _ in MILESTONES], [])
    found = [sorted(label(cell) for cell in column(table, "story")) for table in tables]
    require(found == members, "brief: membership differs from index")


def target(base, href):
    url = urlsplit(href)
    if url.scheme or url.netloc:
        return ""
    return posixpath.normpath(posixpath.join(base, unquote(url.path)))


def check_story_links(brief):
    for token in parse(brief):
        for href, words in links(token) if token.type == "inline" else []:
            own = target("docs", href) == f"backlog/stories/{words}.md"
            require(own or not STORY.fullmatch(words), "brief: story link leads elsewhere")


def check_matrix(brief, members, tracked):
    _, tables = read("brief", brief)
    matrix = [table for table in tables if table.head[0] == "member"]
    require([table.level for table in matrix] == [0], "brief: Member tables differ")
    rows = matrix[0].rows[1:]
    require(sorted(label(row[0]) for row in rows) == sorted(members), "brief: Member rows differ")
    for row in rows:
        name = label(row[0])
        cited = {target("docs", href) for cell in row for href, _ in links(cell)} & tracked
        require(any(path.startswith(f"crates/{name}/") and path.endswith(".rs") for path in cited),
                f"brief: {name} lacks a tracked source link")


def check_readme(readme, pinned):
    tokens = parse(readme)
    require(raw_html(tokens) == raw_html(parse(pinned)),
            "README: raw HTML differs from the evidence revision")
    depth, linked = 0, False
    for token in tokens:
        if token.type == "html_block":
            depth += token.content.count("<details") - token.content.count("</details>")
        elif token.type == "inline" and depth == 0:
            linked = linked or any(target("", href) == BRIEF for href, _ in links(token))
    require(linked, "README: no link to the brief outside the details section")


# Negative controls. Each case is one altered input and the diagnostic it must produce.
# A case with no diagnostic is an alteration that must still pass.
def change(text, old, new):
    if old not in text:
        raise SystemExit(f"control did not apply: {old!r}")
    return text.replace(old, new, 1)


def edit(text, line, replacement):
    lines = text.split("\n")
    lines[line:line + 1] = replacement(lines[line])
    return "\n".join(lines)


def controls(check, intact, cases):
    check(intact)
    for number, (diagnostic, altered) in enumerate(cases):
        if altered == intact:
            raise SystemExit(f"control {number} altered nothing")
        try:
            check(altered)
        except Refused as error:
            if diagnostic is None or diagnostic not in str(error):
                raise SystemExit(f"control {number}: expected {diagnostic!r}, got {error}")
        else:
            if diagnostic is not None:
                raise SystemExit(f"control {number}: {diagnostic!r} expected, input passed")
    check(intact)
    return len(cases)


EXTRA = ("| Entry | Priority | Story | Unlocks |\n| --- | --- | --- | --- |\n"
         "| [#336](HF-101.md) | 99 | [HF-101](HF-101.md) | x |")
SIXTH = ("## Milestone v0.6", "##   v0.6", "##\tv0.6", "   ## V0.6", "### v0.6", "v0.6\n---",
         "- ## v0.6", "> ## v0.6", "> " * 30 + "## v0.6")
APPENDED = (
    ("raw HTML", "<!-- note -->"),
    ("raw HTML", "<div>block</div>"),
    ("raw HTML", "inline <span>tag</span>"),
    ("heading: disallowed character", "## A&#x200B;B"),
    ("heading: disallowed character", "## A\x00B"),
    ("heading: disallowed token", "## ![image](x.png)"),
    ("table header: disallowed token", "| ![image](x.png) |\n| --- |"),
    ("Story tables differ", "## Other\n\n" + EXTRA),
    ("Story tables differ", "## Other\n\n" + EXTRA.replace("Story", "STORY")),
    ("Story tables differ", "- item\n\n  | Story |\n  | --- |\n  | HF-101 |"),
    ("Story tables differ", "> | Story |\n> | --- |\n> | HF-101 |"),
    (None, "| Input | Pass condition |\n| --- | --- |\n| a | b |"),
    *(("version headings differ", f"{form}\n\n{EXTRA}") for form in SIXTH),
)


def inventory_cases(name, text):
    """Alterations that apply to the brief and to an index edition alike."""
    tables = [table for table in read(name, text)[1] if "story" in table.head]
    first, second = tables[-5], tables[-4]
    head, row = first.lines[0], first.lines[1]
    lines = text.split("\n")
    one, two = lines[first.lines[2]], lines[second.lines[2]]
    quoted = lines.copy()
    for number in range(head, first.lines[-1] + 1):
        quoted[number] = f"> {lines[number]}"
    swapped = edit(edit(text, first.lines[2], lambda _: [two]), second.lines[2], lambda _: [one])
    counted = "milestone count" if name == "index" else "membership differs"
    repeated = "not distinct" if name == "index" else "membership differs"
    return [(diagnostic, f"{text}\n\n{block}\n") for diagnostic, block in APPENDED] + [
        ("Story tables differ", edit(text, head, lambda line: ["## Appendix", "", line])),
        ("Story tables differ", edit(text, head, lambda line: ["# Appendix", "", line])),
        ("Story tables differ", "\n".join(quoted)),
        (None, edit(text, head, lambda line: ["### Notes", "", line])),
        (None, edit(text, head, lambda line: [change(line, "Story", "**Story**")])),
        ("version headings differ", change(text, "## v0.1 · Release", "## v0.1 · Early release")),
        ("version headings differ", change(text, "## v0.5", "### v0.5")),
        ("version headings differ", change(text, "## v0.5", "> ## v0.5")),
        ("identity cell: disallowed token",
         edit(text, row, lambda line: [change(line, "| ", "| ![i](x.png) ")])),
        (counted, edit(text, row, lambda _: [])),
        (counted, edit(text, row, lambda line: [line, line])),
        ("membership differs", swapped),
        (repeated, edit(text, second.lines[2], lambda _: [one])),
    ]


def index_cases(text, assigned):
    """Alterations of the identity links, the entry set and the Starting points summary."""
    tables = [table for table in read("index", text)[1] if "story" in table.head]
    summary, pilot = tables[0], tables[2]
    needs, other = "—", "[#266](HF-905.md)"
    if assigned["HF-201"] == "#452":
        needs, other = other, needs
    lines = text.split("\n")
    line = next(number for number in pilot.lines if "[HF-201]" in lines[number])
    moved = f"[{assigned['HF-107']}](HF-107.md) | 98 | [HF-107]"
    return [
        ("story identity link",
         change(text, "| [HF-101](HF-101.md)", "| [HF-101](HF-101.md) [HF-907](HF-907.md)")),
        ("story identity link", change(text, "| [HF-101](HF-101.md)", "| [HF-101](HF-102.md)")),
        ("entry set differs", change(text, moved, "[#999](HF-107.md) | 98 | [HF-107]")),
        ("entry set differs",
         edit(text, line, lambda row: [change(row, f"| {needs} |", f"| {other} |")])),
        ("Starting points differ", edit(text, summary.lines[1], lambda _: [])),
        ("Starting points differ", change(text, "| Consolidate", "| Rewrite")),
        ("Starting points differ",
         change(text, "(HF-101.md) | 99 | Consolidate", "(HF-102.md) | 99 | Consolidate")),
    ]


def matrix_cases(brief):
    matrix = next(table for table in read("brief", brief)[1] if table.head[0] == "member")
    lines = brief.split("\n")
    head, last = matrix.lines[0], matrix.lines[-1]
    core = next(number for number in matrix.lines if lines[number].startswith("| `handfest-core`"))
    unlinked = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", lines[core])
    quoted = lines[:head] + [f"> {line}" for line in lines[head:last + 1]] + lines[last + 1:]
    elsewhere = ("../crates/handfest-cli/src/main.rs", "../crates/handfest-core/Cargo.toml",
                 "../crates/handfest-core/src/absent.rs")
    missing = "handfest-core lacks a tracked source link"
    row = "| `handfest-core` | [source]({}) |"
    miscited = [(missing, edit(brief, core, lambda _, to=to: [row.format(to)])) for to in elsewhere]
    return miscited + [
        ("Member tables differ", f"{brief}\n\n| **MEMBER** |\n| --- |\n| x |\n"),
        ("Member tables differ", "\n".join(quoted)),
        (None, edit(brief, head, lambda line: [change(line, "Member", "**Member**")])),
        ("Member rows differ", edit(brief, last, lambda line: [line, "| distribution |"])),
        (None, f"{brief}\n\n| Topic |\n| --- |\n| distribution |\n"),
        (missing, edit(brief, core, lambda _: [unlinked])),
        ("identity cell: disallowed token",
         edit(brief, core, lambda line: [change(line, "| ", "| ![i](x.png) ")])),
    ]


def readme_cases(readme):
    found = re.search(r"\[[^\]]*\]\(docs/product-brief\.md\)", readme)
    if found is None:
        raise Refused("README: no link to the brief outside the details section")
    link = found.group()
    moved = change(change(readme, link, "brief"), "\n</details>", f"\n{link}\n\n</details>")
    missing = "no link to the brief"
    return [
        ("README: raw HTML differs", f"{readme}\n\n<!-- note -->\n"),
        ("README: raw HTML differs", change(readme, "<details", "<details open")),
        (missing, moved),
        (missing, change(readme, link, f"`{link}`")),
        (missing, change(readme, link, "[](docs/product-brief.md)")),
        (missing, change(readme, link, "[brief](https:docs/product-brief.md)")),
    ]


def main(editions):
    brief, readme = read_text(BRIEF), read_text("README.md")
    pinned = subprocess.check_output(["git", "show", f"{REVISION}:README.md"]).decode("utf-8")
    tracked = set(subprocess.check_output(["git", "ls-files"]).decode("utf-8").splitlines())
    workspace = tomllib.loads(read_text("Cargo.toml"))["workspace"]["members"]
    members = [Path(member).name for member in workspace]
    matrix = partial(check_matrix, members=members, tracked=tracked)
    ran = controls(matrix, brief, matrix_cases(brief))
    ran += controls(partial(check_readme, pinned=pinned), readme, readme_cases(readme))
    own = "[HF-102](../backlog/stories/HF-102.md)"
    crossed = change(brief, own, own.replace("HF-102.md", "HF-103.md"))
    ran += controls(check_story_links, brief, [("story link leads elsewhere", crossed)])
    for path in (".brokkr/state/hf101/absent", "docs/paper/handfest-ricardian-mandates.pdf"):
        ran += controls(read_text, BRIEF, [("unreadable", path)])
    print(f"matrix: brief and README pass, {ran} controls")
    for path in editions:
        index = read_text(path)
        assigned = edition_of(index)
        of_brief = partial(check_inventory, index=index, assigned=assigned)
        of_index = partial(check_inventory, brief, assigned=assigned)
        ran = controls(of_brief, brief, inventory_cases("brief", brief))
        ran += controls(of_index, index, inventory_cases("index", index)
                        + index_cases(index, assigned))
        ran += controls(edition_of, index, [("unknown edition", index + "\n")])
        print(f"inventory: {path}: pair passes, {ran} controls")


if __name__ == "__main__":
    main(sys.argv[1:])
PY
```

The script stops at the first control that does not behave as stated, names it and exits nonzero. A pass prints one line for the brief and README and one for each edition. Controls alter copies in memory, so no input file changes. Record both counts, the running time from `time` and the line count of this block.

## Expected results

- **SC-001.** Open the brief from README. Follow the one-call example: `happy_path_canonicalizes_non_canonical_draft_prompts_and_returns_verified_mandate` for approval, then a named pass for `upstream_eof_before_tools_call_returns_32603_without_consuming_quota`. In the [fixture follow-up](../../crates/handfest-mcp/tests/session_transport_tests.rs#L1801-L1856) the stub sees request 2 and then end of input, the client receives `merged: true` for request 2 and `HANDFEST_DENIED_ERROR_CODE` for request 3, and the ledger verifies two receipts with one permit and one denial. Attribute the quota reason `call quota exhausted` to the [CLI fixture](../../crates/handfest-cli/tests/cli_tests.rs#L214-L221). Read the brief's same-UID, one-ledger, retained-checkpoint, OpenTimestamps, direct-SQLite, version 1 receipt and open-limit statements against the sources in [research](research.md#recheck-against-the-evidence-revision). Compare the brief's list of MCP traffic forwarded without a permit with [the forwarded requests](../../crates/handfest-mcp/src/session.rs#L446-L475), [the forwarded notifications](../../crates/handfest-mcp/src/session.rs#L759-L781) and [the allowed names](../../crates/handfest-mcp/src/session.rs#L22-L25). Compare the CLI reference's `revoke --ledger` order with and without `--out` with [`cmd_revoke`](../../crates/handfest-cli/src/revoke.rs#L121-L149). A principal who relies on either affected prompt finds its limit among the open limits. Check the three revocation cases in [the contract](contracts/README.md#interface): the two `revocation_cli_tests` cases for default mode, source inspection for the absent checkpoint, the named missing-ledger case in both builds, and the recording-witness retry case. Attribute the pre-signing order to the guard in [`cmd_revoke`](../../crates/handfest-cli/src/revoke.rs#L50-L56).
- **SC-002.** Require the [document check](#document-check) to pass on all seven editions, after the [four hashes](research.md#hf-107-entry-history-for-sc-002), the [later boards](research.md#additional-entry-history) and the [supplemental boards](research.md#december-15-queue-snapshot) match their records. Read HF-901 to HF-907, the HF-109 evidence decision and HF-908 to HF-911 in the brief and confirm that each stays outside the five counts, that HF-908 is marked delivered as an integration prerequisite of HF-111 and HF-206, that HF-103 and HF-111 follow HF-911 and that HF-910 and HF-911 are named without a link. Check the six HF-111 shipments and four integrations against [their record](research.md#release-dependencies-after-intake) and the [tracked index](../../backlog/index.md). Confirm each delivered mark and limit against [research](research.md#delivery-state). Inspect each proposed demonstration against HF-111, HF-209, HF-305, HF-410 and HF-512, and require zero promised dates. The controls for the NUL and story-link rules are among the lines the document check prints.
- **SC-003.** Require the matrix pass for nine rows. Open every evidence link and fragment in the matrix and check that the named symbol or fixture supports its claim. Check the historical slice label, SQLite storage, the open writable JSONL decision, the WebAuthn entry and that the Linux helper cases it names are the ones block two showed passing. Compare the whole `Default anchor_id` column of the `ARCHITECTURE.md` anchor table with [the signer constants](../../crates/handfest-approver/src/signer.rs#L18-L29).
- **SC-004.** Inspect every changed claim against the evidence revision. Require the corrections listed in [research](research.md#recheck-against-the-evidence-revision), a passing restrictive-parent packaging run with both installer cases, a passing [section check](#setup), a reading of every page against the [note rule](contracts/README.md#prompt-defect-notes), an empty paper diff and the six-channel evidence rule in [the contract](contracts/README.md#release-and-installation-evidence). Require named passes for `atomic_write_acquires_begin_exclusive_before_running_before_commit_hook` and `persisted_revocation_enforces_atomically_without_consuming_quota`. The first observes no completion during 80 ms and a clear hook flag, so it cannot by itself establish attempted lock acquisition. Establish transaction boundaries from [`sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs#L223-L325).
- **SC-005.** The document check carries the controls. Record its two kinds of output line.
- **SC-006.** Record the block's line count and `time` output. The design rehearsal measured 442 lines and 22 seconds on the starting revision's documents.
- **SC-007.** The section check exits 0 on the delivered tree, fails on the starting revision and, in disposable copies, fails for each removed note alone. Record the failures and the reader's inspection of the pages.

Record each acceptance check in the delivery run notes with its command or inspected source, observed result and limitation. Keep assumptions, operator decisions and outstanding external checks separate. An interrupted or skipped check leaves its claim unverified.

## Review integration links and README

Before applying edits, record the integration checkout's clean `git rev-parse HEAD`. At review, run `git diff <that revision> -- <the ten delivery paths>` and use `git show <that revision>:<document>` for the earlier text of each existing document. Account for every Markdown and HTML link whose source or target changes. Resolve local targets from the document that owns the link and inspect each fragment, including same-page fragments. Compare external URLs by inspection.

In README, keep the Read Next entries (product backlog, guides and quickstart, CLI reference, architecture, supported features, specifications, test evidence, grammar and engineering standards), the distribution-status link and the folder walkthrough alongside the brief link. The deployment topology links now live in [the guides index](../../docs/guides/README.md) and stay as they are.

Work through the HF-908 row of the earlier recheck table and record the [observation](research.md#hf-908-integration-recheck). List every row of [Integration rechecks](spec.md#integration-rechecks) and of the plan's [dependency table](plan.md#integration-rechecks) in the delivery notes as unverified, with the observation that would close it. The integration step records each result against the revision the change is merged into and compares `docs/paper` and `docs/paper2` against that revision's own copy. README raw HTML stays compared with the evidence revision. A merged change to it needs a new decision under FR-007.

[Current README](../../README.md#read-next) · [Integration clarification](spec.md#clarifications) · [Delivery paths](repos.yaml)

#!/usr/bin/env bash
# Self-contained packaging and bootstrap verification suite.
# Zero network access, zero third-party Python dependencies, zero mutations to working tree.

set -euo pipefail

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP_DIR="$(CDPATH= cd -P -- "$(mktemp -d)" && pwd -P)"
cleanup() {
  chmod -R u+rwx "$TMP_DIR" 2>/dev/null || true
  rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT

PASS_COUNT=0
pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  echo "PASS: $1"
}

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

assert_cmd_fails_with() {
  local expected="$1"
  local desc="$2"
  shift 2
  local out="" rc=0
  set +e
  out="$("$@" 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    fail "${desc}: command unexpectedly succeeded"
  fi
  if ! printf '%s\n' "$out" | grep -qF -- "$expected"; then
    fail "${desc}: expected stderr containing '${expected}', got: ${out}"
  fi
}

file_mode_octal() {
  python3 -I -c 'import os, stat, sys; print(f"{stat.S_IMODE(os.stat(sys.argv[1]).st_mode):04o}")' "$1"
}

BINARIES=(handfest handfest-approver handfest-mcp handfest-exec handfest-http)

# Stdlib-only YAML parser shared by nfpm.yaml and release.yml validators (works under python3 -I
# with zero PyYAML dependency).
cat <<'PY_MINI_YAML' > "$TMP_DIR/mini_yaml.py"
import re

def _is_escaped(text: str, pos: int) -> bool:
    bs = 0
    j = pos - 1
    while j >= 0 and text[j] == "\\":
        bs += 1
        j -= 1
    return bs % 2 == 1

def _strip_comment(line: str) -> str:
    in_s = in_d = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_d:
            if in_s and i + 1 < len(line) and line[i + 1] == "'":
                i += 2; continue
            in_s = not in_s
        elif ch == '"' and not in_s and not _is_escaped(line, i):
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()

def _split_flow(text: str):
    parts, cur, stack = [], [], []
    in_s = in_d = False
    pairs = {"[": "]", "{": "}"}
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "'" and not in_d:
            if in_s and i + 1 < len(text) and text[i + 1] == "'":
                cur.append("''"); i += 2; continue
            in_s = not in_s
        elif ch == '"' and not in_s and not _is_escaped(text, i):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                stack.append(pairs[ch])
            elif ch in "]}":
                if not stack or stack[-1] != ch:
                    raise ValueError(f"Unbalanced YAML flow delimiter {ch!r} in {text!r}")
                stack.pop()
            elif ch == "," and not stack:
                part = "".join(cur).strip()
                if not part:
                    raise ValueError(f"Empty item in YAML flow collection: {text!r}")
                parts.append(part); cur = []; i += 1; continue
        cur.append(ch); i += 1
    if in_s or in_d or stack:
        raise ValueError(f"Unterminated YAML flow collection or quote: {text!r}")
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts

def _verify_wrapped_flow(s: str, close_ch: str):
    if not s.endswith(close_ch):
        raise ValueError(f"Unterminated YAML flow collection: {s!r}")
    in_s = in_d = False
    stack = []
    pairs = {"[": "]", "{": "}"}
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "'" and not in_d:
            if in_s and i + 1 < len(s) and s[i + 1] == "'":
                i += 2; continue
            in_s = not in_s
        elif ch == '"' and not in_s and not _is_escaped(s, i):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                stack.append(pairs[ch])
            elif ch in "]}":
                if not stack or stack[-1] != ch:
                    raise ValueError(f"Unbalanced YAML flow delimiter in {s!r}")
                stack.pop()
                if not stack and i != len(s) - 1:
                    raise ValueError(f"Trailing content after YAML flow collection: {s!r}")
        i += 1
    if in_s or in_d or stack:
        raise ValueError(f"Unterminated YAML flow collection: {s!r}")

def _parse_scalar(text: str):
    s = text.strip()
    if s == "" or s in ("null", "~"):
        return None
    if s == "true":
        return True
    if s == "false":
        return False
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"') or _is_escaped(s, len(s) - 1):
            raise ValueError(f"Unterminated double-quoted YAML scalar: {s!r}")
        return bytes(s[1:-1], "utf-8").decode("unicode_escape")
    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            raise ValueError(f"Unterminated single-quoted YAML scalar: {s!r}")
        return s[1:-1].replace("''", "'")
    if s.startswith("["):
        _verify_wrapped_flow(s, "]")
        inner = s[1:-1].strip()
        return [] if not inner else [_parse_scalar(part) for part in _split_flow(inner)]
    if s.startswith("{"):
        _verify_wrapped_flow(s, "}")
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out = {}
        for part in _split_flow(inner):
            k, v = _split_kv(part)
            out[k] = _parse_scalar(v)
        return out
    if s[0] in "]}":
        raise ValueError(f"Unexpected YAML flow closing delimiter: {s!r}")
    if re.fullmatch(r"0[0-7]+", s) or re.fullmatch(r"0o[0-7]+", s):
        return int(s, 8)
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", s):
        return int(s, 10)
    return s

def _split_kv(text: str):
    in_s = in_d = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and not _is_escaped(text, i):
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d and (i + 1 == len(text) or text[i + 1].isspace()):
            raw_k = text[:i].strip()
            k = _parse_scalar(raw_k) if (raw_k.startswith('"') or raw_k.startswith("'")) else raw_k
            return str(k), text[i + 1 :].strip()
    raise ValueError(f"Expected YAML key: value pair, got: {text!r}")

def _has_kv(text: str) -> bool:
    try:
        _split_kv(text)
        return True
    except ValueError:
        return False

class _Parser:
    def __init__(self, raw_lines):
        self.raw_lines = raw_lines
        self.n = len(raw_lines)
        self.idx = 0

    def next_content_line(self, start: int):
        i = start
        while i < self.n:
            cleaned = _strip_comment(self.raw_lines[i])
            if cleaned.strip():
                return i, len(cleaned) - len(cleaned.lstrip(" ")), cleaned.lstrip(" ")
            i += 1
        return self.n, -1, ""

    def read_block_scalar(self, parent_indent: int):
        lines, block_indent = [], None
        while self.idx < self.n:
            raw = self.raw_lines[self.idx]
            if not raw.strip():
                lines.append(""); self.idx += 1; continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            lines.append(raw[block_indent:] if len(raw) >= block_indent else raw.lstrip(" "))
            self.idx += 1
        while lines and lines[-1] == "":
            lines.pop()
        return "\n".join(lines) + ("\n" if lines else "")

    def parse_node(self, expected_indent: int):
        i, indent, content = self.next_content_line(self.idx)
        if i >= self.n or indent < expected_indent:
            return None
        return self.parse_seq(indent) if (content == "-" or content.startswith("- ")) else self.parse_map(indent)

    def parse_seq(self, seq_indent: int):
        items = []
        while True:
            i, indent, content = self.next_content_line(self.idx)
            if i >= self.n or indent != seq_indent or not (content == "-" or content.startswith("- ")):
                break
            self.idx = i + 1
            rest = content[1:].lstrip(" ") if len(content) > 1 else ""
            if not rest:
                ni, nind, _ = self.next_content_line(self.idx)
                items.append(self.parse_node(nind) if (ni < self.n and nind > seq_indent) else None)
            elif rest in ("|", "|-", "|+", ">", ">-"):
                items.append(self.read_block_scalar(seq_indent))
            elif _has_kv(rest):
                items.append(self._parse_seq_map_item(rest, seq_indent))
            else:
                items.append(_parse_scalar(rest))
        return items

    def _parse_seq_map_item(self, rest: str, seq_indent: int):
        k, v = _split_kv(rest)
        entry = {}
        if v in ("|", "|-", "|+", ">", ">-"):
            entry[k] = self.read_block_scalar(seq_indent + 1)
        elif v == "":
            ni, nind, _ = self.next_content_line(self.idx)
            entry[k] = self.parse_node(nind) if (ni < self.n and nind > seq_indent) else None
        else:
            entry[k] = _parse_scalar(v)
        ni, nind, ncontent = self.next_content_line(self.idx)
        if ni < self.n and nind > seq_indent and not (ncontent == "-" or ncontent.startswith("- ")):
            for mk, mv in self.parse_map(nind).items():
                if mk in entry:
                    raise ValueError(f"Duplicate YAML key: {mk}")
                entry[mk] = mv
        return entry

    def parse_map(self, map_indent: int):
        mapping = {}
        while True:
            i, indent, content = self.next_content_line(self.idx)
            if i >= self.n or indent != map_indent or content == "-" or content.startswith("- "):
                break
            self.idx = i + 1
            k, v = _split_kv(content)
            if k in mapping:
                raise ValueError(f"Duplicate YAML key at indent {map_indent}: {k}")
            if v in ("|", "|-", "|+", ">", ">-"):
                mapping[k] = self.read_block_scalar(map_indent)
            elif v == "":
                ni, nind, ncontent = self.next_content_line(self.idx)
                if ni < self.n and (nind > map_indent or (nind == map_indent and (ncontent == "-" or ncontent.startswith("- ")))):
                    mapping[k] = self.parse_node(nind)
                else:
                    mapping[k] = None
            else:
                mapping[k] = _parse_scalar(v)
        return mapping

def load(text: str):
    raw_lines = text.splitlines()
    for lineno, line in enumerate(raw_lines, 1):
        if line.lstrip(" ").startswith("\t"):
            raise ValueError(f"Tab indentation forbidden in YAML at line {lineno}")
    parser = _Parser(raw_lines)
    i, indent, _ = parser.next_content_line(0)
    if i >= parser.n:
        return None
    result = parser.parse_node(indent)
    rem_i, _, rem_content = parser.next_content_line(parser.idx)
    if rem_i != parser.n:
        raise ValueError(f"Unconsumed trailing or mis-indented YAML at line {rem_i + 1}: {rem_content!r}")
    return result
PY_MINI_YAML
validate_homebrew_manifest() {
  local hb_path="$1" ver="$2" mac_arm="$3" mac_x64="$4" lin_x64="$5" lin_arm="$6"
  python3 -I - "$hb_path" "$ver" "$mac_arm" "$mac_x64" "$lin_x64" "$lin_arm" "${BINARIES[@]}" <<'PY_HB'
import re, sys

hb_path, ver, mac_arm, mac_x64, lin_x64, lin_arm = sys.argv[1:7]
expected_bins = sys.argv[7:]
base = "https://github.com/feedback-loop-ai/handfest/releases/download/v#{version}/"
expected = {
    ("on_macos", "on_arm"): (f"{base}handfest-macos-arm64.tar.gz", mac_arm),
    ("on_macos", "on_intel"): (f"{base}handfest-macos-x86_64.tar.gz", mac_x64),
    ("on_linux", "on_arm"): (f"{base}handfest-linux-aarch64.tar.gz", lin_arm),
    ("on_linux", "on_intel"): (f"{base}handfest-linux-x86_64.tar.gz", lin_x64),
}

CLASS_RE = re.compile(r"class Handfest < Formula")
DESC_RE = re.compile(r'desc "[^"\\#`%]+"')
HOMEPAGE_RE = re.compile(r'homepage "https://[^"\\#`%\s]+"')
LICENSE_RE = re.compile(
    r'license (?:"[^"\\#`%]+"|any_of: \["[^"\\#`%]+"(?:, "[^"\\#`%]+")*\])'
)
VERSION_RE = re.compile(r'version "([^"\\#`%\s]+)"')
URL_RE = re.compile(r'url "(https://(?:[^"\\#`%\s]|#\{version\})+)"')
SHA_RE = re.compile(r'sha256 "([0-9a-f]{64})"')
BIN_RE = re.compile(r'bin\.install "([a-z0-9-]+)"')
TEST_STMT_RE = re.compile(r'assert_match version\.to_s, shell_output\("#{bin}/handfest --version"\)')
ENCODING_COMMENT_RE = re.compile(r"(?i)\b(en)?coding\s*[:=]")

def fail(msg: str) -> None:
    sys.stderr.write(f"FAIL: {msg}\n")
    sys.exit(1)

def handle_class_line(lineno: int, s: str, stack: list, versions: list, counts: dict) -> None:
    m_ver = VERSION_RE.fullmatch(s)
    if m_ver:
        versions.append(m_ver.group(1))
    elif DESC_RE.fullmatch(s):
        counts["desc"] += 1
    elif HOMEPAGE_RE.fullmatch(s):
        counts["homepage"] += 1
    elif LICENSE_RE.fullmatch(s):
        counts["license"] += 1
    elif s in ("on_macos do", "on_linux do"):
        os_key = s.split()[0]
        counts[os_key] += 1
        stack.append(os_key)
    elif s == "def install":
        counts["def_install"] += 1
        stack.append("def")
    elif s == "test do":
        counts["test_do"] += 1
        stack.append("test")
    else:
        fail(f"disallowed top-level Ruby construct at handfest.rb:{lineno}: {s}")

def handle_arch_line(lineno: int, s: str, stack: list, found: dict, pending_url):
    m_url = URL_RE.fullmatch(s)
    m_sha = SHA_RE.fullmatch(s)
    if m_url and pending_url is None:
        return m_url.group(1)
    if m_sha and pending_url is not None:
        key = (stack[1], stack[2])
        if key in found:
            fail(f"duplicate handfest.rb platform block {key}")
        found[key] = (pending_url, m_sha.group(1))
        return None
    fail(f"disallowed Ruby construct inside {stack[1]}/{stack[2]} at handfest.rb:{lineno}: {s}")

def handle_body_line(lineno: int, s: str, state: dict) -> None:
    top = state["stack"][1]
    if top in ("on_macos", "on_linux"):
        if s not in ("on_arm do", "on_intel do"):
            fail(f"disallowed Ruby construct inside {top} at handfest.rb:{lineno}: {s}")
        arch = s.split()[0]
        key = (top, arch)
        if key in state["seen_arch_blocks"]:
            fail(f"duplicate architecture block {key} at handfest.rb:{lineno}")
        state["seen_arch_blocks"].add(key)
        state["stack"].append(arch)
    elif top == "def":
        m_bin = BIN_RE.fullmatch(s)
        if not m_bin:
            fail(f"disallowed Ruby statement inside def install at handfest.rb:{lineno}: {s}")
        state["installed_bins"].append(m_bin.group(1))
    elif top == "test":
        if not TEST_STMT_RE.fullmatch(s):
            fail(f"disallowed Ruby statement inside test do at handfest.rb:{lineno}: {s}")
        state["test_stmts"].append(s)
    else:
        fail(f"unexpected Ruby statement at handfest.rb:{lineno}: {s}")

def handle_scoped_line(lineno: int, s: str, state: dict) -> None:
    stack = state["stack"]
    if not stack:
        if not CLASS_RE.fullmatch(s):
            fail(f"unexpected Ruby statement outside class at handfest.rb:{lineno}: {s}")
        state["counts"]["class"] += 1
        stack.append("class")
    elif stack == ["class"]:
        handle_class_line(lineno, s, stack, state["versions"], state["counts"])
    elif len(stack) == 2:
        handle_body_line(lineno, s, state)
    elif len(stack) == 3 and stack[2] in ("on_arm", "on_intel"):
        state["pending_url"] = handle_arch_line(lineno, s, stack, state["found"], state["pending_url"])
    else:
        fail(f"unexpected Ruby statement at handfest.rb:{lineno}: {s}")

def check_final(state: dict) -> None:
    c = state["counts"]
    if state["stack"] or state["versions"] != [ver] or state["found"] != expected:
        fail(f"handfest.rb mismatch stack={state['stack']} versions={state['versions']} found={state['found']} expected={expected}")
    for key in ("class", "desc", "homepage", "license", "on_macos", "on_linux", "def_install", "test_do"):
        if c[key] != 1:
            fail(f"handfest.rb expected exactly 1 {key}, found {c[key]}")
    bins = state["installed_bins"]
    if len(bins) != len(expected_bins) or set(bins) != set(expected_bins):
        fail(f"handfest.rb def install binaries mismatch: found={bins} expected={expected_bins}")
    if len(state["test_stmts"]) != 1:
        fail(f"handfest.rb test do block mismatch: stmts={state['test_stmts']}")

def handle_end_line(lineno: int, state: dict) -> None:
    stack = state["stack"]
    if not stack or state["pending_url"] is not None:
        fail(f"unexpected end or dangling url at handfest.rb:{lineno}")
    if len(stack) == 3 and (stack[1], stack[2]) not in state["found"]:
        fail(f"empty architecture block {(stack[1], stack[2])} at handfest.rb:{lineno}")
    stack.pop()

state = {
    "stack": [],
    "versions": [],
    "found": {},
    "seen_arch_blocks": set(),
    "installed_bins": [],
    "test_stmts": [],
    "pending_url": None,
    "counts": {"class": 0, "desc": 0, "homepage": 0, "license": 0, "on_macos": 0, "on_linux": 0, "def_install": 0, "test_do": 0},
}
raw_text = open(hb_path, "rb").read().decode("utf-8")
if "\r" in raw_text:
    fail("handfest.rb contains forbidden CR (\\r) character")
for lineno, raw in enumerate(raw_text.split("\n"), 1):
    s = raw.strip(" \t")
    if not s:
        continue
    if s.startswith("#"):
        if ENCODING_COMMENT_RE.search(s):
            fail(f"disallowed Ruby magic encoding comment at handfest.rb:{lineno}: {s}")
        continue
    if s == "end":
        handle_end_line(lineno, state)
        continue
    handle_scoped_line(lineno, s, state)

check_final(state)
PY_HB
}
validate_aur_manifest() {
  local pk_path="$1" ver="$2" lin_x64="$3" lin_arm="$4"
  python3 -I - "$pk_path" "$ver" "$lin_x64" "$lin_arm" <<'PY_AUR'
import re, sys

pk_path, ver, lin_x64, lin_arm = sys.argv[1:5]
expected = {
    "pkgver": ver,
    "pkgrel": "1",
    "options": "('!strip' '!debug')",
    "source_x86_64": '("${pkgname}-${pkgver}-x86_64.tar.gz::https://github.com/feedback-loop-ai/handfest/releases/download/v${pkgver}/handfest-linux-x86_64.tar.gz")',
    "source_aarch64": '("${pkgname}-${pkgver}-aarch64.tar.gz::https://github.com/feedback-loop-ai/handfest/releases/download/v${pkgver}/handfest-linux-aarch64.tar.gz")',
    "sha256sums_x86_64": f"('{lin_x64}')",
    "sha256sums_aarch64": f"('{lin_arm}')",
}
active, in_func = {}, False
for raw_line in open(pk_path, encoding="utf-8"):
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        continue
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*\(\)\s*\{$", stripped):
        in_func = True; continue
    if in_func:
        if stripped == "}":
            in_func = False
        continue
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", stripped)
    if m and m.group(1) in expected:
        k, v = m.group(1), m.group(2).strip()
        if k in active:
            sys.stderr.write(f"FAIL: duplicate active PKGBUILD assignment for {k}\n"); sys.exit(1)
        active[k] = v

for k, exp_v in expected.items():
    if active.get(k) != exp_v:
        sys.stderr.write(f"FAIL: PKGBUILD active {k}={active.get(k)!r}, expected {exp_v!r}\n"); sys.exit(1)
PY_AUR
}

validate_nix_manifest() {
  local fl_path="$1" ver="$2" mac_arm="$3" mac_x64="$4" lin_x64="$5" lin_arm="$6"
  python3 -I - "$fl_path" "$ver" "$mac_arm" "$mac_x64" "$lin_x64" "$lin_arm" <<'PY_NIX'
import re, sys

fl_path, ver, mac_arm, mac_x64, lin_x64, lin_arm = sys.argv[1:7]

def strip_nix_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("''", i):
            out.append("''"); i += 2
            while i < n:
                if src.startswith("'''", i) or src.startswith("''$", i):
                    out.append(src[i : i + 3]); i += 3
                elif src.startswith("''", i):
                    out.append("''"); i += 2; break
                else:
                    out.append(src[i]); i += 1
        elif src[i] == '"':
            out.append('"'); i += 1
            while i < n:
                ch = src[i]; out.append(ch); i += 1
                if ch == "\\" and i < n:
                    out.append(src[i]); i += 1
                elif ch == '"':
                    break
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end == -1:
                sys.stderr.write("FAIL: unterminated /* comment in flake.nix\n"); sys.exit(1)
            out.append(" "); i = end + 2
        elif src[i] == "#":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(src[i]); i += 1
    return "".join(out)

def extract_brace_blocks(text: str, attr_name: str):
    blocks = []
    for m in re.finditer(rf"\b{re.escape(attr_name)}\s*=\s*\{{", text):
        start, depth, i, n = m.end(), 1, m.end(), len(text)
        while i < n and depth > 0:
            if text[i] == '"':
                i += 1
                while i < n:
                    if text[i] == "\\": i += 2; continue
                    if text[i] == '"': i += 1; break
                    i += 1
                continue
            if text[i] == "{": depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(text[start:i]); break
            i += 1
    return blocks

fl_clean = strip_nix_comments(open(fl_path, encoding="utf-8").read())
if re.findall(r'\bversion\s*=\s*"([^"]+)";', fl_clean) != [ver]:
    sys.stderr.write("FAIL: flake.nix active version declaration mismatch\n"); sys.exit(1)
sources_blocks = extract_brace_blocks(fl_clean, "sources")
if len(sources_blocks) != 1:
    sys.stderr.write(f"FAIL: flake.nix expected 1 active sources block, found {len(sources_blocks)}\n"); sys.exit(1)

expected = {
    "x86_64-linux": ("handfest-linux-x86_64.tar.gz", lin_x64),
    "aarch64-linux": ("handfest-linux-aarch64.tar.gz", lin_arm),
    "x86_64-darwin": ("handfest-macos-x86_64.tar.gz", mac_x64),
    "aarch64-darwin": ("handfest-macos-arm64.tar.gz", mac_arm),
}
entry_re = re.compile(
    r'([A-Za-z0-9_-]+)\s*=\s*\{\s*'
    r'url\s*=\s*"https://github\.com/feedback-loop-ai/handfest/releases/download/v\$\{version\}/(handfest-[^"]+\.tar\.gz)";\s*'
    r'sha256\s*=\s*"([0-9a-f]{64})";\s*\};',
    flags=re.DOTALL,
)
found = {}
for m in entry_re.finditer(sources_blocks[0]):
    if m.group(1) in found:
        sys.stderr.write(f"FAIL: duplicate flake.nix sources entry for {m.group(1)}\n"); sys.exit(1)
    found[m.group(1)] = (m.group(2), m.group(3))
if found != expected:
    sys.stderr.write(f"FAIL: flake.nix active sources mismatch:\n  got:      {found}\n  expected: {expected}\n"); sys.exit(1)
PY_NIX
}

verify_rendered_manifest_bindings() {
  local root="$1" ver="$2" mac_arm="$3" mac_x64="$4" lin_x64="$5" lin_arm="$6"
  validate_homebrew_manifest "$root/packaging/homebrew/handfest.rb" "$ver" "$mac_arm" "$mac_x64" "$lin_x64" "$lin_arm" \
    && validate_aur_manifest "$root/packaging/aur/PKGBUILD" "$ver" "$lin_x64" "$lin_arm" \
    && validate_nix_manifest "$root/flake.nix" "$ver" "$mac_arm" "$mac_x64" "$lin_x64" "$lin_arm"
}
validate_rendered_nfpm_yaml() {
  local yaml_path="$1"
  local repo_root="$2"
  python3 -I - "$TMP_DIR" "$yaml_path" "$repo_root" <<'PY_NFPM'
import os, sys
sys.path.insert(0, sys.argv[1])
import mini_yaml

with open(sys.argv[2], "r", encoding="utf-8") as fh:
    doc = mini_yaml.load(fh.read())
repo_root = sys.argv[3]

if not isinstance(doc, dict):
    sys.stderr.write("FAIL: rendered nfpm.yaml must be a YAML mapping\n")
    sys.exit(1)

for key, expected in [
    ("name", "handfest"),
    ("arch", "amd64"),
    ("platform", "linux"),
    ("version", "0.1.0"),
    ("version_schema", "semver"),
    ("license", "MIT OR Apache-2.0"),
]:
    if doc.get(key) != expected:
        sys.stderr.write(f"FAIL: nfpm.yaml {key}={doc.get(key)!r}, expected {expected!r}\n")
        sys.exit(1)

overrides = doc.get("overrides")
if not isinstance(overrides, dict):
    sys.stderr.write(f"FAIL: nfpm.yaml overrides must be a YAML mapping, got {type(overrides).__name__}\n")
    sys.exit(1)

for pkg_type, req_dep in (("deb", "libc6 (>= 2.39)"), ("rpm", "glibc >= 2.39")):
    pkg_cfg = overrides.get(pkg_type)
    if not isinstance(pkg_cfg, dict):
        sys.stderr.write(f"FAIL: nfpm.yaml overrides.{pkg_type} must be a mapping, got {pkg_cfg!r}\n")
        sys.exit(1)
    deps = pkg_cfg.get("depends")
    if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
        sys.stderr.write(f"FAIL: nfpm.yaml overrides.{pkg_type}.depends must be a YAML list of strings, got {type(deps).__name__}: {deps!r}\n")
        sys.exit(1)
    if req_dep not in deps:
        sys.stderr.write(f"FAIL: nfpm.yaml missing {pkg_type} depends {req_dep!r}, got {deps!r}\n")
        sys.exit(1)

contents = doc.get("contents")
if not isinstance(contents, list) or len(contents) != 8:
    sys.stderr.write(f"FAIL: nfpm.yaml expected exactly 8 contents entries, got {len(contents) if isinstance(contents, list) else contents!r}\n")
    sys.exit(1)

expected_bins = {
    (f"/tmp/fake-bins/{b}", f"/usr/bin/{b}", 0o755)
    for b in ("handfest", "handfest-approver", "handfest-mcp", "handfest-exec", "handfest-http")
}
expected_docs = {
    ("plugins/systemd/handfest-approver.service.example", "/usr/share/doc/handfest/examples/handfest-approver.service", 0o644),
    ("LICENSE-MIT", "/usr/share/doc/handfest/LICENSE-MIT", 0o644),
    ("LICENSE-APACHE", "/usr/share/doc/handfest/LICENSE-APACHE", 0o644),
}
actual = set()
for item in contents:
    if not isinstance(item, dict):
        sys.stderr.write(f"FAIL: nfpm.yaml contents item must be a mapping, got {item!r}\n")
        sys.exit(1)
    file_info = item.get("file_info")
    if not isinstance(file_info, dict):
        sys.stderr.write(f"FAIL: nfpm.yaml file_info must be a mapping, got {file_info!r}\n")
        sys.exit(1)
    mode = file_info.get("mode")
    if type(mode) is not int:
        sys.stderr.write(f"FAIL: nfpm.yaml content mode must be numeric octal int, got {mode!r} for {item}\n")
        sys.exit(1)
    actual.add((item.get("src"), item.get("dst"), mode))

if actual != (expected_bins | expected_docs):
    sys.stderr.write(f"FAIL: nfpm.yaml contents mismatch:\n  got:      {sorted(actual)}\n  expected: {sorted(expected_bins | expected_docs)}\n")
    sys.exit(1)

for src, _, _ in expected_docs:
    if not os.path.isfile(os.path.join(repo_root, src)):
        sys.stderr.write(f"FAIL: nfpm.yaml static source missing on disk: {src}\n")
        sys.exit(1)
PY_NFPM
}

# 1. bash -n syntax check on all packaging/**/*.sh and scripts/*.sh + Bash 3.2 check on bump-from-sums.sh
SH_FILES=()
while IFS= read -r f; do
  SH_FILES+=("$f")
done < <(find "$REPO_ROOT/packaging" "$REPO_ROOT/scripts" -type f -name '*.sh' | LC_ALL=C sort)

[[ "${#SH_FILES[@]}" -ge 8 ]] || fail "expected at least 8 shell scripts under packaging/ and scripts/, found ${#SH_FILES[@]}"
for shf in "${SH_FILES[@]}"; do
  bash -n "$shf" || fail "syntax error in $shf"
  [[ -x "$shf" ]] || fail "script is not executable: $shf"
done
for b32_script in "$REPO_ROOT/packaging/lib/checksums.sh" "$REPO_ROOT/packaging/bump-from-sums.sh" "$REPO_ROOT/packaging/install-release.sh"; do
  if grep -Eq '(^|[^#])(declare[[:space:]]+-A|mapfile|readarray)' "$b32_script"; then
    fail "$(basename "$b32_script") must remain macOS Bash 3.2 compatible (no declare -A / mapfile / readarray)"
  fi
done
for sum_consumer in "$REPO_ROOT/packaging/bump-from-sums.sh" "$REPO_ROOT/packaging/install-release.sh"; do
  grep -qF 'lib/checksums.sh' "$sum_consumer" || fail "$(basename "$sum_consumer") must source shared lib/checksums.sh"
done
pass "bash -n syntax, executable bits, and Bash 3.2 compatibility on ${#SH_FILES[@]} shell scripts"

# 2. packaging/bump-from-sums.sh positive (strict comment-aware digest-target binding) + fail-closed negative tests
BUMP_ROOT="$TMP_DIR/bump-repo"
mkdir -p "$BUMP_ROOT/packaging/homebrew" "$BUMP_ROOT/packaging/aur"
cp "$REPO_ROOT/packaging/homebrew/handfest.rb" "$BUMP_ROOT/packaging/homebrew/handfest.rb"
cp "$REPO_ROOT/packaging/aur/PKGBUILD" "$BUMP_ROOT/packaging/aur/PKGBUILD"
cp "$REPO_ROOT/flake.nix" "$BUMP_ROOT/flake.nix"

SHA_MAC_ARM="111111111111111111111111111111111111111111111111111111111111111a"
SHA_MAC_X64="222222222222222222222222222222222222222222222222222222222222222b"
SHA_LIN_X64="333333333333333333333333333333333333333333333333333333333333333c"
SHA_LIN_ARM="444444444444444444444444444444444444444444444444444444444444444d"

cat <<SUMS > "$TMP_DIR/SHA256SUMS.valid"
${SHA_MAC_ARM}  handfest-macos-arm64.tar.gz
${SHA_MAC_X64}  handfest-macos-x86_64.tar.gz
${SHA_LIN_X64}  handfest-linux-x86_64.tar.gz
${SHA_LIN_ARM}  handfest-linux-aarch64.tar.gz
SUMS

"$REPO_ROOT/packaging/bump-from-sums.sh" \
  --version "v1.2.3" \
  --sums "$TMP_DIR/SHA256SUMS.valid" \
  --repo-root "$BUMP_ROOT" >/dev/null

verify_rendered_manifest_bindings "$BUMP_ROOT" "1.2.3" "$SHA_MAC_ARM" "$SHA_MAC_X64" "$SHA_LIN_X64" "$SHA_LIN_ARM"
if verify_rendered_manifest_bindings "$BUMP_ROOT" "1.2.3" "$SHA_MAC_X64" "$SHA_MAC_ARM" "$SHA_LIN_X64" "$SHA_LIN_ARM" 2>/dev/null; then
  fail "digest-target binding oracle failed to catch swapped macOS arm64/x86_64 digests"
fi

ORACLE_TMP="$TMP_DIR/oracle-comment-check"
cp -r "$BUMP_ROOT" "$ORACLE_TMP"
python3 -I - "$ORACLE_TMP/packaging/aur/PKGBUILD" "$SHA_LIN_X64" "$SHA_LIN_ARM" <<'PY_MUT_PK'
import sys
p, good, bad = sys.argv[1:4]
txt = open(p, encoding="utf-8").read()
txt = txt.replace(f"sha256sums_x86_64=('{good}')", f"# sha256sums_x86_64=('{good}')\nsha256sums_x86_64=('{bad}')", 1)
open(p, "w", encoding="utf-8").write(txt)
PY_MUT_PK
if verify_rendered_manifest_bindings "$ORACLE_TMP" "1.2.3" "$SHA_MAC_ARM" "$SHA_MAC_X64" "$SHA_LIN_X64" "$SHA_LIN_ARM" 2>/dev/null; then
  fail "digest-target binding oracle matched commented PKGBUILD assignment"
fi
cp "$BUMP_ROOT/packaging/aur/PKGBUILD" "$ORACLE_TMP/packaging/aur/PKGBUILD"

python3 -I - "$ORACLE_TMP/flake.nix" "$SHA_LIN_X64" "$SHA_LIN_ARM" <<'PY_MUT_FL'
import sys
p, good, bad = sys.argv[1:4]
txt = open(p, encoding="utf-8").read()
commented = f'/* x86_64-linux = {{ url = "https://github.com/feedback-loop-ai/handfest/releases/download/v${{version}}/handfest-linux-x86_64.tar.gz"; sha256 = "{good}"; }}; */\n'
txt = commented + txt.replace(f'sha256 = "{good}";', f'sha256 = "{bad}";', 1)
open(p, "w", encoding="utf-8").write(txt)
PY_MUT_FL
if verify_rendered_manifest_bindings "$ORACLE_TMP" "1.2.3" "$SHA_MAC_ARM" "$SHA_MAC_X64" "$SHA_LIN_X64" "$SHA_LIN_ARM" 2>/dev/null; then
  fail "digest-target binding oracle matched commented flake.nix block"
fi
cp "$BUMP_ROOT/flake.nix" "$ORACLE_TMP/flake.nix"
python3 -I - "$ORACLE_TMP/packaging/homebrew/handfest.rb" <<'PY_MUT_HB'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
txt = txt.replace(
    '    on_arm do\n      url "https://github.com/feedback-loop-ai/handfest/releases/download/v#{version}/handfest-macos-arm64.tar.gz"',
    '    on_arm do\n      if false\n        url "https://github.com/feedback-loop-ai/handfest/releases/download/v#{version}/handfest-macos-arm64.tar.gz"',
    1,
).replace(
    '      sha256 "111111111111111111111111111111111111111111111111111111111111111a"\n    end',
    '        sha256 "111111111111111111111111111111111111111111111111111111111111111a"\n      end\n    end',
    1,
)
open(p, "w", encoding="utf-8").write(txt)
PY_MUT_HB
if validate_homebrew_manifest "$ORACLE_TMP/packaging/homebrew/handfest.rb" "1.2.3" "$SHA_MAC_ARM" "$SHA_MAC_X64" "$SHA_LIN_X64" "$SHA_LIN_ARM" 2>/dev/null; then
  fail "Homebrew verifier accepted unreachable if-false Ruby block inside on_macos/on_arm"
fi
for hb_mut_case in "modifier-install" "and-install" "or-install" "interp-install" "missing-bin-install" "duplicate-bin-install" "duplicate-def-install" "modifier-test" "and-test" "or-test" "word-and-test" "word-or-test" "semi-test" "missing-test-do" "duplicate-test-do" "empty-test-do" "extra-test-stmt" "unbalanced-quote" "interp-comment-trick" "interp-hash-comment" "interp-unbalanced" "percent-q-desc" "percent-Q-desc" "backtick-desc" "qmark-brace-desc" "inline-comment" "duplicate-desc" "missing-license" "url-interp-inject" "bare-cr" "crlf" "magic-encoding-comment" "empty-then-filled-arch" "filled-then-empty-arch"; do
  cp "$BUMP_ROOT/packaging/homebrew/handfest.rb" "$ORACLE_TMP/packaging/homebrew/handfest.rb"
  python3 -I - "$ORACLE_TMP/packaging/homebrew/handfest.rb" "$hb_mut_case" <<'PY_MUT_HB2'
import sys
p, case = sys.argv[1:3]
orig = open(p, "rb").read().decode("utf-8")
DESC = 'desc "Executable Ricardian mandates for humans, organizations, and AI agents"'
TEST_BLK = '  test do\n    assert_match version.to_s, shell_output("#{bin}/handfest --version")\n  end\n'
ARM_BLK = '    on_arm do\n      url "https://github.com/feedback-loop-ai/handfest/releases/download/v#{version}/handfest-macos-arm64.tar.gz"\n      sha256 "111111111111111111111111111111111111111111111111111111111111111a"\n    end\n'
MUTS = {
    "modifier-install": ('bin.install "handfest"', 'bin.install "handfest" if false'),
    "and-install": ('bin.install "handfest"', 'bin.install "handfest" && true'),
    "or-install": ('bin.install "handfest"', 'false || bin.install "handfest"'),
    "interp-install": ('bin.install "handfest"', 'bin.install "handfest#{system(\'id\')}"'),
    "missing-bin-install": ('    bin.install "handfest-http"\n', ''),
    "duplicate-bin-install": ('bin.install "handfest-http"', 'bin.install "handfest"'),
    "duplicate-def-install": ('  test do\n', '  def install\n  end\n  test do\n'),
    "modifier-test": ('shell_output("#{bin}/handfest --version")', 'shell_output("#{bin}/handfest --version") unless false'),
    "and-test": ('assert_match version.to_s', 'false && assert_match version.to_s'),
    "or-test": ('shell_output("#{bin}/handfest --version")', 'shell_output("#{bin}/handfest --version") || true'),
    "word-and-test": ('assert_match version.to_s', 'false and assert_match version.to_s'),
    "word-or-test": ('shell_output("#{bin}/handfest --version")', 'shell_output("#{bin}/handfest --version") or true'),
    "semi-test": ('shell_output("#{bin}/handfest --version")', 'shell_output("#{bin}/handfest --version; true")'),
    "missing-test-do": (TEST_BLK, ''),
    "duplicate-test-do": (TEST_BLK, TEST_BLK + TEST_BLK),
    "empty-test-do": ('    assert_match version.to_s, shell_output("#{bin}/handfest --version")\n', ''),
    "extra-test-stmt": ('  test do\n', '  test do\n    system "true"\n'),
    "unbalanced-quote": (DESC, "desc '"),
    "interp-comment-trick": (DESC, 'desc "x #{"#"}"; system("id")'),
    "interp-hash-comment": (DESC, 'desc "x #{#}"'),
    "interp-unbalanced": (DESC, 'desc "x #{1"'),
    "percent-q-desc": (DESC, 'desc %q{ok}; system("id") #'),
    "percent-Q-desc": (DESC, 'desc %Q(ok #{system("id")})'),
    "backtick-desc": (DESC, 'desc `id`'),
    "qmark-brace-desc": (DESC, 'desc "ok" ?{ #'),
    "inline-comment": ('version "1.2.3"', 'version "1.2.3" # inline comment'),
    "duplicate-desc": ('  homepage ', '  desc "extra"\n  homepage '),
    "missing-license": ('  license any_of: ["MIT", "Apache-2.0"]\n', ''),
    "url-interp-inject": ('v#{version}/handfest-macos-arm64.tar.gz', 'v#{system("id")}/handfest-macos-arm64.tar.gz'),
    "bare-cr": ('version "1.2.3"\n', 'version "1.2.3"\r# trailing\n'),
    "crlf": ('version "1.2.3"\n', 'version "1.2.3"\r\n'),
    "magic-encoding-comment": ('class Handfest < Formula\n', '# coding: no-such-encoding\nclass Handfest < Formula\n'),
    "empty-then-filled-arch": (ARM_BLK, '    on_arm do\n    end\n' + ARM_BLK),
    "filled-then-empty-arch": (ARM_BLK, ARM_BLK + '    on_arm do\n    end\n'),
}
old_s, new_s = MUTS[case]
txt = orig.replace(old_s, new_s, 1)
assert txt != orig, f"mutation {case} was a no-op"
open(p, "wb").write(txt.encode("utf-8"))
PY_MUT_HB2
  HB_MUT_ERR=""
  if HB_MUT_ERR="$(validate_homebrew_manifest "$ORACLE_TMP/packaging/homebrew/handfest.rb" "1.2.3" "$SHA_MAC_ARM" "$SHA_MAC_X64" "$SHA_LIN_X64" "$SHA_LIN_ARM" 2>&1)"; then
    fail "Homebrew verifier accepted invalid formula mutation (${hb_mut_case})"
  fi
  [[ "$hb_mut_case" != "empty-then-filled-arch" ]] || printf '%s\n' "$HB_MUT_ERR" | grep -qF "empty architecture block" || fail "missing empty arch diagnostic: $HB_MUT_ERR"
  [[ "$hb_mut_case" != "filled-then-empty-arch" ]] || printf '%s\n' "$HB_MUT_ERR" | grep -qF "duplicate architecture block" || fail "missing duplicate arch diagnostic: $HB_MUT_ERR"
done
pass "bump-from-sums.sh binds exact digests to exact active platform blocks in handfest.rb, PKGBUILD, and flake.nix"
SHA2_MAC_ARM="aaaa111111111111111111111111111111111111111111111111111111111111"
SHA2_MAC_X64="bbbb222222222222222222222222222222222222222222222222222222222222"
SHA2_LIN_X64="cccc333333333333333333333333333333333333333333333333333333333333"
SHA2_LIN_ARM="dddd444444444444444444444444444444444444444444444444444444444444"
SHA2_DEB="eeee555555555555555555555555555555555555555555555555555555555555"
cat <<SUMS > "$TMP_DIR/SHA256SUMS.v2"
${SHA2_DEB}  dist/handfest_1.2.4_amd64.deb
${SHA2_MAC_ARM} *dist/handfest-macos-arm64.tar.gz
${SHA2_MAC_X64}  dist/handfest-macos-x86_64.tar.gz
${SHA2_LIN_X64} *handfest-linux-x86_64.tar.gz
${SHA2_LIN_ARM}  dist/handfest-linux-aarch64.tar.gz
SUMS
"$REPO_ROOT/packaging/bump-from-sums.sh" \
  --version "1.2.4" \
  --sums "$TMP_DIR/SHA256SUMS.v2" \
  --repo-root "$BUMP_ROOT" >/dev/null
verify_rendered_manifest_bindings "$BUMP_ROOT" "1.2.4" "$SHA2_MAC_ARM" "$SHA2_MAC_X64" "$SHA2_LIN_X64" "$SHA2_LIN_ARM"
pass "bump-from-sums.sh supports subsequent release bumps (text and binary-mode checksum lines)"

cp "$BUMP_ROOT/packaging/homebrew/handfest.rb" "$TMP_DIR/handfest.rb.snapshot"
cp "$BUMP_ROOT/packaging/aur/PKGBUILD" "$TMP_DIR/PKGBUILD.snapshot"
cp "$BUMP_ROOT/flake.nix" "$TMP_DIR/flake.nix.snapshot"

assert_bump_unmodified() {
  cmp -s "$BUMP_ROOT/packaging/homebrew/handfest.rb" "$TMP_DIR/handfest.rb.snapshot" || fail "failed bump mutated handfest.rb"
  cmp -s "$BUMP_ROOT/packaging/aur/PKGBUILD" "$TMP_DIR/PKGBUILD.snapshot" || fail "failed bump mutated PKGBUILD"
  cmp -s "$BUMP_ROOT/flake.nix" "$TMP_DIR/flake.nix.snapshot" || fail "failed bump mutated flake.nix"
}

head -n 3 "$TMP_DIR/SHA256SUMS.valid" > "$TMP_DIR/SHA256SUMS.missing"
if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.missing" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh accepted missing target in SHA256SUMS"
fi
assert_bump_unmodified

cat <<SUMS > "$TMP_DIR/SHA256SUMS.bad"
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA  handfest-macos-arm64.tar.gz
${SHA_MAC_X64}  handfest-macos-x86_64.tar.gz
${SHA_LIN_X64}  handfest-linux-x86_64.tar.gz
${SHA_LIN_ARM}  handfest-linux-aarch64.tar.gz
SUMS
if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.bad" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh accepted uppercase hex digest"
fi
assert_bump_unmodified

cat <<SUMS > "$TMP_DIR/SHA256SUMS.zero"
0000000000000000000000000000000000000000000000000000000000000000  handfest-macos-arm64.tar.gz
${SHA_MAC_X64}  handfest-macos-x86_64.tar.gz
${SHA_LIN_X64}  handfest-linux-x86_64.tar.gz
${SHA_LIN_ARM}  handfest-linux-aarch64.tar.gz
SUMS
if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.zero" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh accepted all-zero placeholder digest"
fi
assert_bump_unmodified

cat <<SUMS > "$TMP_DIR/SHA256SUMS.litstar"
${SHA_MAC_ARM}  *handfest-macos-arm64.tar.gz
${SHA_MAC_X64}  handfest-macos-x86_64.tar.gz
${SHA_LIN_X64}  handfest-linux-x86_64.tar.gz
${SHA_LIN_ARM}  handfest-linux-aarch64.tar.gz
SUMS
if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.litstar" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh bound literal-star filename ('  *file') to tarball target"
fi
assert_bump_unmodified

printf '%s\thandfest-macos-arm64.tar.gz\n%s  handfest-macos-x86_64.tar.gz\n%s  handfest-linux-x86_64.tar.gz\n%s  handfest-linux-aarch64.tar.gz\n' \
  "$SHA_MAC_ARM" "$SHA_MAC_X64" "$SHA_LIN_X64" "$SHA_LIN_ARM" > "$TMP_DIR/SHA256SUMS.tab"
if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.tab" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh accepted tab separator in SHA256SUMS"
fi
assert_bump_unmodified

cat <<SUMS > "$TMP_DIR/SHA256SUMS.slash"
${SHA_MAC_ARM}  dist/handfest-macos-arm64.tar.gz/
${SHA_MAC_X64}  handfest-macos-x86_64.tar.gz
${SHA_LIN_X64}  handfest-linux-x86_64.tar.gz
${SHA_LIN_ARM}  handfest-linux-aarch64.tar.gz
SUMS
if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.slash" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh accepted trailing slash in SHA256SUMS path"
fi
assert_bump_unmodified

cat "$TMP_DIR/SHA256SUMS.valid" > "$TMP_DIR/SHA256SUMS.dup"
echo "${SHA_MAC_ARM}  handfest-macos-arm64.tar.gz" >> "$TMP_DIR/SHA256SUMS.dup"
if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.dup" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh accepted duplicate target entry"
fi
assert_bump_unmodified

python3 -I - "$TMP_DIR/SHA256SUMS.valid" "$TMP_DIR/SHA256SUMS.nul" <<'PY_NUL'
import sys
with open(sys.argv[1], "rb") as fh:
    data = fh.read()
with open(sys.argv[2], "wb") as out:
    out.write(data[:10] + b"\x00" + data[10:])
PY_NUL
if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.nul" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh accepted NUL-embedded SHA256SUMS"
fi
assert_bump_unmodified

for prerelease in "v1.2.3-rc.1" "1.2.3-alpha.1" "1.2.3+build.1" "1.2.3-beta+build1"; do
  if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "$prerelease" --sums "$TMP_DIR/SHA256SUMS.valid" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
    fail "bump-from-sums.sh accepted non-stable version: $prerelease"
  fi
done
assert_bump_unmodified

if [[ "$(id -u)" -ne 0 ]]; then
  chmod 0555 "$BUMP_ROOT/packaging/aur"
  if "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.valid" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
    chmod 0755 "$BUMP_ROOT/packaging/aur"
    fail "bump-from-sums.sh succeeded despite read-only target directory"
  fi
  chmod 0755 "$BUMP_ROOT/packaging/aur"
  assert_bump_unmodified
fi

REAL_MV="$(command -v mv)"
MV_MOCK_DIR="$TMP_DIR/mv-mock"
mkdir -p "$MV_MOCK_DIR"
printf '0\n' > "$MV_MOCK_DIR/count"
cat <<MOCK_MV > "$MV_MOCK_DIR/mv"
#!/usr/bin/env bash
set -euo pipefail
c="\$(cat "$MV_MOCK_DIR/count")"
c=\$((c + 1))
printf '%d\n' "\$c" > "$MV_MOCK_DIR/count"
if [[ "\$c" -eq 2 ]]; then
  echo "simulated EPERM on second rename" >&2
  exit 1
fi
exec "$REAL_MV" "\$@"
MOCK_MV
chmod 0755 "$MV_MOCK_DIR/mv"
chmod 0600 "$BUMP_ROOT/packaging/homebrew/handfest.rb" "$BUMP_ROOT/packaging/aur/PKGBUILD" "$BUMP_ROOT/flake.nix"
"$REPO_ROOT/packaging/bump-from-sums.sh" --version "1.2.4" --sums "$TMP_DIR/SHA256SUMS.v2" --repo-root "$BUMP_ROOT" >/dev/null
for mf in "$BUMP_ROOT/packaging/homebrew/handfest.rb" "$BUMP_ROOT/packaging/aur/PKGBUILD" "$BUMP_ROOT/flake.nix"; do
  [[ "$(file_mode_octal "$mf")" == "0600" ]] || fail "bump-from-sums.sh widened 0600 mode on success for $mf"
done
if PATH="$MV_MOCK_DIR:$PATH" "$REPO_ROOT/packaging/bump-from-sums.sh" --version "9.9.9" --sums "$TMP_DIR/SHA256SUMS.valid" --repo-root "$BUMP_ROOT" >/dev/null 2>&1; then
  fail "bump-from-sums.sh succeeded despite failed second rename"
fi
assert_bump_unmodified
for mf in "$BUMP_ROOT/packaging/homebrew/handfest.rb" "$BUMP_ROOT/packaging/aur/PKGBUILD" "$BUMP_ROOT/flake.nix"; do
  [[ "$(file_mode_octal "$mf")" == "0600" ]] || fail "bump-from-sums.sh widened 0600 mode on rollback for $mf"
done
if find "$BUMP_ROOT" \( -name '*.tmp.*' -o -name '*.bak.*' \) | grep -q .; then
  fail "bump-from-sums.sh left behind temp/backup files after mid-commit rollback"
fi
SYM_BUMP_DIR="$TMP_DIR/bump-symlink-test"
mkdir -p "$SYM_BUMP_DIR/targets" "$SYM_BUMP_DIR/links"
cp "$BUMP_ROOT/packaging/homebrew/handfest.rb" "$SYM_BUMP_DIR/targets/handfest.rb"
cp "$BUMP_ROOT/packaging/aur/PKGBUILD" "$SYM_BUMP_DIR/targets/PKGBUILD"
cp "$BUMP_ROOT/flake.nix" "$SYM_BUMP_DIR/targets/flake.nix"
chmod 0600 "$SYM_BUMP_DIR/targets/handfest.rb" "$SYM_BUMP_DIR/targets/PKGBUILD" "$SYM_BUMP_DIR/targets/flake.nix"
ln -s "$SYM_BUMP_DIR/targets/handfest.rb" "$SYM_BUMP_DIR/links/handfest.rb"
assert_cmd_fails_with "refusing to modify symlinked target manifest" "bump-from-sums.sh symlinked --homebrew" \
  "$REPO_ROOT/packaging/bump-from-sums.sh" \
    --version "9.9.9" \
    --sums "$TMP_DIR/SHA256SUMS.valid" \
    --homebrew "$SYM_BUMP_DIR/links/handfest.rb" \
    --pkgbuild "$SYM_BUMP_DIR/targets/PKGBUILD" \
    --flake "$SYM_BUMP_DIR/targets/flake.nix"
[[ -L "$SYM_BUMP_DIR/links/handfest.rb" ]] || fail "bump-from-sums.sh replaced symlinked manifest with regular file"
[[ "$(file_mode_octal "$SYM_BUMP_DIR/targets/handfest.rb")" == "0600" ]] || fail "bump-from-sums.sh changed mode of symlink target"
cmp -s "$BUMP_ROOT/packaging/homebrew/handfest.rb" "$SYM_BUMP_DIR/targets/handfest.rb" || fail "bump-from-sums.sh mutated symlink target content"
pass "bump-from-sums.sh fails closed (including symlinked manifests) and preserves 0600 manifest modes across commit and rollback"

# 3. packaging/nfpm-version.txt and packaging/nfpm.yaml strict stdlib YAML schema validation
NFPM_VER="$(tr -d '[:space:]' < "$REPO_ROOT/packaging/nfpm-version.txt")"
[[ "$NFPM_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "invalid nfpm-version.txt: $NFPM_VER"

HANDFEST_PKG_VERSION="0.1.0" \
HANDFEST_PKG_ARCH="amd64" \
HANDFEST_PKG_BIN_DIR="/tmp/fake-bins" \
  envsubst '${HANDFEST_PKG_VERSION} ${HANDFEST_PKG_ARCH} ${HANDFEST_PKG_BIN_DIR}' \
  < "$REPO_ROOT/packaging/nfpm.yaml" > "$TMP_DIR/nfpm.rendered.yaml"

if grep -q '\${' "$TMP_DIR/nfpm.rendered.yaml"; then
  fail "unexpanded placeholder remained in rendered nfpm.yaml"
fi

validate_rendered_nfpm_yaml "$TMP_DIR/nfpm.rendered.yaml" "$REPO_ROOT"

python3 -I - "$TMP_DIR/nfpm.rendered.yaml" "$TMP_DIR/nfpm.bad-scalar.yaml" "$TMP_DIR/nfpm.bad-map.yaml" <<'PY_BAD_NFPM'
import sys
src = open(sys.argv[1], encoding="utf-8").read()
open(sys.argv[2], "w", encoding="utf-8").write(
    src.replace('    depends:\n      - "libc6 (>= 2.39)"', '    depends: "libc6 (>= 2.39)"', 1)
)
open(sys.argv[3], "w", encoding="utf-8").write(
    src.replace('    depends:\n      - "libc6 (>= 2.39)"', '    depends:\n      "libc6 (>= 2.39)": 1', 1)
)
PY_BAD_NFPM
if validate_rendered_nfpm_yaml "$TMP_DIR/nfpm.bad-scalar.yaml" "$REPO_ROOT" 2>/dev/null; then
  fail "nfpm validator accepted scalar string for overrides.deb.depends"
fi
if validate_rendered_nfpm_yaml "$TMP_DIR/nfpm.bad-map.yaml" "$REPO_ROOT" 2>/dev/null; then
  fail "nfpm validator accepted mapping for overrides.deb.depends"
fi
python3 -I - "$TMP_DIR/nfpm.rendered.yaml" "$TMP_DIR/nfpm.bad-flow-dep.yaml" "$TMP_DIR/nfpm.bad-flow-any.yaml" <<'PY_BAD_FLOW'
import sys
src = open(sys.argv[1], encoding="utf-8").read()
open(sys.argv[2], "w", encoding="utf-8").write(
    src.replace('    depends:\n      - "libc6 (>= 2.39)"', '    depends: ["libc6 (>= 2.39)"', 1)
)
open(sys.argv[3], "w", encoding="utf-8").write(
    src.replace('section: "utils"', 'section: ["utils"', 1)
)
PY_BAD_FLOW
if validate_rendered_nfpm_yaml "$TMP_DIR/nfpm.bad-flow-dep.yaml" "$REPO_ROOT" 2>/dev/null; then
  fail "mini_yaml/nfpm validator accepted unterminated flow sequence on depends"
fi
if validate_rendered_nfpm_yaml "$TMP_DIR/nfpm.bad-flow-any.yaml" "$REPO_ROOT" 2>/dev/null; then
  fail "mini_yaml/nfpm validator accepted unterminated flow sequence on section"
fi
printf '%s\n orphan_misindented: true\n' "$(cat "$TMP_DIR/nfpm.rendered.yaml")" > "$TMP_DIR/nfpm.bad-trailing.yaml"
if validate_rendered_nfpm_yaml "$TMP_DIR/nfpm.bad-trailing.yaml" "$REPO_ROOT" 2>/dev/null; then
  fail "mini_yaml accepted unconsumed trailing mis-indented YAML line"
fi
pass "nfpm.yaml renders cleanly to valid YAML (stdlib parser) with exact 5 binaries (0755), 3 docs (0644), and list-typed glibc >= 2.39 deps"
# 4. Verify Homebrew formula, PKGBUILD, flake.nix, README.md (including behavioral tarball & APT recipe tests),
#    Pages HTML, and release.yml invariants
for bin in "${BINARIES[@]}"; do
  grep -qF "bin.install \"${bin}\"" "$REPO_ROOT/packaging/homebrew/handfest.rb" || fail "handfest.rb missing bin.install for ${bin}"
  grep -qF "/usr/bin/${bin}" "$REPO_ROOT/packaging/aur/PKGBUILD" || fail "PKGBUILD missing /usr/bin/${bin}"
  grep -qF "${bin}" "$REPO_ROOT/flake.nix" || fail "flake.nix missing ${bin}"
done
grep -qF 'handfest --version' "$REPO_ROOT/packaging/homebrew/handfest.rb" || fail "handfest.rb missing test do handfest --version"
grep -qF "options=('!strip' '!debug')" "$REPO_ROOT/packaging/aur/PKGBUILD" || fail "PKGBUILD missing options=('!strip' '!debug')"
grep -qF 'autoPatchelfHook' "$REPO_ROOT/flake.nix" || fail "flake.nix missing autoPatchelfHook"

grep -qF 'sudo install -m 0644 "$tmp" /usr/share/keyrings/handfest-archive-keyring.asc' "$REPO_ROOT/packaging/README.md" || fail "README.md missing staged 0644 install for APT keyring"
grep -qF 'packaging/install-release.sh' "$REPO_ROOT/packaging/README.md" || fail "README.md missing packaging/install-release.sh reference"
grep -qF 'sha256sum -c -' "$REPO_ROOT/packaging/README.md" || fail "README.md missing Linux sha256sum -c -"
grep -qF 'shasum -a 256 -c -' "$REPO_ROOT/packaging/README.md" || fail "README.md missing macOS shasum -a 256 -c -"
grep -qF 'mkdir -p ~/.local/bin' "$REPO_ROOT/packaging/README.md" || fail "README.md missing mkdir -p ~/.local/bin before tar extraction"
grep -qF '2.39' "$REPO_ROOT/packaging/README.md" || fail "README.md missing glibc 2.39 baseline documentation"

RECIPE_DIR="$TMP_DIR/recipes"
mkdir -p "$RECIPE_DIR"
python3 -I - "$REPO_ROOT/packaging/README.md" "$REPO_ROOT/packaging/pages/index.html" "$RECIPE_DIR" <<'PY_RECIPES'
import html, os, re, sys

readme_text = open(sys.argv[1], encoding="utf-8").read()
html_text = open(sys.argv[2], encoding="utf-8").read()
out_dir = sys.argv[3]

def extract_section_bash(text: str, heading_prefix: str) -> str:
    m = re.search(rf"^{re.escape(heading_prefix)}.*?\n```bash\n(.*?)\n```", text, flags=re.MULTILINE | re.DOTALL)
    if not m:
        sys.stderr.write(f"FAIL: could not extract bash recipe under {heading_prefix!r}\n")
        sys.exit(1)
    return m.group(1)

linux_tar = extract_section_bash(readme_text, "#### Linux")
macos_tar = extract_section_bash(readme_text, "#### macOS")
readme_apt = extract_section_bash(readme_text, "### Linux — Debian / Ubuntu (APT")
readme_dnf = extract_section_bash(readme_text, "### Linux — Fedora / RHEL / openSUSE (DNF")

m_html_apt = re.search(r"<h2>Debian / Ubuntu \(APT\)</h2>\s*<pre><code>(.*?)</code></pre>", html_text, flags=re.DOTALL)
if not m_html_apt:
    sys.stderr.write("FAIL: could not extract APT recipe from packaging/pages/index.html\n")
    sys.exit(1)
pages_apt = html.unescape(m_html_apt.group(1))

m_html_dnf = re.search(r"<h2>Fedora / RHEL / openSUSE \(DNF\)</h2>\s*<pre><code>(.*?)</code></pre>", html_text, flags=re.DOTALL)
if not m_html_dnf:
    sys.stderr.write("FAIL: could not extract DNF recipe from packaging/pages/index.html\n")
    sys.exit(1)
pages_dnf = html.unescape(m_html_dnf.group(1))

for label, apt_recipe in (("packaging/README.md", readme_apt), ("packaging/pages/index.html", pages_apt)):
    if re.search(r"curl\b[^&]*\|\s*sudo\s+tee\b", apt_recipe):
        sys.stderr.write(f"FAIL: {label} APT recipe pipes curl into tee (masks curl failure)\n")
        sys.exit(1)

open(os.path.join(out_dir, "linux-tar.sh"), "w", encoding="utf-8").write(linux_tar + "\n")
open(os.path.join(out_dir, "macos-tar.sh"), "w", encoding="utf-8").write(macos_tar + "\n")
open(os.path.join(out_dir, "readme-apt.sh"), "w", encoding="utf-8").write(readme_apt + "\n")
open(os.path.join(out_dir, "pages-apt.sh"), "w", encoding="utf-8").write(pages_apt + "\n")
open(os.path.join(out_dir, "readme-dnf.sh"), "w", encoding="utf-8").write(readme_dnf + "\n")
open(os.path.join(out_dir, "pages-dnf.sh"), "w", encoding="utf-8").write(pages_dnf + "\n")
PY_RECIPES

# Behaviorally test BOTH Linux and macOS tarball recipes under plain bash (no set -e, no pipefail)
TAR_FIXTURE="$TMP_DIR/tar-fixture"
mkdir -p "$TAR_FIXTURE/stage" "$TAR_FIXTURE/assets" "$TAR_FIXTURE/stubs"
for b in "${BINARIES[@]}"; do
  printf '#!/bin/sh\necho %s\n' "$b" > "$TAR_FIXTURE/stage/$b"
  chmod 0755 "$TAR_FIXTURE/stage/$b"
done
tar -C "$TAR_FIXTURE/stage" -czf "$TAR_FIXTURE/assets/handfest-linux-x86_64.tar.gz" "${BINARIES[@]}"
tar -C "$TAR_FIXTURE/stage" -czf "$TAR_FIXTURE/assets/handfest-macos-arm64.tar.gz" "${BINARIES[@]}"
(
  cd "$TAR_FIXTURE/assets"
  sha256sum handfest-linux-x86_64.tar.gz handfest-macos-arm64.tar.gz > SHA256SUMS
)
REAL_TAR="$(command -v tar)"
REAL_SHA256SUM="$(command -v sha256sum)"

cat <<STUB_CURL > "$TAR_FIXTURE/stubs/curl"
#!/usr/bin/env bash
set -euo pipefail
url="\${@: -1}"
fname="\${url##*/}"
if [[ "\${STUB_CURL_FAIL:-0}" == "1" ]]; then
  exit 22
fi
if [[ "\${STUB_BAD_SUM:-0}" == "1" && "\$fname" == *.tar.gz ]]; then
  printf 'tampered-tarball\n' > "\$fname"
else
  cp "$TAR_FIXTURE/assets/\$fname" "\$fname"
fi
STUB_CURL
chmod 0755 "$TAR_FIXTURE/stubs/curl"

cat <<STUB_SHASUM > "$TAR_FIXTURE/stubs/shasum"
#!/usr/bin/env bash
set -euo pipefail
if [[ "\${1:-}" == "-a" && "\${2:-}" == "256" ]]; then
  shift 2
  exec "$REAL_SHA256SUM" "\$@"
fi
exit 2
STUB_SHASUM
chmod 0755 "$TAR_FIXTURE/stubs/shasum"

cat <<'STUB_GH' > "$TAR_FIXTURE/stubs/gh"
#!/usr/bin/env bash
set -euo pipefail
touch "$STUB_GH_MARKER"
if [[ "${STUB_GH_FAIL:-0}" == "1" ]]; then
  exit 1
fi
exit 0
STUB_GH
chmod 0755 "$TAR_FIXTURE/stubs/gh"

cat <<STUB_TAR > "$TAR_FIXTURE/stubs/tar"
#!/usr/bin/env bash
set -euo pipefail
touch "\$STUB_TAR_MARKER"
exec "$REAL_TAR" "\$@"
STUB_TAR
chmod 0755 "$TAR_FIXTURE/stubs/tar"

for target_recipe in "linux-tar.sh" "macos-tar.sh"; do
  run_dir="$TMP_DIR/run-${target_recipe}-ok"
  mkdir -p "$run_dir/work" "$run_dir/home"
  (
    cd "$run_dir/work"
    HOME="$run_dir/home" PATH="$TAR_FIXTURE/stubs:$PATH" \
      STUB_GH_MARKER="$run_dir/gh.ran" STUB_TAR_MARKER="$run_dir/tar.ran" \
      bash "$RECIPE_DIR/$target_recipe" >/dev/null 2>&1
  ) || fail "$target_recipe failed on valid checksum and provenance"
  [[ -f "$run_dir/tar.ran" ]] || fail "$target_recipe did not extract on valid verification"
  for b in "${BINARIES[@]}"; do
    [[ -x "$run_dir/home/.local/bin/$b" ]] || fail "$target_recipe did not install $b"
  done

  run_dir="$TMP_DIR/run-${target_recipe}-badsum"
  mkdir -p "$run_dir/work" "$run_dir/home"
  if (
    cd "$run_dir/work"
    HOME="$run_dir/home" PATH="$TAR_FIXTURE/stubs:$PATH" \
      STUB_BAD_SUM=1 STUB_GH_MARKER="$run_dir/gh.ran" STUB_TAR_MARKER="$run_dir/tar.ran" \
      bash "$RECIPE_DIR/$target_recipe" >/dev/null 2>&1
  ); then
    fail "$target_recipe succeeded despite failed checksum"
  fi
  [[ ! -e "$run_dir/gh.ran" ]] || fail "$target_recipe ran gh attestation verify after checksum failure"
  [[ ! -e "$run_dir/tar.ran" ]] || fail "$target_recipe extracted tarball after checksum failure"

  run_dir="$TMP_DIR/run-${target_recipe}-badprov"
  mkdir -p "$run_dir/work" "$run_dir/home"
  if (
    cd "$run_dir/work"
    HOME="$run_dir/home" PATH="$TAR_FIXTURE/stubs:$PATH" \
      STUB_GH_FAIL=1 STUB_GH_MARKER="$run_dir/gh.ran" STUB_TAR_MARKER="$run_dir/tar.ran" \
      bash "$RECIPE_DIR/$target_recipe" >/dev/null 2>&1
  ); then
    fail "$target_recipe succeeded despite failed provenance verification"
  fi
  [[ -f "$run_dir/gh.ran" ]] || fail "$target_recipe did not run gh attestation verify"
  [[ ! -e "$run_dir/tar.ran" ]] || fail "$target_recipe extracted tarball after provenance failure"
done

# Behaviorally test BOTH APT recipes when keyring download fails:
# must exit non-zero, preserve existing keyring, and never run apt-get.
APT_RECIPE_STUBS="$TMP_DIR/apt-recipe-stubs"
mkdir -p "$APT_RECIPE_STUBS"
cat <<'STUB_SUDO' > "$APT_RECIPE_STUBS/sudo"
#!/usr/bin/env bash
set -euo pipefail
args=()
for a in "$@"; do
  case "$a" in
    /usr/share/keyrings|/usr/share/keyrings/*|/etc/apt/sources.list.d/*|/etc/yum.repos.d|/etc/yum.repos.d/*)
      args+=("${APT_SANDBOX_ROOT}${a}")
      ;;
    *)
      args+=("$a")
      ;;
  esac
done
exec "${args[@]}"
STUB_SUDO
cat <<'STUB_APT_CURL' > "$APT_RECIPE_STUBS/curl"
#!/usr/bin/env bash
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then out="$2"; shift 2; else shift; fi
done
if [[ -n "$out" ]]; then
  if [[ "${STUB_APT_CURL_OK:-0}" == "1" ]]; then
    printf 'fresh-valid-keyring\n' > "$out"
  else
    printf 'partial-corrupt-keyring\n' > "$out"
  fi
fi
[[ "${STUB_APT_CURL_OK:-0}" == "1" ]] && exit 0
exit 22
STUB_APT_CURL
cat <<'STUB_APT_GET' > "$APT_RECIPE_STUBS/apt-get"
#!/usr/bin/env bash
touch "$APT_GET_MARKER"
exit 0
STUB_APT_GET
chmod 0755 "$APT_RECIPE_STUBS/sudo" "$APT_RECIPE_STUBS/curl" "$APT_RECIPE_STUBS/apt-get"

for apt_recipe in "readme-apt.sh" "pages-apt.sh"; do
  sb="$TMP_DIR/apt-sb-${apt_recipe}"
  mkdir -p "$sb/usr/share/keyrings" "$sb/etc/apt/sources.list.d" "$sb/tmp"
  printf 'existing-valid-keyring\n' > "$sb/usr/share/keyrings/handfest-archive-keyring.asc"
  if TMPDIR="$sb/tmp" PATH="$APT_RECIPE_STUBS:$PATH" APT_SANDBOX_ROOT="$sb" APT_GET_MARKER="$sb/apt-get.ran" \
    bash "$RECIPE_DIR/$apt_recipe" >/dev/null 2>&1; then
    fail "$apt_recipe succeeded despite failed keyring download"
  fi
  [[ ! -e "$sb/apt-get.ran" ]] || fail "$apt_recipe ran apt-get after failed keyring download"
  [[ "$(cat "$sb/usr/share/keyrings/handfest-archive-keyring.asc")" == "existing-valid-keyring" ]] \
    || fail "$apt_recipe overwrote/corrupted existing keyring on partial failed curl"
  TMPDIR="$sb/tmp" STUB_APT_CURL_OK=1 PATH="$APT_RECIPE_STUBS:$PATH" APT_SANDBOX_ROOT="$sb" APT_GET_MARKER="$sb/apt-get.ran" \
    bash "$RECIPE_DIR/$apt_recipe" >/dev/null 2>&1 || fail "$apt_recipe failed on valid staged keyring download"
  [[ -f "$sb/apt-get.ran" ]] || fail "$apt_recipe did not run apt-get on success"
  [[ "$(cat "$sb/usr/share/keyrings/handfest-archive-keyring.asc")" == "fresh-valid-keyring" ]] \
    || fail "$apt_recipe did not install staged keyring"
  [[ "$(file_mode_octal "$sb/usr/share/keyrings/handfest-archive-keyring.asc")" == "0644" ]] \
    || fail "$apt_recipe did not install keyring with 0644 mode"
done

cat <<'STUB_DNF' > "$APT_RECIPE_STUBS/dnf"
#!/usr/bin/env bash
touch "$DNF_MARKER"
exit 0
STUB_DNF
chmod 0755 "$APT_RECIPE_STUBS/dnf"

for dnf_recipe in "readme-dnf.sh" "pages-dnf.sh"; do
  sb="$TMP_DIR/dnf-sb-${dnf_recipe}"
  mkdir -p "$sb/etc/yum.repos.d" "$sb/tmp"
  printf 'existing-valid-repo\n' > "$sb/etc/yum.repos.d/handfest.repo"
  if TMPDIR="$sb/tmp" PATH="$APT_RECIPE_STUBS:$PATH" APT_SANDBOX_ROOT="$sb" DNF_MARKER="$sb/dnf.ran" \
    bash "$RECIPE_DIR/$dnf_recipe" >/dev/null 2>&1; then
    fail "$dnf_recipe succeeded despite failed handfest.repo download"
  fi
  [[ ! -e "$sb/dnf.ran" ]] || fail "$dnf_recipe ran dnf after failed handfest.repo download"
  [[ "$(cat "$sb/etc/yum.repos.d/handfest.repo")" == "existing-valid-repo" ]] \
    || fail "$dnf_recipe truncated/corrupted existing handfest.repo on partial failed curl"
  TMPDIR="$sb/tmp" STUB_APT_CURL_OK=1 PATH="$APT_RECIPE_STUBS:$PATH" APT_SANDBOX_ROOT="$sb" DNF_MARKER="$sb/dnf.ran" \
    bash "$RECIPE_DIR/$dnf_recipe" >/dev/null 2>&1 || fail "$dnf_recipe failed on valid staged repo download"
  [[ -f "$sb/dnf.ran" ]] || fail "$dnf_recipe did not run dnf on success"
  [[ "$(cat "$sb/etc/yum.repos.d/handfest.repo")" == "fresh-valid-keyring" ]] \
    || fail "$dnf_recipe did not install staged handfest.repo"
  [[ "$(file_mode_octal "$sb/etc/yum.repos.d/handfest.repo")" == "0644" ]] \
    || fail "$dnf_recipe did not install handfest.repo with 0644 mode"
done

grep -qF 'href="handfest-archive-keyring.asc"' "$REPO_ROOT/packaging/pages/index.html" || fail "pages/index.html missing keyring link"
grep -qF 'href="handfest-archive-keyring.fingerprint.txt"' "$REPO_ROOT/packaging/pages/index.html" || fail "pages/index.html missing fingerprint file link"
grep -qF 'href="apt/dists/stable/Release"' "$REPO_ROOT/packaging/pages/index.html" || fail "pages/index.html missing direct APT Release link"
grep -qF 'href="rpm/handfest.repo"' "$REPO_ROOT/packaging/pages/index.html" || fail "pages/index.html missing direct DNF repo link"
grep -qF 'sudo install -m 0644 "$tmp" /usr/share/keyrings/handfest-archive-keyring.asc' "$REPO_ROOT/packaging/pages/index.html" || fail "pages/index.html missing staged 0644 install for APT keyring"
grep -qF 'gpg --show-keys --with-fingerprint /usr/share/keyrings/handfest-archive-keyring.asc' "$REPO_ROOT/packaging/pages/index.html" || fail "pages/index.html missing gpg --show-keys --with-fingerprint command"
if grep -Eq 'href="(apt|rpm)/"' "$REPO_ROOT/packaging/pages/index.html"; then
  fail "pages/index.html must not link to directory URLs without index.html"
fi

python3 -I - "$TMP_DIR" "$REPO_ROOT/.github/workflows/release.yml" <<'PY_RELEASE'
import re, sys
sys.path.insert(0, sys.argv[1])
import mini_yaml

with open(sys.argv[2], "r", encoding="utf-8") as fh:
    content = fh.read()
wf = mini_yaml.load(content)
if not isinstance(wf, dict) or not isinstance(wf.get("jobs"), dict):
    sys.stderr.write("FAIL: release.yml must parse as valid YAML workflow with jobs mapping\n")
    sys.exit(1)

uses_lines = re.findall(r"^\s*-?\s*uses:\s*(\S+)", content, flags=re.MULTILINE)
if not uses_lines:
    sys.stderr.write("FAIL: no uses: entries found in release.yml\n")
    sys.exit(1)
for u in uses_lines:
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", u):
        sys.stderr.write(f"FAIL: GitHub Action not pinned by 40-hex SHA: {u}\n")
        sys.exit(1)
if "actions/cache" in content or "rust-cache" in content:
    sys.stderr.write("FAIL: release.yml must not restore build caches\n")
    sys.exit(1)
if "persist-credentials: false" not in content:
    sys.stderr.write("FAIL: release.yml missing persist-credentials: false\n")
    sys.exit(1)
if re.search(r"--passphrase\s", content):
    sys.stderr.write("FAIL: release.yml must never pass --passphrase on argv\n")
    sys.exit(1)

jobs = wf["jobs"]
verify_job = jobs["verify"]
if not isinstance(verify_job.get("outputs"), dict) or "is_stable" not in verify_job["outputs"]:
    sys.stderr.write("FAIL: verify job must export outputs.is_stable\n")
    sys.exit(1)
verify_steps = "\n".join(str(s.get("run", "")) for s in verify_job["steps"])
if "no +build metadata" not in verify_steps or "^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$" not in verify_steps:
    sys.stderr.write("FAIL: verify job must reject +build metadata tags\n")
    sys.exit(1)

publish_steps = "\n".join(str(s.get("run", "")) for s in jobs["publish"]["steps"])
if '--repo "${GITHUB_REPOSITORY}"' not in publish_steps:
    sys.stderr.write('FAIL: publish job missing explicit --repo "${GITHUB_REPOSITORY}"\n')
    sys.exit(1)
if "--prerelease" not in publish_steps or "GITHUB_REF_NAME" not in publish_steps:
    sys.stderr.write("FAIL: publish job missing pre-release detection (--prerelease)\n")
    sys.exit(1)

expected_stable_if = (
    "${{ success() && needs.verify.outputs.is_stable == 'true' "
    "&& !contains(github.ref_name, '-') && !contains(github.ref_name, '+') }}"
)
for job_name in ("pages", "tap"):
    needs = jobs[job_name].get("needs")
    if needs != ["verify", "publish"]:
        sys.stderr.write(f"FAIL: {job_name} job must declare needs: [verify, publish], got {needs!r}\n")
        sys.exit(1)
    cond = jobs[job_name].get("if")
    if cond != expected_stable_if:
        sys.stderr.write(
            f"FAIL: {job_name} job if: expression mismatch:\n  got:      {cond!r}\n  expected: {expected_stable_if!r}\n"
        )
        sys.exit(1)

pages_steps = "\n".join(str(s.get("run", "")) for s in jobs["pages"]["steps"])
if "site/handfest-archive-keyring.fingerprint.txt" not in pages_steps:
    sys.stderr.write("FAIL: pages job must write site/handfest-archive-keyring.fingerprint.txt\n")
    sys.exit(1)
PY_RELEASE
pass "Homebrew, PKGBUILD, flake.nix, tarball & APT behavioral recipes, Pages HTML, and release.yml invariants verified"
# 5. Verify open-channel-pr.sh safety invariants + local bare git origin initial/retry/closed/numeric-branch/ignored/symlink tests
DUMMY_TOKEN="synthetic-test-token" "$REPO_ROOT/packaging/open-channel-pr.sh" \
  --repo "feedback-loop-ai/homebrew-tap" \
  --branch "bump-handfest-0.1.0" \
  --source "$REPO_ROOT/packaging/homebrew/handfest.rb" \
  --dest "Formula/handfest.rb" \
  --title "handfest 0.1.0" \
  --token-env "DUMMY_TOKEN" \
  --dry-run >/dev/null

if "$REPO_ROOT/packaging/open-channel-pr.sh" \
  --repo "feedback-loop-ai/homebrew-tap" \
  --branch "bump-handfest-0.1.0" \
  --source "$REPO_ROOT/packaging/homebrew/handfest.rb" \
  --dest "Formula/handfest.rb" \
  --title "handfest 0.1.0" \
  --token-env "UNSET_HANDFEST_TEST_TOKEN" \
  --dry-run >/dev/null 2>&1; then
  fail "open-channel-pr.sh did not fail closed when --token-env is unset"
fi
if "$REPO_ROOT/packaging/open-channel-pr.sh" --token "secret-on-argv" >/dev/null 2>&1; then
  fail "open-channel-pr.sh did not reject raw --token flag"
fi

for bad_dest in \
  ".git" \
  ".git/hooks/pre-commit" \
  "./.git/config" \
  "sub/.git/hooks/post-checkout" \
  "sub/.GIT/config" \
  "../escape.rb" \
  "Formula/../escape.rb" \
  "/etc/passwd" \
  "Formula/" \
  "Formula//handfest.rb"; do
  if DUMMY_TOKEN="tok" "$REPO_ROOT/packaging/open-channel-pr.sh" \
    --repo "feedback-loop-ai/homebrew-tap" \
    --branch "bump-handfest-0.1.0" \
    --source "$REPO_ROOT/packaging/homebrew/handfest.rb" \
    --dest "$bad_dest" \
    --title "handfest 0.1.0" \
    --token-env "DUMMY_TOKEN" \
    --dry-run >/dev/null 2>&1; then
    fail "open-channel-pr.sh accepted forbidden --dest: $bad_dest"
  fi
done

for bad_ref in "-leading-dash" "bad..range" "has space" "HEAD" "@" "@{-1}" "refs/heads/bump" "refs/tags/v1" "trailing/"; do
  if DUMMY_TOKEN="tok" "$REPO_ROOT/packaging/open-channel-pr.sh" \
    --repo "feedback-loop-ai/homebrew-tap" \
    --branch "$bad_ref" \
    --source "$REPO_ROOT/packaging/homebrew/handfest.rb" \
    --dest "Formula/handfest.rb" \
    --title "handfest 0.1.0" \
    --token-env "DUMMY_TOKEN" \
    --dry-run >/dev/null 2>&1; then
    fail "open-channel-pr.sh accepted invalid --branch: $bad_ref"
  fi
  if DUMMY_TOKEN="tok" "$REPO_ROOT/packaging/open-channel-pr.sh" \
    --repo "feedback-loop-ai/homebrew-tap" \
    --base "$bad_ref" \
    --branch "bump-handfest-0.1.0" \
    --source "$REPO_ROOT/packaging/homebrew/handfest.rb" \
    --dest "Formula/handfest.rb" \
    --title "handfest 0.1.0" \
    --token-env "DUMMY_TOKEN" \
    --dry-run >/dev/null 2>&1; then
    fail "open-channel-pr.sh accepted invalid --base: $bad_ref"
  fi
done

if DUMMY_TOKEN="tok" "$REPO_ROOT/packaging/open-channel-pr.sh" \
  --repo "feedback-loop-ai/homebrew-tap" \
  --base "main" \
  --branch "main" \
  --source "$REPO_ROOT/packaging/homebrew/handfest.rb" \
  --dest "Formula/handfest.rb" \
  --title "handfest 0.1.0" \
  --token-env "DUMMY_TOKEN" \
  --dry-run >/dev/null 2>&1; then
  fail "open-channel-pr.sh accepted identical --base and --branch"
fi

for bad_repo in "." ".." ".git" "owner/." "owner/.." "owner/.git" "owner/repo.git" "owner/repo.GIT" "-owner/repo" "owner/-repo" "owner/repo/extra" "no-slash"; do
  assert_cmd_fails_with "invalid --repo" "open-channel-pr.sh bad --repo ($bad_repo)" \
    env DUMMY_TOKEN="tok" "$REPO_ROOT/packaging/open-channel-pr.sh" \
      --repo "$bad_repo" --branch "bump-handfest-0.1.0" \
      --source "$REPO_ROOT/packaging/homebrew/handfest.rb" --dest "Formula/handfest.rb" \
      --title "handfest 0.1.0" --token-env "DUMMY_TOKEN" --dry-run
done

for bad_title in "" "   " $'\t  ' $'line1\nline2'; do
  assert_cmd_fails_with "--title must be a non-empty" "open-channel-pr.sh bad --title" \
    env DUMMY_TOKEN="tok" "$REPO_ROOT/packaging/open-channel-pr.sh" \
      --repo "feedback-loop-ai/homebrew-tap" --branch "bump-handfest-0.1.0" \
      --source "$REPO_ROOT/packaging/homebrew/handfest.rb" --dest "Formula/handfest.rb" \
      --title "$bad_title" --token-env "DUMMY_TOKEN" --dry-run
done

PR_TEST_DIR="$TMP_DIR/pr-test"
BARE_ORIGIN="$PR_TEST_DIR/homebrew-tap.git"
SEED_CLONE="$PR_TEST_DIR/seed"
MOCK_GH_BIN="$PR_TEST_DIR/mock-bin"
GH_LOG="$PR_TEST_DIR/gh-calls.log"
GH_DB="$PR_TEST_DIR/prs.json"
mkdir -p "$MOCK_GH_BIN"
printf '[]\n' > "$GH_DB"

git init --bare -b main "$BARE_ORIGIN" >/dev/null 2>&1
git clone "$BARE_ORIGIN" "$SEED_CLONE" >/dev/null 2>&1
(
  cd "$SEED_CLONE"
  git config user.name "seed"
  git config user.email "seed@example.invalid"
  mkdir -p Formula
  printf '# initial formula v0\n' > Formula/handfest.rb
  printf '# tracked literal collision candidate\n' > Formula/handfest1.rb
  printf 'Formula/ignored.rb\n' > .gitignore
  ln -s ../.git/config Formula/evil-link.rb
  git add .gitignore Formula/handfest.rb Formula/handfest1.rb Formula/evil-link.rb
  git commit -m "init" >/dev/null 2>&1
  git push -u origin main >/dev/null 2>&1
)

cat <<MOCK_GH > "$MOCK_GH_BIN/gh"
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "$GH_LOG"
python3 -I - "$GH_DB" "\$@" <<'PY_GH'
import json, sys

db_path = sys.argv[1]
args = sys.argv[2:]
prs = json.load(open(db_path, encoding="utf-8"))

if len(args) >= 2 and args[0] == "pr" and args[1] == "list":
    state = base = head = None
    limit = 30
    i = 2
    while i < len(args):
        if args[i] == "--state":
            state = args[i + 1].upper(); i += 2
        elif args[i] == "--base":
            base = args[i + 1]; i += 2
        elif args[i] == "--head":
            head = args[i + 1]; i += 2
        elif args[i] == "--limit":
            limit = int(args[i + 1]); i += 2
        elif args[i] == "--repo":
            i += 2
        elif args[i] == "--json":
            fields = set(args[i + 1].split(","))
            for req in ("number", "headRefName", "baseRefName", "state", "isCrossRepository", "headRepositoryOwner"):
                if req not in fields:
                    sys.stderr.write(f"gh pr list --json missing required field {req}: {fields}\n")
                    sys.exit(2)
            i += 2
        else:
            sys.stderr.write(f"unexpected gh pr list arg: {args[i]}\n")
            sys.exit(2)
    matched = [
        p for p in prs
        if (state in (None, "ALL") or p["state"] == state)
        and (base is None or p["baseRefName"] == base)
        and (head is None or p["headRefName"] == head)
    ]
    print(json.dumps(matched[:limit]))
elif len(args) >= 2 and args[0] == "pr" and args[1] == "create":
    base = head = title = body = ""
    i = 2
    while i < len(args):
        if args[i] == "--base":
            base = args[i + 1]; i += 2
        elif args[i] == "--head":
            head = args[i + 1]; i += 2
        elif args[i] == "--title":
            title = args[i + 1]; i += 2
        elif args[i] == "--body":
            body = args[i + 1]; i += 2
        elif args[i] == "--repo":
            i += 2
        else:
            sys.stderr.write(f"unexpected gh pr create arg: {args[i]}\n")
            sys.exit(2)
    num = len(prs) + 1
    repo_owner = next((args[j + 1].split("/")[0] for j in range(2, len(args) - 1) if args[j] == "--repo"), "feedback-loop-ai")
    prs.append({"number": num, "baseRefName": base, "headRefName": head, "state": "OPEN", "isCrossRepository": False, "headRepositoryOwner": {"login": repo_owner}, "title": title, "body": body})
    json.dump(prs, open(db_path, "w", encoding="utf-8"))
elif len(args) >= 3 and args[0] == "pr" and args[1] == "edit":
    if not args[2].isdigit():
        sys.stderr.write(f"gh pr edit must target exact PR number, got: {args[2]}\n")
        sys.exit(2)
    num = int(args[2])
    target = next((p for p in prs if p["number"] == num), None)
    if target is None or target["state"] != "OPEN":
        sys.stderr.write(f"cannot edit missing or non-open PR #{num}\n")
        sys.exit(1)
    i = 3
    while i < len(args):
        if args[i] == "--title":
            target["title"] = args[i + 1]; i += 2
        elif args[i] == "--body":
            target["body"] = args[i + 1]; i += 2
        elif args[i] == "--repo":
            i += 2
        else:
            sys.stderr.write(f"unexpected gh pr edit arg: {args[i]}\n")
            sys.exit(2)
    json.dump(prs, open(db_path, "w", encoding="utf-8"))
else:
    sys.stderr.write(f"unexpected mock gh invocation: {args}\n")
    sys.exit(1)
PY_GH
MOCK_GH
chmod 0755 "$MOCK_GH_BIN/gh"

printf '# formula v1.0.0\n' > "$PR_TEST_DIR/formula-v1.rb"
printf '# formula v1.0.0 retry\n' > "$PR_TEST_DIR/formula-v2.rb"
printf '# formula v1.0.0 reopen\n' > "$PR_TEST_DIR/formula-v3.rb"
printf '# formula numeric branch\n' > "$PR_TEST_DIR/formula-num.rb"

run_open_pr() {
  PATH="$MOCK_GH_BIN:$PATH" \
  GIT_CONFIG_COUNT=1 \
  GIT_CONFIG_KEY_0="url.file://${BARE_ORIGIN}.insteadOf" \
  GIT_CONFIG_VALUE_0="https://github.com/feedback-loop-ai/homebrew-tap.git" \
  DUMMY_TOKEN="synthetic-test-token" \
    "$REPO_ROOT/packaging/open-channel-pr.sh" "$@"
}

run_open_pr \
  --repo "feedback-loop-ai/homebrew-tap" \
  --base "main" \
  --branch "bump-handfest-1.0.0" \
  --source "$PR_TEST_DIR/formula-v1.rb" \
  --dest "Formula/handfest.rb" \
  --title "handfest 1.0.0" \
  --token-env "DUMMY_TOKEN" >/dev/null 2>&1

V1_CONTENT="$(git --git-dir="$BARE_ORIGIN" show refs/heads/bump-handfest-1.0.0:Formula/handfest.rb)"
[[ "$V1_CONTENT" == "# formula v1.0.0" ]] || fail "first open-channel-pr.sh push did not land expected v1 content"
grep -q '^pr create ' "$GH_LOG" || fail "first open-channel-pr.sh push did not invoke gh pr create"

run_open_pr \
  --repo "feedback-loop-ai/homebrew-tap" \
  --base "main" \
  --branch "bump-handfest-1.0.0" \
  --source "$PR_TEST_DIR/formula-v2.rb" \
  --dest "Formula/handfest.rb" \
  --title "handfest 1.0.0 (retry)" \
  --token-env "DUMMY_TOKEN" >/dev/null 2>&1

V2_CONTENT="$(git --git-dir="$BARE_ORIGIN" show refs/heads/bump-handfest-1.0.0:Formula/handfest.rb)"
[[ "$V2_CONTENT" == "# formula v1.0.0 retry" ]] || fail "retry open-channel-pr.sh push did not update remote branch to v2 content"
grep -q '^pr edit 1 ' "$GH_LOG" || fail "retry open-channel-pr.sh push did not invoke gh pr edit 1"

python3 -I - "$GH_DB" <<'PY_CLOSE'
import json, sys
prs = json.load(open(sys.argv[1], encoding="utf-8"))
prs[0]["state"] = "MERGED"
json.dump(prs, open(sys.argv[1], "w", encoding="utf-8"))
PY_CLOSE
run_open_pr \
  --repo "feedback-loop-ai/homebrew-tap" \
  --base "main" \
  --branch "bump-handfest-1.0.0" \
  --source "$PR_TEST_DIR/formula-v3.rb" \
  --dest "Formula/handfest.rb" \
  --title "handfest 1.0.0 (reopen)" \
  --token-env "DUMMY_TOKEN" >/dev/null 2>&1

run_open_pr \
  --repo "feedback-loop-ai/homebrew-tap" \
  --base "main" \
  --branch "2" \
  --source "$PR_TEST_DIR/formula-num.rb" \
  --dest "Formula/handfest.rb" \
  --title "handfest numeric branch" \
  --token-env "DUMMY_TOKEN" >/dev/null 2>&1

python3 -I - "$GH_DB" <<'PY_VERIFY_PRS'
import json, sys
prs = json.load(open(sys.argv[1], encoding="utf-8"))
if len(prs) != 3:
    sys.stderr.write(f"FAIL: expected 3 PRs (merged #1, open #2, open #3 for head '2'), got {prs}\n")
    sys.exit(1)
if prs[1]["state"] != "OPEN" or prs[1]["headRefName"] != "bump-handfest-1.0.0" or prs[1]["title"] != "handfest 1.0.0 (reopen)":
    sys.stderr.write(f"FAIL: PR #2 corrupted or wrong state: {prs[1]}\n")
    sys.exit(1)
if prs[2]["state"] != "OPEN" or prs[2]["headRefName"] != "2":
    sys.stderr.write(f"FAIL: numeric head branch '2' did not create PR #3: {prs[2]}\n")
    sys.exit(1)
PY_VERIFY_PRS

if run_open_pr \
  --repo "feedback-loop-ai/homebrew-tap" \
  --base "main" \
  --branch "bump-handfest-symlink" \
  --source "$PR_TEST_DIR/formula-v2.rb" \
  --dest "Formula/evil-link.rb" \
  --title "handfest symlink test" \
  --token-env "DUMMY_TOKEN" >/dev/null 2>&1; then
  fail "open-channel-pr.sh followed/overwrote symlink at destination"
fi

for pathspec_env in GIT_LITERAL_PATHSPECS GIT_GLOB_PATHSPECS GIT_NOGLOB_PATHSPECS GIT_ICASE_PATHSPECS; do
  (
    export "${pathspec_env}=1"
    assert_cmd_fails_with "destination path is ignored by repository gitignore rules" \
      "open-channel-pr.sh gitignored destination (ambient ${pathspec_env}=1)" \
      run_open_pr \
        --repo "feedback-loop-ai/homebrew-tap" \
        --base "main" \
        --branch "bump-handfest-ignored" \
        --source "$PR_TEST_DIR/formula-v2.rb" \
        --dest "Formula/ignored.rb" \
        --title "handfest ignored test" \
        --token-env "DUMMY_TOKEN"
  )
done
# External fork PRs with identical base/head must never be edited or DoS same-repo PR creation/retry
python3 -I - "$GH_DB" <<'PY_ADD_FORK'
import json, sys
prs = json.load(open(sys.argv[1], encoding="utf-8"))
prs.append({
    "number": 90,
    "baseRefName": "main",
    "headRefName": "bump-handfest-forktest",
    "state": "OPEN",
    "isCrossRepository": True,
    "headRepositoryOwner": {"login": "external-attacker"},
    "title": "attacker fork PR",
    "body": "fork",
})
prs.append({
    "number": 91,
    "baseRefName": "main",
    "headRefName": "bump-handfest-forktest",
    "state": "OPEN",
    "isCrossRepository": False,
    "headRepositoryOwner": {"login": "spoofed-owner"},
    "title": "wrong owner PR",
    "body": "spoof",
})
prs.append({
    "number": 92,
    "baseRefName": "main",
    "headRefName": "bump-handfest-forktest",
    "state": "OPEN",
    "isCrossRepository": True,
    "headRepositoryOwner": {"login": "feedback-loop-ai"},
    "title": "same-owner cross-repo fork PR",
    "body": "cross",
})
for extra_num in range(100, 136):
    prs.append({
        "number": extra_num,
        "baseRefName": "main",
        "headRefName": "bump-handfest-forktest",
        "state": "OPEN",
        "isCrossRepository": True,
        "headRepositoryOwner": {"login": f"external-fork-{extra_num}"},
        "title": f"flood fork PR {extra_num}",
        "body": "fork flood",
    })
json.dump(prs, open(sys.argv[1], "w", encoding="utf-8"))
PY_ADD_FORK

GIT_LITERAL_PATHSPECS=1 run_open_pr \
  --repo "feedback-loop-ai/homebrew-tap" \
  --base "main" \
  --branch "bump-handfest-forktest" \
  --source "$PR_TEST_DIR/formula-v1.rb" \
  --dest "Formula/handfest[1].rb" \
  --title "handfest fork-safe + literal pathspec" \
  --token-env "DUMMY_TOKEN" >/dev/null 2>&1

LIT_CONTENT="$(git --git-dir="$BARE_ORIGIN" show "refs/heads/bump-handfest-forktest:Formula/handfest[1].rb")"
[[ "$LIT_CONTENT" == "# formula v1.0.0" ]] || fail "open-channel-pr.sh failed to commit literal pathspec Formula/handfest[1].rb"

run_open_pr \
  --repo "feedback-loop-ai/homebrew-tap" \
  --base "main" \
  --branch "bump-handfest-forktest" \
  --source "$PR_TEST_DIR/formula-v2.rb" \
  --dest "Formula/handfest[1].rb" \
  --title "handfest fork-safe retry" \
  --token-env "DUMMY_TOKEN" >/dev/null 2>&1

python3 -I - "$GH_DB" <<'PY_VERIFY_FORK'
import json, sys
prs = json.load(open(sys.argv[1], encoding="utf-8"))
for num in (90, 91, 92):
    p = next(x for x in prs if x["number"] == num)
    if p["title"] in ("handfest fork-safe + literal pathspec", "handfest fork-safe retry"):
        sys.stderr.write(f"FAIL: open-channel-pr.sh edited external/wrong-owner PR #{num}: {p}\n")
        sys.exit(1)
own = [x for x in prs if x["headRefName"] == "bump-handfest-forktest" and x["number"] not in (90, 91, 92) and not (100 <= x["number"] < 136)]
if len(own) != 1 or own[0]["title"] != "handfest fork-safe retry":
    sys.stderr.write(f"FAIL: expected single same-repo PR updated on retry, got: {own}\n")
    sys.exit(1)
PY_VERIFY_FORK
printf '# initial formula v0\n' > "$PR_TEST_DIR/formula-v0.rb"
for ambient_ps in GIT_GLOB_PATHSPECS GIT_ICASE_PATHSPECS; do
  NOCHANGE_OUT="$(
    export "${ambient_ps}=1"
    run_open_pr \
      --repo "feedback-loop-ai/homebrew-tap" \
      --base "main" \
      --branch "bump-nochange-${ambient_ps}" \
      --source "$PR_TEST_DIR/formula-v0.rb" \
      --dest "Formula/handfest.rb" \
      --title "handfest nochange ${ambient_ps}" \
      --token-env "DUMMY_TOKEN" 2>&1
  )"
  printf '%s\n' "$NOCHANGE_OUT" | grep -qF "No changes to Formula/handfest.rb in feedback-loop-ai/homebrew-tap; skipping PR." \
    || fail "open-channel-pr.sh tracked no-change failed under ${ambient_ps}=1: ${NOCHANGE_OUT}"

  AMBIENT_BR="bump-ambient-${ambient_ps}"
  AMBIENT_DEST="Formula/ambient-${ambient_ps}[1].rb"
  (
    export "${ambient_ps}=1"
    run_open_pr \
      --repo "feedback-loop-ai/homebrew-tap" \
      --base "main" \
      --branch "$AMBIENT_BR" \
      --source "$PR_TEST_DIR/formula-v1.rb" \
      --dest "$AMBIENT_DEST" \
      --title "handfest ambient ${ambient_ps}" \
      --token-env "DUMMY_TOKEN" >/dev/null 2>&1
  )
  AMB_CONTENT="$(git --git-dir="$BARE_ORIGIN" show "refs/heads/${AMBIENT_BR}:${AMBIENT_DEST}")"
  [[ "$AMB_CONTENT" == "# formula v1.0.0" ]] \
    || fail "open-channel-pr.sh untracked git add failed under ${ambient_ps}=1"
  python3 -I - "$GH_DB" "$AMBIENT_BR" "handfest ambient ${ambient_ps}" <<'PY_VERIFY_AMB'
import json, sys
prs = json.load(open(sys.argv[1], encoding="utf-8"))
branch, title = sys.argv[2], sys.argv[3]
matches = [
    x for x in prs
    if x.get("headRefName") == branch
    and x.get("title") == title
    and x.get("state") == "OPEN"
]
if len(matches) != 1:
    sys.stderr.write(f"FAIL: expected single OPEN PR for {branch!r} ({title!r}), got: {matches}\n")
    sys.exit(1)
PY_VERIFY_AMB
done

pass "open-channel-pr.sh repo/title/ref/dest validation, fork-safe PR lookup, literal/ambient pathspecs, closed-PR & numeric-head retry, ignored-dest, and symlink guards verified"
# 6. APT/RPM repo-builder security guards and signing end-to-end tests
# shellcheck source=test-repo-builders.sh
source "$REPO_ROOT/scripts/test-repo-builders.sh"

# 7. Self-test bootstrap-bench.sh profile oracle (duplicate keys, zero-leak diagnostics, JSON-escaped leak), then run real benchmark
LEAK_BIN="$TMP_DIR/leak-handfest"
cat <<'STUB_LEAK' > "$LEAK_BIN"
#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
shift || true
SECRET_HEX="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
if [[ "$sub" == "keygen" ]]; then
  out=""
  while [[ $# -gt 0 ]]; do
    [[ "$1" == "--out" ]] && { out="$2"; shift 2; } || shift
  done
  printf '{"secret_key_hex":"%s"}\n' "$SECRET_HEX" > "$out"
  chmod 0600 "$out"
elif [[ "$sub" == "init" ]]; then
  mkdir -p "$HANDFEST_HOME/mandates" "$HANDFEST_HOME/state"
  chmod 0700 "$HANDFEST_HOME"
  printf '{"secret_key_hex":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}\n' > "$HANDFEST_HOME/agent.key.json"
  chmod 0600 "$HANDFEST_HOME/agent.key.json"
  case "${LEAK_MODE:-escaped}" in
    escaped)
      escaped="$(python3 -I -c 's="0123456789abcdef"*4; print("".join(f"\\u{ord(c):04x}" for c in s))')"
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"handfest.profile/v1","principal_name":"alice","principal_key_id":"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer_kind":"local","signer_hint":"${escaped}","agent_name":"bench-agent","agent_key_id":"ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json"}
JSON
      ;;
    duplicate)
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"handfest.profile/v1","principal_name":"alice","principal_key_id":"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer_kind":"local","signer_hint":"${SECRET_HEX}","signer_hint":"clean","agent_name":"bench-agent","agent_key_id":"ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json"}
JSON
      ;;
    extra-key)
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"handfest.profile/v1","principal_name":"alice","principal_key_id":"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer_kind":"local","signer_hint":"local","agent_name":"bench-agent","agent_key_id":"ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json","${SECRET_HEX}":"val"}
JSON
      ;;
    bad-type)
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"handfest.profile/v1","principal_name":"alice","principal_key_id":"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer_kind":"local","signer_hint":["${SECRET_HEX}"],"agent_name":"bench-agent","agent_key_id":"ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json"}
JSON
      ;;
    bad-schema)
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"${SECRET_HEX}","principal_name":"alice","principal_key_id":"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer_kind":"local","signer_hint":"local","agent_name":"bench-agent","agent_key_id":"ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json"}
JSON
      ;;
    bad-keyid)
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"handfest.profile/v1","principal_name":"alice","principal_key_id":"notkey:RAW_SENTINEL_TOKEN_DO_NOT_LEAK","signer_kind":"local","signer_hint":"local","agent_name":"bench-agent","agent_key_id":"ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json"}
JSON
      ;;
    bad-keyid-ed25519)
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"handfest.profile/v1","principal_name":"alice","principal_key_id":"ed25519:RAW_SENTINEL_TOKEN_DO_NOT_LEAK","signer_kind":"local","signer_hint":"local","agent_name":"bench-agent","agent_key_id":"ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json"}
JSON
      ;;
    bad-agent-keyid)
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"handfest.profile/v1","principal_name":"alice","principal_key_id":"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer_kind":"local","signer_hint":"local","agent_name":"bench-agent","agent_key_id":"notkey:RAW_SENTINEL_TOKEN_DO_NOT_LEAK","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json"}
JSON
      ;;
    bad-agent-keyid-ed25519)
      cat <<JSON > "$HANDFEST_HOME/profile.json"
{"schema":"handfest.profile/v1","principal_name":"alice","principal_key_id":"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signer_kind":"local","signer_hint":"local","agent_name":"bench-agent","agent_key_id":"ed25519:RAW_SENTINEL_TOKEN_DO_NOT_LEAK","mandates_dir":"$HANDFEST_HOME/mandates","ledger_path":"$HANDFEST_HOME/state/handfest-ledger.sqlite","policy_map_path":"$HANDFEST_HOME/policy.json"}
JSON
      ;;
  esac
  printf '{}\n'
fi
STUB_LEAK
chmod 0755 "$LEAK_BIN"

LEAK_SECRET="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
for mode_spec in \
  "escaped|FAIL: profile.json leaked private key material" \
  "duplicate|FAIL: profile.json contains duplicate JSON keys" \
  "extra-key|FAIL: profile.json keys did not match strict allowlist" \
  "bad-type|FAIL: profile.json field 'signer_hint' must be a non-empty string" \
  "bad-schema|FAIL: profile.json field 'schema' did not match expected" \
  "bad-keyid|FAIL: invalid principal_key_id or agent_key_id in profile.json" \
  "bad-keyid-ed25519|FAIL: invalid principal_key_id or agent_key_id in profile.json" \
  "bad-agent-keyid|FAIL: invalid principal_key_id or agent_key_id in profile.json" \
  "bad-agent-keyid-ed25519|FAIL: invalid principal_key_id or agent_key_id in profile.json"; do
  mode="${mode_spec%%|*}"
  expected_msg="${mode_spec#*|}"
  LEAK_OUT=""
  set +e
  LEAK_OUT="$(LEAK_MODE="$mode" HANDFEST_BIN="$LEAK_BIN" "$REPO_ROOT/scripts/bootstrap-bench.sh" 2>&1)"
  LEAK_RC=$?
  set -e
  if [[ "$LEAK_RC" -eq 0 ]] || ! printf '%s\n' "$LEAK_OUT" | grep -qF "$expected_msg"; then
    fail "bootstrap-bench.sh mode=${mode} expected '${expected_msg}', got rc=${LEAK_RC}: ${LEAK_OUT}"
  fi
  if printf '%s\n' "$LEAK_OUT" | grep -qiF "$LEAK_SECRET" || printf '%s\n' "$LEAK_OUT" | grep -qF "RAW_SENTINEL_TOKEN_DO_NOT_LEAK"; then
    fail "bootstrap-bench.sh mode=${mode} leaked raw profile value/secret in diagnostics: ${LEAK_OUT}"
  fi
done
pass "bootstrap-bench.sh profile oracle rejects duplicate keys and JSON-escaped leaks with zero raw-value disclosure"

HANDFEST_BENCH_BUDGET_SECS=59 "$REPO_ROOT/scripts/bootstrap-bench.sh"
pass "bootstrap-bench.sh completed end-to-end strictly under 60s (budget=59s)"

# 8. Guardrailed release installer (packaging/install-release.sh) binding security & rollback tests
# shellcheck source=test-install-release.sh
source "$REPO_ROOT/scripts/test-install-release.sh"

# 8b. Leading-dash TMPDIR (-scratch), pwd -P failure cleanup & early EXIT trap regressions for install-release.sh
DASH_TMP_ROOT="$TMP_DIR/dash-tmpdir-test"
mkdir -p -- "$DASH_TMP_ROOT/-scratch" "$DASH_TMP_ROOT/fail-chmod-bin" "$DASH_TMP_ROOT/bin" "$DASH_TMP_ROOT/home"
DASH_IR_ARGS=(--tarball "$DASH_TMP_ROOT/missing.tar.gz" --sums "$DASH_TMP_ROOT/missing.sums" --bin-dir "$DASH_TMP_ROOT/bin" --handfest-home "$DASH_TMP_ROOT/home")
printf '#!/usr/bin/env bash\necho "simulated chmod failure" >&2\nexit 1\n' > "$DASH_TMP_ROOT/fail-chmod-bin/chmod"
chmod 0755 "$DASH_TMP_ROOT/fail-chmod-bin/chmod"
printf 'pwd() { if [[ "${1:-}" == "-P" && "$PWD" == *-scratch/* ]]; then echo "simulated pwd failure" >&2; return 1; fi; builtin pwd "$@"; }\n' > "$DASH_TMP_ROOT/fail-pwd.env"
(
  cd "$DASH_TMP_ROOT"
  assert_cmd_fails_with "tarball is not readable" "install-release.sh handles TMPDIR=-scratch without chmod option error" \
    env TMPDIR="-scratch" "$REPO_ROOT/packaging/install-release.sh" "${DASH_IR_ARGS[@]}"
  [[ -z "$(ls -A -- "$DASH_TMP_ROOT/-scratch")" ]] || fail "install-release.sh leaked staging dir inside TMPDIR=-scratch"
  assert_cmd_fails_with "simulated chmod failure" "install-release.sh early trap cleans TMP_DIR when chmod fails" \
    env PATH="$DASH_TMP_ROOT/fail-chmod-bin:$PATH" TMPDIR="-scratch" "$REPO_ROOT/packaging/install-release.sh" "${DASH_IR_ARGS[@]}"
  [[ -z "$(ls -A -- "$DASH_TMP_ROOT/-scratch")" ]] || fail "install-release.sh leaked TMP_DIR when chmod failed"
  assert_cmd_fails_with "simulated pwd failure" "install-release.sh cleans TMP_DIR when pwd -P canonicalization fails" \
    env BASH_ENV="$DASH_TMP_ROOT/fail-pwd.env" TMPDIR="-scratch" "$REPO_ROOT/packaging/install-release.sh" "${DASH_IR_ARGS[@]}"
  [[ -z "$(ls -A -- "$DASH_TMP_ROOT/-scratch")" ]] || fail "install-release.sh leaked TMP_DIR when pwd -P failed"
)
pass "install-release.sh leading-dash TMPDIR (-scratch), pwd -P failure cleanup, and early EXIT trap verified"

echo "ALL PACKAGING TESTS PASSED (${PASS_COUNT} checks)"

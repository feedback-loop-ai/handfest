#!/usr/bin/env bash
# Declarative installer for Handfest skills, hooks, and localized MCP/hook templates.
# Needs Bash and these host utilities: basename, cat, chmod, cmp, cp, dirname, find, mkdir,
# mktemp, mv, od, rm, sed, stat, tr, and either sha256sum or shasum. It needs no Python.
# Run it from a complete checkout: it also reads docs/guides/quickstart.md as inert data.

set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: plugins/install.sh [--handfest-home <dir>] [--help]
Installs /handfest SKILL.md (agy, Claude Code, Codex), pre-tool-use.sh (0755),
policy-map.json (if absent), and localized templates into ${HANDFEST_HOME}/templates/.
Never writes ${HANDFEST_HOME}/trust-policy.json, which the templates name: the operator creates it.
Environment: HANDFEST_HOME (default: ${HOME}/.handfest)
USAGE
}

HANDFEST_HOME="${HANDFEST_HOME:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --handfest-home)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: --handfest-home requires a non-empty directory path" >&2; exit 2
      fi
      HANDFEST_HOME="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "${HOME:-}" ]] || { echo "error: HOME must be set" >&2; exit 1; }
# A relative HOME or selection starts at the invocation directory.
if [[ "$HOME" != /* || "${HANDFEST_HOME:-/}" != /* ]]; then
  _hf_cwd_s="$(pwd && printf '.')"
  _hf_cwd="${_hf_cwd_s%$'\n.'}"
fi
[[ "$HOME" == /* ]] || HOME="${_hf_cwd%/}/${HOME}"
[[ -n "$HANDFEST_HOME" ]] || HANDFEST_HOME="${HOME}/.handfest"
[[ "$HANDFEST_HOME" == /* ]] || HANDFEST_HOME="${_hf_cwd%/}/${HANDFEST_HOME}"

while [[ "$HANDFEST_HOME" != / && "$HANDFEST_HOME" == */ ]]; do HANDFEST_HOME="${HANDFEST_HOME%/}"; done
case "$HOME" in
  *$'\n'*|*$'\r'*|*$'\t'*) echo "error: invalid HOME" >&2; exit 1 ;;
esac
case "$HANDFEST_HOME" in
  *$'\n'*|*$'\r'*|*$'\t'*)
    echo "error: HANDFEST_HOME must not contain control characters" >&2; exit 1 ;;
esac

validate_utf8() {
  local s="$1" i=0 n b b2 b3 b4; local -a bytes
  [[ -z "$s" ]] && return 0
  local raw
  raw="$(LC_ALL=C printf '%s' "$s" | od -An -tx1 -v | tr '\n' ' ')" || return 1
  IFS=' ' read -r -a bytes <<<"$raw" || return 1
  n=${#bytes[@]}
  while (( i < n )); do
    b=$((16#${bytes[i]}))
    if (( b <= 0x7F )); then ((i += 1))
    elif (( b >= 0xC2 && b <= 0xDF && i + 1 < n )); then
      b2=$((16#${bytes[i+1]})); (( b2 >= 0x80 && b2 <= 0xBF )) || return 1; ((i += 2))
    elif (( b >= 0xE0 && b <= 0xEF && i + 2 < n )); then
      b2=$((16#${bytes[i+1]})); b3=$((16#${bytes[i+2]}))
      (( b2 >= 0x80 && b2 <= 0xBF && b3 >= 0x80 && b3 <= 0xBF )) || return 1
      (( (b == 0xE0 && b2 < 0xA0) || (b == 0xED && b2 >= 0xA0) )) && return 1; ((i += 3))
    elif (( b >= 0xF0 && b <= 0xF4 && i + 3 < n )); then
      b2=$((16#${bytes[i+1]})); b3=$((16#${bytes[i+2]})); b4=$((16#${bytes[i+3]}))
      (( b2 >= 0x80 && b2 <= 0xBF && b3 >= 0x80 && b3 <= 0xBF && b4 >= 0x80 && b4 <= 0xBF )) || return 1
      (( (b == 0xF0 && b2 < 0x90) || (b == 0xF4 && b2 >= 0x90) )) && return 1; ((i += 4))
    else return 1; fi
  done
}

validate_utf8 "$HOME" || { echo "error: HOME must be valid UTF-8" >&2; exit 1; }
validate_utf8 "$HANDFEST_HOME" || { echo "error: HANDFEST_HOME must be valid UTF-8" >&2; exit 1; }

_hf_src_dir_s="$(CDPATH= cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P && printf '.')" || {
  echo "error: failed to resolve installer directory" >&2; exit 1
}
SCRIPT_DIR="${_hf_src_dir_s%$'\n.'}"

_HF_TMP_FILES=()
PRIVATE_DIR=""
cleanup_tmp_files() {
  local f
  [[ -z "$PRIVATE_DIR" ]] || rm -rf -- "$PRIVATE_DIR" 2>/dev/null || true
  for f in "${_HF_TMP_FILES[@]:-}"; do [[ -n "$f" ]] && rm -f -- "$f" 2>/dev/null || true; done
}
trap cleanup_tmp_files EXIT
escape_json_toml_string() {
  local s="$1" i=0 n b hh fmt=""
  local -a bytes
  [[ -z "$s" ]] && return 0
  local raw
  raw="$(LC_ALL=C printf '%s' "$s" | od -An -tx1 -v | tr '\n' ' ')" || return 1
  IFS=' ' read -r -a bytes <<<"$raw" || return 1
  n=${#bytes[@]}
  while (( i < n )); do
    hh="${bytes[i]}"; b=$((16#$hh))
    if (( b == 0x5C )); then fmt+='\\\\'
    elif (( b == 0x22 )); then fmt+='\\"'
    elif (( b <= 0x1F || b == 0x7F )); then fmt+="\\\\u00${hh}"
    elif (( b == 0x25 )); then fmt+='%%'
    else fmt+="\\x${hh}"; fi
    ((i += 1))
  done
  LC_ALL=C printf "$fmt"
}
escape_shell_single_quoted_raw() {
  local s="$1" sq="'\\''"
  printf "'%s'" "${s//\'/$sq}"
}
escape_bash_safe_quoted() {
  local s="$1" i=0 n b b2 hh hh2 fmt="'"
  local -a bytes
  [[ -z "$s" ]] && { printf "''"; return 0; }
  local raw
  raw="$(LC_ALL=C printf '%s' "$s" | od -An -tx1 -v | tr '\n' ' ')" || return 1
  IFS=' ' read -r -a bytes <<<"$raw" || return 1
  n=${#bytes[@]}
  while (( i < n )); do
    hh="${bytes[i]}"; b=$((16#$hh))
    if (( b == 0x27 )); then fmt+="'\\\\''"; ((i += 1))
    elif (( b <= 0x1F || b == 0x7F )); then fmt+="\x27\x24\x27\\\\x${hh}\x27\x27"; ((i += 1))
    elif (( b == 0xC2 && i + 1 < n )); then
      hh2="${bytes[i+1]}"; b2=$((16#$hh2))
      if (( b2 >= 0x80 && b2 <= 0x9F )); then fmt+="\x27\x24\x27\\\\xc2\\\\x${hh2}\x27\x27"
      else fmt+="\\x${hh}\\x${hh2}"; fi
      ((i += 2))
    elif (( b == 0x5C )); then fmt+='\\'; ((i += 1))
    elif (( b == 0x25 )); then fmt+='%%'; ((i += 1))
    else fmt+="\\x${hh}"; ((i += 1)); fi
  done
  LC_ALL=C printf "${fmt}'"
}
escape_sed_replacement() { LC_ALL=C printf '%s' "$1" | LC_ALL=C sed -e 's/[\\&|]/\\&/g'; }
escape_systemd_string() {
  local s="$1" i=0 n b hh fmt=""
  local -a bytes
  [[ -z "$s" ]] && return 0
  local raw
  raw="$(LC_ALL=C printf '%s' "$s" | od -An -tx1 -v | tr '\n' ' ')" || return 1
  IFS=' ' read -r -a bytes <<<"$raw" || return 1
  n=${#bytes[@]}
  while (( i < n )); do
    hh="${bytes[i]}"; b=$((16#$hh))
    if (( b == 0x5C )); then fmt+='\\\\'
    elif (( b == 0x22 )); then fmt+='\\"'
    elif (( b == 0x25 )); then fmt+='%%%%'
    elif (( b == 0x24 )); then fmt+='$$'
    elif (( b <= 0x1F || b == 0x7F )); then fmt+="\\\\x${hh}"
    else fmt+="\\x${hh}"; fi
    ((i += 1))
  done
  LC_ALL=C printf "$fmt"
}
check_dev_ino_str() {
  local out="$1" dev ino
  case "$out" in ''|*[!0-9:]*|*:*:*) return 1 ;; esac
  dev="${out%%:*}"; ino="${out#*:}"
  [[ -n "$dev" && -n "$ino" && "$ino" != "0" ]] || return 1
  printf '%s:%s' "$dev" "$ino"
}
stat_dev_ino() {
  local out
  out="$(stat -c '%d:%i' -- "$1" 2>/dev/null || stat -f '%d:%i' -- "$1" 2>/dev/null)" || return 1
  check_dev_ino_str "$out"
}
stat_nlink() {
  local out
  out="$(stat -c '%h' -- "$1" 2>/dev/null || stat -f '%l' -- "$1" 2>/dev/null)" || return 1
  case "$out" in ''|*[!0-9]*) return 1 ;; esac
  printf '%s' "$out"
}
get_dir_dev_ino() {
  local out
  out="$(CDPATH= cd -P -- "$1" && { stat -c '%d:%i' . 2>/dev/null || stat -f '%d:%i' . 2>/dev/null; })" || return 1
  check_dev_ino_str "$out"
}
preflight_leaf_dest() {
  local p="$1" nlink
  [[ -L "$p" ]] && { echo "error: destination must not be a symbolic link" >&2; return 1; }
  if [[ -e "$p" ]]; then
    [[ -f "$p" ]] || { echo "error: destination exists and is not a regular file" >&2; return 1; }
    nlink="$(stat_nlink "$p")" || { echo "error: failed to inspect destination metadata" >&2; return 1; }
    [[ "$nlink" == "1" ]] || { echo "error: destination must have link count 1" >&2; return 1; }
  fi
}
skill_dest_key() {
  local target="$1" dir tail base parent id
  preflight_leaf_dest "$target" || return 1
  dir="$(dirname -- "$target")"; tail="$(basename -- "$target")"
  while [[ ! -e "$dir" && ! -L "$dir" ]]; do
    base="$(basename -- "$dir")"; tail="${base}/${tail}"
    parent="$(dirname -- "$dir")"
    [[ "$parent" != "$dir" ]] || { echo "error: cannot resolve skill destination parent" >&2; return 1; }
    dir="$parent"
  done
  [[ -d "$dir" ]] || { echo "error: skill destination parent is not a directory" >&2; return 1; }
  id="$(get_dir_dev_ino "$dir")" || { echo "error: failed to inspect skill destination parent" >&2; return 1; }
  printf '%s|%s' "$id" "$tail"
}
# Keep the distribution immutable, including when a parent is a physical alias.
PROTECTED_DIRS=("$SCRIPT_DIR" "${SCRIPT_DIR%/*}/docs")
outside_sources() { outside_of "$1" "${PROTECTED_DIRS[@]}"; }
outside_of() {
  local path="$1" last current inner
  shift
  while [[ ! -e "$path" && ! -L "$path" ]]; do
    last="$path"; path="${path%/*}"; [[ -n "$path" ]] || path=/
    [[ "$last" != "$path" && "${last##*/}" != .. ]] || return 1
  done
  [[ -d "$path" ]] || return 1
  current="$(CDPATH= cd -P -- "$path" && pwd -P && printf .)" || return 1
  current="${current%$'\n.'}"
  while [[ "$current" != / ]]; do
    for inner in "$@"; do [[ ! "$current" -ef "$inner" ]] || return 1; done
    current="${current%/*}"; [[ -n "$current" ]] || current=/
  done
}
preflight_skill_destinations() {
  local d1="$1" d2="$2" d3="$3" s1="$4" s2="$5" k1 k2 k3 s1_id s2_id lid d
  for d in "$d1" "$d2" "$d3"; do
    outside_sources "${d%/*}" || { echo "error: unsafe skill destination" >&2; return 1; }
  done
  k1="$(skill_dest_key "$d1")" || return 1
  k2="$(skill_dest_key "$d2")" || return 1
  k3="$(skill_dest_key "$d3")" || return 1
  if [[ "$k1" == "$k2" || "$k1" == "$k3" || "$k2" == "$k3" ]]; then
    echo "error: skill destinations must be physically distinct" >&2; return 1
  fi
  s1_id="$(stat_dev_ino "$s1")" || { echo "error: missing source skill" >&2; return 1; }
  s2_id="$(stat_dev_ino "$s2")" || { echo "error: missing source skill" >&2; return 1; }
  for d in "$d1" "$d2" "$d3"; do
    if [[ -e "$d" ]]; then
      lid="$(stat_dev_ino "$d")" || return 1
      [[ "$lid" != "$s1_id" && "$lid" != "$s2_id" ]] || { echo "error: skill destination collides with source file" >&2; return 1; }
    fi
  done
}
preflight_handfest_home() {
  local root="$1" child leaf
  [[ ! "$root" -ef / ]] && outside_sources "$root" || { echo "error: unsafe installation directory" >&2; return 1; }
  [[ -L "$root" && ! -d "$root" ]] && { echo "error: HANDFEST_HOME is a dangling or non-directory link" >&2; return 1; }
  [[ -e "$root" && ! -d "$root" ]] && { echo "error: HANDFEST_HOME exists and is not a directory" >&2; return 1; }
  if [[ -d "$root" ]]; then
    for child in mandates state hooks templates; do
      outside_sources "${root}/$child" || { echo "error: unsafe managed directory" >&2; return 1; }
      [[ -L "${root}/${child}" ]] && { echo "error: managed child '${child}' must not be a symbolic link" >&2; return 1; }
      [[ -e "${root}/${child}" && ! -d "${root}/${child}" ]] && { echo "error: managed child '${child}' is not a directory" >&2; return 1; }
    done
    for leaf in \
      "${root}/policy-map.json" "${root}/profile.json" "${root}/hooks/pre-tool-use.sh" \
      "${root}/templates/policy-map.example.json" "${root}/templates/trust-policy.example.json" "${root}/templates/agy-mcp.json" \
      "${root}/templates/claude-mcp.json" "${root}/templates/claude-settings.json" \
      "${root}/templates/codex-config.toml" "${root}/templates/dsh-mcp.json" \
      "${root}/templates/handfest-approver.service"; do
      preflight_leaf_dest "$leaf" || return 1
    done
  fi
}

refuse_installation() {
  case "$1" in
    installer.reader-name.occupied)
      echo "installer.reader-name.occupied: The reserved name is in use without evidence. Nothing was changed. Move your own file to another private location yourself, or retire your earlier record, and run the installer again." >&2 ;;
    installer.reader-name.indeterminate)
      echo "installer.reader-name.indeterminate: It could not be established whether the reserved name is in use. Nothing was changed." >&2 ;;
    installer.reader-name.evidence)
      echo "installer.reader-name.evidence: An unexpected entry holds the installer's evidence name. Nothing was changed." >&2 ;;
    installer.tool.missing)
      echo "installer.tool.missing: find or stat is not available. Nothing was changed." >&2 ;;
    installer.source.invalid)
      echo "installer.source.invalid: A protected source file is missing, unreadable, linked or misplaced. Nothing was changed." >&2 ;;
    installer.source.bytes)
      echo "installer.source.bytes: A protected source could not be copied exactly or holds a NUL byte. Nothing was changed." >&2 ;;
    installer.source.framing)
      echo "installer.source.framing: A protected source does not have its exact delimiters and slots. Nothing was changed." >&2 ;;
    installer.procedure.checksum)
      echo "installer.procedure.checksum: The operator procedure does not match the reviewed text. Nothing was changed." >&2 ;;
  esac
  exit 1
}

# The reserved name belongs to the operator's public record. Decide its presence from
# metadata and one listing. Never open, follow, move or replace the entry.
READER_NAME=profile-reader.v1.confirmed
# A missing home is absent only when mkdir can create nothing but a new directory.
missing_home_is_new() {
  local rest="${HANDFEST_HOME#/}" prefix="" parent=/ part found=0
  while [[ -n "$rest" ]]; do
    part="${rest%%/*}"
    if [[ "$rest" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
    prefix+="/$part"
    if (( found )); then
      [[ "$part" != .. ]] || return 1
    elif [[ -n "$part" && "$part" != . ]]; then
      if [[ -e "$prefix" ]]; then
        parent="$prefix"
      else
        [[ ! -L "$prefix" && -d "$parent" && -x "$parent" ]] || return 1
        found=1
      fi
    fi
  done
  (( found ))
}
reader_name_presence() {
  local listing
  if [[ ! -e "$HANDFEST_HOME" ]]; then
    if missing_home_is_new; then echo absent; else echo indeterminate; fi
    return 0
  fi
  if ! CDPATH= cd -P -- "$HANDFEST_HOME" 2>/dev/null; then echo indeterminate; return 0; fi
  if [[ -L "$READER_NAME" || -e "$READER_NAME" ]]; then echo present; return 0; fi
  listing="$(find . ! -name . -prune -name "$READER_NAME" -print 2>/dev/null)" || { echo indeterminate; return 0; }
  if [[ -n "$listing" ]]; then echo present; else echo absent; fi
}
# Evidence is an empty 0644 single-link file named for this directory's identity.
evidence_state() {
  local meta
  [[ -d "$HANDFEST_HOME" ]] || { echo absent; return 0; }
  CDPATH= cd -P -- "$HANDFEST_HOME" 2>/dev/null || { echo other; return 0; }
  if [[ ! -L "$1" && ! -e "$1" ]]; then echo absent; return 0; fi
  if [[ ! -L "$1" && -f "$1" ]]; then
    meta="$(stat -c '%a:%h:%s:%u' -- "$1" 2>/dev/null || stat -f '%Mp%Lp:%l:%z:%u' -- "$1" 2>/dev/null)" || meta=""
    case "$meta" in "644:1:0:$EUID"|"0644:1:0:$EUID") echo valid; return 0 ;; esac
  fi
  echo other
}
check_reader_name() {
  local presence evidence=absent
  presence="$(reader_name_presence)" || refuse_installation installer.reader-name.indeterminate
  CHECKED_ROOT_ID=""
  if [[ -d "$HANDFEST_HOME" && "$presence" != indeterminate ]]; then
    CHECKED_ROOT_ID="$(get_dir_dev_ino "$HANDFEST_HOME")" || refuse_installation installer.reader-name.indeterminate
    evidence="$(evidence_state "profile-reader.v1.published.${CHECKED_ROOT_ID/:/.}")" || evidence=other
  fi
  case "$presence:$evidence" in
    absent:absent|absent:valid|present:valid) ;;
    present:*) refuse_installation installer.reader-name.occupied ;;
    absent:other) refuse_installation installer.reader-name.evidence ;;
    *) refuse_installation installer.reader-name.indeterminate ;;
  esac
}
# Record that this run passed the check. Only after all skills are published.
publish_evidence() {
  local name="profile-reader.v1.published.${HANDFEST_ROOT_ID/:/.}" state
  state="$(evidence_state "$name")"
  if [[ "$state" == absent ]]; then
    ( CDPATH= cd -P -- "$HANDFEST_HOME" && umask 077 && set -C && : >"$name" && chmod 0644 -- "$name" ) 2>/dev/null || return 1
    state="$(evidence_state "$name")"
  fi
  [[ "$state" == valid ]]
}

# Copy the protected sources once into a private directory and use only those bytes.
READER_SRC="${SCRIPT_DIR}/profile-reader.bash"
GUIDE_SRC="${SCRIPT_DIR%/*}/docs/guides/quickstart.md"
PROCEDURE_BEGIN='<!-- HANDFEST_OPERATOR_PROCEDURE_BEGIN -->'
PROCEDURE_END='<!-- HANDFEST_OPERATOR_PROCEDURE_END -->'
# SHA-256 of the reviewed procedure between those two lines. Change it only with a reviewed text.
PROCEDURE_SHA256='6bc7bab7793423c4072f1c25b9a40d35d7ed9e924e04b8b9a0edd51af8278fe0'
capture_source() {
  local src="$1" copy="$2"
  [[ ! -L "$src" && -f "$src" && -r "$src" && "$(stat_nlink "$src")" == 1 ]] || refuse_installation installer.source.invalid
  cp -- "$src" "$copy" 2>/dev/null && cmp -s -- "$src" "$copy" || refuse_installation installer.source.bytes
  LC_ALL=C tr -d '\000' <"$copy" 2>/dev/null | cmp -s "$copy" - || refuse_installation installer.source.bytes
}
utf8_text() {
  local LC_ALL=C line
  while IFS= read -r line; do
    if [[ "$line" == *[$'\x80'-$'\xff']* ]]; then validate_utf8 "$line" || return 1; fi
  done <"$1"
  [[ -z "$line" ]]
}
extract_procedure() {
  local LC_ALL=C line state=before
  while IFS= read -r line; do
    case "$state:$line" in
      before:"$PROCEDURE_BEGIN") state=inside ;;
      inside:"$PROCEDURE_END") state=after ;;
      *:"$PROCEDURE_BEGIN"|*:"$PROCEDURE_END") return 1 ;;
      inside:*) printf '%s\n' "$line" ;;
    esac
  done <"$1"
  [[ "$state" == after ]]
}
procedure_sha256() {
  local out
  if command -v sha256sum >/dev/null 2>&1; then
    out="$(LC_ALL=C sha256sum -b <"$1" 2>/dev/null)" || return 1
  elif command -v shasum >/dev/null 2>&1; then
    out="$(LC_ALL=C shasum -a 256 -b <"$1" 2>/dev/null)" || return 1
  else
    return 1
  fi
  [[ "$out" =~ ^([0-9a-f]{64})\ \*-$ ]] || return 1
  printf '%s' "${BASH_REMATCH[1]}"
}
# Set SLOT to the slot number of one original template line, or to nothing.
skill_slot() {
  case "$1" in
    "handfest_home='/path/to/handfest-config'") SLOT=0 ;;
    "handfest_root_id='INSTALL_ROOT_ID'") SLOT=1 ;;
    '# HANDFEST_COMMON_PROFILE_READER') SLOT=2 ;;
    '<!-- HANDFEST_OPERATOR_PROCEDURE -->') SLOT=3 ;;
    *) SLOT="" ;;
  esac
}
check_slots() {
  local line SLOT; local -a hits=(0 0 0 0)
  while IFS= read -r line; do
    skill_slot "$line"
    [[ -z "$SLOT" ]] || ((hits[SLOT] += 1))
  done <"$1"
  [[ -z "$line" && "${hits[*]}" == "1 1 1 1" ]]
}
preflight_sources() {
  local base="${TMPDIR:-/tmp}" part name digest
  for part in "${GUIDE_SRC%/guides/*}" "${GUIDE_SRC%/*}"; do
    [[ -d "$part" && ! -L "$part" ]] || refuse_installation installer.source.invalid
  done
  outside_of "$base" "$HANDFEST_HOME" "${PROTECTED_DIRS[@]}" "${SKILL_DST_AGY%/*}" "${SKILL_DST_CLAUDE%/*}" "${SKILL_DST_CODEX%/*}" &&
    PRIVATE_DIR="$(umask 077 && mktemp -d "${base%/}/handfest-install.XXXXXX" 2>/dev/null)" || refuse_installation installer.source.bytes
  capture_source "$READER_SRC" "$PRIVATE_DIR/reader"
  capture_source "$GUIDE_SRC" "$PRIVATE_DIR/guide"
  capture_source "$SKILL_SRC_AGY" "$PRIVATE_DIR/agy"
  capture_source "$SKILL_SRC_CLAUDE" "$PRIVATE_DIR/claude"
  extract_procedure "$PRIVATE_DIR/guide" >"$PRIVATE_DIR/procedure" || refuse_installation installer.source.framing
  for name in reader procedure agy claude; do
    [[ -s "$PRIVATE_DIR/$name" ]] && utf8_text "$PRIVATE_DIR/$name" || refuse_installation installer.source.framing
  done
  check_slots "$PRIVATE_DIR/agy" && check_slots "$PRIVATE_DIR/claude" || refuse_installation installer.source.framing
  [[ "$PROCEDURE_SHA256" =~ ^[0-9a-f]{64}$ ]] || refuse_installation installer.procedure.checksum
  digest="$(procedure_sha256 "$PRIVATE_DIR/procedure")" || refuse_installation installer.procedure.checksum
  [[ "$digest" == "$PROCEDURE_SHA256" ]] || refuse_installation installer.procedure.checksum
}
# Offer setup only where no profile exists and no earlier ledger file is left behind.
print_setup_step() {
  local db="${HANDFEST_HOME}/state/handfest-ledger.sqlite" suffix
  if [[ -e "${HANDFEST_HOME}/profile.json" ]]; then
    echo "The selected home already has a profile. Do not run setup for it."
    return 0
  fi
  if [[ ! -L "$db" && ! -e "$db" ]]; then
    for suffix in -journal -wal -shm .checkpoints.jsonl; do
      if [[ -L "$db$suffix" || -e "$db$suffix" ]]; then
        echo "Setup is withheld: files of an earlier ledger remain without their database. Recover that history first."
        return 0
      fi
    done
  fi
  cat <<'SETUP_STEP'
The selected home has no profile. A human may run handfest_prepare_init outside all Git
worktrees. It sets handfest_init_dir only when every setup check passes. On refusal stop,
then select and install an eligible directory explicitly.
Check every agent and signer file with handfest_check_location before you offer it.
SETUP_STEP
}
print_procedure() {
  printf '%s\n' "$PROCEDURE_BEGIN"
  cat -- "$PRIVATE_DIR/procedure"
  printf '%s\n' "$PROCEDURE_END"
}

SKILL_DST_AGY="${HOME}/.gemini/config/skills/handfest/SKILL.md"
SKILL_DST_CLAUDE="${HOME}/.claude/skills/handfest/SKILL.md"
SKILL_DST_CODEX="${HOME}/.codex/skills/handfest/SKILL.md"
SKILL_SRC_AGY="${SCRIPT_DIR}/agy/SKILL.md"
SKILL_SRC_CLAUDE="${SCRIPT_DIR}/claude-code/SKILL.md"
command -v find >/dev/null 2>&1 && command -v stat >/dev/null 2>&1 || refuse_installation installer.tool.missing
check_reader_name
preflight_skill_destinations "$SKILL_DST_AGY" "$SKILL_DST_CLAUDE" "$SKILL_DST_CODEX" "$SKILL_SRC_AGY" "$SKILL_SRC_CLAUDE" || exit 1
preflight_handfest_home "$HANDFEST_HOME" || exit 1
preflight_sources

mkdir -p -- "$HANDFEST_HOME"
[[ -d "$HANDFEST_HOME" ]] || { echo "error: HANDFEST_HOME is not a directory" >&2; exit 1; }
HANDFEST_ROOT_ID="$(get_dir_dev_ino "$HANDFEST_HOME")" || { echo "error: failed to capture HANDFEST_HOME identity" >&2; exit 1; }
[[ -z "$CHECKED_ROOT_ID" || "$HANDFEST_ROOT_ID" == "$CHECKED_ROOT_ID" ]] || { echo "error: HANDFEST_HOME identity changed" >&2; exit 1; }
preflight_handfest_home "$HANDFEST_HOME" || exit 1
mkdir -p -- "${HANDFEST_HOME}/mandates" "${HANDFEST_HOME}/state" "${HANDFEST_HOME}/hooks" "${HANDFEST_HOME}/templates"
preflight_handfest_home "$HANDFEST_HOME" || exit 1
[[ "$(get_dir_dev_ino "$HANDFEST_HOME")" == "$HANDFEST_ROOT_ID" ]] || { echo "error: HANDFEST_HOME identity changed" >&2; exit 1; }
chmod g-s,u-s,o-t,u=rwx,go= -- "$HANDFEST_HOME" "${HANDFEST_HOME}/state"

mkdir -p -- "$(dirname -- "$SKILL_DST_AGY")" "$(dirname -- "$SKILL_DST_CLAUDE")" "$(dirname -- "$SKILL_DST_CODEX")"
preflight_skill_destinations "$SKILL_DST_AGY" "$SKILL_DST_CLAUDE" "$SKILL_DST_CODEX" "$SKILL_SRC_AGY" "$SKILL_SRC_CLAUDE" || exit 1

HANDFEST_HOME_BASH_ESC="$(escape_bash_safe_quoted "$HANDFEST_HOME")"
HANDFEST_HOME_JSON_ESC="$(escape_sed_replacement "$(escape_json_toml_string "$HANDFEST_HOME")")"
HANDFEST_HOME_SYSTEMD_ESC="$(escape_sed_replacement "$(escape_systemd_string "$HANDFEST_HOME")")"
HOOK_CMD_RAW="$(escape_shell_single_quoted_raw "${HANDFEST_HOME}/hooks/pre-tool-use.sh")"
HOOK_CMD_JSON_ESC="$(escape_sed_replacement "$(escape_json_toml_string "$HOOK_CMD_RAW")")"

atomic_publish() {
  local tmp="$1" dst="$2" mode="$3"
  chmod "$mode" -- "$tmp"
  outside_sources "${dst%/*}" || return 1
  preflight_leaf_dest "$dst" || return 1
  mv -f -- "$tmp" "$dst"
}
install_sed_template() {
  local src="$1" dst="$2" pat="$3" repl="$4" tmp
  tmp="$(mktemp "$(dirname -- "$dst")/.handfest-install.XXXXXX")"; _HF_TMP_FILES+=("$tmp")
  LC_ALL=C sed "s|${pat}|${repl}|g" "$src" >"$tmp"
  atomic_publish "$tmp" "$dst" 0644
}
install_static_file() {
  local src="$1" dst="$2" mode="$3" tmp
  tmp="$(mktemp "$(dirname -- "$dst")/.handfest-install.XXXXXX")"; _HF_TMP_FILES+=("$tmp")
  cat -- "$src" >"$tmp"
  atomic_publish "$tmp" "$dst" "$mode"
}
# One pass over the template lines. Inserted bytes are never read as slots again.
install_localized_skill() {
  local src="$1" dst="$2" kept="$PRIVATE_DIR/rendered" tmp line SLOT
  while IFS= read -r line; do
    skill_slot "$line"
    case "$SLOT" in
      0) printf 'handfest_home=%s\n' "$HANDFEST_HOME_BASH_ESC" ;;
      1) printf "handfest_root_id='%s'\n" "$HANDFEST_ROOT_ID" ;;
      2) cat -- "$PRIVATE_DIR/reader" ;;
      3) print_procedure ;;
      *) printf '%s\n' "$line" ;;
    esac
  done <"$src" >"$kept"
  tmp="$(mktemp "$(dirname -- "$dst")/.handfest-install.XXXXXX")"; _HF_TMP_FILES+=("$tmp")
  cat -- "$kept" >"$tmp"
  atomic_publish "$tmp" "$dst" 0644
  preflight_leaf_dest "$dst" && cmp -s -- "$kept" "$dst" || { echo "error: installed skill does not match its rendering" >&2; return 1; }
}

install_static_file "${SCRIPT_DIR}/claude-code/hooks/pre-tool-use.sh" "${HANDFEST_HOME}/hooks/pre-tool-use.sh" 0755
if [[ ! -e "${HANDFEST_HOME}/policy-map.json" ]]; then
  install_static_file "${SCRIPT_DIR}/policy-map.example.json" "${HANDFEST_HOME}/policy-map.json" 0644
fi
install_static_file "${SCRIPT_DIR}/policy-map.example.json" "${HANDFEST_HOME}/templates/policy-map.example.json" 0644
# The operator's trust-policy.json is never written here: only the operator names owners.
install_static_file "${SCRIPT_DIR}/trust-policy.example.json" "${HANDFEST_HOME}/templates/trust-policy.example.json" 0644

install_sed_template "${SCRIPT_DIR}/agy/mcp.example.json" "${HANDFEST_HOME}/templates/agy-mcp.json" "/path/to/handfest-config" "$HANDFEST_HOME_JSON_ESC"
install_sed_template "${SCRIPT_DIR}/claude-code/mcp.example.json" "${HANDFEST_HOME}/templates/claude-mcp.json" "/path/to/handfest-config" "$HANDFEST_HOME_JSON_ESC"
install_sed_template "${SCRIPT_DIR}/claude-code/settings.example.json" "${HANDFEST_HOME}/templates/claude-settings.json" "/path/to/handfest-config/hooks/pre-tool-use.sh" "$HOOK_CMD_JSON_ESC"
install_sed_template "${SCRIPT_DIR}/codex/config.example.toml" "${HANDFEST_HOME}/templates/codex-config.toml" "/path/to/handfest-config" "$HANDFEST_HOME_JSON_ESC"
install_sed_template "${SCRIPT_DIR}/dsh/mcp.example.json" "${HANDFEST_HOME}/templates/dsh-mcp.json" "/path/to/handfest-config" "$HANDFEST_HOME_JSON_ESC"
install_sed_template "${SCRIPT_DIR}/systemd/handfest-approver.service.example" "${HANDFEST_HOME}/templates/handfest-approver.service" "/path/to/handfest-config" "$HANDFEST_HOME_SYSTEMD_ESC"

[[ "$(get_dir_dev_ino "$HANDFEST_HOME")" == "$HANDFEST_ROOT_ID" ]] || { echo "error: HANDFEST_HOME identity changed before skill publication" >&2; exit 1; }
install_localized_skill "$PRIVATE_DIR/agy" "$SKILL_DST_AGY"
install_localized_skill "$PRIVATE_DIR/claude" "$SKILL_DST_CLAUDE"
install_localized_skill "$PRIVATE_DIR/agy" "$SKILL_DST_CODEX"
[[ "$(get_dir_dev_ino "$HANDFEST_HOME")" == "$HANDFEST_ROOT_ID" ]] || { echo "error: HANDFEST_HOME identity changed before the handoff" >&2; exit 1; }
publish_evidence || { echo "error: the installer evidence file could not be created" >&2; exit 1; }

_HF_DISP_PRE="${HANDFEST_HOME_BASH_ESC%\'}"
cat <<SUMMARY
Installed Handfest skills, hook, and localized templates (file installation complete; operator reader provisioning is pending before skills are ready for unattended public prefill):
  HANDFEST_HOME: ${HANDFEST_HOME_BASH_ESC}
  HANDFEST_ROOT_ID: ${HANDFEST_ROOT_ID}
  Skills:
    - $(escape_bash_safe_quoted "$SKILL_DST_AGY")
    - $(escape_bash_safe_quoted "$SKILL_DST_CLAUDE")
    - $(escape_bash_safe_quoted "$SKILL_DST_CODEX")
  Hook:
    - ${_HF_DISP_PRE}/hooks/pre-tool-use.sh'
  Templates:
    - ${_HF_DISP_PRE}/templates/agy-mcp.json'
    - ${_HF_DISP_PRE}/templates/claude-mcp.json'
    - ${_HF_DISP_PRE}/templates/claude-settings.json'
    - ${_HF_DISP_PRE}/templates/codex-config.toml'
    - ${_HF_DISP_PRE}/templates/dsh-mcp.json'
    - ${_HF_DISP_PRE}/templates/policy-map.example.json'
    - ${_HF_DISP_PRE}/templates/trust-policy.example.json'
    - ${_HF_DISP_PRE}/templates/handfest-approver.service'

Selected installation binding (copy verbatim into your human terminal):
handfest_home=${HANDFEST_HOME_BASH_ESC}
handfest_root_id='${HANDFEST_ROOT_ID}'
SUMMARY
cat -- "$PRIVATE_DIR/reader"
cat <<'HANDOFF_TAIL'
File installation is complete. Public prefill is pending until you finish these steps.
Load only the two assignments and the definitions above in a clean operator Bash.
The name profile-reader.v1.confirmed directly under the selected home is reserved for
your public record. Never place a key or any other file there.
Confirm continuous control before each human action. On any doubt stop, even if device
and inode match. Retire the binding before removal or recovery. Stop readers before setup.
1. In the trusted source shell run handfest_encode_path "$trusted_program".
2. In the target shell run handfest_receive_path binary and confirm when prompted.
3. Run handfest_capture_identity "$handfest_path" and compare every field of
   "$handfest_captured_id" with your separate trusted six-field record.
4. Only after approval run handfest_provision "$handfest_path" "$confirmed_id".
5. Run handfest_load_public. Public prefill is ready only when it succeeds.
Stop on any refusal. Keep readers stopped until the readback succeeds.
Before live use name who owns each resource in "$handfest_home/trust-policy.json". Section 5
of the quickstart shows how. Until that file exists the MCP servers refuse to start.
HANDOFF_TAIL
print_setup_step
cat <<'SERVICE_TAIL'

Optional Linux service, only with the guarded service steps of the quickstart in this
checkout. Check the installed source "$handfest_home/templates/handfest-approver.service"
and each component of "$HOME/.config/systemd/user/handfest-approver.service".
Stage a private sibling, review the socket and signer (including --piv-pubkey for PIV),
edit and publish atomically. Check the saved identity. Plan any interruption. Run
systemctl --user daemon-reload and apply the documented environment steps. Check the
loaded ExecStart over D-Bus against the reviewed vector immediately before the single
applicable action. Stop on mismatch or unknown state.
Inactive first start only: systemctl --user enable --now handfest-approver.service
Already active only: systemctl --user restart handfest-approver.service
Verify the running command and the selected paths afterwards.

Drafts, signing, requests and revocations use only this checked procedure:

SERVICE_TAIL
print_procedure

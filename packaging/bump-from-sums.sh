#!/usr/bin/env bash
# Deterministic checksum & version renderer for Handfest packaging manifests.
# Compatible with macOS Bash 3.2+ and Linux Bash 4/5+.
# Reads SHA256SUMS, strictly rejects NUL bytes, pre-release versions, and missing,
# malformed, duplicate, or placeholder entries, renders all 3 manifests in a staging
# directory, and atomically replaces packaging/homebrew/handfest.rb,
# packaging/aur/PKGBUILD, and flake.nix.

set -euo pipefail
export LC_ALL=C

usage() {
  cat >&2 <<'USAGE'
Usage: bump-from-sums.sh --version <X.Y.Z> --sums <path/to/SHA256SUMS> [options]

Required:
  --version <X.Y.Z>         Stable release semver (optional leading 'v' is stripped; pre-releases rejected)
  --sums <file>             Path to SHA256SUMS file

Optional:
  --repo-root <dir>         Repository root containing packaging/ and flake.nix
                            (default: parent directory of this script)
  --homebrew <file>         Override path to handfest.rb
  --pkgbuild <file>         Override path to PKGBUILD
  --flake <file>            Override path to flake.nix
USAGE
  exit 2
}

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=lib/checksums.sh
source "$SCRIPT_DIR/lib/checksums.sh"

VERSION=""
SUMS_FILE=""
HOMEBREW_FILE=""
PKGBUILD_FILE=""
FLAKE_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) [[ $# -ge 2 ]] || usage; VERSION="$2"; shift 2 ;;
    --sums) [[ $# -ge 2 ]] || usage; SUMS_FILE="$2"; shift 2 ;;
    --repo-root) [[ $# -ge 2 ]] || usage; REPO_ROOT="$2"; shift 2 ;;
    --homebrew) [[ $# -ge 2 ]] || usage; HOMEBREW_FILE="$2"; shift 2 ;;
    --pkgbuild) [[ $# -ge 2 ]] || usage; PKGBUILD_FILE="$2"; shift 2 ;;
    --flake) [[ $# -ge 2 ]] || usage; FLAKE_FILE="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$VERSION" && -n "$SUMS_FILE" ]] || usage

VERSION="${VERSION#v}"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "ERROR: invalid stable semver version (expected X.Y.Z; pre-releases are rejected): $VERSION" >&2
  exit 1
fi

HOMEBREW_FILE="${HOMEBREW_FILE:-$REPO_ROOT/packaging/homebrew/handfest.rb}"
PKGBUILD_FILE="${PKGBUILD_FILE:-$REPO_ROOT/packaging/aur/PKGBUILD}"
FLAKE_FILE="${FLAKE_FILE:-$REPO_ROOT/flake.nix}"

for f in "$HOMEBREW_FILE" "$PKGBUILD_FILE" "$FLAKE_FILE"; do
  f_no_slash="$f"
  while [[ "$f_no_slash" != "/" && "$f_no_slash" == */ ]]; do
    f_no_slash="${f_no_slash%/}"
  done
  if [[ -L "$f_no_slash" ]]; then
    echo "ERROR: refusing to modify symlinked target manifest: $f" >&2
    exit 1
  fi
  if [[ ! -f "$f_no_slash" ]]; then
    echo "ERROR: target manifest not found: $f" >&2
    exit 1
  fi
done

SUM_MACOS_ARM64=""
SUM_MACOS_X86_64=""
SUM_LINUX_X86_64=""
SUM_LINUX_AARCH64=""

_bump_on_sum_entry() {
  local digest="$1"
  local base_name="$2"
  case "$base_name" in
    handfest-macos-arm64.tar.gz) SUM_MACOS_ARM64="$digest" ;;
    handfest-macos-x86_64.tar.gz) SUM_MACOS_X86_64="$digest" ;;
    handfest-linux-x86_64.tar.gz) SUM_LINUX_X86_64="$digest" ;;
    handfest-linux-aarch64.tar.gz) SUM_LINUX_AARCH64="$digest" ;;
  esac
}

parse_sha256sums_strict "$SUMS_FILE" _bump_on_sum_entry

if [[ -z "$SUM_MACOS_ARM64" ]]; then
  echo "ERROR: missing required target in SHA256SUMS: handfest-macos-arm64.tar.gz" >&2
  exit 1
fi
if [[ -z "$SUM_MACOS_X86_64" ]]; then
  echo "ERROR: missing required target in SHA256SUMS: handfest-macos-x86_64.tar.gz" >&2
  exit 1
fi
if [[ -z "$SUM_LINUX_X86_64" ]]; then
  echo "ERROR: missing required target in SHA256SUMS: handfest-linux-x86_64.tar.gz" >&2
  exit 1
fi
if [[ -z "$SUM_LINUX_AARCH64" ]]; then
  echo "ERROR: missing required target in SHA256SUMS: handfest-linux-aarch64.tar.gz" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
STAGE_HB=""
STAGE_PK=""
STAGE_FL=""
BACKUP_HB=""
BACKUP_PK=""
cleanup() {
  rm -rf -- "$TMP_DIR"
  [[ -z "$STAGE_HB" ]] || rm -f -- "$STAGE_HB"
  [[ -z "$STAGE_PK" ]] || rm -f -- "$STAGE_PK"
  [[ -z "$STAGE_FL" ]] || rm -f -- "$STAGE_FL"
  [[ -z "$BACKUP_HB" ]] || rm -f -- "$BACKUP_HB"
  [[ -z "$BACKUP_PK" ]] || rm -f -- "$BACKUP_PK"
}
trap cleanup EXIT

awk \
  -v ver="$VERSION" \
  -v mac_arm="$SUM_MACOS_ARM64" \
  -v mac_x64="$SUM_MACOS_X86_64" \
  -v lin_x64="$SUM_LINUX_X86_64" \
  -v lin_arm="$SUM_LINUX_AARCH64" \
'
BEGIN { pending = ""; c_ver = 0; c_mac_arm = 0; c_mac_x64 = 0; c_lin_x64 = 0; c_lin_arm = 0 }
{
  if ($0 ~ /^[[:space:]]*version[[:space:]]+"[^"]+"[[:space:]]*$/) {
    sub(/"[^"]+"/, "\"" ver "\""); c_ver++; print; next
  }
  if (index($0, "handfest-macos-arm64.tar.gz") > 0) { pending = "mac_arm"; print; next }
  if (index($0, "handfest-macos-x86_64.tar.gz") > 0) { pending = "mac_x64"; print; next }
  if (index($0, "handfest-linux-x86_64.tar.gz") > 0) { pending = "lin_x64"; print; next }
  if (index($0, "handfest-linux-aarch64.tar.gz") > 0) { pending = "lin_arm"; print; next }
  if (pending != "" && $0 ~ /^[[:space:]]*sha256[[:space:]]+"[^"]+"[[:space:]]*$/) {
    if (pending == "mac_arm") { sub(/"[^"]+"/, "\"" mac_arm "\""); c_mac_arm++ }
    else if (pending == "mac_x64") { sub(/"[^"]+"/, "\"" mac_x64 "\""); c_mac_x64++ }
    else if (pending == "lin_x64") { sub(/"[^"]+"/, "\"" lin_x64 "\""); c_lin_x64++ }
    else if (pending == "lin_arm") { sub(/"[^"]+"/, "\"" lin_arm "\""); c_lin_arm++ }
    pending = ""; print; next
  }
  pending = ""; print
}
END {
  if (c_ver != 1 || c_mac_arm != 1 || c_mac_x64 != 1 || c_lin_x64 != 1 || c_lin_arm != 1) {
    printf "ERROR: Homebrew formula replacement mismatch (ver=%d mac_arm=%d mac_x64=%d lin_x64=%d lin_arm=%d)\n", c_ver, c_mac_arm, c_mac_x64, c_lin_x64, c_lin_arm > "/dev/stderr"
    exit 1
  }
}
' "$HOMEBREW_FILE" > "$TMP_DIR/handfest.rb"

awk \
  -v ver="$VERSION" \
  -v lin_x64="$SUM_LINUX_X86_64" \
  -v lin_arm="$SUM_LINUX_AARCH64" \
'
BEGIN { c_ver = 0; c_rel = 0; c_x64 = 0; c_arm = 0 }
{
  if ($0 ~ /^pkgver=/) { print "pkgver=" ver; c_ver++; next }
  if ($0 ~ /^pkgrel=/) { print "pkgrel=1"; c_rel++; next }
  if ($0 ~ /^sha256sums_x86_64=\(/) { printf "sha256sums_x86_64=(%c%s%c)\n", 39, lin_x64, 39; c_x64++; next }
  if ($0 ~ /^sha256sums_aarch64=\(/) { printf "sha256sums_aarch64=(%c%s%c)\n", 39, lin_arm, 39; c_arm++; next }
  print
}
END {
  if (c_ver != 1 || c_rel != 1 || c_x64 != 1 || c_arm != 1) {
    printf "ERROR: PKGBUILD replacement mismatch (pkgver=%d pkgrel=%d x86_64=%d aarch64=%d)\n", c_ver, c_rel, c_x64, c_arm > "/dev/stderr"
    exit 1
  }
}
' "$PKGBUILD_FILE" > "$TMP_DIR/PKGBUILD"

awk \
  -v ver="$VERSION" \
  -v mac_arm="$SUM_MACOS_ARM64" \
  -v mac_x64="$SUM_MACOS_X86_64" \
  -v lin_x64="$SUM_LINUX_X86_64" \
  -v lin_arm="$SUM_LINUX_AARCH64" \
'
BEGIN { pending = ""; c_ver = 0; c_mac_arm = 0; c_mac_x64 = 0; c_lin_x64 = 0; c_lin_arm = 0 }
{
  if ($0 ~ /^[[:space:]]*version[[:space:]]*=[[:space:]]*"[^"]+";[[:space:]]*$/) {
    sub(/"[^"]+"/, "\"" ver "\""); c_ver++; print; next
  }
  if (index($0, "handfest-macos-arm64.tar.gz") > 0) { pending = "mac_arm"; print; next }
  if (index($0, "handfest-macos-x86_64.tar.gz") > 0) { pending = "mac_x64"; print; next }
  if (index($0, "handfest-linux-x86_64.tar.gz") > 0) { pending = "lin_x64"; print; next }
  if (index($0, "handfest-linux-aarch64.tar.gz") > 0) { pending = "lin_arm"; print; next }
  if (pending != "" && $0 ~ /^[[:space:]]*sha256[[:space:]]*=[[:space:]]*"[^"]+";[[:space:]]*$/) {
    if (pending == "mac_arm") { sub(/"[^"]+"/, "\"" mac_arm "\""); c_mac_arm++ }
    else if (pending == "mac_x64") { sub(/"[^"]+"/, "\"" mac_x64 "\""); c_mac_x64++ }
    else if (pending == "lin_x64") { sub(/"[^"]+"/, "\"" lin_x64 "\""); c_lin_x64++ }
    else if (pending == "lin_arm") { sub(/"[^"]+"/, "\"" lin_arm "\""); c_lin_arm++ }
    pending = ""; print; next
  }
  pending = ""; print
}
END {
  if (c_ver != 1 || c_mac_arm != 1 || c_mac_x64 != 1 || c_lin_x64 != 1 || c_lin_arm != 1) {
    printf "ERROR: flake.nix replacement mismatch (ver=%d mac_arm=%d mac_x64=%d lin_x64=%d lin_arm=%d)\n", c_ver, c_mac_arm, c_mac_x64, c_lin_x64, c_lin_arm > "/dev/stderr"
    exit 1
  }
}
' "$FLAKE_FILE" > "$TMP_DIR/flake.nix"

# Verify all 3 target parent directories are writable before staging any replacement.
HB_DIR="$(dirname -- "$HOMEBREW_FILE")"
PK_DIR="$(dirname -- "$PKGBUILD_FILE")"
FL_DIR="$(dirname -- "$FLAKE_FILE")"
for d in "$HB_DIR" "$PK_DIR" "$FL_DIR"; do
  if [[ ! -d "$d" || ! -w "$d" ]]; then
    echo "ERROR: target manifest directory is not writable: $d" >&2
    exit 1
  fi
done

file_mode_octal() {
  local target="$1"
  local mode=""
  if mode="$(stat -c '%a' "$target" 2>/dev/null)" && [[ "$mode" =~ ^[0-7]{3,4}$ ]]; then
    printf '%s\n' "$mode"
    return 0
  fi
  if mode="$(stat -f '%Lp' "$target" 2>/dev/null)" && [[ "$mode" =~ ^[0-7]{3,4}$ ]]; then
    printf '%s\n' "$mode"
    return 0
  fi
  echo "ERROR: failed to determine file mode for: $target" >&2
  return 1
}

MODE_HB="$(file_mode_octal "$HOMEBREW_FILE")"
MODE_PK="$(file_mode_octal "$PKGBUILD_FILE")"
MODE_FL="$(file_mode_octal "$FLAKE_FILE")"

# Stage all 3 same-filesystem replacement files and same-filesystem rollback backups
# before moving any target into place so a mid-commit failure atomically rolls back.
# Preserve each manifest's original file mode so restrictive permissions (e.g. 0600)
# are never widened on commit or rollback.
STAGE_HB="$(mktemp "${HB_DIR}/.handfest.rb.tmp.XXXXXX")"
STAGE_PK="$(mktemp "${PK_DIR}/.PKGBUILD.tmp.XXXXXX")"
STAGE_FL="$(mktemp "${FL_DIR}/.flake.nix.tmp.XXXXXX")"
BACKUP_HB="$(mktemp "${HB_DIR}/.handfest.rb.bak.XXXXXX")"
BACKUP_PK="$(mktemp "${PK_DIR}/.PKGBUILD.bak.XXXXXX")"

cp -- "$HOMEBREW_FILE" "$BACKUP_HB"
cp -- "$PKGBUILD_FILE" "$BACKUP_PK"
chmod "$MODE_HB" "$BACKUP_HB"
chmod "$MODE_PK" "$BACKUP_PK"

cp -- "$TMP_DIR/handfest.rb" "$STAGE_HB"
cp -- "$TMP_DIR/PKGBUILD" "$STAGE_PK"
cp -- "$TMP_DIR/flake.nix" "$STAGE_FL"
chmod "$MODE_HB" "$STAGE_HB"
chmod "$MODE_PK" "$STAGE_PK"
chmod "$MODE_FL" "$STAGE_FL"

if ! mv -f -- "$STAGE_HB" "$HOMEBREW_FILE"; then
  echo "ERROR: failed to commit ${HOMEBREW_FILE}; no manifests were modified" >&2
  exit 1
fi
STAGE_HB=""

if ! mv -f -- "$STAGE_PK" "$PKGBUILD_FILE"; then
  echo "ERROR: failed to commit ${PKGBUILD_FILE}; rolling back ${HOMEBREW_FILE}" >&2
  if mv -f -- "$BACKUP_HB" "$HOMEBREW_FILE"; then
    BACKUP_HB=""
  else
    echo "ERROR: rollback of ${HOMEBREW_FILE} failed" >&2
  fi
  exit 1
fi
STAGE_PK=""

if ! mv -f -- "$STAGE_FL" "$FLAKE_FILE"; then
  echo "ERROR: failed to commit ${FLAKE_FILE}; rolling back ${PKGBUILD_FILE} and ${HOMEBREW_FILE}" >&2
  if mv -f -- "$BACKUP_PK" "$PKGBUILD_FILE"; then
    BACKUP_PK=""
  else
    echo "ERROR: rollback of ${PKGBUILD_FILE} failed" >&2
  fi
  if mv -f -- "$BACKUP_HB" "$HOMEBREW_FILE"; then
    BACKUP_HB=""
  else
    echo "ERROR: rollback of ${HOMEBREW_FILE} failed" >&2
  fi
  exit 1
fi
STAGE_FL=""

echo "Updated packaging manifests to v${VERSION} from ${SUMS_FILE}"

#!/usr/bin/env bash
# Portable (Bash 3.2+ compatible for macOS & Linux) guardrailed Handfest release installer.
# Copies caller tarball/sums into a private temp dir before hashing & extraction,
# verifies SHA256SUMS via packaging/lib/checksums.sh, hardens --handfest-home (0700,
# stripping setuid/setgid/sticky) before modifying --bin-dir, atomically installs all 5
# binaries (0755) with rollback on rename failure, and prints topology-tailored next steps.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=lib/checksums.sh
source "$SCRIPT_DIR/lib/checksums.sh"

REPO_URL_BASE="https://github.com/feedback-loop-ai/handfest/releases"
BINARIES=(handfest handfest-approver handfest-mcp handfest-exec handfest-http)
DOCTOR_TOOLS=(tmux zenity osascript ssh-keygen fido2-assert gpg pkcs11-tool systemctl)

usage() {
  cat >&2 <<'USAGE'
Usage: install-release.sh [options]

Install mode (choose exactly one source unless --check-only is given):
  --tarball <path>          Local release .tar.gz tarball (requires --sums)
  --sums <path>             Local SHA256SUMS file (requires --tarball)
  --version <vX.Y.Z|latest> Download release tarball & SHA256SUMS from GitHub Releases

Paths & modes:
  --bin-dir <dir>           Target binary directory (default: ~/.local/bin)
  --handfest-home <dir>     Target Handfest home directory (default: ~/.handfest)
  --check-only              Run preflight doctor and print tailored next steps without installing
  -h, --help                Show this help text
USAGE
  exit 2
}

detect_platform() {
  local raw_os raw_arch
  raw_os="$(uname -s)"
  raw_arch="$(uname -m)"
  case "$raw_os" in
    Linux) OS_KIND="linux" ;;
    Darwin) OS_KIND="macos" ;;
    *) echo "ERROR: unsupported operating system: ${raw_os}" >&2; exit 1 ;;
  esac
  case "${OS_KIND}:${raw_arch}" in
    linux:x86_64|linux:amd64) ARCH_KIND="x86_64" ;;
    linux:aarch64|linux:arm64) ARCH_KIND="aarch64" ;;
    macos:arm64|macos:aarch64) ARCH_KIND="arm64" ;;
    macos:x86_64) ARCH_KIND="x86_64" ;;
    *) echo "ERROR: unsupported architecture '${raw_arch}' for OS '${OS_KIND}'" >&2; exit 1 ;;
  esac
  PLATFORM="${OS_KIND}-${ARCH_KIND}"
}

detect_topology() {
  IS_WSL=0; IS_SSH=0; IS_HEADLESS=0
  if [[ "$OS_KIND" == "linux" && -r /proc/version ]] && grep -qiE 'microsoft|wsl' /proc/version; then
    IS_WSL=1
  fi
  if [[ -n "${SSH_CONNECTION:-}" || -n "${SSH_CLIENT:-}" || -n "${SSH_TTY:-}" ]]; then
    IS_SSH=1
  fi
  if [[ "$OS_KIND" == "linux" && -z "${DISPLAY:-}" && -z "${WAYLAND_DISPLAY:-}" ]]; then
    IS_HEADLESS=1
  fi
  if [[ "$IS_WSL" -eq 1 ]]; then
    TOPOLOGY="wsl2"
  elif [[ "$IS_SSH" -eq 1 || "$IS_HEADLESS" -eq 1 ]]; then
    TOPOLOGY="ssh-headless"
  elif [[ "$OS_KIND" == "macos" ]]; then
    TOPOLOGY="macos-desktop"
  else
    TOPOLOGY="linux-desktop"
  fi
}

validate_managed_dir_path() {
  local flag_name="$1" raw_path="$2" out_var="$3"
  if [[ -z "$raw_path" ]]; then
    echo "ERROR: invalid ${flag_name}: path must not be empty" >&2
    exit 1
  fi
  local norm="$raw_path"
  while [[ "$norm" != "/" && "$norm" == */ ]]; do
    norm="${norm%/}"
  done
  if [[ "$norm" == "/" ]]; then
    echo "ERROR: refusing root directory for ${flag_name}: ${raw_path}" >&2
    exit 1
  fi
  local abs="$norm"
  if [[ "$abs" != /* ]]; then
    abs="${PWD%/}/${abs}"
  fi
  local rest="${abs#/}" walk="" seg=""
  while [[ -n "$rest" ]]; do
    if [[ "$rest" == */* ]]; then
      seg="${rest%%/*}"
      rest="${rest#*/}"
    else
      seg="$rest"
      rest=""
    fi
    [[ -z "$seg" || "$seg" == "." ]] && continue
    if [[ "$seg" == ".." ]]; then
      walk="${walk%/*}"
      continue
    fi
    walk="${walk}/${seg}"
    if [[ -L "$walk" ]]; then
      echo "ERROR: refusing symlink component in ${flag_name}: ${walk}" >&2
      exit 1
    fi
    if [[ -e "$walk" && ! -d "$walk" ]]; then
      echo "ERROR: non-directory path component in ${flag_name}: ${walk}" >&2
      exit 1
    fi
  done
  if [[ -z "$walk" || "$walk" == "/" ]]; then
    echo "ERROR: refusing root directory for ${flag_name}: ${raw_path}" >&2
    exit 1
  fi
  local anc="$walk"
  while [[ ! -e "$anc" && "$anc" != "/" ]]; do
    anc="${anc%/*}"
    [[ -n "$anc" ]] || anc="/"
  done
  local anc_phys=""
  anc_phys="$(CDPATH= cd -P -- "$anc" && pwd -P && printf x)"
  anc_phys="${anc_phys%$'\n'x}"
  if [[ "$anc_phys" != "$anc" ]]; then
    echo "ERROR: refusing symlinked ancestor in ${flag_name}: ${raw_path} (${anc} -> ${anc_phys})" >&2
    exit 1
  fi
  printf -v "$out_var" '%s' "$walk"
}

compute_sha256() {
  local target="$1" digest=""
  if command -v sha256sum >/dev/null 2>&1; then
    digest="$(sha256sum -- "$target" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    digest="$(shasum -a 256 -- "$target" | awk '{print $1}')"
  else
    echo "ERROR: neither sha256sum nor shasum found in PATH" >&2
    exit 1
  fi
  if ! [[ "$digest" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: failed to compute valid SHA-256 digest for: $target" >&2
    exit 1
  fi
  printf '%s\n' "$digest"
}

TARGET_SUM_BASENAME=""
EXPECTED_TARBALL_SHA256=""
_install_on_sum_entry() {
  local digest="$1" base_name="$2"
  if [[ "$base_name" == "$TARGET_SUM_BASENAME" ]]; then
    EXPECTED_TARBALL_SHA256="$digest"
  fi
}

verify_tarball_checksum() {
  local staged_tarball="$1" expected_basename="$2" staged_sums="$3"
  if [[ ! -f "$staged_tarball" || ! -r "$staged_tarball" ]]; then
    echo "ERROR: staged tarball is not readable: $staged_tarball" >&2
    exit 1
  fi
  TARGET_SUM_BASENAME="$expected_basename"
  EXPECTED_TARBALL_SHA256=""
  parse_sha256sums_strict "$staged_sums" _install_on_sum_entry
  if [[ -z "$EXPECTED_TARBALL_SHA256" ]]; then
    echo "ERROR: SHA256SUMS does not contain an entry for ${expected_basename}" >&2
    exit 1
  fi
  local actual
  actual="$(compute_sha256 "$staged_tarball")"
  if [[ "$actual" != "$EXPECTED_TARBALL_SHA256" ]]; then
    echo "ERROR: SHA-256 checksum mismatch for ${expected_basename} (expected ${EXPECTED_TARBALL_SHA256}, got ${actual})" >&2
    exit 1
  fi
}

validate_version_arg() {
  local version_arg="$1"
  if [[ "$version_arg" == "latest" ]]; then
    DOWNLOAD_BASE_URL="${REPO_URL_BASE}/latest/download"
    return 0
  fi
  local clean_ver="${version_arg#v}"
  if ! [[ "$clean_ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "ERROR: invalid --version value (expected vX.Y.Z or latest): ${version_arg}" >&2
    exit 1
  fi
  DOWNLOAD_BASE_URL="${REPO_URL_BASE}/download/v${clean_ver}"
}

download_release_assets() {
  local out_archive="$1" out_sums="$2"
  if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: required tool not found in PATH for --version downloads: curl" >&2
    exit 1
  fi
  TARBALL_BASENAME="handfest-${PLATFORM}.tar.gz"
  curl -fsSL "${DOWNLOAD_BASE_URL}/SHA256SUMS" -o "$out_sums"
  curl -fsSL "${DOWNLOAD_BASE_URL}/${TARBALL_BASENAME}" -o "$out_archive"
}

extract_verified_binaries() {
  local staged_tarball="$1" extract_dir="$2"
  if ! command -v tar >/dev/null 2>&1; then
    echo "ERROR: required tool not found in PATH: tar" >&2
    exit 1
  fi
  local listing entry
  listing="$(tar -tzf "$staged_tarball")"
  while IFS= read -r entry; do
    [[ -n "$entry" ]] || continue
    if [[ "$entry" == /* || "$entry" == ".." || "$entry" == ../* || "$entry" == */.. || "$entry" == */../* ]]; then
      echo "ERROR: refusing to extract unsafe archive path: ${entry}" >&2
      exit 1
    fi
  done <<< "$listing"
  mkdir -p -- "$extract_dir"
  tar -xzf "$staged_tarball" -C "$extract_dir" "${BINARIES[@]}"
  local b
  for b in "${BINARIES[@]}"; do
    if [[ -L "${extract_dir}/${b}" || ! -f "${extract_dir}/${b}" ]]; then
      echo "ERROR: expected regular binary '${b}' missing or symlinked after extraction" >&2
      exit 1
    fi
  done
}

setup_handfest_home() {
  local hf_home="$1" hf_state="${1}/state" _checked=""
  validate_managed_dir_path "--handfest-home" "$hf_home" _checked
  validate_managed_dir_path "--handfest-home/state" "$hf_state" _checked
  mkdir -p -- "$hf_home" "$hf_state"
  validate_managed_dir_path "--handfest-home" "$hf_home" _checked
  validate_managed_dir_path "--handfest-home/state" "$hf_state" _checked
  chmod g-s,u-s,o-t,u=rwx,go= "$hf_home" "$hf_state"
}

install_staged_binaries() {
  local extract_dir="$1" bin_dir="$2" _checked=""
  validate_managed_dir_path "--bin-dir" "$bin_dir" _checked
  mkdir -p -- "$bin_dir"
  validate_managed_dir_path "--bin-dir" "$bin_dir" _checked
  if [[ ! -d "$bin_dir" || ! -w "$bin_dir" ]]; then
    echo "ERROR: --bin-dir is not a writable directory: ${bin_dir}" >&2
    exit 1
  fi
  local b tmp_path bak_path
  STAGED_BINS=()
  BACKUP_BINS=()
  HAD_PREV=()
  for b in "${BINARIES[@]}"; do
    if [[ -L "${bin_dir}/${b}" ]]; then
      echo "ERROR: refusing symlink installation target: ${bin_dir}/${b}" >&2
      exit 1
    fi
    if [[ -d "${bin_dir}/${b}" ]]; then
      echo "ERROR: installation target is a directory: ${bin_dir}/${b}" >&2
      exit 1
    fi
    if [[ -e "${bin_dir}/${b}" && ! -f "${bin_dir}/${b}" ]]; then
      echo "ERROR: refusing non-regular installation target: ${bin_dir}/${b}" >&2
      exit 1
    fi
    tmp_path="$(mktemp "${bin_dir}/.${b}.tmp.XXXXXX")"
    STAGED_BINS+=("$tmp_path")
    cp -- "${extract_dir}/${b}" "$tmp_path"
    chmod 0755 "$tmp_path"
    if [[ -e "${bin_dir}/${b}" ]]; then
      bak_path="$(mktemp "${bin_dir}/.${b}.bak.XXXXXX")"
      BACKUP_BINS+=("$bak_path")
      cp -p -- "${bin_dir}/${b}" "$bak_path"
      HAD_PREV+=("1")
    else
      BACKUP_BINS+=("")
      HAD_PREV+=("0")
    fi
  done
  local idx=0 installed_count=0 r rb
  for b in "${BINARIES[@]}"; do
    if ! mv -f -- "${STAGED_BINS[$idx]}" "${bin_dir}/${b}"; then
      echo "ERROR: failed to install ${bin_dir}/${b}; rolling back previously installed binaries" >&2
      for ((r = installed_count - 1; r >= 0; r--)); do
        rb="${BINARIES[$r]}"
        if [[ "${HAD_PREV[$r]}" == "1" ]]; then
          if mv -f -- "${BACKUP_BINS[$r]}" "${bin_dir}/${rb}"; then
            BACKUP_BINS[$r]=""
          else
            echo "ERROR: rollback failed for ${bin_dir}/${rb}; preserved backup at ${BACKUP_BINS[$r]}" >&2
            BACKUP_BINS[$r]=""
          fi
        else
          rm -f -- "${bin_dir}/${rb}" || true
        fi
      done
      exit 1
    fi
    STAGED_BINS[$idx]=""
    installed_count=$((installed_count + 1))
    idx=$((idx + 1))
  done
}

print_doctor_report() {
  local bin_dir="$1" hf_home="$2"
  echo "=== Handfest Release Installer Doctor ==="
  echo "  Platform:       ${PLATFORM} (os=${OS_KIND}, arch=${ARCH_KIND})"
  echo "  Topology:       ${TOPOLOGY} (wsl2=${IS_WSL}, ssh=${IS_SSH}, headless=${IS_HEADLESS})"
  echo "  Binary dir:     ${bin_dir}"
  echo "  Handfest home:  ${hf_home}"
  echo "  Detected prompt & YubiKey tools:"
  local tool status
  for tool in "${DOCTOR_TOOLS[@]}"; do
    if command -v "$tool" >/dev/null 2>&1; then status="found"; else status="missing"; fi
    printf '    %-14s %s\n' "$tool" "$status"
  done
  echo ""
  echo "Next steps (${TOPOLOGY}):"
  echo "  1. Ensure ${bin_dir} is on your PATH:"
  echo "       export PATH=\"${bin_dir}:\$PATH\""
  echo "  2. Initialize your local principal and agent keys (0700 home, 0600 keys):"
  echo "       # Hardware SSH-SK / YubiKey public key:"
  echo "       HANDFEST_HOME=\"${hf_home}\" handfest init --principal-name <you> --agent-name <agent> --ssh-key ~/.ssh/id_ed25519_sk.pub"
  echo "       # Or local Ed25519 key:"
  echo "       handfest keygen --out \"${hf_home}/human.key.json\" && HANDFEST_HOME=\"${hf_home}\" handfest init --principal-name <you> --agent-name <agent> --key \"${hf_home}/human.key.json\""
  case "$TOPOLOGY" in
    linux-desktop)
      echo "  3. Interactive approvals: --prompt auto uses zenity when a display is set, otherwise a popup in an attached tmux client."
      echo "  4. Optional daemon: enable the handfest-approver systemd user unit with systemctl --user."
      echo "  5. Optional hardware keys: install fido2-assert, pkcs11-tool, or gpg for YubiKey/FIDO2 signing."
      ;;
    macos-desktop)
      echo "  3. Interactive approvals: --prompt auto always uses osascript dialogs. Pass --prompt tmux for tmux popups."
      echo "  4. Optional hardware keys: configure ssh-keygen (sk-ed25519) or fido2-assert for YubiKey/FIDO2 signing."
      ;;
    ssh-headless)
      echo "  3. Remote SSH approvals: run inside tmux for interactive popup prompts, OR keep signing keys"
      echo "     strictly on your local workstation and forward the approver socket over SSH RemoteForward:"
      echo "       ssh -R /run/user/<remote-uid>/handfest-approver.sock:\$HOME/.handfest/state/approver.sock <host>"
      ;;
    wsl2)
      echo "  3. WSL2 YubiKey / FIDO2 passthrough: attach your USB security key from Windows with usbipd-win:"
      echo "       usbipd list && usbipd attach --wsl --busid <BUSID>"
      echo "  4. Interactive approvals: --prompt auto uses zenity when WSLg sets a display. Install zenity, or pass --prompt tmux inside tmux."
      ;;
  esac
}

TARBALL_PATH=""
TARBALL_SET=0
SUMS_PATH=""
SUMS_SET=0
VERSION_ARG=""
VERSION_SET=0
DOWNLOAD_BASE_URL=""
BIN_DIR="${HOME}/.local/bin"
HANDFEST_HOME_DIR="${HOME}/.handfest"
CHECK_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tarball) [[ $# -ge 2 ]] || usage; TARBALL_PATH="$2"; TARBALL_SET=1; shift 2 ;;
    --sums) [[ $# -ge 2 ]] || usage; SUMS_PATH="$2"; SUMS_SET=1; shift 2 ;;
    --version) [[ $# -ge 2 ]] || usage; VERSION_ARG="$2"; VERSION_SET=1; shift 2 ;;
    --bin-dir) [[ $# -ge 2 ]] || usage; BIN_DIR="$2"; shift 2 ;;
    --handfest-home) [[ $# -ge 2 ]] || usage; HANDFEST_HOME_DIR="$2"; shift 2 ;;
    --check-only) CHECK_ONLY=1; shift ;;
    -h|--help) usage ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage ;;
  esac
done

validate_managed_dir_path "--bin-dir" "$BIN_DIR" BIN_DIR
validate_managed_dir_path "--handfest-home" "$HANDFEST_HOME_DIR" HANDFEST_HOME_DIR
HANDFEST_STATE_DIR=""
validate_managed_dir_path "--handfest-home/state" "${HANDFEST_HOME_DIR}/state" HANDFEST_STATE_DIR

detect_platform
detect_topology

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  print_doctor_report "$BIN_DIR" "$HANDFEST_HOME_DIR"
  exit 0
fi

# The Linux binaries need glibc 2.39. Refuse an older or unknown C library before any change.
if [[ "$OS_KIND" == "linux" ]]; then
  GLIBC="$(getconf GNU_LIBC_VERSION 2>/dev/null || true)"
  if [[ ! "$GLIBC" =~ ^glibc\ ([0-9]+)\.([0-9]+) ]] \
    || (( BASH_REMATCH[1] * 1000 + BASH_REMATCH[2] < 2039 )); then
    echo "ERROR: Handfest needs glibc 2.39 or newer, found: ${GLIBC:-no glibc}" >&2
    exit 1
  fi
fi

if [[ "$VERSION_SET" -eq 1 && ( "$TARBALL_SET" -eq 1 || "$SUMS_SET" -eq 1 ) ]]; then
  echo "ERROR: --version cannot be combined with --tarball or --sums" >&2
  exit 2
fi
if [[ "$VERSION_SET" -eq 0 ]]; then
  if [[ -z "$TARBALL_PATH" || -z "$SUMS_PATH" ]]; then
    echo "ERROR: specify either --version <vX.Y.Z|latest> OR both --tarball <path> and --sums <path>" >&2
    exit 2
  fi
else
  validate_version_arg "$VERSION_ARG"
fi

STAGED_BINS=()
BACKUP_BINS=()
HAD_PREV=()
TMP_DIR=""
cleanup() {
  local f
  for f in ${STAGED_BINS[@]+"${STAGED_BINS[@]}"}; do
    [[ -z "$f" ]] || rm -f -- "$f"
  done
  for f in ${BACKUP_BINS[@]+"${BACKUP_BINS[@]}"}; do
    [[ -z "$f" ]] || rm -f -- "$f"
  done
  [[ -z "$TMP_DIR" ]] || rm -rf -- "$TMP_DIR"
}
TMP_DIR="$(mktemp -d)"
trap cleanup EXIT
TMP_DIR_ABS="$(CDPATH= cd -- "$TMP_DIR" && pwd -P && printf x)"
TMP_DIR="${TMP_DIR_ABS%$'\n'x}"
chmod -- g-s,u-s,o-t,u=rwx,go= "$TMP_DIR"

STAGED_ARCHIVE="${TMP_DIR}/archive.tar.gz"
STAGED_SUMS="${TMP_DIR}/SHA256SUMS"
TARBALL_BASENAME=""

if [[ "$VERSION_SET" -eq 1 ]]; then
  download_release_assets "$STAGED_ARCHIVE" "$STAGED_SUMS"
else
  if [[ ! -f "$TARBALL_PATH" || ! -r "$TARBALL_PATH" ]]; then
    echo "ERROR: tarball is not readable: $TARBALL_PATH" >&2
    exit 1
  fi
  if [[ ! -f "$SUMS_PATH" || ! -r "$SUMS_PATH" ]]; then
    echo "ERROR: SHA256SUMS file is not readable: $SUMS_PATH" >&2
    exit 1
  fi
  TARBALL_BASENAME="$(basename -- "$TARBALL_PATH")"
  cp -- "$TARBALL_PATH" "$STAGED_ARCHIVE"
  cp -- "$SUMS_PATH" "$STAGED_SUMS"
fi

verify_tarball_checksum "$STAGED_ARCHIVE" "$TARBALL_BASENAME" "$STAGED_SUMS"
extract_verified_binaries "$STAGED_ARCHIVE" "${TMP_DIR}/extract"
setup_handfest_home "$HANDFEST_HOME_DIR"
install_staged_binaries "${TMP_DIR}/extract" "$BIN_DIR"

echo "Installed 5 verified Handfest binaries to ${BIN_DIR} (0755) and secured ${HANDFEST_HOME_DIR} (0700)."
print_doctor_report "$BIN_DIR" "$HANDFEST_HOME_DIR"

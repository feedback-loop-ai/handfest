#!/usr/bin/env bash
# Builds a GPG-signed DNF/RPM repository (createrepo_c + repomd.xml.asc + handfest.repo)
# from pre-built attested .rpm packages without mutating the attested .rpm payloads.
# Security invariant: GPG passphrase is read strictly from stdin (`--passphrase-fd 0`), never argv.
# Requires python3 for fail-closed path guards (packaging/lib/repo-path-guard.sh).

set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: build-repo.sh --rpm-dir <dir> --out-dir <dir> --gpg-key <id> [options]

Required:
  --rpm-dir <dir>           Directory containing pre-built .rpm packages
  --out-dir <dir>           Output RPM repository root (e.g. site/rpm)
  --gpg-key <key-id>        GPG signing key fingerprint or ID in active GNUPGHOME

Optional:
  --passphrase-env <NAME>   Name of environment variable holding GPG passphrase (piped on stdin)
  --base-url <url>          Repository baseurl written into handfest.repo
                            (default: https://feedback-loop-ai.github.io/handfest/rpm/)
  --keyring-url <url>       GPG public key URL written into handfest.repo
                            (default: https://feedback-loop-ai.github.io/handfest/handfest-archive-keyring.asc)
  --keyring-out <path>      Optional path to export ASCII-armored public signing key
USAGE
  exit 2
}

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=../lib/repo-path-guard.sh
source "$SCRIPT_DIR/../lib/repo-path-guard.sh"

validate_https_url() {
  local flag_name="$1"
  local url="$2"
  # Reject empty values, non-HTTPS schemes, whitespace, CR/LF, and any control characters
  # so untrusted URLs cannot inject INI keys into handfest.repo.
  if ! LC_ALL=C test -n "$url"; then
    echo "ERROR: ${flag_name} must not be empty" >&2
    exit 1
  fi
  if [[ "$url" == *$'\n'* || "$url" == *$'\r'* ]]; then
    echo "ERROR: ${flag_name} must not contain newline or carriage-return characters" >&2
    exit 1
  fi
  if ! LC_ALL=C bash -c '[[ "$1" =~ ^https://[^[:space:][:cntrl:]/]+(/[^[:space:][:cntrl:]]*)?$ ]]' _ "$url"; then
    echo "ERROR: ${flag_name} must be a single-line https:// URL with no whitespace or control characters" >&2
    exit 1
  fi
}

RPM_DIR=""
OUT_DIR=""
GPG_KEY=""
PASSPHRASE_ENV=""
BASE_URL="https://feedback-loop-ai.github.io/handfest/rpm/"
KEYRING_URL="https://feedback-loop-ai.github.io/handfest/handfest-archive-keyring.asc"
KEYRING_OUT=""
KEYRING_OUT_SET=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rpm-dir) [[ $# -ge 2 ]] || usage; RPM_DIR="$2"; shift 2 ;;
    --out-dir) [[ $# -ge 2 ]] || usage; OUT_DIR="$2"; shift 2 ;;
    --gpg-key) [[ $# -ge 2 ]] || usage; GPG_KEY="$2"; shift 2 ;;
    --passphrase-env) [[ $# -ge 2 ]] || usage; PASSPHRASE_ENV="$2"; shift 2 ;;
    --base-url) [[ $# -ge 2 ]] || usage; BASE_URL="$2"; shift 2 ;;
    --keyring-url) [[ $# -ge 2 ]] || usage; KEYRING_URL="$2"; shift 2 ;;
    --keyring-out) [[ $# -ge 2 ]] || usage; KEYRING_OUT="$2"; KEYRING_OUT_SET=1; shift 2 ;;
    -h|--help) usage ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$RPM_DIR" && -n "$OUT_DIR" && -n "$GPG_KEY" ]] || usage

if [[ "$KEYRING_OUT_SET" -eq 1 && -z "$KEYRING_OUT" ]]; then
  echo "ERROR: --keyring-out must not be empty" >&2
  exit 1
fi

validate_https_url "--base-url" "$BASE_URL"
validate_https_url "--keyring-url" "$KEYRING_URL"

if [[ ! -d "$RPM_DIR" ]]; then
  echo "ERROR: --rpm-dir does not exist or is not a directory: $RPM_DIR" >&2
  exit 1
fi

PASSPHRASE=""
if [[ -n "$PASSPHRASE_ENV" ]]; then
  if ! [[ "$PASSPHRASE_ENV" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    echo "ERROR: invalid --passphrase-env identifier: $PASSPHRASE_ENV" >&2
    exit 1
  fi
  PASSPHRASE="${!PASSPHRASE_ENV:-}"
fi

shopt -s nullglob
RPMS=("$RPM_DIR"/*.rpm)
shopt -u nullglob

guard_destructive_out_dir "--rpm-dir" "$RPM_DIR" "$OUT_DIR" ${RPMS[@]+"${RPMS[@]}"}
OUT_DIR="$OUT_DIR_REAL"

if [[ "$KEYRING_OUT_SET" -eq 1 ]]; then
  KEYRING_OUT_REAL=""
  validate_safe_keyring_out_into KEYRING_OUT_REAL "$KEYRING_OUT" "$OUT_DIR_REAL" "--rpm-dir" "$RPM_DIR" ${RPMS[@]+"${RPMS[@]}"} || exit 1
  KEYRING_OUT="$KEYRING_OUT_REAL"
fi

# python3 is required for fail-closed path guards (packaging/lib/repo-path-guard.sh).
for tool in python3 createrepo_c gpg; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool not found in PATH: $tool" >&2
    exit 1
  fi
done

if [[ "${#RPMS[@]}" -eq 0 ]]; then
  echo "ERROR: no .rpm files found in $RPM_DIR" >&2
  exit 1
fi

if [[ -L "$OUT_DIR" ]]; then
  echo "ERROR: refusing symlinked --out-dir: $OUT_DIR" >&2
  exit 1
fi
rm -rf -- "$OUT_DIR"
mkdir -p -- "$OUT_DIR/packages"
cp -- "${RPMS[@]}" "$OUT_DIR/packages/"

createrepo_c --checksum sha256 "$OUT_DIR"

REPOMD="$OUT_DIR/repodata/repomd.xml"
if [[ ! -f "$REPOMD" ]]; then
  echo "ERROR: createrepo_c did not produce $REPOMD" >&2
  exit 1
fi

# Sign repomd.xml using --passphrase-fd 0 (never passing passphrase on argv).
printf '%s\n' "$PASSPHRASE" | gpg \
  --batch --yes \
  --pinentry-mode loopback \
  --passphrase-fd 0 \
  --digest-algo SHA256 \
  -u "$GPG_KEY" \
  --detach-sign --armor \
  -o "${REPOMD}.asc" \
  -- "$REPOMD"

# Package payloads are verified by DNF against SHA-256 digests inside GPG-signed
# repomd.xml/primary.xml (`repo_gpgcheck=1`), keeping .rpm files byte-for-byte
# identical to the GitHub Build Provenance attested release assets.
cat <<REPO > "$OUT_DIR/handfest.repo"
[handfest]
name=Handfest Repository
baseurl=${BASE_URL}
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=${KEYRING_URL}
REPO

if [[ "$KEYRING_OUT_SET" -eq 1 ]]; then
  export_gpg_public_keyring "$GPG_KEY" "$KEYRING_OUT" "$OUT_DIR_REAL" "$RPM_DIR" ${RPMS[@]+"${RPMS[@]}"} || exit 1
fi

echo "RPM repository built and signed at $OUT_DIR (${#RPMS[@]} packages)"

#!/usr/bin/env bash
# Builds a GPG-signed APT repository (pool + Packages/Packages.gz + Release + Release.gpg + InRelease)
# from pre-built attested .deb packages.
# Security invariant: GPG passphrase is read strictly from stdin (`--passphrase-fd 0`), never argv.
# Requires python3 for fail-closed path guards (packaging/lib/repo-path-guard.sh).

set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: build-repo.sh --deb-dir <dir> --out-dir <dir> --gpg-key <id> [options]

Required:
  --deb-dir <dir>           Directory containing pre-built .deb packages
  --out-dir <dir>           Output APT repository root (e.g. site/apt)
  --gpg-key <key-id>        GPG signing key fingerprint or ID in active GNUPGHOME

Optional:
  --passphrase-env <NAME>   Name of environment variable holding GPG passphrase (piped on stdin)
  --keyring-out <path>      Export ASCII-armored public signing key to <path>
  --valid-days <N>          Release Valid-Until window in days (default: 90)
USAGE
  exit 2
}

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=../lib/repo-path-guard.sh
source "$SCRIPT_DIR/../lib/repo-path-guard.sh"

DEB_DIR=""
OUT_DIR=""
GPG_KEY=""
PASSPHRASE_ENV=""
KEYRING_OUT=""
KEYRING_OUT_SET=0
VALID_DAYS="90"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deb-dir) [[ $# -ge 2 ]] || usage; DEB_DIR="$2"; shift 2 ;;
    --out-dir) [[ $# -ge 2 ]] || usage; OUT_DIR="$2"; shift 2 ;;
    --gpg-key) [[ $# -ge 2 ]] || usage; GPG_KEY="$2"; shift 2 ;;
    --passphrase-env) [[ $# -ge 2 ]] || usage; PASSPHRASE_ENV="$2"; shift 2 ;;
    --keyring-out) [[ $# -ge 2 ]] || usage; KEYRING_OUT="$2"; KEYRING_OUT_SET=1; shift 2 ;;
    --valid-days) [[ $# -ge 2 ]] || usage; VALID_DAYS="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$DEB_DIR" && -n "$OUT_DIR" && -n "$GPG_KEY" ]] || usage

if [[ "$KEYRING_OUT_SET" -eq 1 && -z "$KEYRING_OUT" ]]; then
  echo "ERROR: --keyring-out must not be empty" >&2
  exit 1
fi

if [[ ! -d "$DEB_DIR" ]]; then
  echo "ERROR: --deb-dir does not exist or is not a directory: $DEB_DIR" >&2
  exit 1
fi

if ! [[ "$VALID_DAYS" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: --valid-days must be a positive integer, got: $VALID_DAYS" >&2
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
DEBS=("$DEB_DIR"/*.deb)
shopt -u nullglob

guard_destructive_out_dir "--deb-dir" "$DEB_DIR" "$OUT_DIR" ${DEBS[@]+"${DEBS[@]}"}
OUT_DIR="$OUT_DIR_REAL"

if [[ "$KEYRING_OUT_SET" -eq 1 ]]; then
  KEYRING_OUT_REAL=""
  validate_safe_keyring_out_into KEYRING_OUT_REAL "$KEYRING_OUT" "$OUT_DIR_REAL" "--deb-dir" "$DEB_DIR" ${DEBS[@]+"${DEBS[@]}"} || exit 1
  KEYRING_OUT="$KEYRING_OUT_REAL"
fi

# python3 is required for fail-closed path guards (packaging/lib/repo-path-guard.sh).
for tool in python3 dpkg-scanpackages dpkg-deb gpg gzip sha256sum sha512sum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool not found in PATH: $tool" >&2
    exit 1
  fi
done

if [[ "${#DEBS[@]}" -eq 0 ]]; then
  echo "ERROR: no .deb files found in $DEB_DIR" >&2
  exit 1
fi

ARCH_LIST=()
declare -A SEEN_ARCH=()

# Validate Architecture metadata of every .deb BEFORE modifying $OUT_DIR or creating
# any dists/binary-<arch> directories.
for deb in "${DEBS[@]}"; do
  raw_arch="$(dpkg-deb -f -- "$deb" Architecture && printf x)"
  raw_arch="${raw_arch%x}"
  arch="${raw_arch%$'\n'}"
  if ! LC_ALL=C bash -c '[[ "$1" =~ ^[a-z0-9][a-z0-9-]*$ ]]' _ "$arch"; then
    echo "ERROR: invalid Architecture metadata '${arch}' in $deb" >&2
    exit 1
  fi
  if [[ -z "${SEEN_ARCH[$arch]:-}" ]]; then
    SEEN_ARCH[$arch]=1
    ARCH_LIST+=("$arch")
  fi
done

if [[ -L "$OUT_DIR" ]]; then
  echo "ERROR: refusing symlinked --out-dir: $OUT_DIR" >&2
  exit 1
fi
rm -rf -- "$OUT_DIR"
mkdir -p -- "$OUT_DIR/pool/main"

for deb in "${DEBS[@]}"; do
  cp -- "$deb" "$OUT_DIR/pool/main/"
done

mapfile -t SORTED_ARCHES < <(printf '%s\n' "${ARCH_LIST[@]}" | LC_ALL=C sort)

for arch in "${SORTED_ARCHES[@]}"; do
  bin_dir="$OUT_DIR/dists/stable/main/binary-${arch}"
  mkdir -p -- "$bin_dir"
  (
    CDPATH= cd -- "$OUT_DIR_REAL"
    dpkg-scanpackages --multiversion --arch "$arch" pool/main > "dists/stable/main/binary-${arch}/Packages"
  )
  gzip -9 -n -c -- "$bin_dir/Packages" > "$bin_dir/Packages.gz"
done

RELEASE_FILE="$OUT_DIR/dists/stable/Release"
NOW_RFC2822="$(LC_ALL=C date -u -R)"
VALID_UNTIL_RFC2822="$(LC_ALL=C date -u -d "+${VALID_DAYS} days" -R)"
ARCHES_STR="${SORTED_ARCHES[*]}"

{
  echo "Origin: Handfest"
  echo "Label: Handfest"
  echo "Suite: stable"
  echo "Codename: stable"
  echo "Architectures: ${ARCHES_STR}"
  echo "Components: main"
  echo "Description: Signed APT repository for Handfest"
  echo "Date: ${NOW_RFC2822}"
  echo "Valid-Until: ${VALID_UNTIL_RFC2822}"
  echo "SHA256:"
  for arch in "${SORTED_ARCHES[@]}"; do
    for rel in "main/binary-${arch}/Packages" "main/binary-${arch}/Packages.gz"; do
      abs="$OUT_DIR/dists/stable/${rel}"
      digest="$(sha256sum < "$abs" | awk '{print $1}')"
      size="$(wc -c < "$abs" | tr -d '[:space:]')"
      printf ' %s %16s %s\n' "$digest" "$size" "$rel"
    done
  done
  echo "SHA512:"
  for arch in "${SORTED_ARCHES[@]}"; do
    for rel in "main/binary-${arch}/Packages" "main/binary-${arch}/Packages.gz"; do
      abs="$OUT_DIR/dists/stable/${rel}"
      digest="$(sha512sum < "$abs" | awk '{print $1}')"
      size="$(wc -c < "$abs" | tr -d '[:space:]')"
      printf ' %s %16s %s\n' "$digest" "$size" "$rel"
    done
  done
} > "$RELEASE_FILE"

# Sign Release using --passphrase-fd 0 (never passing passphrase on argv).
printf '%s\n' "$PASSPHRASE" | gpg \
  --batch --yes \
  --pinentry-mode loopback \
  --passphrase-fd 0 \
  --digest-algo SHA256 \
  -u "$GPG_KEY" \
  --detach-sign --armor \
  -o "$OUT_DIR/dists/stable/Release.gpg" \
  -- "$RELEASE_FILE"

printf '%s\n' "$PASSPHRASE" | gpg \
  --batch --yes \
  --pinentry-mode loopback \
  --passphrase-fd 0 \
  --digest-algo SHA256 \
  -u "$GPG_KEY" \
  --clearsign \
  -o "$OUT_DIR/dists/stable/InRelease" \
  -- "$RELEASE_FILE"

if [[ "$KEYRING_OUT_SET" -eq 1 ]]; then
  export_gpg_public_keyring "$GPG_KEY" "$KEYRING_OUT" "$OUT_DIR_REAL" "$DEB_DIR" ${DEBS[@]+"${DEBS[@]}"} || exit 1
fi

echo "APT repository built and signed at $OUT_DIR (arches: ${ARCHES_STR}, valid-until: ${VALID_UNTIL_RFC2822})"

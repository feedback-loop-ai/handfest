#!/usr/bin/env bash
# Install the pinned Cargo Deny under <root>: install-cargo-deny.sh <root> [url]
# scripts/cargo-deny-pin.txt fixes its version and the SHA-256 of its crate file. The digest is
# compared before anything is extracted. Run it from the checkout root: rust-toolchain.toml there
# selects the compiler. The optional url is for tests.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || -z "${1:-}" ]]; then
  echo "usage: install-cargo-deny.sh <root> [url]" >&2
  exit 2
fi
if [[ ! -f rust-toolchain.toml || ! -f scripts/cargo-deny-pin.txt ]]; then
  echo "ERROR: run from the checkout root" >&2
  exit 2
fi

read -r VERSION DIGEST < scripts/cargo-deny-pin.txt
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$DIGEST" =~ ^[0-9a-f]{64}$ ]]; then
  echo "ERROR: scripts/cargo-deny-pin.txt must hold one version and one SHA-256" >&2
  exit 1
fi
URL="${2:-https://static.crates.io/crates/cargo-deny/cargo-deny-${VERSION}.crate}"

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
curl -fsSL --proto '=https,file' "$URL" -o "$WORK/cargo-deny.crate"
if ! printf '%s  %s\n' "$DIGEST" "$WORK/cargo-deny.crate" | sha256sum -c - >/dev/null 2>&1; then
  echo "ERROR: the downloaded cargo-deny ${VERSION} does not have the pinned SHA-256" >&2
  exit 1
fi
mkdir "$WORK/source"
tar -xzf "$WORK/cargo-deny.crate" -C "$WORK/source"
cargo install --locked --path "$WORK/source/cargo-deny-${VERSION}" --root "$1"

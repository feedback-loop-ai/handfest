# Handfest Packaging & Distribution

This directory contains the native Linux and macOS packaging definitions, signed repository builders, and release automation helpers for **Handfest** (`feedback-loop-ai/handfest`).

Every package installs all five Handfest binaries:
- `handfest` — mandate CLI (`init`, `fmt`, `keygen`, `keyid`, `sign`, `request`, `revoke`, `preview-revocation`, `verify`, `profile-preflight`, `check`, `audit`, `transition-ledger`, `upgrade-ledger`, `repair-checkpoint`, `replay`)
- `handfest-approver` — out-of-band WYSIWYS signing daemon
- `handfest-mcp` — deterministic MCP stdio Policy Enforcement Point (PEP)
- `handfest-exec` — deterministic command-execution PEP
- `handfest-http` — deterministic HTTP proxy PEP

Linux `.deb` and `.rpm` packages also install the example systemd user unit at `/usr/share/doc/handfest/examples/handfest-approver.service` alongside `LICENSE-MIT` and `LICENSE-APACHE`.

---

## Single-Build Attestation Invariant

Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. [Back up the ledger first](../docs/reference/cli.md#handfest-transition-ledger---ledger-path), and record revocations signed meanwhile before work resumes.

Every distribution channel consumes the **exact same release artifacts** compiled once in the cold-tree `build` job of [`.github/workflows/release.yml`](../.github/workflows/release.yml):

1. Zero build caches are restored (`persist-credentials: false`, `cargo build --release --locked --all-features --bins`).
2. Each platform builds the 5 binaries once and packages `handfest-<platform>.tar.gz` (plus `.deb` and `.rpm` via pinned `nfpm` from the exact same `target/<triple>/release/` directory on Linux).
3. Every archive and package is attested with `actions/attest-build-provenance` before publication.
4. Downstream channels (GitHub Pages APT/DNF repos, Homebrew tap, Arch AUR `handfest-bin`, Nix flake) consume those exact SHA-256-verified attested artifacts and `SHA256SUMS` — they never recompile from source or mutate `.deb`/`.rpm` payloads.
   - Arch AUR (`packaging/aur/PKGBUILD`) sets `options=('!strip' '!debug')` so `makepkg` never strips or modifies the attested release binaries.
   - On NixOS Linux (`flake.nix`), `fetchurl` verifies the exact attested tarball SHA-256 prior to unpacking, and `autoPatchelfHook` then patches only the ELF dynamic linker interpreter path / RPATH for Nix store compatibility (so installed NixOS binaries are patchelf-adapted rather than raw byte-identical to the upstream tarball binaries).

## Linux glibc Baseline

Linux release binaries (`.tar.gz`, `.deb`, `.rpm`, Arch AUR `handfest-bin`, and Homebrew on Linux) are built on `ubuntu-24.04` (`x86_64`) and `ubuntu-24.04-arm` (`aarch64`), establishing a minimum runtime baseline of **glibc `>= 2.39`** (for example Ubuntu 24.04+, Debian 13+, Fedora 40+, or Arch Linux).

Native `.deb` and `.rpm` packages declare explicit minimum dependencies in [`packaging/nfpm.yaml`](nfpm.yaml) (`libc6 (>= 2.39)` for Debian/Ubuntu and `glibc >= 2.39` for RPM distributions) so package managers refuse installation on incompatible older hosts instead of failing at runtime.

---

## Channel Status

The definitions below are checked in, and the offline packaging suite checks them with synthetic artifacts. A channel is available only when both kinds of evidence are recorded for it. Neither has been recorded for any channel, so all six are **unverified**.

| Channel | Target Platforms | Manifest / Builder | Status |
|---|---|---|---|
| GitHub Releases tarballs + `SHA256SUMS` | Linux (`x86_64`, `aarch64`, glibc `>= 2.39`), macOS (`arm64`, `x86_64`) | `.github/workflows/release.yml` | Checked in; availability unverified |
| Debian / Ubuntu signed APT repo (GitHub Pages) | Linux (`amd64`, `arm64`, `libc6 >= 2.39`) | `packaging/nfpm.yaml`, `packaging/apt/build-repo.sh` | Checked in; availability unverified |
| Fedora / RHEL / openSUSE signed DNF repo (GitHub Pages) | Linux (`x86_64`, `aarch64`, `glibc >= 2.39`) | `packaging/nfpm.yaml`, `packaging/rpm/build-repo.sh` | Checked in; availability unverified |
| Homebrew tap (`feedback-loop-ai/tap/handfest`) | macOS (`arm64`, `x86_64`), Linux (`x86_64`, `aarch64`, glibc `>= 2.39`) | `packaging/homebrew/handfest.rb`, `packaging/open-channel-pr.sh` | Checked in; availability unverified |
| Arch Linux AUR (`handfest-bin`) | Linux (`x86_64`, `aarch64`, glibc `>= 2.39`) | `packaging/aur/PKGBUILD` | Checked in; availability unverified |
| Nix Flake (`github:feedback-loop-ai/handfest`) | Linux & macOS (`x86_64`, `aarch64`) | `flake.nix` | Checked in; availability unverified |

| Channel | Publication evidence needed | Installation evidence needed |
|---|---|---|
| Tarballs | Published asset for the target platform and its `SHA256SUMS` entry | Published checksum verified and five binaries installed on a compatible target |
| APT | Deployed packages and signed Release metadata | Repository authenticated and package installed on a compatible Debian or Ubuntu target |
| DNF | Deployed packages and signed `repomd.xml` | Repository authenticated and package installed on a compatible RPM target |
| Homebrew | Published tap formula with real asset digests | Installed from that tap on a supported target |
| AUR | Published `handfest-bin` package definition with real asset digests | Package built and installed on a compatible Arch target |
| Nix | Published flake revision with the real digests of the published assets | Installed from that revision on a supported target |

A tag, a rendered manifest or a passing local installer test alone leaves a channel unverified. [HF-111](../backlog/stories/HF-111.md) proposes the release rehearsal and the operator checklist.

> **Accuracy note:** All channel manifests currently carry zeroed placeholder digests (`0000...0000`) until the first `v*` release tag is pushed and `packaging/bump-from-sums.sh` populates real `SHA256SUMS` digests.

---

## Operator Setup (One-Time Before First Tag)

Configure the following repository settings and secrets in `feedback-loop-ai/handfest` (never commit private keys or tokens to git):

1. **GitHub Pages (for signed APT & DNF repositories):**
   - Go to **Settings -> Pages -> Build and deployment** and set **Source** to **GitHub Actions**.
2. **APT / DNF GPG Signing Key Secrets:**
   - Generate a dedicated release signing keypair (Ed25519 or RSA-4096) and export the ASCII-armored private key.
   - Store the armored private key in repository secret **`HANDFEST_APT_SIGNING_KEY`**.
   - If the key is passphrase-protected, store the passphrase in repository secret **`HANDFEST_APT_SIGNING_KEY_PASSPHRASE`**. Both `packaging/apt/build-repo.sh` and `packaging/rpm/build-repo.sh` pass passphrases strictly via stdin (`--passphrase-fd 0`), never on `argv`.
   - The `pages` job fails closed if `HANDFEST_APT_SIGNING_KEY` is unset.
3. **Homebrew Tap (`feedback-loop-ai/homebrew-tap`):**
   - Create repository `feedback-loop-ai/homebrew-tap` with a `Formula/` directory.
   - Create a fine-grained PAT scoped only to `feedback-loop-ai/homebrew-tap` (`Contents: Read and write`, `Pull requests: Read and write`) and store it as repository secret **`HANDFEST_TAP_TOKEN`**.
   - If `HANDFEST_TAP_TOKEN` is unset, the `tap` job logs a warning and skips opening the tap PR cleanly.
4. **Cutting a Release:**
   - Update `[workspace.package] version` in `Cargo.toml` and `Cargo.lock`, merge to `main`.
   - Tag and push `vX.Y.Z` (the `verify` job enforces an exact match between `vX.Y.Z` and `Cargo.toml`).
   - Pre-release tags containing `-` (such as `v0.1.0-rc.1`) publish a GitHub Pre-release only and automatically skip the stable APT/DNF `pages` deployment and Homebrew `tap` PR jobs; `packaging/bump-from-sums.sh` rejects pre-release versions to keep stable channels clean.
   - After `SHA256SUMS` is published on a stable GitHub Release, run `./packaging/bump-from-sums.sh --version X.Y.Z --sums SHA256SUMS` to commit updated `flake.nix`, `packaging/homebrew/handfest.rb`, and `packaging/aur/PKGBUILD` (and push `packaging/aur/PKGBUILD` to the AUR `handfest-bin` repository).

---

## User Install Commands (Unverified Until a Channel Is Published)

These commands show how each channel is meant to be used. A pushed tag does not make them work. Use one only after its channel has both kinds of evidence listed under [Channel Status](#channel-status).

### Linux — Debian / Ubuntu (APT, glibc `>= 2.39`)
```bash
tmp=$(mktemp) \
  && curl -fsSL https://feedback-loop-ai.github.io/handfest/handfest-archive-keyring.asc -o "$tmp" \
  && sudo install -d -m 0755 /usr/share/keyrings \
  && sudo install -m 0644 "$tmp" /usr/share/keyrings/handfest-archive-keyring.asc \
  && rm -f "$tmp" \
  && echo "deb [signed-by=/usr/share/keyrings/handfest-archive-keyring.asc] https://feedback-loop-ai.github.io/handfest/apt stable main" \
    | sudo tee /etc/apt/sources.list.d/handfest.list >/dev/null \
  && sudo chmod 0644 /etc/apt/sources.list.d/handfest.list \
  && sudo apt-get update \
  && sudo apt-get install -y handfest
```

### Linux — Fedora / RHEL / openSUSE (DNF, glibc `>= 2.39`)
```bash
tmp=$(mktemp) \
  && curl -fsSL https://feedback-loop-ai.github.io/handfest/rpm/handfest.repo -o "$tmp" \
  && sudo install -m 0644 "$tmp" /etc/yum.repos.d/handfest.repo \
  && rm -f "$tmp" \
  && sudo dnf install -y handfest
```

### Linux — Arch Linux (AUR)
```bash
yay -S handfest-bin
# or: paru -S handfest-bin
```

### macOS & Linux — Homebrew
```bash
brew install feedback-loop-ai/tap/handfest
```

### macOS & Linux — Nix Flake
```bash
nix profile install github:feedback-loop-ai/handfest
```

### Guardrailed Release Installer Script (Linux / macOS / WSL2 / SSH)

`packaging/install-release.sh` (Bash 3.2+ portable) detects your OS, CPU architecture, and topology (local Linux desktop, local macOS, remote SSH/headless, or WSL2), verifies `SHA256SUMS` before extraction, atomically installs all 5 binaries (`0755`) into `--bin-dir` (default `~/.local/bin`), enforces `0700` on `--handfest-home` and `--handfest-home/state` (default `~/.handfest`), inspects available prompt/YubiKey tools, and prints tailored next steps.

```bash
# Preflight doctor only (no files modified)
./packaging/install-release.sh --check-only

# Download and verify a tagged release (or `latest`)
./packaging/install-release.sh --version v0.1.0

# Offline verified install from pre-downloaded release tarball + SHA256SUMS
./packaging/install-release.sh \
  --tarball handfest-linux-x86_64.tar.gz \
  --sums SHA256SUMS \
  --bin-dir ~/.local/bin \
  --handfest-home ~/.handfest
```

### Direct Release Tarball (Linux / macOS) + Provenance Verification

Verification and extraction are chained with `&&` so extraction never runs if checksum or GitHub Build Provenance verification fails.

#### Linux (`x86_64` or `aarch64`, glibc `>= 2.39`)
```bash
VERSION=v0.1.0
PLATFORM=linux-x86_64   # or: linux-aarch64
curl -fsSLO "https://github.com/feedback-loop-ai/handfest/releases/download/${VERSION}/handfest-${PLATFORM}.tar.gz" \
  && curl -fsSLO "https://github.com/feedback-loop-ai/handfest/releases/download/${VERSION}/SHA256SUMS" \
  && grep -E "^[0-9a-f]{64}  handfest-${PLATFORM}\.tar\.gz$" SHA256SUMS | sha256sum -c - \
  && gh attestation verify "handfest-${PLATFORM}.tar.gz" -R feedback-loop-ai/handfest \
  && mkdir -p ~/.local/bin \
  && tar -xzf "handfest-${PLATFORM}.tar.gz" -C ~/.local/bin handfest handfest-approver handfest-mcp handfest-exec handfest-http
```

#### macOS (`arm64` or `x86_64`)
```bash
VERSION=v0.1.0
PLATFORM=macos-arm64    # or: macos-x86_64
curl -fsSLO "https://github.com/feedback-loop-ai/handfest/releases/download/${VERSION}/handfest-${PLATFORM}.tar.gz" \
  && curl -fsSLO "https://github.com/feedback-loop-ai/handfest/releases/download/${VERSION}/SHA256SUMS" \
  && grep -E "^[0-9a-f]{64}  handfest-${PLATFORM}\.tar\.gz$" SHA256SUMS | shasum -a 256 -c - \
  && gh attestation verify "handfest-${PLATFORM}.tar.gz" -R feedback-loop-ai/handfest \
  && mkdir -p ~/.local/bin \
  && tar -xzf "handfest-${PLATFORM}.tar.gz" -C ~/.local/bin handfest handfest-approver handfest-mcp handfest-exec handfest-http
```

---

## Local Verification & 60-Second Bootstrap

Run the self-contained packaging test suite (zero network, temp-dir isolated) and the 60-second end-to-end bootstrap benchmark:

```bash
./scripts/test-packaging.sh &&
./scripts/bootstrap-bench.sh
```

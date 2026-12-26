# Handfest Packaging & Distribution

This directory contains the native Linux and macOS packaging definitions, signed repository builders, and release automation helpers for **Handfest** (`feedback-loop-ai/handfest`).

Every package installs all five Handfest binaries:
- `handfest` — mandate CLI (`init`, `fmt`, `keygen`, `keyid`, `sign`, `request`, `revoke`, `preview-revocation`, `verify`, `profile-preflight`, `check`, `audit`, `transition-ledger`, `upgrade-ledger`, `repair-checkpoint`, `replay`)
- `handfest-approver` — out-of-band WYSIWYS signing daemon
- `handfest-mcp` — deterministic MCP stdio Policy Enforcement Point (PEP)
- `handfest-exec` — deterministic command-execution PEP
- `handfest-http` — deterministic HTTP proxy PEP

The Linux `.deb` and `.rpm` files attached to a release come from no signed repository. They also install the example systemd user unit at `/usr/share/doc/handfest/examples/handfest-approver.service` alongside `LICENSE-MIT` and `LICENSE-APACHE`.

---

## Single-Build Attestation Invariant

Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. [Back up the ledger first](../docs/reference/cli.md#handfest-transition-ledger---ledger-path), and record revocations signed meanwhile before work resumes.

Every distribution channel consumes the **exact same release artifacts** compiled once in the cold-tree `build` job of [`.github/workflows/release.yml`](../.github/workflows/release.yml):

1. Zero build caches are restored (`persist-credentials: false`, `cargo build --release --locked --all-features --bins`).
2. Each platform builds the 5 binaries once and packages `handfest-<platform>.tar.gz` (plus `.deb` and `.rpm` via pinned `nfpm`, checked against [`nfpm-checksums.txt`](nfpm-checksums.txt), from the exact same `target/<triple>/release/` directory on Linux).
3. Every archive and package is attested with `actions/attest-build-provenance` before publication.
4. Downstream channels (GitHub Pages APT/DNF repos, Homebrew tap, Arch AUR `handfest-bin`, Nix flake) consume those exact SHA-256-verified attested artifacts and `SHA256SUMS` — they never recompile from source or mutate `.deb`/`.rpm` payloads.
   - Arch AUR (`packaging/aur/PKGBUILD`) sets `options=('!strip' '!debug')` so `makepkg` never strips or modifies the attested release binaries.
   - On NixOS Linux (`flake.nix`), `fetchurl` verifies the exact attested tarball SHA-256 prior to unpacking, and `autoPatchelfHook` then patches only the ELF dynamic linker interpreter path / RPATH for Nix store compatibility (so installed NixOS binaries are patchelf-adapted rather than raw byte-identical to the upstream tarball binaries).

## Linux glibc Baseline

Linux release binaries (`.tar.gz`, `.deb`, `.rpm`, Arch AUR `handfest-bin`, and Homebrew on Linux) are built on `ubuntu-24.04` (`x86_64`) and `ubuntu-24.04-arm` (`aarch64`), establishing a minimum runtime baseline of **glibc `>= 2.39`** (for example Ubuntu 24.04+, Debian 13+, Fedora 40+, or Arch Linux).

Native `.deb` and `.rpm` packages declare explicit minimum dependencies in [`packaging/nfpm.yaml`](nfpm.yaml) (`libc6 (>= 2.39)` for Debian/Ubuntu and `glibc >= 2.39` for RPM distributions) so package managers refuse installation on incompatible older hosts instead of failing at runtime. The AUR package declares the same minimum, and the Homebrew formula and `packaging/install-release.sh` check it before they install anything.

---

## Channel Status

The definitions below are checked in, and the offline packaging suite checks them with synthetic artifacts. A channel is available only when both kinds of evidence are recorded for it. Neither has been recorded for any channel, so all six are **unverified**. APT and DNF are also **not offered for the v0.1 releases**: they ship without them.

| Channel | Target Platforms | Manifest / Builder | Status |
|---|---|---|---|
| GitHub Releases tarballs + `SHA256SUMS` | Linux (`x86_64`, `aarch64`, glibc `>= 2.39`), macOS (`arm64`, `x86_64`) | `.github/workflows/release.yml` | Checked in; availability unverified |
| Debian / Ubuntu signed APT repo (GitHub Pages) | Linux (`amd64`, `arm64`, `libc6 >= 2.39`) | `packaging/nfpm.yaml`, `packaging/apt/build-repo.sh` | Not offered for the v0.1 releases; definition checked in |
| Fedora / RHEL / openSUSE signed DNF repo (GitHub Pages) | Linux (`x86_64`, `aarch64`, `glibc >= 2.39`) | `packaging/nfpm.yaml`, `packaging/rpm/build-repo.sh` | Not offered for the v0.1 releases; definition checked in |
| Homebrew tap (`feedback-loop-ai/tap/handfest`) | macOS (`arm64`, `x86_64`), Linux (`x86_64`, `aarch64`, glibc `>= 2.39`) | `packaging/homebrew/handfest.rb`, `packaging/open-channel-pr.sh` | Checked in; availability unverified |
| Arch Linux AUR (`handfest-bin`) | Linux (`x86_64`, `aarch64`, glibc `>= 2.39`) | `packaging/aur/PKGBUILD` | Checked in; availability unverified |
| Nix Flake (`github:feedback-loop-ai/handfest`) | Linux (`x86_64`, `aarch64`), macOS (`arm64`) | `flake.nix` | Checked in; availability unverified |

| Channel | Publication evidence needed | Installation evidence needed |
|---|---|---|
| Tarballs | Published asset for the target platform and its `SHA256SUMS` entry | Published checksum verified and five binaries installed on a compatible target |
| APT | Deployed packages and signed Release metadata | Repository authenticated and package installed on a compatible Debian or Ubuntu target |
| DNF | Deployed packages and signed `repomd.xml` | Repository authenticated and package installed on a compatible RPM target |
| Homebrew | Published tap formula with real asset digests | Installed from that tap on a supported target |
| AUR | Published `handfest-bin` package definition with real asset digests | Package built and installed on a compatible Arch target |
| Nix | Published flake revision with the real digests of the published assets | Installed from that revision on a supported target |

A tag, a rendered manifest or a passing local installer test alone leaves a channel unverified. The [release checklist](../docs/reference/release-checklist.md) says what each step shows and what a person still has to do.

> **Accuracy note:** The Homebrew, AUR and Nix definitions carry the digests of the published `SHA256SUMS` of [v0.1.1](https://github.com/feedback-loop-ai/handfest/releases/tag/v0.1.1), written by `packaging/bump-from-sums.sh`. The tap and the AUR package are not published yet. On 26 December 2026 all eight archives and packages matched `SHA256SUMS` and their attestations, and the five programs of the Linux x86-64 archive started. On the same day the tarball, the attached `.deb` and `.rpm`, and these three definitions were installed in Linux x86-64 containers, from this repository and not from a published channel. No channel was installed from its published place yet, and macOS and ARM were not tried.
>
> **Nix on Intel Macs (`x86_64-darwin`) is not supported:** current nixpkgs dropped `x86_64-darwin`. Use Homebrew or the release tarball on Intel Macs.

---

## Operator Setup (One-Time Before First Tag)

Configure the following repository settings and secrets in `feedback-loop-ai/handfest` (never commit private keys or tokens to git):

1. **GitHub Pages (only for signed APT & DNF repositories, not for the v0.1 releases):**
   - Go to **Settings -> Pages -> Build and deployment** and set **Source** to **GitHub Actions**.
   - Go to **Settings -> Environments -> github-pages** and allow tags that match `v*`. GitHub makes this environment for the default branch alone, and it then refuses the `pages` job of a tag.
2. **APT / DNF GPG Signing Key Secrets (optional; leave them unset for the v0.1 releases):**
   - Generate a dedicated release signing keypair (Ed25519 or RSA-4096) and export the ASCII-armored private key.
   - Store the armored private key in repository secret **`HANDFEST_APT_SIGNING_KEY`**.
   - If the key is passphrase-protected, store the passphrase in repository secret **`HANDFEST_APT_SIGNING_KEY_PASSPHRASE`**. Both `packaging/apt/build-repo.sh` and `packaging/rpm/build-repo.sh` pass passphrases strictly via stdin (`--passphrase-fd 0`), never on `argv`.
   - It has to be a repository secret. The `signing-key` job runs outside the `github-pages` environment and does not see a secret of that environment.
   - Without `HANDFEST_APT_SIGNING_KEY` the release run leaves the repositories out with a notice and still succeeds. With it, a key that cannot be imported or cannot sign fails the run. An unsigned repository is never published.
3. **Homebrew Tap (`feedback-loop-ai/homebrew-tap`):**
   - Create repository `feedback-loop-ai/homebrew-tap` with a `Formula/` directory.
   - Create a fine-grained PAT scoped only to `feedback-loop-ai/homebrew-tap` (`Contents: Read and write`, `Pull requests: Read and write`) and store it as repository secret **`HANDFEST_TAP_TOKEN`**.
   - If `HANDFEST_TAP_TOKEN` is unset, the `tap` job logs a warning and skips opening the tap PR cleanly.
4. **Cutting a Release:**
   - Update `[workspace.package] version` and the versions of the five inner crates under `[workspace.dependencies]` in `Cargo.toml`, let Cargo update `Cargo.lock`, and merge to `main`. A pre-release does not build while the inner crates still ask for another version.
   - Tag and push `vX.Y.Z` (the `verify` job enforces an exact match between `vX.Y.Z` and `Cargo.toml`).
   - Pre-release tags containing `-` (such as `v0.1.0-rc.1`) publish a GitHub Pre-release only and automatically skip the stable APT/DNF `pages` deployment and Homebrew `tap` PR jobs; `packaging/bump-from-sums.sh` rejects pre-release versions to keep stable channels clean.
   - After `SHA256SUMS` is published on a stable GitHub Release, run `./packaging/bump-from-sums.sh --version X.Y.Z --sums SHA256SUMS` to commit updated `flake.nix`, `packaging/homebrew/handfest.rb`, and `packaging/aur/PKGBUILD` (and push `packaging/aur/PKGBUILD` to the AUR `handfest-bin` repository, together with the `.SRCINFO` that `makepkg --printsrcinfo > .SRCINFO` writes on Arch).

### Switching APT and DNF on

This is one reviewed change and one setting, for a release after v0.1:

1. Copy the two recipes of [apt-dnf-install.md](apt-dnf-install.md) back into this page and `pages/index-apt-dnf.html` over `pages/index.html`, each without its notice.
2. In the same change adapt `scripts/check-release-documents.py`, which refuses APT and DNF instructions, the statements of the release documents and the paths that the packaging suite reads.
3. Set the Pages source and the signing key secrets as described above, then push the tag.

---

## User Install Commands (Unverified Until a Channel Is Published)

These commands show how each channel is meant to be used. A pushed tag does not make them work. Use one only after its channel has both kinds of evidence listed under [Channel Status](#channel-status).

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
./packaging/install-release.sh --version v0.1.1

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
VERSION=v0.1.1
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
VERSION=v0.1.1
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

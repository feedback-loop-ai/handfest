#!/usr/bin/env bash
# Cohesive binding tests for packaging/install-release.sh (sourced by scripts/test-packaging.sh).

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "ERROR: scripts/test-install-release.sh is sourced by scripts/test-packaging.sh" >&2
  exit 2
fi

INST_DIR="$TMP_DIR/install-release-test"
mkdir -p "$INST_DIR/stage" "$INST_DIR/assets"
for b in "${BINARIES[@]}"; do
  printf '#!/bin/sh\necho "dummy-%s"\n' "$b" > "$INST_DIR/stage/$b"
  chmod 0755 "$INST_DIR/stage/$b"
done
tar -C "$INST_DIR/stage" -czf "$INST_DIR/assets/handfest-test.tar.gz" "${BINARIES[@]}"
(
  cd "$INST_DIR/assets"
  sha256sum handfest-test.tar.gz > SHA256SUMS
)

# 8a. --check-only doctor mode (does not create bin-dir or handfest-home; valid init hint; SSH topology)
DOCTOR_OUT="$(SSH_CONNECTION="1.2.3.4 55555 5.6.7.8 22" "$REPO_ROOT/packaging/install-release.sh" \
  --check-only --bin-dir "$INST_DIR/check-bin" --handfest-home "$INST_DIR/check-hf")"
[[ ! -e "$INST_DIR/check-bin" && ! -e "$INST_DIR/check-hf" ]] || fail "install-release.sh --check-only created directories"
for expected_tok in "Platform:" "Topology:" "tmux" "zenity" "osascript" "ssh-keygen" "fido2-assert" "gpg" "pkcs11-tool" "systemctl" "RemoteForward" "--ssh-key" "--key"; do
  grep -qF -- "$expected_tok" <<<"$DOCTOR_OUT" || fail "install-release.sh --check-only missing '${expected_tok}'"
done

# 8b. Valid offline install + setgid 2755 handfest-home stripped strictly to 0700 (not 2700)
mkdir -p "$INST_DIR/ok-hf" "$INST_DIR/ok-hf/state"
chmod 2755 "$INST_DIR/ok-hf" "$INST_DIR/ok-hf/state"
"$REPO_ROOT/packaging/install-release.sh" \
  --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
  --sums "$INST_DIR/assets/SHA256SUMS" \
  --bin-dir "$INST_DIR/ok-bin" \
  --handfest-home "$INST_DIR/ok-hf" >/dev/null

for b in "${BINARIES[@]}"; do
  [[ -f "$INST_DIR/ok-bin/$b" ]] || fail "install-release.sh did not install $b"
  [[ "$(file_mode_octal "$INST_DIR/ok-bin/$b")" == "0755" ]] || fail "install-release.sh binary $b is not 0755"
  cmp -s "$INST_DIR/stage/$b" "$INST_DIR/ok-bin/$b" || fail "install-release.sh binary $b content mismatch"
done
[[ "$(file_mode_octal "$INST_DIR/ok-hf")" == "0700" ]] || fail "install-release.sh did not strip setgid/enforce 0700 on --handfest-home (got $(file_mode_octal "$INST_DIR/ok-hf"))"
[[ "$(file_mode_octal "$INST_DIR/ok-hf/state")" == "0700" ]] || fail "install-release.sh did not strip setgid/enforce 0700 on --handfest-home/state (got $(file_mode_octal "$INST_DIR/ok-hf/state"))"

# 8c. Colon-containing relative --tarball name must succeed safely via private absolute copy
mkdir -p "$INST_DIR/colon-assets"
cp "$INST_DIR/assets/handfest-test.tar.gz" "$INST_DIR/colon-assets/host:handfest-test.tar.gz"
(
  cd "$INST_DIR/colon-assets"
  sha256sum -- "host:handfest-test.tar.gz" > SHA256SUMS
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "host:handfest-test.tar.gz" \
    --sums "SHA256SUMS" \
    --bin-dir "$INST_DIR/colon-bin" \
    --handfest-home "$INST_DIR/colon-hf" >/dev/null
)
for b in "${BINARIES[@]}"; do
  cmp -s "$INST_DIR/stage/$b" "$INST_DIR/colon-bin/$b" || fail "install-release.sh colon-tarball failed to install $b"
done

# 8d. --version invalid & conflict with --tarball/--sums
assert_cmd_fails_with "invalid --version value" "install-release.sh invalid --version" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --version "not-a-semver" \
    --bin-dir "$INST_DIR/ver-bin" \
    --handfest-home "$INST_DIR/ver-hf"
assert_cmd_fails_with "invalid --version value" "install-release.sh empty --version" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --version "" \
    --bin-dir "$INST_DIR/ver-bin" \
    --handfest-home "$INST_DIR/ver-hf"
assert_cmd_fails_with "--version cannot be combined" "install-release.sh --version + --tarball conflict" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --version "v0.1.0" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS" \
    --bin-dir "$INST_DIR/ver-bin" \
    --handfest-home "$INST_DIR/ver-hf"
assert_cmd_fails_with "--version cannot be combined" "install-release.sh empty --version + --tarball conflict" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --version "" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS" \
    --bin-dir "$INST_DIR/ver-bin" \
    --handfest-home "$INST_DIR/ver-hf"
[[ ! -e "$INST_DIR/ver-bin" && ! -e "$INST_DIR/ver-hf" ]] || fail "install-release.sh created dirs on invalid --version"

# 8e. Root directory refusals (/, //, /., /tmp/..) for both --handfest-home and --bin-dir
for bad_root in "/" "//" "/." "/tmp/.."; do
  assert_cmd_fails_with "refusing root directory" "install-release.sh --handfest-home=${bad_root}" \
    "$REPO_ROOT/packaging/install-release.sh" \
      --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
      --sums "$INST_DIR/assets/SHA256SUMS" \
      --bin-dir "$INST_DIR/root-bin" \
      --handfest-home "$bad_root"
  assert_cmd_fails_with "refusing root directory" "install-release.sh --bin-dir=${bad_root}" \
    "$REPO_ROOT/packaging/install-release.sh" \
      --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
      --sums "$INST_DIR/assets/SHA256SUMS" \
      --bin-dir "$bad_root" \
      --handfest-home "$INST_DIR/root-hf"
done
[[ ! -e "$INST_DIR/root-bin" && ! -e "$INST_DIR/root-hf" ]] || fail "install-release.sh created dirs on root refusal"

# 8f. Symlinked --handfest-home (including trailing '/') and non-dir --handfest-home/state must fail
#     BEFORE mutating --bin-dir!
mkdir -p "$INST_DIR/real-hf-target" "$INST_DIR/sym-untouched-bin" "$INST_DIR/nondir-hf"
printf 'old-bin-sentinel\n' > "$INST_DIR/sym-untouched-bin/handfest"
ln -s "$INST_DIR/real-hf-target" "$INST_DIR/sym-hf"
printf 'not-a-dir\n' > "$INST_DIR/nondir-hf/state"

assert_cmd_fails_with "refusing symlink component" "install-release.sh symlinked --handfest-home with trailing /" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS" \
    --bin-dir "$INST_DIR/sym-untouched-bin" \
    --handfest-home "$INST_DIR/sym-hf/"
[[ "$(cat "$INST_DIR/sym-untouched-bin/handfest")" == "old-bin-sentinel" ]] \
  || fail "install-release.sh mutated --bin-dir despite symlinked --handfest-home/"
[[ ! -e "$INST_DIR/sym-untouched-bin/handfest-mcp" ]] \
  || fail "install-release.sh installed extra binaries despite symlinked --handfest-home/"

assert_cmd_fails_with "non-directory path component" "install-release.sh non-dir --handfest-home/state" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS" \
    --bin-dir "$INST_DIR/sym-untouched-bin" \
    --handfest-home "$INST_DIR/nondir-hf"
[[ "$(cat "$INST_DIR/sym-untouched-bin/handfest")" == "old-bin-sentinel" ]] \
  || fail "install-release.sh mutated --bin-dir despite non-dir --handfest-home/state"

# 8g. Tar path-traversal refusal and symlinked binary inside tar refusal
python3 -I - "$INST_DIR/assets/handfest-trav.tar.gz" "$INST_DIR/assets/handfest-sym.tar.gz" <<'PY_EVIL_TAR'
import io, sys, tarfile

bins = ["handfest", "handfest-approver", "handfest-mcp", "handfest-exec", "handfest-http"]

with tarfile.open(sys.argv[1], "w:gz") as tf:
    for b in bins:
        info = tarfile.TarInfo(b)
        data = b"#!/bin/sh\necho ok\n"
        info.size = len(data)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(data))
    evil = tarfile.TarInfo("../escape.txt")
    edata = b"escape\n"
    evil.size = len(edata)
    tf.addfile(evil, io.BytesIO(edata))

with tarfile.open(sys.argv[2], "w:gz") as tf:
    for b in bins:
        if b == "handfest":
            info = tarfile.TarInfo(b)
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tf.addfile(info)
        else:
            info = tarfile.TarInfo(b)
            data = b"#!/bin/sh\necho ok\n"
            info.size = len(data)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))
PY_EVIL_TAR
(
  cd "$INST_DIR/assets"
  sha256sum handfest-trav.tar.gz > SHA256SUMS.trav
  sha256sum handfest-sym.tar.gz > SHA256SUMS.sym
)
assert_cmd_fails_with "refusing to extract unsafe archive path" "install-release.sh tar traversal" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-trav.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS.trav" \
    --bin-dir "$INST_DIR/trav-bin" \
    --handfest-home "$INST_DIR/trav-hf"
[[ ! -e "$INST_DIR/trav-bin" && ! -e "$INST_DIR/trav-hf" ]] || fail "install-release.sh created dirs on tar traversal"

assert_cmd_fails_with "missing or symlinked after extraction" "install-release.sh symlink binary in tar" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-sym.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS.sym" \
    --bin-dir "$INST_DIR/symtar-bin" \
    --handfest-home "$INST_DIR/symtar-hf"
[[ ! -e "$INST_DIR/symtar-bin" && ! -e "$INST_DIR/symtar-hf" ]] || fail "install-release.sh created dirs on symlinked tar binary"

# 8h. Corrupt tarball, NUL-embedded, missing-entry, malformed, and all-zero placeholder SHA256SUMS
python3 -I - "$INST_DIR/assets/handfest-test.tar.gz" "$INST_DIR/assets/handfest-test.corrupt.tar.gz" <<'PY_CORRUPT'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[-1] ^= 0x01
open(sys.argv[2], "wb").write(data)
PY_CORRUPT
cp "$INST_DIR/assets/SHA256SUMS" "$INST_DIR/assets/SHA256SUMS.corrupt"
sed -i 's/handfest-test\.tar\.gz/handfest-test.corrupt.tar.gz/' "$INST_DIR/assets/SHA256SUMS.corrupt"

assert_cmd_fails_with "SHA-256 checksum mismatch" "install-release.sh corrupted tarball" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.corrupt.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS.corrupt" \
    --bin-dir "$INST_DIR/bad-bin" \
    --handfest-home "$INST_DIR/bad-hf"
[[ ! -e "$INST_DIR/bad-bin" && ! -e "$INST_DIR/bad-hf" ]] || fail "install-release.sh mutated dirs on corrupt tarball"

python3 -I - "$INST_DIR/assets/SHA256SUMS" "$INST_DIR/assets/SHA256SUMS.nul" <<'PY_SUM_NUL'
import sys
d = open(sys.argv[1], "rb").read()
open(sys.argv[2], "wb").write(d[:8] + b"\x00" + d[8:])
PY_SUM_NUL
assert_cmd_fails_with "embedded NUL bytes" "install-release.sh NUL SHA256SUMS" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS.nul" \
    --bin-dir "$INST_DIR/nul-bin" \
    --handfest-home "$INST_DIR/nul-hf"

printf '111111111111111111111111111111111111111111111111111111111111111a  other-file.tar.gz\n' > "$INST_DIR/assets/SHA256SUMS.missing"
assert_cmd_fails_with "does not contain an entry" "install-release.sh missing SHA256SUMS entry" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS.missing" \
    --bin-dir "$INST_DIR/miss-bin" \
    --handfest-home "$INST_DIR/miss-hf"

printf 'not-a-valid-line\n' > "$INST_DIR/assets/SHA256SUMS.malformed"
assert_cmd_fails_with "malformed SHA256SUMS entry" "install-release.sh malformed SHA256SUMS" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS.malformed" \
    --bin-dir "$INST_DIR/mal-bin" \
    --handfest-home "$INST_DIR/mal-hf"

printf '0000000000000000000000000000000000000000000000000000000000000000  handfest-test.tar.gz\n' > "$INST_DIR/assets/SHA256SUMS.zero"
assert_cmd_fails_with "placeholder all-zero SHA-256 digest rejected" "install-release.sh zero SHA256SUMS" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS.zero" \
    --bin-dir "$INST_DIR/zero-bin" \
    --handfest-home "$INST_DIR/zero-hf"
[[ ! -e "$INST_DIR/nul-bin" && ! -e "$INST_DIR/miss-bin" && ! -e "$INST_DIR/mal-bin" && ! -e "$INST_DIR/zero-bin" ]] \
  || fail "install-release.sh created --bin-dir on bad SHA256SUMS"

# 8i. Atomic 5-binary rollback on mid-commit rename failure
RB_BIN="$INST_DIR/rb-bin"
RB_HF="$INST_DIR/rb-hf"
RB_MV_DIR="$INST_DIR/rb-mv-mock"
mkdir -p "$RB_BIN" "$RB_MV_DIR"
printf '#!/bin/sh\necho prev-handfest\n' > "$RB_BIN/handfest"
chmod 0700 "$RB_BIN/handfest"
printf '0\n' > "$RB_MV_DIR/count"
cat <<MOCK_RB_MV > "$RB_MV_DIR/mv"
#!/usr/bin/env bash
set -euo pipefail
c="\$(cat "$RB_MV_DIR/count")"
c=\$((c + 1))
printf '%d\n' "\$c" > "$RB_MV_DIR/count"
if [[ "\$c" -eq 3 ]]; then
  echo "simulated EPERM on third binary rename" >&2
  exit 1
fi
exec "$REAL_MV" "\$@"
MOCK_RB_MV
chmod 0755 "$RB_MV_DIR/mv"

assert_cmd_fails_with "rolling back previously installed binaries" "install-release.sh mid-commit rollback" \
  env PATH="$RB_MV_DIR:$PATH" "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS" \
    --bin-dir "$RB_BIN" \
    --handfest-home "$RB_HF"
[[ "$(cat "$RB_BIN/handfest")" == $'#!/bin/sh\necho prev-handfest' ]] \
  || fail "install-release.sh rollback did not restore pre-existing handfest binary"
[[ "$(file_mode_octal "$RB_BIN/handfest")" == "0700" ]] \
  || fail "install-release.sh rollback did not preserve pre-existing binary mode"
[[ ! -e "$RB_BIN/handfest-approver" && ! -e "$RB_BIN/handfest-mcp" ]] \
  || fail "install-release.sh rollback left newly installed binaries behind"
if [[ -n "$(find "$RB_BIN" \( -name '*.tmp.*' -o -name '*.bak.*' \))" ]]; then
  fail "install-release.sh rollback left behind temp/backup files"
fi

# 8j. Stub-curl tests exercising download_release_assets for --version latest, v0.1.0, and 0.1.0
RAW_OS="$(uname -s)"
RAW_ARCH="$(uname -m)"
case "${RAW_OS}:${RAW_ARCH}" in
  Linux:x86_64|Linux:amd64) EXPECTED_PLATFORM="linux-x86_64" ;;
  Linux:aarch64|Linux:arm64) EXPECTED_PLATFORM="linux-aarch64" ;;
  Darwin:arm64|Darwin:aarch64) EXPECTED_PLATFORM="macos-arm64" ;;
  Darwin:x86_64) EXPECTED_PLATFORM="macos-x86_64" ;;
  *) fail "unsupported test host platform: ${RAW_OS}:${RAW_ARCH}" ;;
esac
EXPECTED_TARBALL="handfest-${EXPECTED_PLATFORM}.tar.gz"
CURL_ASSETS="$INST_DIR/curl-assets"
CURL_MOCK_DIR="$INST_DIR/curl-mock"
CURL_LOG="$INST_DIR/curl-urls.log"
mkdir -p "$CURL_ASSETS" "$CURL_MOCK_DIR"
cp "$INST_DIR/assets/handfest-test.tar.gz" "$CURL_ASSETS/$EXPECTED_TARBALL"
(
  cd "$CURL_ASSETS"
  sha256sum "$EXPECTED_TARBALL" > SHA256SUMS
)
cat <<MOCK_CURL > "$CURL_MOCK_DIR/curl"
#!/usr/bin/env bash
set -euo pipefail
if [[ \$# -ne 4 || "\$1" != "-fsSL" || "\$3" != "-o" ]]; then
  echo "ERROR: mock curl unexpected args: \$*" >&2
  exit 99
fi
url="\$2"
out="\$4"
printf '%s\n' "\$url" >> "$CURL_LOG"
case "\$url" in
  */SHA256SUMS) cp "$CURL_ASSETS/SHA256SUMS" "\$out" ;;
  */${EXPECTED_TARBALL}) cp "$CURL_ASSETS/$EXPECTED_TARBALL" "\$out" ;;
  *) echo "ERROR: mock curl unexpected URL: \$url" >&2; exit 22 ;;
esac
MOCK_CURL
chmod 0755 "$CURL_MOCK_DIR/curl"

for ver_spec in \
  "latest|https://github.com/feedback-loop-ai/handfest/releases/latest/download" \
  "v0.1.0|https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.0" \
  "0.1.0|https://github.com/feedback-loop-ai/handfest/releases/download/v0.1.0"; do
  ver_arg="${ver_spec%%|*}"
  exp_base="${ver_spec#*|}"
  : > "$CURL_LOG"
  dl_bin="$INST_DIR/dl-bin-${ver_arg}"
  dl_hf="$INST_DIR/dl-hf-${ver_arg}"
  PATH="$CURL_MOCK_DIR:$PATH" "$REPO_ROOT/packaging/install-release.sh" \
    --version "$ver_arg" \
    --bin-dir "$dl_bin" \
    --handfest-home "$dl_hf" >/dev/null
  expected_urls="$(printf '%s/SHA256SUMS\n%s/%s\n' "$exp_base" "$exp_base" "$EXPECTED_TARBALL")"
  actual_urls="$(cat "$CURL_LOG")"
  [[ "$actual_urls" == "$expected_urls" ]] \
    || fail "install-release.sh --version ${ver_arg} curl URLs mismatch: expected=[${expected_urls}] got=[${actual_urls}]"
  for b in "${BINARIES[@]}"; do
    [[ -f "$dl_bin/$b" && "$(file_mode_octal "$dl_bin/$b")" == "0755" ]] \
      || fail "install-release.sh --version ${ver_arg} did not install 0755 $b"
    cmp -s "$INST_DIR/stage/$b" "$dl_bin/$b" \
      || fail "install-release.sh --version ${ver_arg} binary $b mismatch"
  done
done

# 8j-2. An old or unknown C library is refused on Linux before anything is written.
if [[ "$RAW_OS" == "Linux" ]]; then
  GLIBC_MOCK_DIR="$INST_DIR/glibc-mock"
  mkdir -p "$GLIBC_MOCK_DIR"
  for libc_line in "glibc 2.38" "glibc 1.99" "" "musl 1.2"; do
    printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$libc_line" > "$GLIBC_MOCK_DIR/getconf"
    chmod 0755 "$GLIBC_MOCK_DIR/getconf"
    if GLIBC_OUT="$(PATH="$GLIBC_MOCK_DIR:$CURL_MOCK_DIR:$PATH" "$REPO_ROOT/packaging/install-release.sh" \
      --version v0.1.0 --bin-dir "$INST_DIR/glibc-bin" --handfest-home "$INST_DIR/glibc-hf" 2>&1)"; then
      fail "install-release.sh installed on C library '${libc_line}'"
    fi
    [[ "$GLIBC_OUT" == *"Handfest needs glibc 2.39 or newer"* ]] \
      || fail "install-release.sh gave another error on C library '${libc_line}': ${GLIBC_OUT}"
    [[ ! -e "$INST_DIR/glibc-bin" && ! -e "$INST_DIR/glibc-hf" ]] \
      || fail "install-release.sh wrote files on C library '${libc_line}'"
  done
  printf '#!/bin/sh\nprintf "glibc 2.39\\n"\n' > "$GLIBC_MOCK_DIR/getconf"
  PATH="$GLIBC_MOCK_DIR:$CURL_MOCK_DIR:$PATH" "$REPO_ROOT/packaging/install-release.sh" \
    --version v0.1.0 --bin-dir "$INST_DIR/glibc-bin" --handfest-home "$INST_DIR/glibc-hf" >/dev/null
fi

# 8k. Copy-before-hash verification: stub sha256sum/shasum asserts hashed path is inside 0700 private staging dir
HASH_MOCK_DIR="$INST_DIR/hash-mock"
HASH_LOG="$INST_DIR/hash-targets.log"
HASH_MODE_LOG="$INST_DIR/hash-parent-mode.log"
HASH_BIN_DIR="$INST_DIR/hash-bin"
HASH_HF_HOME="$INST_DIR/hash-hf"
mkdir -p "$HASH_MOCK_DIR"
REAL_SHA256SUM="$(command -v sha256sum || true)"
REAL_SHASUM="$(command -v shasum || true)"
if [[ -n "$REAL_SHA256SUM" ]]; then
  cat <<MOCK_SHA256 > "$HASH_MOCK_DIR/sha256sum"
#!/usr/bin/env bash
set -euo pipefail
for arg in "\$@"; do
  if [[ "\$arg" != "--" ]]; then
    python3 -I -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "\$arg" >> "$HASH_LOG"
    python3 -I -c 'import os, stat, sys; print(f"{stat.S_IMODE(os.lstat(os.path.dirname(os.path.abspath(sys.argv[1]))).st_mode):04o}")' "\$arg" >> "$HASH_MODE_LOG"
  fi
done
exec "$REAL_SHA256SUM" "\$@"
MOCK_SHA256
  chmod 0755 "$HASH_MOCK_DIR/sha256sum"
fi
if [[ -n "$REAL_SHASUM" ]]; then
  cat <<MOCK_SHASUM > "$HASH_MOCK_DIR/shasum"
#!/usr/bin/env bash
set -euo pipefail
seen_dd=0
for arg in "\$@"; do
  if [[ "\$seen_dd" -eq 1 ]]; then
    python3 -I -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "\$arg" >> "$HASH_LOG"
    python3 -I -c 'import os, stat, sys; print(f"{stat.S_IMODE(os.lstat(os.path.dirname(os.path.abspath(sys.argv[1]))).st_mode):04o}")' "\$arg" >> "$HASH_MODE_LOG"
  elif [[ "\$arg" == "--" ]]; then
    seen_dd=1
  fi
done
exec "$REAL_SHASUM" "\$@"
MOCK_SHASUM
  chmod 0755 "$HASH_MOCK_DIR/shasum"
fi
: > "$HASH_LOG"
: > "$HASH_MODE_LOG"
PATH="$HASH_MOCK_DIR:$PATH" "$REPO_ROOT/packaging/install-release.sh" \
  --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
  --sums "$INST_DIR/assets/SHA256SUMS" \
  --bin-dir "$HASH_BIN_DIR" \
  --handfest-home "$HASH_HF_HOME" >/dev/null
HASHED_PATH="$(cat "$HASH_LOG")"
HASHED_PARENT_MODE="$(cat "$HASH_MODE_LOG")"
[[ -n "$HASHED_PATH" ]] || fail "install-release.sh copy-before-hash stub did not observe a hashed path"
HASHED_PARENT="$(dirname -- "$HASHED_PATH")"
[[ "$HASHED_PARENT" != "$INST_DIR/assets" && "$HASHED_PATH" != "$INST_DIR/assets/"* ]] \
  || fail "install-release.sh hashed caller tarball path directly instead of private staged copy: $HASHED_PATH"
[[ "$HASHED_PARENT" != "$HASH_BIN_DIR" && "$HASHED_PATH" != "$HASH_BIN_DIR/"* ]] \
  || fail "install-release.sh hashed tarball inside --bin-dir instead of private staging dir: $HASHED_PATH"
[[ "$HASHED_PARENT" != "$HASH_HF_HOME" && "$HASHED_PATH" != "$HASH_HF_HOME/"* ]] \
  || fail "install-release.sh hashed tarball inside --handfest-home instead of private staging dir: $HASHED_PATH"
[[ "$HASHED_PARENT_MODE" == "0700" ]] \
  || fail "install-release.sh hashed tarball parent dir must be mode 0700, got: ${HASHED_PARENT_MODE} (${HASHED_PARENT})"
[[ "$(basename -- "$HASHED_PATH")" == "archive.tar.gz" ]] \
  || fail "install-release.sh did not hash private staged archive.tar.gz copy: $HASHED_PATH"

# Setgid parent TMPDIR (2755) must still yield a strict 0700 private staging TMP_DIR
SGID_TMPDIR="$INST_DIR/sgid-tmpdir"
SGID_BIN_DIR="$INST_DIR/sgid-tmp-bin"
SGID_HF_HOME="$INST_DIR/sgid-tmp-hf"
mkdir -p "$SGID_TMPDIR"
chmod 2755 "$SGID_TMPDIR"
: > "$HASH_LOG"
: > "$HASH_MODE_LOG"
TMPDIR="$SGID_TMPDIR" PATH="$HASH_MOCK_DIR:$PATH" "$REPO_ROOT/packaging/install-release.sh" \
  --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
  --sums "$INST_DIR/assets/SHA256SUMS" \
  --bin-dir "$SGID_BIN_DIR" \
  --handfest-home "$SGID_HF_HOME" >/dev/null
SGID_HASHED_PATH="$(cat "$HASH_LOG")"
SGID_PARENT_MODE="$(cat "$HASH_MODE_LOG")"
[[ "$SGID_HASHED_PATH" == "$SGID_TMPDIR/"*"/archive.tar.gz" ]] \
  || fail "install-release.sh did not stage inside custom setgid TMPDIR: $SGID_HASHED_PATH"
[[ "$SGID_PARENT_MODE" == "0700" ]] \
  || fail "install-release.sh TMP_DIR retained setgid/extra bits under 2755 TMPDIR: got ${SGID_PARENT_MODE} (${SGID_HASHED_PATH})"

# 8l. Reject symlink-to-directory, FIFO, and clean up .bak.* when 0111 binary backup fails
SYMTGT_BIN="$INST_DIR/symtgt-bin"
SYMTGT_EXT="$INST_DIR/symtgt-external"
mkdir -p "$SYMTGT_BIN" "$SYMTGT_EXT"
ln -s "$SYMTGT_EXT" "$SYMTGT_BIN/handfest"
assert_cmd_fails_with "refusing symlink installation target" "install-release.sh symlink-to-directory target" \
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS" \
    --bin-dir "$SYMTGT_BIN" \
    --handfest-home "$INST_DIR/symtgt-hf"
[[ -z "$(ls -A "$SYMTGT_EXT")" ]] \
  || fail "install-release.sh wrote files into external symlinked target directory"
[[ -L "$SYMTGT_BIN/handfest" ]] \
  || fail "install-release.sh altered symlink target despite refusal"
if [[ -n "$(find "$SYMTGT_BIN" \( -name '*.tmp.*' -o -name '*.bak.*' \))" ]]; then
  fail "install-release.sh leaked temp/backup files on symlink target refusal"
fi

FIFO_BIN="$INST_DIR/fifo-bin"
mkdir -p "$FIFO_BIN"
mkfifo "$FIFO_BIN/handfest"
TIMEOUT_PREFIX=()
if command -v timeout >/dev/null 2>&1; then
  TIMEOUT_PREFIX=(timeout 5)
fi
assert_cmd_fails_with "refusing non-regular installation target" "install-release.sh FIFO target" \
  ${TIMEOUT_PREFIX[@]+"${TIMEOUT_PREFIX[@]}"} "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS" \
    --bin-dir "$FIFO_BIN" \
    --handfest-home "$INST_DIR/fifo-hf"
[[ -p "$FIFO_BIN/handfest" ]] || fail "install-release.sh altered FIFO target despite refusal"
if [[ -n "$(find "$FIFO_BIN" \( -name '*.tmp.*' -o -name '*.bak.*' \))" ]]; then
  fail "install-release.sh leaked temp/backup files on FIFO target refusal"
fi

if [[ "$(id -u)" -ne 0 ]]; then
  UNREAD_BIN="$INST_DIR/unread-bin"
  mkdir -p "$UNREAD_BIN"
  printf '#!/bin/sh\necho unreadable-prev\n' > "$UNREAD_BIN/handfest"
  chmod 0111 "$UNREAD_BIN/handfest"
  set +e
  "$REPO_ROOT/packaging/install-release.sh" \
    --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
    --sums "$INST_DIR/assets/SHA256SUMS" \
    --bin-dir "$UNREAD_BIN" \
    --handfest-home "$INST_DIR/unread-hf" >/dev/null 2>&1
  UNREAD_RC=$?
  set -e
  [[ "$UNREAD_RC" -ne 0 ]] || fail "install-release.sh succeeded despite 0111 unreadable pre-existing binary"
  if [[ -n "$(find "$UNREAD_BIN" \( -name '*.tmp.*' -o -name '*.bak.*' \))" ]]; then
    fail "install-release.sh leaked .tmp.* or .bak.* on 0111 binary backup failure"
  fi
  chmod 0644 "$UNREAD_BIN/handfest"
  [[ "$(cat "$UNREAD_BIN/handfest")" == $'#!/bin/sh\necho unreadable-prev' ]] \
    || fail "install-release.sh corrupted 0111 binary on backup failure"
fi

# 8m. Rollback mv failure must preserve the backup copy on disk and print its path to stderr
RBF_BIN="$INST_DIR/rbf-bin"
RBF_HF="$INST_DIR/rbf-hf"
RBF_MV_DIR="$INST_DIR/rbf-mv-mock"
mkdir -p "$RBF_BIN" "$RBF_MV_DIR"
printf '#!/bin/sh\necho sole-recovery-copy\n' > "$RBF_BIN/handfest"
chmod 0700 "$RBF_BIN/handfest"
printf '0\n' > "$RBF_MV_DIR/count"
cat <<MOCK_RBF_MV > "$RBF_MV_DIR/mv"
#!/usr/bin/env bash
set -euo pipefail
c="\$(cat "$RBF_MV_DIR/count")"
c=\$((c + 1))
printf '%d\n' "\$c" > "$RBF_MV_DIR/count"
if [[ "\$c" -eq 3 || "\$c" -eq 4 ]]; then
  echo "simulated EPERM on mv call #\$c" >&2
  exit 1
fi
exec "$REAL_MV" "\$@"
MOCK_RBF_MV
chmod 0755 "$RBF_MV_DIR/mv"

set +e
RBF_OUT="$(env PATH="$RBF_MV_DIR:$PATH" "$REPO_ROOT/packaging/install-release.sh" \
  --tarball "$INST_DIR/assets/handfest-test.tar.gz" \
  --sums "$INST_DIR/assets/SHA256SUMS" \
  --bin-dir "$RBF_BIN" \
  --handfest-home "$RBF_HF" 2>&1)"
RBF_RC=$?
set -e
[[ "$RBF_RC" -ne 0 ]] || fail "install-release.sh unexpectedly succeeded on double mv failure"
grep -qF "rollback failed for ${RBF_BIN}/handfest; preserved backup at " <<<"$RBF_OUT" \
  || fail "install-release.sh rollback failure did not report preserved backup path: ${RBF_OUT}"
PRESERVED_BAK="$(printf '%s\n' "$RBF_OUT" | sed -n 's/^ERROR: rollback failed for .*preserved backup at //p' | head -n 1)"
[[ -n "$PRESERVED_BAK" && -f "$PRESERVED_BAK" ]] \
  || fail "install-release.sh deleted preserved backup copy on rollback failure: ${PRESERVED_BAK}"
[[ "$(cat "$PRESERVED_BAK")" == $'#!/bin/sh\necho sole-recovery-copy' ]] \
  || fail "install-release.sh preserved backup content mismatch"
if [[ -n "$(find "$RBF_BIN" -name '*.tmp.*')" ]]; then
  fail "install-release.sh leaked staged .tmp.* files after failed rollback"
fi

pass "packaging/install-release.sh doctor, stub-curl downloads, copy-before-hash, setgid->0700, symlink/FIFO/0111/root/tar/checksum guards, and 5-binary rollback/backup-preservation verified"

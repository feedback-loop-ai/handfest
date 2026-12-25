#!/usr/bin/env bash
# Cohesive binding tests for APT/RPM repo builders and repo-path-guard.sh
# (sourced by scripts/test-packaging.sh).

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "ERROR: scripts/test-repo-builders.sh is sourced by scripts/test-packaging.sh" >&2
  exit 2
fi

# 6a. Unconditional repo-builder security guards (disposable CWD, guarded rm stub, exact error assertions, symlink safety)
GUARD_DIR="$TMP_DIR/repo-guards"
GUARD_NL_PARENT="${GUARD_DIR}/nl-parent"$'\n'
GUARD_CWD="$GUARD_DIR/disposable-cwd"
NO_RM_BIN="$GUARD_DIR/no-rm-bin"
mkdir -p "$GUARD_DIR/debs" "$GUARD_DIR/rpms" "${GUARD_NL_PARENT}/debs" "${GUARD_NL_PARENT}/rpms" \
  "$GUARD_CWD" "$NO_RM_BIN" "$GUARD_DIR/out-symdir" "$GUARD_DIR/out-sympkg" "$GUARD_DIR/sym-debs" \
  "$GUARD_DIR/sym-rpms" "$GUARD_DIR/out-symcwd" "$GUARD_DIR/out-symhop" "$GUARD_DIR/hop-debs" "$GUARD_DIR/hop-rpms" "$GUARD_DIR/outside-real"
printf 'sentinel\n' > "$GUARD_CWD/sentinel.txt"
printf 'synthetic-deb\n' > "$GUARD_DIR/debs/handfest_0.1.0_amd64.deb"
printf 'synthetic-deb-nl\n' > "${GUARD_NL_PARENT}/debs/handfest_0.1.0_amd64.deb"
printf 'synthetic-rpm\n' > "$GUARD_DIR/rpms/handfest-0.1.0-1.x86_64.rpm"
printf 'synthetic-rpm-nl\n' > "${GUARD_NL_PARENT}/rpms/handfest-0.1.0-1.x86_64.rpm"
printf 'real-deb-inside-out\n' > "$GUARD_DIR/out-sympkg/real.deb"
printf 'real-rpm-inside-out\n' > "$GUARD_DIR/out-sympkg/real.rpm"
ln -s "$GUARD_DIR/debs" "$GUARD_DIR/out-symdir/link-to-debs"
ln -s "$GUARD_DIR/rpms" "$GUARD_DIR/out-symdir/link-to-rpms"
ln -s "$GUARD_DIR/out-sympkg/real.deb" "$GUARD_DIR/sym-debs/linked.deb"
ln -s "$GUARD_DIR/out-sympkg/real.rpm" "$GUARD_DIR/sym-rpms/linked.rpm"
ln -s "$GUARD_CWD" "$GUARD_DIR/out-symcwd/link-to-cwd"
printf 'outside-deb\n' > "$GUARD_DIR/outside-real/real.deb"
printf 'outside-rpm\n' > "$GUARD_DIR/outside-real/real.rpm"
ln -s "$GUARD_DIR/outside-real/real.deb" "$GUARD_DIR/out-symhop/hop2.deb"
ln -s "$GUARD_DIR/out-symhop/hop2.deb" "$GUARD_DIR/hop-debs/hop1.deb"
ln -s "$GUARD_DIR/outside-real/real.rpm" "$GUARD_DIR/out-symhop/hop2.rpm"
ln -s "$GUARD_DIR/out-symhop/hop2.rpm" "$GUARD_DIR/hop-rpms/hop1.rpm"

cat <<'STUB_RM' > "$NO_RM_BIN/rm"
#!/usr/bin/env bash
echo "ERROR: STUBBED RM CALLED WITH: $*" >&2
exit 99
STUB_RM
chmod 0755 "$NO_RM_BIN/rm"

for bad_out in "$GUARD_DIR/debs" "$GUARD_DIR"; do
  assert_cmd_fails_with "overlaps or contains --deb-dir" "apt overlap ($bad_out)" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$GUARD_DIR/debs" --out-dir "$bad_out" --gpg-key DEADBEEF
done
assert_cmd_fails_with "refusing to use root directory as --out-dir" "apt root / refusal" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/debs" --out-dir "/" --gpg-key DEADBEEF
(
  cd "$GUARD_CWD"
  assert_cmd_fails_with "refusing to remove current working directory via --out-dir" "apt disposable CWD refusal" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$GUARD_DIR/debs" --out-dir "$GUARD_CWD" --gpg-key DEADBEEF
)
(
  cd -L "$GUARD_DIR/out-symcwd/link-to-cwd"
  assert_cmd_fails_with "refusing to remove current working directory via --out-dir" "apt symlinked CWD refusal" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$GUARD_DIR/debs" --out-dir "$GUARD_DIR/out-symcwd" --gpg-key DEADBEEF
)
assert_cmd_fails_with "overlaps or contains --deb-dir" "apt trailing-newline ancestor refusal" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "${GUARD_NL_PARENT}/debs" --out-dir "$GUARD_NL_PARENT" --gpg-key DEADBEEF
assert_cmd_fails_with "overlaps or contains --deb-dir" "apt symlinked input dir inside --out-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/out-symdir/link-to-debs" --out-dir "$GUARD_DIR/out-symdir" --gpg-key DEADBEEF
assert_cmd_fails_with "overlaps or contains input package" "apt symlinked .deb targeting inside --out-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/sym-debs" --out-dir "$GUARD_DIR/out-sympkg" --gpg-key DEADBEEF
assert_cmd_fails_with "overlaps or contains input package" "apt intermediate symlink hop inside --out-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/hop-debs" --out-dir "$GUARD_DIR/out-symhop" --gpg-key DEADBEEF

assert_cmd_fails_with "--keyring-url must not contain newline or carriage-return" "rpm keyring-url newline" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-bad-key" --gpg-key DEADBEEF \
    --keyring-url $'https://example.com/key.asc\nrepo_gpgcheck=0'
assert_cmd_fails_with "--base-url must not contain newline or carriage-return" "rpm base-url newline" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-bad-base" --gpg-key DEADBEEF \
    --base-url $'https://example.com/rpm/\ngpgcheck=0'
assert_cmd_fails_with "--base-url must not contain newline or carriage-return" "rpm base-url CR" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-cr-base" --gpg-key DEADBEEF \
    --base-url $'https://example.com/rpm/\rgpgcheck=0'
assert_cmd_fails_with "--base-url must be a single-line https:// URL" "rpm non-https base-url" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-http" --gpg-key DEADBEEF \
    --base-url "http://insecure.example/rpm/"

for bad_out in "$GUARD_DIR/rpms" "$GUARD_DIR"; do
  assert_cmd_fails_with "overlaps or contains --rpm-dir" "rpm overlap ($bad_out)" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "$bad_out" --gpg-key DEADBEEF
done
assert_cmd_fails_with "refusing to use root directory as --out-dir" "rpm root / refusal" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "/" --gpg-key DEADBEEF
(
  cd "$GUARD_CWD"
  assert_cmd_fails_with "refusing to remove current working directory via --out-dir" "rpm disposable CWD refusal" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_CWD" --gpg-key DEADBEEF
)
assert_cmd_fails_with "overlaps or contains --rpm-dir" "rpm trailing-newline ancestor refusal" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "${GUARD_NL_PARENT}/rpms" --out-dir "$GUARD_NL_PARENT" --gpg-key DEADBEEF
assert_cmd_fails_with "overlaps or contains --rpm-dir" "rpm symlinked input dir inside --out-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/out-symdir/link-to-rpms" --out-dir "$GUARD_DIR/out-symdir" --gpg-key DEADBEEF
assert_cmd_fails_with "overlaps or contains input package" "rpm symlinked .rpm targeting inside --out-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/sym-rpms" --out-dir "$GUARD_DIR/out-sympkg" --gpg-key DEADBEEF
assert_cmd_fails_with "overlaps or contains input package" "rpm intermediate symlink hop inside --out-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/hop-rpms" --out-dir "$GUARD_DIR/out-symhop" --gpg-key DEADBEEF

# Missing python3 MUST fail closed immediately (exit 2) for both APT and RPM builders and guard helpers
NO_PY_BIN="$GUARD_DIR/no-python-bin"
NO_PY_OUT="$GUARD_DIR/out-no-python"
mkdir -p "$NO_PY_BIN" "$NO_PY_OUT"
printf 'precious-no-py-deb\n' > "$NO_PY_OUT/precious.deb"
printf 'precious-no-py-rpm\n' > "$NO_PY_OUT/precious.rpm"
cp "$NO_RM_BIN/rm" "$NO_PY_BIN/rm"
for util in bash env realpath readlink dirname basename cat mkdir mktemp chmod mv; do
  util_path="$(command -v "$util" || true)"
  [[ -n "$util_path" ]] && ln -sf "$util_path" "$NO_PY_BIN/$util"
done
if ! env PATH="$NO_PY_BIN" bash -c '! command -v python3 >/dev/null'; then
  fail "no-python3 PATH fixture still resolved python3"
fi
for b_kind in apt rpm; do
  b_flag="--deb-dir"; b_in="$GUARD_DIR/debs"
  [[ "$b_kind" == "rpm" ]] && { b_flag="--rpm-dir"; b_in="$GUARD_DIR/rpms"; }
  b_rc=0; b_out=""
  b_out="$(env PATH="$NO_PY_BIN" "$REPO_ROOT/packaging/${b_kind}/build-repo.sh" \
    "$b_flag" "$b_in" --out-dir "$NO_PY_OUT" --gpg-key DEADBEEF 2>&1)" || b_rc=$?
  [[ "$b_rc" -eq 2 ]] || fail "${b_kind} missing python3 expected exit 2, got rc=${b_rc}: ${b_out}"
  printf '%s\n' "$b_out" | grep -qF "required tool not found in PATH: python3" \
    || fail "${b_kind} missing python3 missing diagnostic: ${b_out}"
done
[[ "$(cat "$NO_PY_OUT/precious.deb")" == "precious-no-py-deb" && "$(cat "$NO_PY_OUT/precious.rpm")" == "precious-no-py-rpm" ]] \
  || fail "missing-python3 guard test altered or deleted $NO_PY_OUT/precious.*"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  for helper_case in canon validate export; do
    np_rc=0; np_out=""
    case "$helper_case" in
      canon) np_out="$(PATH="$NO_PY_BIN" canonicalize_path_into _dummy "$NO_PY_OUT" 2>&1)" || np_rc=$? ;;
      validate) np_out="$(PATH="$NO_PY_BIN" validate_safe_keyring_out_into _dummy "$GUARD_DIR/np.asc" "$NO_PY_OUT" "--rpm-dir" "$GUARD_DIR/rpms" 2>&1)" || np_rc=$? ;;
      export) np_out="$(PATH="$NO_PY_BIN" export_gpg_public_keyring "DEADBEEF" "$GUARD_DIR/np.asc" "$NO_PY_OUT" 2>&1)" || np_rc=$? ;;
    esac
    [[ "$np_rc" -eq 2 ]] || fail "guard helper (${helper_case}) expected exit 2 without python3, got rc=$np_rc: $np_out"
  done
)

# ENAMETOOLONG (>255-byte ASCII and 258-byte UTF-8 components) MUST fail closed under LC_ALL=C.UTF-8
LONG_SEG="$(python3 -I -c 'print("a" * 256)')"
LONG_RPMS="$GUARD_DIR/long-seg-rpms"
LONG_OUT="$GUARD_DIR/out-long"
mkdir -p "$LONG_RPMS" "$LONG_OUT"
printf 'precious-long\n' > "$LONG_OUT/precious.txt"
ln -s "/tmp/${LONG_SEG}/pkg.rpm" "$LONG_RPMS/long.rpm"
assert_cmd_fails_with "refusing destructive removal" "rpm ENAMETOOLONG ASCII segment fails closed" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$LONG_RPMS" --out-dir "$LONG_OUT" --gpg-key DEADBEEF
[[ "$(cat "$LONG_OUT/precious.txt")" == "precious-long" ]] \
  || fail "ASCII ENAMETOOLONG guard test altered $LONG_OUT/precious.txt"

UTF8_LONG_SEG="$(python3 -I -c 'print("\u20ac" * 86)')"
UTF8_PY_RPMS="$GUARD_DIR/utf8-py-rpms"
UTF8_PY_OUT="$GUARD_DIR/out-utf8-py"
mkdir -p "$UTF8_PY_RPMS" "$UTF8_PY_OUT"
printf 'precious-utf8-py\n' > "$UTF8_PY_OUT/precious.txt"
ln -s "$GUARD_DIR/nonexistent/${UTF8_LONG_SEG}/pkg.rpm" "$UTF8_PY_RPMS/utf8-py.rpm"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  py_err=""
  py_rc=0
  py_err="$(LC_ALL="C.UTF-8" symlink_chain_overlaps_out_dir "$UTF8_PY_OUT" "$GUARD_DIR/nonexistent/${UTF8_LONG_SEG}/pkg.rpm" 2>&1)" || py_rc=$?
  [[ "$py_rc" -eq 2 ]] || fail "Python walker expected exit 2 on nonexistent/<86-euro>/pkg.rpm, got rc=$py_rc: $py_err"
  printf '%s\n' "$py_err" | grep -qF "ENAMETOOLONG" || fail "Python walker missing ENAMETOOLONG diagnostic: $py_err"
)
assert_cmd_fails_with "refusing destructive removal" "rpm UTF-8 258-byte ENAMETOOLONG under nonexistent parent" \
  env LC_ALL="C.UTF-8" LANG="C.UTF-8" PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$UTF8_PY_RPMS" --out-dir "$UTF8_PY_OUT" --gpg-key DEADBEEF
[[ -f "$UTF8_PY_OUT/precious.txt" && "$(cat "$UTF8_PY_OUT/precious.txt")" == "precious-utf8-py" ]] \
  || fail "Python-walker UTF-8 258-byte ENAMETOOLONG test lost or altered $UTF8_PY_OUT/precious.txt"

# Symlinked --out-dir (with and without trailing '/', symlinked ancestor, cd -L relative, regfile/../victim, existing regular file)
SYM_OUT_EXT="$GUARD_DIR/sym-out-external"
mkdir -p "$SYM_OUT_EXT/rel-out" "$GUARD_DIR/victim"
printf 'external-precious\n' > "$SYM_OUT_EXT/precious.txt"
printf 'external-rel-precious\n' > "$SYM_OUT_EXT/rel-out/precious.txt"
printf 'precious-victim\n' > "$GUARD_DIR/victim/keep.txt"
OUT_REGFILE="$GUARD_DIR/out-existing-file"
printf 'precious-regfile\n' > "$OUT_REGFILE"
ln -s "$SYM_OUT_EXT" "$GUARD_DIR/out-is-symlink"
for bad_sym_out in \
  "$GUARD_DIR/out-is-symlink" \
  "$GUARD_DIR/out-is-symlink/" \
  "$GUARD_DIR/out-is-symlink/nested"; do
  assert_cmd_fails_with "refusing symlink" "apt symlinked --out-dir (${bad_sym_out})" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$GUARD_DIR/debs" --out-dir "$bad_sym_out" --gpg-key DEADBEEF
  assert_cmd_fails_with "refusing symlink" "rpm symlinked --out-dir (${bad_sym_out})" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "$bad_sym_out" --gpg-key DEADBEEF
done
(
  cd -L "$GUARD_DIR/out-is-symlink"
  assert_cmd_fails_with "refusing symlink component in --out-dir" "apt cd -L relative --out-dir" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$GUARD_DIR/debs" --out-dir "rel-out" --gpg-key DEADBEEF
  assert_cmd_fails_with "refusing symlink component in --out-dir" "rpm cd -L relative --out-dir" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "rel-out" --gpg-key DEADBEEF
)
assert_cmd_fails_with "non-directory before '..' in --out-dir" "apt --out-dir regfile/../victim" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/debs" --out-dir "$OUT_REGFILE/../victim" --gpg-key DEADBEEF
assert_cmd_fails_with "non-directory before '..' in --out-dir" "rpm --out-dir regfile/../victim" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$OUT_REGFILE/../victim" --gpg-key DEADBEEF
assert_cmd_fails_with "refusing non-directory --out-dir" "apt --out-dir existing regular file" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/debs" --out-dir "$OUT_REGFILE" --gpg-key DEADBEEF
assert_cmd_fails_with "refusing non-directory --out-dir" "rpm --out-dir existing regular file" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$OUT_REGFILE" --gpg-key DEADBEEF
[[ -L "$GUARD_DIR/out-is-symlink" && -f "$SYM_OUT_EXT/precious.txt" && -f "$SYM_OUT_EXT/rel-out/precious.txt" ]] \
  || fail "symlinked --out-dir test altered symlink or external target"
[[ -f "$OUT_REGFILE" && "$(cat "$OUT_REGFILE")" == "precious-regfile" && -f "$GUARD_DIR/victim/keep.txt" ]] \
  || fail "regfile/--out-dir guard test altered existing regular file or victim dir"

# --keyring-out symlink, empty, and overlap guards (both APT and RPM)
KR_TARGET="$GUARD_DIR/kr-target.txt"
KR_LINK="$GUARD_DIR/kr-symlink.asc"
printf 'untouched-keyring-target\n' > "$KR_TARGET"
ln -s "$KR_TARGET" "$KR_LINK"
assert_cmd_fails_with "--keyring-out must not be empty" "apt empty --keyring-out" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/debs" --out-dir "$GUARD_DIR/out-kr-empty" --gpg-key DEADBEEF --keyring-out ""
assert_cmd_fails_with "--keyring-out must not be empty" "rpm empty --keyring-out" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-kr-empty" --gpg-key DEADBEEF --keyring-out ""
assert_cmd_fails_with "refusing symlink" "apt symlink --keyring-out" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/debs" --out-dir "$GUARD_DIR/out-kr-sym" --gpg-key DEADBEEF --keyring-out "$KR_LINK"
assert_cmd_fails_with "refusing symlink" "rpm symlink --keyring-out" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-kr-sym" --gpg-key DEADBEEF --keyring-out "$KR_LINK"
assert_cmd_fails_with "overlaps --out-dir" "apt --keyring-out inside --out-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/debs" --out-dir "$GUARD_DIR/out-kr-ov" --gpg-key DEADBEEF --keyring-out "$GUARD_DIR/out-kr-ov/dists/stable/InRelease"
assert_cmd_fails_with "overlaps --out-dir" "rpm --keyring-out inside --out-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-kr-ov" --gpg-key DEADBEEF --keyring-out "$GUARD_DIR/out-kr-ov/repodata/repomd.xml"
assert_cmd_fails_with "overlaps --deb-dir" "apt --keyring-out inside --deb-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$GUARD_DIR/debs" --out-dir "$GUARD_DIR/out-kr-in" --gpg-key DEADBEEF --keyring-out "$GUARD_DIR/debs/key.asc"
assert_cmd_fails_with "overlaps --rpm-dir" "rpm --keyring-out inside --rpm-dir" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-kr-in" --gpg-key DEADBEEF --keyring-out "$GUARD_DIR/rpms/key.asc"
[[ "$(cat "$KR_TARGET")" == "untouched-keyring-target" ]] || fail "--keyring-out symlink guard modified target"

# Input package symlink targeting external --keyring-out MUST fail closed without overwriting target
KR_EXT_SHARED="$GUARD_DIR/shared.asc"
KR_EXT_RPMS="$GUARD_DIR/kr-ext-rpms"
KR_EXT_DEBS="$GUARD_DIR/kr-ext-debs"
mkdir -p "$KR_EXT_RPMS" "$KR_EXT_DEBS"
printf 'shared-external-keyring\n' > "$KR_EXT_SHARED"
ln -s "../shared.asc" "$KR_EXT_RPMS/item.rpm"
ln -s "../shared.asc" "$KR_EXT_DEBS/item.deb"
assert_cmd_fails_with "overlaps input path" "rpm input symlink targeting external --keyring-out" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$KR_EXT_RPMS" --out-dir "$GUARD_DIR/out-kr-ext-rpm" --gpg-key DEADBEEF --keyring-out "$KR_EXT_SHARED"
assert_cmd_fails_with "overlaps input path" "apt input symlink targeting external --keyring-out" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$KR_EXT_DEBS" --out-dir "$GUARD_DIR/out-kr-ext-apt" --gpg-key DEADBEEF --keyring-out "$KR_EXT_SHARED"
[[ "$(cat "$KR_EXT_SHARED")" == "shared-external-keyring" ]] || fail "input-symlink --keyring-out guard modified shared.asc"

# Hardlink samefile overlap between input package and --keyring-out MUST fail closed
KR_HL_RPMS="$GUARD_DIR/kr-hl-rpms"
KR_HL_OUT="$GUARD_DIR/kr-hardlink.asc"
mkdir -p "$KR_HL_RPMS"
printf 'hardlink-rpm-payload\n' > "$KR_HL_RPMS/hard.rpm"
ln "$KR_HL_RPMS/hard.rpm" "$KR_HL_OUT"
assert_cmd_fails_with "same file or directory" "rpm hardlink samefile --keyring-out" \
  env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$KR_HL_RPMS" --out-dir "$GUARD_DIR/out-kr-hl-py" --gpg-key DEADBEEF --keyring-out "$KR_HL_OUT"
[[ "$(cat "$KR_HL_OUT")" == "hardlink-rpm-payload" ]] || fail "hardlink samefile --keyring-out guard modified target"

# Direct unit tests for _keyring_samefile_overlaps_py & symlink_chain_overlaps_out_dir
# (overlap=0, disjoint=1, ENAMETOOLONG/PATH_MAX/ELOOP/ENOTDIR/EACCES=2, NUL-stdin argv=0 candidates, >1000-depth iterative walk)
SF_ELOOP_DIR="$GUARD_DIR/sf-eloop"
SF_REGFILE="$GUARD_DIR/sf-regfile"
mkdir -p "$SF_ELOOP_DIR"
printf 'reg\n' > "$SF_REGFILE"
ln -s "$SF_ELOOP_DIR/b" "$SF_ELOOP_DIR/a"
ln -s "$SF_ELOOP_DIR/a" "$SF_ELOOP_DIR/b"
PY_ARGV_WRAP_DIR="$GUARD_DIR/py-argv-wrap"
PY_ARGV_LOG="$GUARD_DIR/py-argv.log"
REAL_PYTHON3="$(command -v python3)"
mkdir -p "$PY_ARGV_WRAP_DIR"
cat <<MOCK_PY_ARGV > "$PY_ARGV_WRAP_DIR/python3"
#!/usr/bin/env bash
printf '%s\n' "\$#" > "${PY_ARGV_LOG}"
for arg in "\$@"; do printf 'ARG:%s\n' "\$arg" >> "${PY_ARGV_LOG}"; done
exec "${REAL_PYTHON3}" "\$@"
MOCK_PY_ARGV
chmod 0755 "$PY_ARGV_WRAP_DIR/python3"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  sf_rc=0; _keyring_samefile_overlaps_py "$KR_HL_OUT" "$KR_HL_RPMS/hard.rpm" >/dev/null 2>&1 || sf_rc=$?
  [[ "$sf_rc" -eq 0 ]] || fail "_keyring_samefile_overlaps_py expected exit 0 on hardlink pair, got rc=$sf_rc"
  sf_rc=0; _keyring_samefile_overlaps_py "$GUARD_DIR/disjoint-kr-py.asc" "$KR_HL_RPMS/hard.rpm" >/dev/null 2>&1 || sf_rc=$?
  [[ "$sf_rc" -eq 1 ]] || fail "_keyring_samefile_overlaps_py expected exit 1 on disjoint pair, got rc=$sf_rc"
  # NUL-delimited stdin MUST pass 0 candidate paths in argv (invariant holds even under ulimit -s unlimited)
  E2BIG_SEG="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  E2BIG_PREFIX="$GUARD_DIR/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}/${E2BIG_SEG}"
  KR_HL_NL_DIR="$GUARD_DIR/kr-hl-nl"
  mkdir -p "$KR_HL_NL_DIR"
  KR_HL_NL_CAND="${KR_HL_NL_DIR}/hard"$'\n'"link.rpm"
  ln "$KR_HL_OUT" "$KR_HL_NL_CAND"
  E2BIG_CANDS=()
  for ((e2_i = 0; e2_i < 1500; e2_i++)); do E2BIG_CANDS+=("${E2BIG_PREFIX}/p${e2_i}.rpm"); done
  E2BIG_CANDS+=("$KR_HL_NL_CAND")
  (
    ulimit -s 256 2>/dev/null || true
    sf_rc=0; PATH="$PY_ARGV_WRAP_DIR:$PATH" _keyring_samefile_overlaps_py "$KR_HL_OUT" "${E2BIG_CANDS[@]}" >/dev/null 2>&1 || sf_rc=$?
    [[ "$sf_rc" -eq 0 ]] || fail "_keyring_samefile_overlaps_py failed on NUL-stdin newline candidate list (rc=$sf_rc)"
    sf_rc=0; _keyring_samefile_overlaps_py "$KR_HL_OUT" "$KR_HL_NL_CAND" "${E2BIG_CANDS[@]}" >/dev/null 2>&1 || sf_rc=$?
    [[ "$sf_rc" -eq 0 ]] || fail "_keyring_samefile_overlaps_py failed on early-match NUL-stdin list (rc=$sf_rc)"
  )
  [[ "$(head -n1 "$PY_ARGV_LOG")" == "7" ]] || fail "python3 samefile received candidate paths in argv (argc=$(head -n1 "$PY_ARGV_LOG"))"
  if grep -qF "$E2BIG_PREFIX" "$PY_ARGV_LOG" || grep -qF "link.rpm" "$PY_ARGV_LOG"; then
    fail "candidate paths leaked into python3 argv instead of NUL-delimited stdin"
  fi
  # Crashing python3 exiting 1 MUST map to exit 2 (fail closed), never exit 1 (disjoint)
  CRASH_PY_BIN="$GUARD_DIR/crash-py-bin"
  mkdir -p "$CRASH_PY_BIN"
  printf '#!/usr/bin/env bash\nexit 1\n' > "$CRASH_PY_BIN/python3"
  chmod 0755 "$CRASH_PY_BIN/python3"
  sf_rc=0; PATH="$CRASH_PY_BIN:$PATH" _keyring_samefile_overlaps_py "$KR_HL_OUT" "$KR_HL_RPMS/hard.rpm" >/dev/null 2>&1 || sf_rc=$?
  [[ "$sf_rc" -eq 2 ]] || fail "crashing python3 (exit 1) was not mapped to fail-closed rc=2 (got rc=$sf_rc)"
  sf_rc=0; PATH="$CRASH_PY_BIN:$PATH" symlink_chain_overlaps_out_dir "$GUARD_DIR/out-crash" "$KR_HL_RPMS/hard.rpm" >/dev/null 2>&1 || sf_rc=$?
  [[ "$sf_rc" -eq 2 ]] || fail "crashing python3 (exit 1) in symlink walker was not mapped to rc=2 (got rc=$sf_rc)"
  sf_err=""; sf_rc=0
  sf_err="$(_keyring_samefile_overlaps_py "$KR_HL_OUT" "/tmp/${LONG_SEG}/pkg.rpm" 2>&1)" || sf_rc=$?
  [[ "$sf_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py expected exit 2 on ENAMETOOLONG, got rc=$sf_rc: $sf_err"
  PATH_MAX_CAND="$(python3 -I -c 'import sys; print(sys.argv[1] + "/." * 2200 + "/x")' "$GUARD_DIR")"
  sf_err=""; sf_rc=0
  sf_err="$(_keyring_samefile_overlaps_py "$KR_HL_OUT" "$PATH_MAX_CAND" 2>&1)" || sf_rc=$?
  [[ "$sf_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py expected exit 2 on >PATH_MAX path, got rc=$sf_rc: $sf_err"
  sf_err=""; sf_rc=0
  sf_err="$(symlink_chain_overlaps_out_dir "$GUARD_DIR/out-pathmax" "$PATH_MAX_CAND" 2>&1)" || sf_rc=$?
  [[ "$sf_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir expected exit 2 on >PATH_MAX path, got rc=$sf_rc: $sf_err"
  for bad_canon in "$PATH_MAX_CAND" "$SF_ELOOP_DIR/a" "$SF_REGFILE/../other"; do
    sf_err=""; sf_rc=0
    sf_err="$(canonicalize_path_into _c "$bad_canon" 2>&1)" || sf_rc=$?
    [[ "$sf_rc" -eq 2 ]] || fail "canonicalize_path_into expected exit 2 on (${bad_canon:0:64}), got rc=$sf_rc: $sf_err"
  done
  sf_err=""; sf_rc=0
  sf_err="$(_keyring_samefile_overlaps_py "$KR_HL_OUT" "$SF_ELOOP_DIR/a" 2>&1)" || sf_rc=$?
  [[ "$sf_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py expected exit 2 on ELOOP, got rc=$sf_rc: $sf_err"
  sf_err=""; sf_rc=0
  sf_err="$(symlink_chain_overlaps_out_dir "$GUARD_DIR/out-eloop" "$SF_ELOOP_DIR/a" 2>&1)" || sf_rc=$?
  [[ "$sf_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir expected exit 2 on ELOOP, got rc=$sf_rc: $sf_err"
  for bad_notdir in "$SF_REGFILE/." "$SF_REGFILE/"; do
    sf_err=""; sf_rc=0
    sf_err="$(_keyring_samefile_overlaps_py "$KR_HL_OUT" "$bad_notdir" 2>&1)" || sf_rc=$?
    [[ "$sf_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py expected exit 2 on ENOTDIR ($bad_notdir), got rc=$sf_rc: $sf_err"
    sf_err=""; sf_rc=0
    sf_err="$(symlink_chain_overlaps_out_dir "$GUARD_DIR/out-notdir" "$bad_notdir" 2>&1)" || sf_rc=$?
    [[ "$sf_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir expected exit 2 on ENOTDIR ($bad_notdir), got rc=$sf_rc: $sf_err"
  done
  if [[ "$(id -u)" -ne 0 ]]; then
    PY_SF_LOCKED="$GUARD_DIR/py-sf-locked"
    mkdir -p "$PY_SF_LOCKED"
    chmod 0000 "$PY_SF_LOCKED"
    sf_err=""; sf_rc=0
    sf_err="$(_keyring_samefile_overlaps_py "$PY_SF_LOCKED/key.asc" "$KR_HL_RPMS/hard.rpm" 2>&1)" || sf_rc=$?
    sf_err2=""; sf_rc2=0
    sf_err2="$(_keyring_samefile_overlaps_py "$KR_HL_OUT" "$PY_SF_LOCKED/cand.rpm" 2>&1)" || sf_rc2=$?
    sf_err3=""; sf_rc3=0
    sf_err3="$(_keyring_samefile_overlaps_py "$KR_HL_OUT" "$PY_SF_LOCKED/." 2>&1)" || sf_rc3=$?
    sf_err4=""; sf_rc4=0
    sf_err4="$(symlink_chain_overlaps_out_dir "$GUARD_DIR/out-locked-dot" "$PY_SF_LOCKED/." 2>&1)" || sf_rc4=$?
    sf_err5=""; sf_rc5=0
    sf_err5="$(canonicalize_path_into _c "$PY_SF_LOCKED/sub" 2>&1)" || sf_rc5=$?
    chmod 0700 "$PY_SF_LOCKED"
    [[ "$sf_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py expected exit 2 on locked ancestor, got rc=$sf_rc: $sf_err"
    [[ "$sf_rc2" -eq 2 ]] || fail "_keyring_samefile_overlaps_py expected exit 2 on locked candidate, got rc=$sf_rc2: $sf_err2"
    [[ "$sf_rc3" -eq 2 ]] || fail "_keyring_samefile_overlaps_py expected exit 2 on locked/., got rc=$sf_rc3: $sf_err3"
    [[ "$sf_rc4" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir expected exit 2 on locked/., got rc=$sf_rc4: $sf_err4"
    [[ "$sf_rc5" -eq 2 ]] || fail "canonicalize_path_into expected exit 2 on EACCES locked dir, got rc=$sf_rc5: $sf_err5"
  fi
)

# Dangling symlink in --out-dir, nonexistent --out-dir lexical overlap, trailing-slash normalization, and raw \xff bytes
DANG_DIR="$GUARD_DIR/dangling-out"
mkdir -p "$DANG_DIR/out" "$DANG_DIR/out-long" "$DANG_DIR/dst" "$DANG_DIR/ts/out" "$DANG_DIR/ts/rpms"
ln -s "$DANG_DIR/dst/not-yet-created.asc" "$DANG_DIR/out/dangling.link"
ln -s "/tmp/${LONG_SEG}/dangling.asc" "$DANG_DIR/out-long/overlong.link"
RAW_BYTE_DIR="${GUARD_DIR}/raw-"$'\xff'"-dir"
mkdir -p "$RAW_BYTE_DIR/out" "$RAW_BYTE_DIR/rpms" "$RAW_BYTE_DIR/dst"
RAW_LOCALE="C.UTF-8"
RAW_EN_LOCALE="$(locale -a 2>/dev/null | grep -iE '^en_US\.utf-?8$' | head -n 1 || true)"
if [[ -n "$RAW_EN_LOCALE" ]]; then RAW_LOCALE="$RAW_EN_LOCALE"; fi
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  # Dangling symlink pointing to not-yet-created --keyring-out -> overlap (0) & export refused; overlong dangling -> error (2)
  rc=0; _keyring_samefile_py_core "$DANG_DIR/dst/not-yet-created.asc" "$DANG_DIR/out" >/dev/null 2>&1 || rc=$?
  [[ "$rc" -eq 0 ]] || fail "dangling symlink in --out-dir to not-yet-created --keyring-out expected rc=0, got rc=$rc"
  dang_err=""; dang_rc=0
  dang_err="$(export_gpg_public_keyring "DEADBEEF" "$DANG_DIR/dst/not-yet-created.asc" "$DANG_DIR/out" 2>&1)" || dang_rc=$?
  [[ "$dang_rc" -ne 0 ]] || fail "export_gpg_public_keyring allowed dangling symlink target in --out-dir"
  printf '%s\n' "$dang_err" | grep -qF "same file or directory" || fail "dangling symlink export missing diagnostic: $dang_err"
  [[ ! -e "$DANG_DIR/dst/not-yet-created.asc" ]] || fail "dangling symlink export created --keyring-out target"
  rc=0; _keyring_samefile_py_core "$DANG_DIR/dst/not-yet-created.asc" "$DANG_DIR/out-long" >/dev/null 2>&1 || rc=$?
  [[ "$rc" -eq 2 ]] || fail "overlong dangling symlink in --out-dir expected rc=2, got rc=$rc"
  # Nonexistent --out-dir bidirectional lexical overlap in cmd_samefile
  rc=0; _keyring_samefile_py_core "$DANG_DIR/no-such-out/key.asc" "$DANG_DIR/no-such-out" >/dev/null 2>&1 || rc=$?
  [[ "$rc" -eq 0 ]] || fail "nonexistent --out-dir ancestor overlap expected rc=0, got rc=$rc"
  rc=0; _keyring_samefile_py_core "$DANG_DIR/no-such-out" "$DANG_DIR/no-such-out/sub" >/dev/null 2>&1 || rc=$?
  [[ "$rc" -eq 0 ]] || fail "nonexistent --out-dir descendant overlap expected rc=0, got rc=$rc"
  # Trailing-slash --out-dir in is_same_or_ancestor_path, symlink_chain_overlaps_out_dir, and validate_safe_keyring_out_into
  is_same_or_ancestor_path "$DANG_DIR/ts/out/" "$DANG_DIR/ts/out" \
    || fail "is_same_or_ancestor_path missed trailing-slash exact match"
  rc=0; symlink_chain_overlaps_out_dir "$DANG_DIR/ts/out/" "$DANG_DIR/ts/out" >/dev/null 2>&1 || rc=$?
  [[ "$rc" -eq 0 ]] || fail "symlink_chain_overlaps_out_dir missed trailing-slash exact match (rc=$rc)"
  rc=0; symlink_chain_overlaps_out_dir "$DANG_DIR/ts/out/" "$DANG_DIR/ts/out/pkg.rpm" >/dev/null 2>&1 || rc=$?
  [[ "$rc" -eq 0 ]] || fail "symlink_chain_overlaps_out_dir missed trailing-slash child match (rc=$rc)"
  ts_err=""; ts_rc=0
  ts_err="$(validate_safe_keyring_out_into _ts_kr "$DANG_DIR/ts/out/key.asc" "$DANG_DIR/ts/out/" "--rpm-dir" "$DANG_DIR/ts/rpms" 2>&1)" || ts_rc=$?
  [[ "$ts_rc" -ne 0 ]] || fail "validate_safe_keyring_out_into allowed overlap with trailing-slash --out-dir"
  printf '%s\n' "$ts_err" | grep -qF "overlaps --out-dir" || fail "trailing-slash keyring overlap missing diagnostic: $ts_err"
  # Raw non-UTF-8 byte \xff directory under en_US.utf8 (strict python3 -I stdout) -> zero UnicodeEncodeError + direct buffer write
  export LC_ALL="$RAW_LOCALE" LANG="$RAW_LOCALE"
  unset PYTHONIOENCODING
  raw_canon=""; raw_walk=""; raw_kr=""; raw_stdout_err=""; raw_walk_err=""
  raw_stdout_err="$(canonicalize_path_into raw_canon "$RAW_BYTE_DIR/out" 2>&1)"     || fail "canonicalize_path_into failed on raw \xff dir under $RAW_LOCALE: $raw_stdout_err"
  if printf '%s\n' "$raw_stdout_err" | LC_ALL=C grep -aqF "UnicodeEncodeError"; then
    fail "canonicalize_path_into triggered UnicodeEncodeError under $RAW_LOCALE: $raw_stdout_err"
  fi
  canonicalize_path_into raw_canon "$RAW_BYTE_DIR/out" || fail "canonicalize_path_into failed on raw \xff dir under $RAW_LOCALE"
  [[ "$raw_canon" == "$RAW_BYTE_DIR/out" ]] || fail "canonicalize_path_into corrupted raw \xff path"
  raw_walk_err="$(validate_non_symlink_out_dir_into raw_walk "$RAW_BYTE_DIR/out" "$PWD" 2>&1)"     || fail "validate_non_symlink_out_dir_into failed on raw \xff dir under $RAW_LOCALE: $raw_walk_err"
  if printf '%s\n' "$raw_walk_err" | LC_ALL=C grep -aqF "UnicodeEncodeError"; then
    fail "validate_non_symlink_out_dir_into triggered UnicodeEncodeError under $RAW_LOCALE: $raw_walk_err"
  fi
  validate_non_symlink_out_dir_into raw_walk "$RAW_BYTE_DIR/out" "$PWD" || fail "validate_non_symlink_out_dir_into failed on raw \xff dir"
  [[ "$raw_walk" == "$RAW_BYTE_DIR/out" ]] || fail "validate_non_symlink_out_dir_into corrupted raw \xff path"
  python3 -I - "$_REPO_GUARD_PY" "$RAW_BYTE_DIR/out" <<'PY_EMIT_CHECK'     || fail "emit_path did not write raw \xff bytes directly to sys.stdout.buffer"
import io, os, sys
src, target = sys.argv[1], sys.argv[2]
class StrictBufferOnlyStdout:
    def __init__(self):
        self.buffer = io.BytesIO()
    def write(self, *args, **kwargs):
        raise AssertionError("emit_path must write raw bytes to sys.stdout.buffer, not text sys.stdout.write")
    def flush(self):
        self.buffer.flush()
capture = StrictBufferOnlyStdout()
orig_stdout, orig_argv = sys.stdout, sys.argv
try:
    sys.stdout = capture
    sys.argv = ["repo-path-guard", "realpath", target, "/"]
    exec(src, {"__name__": "__main__"})
finally:
    sys.stdout, sys.argv = orig_stdout, orig_argv
expected = os.fsencode(target) + b"x"
assert capture.buffer.getvalue() == expected, f"emit_path mismatch: {capture.buffer.getvalue()!r} != {expected!r}"
PY_EMIT_CHECK
  validate_safe_keyring_out_into raw_kr "$RAW_BYTE_DIR/dst/key.asc" "$RAW_BYTE_DIR/out" "--rpm-dir" "$RAW_BYTE_DIR/rpms" \
    || fail "validate_safe_keyring_out_into failed on raw \xff dir"
  [[ "$raw_kr" == "$RAW_BYTE_DIR/dst/key.asc" ]] || fail "validate_safe_keyring_out_into corrupted raw \xff path"
  rc=0; symlink_chain_overlaps_out_dir "$RAW_BYTE_DIR/out" "$RAW_BYTE_DIR/out/pkg.rpm" >/dev/null 2>&1 || rc=$?
  [[ "$rc" -eq 0 ]] || fail "symlink_chain_overlaps_out_dir failed on raw \xff path (rc=$rc)"
  raw_err=""; py_raw_err=""; rc=0
  raw_err="$(canonicalize_path_into _raw_bad "$RAW_BYTE_DIR/${LONG_SEG}/x" 2>&1)" || rc=$?
  [[ "$rc" -eq 2 ]] || fail "canonicalize_path_into expected rc=2 on raw \xff ENAMETOOLONG (rc=$rc)"
  if printf '%s\n' "$raw_err" | LC_ALL=C grep -aqF "UnicodeEncodeError"; then
    fail "raw \xff diagnostic triggered UnicodeEncodeError: $raw_err"
  fi
  py_raw_err="$(printf '%s\n' "$raw_err" | head -n 1)"
  [[ "$py_raw_err" == "ERROR: cannot inspect path "* && "$py_raw_err" == *"$RAW_BYTE_DIR"* ]] \
    || fail "Python raw \xff stderr diagnostic did not preserve raw byte: $py_raw_err"
)

# Round-13 regressions: logical PWD validation, out_dir canonicalization/empty refusal, check_candidate hardening,
# deferred overlap exit in strict_realpath, and segment-level '..' guard under nonexistent parent.
R13_DIR="$GUARD_DIR/r13-regressions"
mkdir -p "$R13_DIR/apt" "$R13_DIR/out" "$R13_DIR/rpms" "$R13_DIR/dst/sub" "$R13_DIR/cwd-a" "$R13_DIR/cwd-b"
printf 'existing-descendant\n' > "$R13_DIR/dst/sub/existing.txt"
ln -s "$R13_DIR/dst" "$R13_DIR/sym-to-dst"
ln -s "$R13_DIR/cwd-a" "$R13_DIR/cwd-link"
ln -s "$R13_DIR/dst/dangling-target.asc" "$R13_DIR/out/link-to-kr.asc"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  # Correctness #2: nonexistent dir before '..' when sibling target exists -> exit 2
  [[ ! -e "$R13_DIR/missing" ]] || fail "precondition failed: $R13_DIR/missing exists"
  r13_rc=0; canonicalize_path_into _r13_c "$R13_DIR/missing/../apt" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 2 ]] || fail "canonicalize_path_into expected exit 2 on missing/../apt, got rc=$r13_rc"
  # Correctness #1: overlap early + ENAMETOOLONG later under missing dir -> exit 2 (never early exit 0)
  r13_rc=0; symlink_chain_overlaps_out_dir "$R13_DIR/out" "$R13_DIR/out/missing/${LONG_SEG}" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir expected exit 2 on out/missing/<256B>, got rc=$r13_rc"
  # Adversarial #1: unset PWD + relative path -> exit 2; non-absolute/empty base_pwd -> exit 2; swapped cd -L -> refused
  (
    cd "$R13_DIR"
    unset PWD
    r13_rc=0; canonicalize_path_into _r13_c "apt" 2>/dev/null || r13_rc=$?
    [[ "$r13_rc" -eq 2 ]] || fail "canonicalize_path_into with unset PWD + relative path expected rc=2, got rc=$r13_rc"
    r13_rc=0; symlink_chain_overlaps_out_dir "$R13_DIR/out" "apt" 2>/dev/null || r13_rc=$?
    [[ "$r13_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir with unset PWD + relative path expected rc=2, got rc=$r13_rc"
    r13_rc=0; validate_non_symlink_out_dir_into _r13_w "out" 2>/dev/null || r13_rc=$?
    [[ "$r13_rc" -eq 2 ]] || fail "validate_non_symlink_out_dir_into with unset PWD + relative path expected rc=2, got rc=$r13_rc"
  )
  r13_rc=0; validate_non_symlink_out_dir_into _r13_w "out" "relative/base" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 2 ]] || fail "validate_non_symlink_out_dir_into expected rc=2 on non-absolute base_pwd, got rc=$r13_rc"
  r13_rc=0; validate_non_symlink_out_dir_into _r13_w "out" "" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 2 ]] || fail "validate_non_symlink_out_dir_into expected rc=2 on empty base_pwd, got rc=$r13_rc"
  (
    cd -L "$R13_DIR/cwd-link"
    ln -sfn "$R13_DIR/cwd-b" "$R13_DIR/cwd-link"
    r13_rc=0; canonicalize_path_into _r13_c "sub" 2>/dev/null || r13_rc=$?
    [[ "$r13_rc" -eq 2 ]] || fail "canonicalize_path_into expected rc=2 after cd -L symlink swap, got rc=$r13_rc"
    r13_rc=0; symlink_chain_overlaps_out_dir "$R13_DIR/out" "sub" 2>/dev/null || r13_rc=$?
    [[ "$r13_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir expected rc=2 after cd -L symlink swap, got rc=$r13_rc"
    r13_rc=0; validate_non_symlink_out_dir_into _r13_w "sub" "$PWD" 2>/dev/null || r13_rc=$?
    [[ "$r13_rc" -eq 2 ]] || fail "validate_non_symlink_out_dir_into expected rc=2 after cd -L symlink swap, got rc=$r13_rc"
  )
  # Adversarial #2: empty, relative, non-canonical out_dir and out_dir walk in validate_safe_keyring_out_into
  r13_rc=0; validate_safe_keyring_out_into _r13_kr "$R13_DIR/dst/key.asc" "" "--rpm-dir" "$R13_DIR/rpms" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 2 ]] || fail "validate_safe_keyring_out_into expected rc=2 on empty out_dir, got rc=$r13_rc"
  (
    cd "$R13_DIR"
    r13_err=""; r13_rc=0
    r13_err="$(validate_safe_keyring_out_into _r13_kr "$R13_DIR/out/key.asc" "out" "--rpm-dir" "$R13_DIR/rpms" 2>&1)" || r13_rc=$?
    [[ "$r13_rc" -ne 0 ]] || fail "validate_safe_keyring_out_into allowed overlap with relative out_dir"
    printf '%s\n' "$r13_err" | grep -qF "overlaps --out-dir" || fail "relative out_dir overlap missing diagnostic: $r13_err"
  )
  r13_err=""; r13_rc=0
  r13_err="$(validate_safe_keyring_out_into _r13_kr "$R13_DIR/out/key.asc" "$R13_DIR//out" "--rpm-dir" "$R13_DIR/rpms" 2>&1)" || r13_rc=$?
  [[ "$r13_rc" -ne 0 ]] || fail "validate_safe_keyring_out_into allowed overlap with non-canonical // out_dir"
  printf '%s\n' "$r13_err" | grep -qF "overlaps --out-dir" || fail "non-canonical // out_dir overlap missing diagnostic: $r13_err"
  r13_err=""; r13_rc=0
  r13_err="$(validate_safe_keyring_out_into _r13_kr "$R13_DIR/dst/dangling-target.asc" "$R13_DIR/out" "--rpm-dir" "$R13_DIR/rpms" 2>&1)" || r13_rc=$?
  [[ "$r13_rc" -ne 0 ]] || fail "validate_safe_keyring_out_into missed dangling symlink inside out_dir"
  printf '%s\n' "$r13_err" | grep -qF "same file or directory" || fail "out_dir walk overlap missing samefile diagnostic: $r13_err"
  # Adversarial #3: empty candidate -> exit 2; nonexistent symlinked candidate, identical nonexistent, & non-symlink descendant
  r13_rc=0; _keyring_samefile_overlaps_py "$R13_DIR/dst/new.asc" "" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py expected rc=2 on empty candidate, got rc=$r13_rc"
  r13_rc=0; _keyring_samefile_overlaps_py "$R13_DIR/dst/new.asc" "$R13_DIR/sym-to-dst/new.asc" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 0 ]] || fail "_keyring_samefile_overlaps_py expected rc=0 on nonexistent symlinked candidate, got rc=$r13_rc"
  r13_rc=0; _keyring_samefile_overlaps_py "$R13_DIR/dst/new.asc" "$R13_DIR/dst/new.asc" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 0 ]] || fail "_keyring_samefile_overlaps_py expected rc=0 on identical nonexistent candidate, got rc=$r13_rc"
  r13_rc=0; _keyring_samefile_overlaps_py "$R13_DIR/dst" "$R13_DIR/dst/sub/existing.txt" 2>/dev/null || r13_rc=$?
  [[ "$r13_rc" -eq 0 ]] || fail "_keyring_samefile_overlaps_py expected rc=0 on existing non-symlink descendant inside kr, got rc=$r13_rc"
  r13_err=""; r13_rc=0
  r13_err="$(export_gpg_public_keyring "DEADBEEF" "$R13_DIR/dst/new.asc" "$R13_DIR/out" "" 2>&1)" || r13_rc=$?
  [[ "$r13_rc" -ne 0 ]] || fail "export_gpg_public_keyring allowed empty candidate"
  printf '%s\n' "$r13_err" | grep -qF "failed to inspect samefile overlap" || fail "empty candidate export missing diagnostic: $r13_err"
  r13_err=""; r13_rc=0
  r13_err="$(export_gpg_public_keyring "DEADBEEF" "$R13_DIR/dst/new.asc" "$R13_DIR/out" "$R13_DIR/sym-to-dst/new.asc" 2>&1)" || r13_rc=$?
  [[ "$r13_rc" -ne 0 ]] || fail "export_gpg_public_keyring allowed nonexistent symlinked candidate overlap"
  printf '%s\n' "$r13_err" | grep -qF "same file or directory" || fail "nonexistent symlinked candidate export missing diagnostic: $r13_err"
  [[ ! -e "$R13_DIR/dst/new.asc" ]] || fail "export_gpg_public_keyring created target despite nonexistent symlinked candidate overlap"
)

# Round-14 regressions: cmd_hops out_real canonicalization, cmd_samefile bash PWD validation, explicit empty
# export_gpg_public_keyring $3 refusal, deterministic rc=2 over rc=0 in cmd_samefile, check_cwd bypass removal,
# nonexistent PWD stat diagnostic, and missing/.. out_dir exact exit 2.
R14_DIR="$GUARD_DIR/r14-regressions"
R14_MOCK_BIN="$R14_DIR/mock-bin"
mkdir -p "$R14_DIR/out" "$R14_DIR/apt" "$R14_DIR/dst" "$R14_DIR/rpms" "$R14_DIR/cwd-a/sub" "$R14_DIR/cwd-b/sub"   "$R14_DIR/out-det-az" "$R14_DIR/out-det-za" "$R14_MOCK_BIN"
ln -s "$R14_DIR/out" "$R14_DIR/sym-to-out"
ln -s "$R14_DIR/loop-b" "$R14_DIR/loop-a"
ln -s "$R14_DIR/loop-a" "$R14_DIR/loop-b"
ln -s "$R14_DIR/cwd-a" "$R14_DIR/cwd-link"
ln -s "$R14_DIR/dst/new.asc" "$R14_DIR/out-det-az/a-overlap.link"
ln -s "/tmp/${LONG_SEG}/x" "$R14_DIR/out-det-az/z-overlong.link"
ln -s "/tmp/${LONG_SEG}/x" "$R14_DIR/out-det-za/a-overlong.link"
ln -s "$R14_DIR/dst/new.asc" "$R14_DIR/out-det-za/z-overlap.link"
cat <<'MOCK_GPG_R14' > "$R14_MOCK_BIN/gpg"
#!/usr/bin/env bash
printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----
fake-r14
-----END PGP PUBLIC KEY BLOCK-----
'
MOCK_GPG_R14
chmod 0755 "$R14_MOCK_BIN/gpg"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  # Adversarial #1: cmd_hops canonicalizes & validates out_real (relative, //, symlink -> 0; empty/256B/ELOOP/missing/.. -> 2)
  (
    cd "$R14_DIR"
    r14_rc=0; symlink_chain_overlaps_out_dir "out" "$R14_DIR/out/pkg.rpm" 2>/dev/null || r14_rc=$?
    [[ "$r14_rc" -eq 0 ]] || fail "symlink_chain_overlaps_out_dir relative out_real expected rc=0, got rc=$r14_rc"
  )
  r14_rc=0; symlink_chain_overlaps_out_dir "$R14_DIR//out" "$R14_DIR/out/pkg.rpm" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 0 ]] || fail "symlink_chain_overlaps_out_dir non-canonical // out_real expected rc=0, got rc=$r14_rc"
  r14_rc=0; symlink_chain_overlaps_out_dir "$R14_DIR/sym-to-out" "$R14_DIR/out/pkg.rpm" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 0 ]] || fail "symlink_chain_overlaps_out_dir symlinked out_real expected rc=0, got rc=$r14_rc"
  r14_rc=0; symlink_chain_overlaps_out_dir "" "$R14_DIR/out/pkg.rpm" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir empty out_real expected rc=2, got rc=$r14_rc"
  r14_rc=0; symlink_chain_overlaps_out_dir "$R14_DIR/${LONG_SEG}" "$R14_DIR/out/pkg.rpm" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir 256-byte out_real expected rc=2, got rc=$r14_rc"
  r14_rc=0; symlink_chain_overlaps_out_dir "$R14_DIR/loop-a" "$R14_DIR/out/pkg.rpm" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir ELOOP out_real expected rc=2, got rc=$r14_rc"
  r14_rc=0; symlink_chain_overlaps_out_dir "$R14_DIR/missing/../out" "$R14_DIR/out/pkg.rpm" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir missing/.. out_real expected rc=2, got rc=$r14_rc"
  if [[ "$(id -u)" -ne 0 ]]; then
    mkdir -p "$R14_DIR/locked-out/sub"
    chmod 0000 "$R14_DIR/locked-out"
    r14_rc=0; symlink_chain_overlaps_out_dir "$R14_DIR/locked-out/sub" "$R14_DIR/out/pkg.rpm" 2>/dev/null || r14_rc=$?
    chmod 0700 "$R14_DIR/locked-out"
    [[ "$r14_rc" -eq 2 ]] || fail "symlink_chain_overlaps_out_dir locked out_real expected rc=2, got rc=$r14_rc"
  fi
  # Adversarial #2: cmd_samefile validates bash PWD under unset PWD and after cd -L symlink swap
  (
    cd "$R14_DIR"
    unset PWD
    r14_err=""; r14_rc=0
    r14_err="$(_keyring_samefile_overlaps_py "$R14_DIR/dst/new.asc" "out" 2>&1)" || r14_rc=$?
    [[ "$r14_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py unset PWD expected rc=2, got rc=$r14_rc"
    printf '%s\n' "$r14_err" | grep -qF "invalid base working directory" || fail "_keyring_samefile_overlaps_py unset PWD missing diagnostic: $r14_err"
    r14_err=""; r14_rc=0
    r14_err="$(PATH="$R14_MOCK_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$R14_DIR/dst/unset-pwd.asc" "out" 2>&1)" || r14_rc=$?
    [[ "$r14_rc" -ne 0 ]] || fail "export_gpg_public_keyring succeeded under unset PWD with relative out_dir"
    printf '%s\n' "$r14_err" | grep -qF "failed to inspect samefile overlap" || fail "export_gpg_public_keyring unset PWD missing diagnostic: $r14_err"
    [[ ! -e "$R14_DIR/dst/unset-pwd.asc" ]] || fail "export_gpg_public_keyring created keyring under unset PWD"
  )
  (
    cd -L "$R14_DIR/cwd-link"
    ln -sfn "$R14_DIR/cwd-b" "$R14_DIR/cwd-link"
    r14_err=""; r14_rc=0
    r14_err="$(_keyring_samefile_overlaps_py "$R14_DIR/dst/new.asc" "sub" 2>&1)" || r14_rc=$?
    [[ "$r14_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py after cd -L swap expected rc=2, got rc=$r14_rc"
    printf '%s\n' "$r14_err" | grep -qF "does not match current working directory" || fail "_keyring_samefile_overlaps_py cd -L swap missing diagnostic: $r14_err"
    r14_err=""; r14_rc=0
    r14_err="$(PATH="$R14_MOCK_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$R14_DIR/dst/swap-pwd.asc" "sub" 2>&1)" || r14_rc=$?
    [[ "$r14_rc" -ne 0 ]] || fail "export_gpg_public_keyring succeeded after cd -L swap with relative out_dir"
    printf '%s\n' "$r14_err" | grep -qF "failed to inspect samefile overlap" || fail "export_gpg_public_keyring cd -L swap missing diagnostic: $r14_err"
    [[ ! -e "$R14_DIR/dst/swap-pwd.asc" ]] || fail "export_gpg_public_keyring created keyring after cd -L swap"
  )
  # Adversarial #3: explicit empty $3="" rejected in export_gpg_public_keyring; omitted $3 (2-arg form) still works
  r14_err=""; r14_rc=0
  r14_err="$(PATH="$R14_MOCK_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$R14_DIR/dst/empty-arg3.asc" "" 2>&1)" || r14_rc=$?
  [[ "$r14_rc" -eq 1 ]] || fail "export_gpg_public_keyring explicit empty \$3 expected rc=1, got rc=$r14_rc"
  printf '%s\n' "$r14_err" | grep -qF -- "--out-dir must not be empty" || fail "export_gpg_public_keyring explicit empty \$3 missing diagnostic: $r14_err"
  [[ ! -e "$R14_DIR/dst/empty-arg3.asc" ]] || fail "export_gpg_public_keyring created file despite explicit empty \$3"
  r14_rc=0; PATH="$R14_MOCK_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$R14_DIR/dst/empty-arg3-4.asc" "" "$R14_DIR/rpms" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 1 ]] || fail "export_gpg_public_keyring 4-arg explicit empty \$3 expected rc=1, got rc=$r14_rc"
  [[ ! -e "$R14_DIR/dst/empty-arg3-4.asc" ]] || fail "export_gpg_public_keyring 4-arg created file despite explicit empty \$3"
  PATH="$R14_MOCK_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$R14_DIR/dst/omitted-arg3.asc"     || fail "export_gpg_public_keyring 2-arg form (omitted out_dir) unexpectedly failed"
  [[ -s "$R14_DIR/dst/omitted-arg3.asc" ]] || fail "export_gpg_public_keyring 2-arg form did not create keyring"
  # Adversarial #4: deterministic rc=2 over rc=0 in cmd_samefile regardless of candidate or out_dir entry order
  r14_rc=0; _keyring_samefile_overlaps_py "$R14_DIR/dst/new.asc" "$R14_DIR/dst/new.asc" "" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py (overlap, empty) expected rc=2, got rc=$r14_rc"
  r14_rc=0; _keyring_samefile_overlaps_py "$R14_DIR/dst/new.asc" "" "$R14_DIR/dst/new.asc" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "_keyring_samefile_overlaps_py (empty, overlap) expected rc=2, got rc=$r14_rc"
  r14_rc=0; _keyring_samefile_py_core "$R14_DIR/dst/new.asc" "$R14_DIR/out-det-az" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "_keyring_samefile_py_core out-det-az (overlap before overlong) expected rc=2, got rc=$r14_rc"
  r14_rc=0; _keyring_samefile_py_core "$R14_DIR/dst/new.asc" "$R14_DIR/out-det-za" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "_keyring_samefile_py_core out-det-za (overlong before overlap) expected rc=2, got rc=$r14_rc"
  r14_rc=0; _keyring_samefile_py_core "$R14_DIR/out/key.asc" "$R14_DIR/out" "" 2>/dev/null || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "_keyring_samefile_py_core (out_dir overlap + empty cand) expected rc=2, got rc=$r14_rc"
  # Adversarial #5: validate_non_symlink_out_dir_into rejects mismatched $3 (check_cwd bypass removed)
  (
    cd "$R14_DIR/cwd-a"
    r14_err=""; r14_rc=0
    r14_err="$(validate_non_symlink_out_dir_into _r14_w "sub" "$R14_DIR/cwd-b" 2>&1)" || r14_rc=$?
    [[ "$r14_rc" -eq 2 ]] || fail "validate_non_symlink_out_dir_into mismatched \$3 expected rc=2, got rc=$r14_rc"
    printf '%s\n' "$r14_err" | grep -qF "does not match current working directory"       || fail "validate_non_symlink_out_dir_into mismatched \$3 missing diagnostic: $r14_err"
  )
  # Correctness #2: nonexistent PWD + relative child in canonicalize_path_into -> exit 2 with base-directory stat diagnostic
  (
    r14_bad_pwd="/nonexistent-handfest-pwd-$$"
    [[ ! -e "$r14_bad_pwd" ]] || fail "precondition failed: $r14_bad_pwd exists"
    PWD="$r14_bad_pwd"
    r14_err=""; r14_rc=0
    r14_err="$(canonicalize_path_into _r14_c "child" 2>&1)" || r14_rc=$?
    [[ "$r14_rc" -eq 2 ]] || fail "canonicalize_path_into nonexistent PWD expected rc=2, got rc=$r14_rc"
    printf '%s\n' "$r14_err" | grep -qF "cannot validate base working directory"       || fail "canonicalize_path_into nonexistent PWD missing stat diagnostic: $r14_err"
  )
  # Correctness #3: validate_safe_keyring_out_into with disjoint keyring and missing/../apt out_dir -> exact exit 2
  [[ ! -e "$R14_DIR/missing" ]] || fail "precondition failed: $R14_DIR/missing exists"
  r14_err=""; r14_rc=0
  r14_err="$(validate_safe_keyring_out_into _r14_kr "$R14_DIR/dst/disjoint.asc" "$R14_DIR/missing/../apt" "--rpm-dir" "$R14_DIR/rpms" 2>&1)" || r14_rc=$?
  [[ "$r14_rc" -eq 2 ]] || fail "validate_safe_keyring_out_into missing/../apt out_dir expected rc=2, got rc=$r14_rc"
  printf '%s\n' "$r14_err" | grep -qF "failed to canonicalize --out-dir"     || fail "validate_safe_keyring_out_into missing/../apt out_dir missing diagnostic: $r14_err"
)

# Deep (>1,000-level) directory tree MUST NOT hit RecursionError (iterative os.scandir stack)
DEEP_DIR="$GUARD_DIR/deep-scandir"
mkdir -p "$DEEP_DIR/out" "$DEEP_DIR/dst"
python3 -I - "$DEEP_DIR/out" "$DEEP_DIR/dst/overlap.asc" <<'PY_DEEP'
import os, sys
root, dst = sys.argv[1], sys.argv[2]
cur = root
for _ in range(1050):
    cur = os.path.join(cur, "a")
    os.mkdir(cur)
leaf = os.path.join(cur, "leaf.txt")
with open(leaf, "w", encoding="utf-8") as f:
    f.write("deep-leaf\n")
os.link(leaf, dst)
PY_DEEP
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  deep_rc=0; _keyring_samefile_py_core "$DEEP_DIR/dst/overlap.asc" "$DEEP_DIR/out" >/dev/null 2>&1 || deep_rc=$?
  [[ "$deep_rc" -eq 0 ]] || fail "iterative scandir failed to detect hardlink at depth 1050 (rc=$deep_rc)"
  deep_rc=0; _keyring_samefile_py_core "$DEEP_DIR/dst/disjoint.asc" "$DEEP_DIR/out" >/dev/null 2>&1 || deep_rc=$?
  [[ "$deep_rc" -eq 1 ]] || fail "iterative scandir failed on disjoint keyring at depth 1050 (rc=$deep_rc)"
)

# Existing non-regular --keyring-out target (directory and FIFO) MUST fail closed
KR_EXISTING_DIR="$GUARD_DIR/kr-existing-dir"
KR_EXISTING_FIFO="$GUARD_DIR/kr-existing-fifo"
mkdir -p "$KR_EXISTING_DIR"
mkfifo "$KR_EXISTING_FIFO"
for bad_kr_nonreg in "$KR_EXISTING_DIR" "$KR_EXISTING_FIFO"; do
  assert_cmd_fails_with "refusing non-regular --keyring-out target" "apt non-regular --keyring-out (${bad_kr_nonreg})" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$GUARD_DIR/debs" --out-dir "$GUARD_DIR/out-kr-nonreg-apt" --gpg-key DEADBEEF --keyring-out "$bad_kr_nonreg"
  assert_cmd_fails_with "refusing non-regular --keyring-out target" "rpm non-regular --keyring-out (${bad_kr_nonreg})" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "$GUARD_DIR/out-kr-nonreg-rpm" --gpg-key DEADBEEF --keyring-out "$bad_kr_nonreg"
done

# Mocked gpg exiting 0 with 0 bytes on --export MUST fail closed and preserve pre-existing keyring file
KR_EMPTY_DIR="$GUARD_DIR/kr-empty-export"
KR_EMPTY_BIN="$KR_EMPTY_DIR/mock-bin"
KR_PREEXISTING="$KR_EMPTY_DIR/existing-keyring.asc"
mkdir -p "$KR_EMPTY_BIN"
printf 'original-keyring-content\n' > "$KR_PREEXISTING"
cat <<'MOCK_CR_EMPTY' > "$KR_EMPTY_BIN/createrepo_c"
#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$3/repodata"
printf '<?xml version="1.0" encoding="UTF-8"?><repomd/>\n' > "$3/repodata/repomd.xml"
MOCK_CR_EMPTY
cat <<'MOCK_GPG_EMPTY' > "$KR_EMPTY_BIN/gpg"
#!/usr/bin/env bash
set -euo pipefail
out_file=""
is_export=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --export) is_export=1; shift ;;
    -o) out_file="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ "$is_export" -eq 1 ]]; then
  exit 0
fi
[[ -n "$out_file" ]] && printf 'dummy-sig\n' > "$out_file"
MOCK_GPG_EMPTY
chmod 0755 "$KR_EMPTY_BIN/createrepo_c" "$KR_EMPTY_BIN/gpg"
assert_cmd_fails_with "exported public keyring is empty" "rpm mocked gpg 0-byte --export preserves pre-existing keyring" \
  env PATH="$KR_EMPTY_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$GUARD_DIR/rpms" --out-dir "$KR_EMPTY_DIR/out" --gpg-key DEADBEEF --keyring-out "$KR_PREEXISTING"
[[ "$(cat "$KR_PREEXISTING")" == "original-keyring-content" ]] \
  || fail "0-byte gpg --export clobbered pre-existing keyring file"
[[ -z "$(find "$KR_EMPTY_DIR" -maxdepth 1 -name '.handfest-keyring.*')" ]] \
  || fail "0-byte gpg --export left behind temporary keyring file"

# Mid-run non-immediate ancestor swap during export_gpg_public_keyring MUST refuse chmod, mv, and rm on decoy
KR_SWAP_DIR="$GUARD_DIR/kr-ancestor-swap"
KR_SWAP_BIN="$KR_SWAP_DIR/mock-bin"
KR_SWAP_DECOY="$KR_SWAP_DIR/decoy"
KR_SWAP_ANC="$KR_SWAP_DIR/anc"
mkdir -p "$KR_SWAP_BIN" "$KR_SWAP_DECOY/sub" "$KR_SWAP_ANC/sub"
cp "$KR_EMPTY_BIN/createrepo_c" "$KR_SWAP_BIN/createrepo_c"
cat <<'MOCK_GPG_SWAP' > "$KR_SWAP_BIN/gpg"
#!/usr/bin/env bash
set -euo pipefail
out_file=""
is_export=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --export) is_export=1; shift ;;
    -o) out_file="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ "$is_export" -eq 1 ]]; then
  printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----\n'
  cp -a "$SWAP_ANC_PATH/sub"/. "$SWAP_DECOY_PATH/sub/"
  chmod 0600 "$SWAP_DECOY_PATH/sub"/.handfest-keyring.*
  mv "$SWAP_ANC_PATH" "${SWAP_ANC_PATH}.orig"
  ln -s "$SWAP_DECOY_PATH" "$SWAP_ANC_PATH"
  exit 0
fi
[[ -n "$out_file" ]] && printf 'dummy-sig\n' > "$out_file"
MOCK_GPG_SWAP
chmod 0755 "$KR_SWAP_BIN/gpg"
assert_cmd_fails_with "refusing symlink component in --keyring-out" "rpm mid-run ancestor swap during keyring export" \
  env PATH="$KR_SWAP_BIN:$PATH" SWAP_ANC_PATH="$KR_SWAP_ANC" SWAP_DECOY_PATH="$KR_SWAP_DECOY" \
    "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "$KR_SWAP_DIR/out" --gpg-key DEADBEEF --keyring-out "$KR_SWAP_ANC/sub/keyring.asc"
[[ ! -e "$KR_SWAP_DECOY/sub/keyring.asc" ]] \
  || fail "mid-run ancestor swap allowed keyring export to write into decoy directory"
DECOY_TMP_FILE="$(find "$KR_SWAP_DECOY/sub" -maxdepth 1 -name '.handfest-keyring.*' | head -n1)"
[[ -n "$DECOY_TMP_FILE" && -f "$DECOY_TMP_FILE" ]] \
  || fail "mid-run ancestor swap allowed cleanup rm -f to delete decoy file"
[[ "$(file_mode_octal "$DECOY_TMP_FILE")" == "0600" ]] \
  || fail "mid-run ancestor swap allowed chmod 0644 on decoy file (got $(file_mode_octal "$DECOY_TMP_FILE"))"

# Pre-mkdir ancestor swap BEFORE export_gpg_public_keyring MUST fail closed without creating dirs inside decoy
KR_PRE_DIR="$GUARD_DIR/kr-pre-mkdir-swap"
KR_PRE_BIN="$KR_PRE_DIR/mock-bin"
KR_PRE_DECOY="$KR_PRE_DIR/decoy"
KR_PRE_ANC="$KR_PRE_DIR/anc"
mkdir -p "$KR_PRE_BIN" "$KR_PRE_DECOY" "$KR_PRE_ANC"
cat <<'MOCK_CR_SWAP' > "$KR_PRE_BIN/createrepo_c"
#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$3/repodata"
printf '<?xml version="1.0" encoding="UTF-8"?><repomd/>\n' > "$3/repodata/repomd.xml"
mv "$PRE_ANC_PATH" "${PRE_ANC_PATH}.orig"
ln -s "$PRE_DECOY_PATH" "$PRE_ANC_PATH"
MOCK_CR_SWAP
cp "$KR_EMPTY_BIN/gpg" "$KR_PRE_BIN/gpg"
chmod 0755 "$KR_PRE_BIN/createrepo_c"
assert_cmd_fails_with "refusing symlink component in --keyring-out" "rpm pre-mkdir ancestor swap refuses mkdir inside decoy" \
  env PATH="$KR_PRE_BIN:$PATH" PRE_ANC_PATH="$KR_PRE_ANC" PRE_DECOY_PATH="$KR_PRE_DECOY" \
    "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "$KR_PRE_DIR/out" --gpg-key DEADBEEF --keyring-out "$KR_PRE_ANC/newsub/keyring.asc"
[[ ! -e "$KR_PRE_DECOY/newsub" ]] \
  || fail "pre-mkdir ancestor swap created subdirectory inside decoy directory"

# Ordinary finalization failures (chmod and mv failing with valid ancestor chain) MUST remove staging tmp file
KR_FIN_DIR="$GUARD_DIR/kr-finalization-cleanup"
KR_FIN_BIN="$KR_FIN_DIR/mock-bin"
mkdir -p "$KR_FIN_BIN" "$KR_FIN_DIR/out-valid"
cat <<'MOCK_GPG_OK' > "$KR_FIN_BIN/gpg"
#!/usr/bin/env bash
printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----\n'
MOCK_GPG_OK
chmod 0755 "$KR_FIN_BIN/gpg"
for fin_fail_tool in chmod mv; do
  FIN_CASE_BIN="$KR_FIN_DIR/fail-${fin_fail_tool}-bin"
  FIN_CASE_DST="$KR_FIN_DIR/dst-${fin_fail_tool}"
  FIN_CASE_MARKER="$KR_FIN_DIR/marker-${fin_fail_tool}"
  mkdir -p "$FIN_CASE_BIN" "$FIN_CASE_DST"
  cp "$KR_FIN_BIN/gpg" "$FIN_CASE_BIN/gpg"
  cat <<MOCK_FAIL_TOOL > "$FIN_CASE_BIN/$fin_fail_tool"
#!/usr/bin/env bash
printf 'invoked\n' > "${FIN_CASE_MARKER}"
echo "simulated ${fin_fail_tool} failure" >&2
exit 1
MOCK_FAIL_TOOL
  chmod 0755 "$FIN_CASE_BIN/$fin_fail_tool"
  (
    source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
    if PATH="$FIN_CASE_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$FIN_CASE_DST/keyring.asc" "$KR_FIN_DIR/out-valid" "$GUARD_DIR/rpms" 2>/dev/null; then
      fail "export_gpg_public_keyring unexpectedly succeeded when ${fin_fail_tool} failed"
    fi
  )
  [[ -f "$FIN_CASE_MARKER" ]] \
    || fail "mocked ${fin_fail_tool} never ran during export_gpg_public_keyring finalization test"
  [[ -z "$(find "$FIN_CASE_DST" -maxdepth 1 -name '.handfest-keyring.*')" ]] \
    || fail "export_gpg_public_keyring leaked staging file when ${fin_fail_tool} failed"
done

# Mocked gpg writing non-empty bytes and exiting 1 MUST fail closed, remove tmp file, and preserve pre-existing keyring
FIN_GPG_FAIL_BIN="$KR_FIN_DIR/fail-gpg-bin"
FIN_GPG_FAIL_DST="$KR_FIN_DIR/dst-gpg-fail"
FIN_GPG_FAIL_MARKER="$KR_FIN_DIR/marker-gpg-fail"
mkdir -p "$FIN_GPG_FAIL_BIN" "$FIN_GPG_FAIL_DST"
printf 'keep-existing-keyring\n' > "$FIN_GPG_FAIL_DST/keyring.asc"
cat <<MOCK_GPG_FAIL > "$FIN_GPG_FAIL_BIN/gpg"
#!/usr/bin/env bash
printf 'invoked\n' > "${FIN_GPG_FAIL_MARKER}"
printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----\npartial-key-bytes\n'
exit 1
MOCK_GPG_FAIL
chmod 0755 "$FIN_GPG_FAIL_BIN/gpg"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  gpg_fail_err=""
  if gpg_fail_err="$(PATH="$FIN_GPG_FAIL_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$FIN_GPG_FAIL_DST/keyring.asc" "$KR_FIN_DIR/out-valid" "$GUARD_DIR/rpms" 2>&1)"; then
    fail "export_gpg_public_keyring unexpectedly succeeded when gpg exited 1 with non-empty output"
  fi
  printf '%s\n' "$gpg_fail_err" | grep -qF "failed to export public keyring" \
    || fail "nonzero gpg export missing expected diagnostic: $gpg_fail_err"
)
[[ -f "$FIN_GPG_FAIL_MARKER" ]] \
  || fail "mocked failing gpg never ran during nonzero-gpg cleanup test"
[[ "$(cat "$FIN_GPG_FAIL_DST/keyring.asc")" == "keep-existing-keyring" ]] \
  || fail "nonzero gpg export clobbered pre-existing keyring"
[[ -z "$(find "$FIN_GPG_FAIL_DST" -maxdepth 1 -name '.handfest-keyring.*')" ]] \
  || fail "nonzero gpg export leaked staging temp file"

# Post-build samefile alias check MUST catch freshly-created --out-dir / output-file overlaps
KR_ALIAS_DIR="$GUARD_DIR/kr-fresh-out-alias"
KR_ALIAS_BIN="$KR_ALIAS_DIR/mock-bin"
mkdir -p "$KR_ALIAS_BIN"
cat <<'MOCK_CR_ALIAS' > "$KR_ALIAS_BIN/createrepo_c"
#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$3/repodata"
printf '<?xml version="1.0" encoding="UTF-8"?><repomd/>\n' > "$3/repodata/repomd.xml"
ln "$3/repodata/repomd.xml" "$ALIAS_KR_PATH"
MOCK_CR_ALIAS
cp "$KR_FIN_BIN/gpg" "$KR_ALIAS_BIN/gpg"
cat <<'MOCK_GPG_ALIAS' > "$KR_ALIAS_BIN/gpg"
#!/usr/bin/env bash
set -euo pipefail
out_file=""
is_export=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --export) is_export=1; shift ;;
    -o) out_file="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ "$is_export" -eq 1 ]]; then
  printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----\n'
  exit 0
fi
[[ -n "$out_file" ]] && printf 'dummy-sig\n' > "$out_file"
MOCK_GPG_ALIAS
chmod 0755 "$KR_ALIAS_BIN/createrepo_c" "$KR_ALIAS_BIN/gpg"
assert_cmd_fails_with "same file or directory" "rpm post-build samefile check rejects alias of freshly created --out-dir file" \
  env PATH="$KR_ALIAS_BIN:$PATH" ALIAS_KR_PATH="$KR_ALIAS_DIR/alias-key.asc" \
    "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "$KR_ALIAS_DIR/out" --gpg-key DEADBEEF --keyring-out "$KR_ALIAS_DIR/alias-key.asc"
grep -qF "<repomd/>" "$KR_ALIAS_DIR/out/repodata/repomd.xml" \
  || fail "post-build samefile alias test overwrote freshly created repomd.xml"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  alias_err=""
  if alias_err="$(PATH="$KR_FIN_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$KR_ALIAS_DIR/out/repodata/new-key.asc" "$KR_ALIAS_DIR/out" "$GUARD_DIR/rpms" 2>&1)"; then
    fail "export_gpg_public_keyring allowed writing inside freshly-created --out-dir subdir"
  fi
  printf '%s\n' "$alias_err" | grep -qF "same file or directory" \
    || fail "export_gpg_public_keyring post-build subdir alias missing samefile diagnostic: $alias_err"
)
[[ ! -e "$KR_ALIAS_DIR/out/repodata/new-key.asc" ]] \
  || fail "export_gpg_public_keyring created keyring inside freshly-created --out-dir subdir"

# Post-mkdir alias appearing DURING mkdir MUST be caught by the post-mkdir overlap check
REAL_MKDIR="$(command -v mkdir)"
REAL_LN="$(command -v ln)"
KR_PM_DIR="$GUARD_DIR/kr-post-mkdir-alias"
KR_PM_BIN="$KR_PM_DIR/mock-bin"
KR_PM_OUT="$KR_PM_DIR/out"
KR_PM_DST="$KR_PM_DIR/dst"
KR_PM_MARKER="$KR_PM_DIR/mkdir-ran"
mkdir -p "$KR_PM_BIN" "$KR_PM_OUT/repodata" "$KR_PM_DST"
printf '<?xml version="1.0" encoding="UTF-8"?><repomd/>\n' > "$KR_PM_OUT/repodata/repomd.xml"
cp "$KR_FIN_BIN/gpg" "$KR_PM_BIN/gpg"
cat <<MOCK_MKDIR_ALIAS > "$KR_PM_BIN/mkdir"
#!/usr/bin/env bash
set -euo pipefail
"${REAL_MKDIR}" "\$@"
printf 'invoked\n' > "${KR_PM_MARKER}"
"${REAL_LN}" "${KR_PM_OUT}/repodata/repomd.xml" "${KR_PM_DST}/sub/keyring.asc"
MOCK_MKDIR_ALIAS
chmod 0755 "$KR_PM_BIN/mkdir"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  pm_err=""
  if pm_err="$(PATH="$KR_PM_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$KR_PM_DST/sub/keyring.asc" "$KR_PM_OUT" "$GUARD_DIR/rpms" 2>&1)"; then
    fail "post-mkdir overlap check failed to catch alias created during mkdir"
  fi
  printf '%s\n' "$pm_err" | grep -qF "same file or directory" \
    || fail "post-mkdir overlap check missing samefile diagnostic: $pm_err"
)
[[ -f "$KR_PM_MARKER" ]] || fail "mocked mkdir never ran in post-mkdir alias test"
grep -qF "<repomd/>" "$KR_PM_OUT/repodata/repomd.xml" \
  || fail "post-mkdir alias test corrupted repomd.xml"
[[ -z "$(find "$KR_PM_DST/sub" -maxdepth 1 -name '.handfest-keyring.*')" ]] \
  || fail "post-mkdir alias test created staging file after alias appeared"

# Relative -delete out_dir, __HANDFEST_FIND_OK__, caller noglob (set -f), and failglob MUST be handled safely
KR_DEL_DIR="$GUARD_DIR/kr-dash-delete"
mkdir -p "$KR_DEL_DIR/-delete" "$KR_DEL_DIR/empty-out" "$KR_DEL_DIR/dst"
printf 'keep-precious\n' > "$KR_DEL_DIR/-delete/precious.txt"
printf 'sentinel-named-file\n' > "$KR_DEL_DIR/-delete/__HANDFEST_FIND_OK__"
ln "$KR_DEL_DIR/-delete/__HANDFEST_FIND_OK__" "$KR_DEL_DIR/dst/overlap.asc"
(
  cd "$KR_DEL_DIR"
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  PATH="$KR_FIN_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$KR_DEL_DIR/dst/keyring.asc" "-delete" \
    || fail "export_gpg_public_keyring failed on disjoint relative -delete out_dir"
  set -f
  del_err=""
  if del_err="$(PATH="$KR_FIN_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$KR_DEL_DIR/dst/overlap.asc" "-delete" 2>&1)"; then
    fail "export_gpg_public_keyring missed hardlink overlap with -delete/__HANDFEST_FIND_OK__ under noglob"
  fi
  printf '%s\n' "$del_err" | grep -qF "same file or directory" \
    || fail "export_gpg_public_keyring -delete overlap missing samefile diagnostic: $del_err"
  set +f
  shopt -s failglob
  PATH="$KR_FIN_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$KR_DEL_DIR/dst/empty-ok.asc" "$KR_DEL_DIR/empty-out" \
    || fail "export_gpg_public_keyring failed on empty --out-dir under failglob"
)
[[ -f "$KR_DEL_DIR/-delete/precious.txt" && "$(cat "$KR_DEL_DIR/-delete/precious.txt")" == "keep-precious" ]] \
  || fail "export_gpg_public_keyring deleted or modified -delete/precious.txt"
[[ -f "$KR_DEL_DIR/-delete/__HANDFEST_FIND_OK__" && "$(cat "$KR_DEL_DIR/-delete/__HANDFEST_FIND_OK__")" == "sentinel-named-file" ]] \
  || fail "export_gpg_public_keyring deleted or modified -delete/__HANDFEST_FIND_OK__"

# export_gpg_public_keyring MUST fail closed on 0000 locked dirs and locked/. symlinks (EACCES, non-root)
if [[ "$(id -u)" -ne 0 ]]; then
  KR_EACCES_DIR="$GUARD_DIR/kr-export-eacces"
  mkdir -p "$KR_EACCES_DIR/out/locked-sub" "$KR_EACCES_DIR/out-dotlink" "$KR_EACCES_DIR/locked-cand" "$KR_EACCES_DIR/dst"
  printf 'preserve-target\n' > "$KR_EACCES_DIR/dst/keyring.asc"
  ln -s "$KR_EACCES_DIR/locked-cand/." "$KR_EACCES_DIR/out-dotlink/badlink"
  chmod 0000 "$KR_EACCES_DIR/out/locked-sub" "$KR_EACCES_DIR/locked-cand"
  (
    source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
    if PATH="$KR_FIN_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$KR_EACCES_DIR/dst/keyring.asc" "$KR_EACCES_DIR/out" 2>/dev/null; then
      fail "export_gpg_public_keyring succeeded despite 0000 subdir inside out_dir"
    fi
    if PATH="$KR_FIN_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$KR_EACCES_DIR/dst/keyring.asc" "$KR_EACCES_DIR/out-dotlink" 2>/dev/null; then
      fail "export_gpg_public_keyring succeeded despite symlink to locked/. inside out_dir"
    fi
    if PATH="$KR_FIN_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "$KR_EACCES_DIR/dst/keyring.asc" "$KR_FIN_DIR/out-valid" "$KR_EACCES_DIR/locked-cand/pkg.rpm" 2>/dev/null; then
      fail "export_gpg_public_keyring succeeded despite 0000 locked candidate dir"
    fi
  )
  chmod 0700 "$KR_EACCES_DIR/out/locked-sub" "$KR_EACCES_DIR/locked-cand"
  [[ "$(cat "$KR_EACCES_DIR/dst/keyring.asc")" == "preserve-target" ]] \
    || fail "export_gpg_public_keyring modified target despite EACCES failure"
fi

# Root-parent template normalization (/keyring.asc -> /.handfest-keyring.XXXXXX, never //) + tmp-chain/rm helpers
KR_ROOT_DIR="$GUARD_DIR/kr-root-parent"
KR_ROOT_BIN="$KR_ROOT_DIR/mock-bin"
KR_ROOT_ARG_FILE="$KR_ROOT_DIR/mktemp-arg"
mkdir -p "$KR_ROOT_BIN"
printf 'tmp-payload\n' > "$KR_ROOT_DIR/.handfest-keyring.unit1"
cat <<'MOCK_MKDIR_NOOP' > "$KR_ROOT_BIN/mkdir"
#!/usr/bin/env bash
exit 0
MOCK_MKDIR_NOOP
cat <<MOCK_MKTEMP_CAP > "$KR_ROOT_BIN/mktemp"
#!/usr/bin/env bash
printf '%s' "\$1" > "${KR_ROOT_ARG_FILE}"
exit 1
MOCK_MKTEMP_CAP
chmod 0755 "$KR_ROOT_BIN/mkdir" "$KR_ROOT_BIN/mktemp"
(
  source "$REPO_ROOT/packaging/lib/repo-path-guard.sh"
  _keyring_check_tmp_chain "/.handfest-keyring.XXXXXX" 2>/dev/null \
    || fail "_keyring_check_tmp_chain rejected single-slash root tmp path"
  if _keyring_check_tmp_chain "//.handfest-keyring.XXXXXX" 2>/dev/null; then
    fail "_keyring_check_tmp_chain accepted double-slash root tmp path"
  fi
  _keyring_safe_rm_tmp "//${KR_ROOT_DIR#/}/.handfest-keyring.unit1" 2>/dev/null || true
  [[ -f "$KR_ROOT_DIR/.handfest-keyring.unit1" ]] \
    || fail "_keyring_safe_rm_tmp removed file via non-normalized double-slash path"
  _keyring_safe_rm_tmp "$KR_ROOT_DIR/.handfest-keyring.unit1"
  [[ ! -e "$KR_ROOT_DIR/.handfest-keyring.unit1" ]] \
    || fail "_keyring_safe_rm_tmp failed to remove valid single-slash tmp file"
  if PATH="$KR_ROOT_BIN:$PATH" export_gpg_public_keyring "DEADBEEF" "/handfest-root-test-keyring.asc" 2>/dev/null; then
    fail "export_gpg_public_keyring unexpectedly succeeded with failing mktemp mock"
  fi
)
[[ -f "$KR_ROOT_ARG_FILE" ]] || fail "mocked mktemp never ran in root-parent template test"
[[ "$(cat "$KR_ROOT_ARG_FILE")" == "/.handfest-keyring.XXXXXX" ]] \
  || fail "root-parent mktemp template expected '/.handfest-keyring.XXXXXX', got '$(cat "$KR_ROOT_ARG_FILE")'"

# EACCES locked intermediate symlink directory & locked/.. MUST fail closed in both Python and pure-bash paths
if [[ "$(id -u)" -ne 0 ]]; then
  LOCKED_DIR="$GUARD_DIR/locked"
  LOCKED_OUT="$GUARD_DIR/out-locked"
  LOCKED_RPMS="$GUARD_DIR/locked-rpms"
  LOCKED_DEBS="$GUARD_DIR/locked-debs"
  LOCKED_DD_RPMS="$GUARD_DIR/locked-dd-rpms"
  LOCKED_DD_OUT="$GUARD_DIR/out-locked-dd"
  mkdir -p "$LOCKED_DIR" "$LOCKED_OUT" "$LOCKED_RPMS" "$LOCKED_DEBS" "$LOCKED_DD_RPMS" "$LOCKED_DD_OUT"
  printf 'precious-rpm\n' > "$LOCKED_OUT/precious.rpm"
  printf 'precious-deb\n' > "$LOCKED_OUT/precious.deb"
  printf 'outside-dd-rpm\n' > "$GUARD_DIR/outside-dd.rpm"
  printf 'precious-dd\n' > "$LOCKED_DD_OUT/precious.txt"
  ln -s "$LOCKED_OUT/precious.rpm" "$LOCKED_DIR/hop.rpm"
  ln -s "$LOCKED_DIR/hop.rpm" "$LOCKED_RPMS/entry.rpm"
  ln -s "$LOCKED_OUT/precious.deb" "$LOCKED_DIR/hop.deb"
  ln -s "$LOCKED_DIR/hop.deb" "$LOCKED_DEBS/entry.deb"
  ln -s "../locked/../outside-dd.rpm" "$LOCKED_DD_RPMS/item.rpm"
  chmod 0000 "$LOCKED_DIR"

  assert_cmd_fails_with "unsearchable directory before '..' in --out-dir" "apt --out-dir locked/../victim" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$GUARD_DIR/debs" --out-dir "$LOCKED_DIR/../victim" --gpg-key DEADBEEF
  assert_cmd_fails_with "unsearchable directory before '..' in --out-dir" "rpm --out-dir locked/../victim" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$GUARD_DIR/rpms" --out-dir "$LOCKED_DIR/../victim" --gpg-key DEADBEEF

  assert_cmd_fails_with "refusing destructive removal" "rpm EACCES locked symlink dir" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$LOCKED_RPMS" --out-dir "$LOCKED_OUT" --gpg-key DEADBEEF
  assert_cmd_fails_with "refusing destructive removal" "apt EACCES locked symlink dir" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$LOCKED_DEBS" --out-dir "$LOCKED_OUT" --gpg-key DEADBEEF

  assert_cmd_fails_with "refusing destructive removal" "rpm EACCES locked/.. in symlink" \
    env PATH="$NO_RM_BIN:$PATH" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
      --rpm-dir "$LOCKED_DD_RPMS" --out-dir "$LOCKED_DD_OUT" --gpg-key DEADBEEF

  chmod 0700 "$LOCKED_DIR"
  [[ -f "$LOCKED_OUT/precious.rpm" ]] || fail "EACCES guard test lost out/precious.rpm"
  [[ -f "$LOCKED_OUT/precious.deb" ]] || fail "EACCES guard test lost out/precious.deb"
  [[ -f "$LOCKED_DD_OUT/precious.txt" ]] || fail "EACCES locked/.. test lost out-locked-dd/precious.txt"
fi

for survivor in \
  "$GUARD_CWD/sentinel.txt" \
  "$GUARD_DIR/debs/handfest_0.1.0_amd64.deb" \
  "${GUARD_NL_PARENT}/debs/handfest_0.1.0_amd64.deb" \
  "$GUARD_DIR/rpms/handfest-0.1.0-1.x86_64.rpm" \
  "${GUARD_NL_PARENT}/rpms/handfest-0.1.0-1.x86_64.rpm" \
  "$GUARD_DIR/out-sympkg/real.deb" \
  "$GUARD_DIR/out-sympkg/real.rpm"; do
  [[ -f "$survivor" ]] || fail "repo guard test lost input/sentinel file: $survivor"
done
[[ -L "$GUARD_DIR/out-symdir/link-to-debs" && -L "$GUARD_DIR/out-symdir/link-to-rpms" ]] \
  || fail "repo guard test deleted symlinked input directory"

for repo_script in "$REPO_ROOT/packaging/apt/build-repo.sh" "$REPO_ROOT/packaging/rpm/build-repo.sh"; do
  if grep -Eq -- '--passphrase[[:space:]]' "$repo_script"; then
    fail "$repo_script must never use --passphrase on argv (use --passphrase-fd 0)"
  fi
  grep -qF -- '--passphrase-fd 0' "$repo_script" || fail "$repo_script missing --passphrase-fd 0"
  grep -qF 'repo-path-guard.sh' "$repo_script" || fail "$repo_script must source shared repo-path-guard.sh"
done
pass "unconditional APT/RPM overlap (disposable CWD, guarded root /, trailing-newline, symlinked dirs/pkgs), URL INI-injection, DRY guard, and passphrase hygiene verified"

# 6b. APT signing end-to-end test (gated strictly on gpg + dpkg-scanpackages + dpkg-deb)
if command -v gpg >/dev/null 2>&1 && command -v dpkg-scanpackages >/dev/null 2>&1 && command -v dpkg-deb >/dev/null 2>&1; then
  APT_TEST_DIR="$TMP_DIR/apt-test"
  mkdir -p "$APT_TEST_DIR/pkg/DEBIAN" "$APT_TEST_DIR/pkg/usr/bin" "$APT_TEST_DIR/debs" "$APT_TEST_DIR/gnupg" "$APT_TEST_DIR/empty-debs"
  chmod 0700 "$APT_TEST_DIR/gnupg"
  printf 's2k-count 65536\n' > "$APT_TEST_DIR/gnupg/gpg-agent.conf"
  cat <<'CTRL' > "$APT_TEST_DIR/pkg/DEBIAN/control"
Package: handfest
Version: 0.1.0-1
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Feedback Loop AI <oss@feedbackloop.ai>
Description: Synthetic test package for APT repo builder verification
CTRL
  printf '#!/bin/sh\necho handfest 0.1.0\n' > "$APT_TEST_DIR/pkg/usr/bin/handfest"
  chmod 0755 "$APT_TEST_DIR/pkg/usr/bin/handfest" "$APT_TEST_DIR/pkg/DEBIAN"
  chmod 0644 "$APT_TEST_DIR/pkg/DEBIAN/control"
  DPKG_DEB_OUT="$(dpkg-deb --root-owner-group --build "$APT_TEST_DIR/pkg" "$APT_TEST_DIR/debs/handfest_0.1.0_amd64.deb" 2>&1)" \
    || fail "dpkg-deb could not build the APT fixture: ${DPKG_DEB_OUT}"

  export GNUPGHOME="$APT_TEST_DIR/gnupg"
  TEST_PASSPHRASE="ephemeral-test-passphrase"
  gpg --batch --passphrase-fd 0 --pinentry-mode loopback --quick-generate-key \
    "Handfest APT Test <test@example.invalid>" ed25519 sign 1d <<<"$TEST_PASSPHRASE" >/dev/null 2>&1
  APT_FPR="$(gpg --batch --list-secret-keys --with-colons | awk -F: '/^fpr:/ { print $10; exit }')"
  [[ -n "$APT_FPR" ]] || fail "failed to generate ephemeral GPG key for APT test"

  TEST_GPG_PASS="$TEST_PASSPHRASE" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$APT_TEST_DIR/debs" \
    --out-dir "$APT_TEST_DIR/out" \
    --gpg-key "$APT_FPR" \
    --passphrase-env TEST_GPG_PASS \
    --keyring-out "$APT_TEST_DIR/keyring.asc" \
    --valid-days 90 >/dev/null

  grep -q '^Valid-Until:' "$APT_TEST_DIR/out/dists/stable/Release" || fail "APT Release missing Valid-Until"
  gpg --batch --verify "$APT_TEST_DIR/out/dists/stable/Release.gpg" "$APT_TEST_DIR/out/dists/stable/Release" >/dev/null 2>&1 || fail "Release.gpg signature verification failed"
  gpg --batch --verify "$APT_TEST_DIR/out/dists/stable/InRelease" >/dev/null 2>&1 || fail "InRelease signature verification failed"
  [[ -s "$APT_TEST_DIR/keyring.asc" ]] || fail "exported APT keyring is empty"
  gpg --batch --show-keys --with-fingerprint "$APT_TEST_DIR/keyring.asc" > "$APT_TEST_DIR/keyring.fpr.txt"
  tr -d " " < "$APT_TEST_DIR/keyring.fpr.txt" | grep -qF "$APT_FPR" || fail "gpg --show-keys --with-fingerprint did not contain expected fingerprint"

  # Backslash in --out-dir MUST NOT cause GNU sha256sum/sha512sum to emit leading '\' in Release
  APT_BS_OUT="$APT_TEST_DIR/dir\\sub"
  TEST_GPG_PASS="$TEST_PASSPHRASE" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$APT_TEST_DIR/debs" \
    --out-dir "$APT_BS_OUT" \
    --gpg-key "$APT_FPR" \
    --passphrase-env TEST_GPG_PASS >/dev/null
  if grep -Eq '^[[:space:]]+\\' "$APT_BS_OUT/dists/stable/Release"; then
    fail "APT Release digest line contains leading backslash escape for --out-dir with backslash"
  fi
  grep -Eq '^ [0-9a-f]{64} +[0-9]+ main/binary-amd64/Packages$' "$APT_BS_OUT/dists/stable/Release" \
    || fail "APT Release missing clean SHA256 line for --out-dir with backslash"
  grep -Eq '^ [0-9a-f]{128} +[0-9]+ main/binary-amd64/Packages$' "$APT_BS_OUT/dists/stable/Release" \
    || fail "APT Release missing clean SHA512 line for --out-dir with backslash"

  # CDPATH hijack resistance: relative --out-dir must ignore CDPATH pointing at a decoy directory
  mkdir -p "$APT_TEST_DIR/cdpath-decoy/rel-out/pool/main" "$APT_TEST_DIR/cdpath-work"
  (
    cd "$APT_TEST_DIR/cdpath-work"
    CDPATH="$APT_TEST_DIR/cdpath-decoy" TEST_GPG_PASS="$TEST_PASSPHRASE" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$APT_TEST_DIR/debs" \
      --out-dir "rel-out" \
      --gpg-key "$APT_FPR" \
      --passphrase-env TEST_GPG_PASS >/dev/null
  )
  [[ -s "$APT_TEST_DIR/cdpath-work/rel-out/dists/stable/main/binary-amd64/Packages" ]] \
    || fail "apt/build-repo.sh did not write Packages in real relative --out-dir under hostile CDPATH"
  [[ ! -e "$APT_TEST_DIR/cdpath-decoy/rel-out/dists" ]] \
    || fail "apt/build-repo.sh was hijacked by CDPATH"

  # Dash ('-') --out-dir resistance: cd must use canonical $OUT_DIR_REAL, never jump to $OLDPWD
  mkdir -p "$APT_TEST_DIR/dash-oldpwd/pool/main" "$APT_TEST_DIR/dash-work"
  (
    cd "$APT_TEST_DIR/dash-oldpwd"
    cd "$APT_TEST_DIR/dash-work"
    TEST_GPG_PASS="$TEST_PASSPHRASE" "$REPO_ROOT/packaging/apt/build-repo.sh" \
      --deb-dir "$APT_TEST_DIR/debs" \
      --out-dir "-" \
      --gpg-key "$APT_FPR" \
      --passphrase-env TEST_GPG_PASS >/dev/null
  )
  [[ -s "$APT_TEST_DIR/dash-work/-/dists/stable/main/binary-amd64/Packages" ]] \
    || fail "apt/build-repo.sh did not write Packages in ./- when --out-dir '-'"
  [[ ! -e "$APT_TEST_DIR/dash-oldpwd/dists" ]] \
    || fail "apt/build-repo.sh jumped to OLDPWD on --out-dir '-'"

  # Reject traversal / invalid Architecture metadata from .deb BEFORE creating directories
  APT_BAD_ARCH_BIN="$APT_TEST_DIR/bad-arch-bin"
  mkdir -p "$APT_BAD_ARCH_BIN"
  cat <<'MOCK_DPKG_DEB' > "$APT_BAD_ARCH_BIN/dpkg-deb"
#!/usr/bin/env bash
printf '%s\n' "${MOCK_DEB_ARCH}"
MOCK_DPKG_DEB
  chmod 0755 "$APT_BAD_ARCH_BIN/dpkg-deb"
  for bad_arch in "../../pwn" "AMD64" "amd 64"; do
    assert_cmd_fails_with "invalid Architecture metadata" "apt bad Architecture (${bad_arch})" \
      env PATH="$APT_BAD_ARCH_BIN:$PATH" MOCK_DEB_ARCH="$bad_arch" TEST_GPG_PASS="$TEST_PASSPHRASE" \
        "$REPO_ROOT/packaging/apt/build-repo.sh" \
          --deb-dir "$APT_TEST_DIR/debs" \
          --out-dir "$APT_TEST_DIR/out-bad-arch" \
          --gpg-key "$APT_FPR" \
          --passphrase-env TEST_GPG_PASS
  done
  [[ ! -e "$APT_TEST_DIR/out-bad-arch" ]] || fail "apt/build-repo.sh created --out-dir despite invalid Architecture metadata"

  if TEST_GPG_PASS="$TEST_PASSPHRASE" "$REPO_ROOT/packaging/apt/build-repo.sh" \
    --deb-dir "$APT_TEST_DIR/empty-debs" \
    --out-dir "$APT_TEST_DIR/out-empty" \
    --gpg-key "$APT_FPR" \
    --passphrase-env TEST_GPG_PASS >/dev/null 2>&1; then
    fail "apt/build-repo.sh did not fail closed on empty deb dir"
  fi
  gpgconf --kill all >/dev/null 2>&1 || true
  unset GNUPGHOME
  pass "apt/build-repo.sh signed repo generation, GPG verify, fingerprint, Architecture traversal guard, CDPATH resistance, and empty-dir refusal verified"
  pass "channel apt: signed repository from a synthetic package, index and recipes checked"
else
  echo "SKIPPED channel apt: needs gpg, dpkg-scanpackages and dpkg-deb"
fi

# 6c. RPM signing end-to-end test (gated strictly on gpg only; never skipped for missing Debian tools)
if command -v gpg >/dev/null 2>&1; then
  RPM_TEST_DIR="$TMP_DIR/rpm-test"
  mkdir -p "$RPM_TEST_DIR/rpms" "$RPM_TEST_DIR/mock-bin" "$RPM_TEST_DIR/empty-rpms" "$RPM_TEST_DIR/gnupg"
  chmod 0700 "$RPM_TEST_DIR/gnupg"
  printf 's2k-count 65536\n' > "$RPM_TEST_DIR/gnupg/gpg-agent.conf"
  printf 'synthetic-rpm-payload' > "$RPM_TEST_DIR/rpms/handfest-0.1.0-1.x86_64.rpm"
  cat <<'MOCK_CR' > "$RPM_TEST_DIR/mock-bin/createrepo_c"
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 3 || "$1" != "--checksum" || "$2" != "sha256" || ! -d "$3" ]]; then
  echo "ERROR: mock createrepo_c received unexpected arguments: $*" >&2
  exit 2
fi
out="$3"
mkdir -p "$out/repodata"
printf '<?xml version="1.0" encoding="UTF-8"?><repomd/>\n' > "$out/repodata/repomd.xml"
MOCK_CR
  chmod 0755 "$RPM_TEST_DIR/mock-bin/createrepo_c"

  export GNUPGHOME="$RPM_TEST_DIR/gnupg"
  RPM_PASSPHRASE="ephemeral-rpm-passphrase"
  gpg --batch --passphrase-fd 0 --pinentry-mode loopback --quick-generate-key \
    "Handfest RPM Test <test@example.invalid>" ed25519 sign 1d <<<"$RPM_PASSPHRASE" >/dev/null 2>&1
  RPM_FPR="$(gpg --batch --list-secret-keys --with-colons | awk -F: '/^fpr:/ { print $10; exit }')"
  [[ -n "$RPM_FPR" ]] || fail "failed to generate ephemeral GPG key for RPM test"

  PATH="$RPM_TEST_DIR/mock-bin:$PATH" TEST_GPG_PASS="$RPM_PASSPHRASE" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$RPM_TEST_DIR/rpms" \
    --out-dir "$RPM_TEST_DIR/out" \
    --gpg-key "$RPM_FPR" \
    --passphrase-env TEST_GPG_PASS \
    --keyring-out "$RPM_TEST_DIR/keyring.asc" >/dev/null
  [[ -s "$RPM_TEST_DIR/keyring.asc" ]] || fail "exported RPM keyring is empty"

  gpg --batch --verify "$RPM_TEST_DIR/out/repodata/repomd.xml.asc" "$RPM_TEST_DIR/out/repodata/repomd.xml" >/dev/null 2>&1 || fail "repomd.xml.asc signature verification failed"
  grep -qF 'baseurl=https://feedback-loop-ai.github.io/handfest/rpm/' "$RPM_TEST_DIR/out/handfest.repo" || fail "handfest.repo missing expected baseurl"
  grep -qF 'repo_gpgcheck=1' "$RPM_TEST_DIR/out/handfest.repo" || fail "handfest.repo missing repo_gpgcheck=1"
  cmp -s "$RPM_TEST_DIR/rpms/handfest-0.1.0-1.x86_64.rpm" "$RPM_TEST_DIR/out/packages/handfest-0.1.0-1.x86_64.rpm" || fail "rpm payload was mutated"

  if PATH="$RPM_TEST_DIR/mock-bin:$PATH" TEST_GPG_PASS="$RPM_PASSPHRASE" "$REPO_ROOT/packaging/rpm/build-repo.sh" \
    --rpm-dir "$RPM_TEST_DIR/empty-rpms" \
    --out-dir "$RPM_TEST_DIR/out-empty" \
    --gpg-key "$RPM_FPR" \
    --passphrase-env TEST_GPG_PASS >/dev/null 2>&1; then
    fail "rpm/build-repo.sh did not fail closed on empty rpm dir"
  fi
  gpgconf --kill all >/dev/null 2>&1 || true
  unset GNUPGHOME
  pass "rpm/build-repo.sh signed repomd.xml.asc, strict createrepo_c args, byte-identity, and empty-dir refusal verified"
  echo "STAND-IN: a stub writes the RPM metadata of channel dnf"
  pass "channel dnf: signed repository metadata from a synthetic package, repository file and recipes checked"
else
  echo "SKIPPED channel dnf: needs gpg"
fi

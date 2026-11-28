#!/usr/bin/env bash
# Shared canonicalization, path-safety, and keyring-export guards for APT and RPM repo builders.
# Requires python3 (fails closed with exit 2 if missing) for OS-level lstat/readlink/samefile/scandir.
# Preserves trailing newlines, rejects symlinked --out-dir/--keyring-out paths or ancestors, walks
# every intermediate symlink hop, and fails closed on every inspection or permission error.

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "ERROR: packaging/lib/repo-path-guard.sh is a shared library and must be sourced" >&2
  exit 2
fi

_require_python3() {
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: required tool not found in PATH: python3 (required for fail-closed path guards)" >&2
    return 2
  fi
}

IFS= read -r -d '' _REPO_GUARD_PY <<'PY_GUARD' || true
import os, stat, sys
MAX_HOPS = 256
def fail(msg, code=2):
    try: data = os.fsencode(f"ERROR: {msg}\n")
    except UnicodeEncodeError: data = f"ERROR: {ascii(msg)}\n".encode("ascii", "backslashreplace")
    sys.stderr.buffer.write(data); sys.stderr.buffer.flush(); sys.exit(code)
def emit_path(path):
    sys.stdout.buffer.write(os.fsencode(path) + b"x"); sys.stdout.buffer.flush()
def norm_slash(p):
    return (p.rstrip("/") or "/") if p else ""
def overlaps(out_real, path_str):
    a, b = norm_slash(out_real), norm_slash(path_str)
    return bool(a and b) and (b == a or a == "/" or b.startswith(a + "/"))
def overlaps_either(a, b):
    return overlaps(a, b) or overlaps(b, a)
def validate_base_pwd(base_pwd):
    if not base_pwd or not base_pwd.startswith("/"):
        fail(f"invalid base working directory (must be absolute): '{base_pwd}'")
    try:
        if not os.path.samestat(os.stat(base_pwd), os.stat(".")):
            fail(f"logical PWD '{base_pwd}' does not match current working directory")
    except OSError as exc:
        fail(f"cannot validate base working directory '{base_pwd}': {exc}")
def lstat_or_none(path, label):
    try: return os.lstat(path)
    except FileNotFoundError: return None
    except OSError as exc: fail(f"cannot inspect {label} '{path}': {exc}")
def check_dot_dir(cur, label):
    if cur and cur != "/": lstat_or_none(os.path.join(cur, "."), label)
def check_dotdot(parent, ctx):
    try: st = os.lstat(parent)
    except FileNotFoundError: fail(f"nonexistent directory before '..' in {ctx}: {parent}")
    except OSError as exc: fail(f"cannot inspect directory before '..' in {ctx}: {parent}: {exc}")
    if stat.S_ISLNK(st.st_mode): fail(f"refusing symlink before '..' in {ctx}: {parent}")
    if not stat.S_ISDIR(st.st_mode): fail(f"non-directory before '..' in {ctx}: {parent}")
    try: os.lstat(os.path.join(parent, "."))
    except PermissionError: fail(f"unsearchable directory before '..' in {ctx}: {parent}")
    except OSError as exc: fail(f"cannot traverse '..' in {ctx}: {parent}: {exc}")
def walk_step_seg(seg, walk, ctx, raw):
    if len(os.fsencode(seg)) > 255: fail(f"path component exceeds 255 bytes (ENAMETOOLONG): {seg[:64]}...")
    nxt = walk + "/" + seg
    st = lstat_or_none(nxt, f"{ctx} component")
    if st is not None and stat.S_ISLNK(st.st_mode): fail(f"refusing symlink component in {ctx}: {nxt} (from {raw})", 1)
    return nxt, st
def walk_check_leaf(walk, leaf_st, ctx, raw, mode):
    if not walk or walk == "/": fail(f"refusing to use root directory as {ctx}: {raw}", 1)
    st = lstat_or_none(walk, ctx) if leaf_st is None else leaf_st
    if st is None: return
    if mode == "dir" and not stat.S_ISDIR(st.st_mode): fail(f"refusing non-directory {ctx}: {walk} (from {raw})", 1)
    if mode == "file" and not stat.S_ISREG(st.st_mode): fail(f"refusing non-regular {ctx} target: {walk} (from {raw})", 1)
def cmd_walk(raw, ctx, base_pwd, mode):
    if raw.startswith("/"): abs_path = raw
    else:
        validate_base_pwd(base_pwd)
        abs_path = base_pwd.rstrip("/") + "/" + raw
    walk, leaf_st = "", None
    for seg in abs_path.split("/"):
        if not seg or seg == ".": check_dot_dir(walk, f"{ctx} directory")
        elif seg == "..":
            check_dotdot(walk or "/", ctx)
            walk, leaf_st = (walk.rsplit("/", 1)[0] if walk else ""), None
        else: walk, leaf_st = walk_step_seg(seg, walk, ctx, raw)
    walk_check_leaf(walk, leaf_st, ctx, raw, mode)
    emit_path(walk)
def realpath_dotdot(cur, on_visit):
    try: os.lstat(os.path.join(cur, "."))
    except OSError as exc: fail(f"cannot traverse '..' from '{cur}': {exc}")
    cur = os.path.dirname(cur)
    if on_visit is not None: on_visit(cur)
    return cur
def realpath_follow(nxt, cur, pending, hops, raw):
    hops += 1
    if hops > MAX_HOPS: fail(f"symlink hop ceiling ({MAX_HOPS}) exceeded while inspecting: {raw}")
    try: target = os.readlink(nxt)
    except OSError as exc: fail(f"cannot readlink '{nxt}': {exc}")
    if not target: fail(f"readlink returned empty target for '{nxt}'")
    lstat_or_none(target if target.startswith("/") else os.path.join(cur, target), "symlink target")
    return ("/" if target.startswith("/") else cur), target.split("/") + pending, hops
def realpath_step(seg, cur, pending, hops, raw, on_visit):
    if len(os.fsencode(seg)) > 255: fail(f"path component exceeds 255 bytes (ENAMETOOLONG): {seg[:64]}...")
    nxt = "/" + seg if cur == "/" else cur + "/" + seg
    if on_visit is not None: on_visit(nxt)
    st = lstat_or_none(nxt, "path component")
    if st is not None and stat.S_ISLNK(st.st_mode): return realpath_follow(nxt, cur, pending, hops, raw)
    return nxt, pending, hops
def strict_realpath(path, logical_pwd, on_visit=None):
    if not path: fail("cannot inspect empty path")
    if path.startswith("/"): raw_path = path
    else:
        validate_base_pwd(logical_pwd)
        raw_path = logical_pwd.rstrip("/") + "/" + path
    lstat_or_none(path, "path")
    pending, cur, hops = raw_path.split("/"), "/", 0
    while pending:
        seg = pending.pop(0)
        if not seg or seg == ".": check_dot_dir(cur, "directory")
        elif seg == "..": cur = realpath_dotdot(cur, on_visit)
        else: cur, pending, hops = realpath_step(seg, cur, pending, hops, path, on_visit)
    if on_visit is not None: on_visit(cur)
    return cur
def cmd_realpath(path, logical_pwd):
    emit_path(strict_realpath(path, logical_pwd))
def cmd_hops(out_real, candidate, logical_pwd):
    if not out_real: fail("cannot inspect empty --out-dir path")
    out_norm = strict_realpath(out_real, logical_pwd)
    hit_overlap = False
    def check_ov(p):
        nonlocal hit_overlap
        if overlaps(out_norm, p): hit_overlap = True
    strict_realpath(candidate, logical_pwd, check_ov)
    sys.exit(0 if hit_overlap else 10)
def stat_or_fail(path, label):
    try: return os.stat(path)
    except FileNotFoundError: return None
    except OSError as exc: fail(f"cannot stat {label} {path!r}: {exc}")
def ancestors_stats(kr):
    stats, cur = [], kr
    while cur and cur != "/":
        st = stat_or_fail(cur, "--keyring-out ancestor")
        if st is not None: stats.append(st)
        nxt = os.path.dirname(cur)
        if nxt == cur: break
        cur = nxt
    return stats
def same_as_any(cand_st, anc_stats):
    return any(os.path.samestat(cand_st, anc_st) for anc_st in anc_stats)
def check_candidate(cand, kr_canon, anc_stats, logical_pwd):
    if not cand: fail("cannot inspect empty candidate path")
    cand_real = strict_realpath(cand, logical_pwd)
    hit = overlaps_either(kr_canon, cand_real)
    lst = lstat_or_none(cand, "candidate")
    if lst is not None and same_as_any(lst, anc_stats): hit = True
    st = stat_or_fail(cand_real, "candidate target")
    if st is not None and same_as_any(st, anc_stats): hit = True
    return hit
def iter_dir_entries(dir_path):
    entries = []
    try:
        with os.scandir(dir_path) as it:
            for entry in sorted(it, key=lambda e: e.name):
                entries.append((entry.path, entry.is_dir(follow_symlinks=False)))
    except OSError as exc: fail(f"cannot walk --out-dir {dir_path!r}: {exc}")
    return entries
def walk_out_entry(path, kr_canon, anc_stats, logical_pwd):
    lst = lstat_or_none(path, "--out-dir entry")
    if lst is None: return False
    hit = same_as_any(lst, anc_stats)
    if stat.S_ISLNK(lst.st_mode): hit |= check_candidate(path, kr_canon, anc_stats, logical_pwd)
    return hit
def walk_out_tree(clean, kr_canon, anc_stats, logical_pwd):
    hit, stack = False, [clean]
    while stack:
        for path, is_dir in iter_dir_entries(stack.pop()):
            hit |= walk_out_entry(path, kr_canon, anc_stats, logical_pwd)
            if is_dir: stack.append(path)
    return hit
def walk_out(root_dir, kr_canon, anc_stats, logical_pwd):
    if not root_dir.startswith("/"): validate_base_pwd(logical_pwd)
    lst = lstat_or_none(root_dir, "--out-dir")
    clean = norm_slash(root_dir)
    lst_clean = lstat_or_none(clean, "--out-dir") if clean != root_dir else lst
    if lst_clean is not None and stat.S_ISLNK(lst_clean.st_mode):
        fail(f"refusing symlinked --out-dir during overlap walk: {root_dir!r}")
    out_canon = strict_realpath(clean, logical_pwd)
    hit = overlaps_either(out_canon, kr_canon)
    if lst is None: return hit
    hit |= check_candidate(clean, kr_canon, anc_stats, logical_pwd)
    if stat.S_ISDIR(lst.st_mode): hit |= walk_out_tree(clean, kr_canon, anc_stats, logical_pwd)
    return hit
def read_stdin_candidates():
    raw = sys.stdin.buffer.read()
    if not raw: return ()
    trimmed = raw[:-1] if raw.endswith(b"\0") else raw
    return tuple(os.fsdecode(item) for item in trimmed.split(b"\0"))
def cmd_samefile(kr, out_dir, logical_pwd):
    cands = read_stdin_candidates()
    kr_canon = strict_realpath(kr, logical_pwd)
    anc_stats = ancestors_stats(kr_canon)
    hit_overlap = walk_out(out_dir, kr_canon, anc_stats, logical_pwd) if out_dir else False
    for cand in cands: hit_overlap |= check_candidate(cand, kr_canon, anc_stats, logical_pwd)
    sys.exit(0 if hit_overlap else 10)
def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "walk": cmd_walk(*args)
    elif cmd == "realpath": cmd_realpath(*args)
    elif cmd == "hops": cmd_hops(*args)
    elif cmd == "samefile": cmd_samefile(*args)
    else: fail(f"unknown repo-path-guard command: {cmd}")
try: main()
except SystemExit: raise
except Exception as exc: fail(f"unexpected path-guard failure: {exc}")
PY_GUARD

canonicalize_path_into() {
  local __var_name="$1" __target="$2" __resolved=""
  _require_python3 || return 2
  [[ -n "$__target" ]] || { echo "ERROR: cannot canonicalize empty path" >&2; return 2; }
  __resolved="$(python3 -I -c "$_REPO_GUARD_PY" realpath "$__target" "${PWD:-}" </dev/null)" \
    || { echo "ERROR: failed to canonicalize path with python3: $__target" >&2; return 2; }
  __resolved="${__resolved%x}"
  [[ -n "$__resolved" ]] || { echo "ERROR: canonicalization produced empty path for: $__target" >&2; return 2; }
  printf -v "$__var_name" '%s' "$__resolved"
}

is_same_or_ancestor_path() {
  local ancestor="$1" candidate="$2"
  while [[ "$ancestor" != "/" && "$ancestor" == */ ]]; do ancestor="${ancestor%/}"; done
  while [[ "$candidate" != "/" && "$candidate" == */ ]]; do candidate="${candidate%/}"; done
  local prefix="${ancestor}/"
  [[ -n "$ancestor" && -n "$candidate" ]] && [[ "$candidate" == "$ancestor" || "$ancestor" == "/" || "${candidate:0:${#prefix}}" == "$prefix" ]]
}

_walk_non_symlink_path_into() {
  local __wn_out_var="$1" __wn_raw="$2" __wn_ctx="$3" __wn_base_pwd="${4-${PWD:-}}" __wn_mode="${5:-any}"
  _require_python3 || return 2
  local __wn_out="" __wn_rc=0
  __wn_out="$(python3 -I -c "$_REPO_GUARD_PY" walk "$__wn_raw" "$__wn_ctx" "$__wn_base_pwd" "$__wn_mode" </dev/null)" || __wn_rc=$?
  [[ "$__wn_rc" -eq 0 ]] || return "$__wn_rc"
  printf -v "$__wn_out_var" '%s' "${__wn_out%x}"
}

validate_non_symlink_out_dir_into() {
  local __out_var="$1" __out_dir="$2" __base_pwd="${3-${PWD:-}}" __clean="$2"
  [[ -n "$__out_dir" ]] || { echo "ERROR: --out-dir must not be empty" >&2; return 2; }
  while [[ "$__clean" != "/" && "$__clean" == */ ]]; do __clean="${__clean%/}"; done
  [[ "$__clean" != "/" ]] || { echo "ERROR: refusing to use root directory as --out-dir: $__out_dir" >&2; return 1; }
  _walk_non_symlink_path_into "$__out_var" "$__clean" "--out-dir" "$__base_pwd" "dir"
}

# Walks every path component and intermediate symlink hop (os.lstat + os.readlink) along $candidate.
# Return codes: 0 = overlap, 1 = verified no overlap, 2 = inspection/permission error.
_map_py_3state() { [[ "$1" -eq 0 ]] && return 0; [[ "$1" -eq 10 ]] && return 1; return 2; }

symlink_chain_overlaps_out_dir() {
  local out_real="$1" candidate="$2" rc=0
  _require_python3 || return 2
  python3 -I -c "$_REPO_GUARD_PY" hops "$out_real" "$candidate" "${PWD:-}" </dev/null || rc=$?
  _map_py_3state "$rc"
}

path_overlaps_out_dir() { symlink_chain_overlaps_out_dir "$1" "$2"; }

_guard_assert_no_overlap() {
  local __ga_out="$1" __ga_cand="$2" __ga_overlap_msg="$3" __ga_err_msg="$4" __ga_rc=0
  path_overlaps_out_dir "$__ga_out" "$__ga_cand" || __ga_rc=$?
  if [[ "$__ga_rc" -eq 0 ]]; then echo "ERROR: ${__ga_overlap_msg}" >&2; exit 1
  elif [[ "$__ga_rc" -ge 2 ]]; then echo "ERROR: ${__ga_err_msg}" >&2; exit 1; fi
}

_guard_check_cwd_and_inputs() {
  local out_real="$1" out_dir="$2" pwd_phys="$3" in_flag="$4" in_dir="$5" pkg_path=""; shift 5
  local cwd_ov="refusing to remove current working directory via --out-dir: $out_dir"
  local cwd_err="failed to inspect current working directory against --out-dir ($out_dir); refusing destructive removal"
  _guard_assert_no_overlap "$out_real" "${PWD:-}" "$cwd_ov" "$cwd_err"
  [[ "$pwd_phys" == "${PWD:-}" ]] || _guard_assert_no_overlap "$out_real" "$pwd_phys" "$cwd_ov" "$cwd_err"
  _guard_assert_no_overlap "$out_real" "$in_dir" \
    "--out-dir ($out_dir) overlaps or contains ${in_flag} ($in_dir); refusing to delete input packages" \
    "failed to inspect ${in_flag} ($in_dir) against --out-dir ($out_dir); refusing destructive removal"
  for pkg_path in "$@"; do
    _guard_assert_no_overlap "$out_real" "$pkg_path" \
      "--out-dir ($out_dir) overlaps or contains input package (${pkg_path}) under ${in_flag}; refusing to delete input packages" \
      "failed to inspect input package (${pkg_path}) under ${in_flag} against --out-dir ($out_dir); refusing destructive removal"
  done
}

guard_destructive_out_dir() {
  local in_flag="$1" in_dir="$2" out_dir="$3"; shift 3
  _require_python3 || exit 2
  local out_nosym="" out_real="" pwd_phys=""
  pwd_phys="$(pwd -P && printf x)" || { echo "ERROR: failed to determine physical current working directory" >&2; exit 1; }
  pwd_phys="${pwd_phys%$'\n'x}"
  validate_non_symlink_out_dir_into out_nosym "$out_dir" "${PWD:-}" || exit 1
  canonicalize_path_into out_real "$out_nosym" || exit 1
  [[ "$out_real" == "$out_nosym" ]] || { echo "ERROR: --out-dir resolved across a symlink (${out_dir} -> ${out_real}); refusing destructive output path" >&2; exit 1; }
  OUT_DIR_REAL="$out_real"
  [[ -n "$out_real" && "$out_real" != "/" ]] || { echo "ERROR: refusing to use root directory as --out-dir: $out_dir" >&2; exit 1; }
  _guard_check_cwd_and_inputs "$out_real" "$out_dir" "$pwd_phys" "$in_flag" "$in_dir" "$@"
}

# 3-state samefile overlap checker via iterative os.scandir and NUL-delimited stdin candidates.
# Return codes: 0 = overlap, 1 = verified disjoint, 2 = inspection/permission error.
_keyring_samefile_py_core() {
  local __kp_kr="$1" __kp_out="$2" __kp_rc=0; shift 2
  _require_python3 || return 2
  if [[ $# -gt 0 ]]; then
    printf '%s\0' "$@" | python3 -I -c "$_REPO_GUARD_PY" samefile "$__kp_kr" "$__kp_out" "${PWD:-}" || __kp_rc=$?
  else
    python3 -I -c "$_REPO_GUARD_PY" samefile "$__kp_kr" "$__kp_out" "${PWD:-}" </dev/null || __kp_rc=$?
  fi
  _map_py_3state "$__kp_rc"
}

_keyring_samefile_overlaps_py() { local __kp_kr="$1"; shift; _keyring_samefile_py_core "$__kp_kr" "" "$@"; }

_keyring_run_samefile_check() {
  local __kr_raw="$1" __kr_real="$2" __kr_out_dir="$3" __kr_rc=0; shift 3
  _keyring_samefile_py_core "$__kr_real" "$__kr_out_dir" "$@" || __kr_rc=$?
  if [[ "$__kr_rc" -eq 0 ]]; then
    echo "ERROR: --keyring-out ($__kr_raw) refers to the same file or directory as an input or output path; refusing" >&2; return 1
  elif [[ "$__kr_rc" -ne 1 ]]; then
    echo "ERROR: failed to inspect samefile overlap for --keyring-out ($__kr_raw); refusing" >&2; return 1
  fi
}

_keyring_check_syntax() {
  local __kx_raw="$1"
  if [[ -z "$__kx_raw" ]]; then echo "ERROR: --keyring-out must not be empty" >&2; return 1
  elif [[ "$__kx_raw" == */ ]]; then echo "ERROR: --keyring-out must be a file path without trailing '/': $__kx_raw" >&2; return 1
  elif [[ "$__kx_raw" == "." || "$__kx_raw" == ".." || "$__kx_raw" == */. || "$__kx_raw" == */.. ]]; then
    echo "ERROR: --keyring-out must be a file path, not '.' or '..': $__kx_raw" >&2; return 1
  fi
}

_keyring_check_input_overlaps() {
  local __ki_raw="$1" __ki_real="$2" __ki_cand="" __ki_rc=0; shift 2
  for __ki_cand in "$@"; do
    __ki_rc=0; path_overlaps_out_dir "$__ki_real" "$__ki_cand" || __ki_rc=$?
    if [[ "$__ki_rc" -eq 0 ]]; then echo "ERROR: --keyring-out ($__ki_raw) overlaps input path ($__ki_cand); refusing" >&2; return 1
    elif [[ "$__ki_rc" -ge 2 ]]; then echo "ERROR: failed to inspect input path ($__ki_cand) against --keyring-out ($__ki_raw)" >&2; return 1; fi
  done
}

_keyring_check_overlaps() {
  local __ko_raw="$1" __ko_real="$2" __ko_out_real="$3" __ko_in_flag="$4" __ko_in_dir="$5" __ko_in_real=""; shift 5
  [[ -n "$__ko_out_real" ]] || { echo "ERROR: --out-dir must not be empty when checking --keyring-out" >&2; return 2; }
  if is_same_or_ancestor_path "$__ko_out_real" "$__ko_real" || is_same_or_ancestor_path "$__ko_real" "$__ko_out_real"; then
    echo "ERROR: --keyring-out ($__ko_raw) overlaps --out-dir ($__ko_out_real); refusing" >&2; return 1
  fi
  canonicalize_path_into __ko_in_real "$__ko_in_dir" \
    || { echo "ERROR: failed to inspect ${__ko_in_flag} ($__ko_in_dir) against --keyring-out ($__ko_raw)" >&2; return 1; }
  if is_same_or_ancestor_path "$__ko_in_real" "$__ko_real"; then
    echo "ERROR: --keyring-out ($__ko_raw) overlaps ${__ko_in_flag} ($__ko_in_dir); refusing" >&2; return 1
  fi
  _keyring_check_input_overlaps "$__ko_raw" "$__ko_real" "$__ko_in_dir" ${1+"$@"} || return 1
  _keyring_run_samefile_check "$__ko_raw" "$__ko_real" "$__ko_out_real" "$__ko_in_dir" ${1+"$@"}
}

validate_safe_keyring_out_into() {
  local __kr_var="$1" __kr_raw="$2" __kr_out_real="$3" __kr_in_flag="$4" __kr_in_dir="$5" __kr_walk="" __kr_real="" __kr_out_canon=""; shift 5
  _require_python3 || return 2
  [[ -n "$__kr_out_real" ]] || { echo "ERROR: --out-dir must not be empty when validating --keyring-out" >&2; return 2; }
  canonicalize_path_into __kr_out_canon "$__kr_out_real" \
    || { echo "ERROR: failed to canonicalize --out-dir ($__kr_out_real) while validating --keyring-out ($__kr_raw)" >&2; return 2; }
  _keyring_check_syntax "$__kr_raw" || return 1
  _walk_non_symlink_path_into __kr_walk "$__kr_raw" "--keyring-out" "${PWD:-}" "file" || return 1
  if ! canonicalize_path_into __kr_real "$__kr_walk" || [[ "$__kr_real" != "$__kr_walk" ]]; then
    echo "ERROR: --keyring-out resolved across a symlink (${__kr_raw}); refusing" >&2; return 1
  fi
  _keyring_check_overlaps "$__kr_raw" "$__kr_real" "$__kr_out_canon" "$__kr_in_flag" "$__kr_in_dir" ${1+"$@"} || return 1
  printf -v "$__kr_var" '%s' "$__kr_real"
}

_revalidate_keyring_out_chain() {
  local __rk_out="$1" __rk_parent="${1%/*}" __rk_walk="" __rk_real=""
  [[ -n "$__rk_parent" ]] || __rk_parent="/"
  if ! _walk_non_symlink_path_into __rk_walk "$__rk_out" "--keyring-out" "${PWD:-}" "file" || [[ "$__rk_walk" != "$__rk_out" ]]; then
    echo "ERROR: --keyring-out ancestor chain failed re-validation: $__rk_out" >&2; return 1
  fi
  [[ -d "$__rk_parent" ]] || { echo "ERROR: refusing non-directory parent for --keyring-out: $__rk_out" >&2; return 1; }
  if ! canonicalize_path_into __rk_real "$__rk_out" || [[ "$__rk_real" != "$__rk_out" ]]; then
    echo "ERROR: --keyring-out resolved across a symlink during export: $__rk_out" >&2; return 1
  fi
}

_keyring_check_tmp_chain() {
  local __kt_tmp="$1" __kt_walk=""
  if ! _walk_non_symlink_path_into __kt_walk "$__kt_tmp" "--keyring-out" "${PWD:-}" "any" || [[ "$__kt_walk" != "$__kt_tmp" ]]; then
    echo "ERROR: temporary keyring path failed ancestor chain re-validation: $__kt_tmp" >&2; return 1
  fi
}

_keyring_safe_rm_tmp() {
  local __rt_tmp="$1" __rt_walk=""
  [[ -n "$__rt_tmp" ]] || return 0
  if _walk_non_symlink_path_into __rt_walk "$__rt_tmp" "--keyring-out" "${PWD:-}" "any" && [[ "$__rt_walk" == "$__rt_tmp" ]]; then
    rm -f -- "$__rt_tmp"
  fi
}

_keyring_finalize_tmp() {
  local __kf_tmp="$1" __kf_out="$2"
  _keyring_check_tmp_chain "$__kf_tmp" || return 1
  chmod 0644 -- "$__kf_tmp" || { _keyring_safe_rm_tmp "$__kf_tmp"; echo "ERROR: failed to chmod temporary keyring: $__kf_tmp" >&2; return 1; }
  if ! _revalidate_keyring_out_chain "$__kf_out" || ! _keyring_check_tmp_chain "$__kf_tmp"; then
    _keyring_safe_rm_tmp "$__kf_tmp"; return 1
  fi
  mv -f -- "$__kf_tmp" "$__kf_out" || { _keyring_safe_rm_tmp "$__kf_tmp"; echo "ERROR: failed to move temporary keyring into place: $__kf_out" >&2; return 1; }
}

_keyring_post_overlaps() {
  local __kp_out="$1" __kp_out_dir="$2"; shift 2
  [[ -n "$__kp_out_dir" || $# -gt 0 ]] || return 0
  _keyring_run_samefile_check "$__kp_out" "$__kp_out" "$__kp_out_dir" "$@"
}

_keyring_prepare_export_parent() {
  local __ep_out="$1" __ep_parent="$2" __ep_out_dir="$3" __ep_walk=""; shift 3
  if ! _walk_non_symlink_path_into __ep_walk "$__ep_out" "--keyring-out" "${PWD:-}" "file" || [[ "$__ep_walk" != "$__ep_out" ]]; then
    echo "ERROR: --keyring-out ancestor chain failed pre-mkdir validation: $__ep_out" >&2; return 1
  fi
  _keyring_post_overlaps "$__ep_out" "$__ep_out_dir" "$@" || return 1
  mkdir -p -- "$__ep_parent" || return 1
  _revalidate_keyring_out_chain "$__ep_out" || return 1
  _keyring_post_overlaps "$__ep_out" "$__ep_out_dir" "$@"
}

_keyring_write_tmp_export() {
  local __ew_key="$1" __ew_tmp="$2"
  if ! gpg --batch --yes --armor --export -- "$__ew_key" > "$__ew_tmp"; then
    _keyring_safe_rm_tmp "$__ew_tmp"; echo "ERROR: failed to export public keyring for key $__ew_key" >&2; return 1
  fi
  _keyring_check_tmp_chain "$__ew_tmp" || return 1
  if [[ ! -s "$__ew_tmp" ]]; then
    _keyring_safe_rm_tmp "$__ew_tmp"; echo "ERROR: exported public keyring is empty for key $__ew_key" >&2; return 1
  fi
}

export_gpg_public_keyring() {
  if [[ $# -ge 3 && -z "$3" ]]; then
    echo "ERROR: --out-dir must not be empty when exporting public keyring" >&2; return 1
  fi
  local __eg_key="$1" __eg_out="$2" __eg_out_dir="${3:-}"; shift 2
  [[ $# -eq 0 ]] || shift
  _require_python3 || return 2
  local __eg_parent="${__eg_out%/*}" __eg_tmp=""
  [[ -n "$__eg_parent" ]] || __eg_parent="/"
  _keyring_prepare_export_parent "$__eg_out" "$__eg_parent" "$__eg_out_dir" "$@" || return 1
  __eg_tmp="$(mktemp "${__eg_parent%/}/.handfest-keyring.XXXXXX")" || return 1
  _keyring_write_tmp_export "$__eg_key" "$__eg_tmp" || return 1
  _keyring_finalize_tmp "$__eg_tmp" "$__eg_out"
}

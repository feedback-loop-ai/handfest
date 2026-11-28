#!/usr/bin/env bash
# Shared strict SHA256SUMS parser for packaging scripts (Bash 3.2+ compatible).
# Rejects unreadable files, embedded NUL bytes, non-canonical separators, uppercase hex,
# all-zero placeholder digests, invalid paths, and duplicate target basenames.

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "ERROR: packaging/lib/checksums.sh is a shared library and must be sourced" >&2
  exit 2
fi

parse_sha256sums_strict() {
  local sums_file="$1"
  local callback_fn="$2"

  if [[ ! -f "$sums_file" || ! -r "$sums_file" ]]; then
    echo "ERROR: SHA256SUMS file is not readable: $sums_file" >&2
    exit 1
  fi

  # Reject embedded NUL bytes before parsing (100% POSIX portable, Bash 3.2 safe).
  local orig_bytes clean_bytes
  orig_bytes="$(wc -c < "$sums_file" | tr -d '[:space:]')"
  clean_bytes="$(tr -d '\0' < "$sums_file" | wc -c | tr -d '[:space:]')"
  if [[ "$orig_bytes" != "$clean_bytes" ]]; then
    echo "ERROR: SHA256SUMS contains embedded NUL bytes: $sums_file" >&2
    exit 1
  fi

  local zero_hash="0000000000000000000000000000000000000000000000000000000000000000"
  local seen_names=$'\n'
  local line_no=0
  # Strict GNU sha256sum / BSD shasum format: 64 lowercase hex chars, then either
  # exactly two ASCII spaces (text mode) or one space plus '*' (binary mode),
  # followed by a non-empty path with no whitespace or control characters.
  # Literal leading '*' in text mode (`<hex>  *file`) is preserved in raw_path.
  local sum_line_re='^([0-9a-f]{64})(  | \*)([^[:space:][:cntrl:]]+)$'

  local raw_line line digest raw_path base_name
  while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
    line_no=$((line_no + 1))
    line="${raw_line%$'\r'}"
    [[ -n "$line" ]] || continue

    if [[ "$line" =~ $sum_line_re ]]; then
      digest="${BASH_REMATCH[1]}"
      raw_path="${BASH_REMATCH[3]}"
    else
      echo "ERROR: malformed SHA256SUMS entry at line ${line_no}: ${line}" >&2
      exit 1
    fi

    if [[ "$digest" == "$zero_hash" ]]; then
      echo "ERROR: placeholder all-zero SHA-256 digest rejected at line ${line_no} (${raw_path})" >&2
      exit 1
    fi

    if [[ "$raw_path" == */ || "$raw_path" == "." || "$raw_path" == ".." ]]; then
      echo "ERROR: invalid SHA256SUMS target path at line ${line_no}: ${raw_path}" >&2
      exit 1
    fi

    base_name="${raw_path##*/}"
    if [[ -z "$base_name" || "$base_name" == "." || "$base_name" == ".." ]]; then
      echo "ERROR: invalid SHA256SUMS filename at line ${line_no}: ${raw_path}" >&2
      exit 1
    fi

    case "$seen_names" in
      *$'\n'"${base_name}"$'\n'*)
        echo "ERROR: duplicate SHA256SUMS entry for ${base_name} at line ${line_no}" >&2
        exit 1
        ;;
    esac
    seen_names="${seen_names}${base_name}"$'\n'

    "$callback_fn" "$digest" "$base_name" "$raw_path" "$line_no"
  done < "$sums_file"
}

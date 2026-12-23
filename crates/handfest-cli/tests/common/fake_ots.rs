//! Disposable `ots` stub for the witnessed CLI tests: no real client and no calendar.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use tempfile::TempDir;

/// Writes the stub and returns its directory with a `PATH` that finds it first.
pub(crate) fn install_fake_ots_path() -> (TempDir, String) {
    let bin_dir = TempDir::new().unwrap();
    let fake_ots = bin_dir.path().join("ots");
    let script = r#"#!/bin/sh
set -eu
cmd="$1"
shift
if [ "$cmd" = "stamp" ]; then
    target="$1"
    size=$(wc -c < "$target" | tr -d ' ')
    if [ "$size" != "32" ]; then
        echo "expected 32-byte digest, got $size" >&2
        exit 2
    fi
    if [ "${FAKE_OTS_FAIL:-0}" = "1" ]; then
        echo "simulated calendar error" >&2
        exit 1
    fi
    case "$target" in
        -*) echo "flag injection detected: $target" >&2; exit 3 ;;
        /*) ;;
        *) echo "expected absolute path, got: $target" >&2; exit 3 ;;
    esac
    if [ "${FAKE_OTS_BAD_MAGIC:-0}" = "1" ]; then
        printf 'x' > "${target}.ots"
        exit 0
    fi
    printf '\000OpenTimestamps\000\000Proof\000\277\211\342\350\204\350\222\224\001\010' > "${target}.ots"
    cat "$target" >> "${target}.ots"
    printf '\000' >> "${target}.ots"
    exit 0
elif [ "$cmd" = "verify" ]; then
    if [ "$1" != "-f" ]; then
        echo "expected -f" >&2
        exit 2
    fi
    target="$2"
    ots_file="$3"
    case "$target" in
        /*) ;;
        *) echo "expected absolute digest path, got: $target" >&2; exit 3 ;;
    esac
    case "$ots_file" in
        /*) ;;
        *) echo "expected absolute ots path, got: $ots_file" >&2; exit 3 ;;
    esac
    expected_tmp="${target}.expected"
    printf '\000OpenTimestamps\000\000Proof\000\277\211\342\350\204\350\222\224\001\010' > "$expected_tmp"
    cat "$target" >> "$expected_tmp"
    printf '\000' >> "$expected_tmp"
    cmp -s "$expected_tmp" "$ots_file"
    status=$?
    rm -f "$expected_tmp"
    exit $status
fi
echo "unknown subcommand $cmd" >&2
exit 2
"#;
    fs::write(&fake_ots, script).unwrap();
    fs::set_permissions(&fake_ots, fs::Permissions::from_mode(0o755)).unwrap();
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", bin_dir.path().display());
    (bin_dir, test_path)
}

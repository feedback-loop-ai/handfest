//! End-to-end tests of `handfest preview-revocation` and of its CLI reference entry.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, Output, Stdio};

const KEY: &str = "ed25519:1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_KEY: &str = "ed25519:2222222222222222222222222222222222222222222222222222222222222222";
const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
/// A name with an embedded quote, a backslash, a space, U+200C and a literal `\u0041`.
const HARD_NAME: &str = "-A\"l\\ i\u{200c}ce \\u0041 é";
const HARD_NAME_QUOTED: &str = "\"-A\\\"l\\\\ i\u{200c}ce \\\\u0041 é\"";

/// The built command with an empty environment. A coverage run keeps its own output location.
fn preview_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.arg("preview-revocation").env_clear();
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    command
}

fn preview<S: AsRef<OsStr>>(args: &[S]) -> Output {
    preview_command()
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run preview")
}

fn rendering_args(effective: &str, target: &str, reason: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--by-kind".to_string(),
        "human".to_string(),
        format!("--by-name={HARD_NAME}"),
        "--by-key".to_string(),
        KEY.to_string(),
        "--effective".to_string(),
        effective.to_string(),
    ];
    args.push(if target.starts_with("sha256:") {
        format!("--target-mandate={target}")
    } else {
        format!("--target-key={target}")
    });
    args.extend(reason.map(|text| format!("--reason={text}")));
    args
}

fn assert_success(output: &Output, stdout: &[u8]) {
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, stdout);
    assert_eq!(output.stderr, b"");
}

/// Independent transport oracle: decimal octets joined by commas, one LF after the array.
fn octet_line(text: &str) -> Vec<u8> {
    let octets: Vec<String> = text.bytes().map(|byte| byte.to_string()).collect();
    format!("[{}]\n", octets.join(",")).into_bytes()
}

fn assert_refused(args: &[String], stderr_prefix: &str) {
    let output = preview(args);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{args:?}");
    assert_eq!(output.stdout, b"", "{args:?}");
    assert!(stderr.starts_with(stderr_prefix), "{args:?}: {stderr}");
}

#[test]
fn rendering_matches_independent_canonical_bytes_for_both_targets() {
    for (target, line) in [
        (OTHER_KEY, format!("TARGET key {OTHER_KEY}")),
        (DIGEST, format!("TARGET mandate {DIGEST}")),
    ] {
        for (reason, tail) in [
            (None, String::new()),
            (
                Some("-lost \"laptop\" \\ ñ"),
                "REASON \"-lost \\\"laptop\\\" \\\\ ñ\"\n".to_string(),
            ),
        ] {
            for effective in [
                "2028-02-29T23:59:59Z",
                "0000-02-29T00:00:00Z",
                "9999-12-31T23:59:59Z",
            ] {
                let expected = format!(
                    "HANDFEST REVOKE v1\nBY human {HARD_NAME_QUOTED} (key: {KEY})\n{line}\nEFFECTIVE {effective}\n{tail}"
                );
                let output = preview(&rendering_args(effective, target, reason));
                assert_success(&output, &octet_line(&expected));
            }
        }
    }
}

#[test]
fn timestamp_only_resolves_the_documented_domain() {
    for (raw, expected) in [
        ("-4", "-4\n"),
        ("0", "0\n"),
        ("-0", "0\n"),
        ("+7", "7\n"),
        ("007", "7\n"),
        ("1969-12-31T23:59:57Z", "-3\n"),
        ("1970-01-01T00:00:00Z", "0\n"),
        ("0000-01-01T00:00:00Z", "-62167219200\n"),
        ("0000-02-29T00:00:00Z", "-62162121600\n"),
        ("2028-02-29T23:59:59Z", "1835481599\n"),
        ("9999-12-31T23:59:59Z", "253402300799\n"),
        ("-62167219200", "-62167219200\n"),
        ("253402300799", "253402300799\n"),
    ] {
        let output = preview(&[format!("--timestamp-only={raw}")]);
        assert_success(&output, expected.as_bytes());
    }
}

#[test]
fn refused_timestamps_exit_one_with_empty_stdout() {
    for raw in [
        "",
        " 1",
        "now",
        "2027-02-29T00:00:00Z",
        "2028-02-30T00:00:00Z",
        "2028-02-29T24:00:00Z",
        "10000-01-01T00:00:00Z",
        "9223372036854775808",
    ] {
        assert_refused(
            &[format!("--timestamp-only={raw}")],
            "error: invalid --timestamp-only ",
        );
    }
    for raw in ["-62167219201", "253402300800"] {
        assert_refused(
            &[format!("--timestamp-only={raw}")],
            "error: --timestamp-only timestamp ",
        );
    }
}

#[test]
fn refused_rendering_values_exit_one_with_empty_stdout() {
    let base = rendering_args("2028-02-29T23:59:59Z", OTHER_KEY, None);
    for (index, value, prefix) in [
        (1, "robot", "error: invalid --by-kind: "),
        (2, "--by-name=a\nb", "error: invalid BY actor declaration: "),
        (4, "ed25519:a b", "error: invalid --by-key: "),
        (6, "now", "error: invalid --effective: "),
        (6, "1", "error: invalid --effective: "),
        (6, "2027-02-29T00:00:00Z", "error: invalid --effective: "),
        (7, "--target-key=ed25519", "error: invalid --target-key: "),
        (
            7,
            "--target-mandate=sha256:33",
            "error: invalid --target-mandate: ",
        ),
    ] {
        let mut args = base.clone();
        args[index] = value.to_string();
        assert_refused(&args, prefix);
    }
    for reason in ["", "a\nb"] {
        let args = rendering_args("2028-02-29T23:59:59Z", OTHER_KEY, Some(reason));
        assert_refused(&args, "error: invalid revocation: ");
    }
}

fn usage_error_cases() -> Vec<Vec<String>> {
    let base = rendering_args("2028-02-29T23:59:59Z", OTHER_KEY, None);
    let with = |extra: &[&str]| {
        let mut args = base.clone();
        args.extend(extra.iter().map(ToString::to_string));
        args
    };
    let mut cases = vec![
        with(&["--target-mandate", DIGEST]),
        with(&["--timestamp-only=1"]),
        with(&["--by-kind", "human"]),
        with(&["--reason"]),
        with(&["--reason", "a", "--reason", "b"]),
        base[..7].to_vec(),
        vec![],
        vec!["--timestamp-only".to_string()],
        vec!["--timestamp-only".to_string(), "-4".to_string()],
        vec![
            "--timestamp-only=1".to_string(),
            "--timestamp-only=1".to_string(),
        ],
    ];
    for writer_flag in [
        "--key=k",
        "--ssh-key=k",
        "--fido2-cred=k",
        "--gpg-key=k",
        "--piv-pubkey=k",
        "--webauthn-p256=k",
        "--ledger=l",
        "--out=o",
        "--valid-from=1",
        "--valid-until=2",
        "--mandate=m",
        "--anchor-id=a",
        "--witness=none",
        "--unknown=x",
    ] {
        cases.push(with(&[writer_flag]));
        cases.push(vec!["--timestamp-only=1".into(), writer_flag.into()]);
    }
    for flag in ["--by-kind", "--by-name", "--by-key", "--effective"] {
        cases.push(vec!["--timestamp-only=1".into(), format!("{flag}=x")]);
        let at = base.iter().position(|arg| arg.starts_with(flag)).unwrap();
        let mut missing = base.clone();
        missing.drain(at..=at + usize::from(!base[at].contains('=')));
        cases.push(missing);
    }
    for flag in ["--target-key=x", "--target-mandate=x", "--reason=x"] {
        cases.push(vec!["--timestamp-only=1".into(), flag.into()]);
    }
    cases
}

#[test]
fn wrong_argument_shapes_exit_two_with_empty_stdout() {
    for args in usage_error_cases() {
        let output = preview(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(output.stdout, b"", "{args:?}");
        assert!(output.stderr.starts_with(b"error: "), "{args:?}");
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_values_are_usage_errors() {
    use std::os::unix::ffi::OsStrExt;

    for raw in [&b"--timestamp-only=\xff"[..], b"--by-name=\xff"] {
        let output = preview(&[OsStr::from_bytes(raw)]);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, b"");
    }
}

#[test]
fn preview_creates_nothing_in_its_working_directory_or_home() {
    let dir = tempfile::TempDir::new().unwrap();
    for args in [
        vec!["--timestamp-only=1".to_string()],
        rendering_args("2028-02-29T23:59:59Z", DIGEST, None),
    ] {
        let status = preview_command()
            .args(args)
            .env("HOME", dir.path())
            .env("HANDFEST_HOME", dir.path())
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0));
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

struct Observed {
    case: &'static str,
    status: i32,
    framing: &'static str,
}

const FRAMING_OCTETS: &str =
    "One LF-terminated line on stdout holding a JSON array of integer octets. Empty stderr.";
const FRAMING_INTEGER: &str =
    "One LF-terminated canonical decimal integer on stdout. Empty stderr.";
const FRAMING_HELP: &str = "Plain-text usage on stdout.";
const FRAMING_USAGE: &str = "Plain-text diagnostic on stderr. Empty stdout.";
const FRAMING_REFUSED: &str = "`error: <message>` on stderr. Empty stdout.";
const FRAMING_OUTPUT: &str =
    "`error: <message>` on stderr where it can still be written. No success status.";

/// Names the framing the process actually produced, in the words of the reference table.
fn framing_of(output: &Output) -> &'static str {
    let (out, err) = (output.stdout.as_slice(), output.stderr.as_slice());
    let contains = |bytes: &[u8], text: &str| String::from_utf8_lossy(bytes).contains(text);
    if let Some(line) = out.strip_suffix(b"\n").filter(|_| err.is_empty()) {
        if serde_json::from_slice::<Vec<u8>>(line).is_ok() {
            return FRAMING_OCTETS;
        }
        let text = String::from_utf8_lossy(line);
        if text.parse::<i64>().is_ok_and(|n| n.to_string() == text) {
            return FRAMING_INTEGER;
        }
        if contains(out, "Usage: handfest ") {
            return FRAMING_HELP;
        }
    }
    if out.is_empty() && contains(err, "For more information, try '--help'.") {
        return FRAMING_USAGE;
    }
    let lines = err.iter().filter(|byte| **byte == b'\n').count();
    if out.is_empty() && err.starts_with(b"error: ") && err.ends_with(b"\n") && lines == 1 {
        return FRAMING_REFUSED;
    }
    panic!("unknown framing: {output:?}");
}

fn observe(case: &'static str, args: &[String]) -> Observed {
    let output = preview(args);
    Observed {
        case,
        status: output.status.code().expect("exit status"),
        framing: framing_of(&output),
    }
}

/// Runs with stdout on `/dev/full` and requires the documented output failure diagnostic.
#[cfg(target_os = "linux")]
fn observe_full_output(args: &[String]) -> Observed {
    let full = File::options().write(true).open("/dev/full").unwrap();
    let output = preview_command()
        .args(args)
        .stdout(full)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(output
        .stderr
        .starts_with(b"error: failed to write output: "));
    Observed {
        case: "Output write or flush failure",
        status: output.status.code().expect("exit status"),
        framing: FRAMING_OUTPUT,
    }
}

fn observations() -> Vec<Observed> {
    let rendering = rendering_args("2028-02-29T23:59:59Z", OTHER_KEY, None);
    let bad_rendering = rendering_args("now", OTHER_KEY, None);
    let timestamp = vec!["--timestamp-only=-4".to_string()];
    vec![
        observe("Rendering success", &rendering),
        observe("`--timestamp-only` success", &timestamp),
        observe("`--help`", &["--help".to_string()]),
        observe("Usage error", &rendering[..7]),
        observe("Usage error", &["--timestamp-only".to_string()]),
        observe("Refused value", &bad_rendering),
        observe("Refused value", &["--timestamp-only=".to_string()]),
        #[cfg(target_os = "linux")]
        observe_full_output(&rendering),
        #[cfg(target_os = "linux")]
        observe_full_output(&timestamp),
    ]
}

fn long_flags(text: &str) -> BTreeSet<String> {
    text.split("--")
        .skip(1)
        .map(|rest| {
            rest.chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .collect::<String>()
        })
        .filter(|flag| flag.starts_with(|c: char| c.is_ascii_lowercase()) && flag != "help")
        .collect()
}

fn built_flags() -> BTreeSet<String> {
    let output = preview(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    long_flags(&String::from_utf8(output.stdout).unwrap())
}

fn reference_entry() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md");
    let reference = fs::read_to_string(path).unwrap();
    let heading = "\n### `handfest preview-revocation`\n";
    assert_eq!(reference.matches(heading).count(), 1);
    let entry = reference.split_once(heading).unwrap().1;
    entry.split("\n### ").next().unwrap().to_string()
}

/// Compares one reference entry with the built command's flags and observed outcomes.
fn compare_entry(
    entry: &str,
    flags: &BTreeSet<String>,
    observed: &[Observed],
) -> Result<(), String> {
    let documented = long_flags(entry);
    if &documented != flags {
        return Err(format!("flags: documented {documented:?}, built {flags:?}"));
    }
    let rows: Vec<Vec<&str>> = entry
        .lines()
        .filter(|line| line.starts_with("| "))
        .skip(2)
        .map(|line| line.trim_matches('|').split(" | ").map(str::trim).collect())
        .collect();
    for seen in observed {
        let matching: Vec<_> = rows
            .iter()
            .filter(|row| row[0].split(": ").next() == Some(seen.case))
            .collect();
        let [row] = matching[..] else {
            return Err(format!("{}: {} rows", seen.case, matching.len()));
        };
        if row[1] != seen.status.to_string() {
            return Err(format!("{}: status {}", seen.case, row[1]));
        }
        if row[2] != seen.framing {
            return Err(format!("{}: framing {}", seen.case, row[2]));
        }
    }
    Ok(())
}

#[test]
fn reference_entry_matches_the_built_command() {
    let (entry, flags, observed) = (reference_entry(), built_flags(), observations());
    assert_eq!(flags.len(), 8);
    println!("flags {flags:?}");
    for seen in &observed {
        println!("{}: {} {}", seen.case, seen.status, seen.framing);
    }
    assert_eq!(compare_entry(&entry, &flags, &observed), Ok(()));

    let change = |from: &str, to: &str| {
        assert!(entry.contains(from), "control text {from:?}");
        let refusal = compare_entry(&entry.replace(from, to), &flags, &observed).unwrap_err();
        println!("control {to:?} refused: {refusal}");
        refusal
    };
    assert!(change("`--by-kind <KIND>`", "").starts_with("flags: "));
    assert!(change("`--by-kind <KIND>`", "`--by-kind` `--ledger`").starts_with("flags: "));
    assert_eq!(
        change("reason or rendering | 1 |", "reason or rendering | 2 |"),
        "Refused value: status 2"
    );
    assert_eq!(
        change("array of integer octets.", "array of strings."),
        "Rendering success: framing One LF-terminated line on stdout holding a JSON array of strings. Empty stderr."
    );
}

#[cfg(unix)]
#[test]
fn output_failure_on_a_closed_pipe_exits_one() {
    // A shut-down socket refuses every write, as a pipe without a reader does. It does so even while
    // a child that a neighbouring test is starting still holds a copy of the other end.
    let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
    reader.shutdown(std::net::Shutdown::Both).unwrap();
    let copy = reader.try_clone().unwrap();
    drop(reader);
    let output = preview_command()
        .arg("--timestamp-only=1")
        .stdout(std::os::fd::OwnedFd::from(writer))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    drop(copy);
    assert_eq!(output.status.code(), Some(1));
    assert!(output
        .stderr
        .starts_with(b"error: failed to write output: "));
}

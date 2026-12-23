//! `handfest preview-revocation` subcommand: read-only preview of public revocation inputs.
//!
//! Renders the canonical `HANDFEST REVOKE v1` text the writer would sign, or resolves one
//! timestamp operand. Opens no home, file, ledger, socket, key or device, and never signs.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::Args;
use handfest_anchors::parse_actor_kind;
use handfest_core::ast::{parse_rfc3339_utc, ActorDecl, KeyId, MandateId};
use handfest_core::revocation::{try_render_canonical_revocation, RevocationAst, RevocationTarget};

use crate::parse_timestamp_arg;

/// Public inputs of the preview. Every value stays a string here so that a wrong argument shape
/// is a usage error (exit 2) and a refused value is a runtime error (exit 1).
#[derive(Debug, Args)]
pub(crate) struct PreviewRevocationArgs {
    /// Resolve one RFC 3339 UTC or Unix seconds operand and print its Unix second. Takes no other option.
    #[arg(long, value_name = "TS")]
    timestamp_only: Option<String>,
    /// Revoking actor kind (`human`, `org`, `agent`, `service`).
    #[arg(
        long,
        value_name = "KIND",
        required_unless_present = "timestamp_only",
        conflicts_with = "timestamp_only"
    )]
    by_kind: Option<String>,
    /// Revoking actor display name.
    #[arg(
        long,
        value_name = "NAME",
        required_unless_present = "timestamp_only",
        conflicts_with = "timestamp_only"
    )]
    by_name: Option<String>,
    /// Reviewed public KeyId of the revoking actor. This selects no signer.
    #[arg(
        long,
        value_name = "KEY_ID",
        required_unless_present = "timestamp_only",
        conflicts_with = "timestamp_only"
    )]
    by_key: Option<String>,
    /// Effective UTC second as `YYYY-MM-DDTHH:MM:SSZ`. Unix seconds and `now` are refused.
    #[arg(
        long,
        value_name = "UTC",
        required_unless_present = "timestamp_only",
        conflicts_with = "timestamp_only"
    )]
    effective: Option<String>,
    /// Target actor KeyId to revoke (`<scheme>:<value>`).
    #[arg(
        long,
        value_name = "KEY_ID",
        required_unless_present_any = ["target_mandate", "timestamp_only"],
        conflicts_with_all = ["target_mandate", "timestamp_only"]
    )]
    target_key: Option<String>,
    /// Target mandate digest to revoke (`sha256:<64-lowercase-hex>`).
    #[arg(
        long,
        value_name = "DIGEST",
        required_unless_present_any = ["target_key", "timestamp_only"],
        conflicts_with_all = ["target_key", "timestamp_only"]
    )]
    target_mandate: Option<String>,
    /// Optional human-readable revocation reason.
    #[arg(long, value_name = "TEXT", conflicts_with = "timestamp_only")]
    reason: Option<String>,
}

pub(crate) fn run_preview_revocation_cli(args: &PreviewRevocationArgs) -> Result<ExitCode, String> {
    let line = match args.timestamp_only.as_deref() {
        Some(raw) => parse_timestamp_arg("timestamp-only", raw)?.to_string(),
        None => render_preview_octets(args)?,
    };
    write_checked_line(&mut io::stdout().lock(), &line)?;
    Ok(ExitCode::SUCCESS)
}

fn required<'a>(flag: &str, value: Option<&'a str>) -> Result<&'a str, String> {
    value.ok_or_else(|| format!("missing --{flag}"))
}

/// Renders the canonical revocation with the core renderer and frames its exact UTF-8 bytes as
/// one JSON array of integer octets.
fn render_preview_octets(args: &PreviewRevocationArgs) -> Result<String, String> {
    let by_kind = parse_actor_kind(required("by-kind", args.by_kind.as_deref())?)
        .map_err(|err| format!("invalid --by-kind: {err}"))?;
    let by_key = KeyId::parse(required("by-key", args.by_key.as_deref())?)
        .map_err(|err| format!("invalid --by-key: {err}"))?;
    let by_name = required("by-name", args.by_name.as_deref())?.to_string();
    let effective_at = parse_rfc3339_utc(required("effective", args.effective.as_deref())?)
        .map_err(|err| format!("invalid --effective: {err}"))?;
    let target = parse_target(args.target_key.as_deref(), args.target_mandate.as_deref())?;

    let by = ActorDecl::new(by_kind, by_name, by_key, BTreeMap::new())
        .map_err(|err| format!("invalid BY actor declaration: {err}"))?;
    let ast = RevocationAst::new(by, target, effective_at, args.reason.clone())
        .map_err(|err| format!("invalid revocation: {err}"))?;
    let canonical =
        try_render_canonical_revocation(&ast).map_err(|err| format!("render error: {err}"))?;
    serde_json::to_string(canonical.as_bytes()).map_err(|err| format!("serialize error: {err}"))
}

fn parse_target(key: Option<&str>, mandate: Option<&str>) -> Result<RevocationTarget, String> {
    match (key, mandate) {
        (Some(raw), None) => KeyId::parse(raw)
            .map(RevocationTarget::Key)
            .map_err(|err| format!("invalid --target-key: {err}")),
        (None, Some(raw)) => MandateId::parse(raw)
            .map(RevocationTarget::Mandate)
            .map_err(|err| format!("invalid --target-mandate: {err}")),
        _ => Err("exactly one of --target-key or --target-mandate must be supplied".to_string()),
    }
}

/// Writes one LF-terminated line and flushes it, so a closed or full output is a failure.
fn write_checked_line(out: &mut impl Write, line: &str) -> Result<(), String> {
    out.write_all(format!("{line}\n").as_bytes())
        .and_then(|()| out.flush())
        .map_err(|err| format!("failed to write output: {err}"))
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use clap::error::ErrorKind;
    use clap::Parser;
    use serde::Deserialize;

    use super::{parse_target, required, write_checked_line};
    use crate::{parse_timestamp_arg, Cli, Commands};

    /// Names a file of vectors captured by the operator handoff observer.
    const VECTORS_ENV: &str = "HANDFEST_CAPTURED_ARG_VECTORS";

    /// Literal vectors for an ordinary `cargo test`, in the observer's own file format.
    const LITERAL_VECTORS: &str = r#"[
      {"argv": ["handfest", "sign", "--mandate", "m.hf", "--key", "k.json", "--valid-from=-4", "--valid-until=-1"],
       "command": "sign", "valid_from": "-4", "valid_until": "-1", "from_seconds": -4, "until_seconds": -1},
      {"argv": ["handfest", "request", "--socket", "a.sock", "--mandate", "m.hf", "--valid-from=0000-02-29T00:00:00Z", "--valid-until=9999-12-31T23:59:59Z"],
       "command": "request", "valid_from": "0000-02-29T00:00:00Z", "valid_until": "9999-12-31T23:59:59Z",
       "from_seconds": -62162121600, "until_seconds": 253402300799},
      {"argv": ["handfest", "revoke", "--target-key", "ed25519:00", "--effective", "1969-12-31T23:59:57Z", "--key", "k.json", "--valid-until=-1", "--ledger", "l.sqlite"],
       "command": "revoke", "valid_from": null, "valid_until": "-1", "until_seconds": -1, "ledger": "l.sqlite"},
      {"argv": ["handfest", "revoke", "--mandate", "s.json", "--effective", "1969-12-31T23:59:57Z", "--ssh-key", "k.pub"],
       "command": "revoke", "valid_from": null, "valid_until": null},
      {"argv": ["handfest", "sign", "--mandate", "m.hf", "--key", "k.json", "--valid-from", "-4", "--valid-until=-1"],
       "command": "sign", "error": "UnknownArgument"},
      {"argv": ["handfest", "revoke", "--target-key", "ed25519:00", "--effective", "1969-12-31T23:59:57Z", "--key", "k.json", "--valid-until", "-1"],
       "command": "revoke", "error": "UnknownArgument"}
    ]"#;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vector {
        argv: Vec<String>,
        command: String,
        #[serde(default)]
        valid_from: Option<String>,
        #[serde(default)]
        valid_until: Option<String>,
        #[serde(default)]
        from_seconds: Option<i64>,
        #[serde(default)]
        until_seconds: Option<i64>,
        #[serde(default)]
        ledger: Option<String>,
        #[serde(default)]
        error: Option<String>,
    }

    /// Returns `(command, valid_from, valid_until, ledger)` of one typed writer command.
    fn typed_operands(
        command: Commands,
    ) -> (&'static str, Option<String>, Option<String>, Option<String>) {
        match command {
            Commands::Sign {
                valid_from,
                valid_until,
                ..
            } => ("sign", Some(valid_from), Some(valid_until), None),
            Commands::Request(args) => (
                "request",
                Some(args.valid_from),
                Some(args.valid_until),
                None,
            ),
            Commands::Revoke(args) => {
                let ledger = args
                    .ledger
                    .map(|path| path.to_str().expect("utf-8 ledger").to_string());
                ("revoke", args.valid_from, args.valid_until, ledger)
            }
            other => panic!("unexpected command {other:?}"),
        }
    }

    fn seconds(flag: &'static str, raw: Option<&String>) -> Option<i64> {
        raw.map(|raw| parse_timestamp_arg(flag, raw).expect("supported endpoint"))
    }

    fn assert_vector(vector: &Vector) {
        let parsed = Cli::try_parse_from(&vector.argv);
        if let Some(kind) = vector.error.as_deref() {
            let err = parsed.expect_err("vector must be refused");
            assert_eq!(kind, "UnknownArgument", "unsupported expected refusal");
            assert_eq!(err.kind(), ErrorKind::UnknownArgument, "{:?}", vector.argv);
            return;
        }
        let cli = parsed.unwrap_or_else(|err| panic!("{:?}: {err}", vector.argv));
        let (command, from, until, ledger) = typed_operands(cli.command);
        assert_eq!(command, vector.command);
        assert_eq!(from, vector.valid_from, "{:?}", vector.argv);
        assert_eq!(until, vector.valid_until, "{:?}", vector.argv);
        assert_eq!(ledger, vector.ledger, "{:?}", vector.argv);
        assert_eq!(seconds("valid-from", from.as_ref()), vector.from_seconds);
        assert_eq!(seconds("valid-until", until.as_ref()), vector.until_seconds);
    }

    /// Parses the captured vectors when the observer names a file, else the literals above.
    #[test]
    fn writer_vectors_parse_to_exact_typed_operands() {
        let raw = match std::env::var_os(VECTORS_ENV) {
            Some(path) => std::fs::read_to_string(path).expect("read captured vectors"),
            None => LITERAL_VECTORS.to_string(),
        };
        let vectors: Vec<Vector> = serde_json::from_str(&raw).expect("vector file format");
        assert!(!vectors.is_empty(), "no vectors to parse");
        vectors.iter().for_each(assert_vector);
    }

    /// The argument parser already refuses these shapes. The conversion refuses them on its own.
    #[test]
    fn missing_values_and_ambiguous_targets_are_errors() {
        assert_eq!(
            required("by-key", None),
            Err("missing --by-key".to_string())
        );
        for (key, mandate) in [(None, None), (Some("ed25519:00"), Some("sha256:00"))] {
            assert_eq!(
                parse_target(key, mandate),
                Err("exactly one of --target-key or --target-mandate must be supplied".to_string())
            );
        }
    }

    struct Failing {
        on_write: bool,
    }

    impl Write for Failing {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.on_write {
                return Err(io::Error::other("write refused"));
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush refused"))
        }
    }

    #[test]
    fn write_and_flush_failures_are_both_errors() {
        assert_eq!(
            write_checked_line(&mut Failing { on_write: true }, "1"),
            Err("failed to write output: write refused".to_string())
        );
        assert_eq!(
            write_checked_line(&mut Failing { on_write: false }, "1"),
            Err("failed to write output: flush refused".to_string())
        );
        let mut out = Vec::new();
        assert_eq!(write_checked_line(&mut out, "[49]"), Ok(()));
        assert_eq!(out, b"[49]\n");
    }
}

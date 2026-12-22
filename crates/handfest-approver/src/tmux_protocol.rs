//! Native tmux client identity, the framed submission transcript and the popup program encoder.

use std::fmt::Write as _;

use handfest_core::ast::encode_lower_hex;

use super::tmux_control::fresh_token;
use super::validate_tmux_client_name;
use crate::prompt::PromptError;

/// Eligibility, activity, process identities and name of every client, separated by tabs.
pub(crate) const NATIVE_CLIENT_FORMAT: &str = "#{client_control_mode}\t#{client_readonly}\t#{client_activity}\t#{pid}\t#{start_time}\t#{client_pid}\t#{client_created}\t#{client_name}";

/// Identity and required eligibility flags that tmux expands for the targeted client.
const MARKER_FIELDS: &str =
    "#{pid}-#{start_time}-#{client_pid}-#{client_created}-#{client_control_mode}-#{client_readonly}";

/// Cap for the packed command group behind the client options.
const MAX_PACKED_ARGS: usize = 512;
/// Cap for the program sent on the submission connection.
const MAX_PROGRAM_BYTES: usize = 256 * 1024;
/// Oldest tmux release whose popup supports a title and a multiargument command.
const OLDEST_RELEASE: (u16, u16) = (3, 3);

/// Process and time identity of one attached client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientBinding {
    server_pid: u32,
    server_start: u64,
    client_pid: u32,
    client_created: u64,
    pub(crate) name: String,
}

/// One validated row of the native list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientRow {
    control_mode: bool,
    readonly: bool,
    activity: u64,
    pub(crate) binding: ClientBinding,
}

fn canonical(field: &str) -> Option<u64> {
    let value = field.parse::<u64>().ok()?;
    (value.to_string() == field).then_some(value)
}

fn process_id(field: &str) -> Option<u32> {
    let value = i32::try_from(canonical(field)?).ok()?;
    u32::try_from(value).ok().filter(|&value| value > 0)
}

fn flag(field: &str) -> Option<bool> {
    match field {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn parse_row(line: &str) -> Option<ClientRow> {
    let fields: Vec<&str> = line.split('\t').collect();
    let &[control_mode, readonly, activity, server_pid, server_start, client_pid, created, name] =
        fields.as_slice()
    else {
        return None;
    };
    Some(ClientRow {
        control_mode: flag(control_mode)?,
        readonly: flag(readonly)?,
        activity: canonical(activity)?,
        binding: ClientBinding {
            server_pid: process_id(server_pid)?,
            server_start: canonical(server_start)?,
            client_pid: process_id(client_pid)?,
            client_created: canonical(created)?,
            name: validate_tmux_client_name(name).ok()?,
        },
    })
}

/// Parses a complete native list. One malformed row or repeated name refuses all of it.
pub(crate) fn parse_native_clients(stdout: &[u8]) -> Result<Vec<ClientRow>, String> {
    let text = std::str::from_utf8(stdout)
        .map_err(|err| format!("tmux list-clients returned non-UTF-8 output: {err}"))?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let rows = text
        .strip_suffix('\n')
        .ok_or("unterminated tmux list-clients output")?;
    let rows = rows
        .split('\n')
        .map(|line| parse_row(line).ok_or_else(|| MALFORMED_LIST.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    if has_duplicate_name(&rows) {
        return Err(DUPLICATE_NAME.to_string());
    }
    Ok(rows)
}

/// A repeated name makes every target by name ambiguous, also when only peers share it.
fn has_duplicate_name(rows: &[ClientRow]) -> bool {
    let mut names = std::collections::BTreeSet::new();
    rows.iter()
        .any(|row| !names.insert(row.binding.name.as_str()))
}

const DUPLICATE_NAME: &str = "duplicate tmux client name";
const MALFORMED_LIST: &str = "malformed tmux list-clients output";

/// Projects the native rows to the public discovery format.
pub(crate) fn project_clients(rows: &[ClientRow]) -> String {
    let project = |row: &ClientRow| {
        let (control, readonly) = (u8::from(row.control_mode), u8::from(row.readonly));
        let (activity, name) = (row.activity, &row.binding.name);
        format!("{control}\t{readonly}\t{activity}\t{name}\n")
    };
    rows.iter().map(project).collect()
}

/// Fresh marker prefix of one submission.
pub(crate) fn fresh_tag() -> Result<String, PromptError> {
    Ok(format!("hf907-{}", encode_lower_hex(&fresh_token()?)))
}

/// Fixed arguments of the submission client. They carry no user text and no job arguments.
pub(crate) fn submission_args(tag: &str) -> Result<Vec<String>, String> {
    let marker = |suffix: &str| format!("{tag}-{suffix}");
    let (hello, ready, closed) = (
        marker("hello-#{version}"),
        marker("ready"),
        marker("closed"),
    );
    let show = |text| ["display-message", "-p", "--", text];
    let mut group = Vec::from(show(hello.as_str()));
    group.extend([";", "list-clients", "-F", NATIVE_CLIENT_FORMAT, ";"]);
    group.extend(show(ready.as_str()));
    group.extend([";", "source-file", "-", ";"]);
    group.extend(show(closed.as_str()));
    let packed = group
        .iter()
        .try_fold(0_usize, |total, arg| total.checked_add(arg.len() + 1));
    if packed.is_none_or(|packed| packed > MAX_PACKED_ARGS) {
        return Err("tmux submission arguments exceed their bound".to_string());
    }
    let args = std::iter::once("-N").chain(group);
    Ok(args.map(str::to_string).collect())
}

/// Encodes one dynamic argument as a double-quoted word of octal escapes.
fn quoted(word: &str) -> Result<String, String> {
    if word.is_empty() || word.contains('\0') {
        return Err("tmux popup argument is empty or contains NUL".to_string());
    }
    let mut encoded = String::from("\"");
    for byte in word.bytes() {
        write!(encoded, "\\{byte:03o}").map_err(|err| err.to_string())?;
    }
    encoded.push('"');
    Ok(encoded)
}

/// Builds the one command group from the public popup vector, with `timeout_ms` as the budget that
/// remains at the final handoff.
pub(crate) fn encode_program(tag: &str, args: &[&str], timeout_ms: u64) -> Result<Vec<u8>, String> {
    let ["display-popup", "-c", client, "-E", "-w", "85%", "-h", "70%", "-T", title, "--", job @ .., "--timeout-ms", _] =
        args
    else {
        return Err("tmux popup arguments have an unexpected shape".to_string());
    };
    if job.is_empty() {
        return Err("tmux popup job is empty".to_string());
    }
    let target = quoted(client)?;
    let budget = timeout_ms.to_string();
    let words = job
        .iter()
        .chain(&["--timeout-ms", budget.as_str()])
        .map(|word| quoted(word))
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    let program = format!(
        "if-shell -F 1 {{\n\
         display-message -p -c {target} -- \"{tag}-start-{MARKER_FIELDS}\" ; \
         display-popup -c {target} -E -w \"85%\" -h \"70%\" -T \"{title}\" -- {words} ; \
         display-message -p -c {target} -- \"{tag}-returned-{MARKER_FIELDS}\"\n\
         display-message -p -- {tag}-done\n}}"
    );
    if program.len() > MAX_PROGRAM_BYTES {
        return Err("tmux popup program exceeds its bound".to_string());
    }
    Ok(program.into_bytes())
}

/// Next record that the submission connection must deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stage {
    Hello,
    Clients,
    Start,
    Returned,
    Done,
    Closed,
    Complete,
}

/// Why a transcript refuses the attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mismatch {
    /// The valid connected list has no eligible client with the bound identity.
    ClientGone,
    Malformed(&'static str),
}

/// Incremental parser of the submission transcript.
pub(crate) struct Transcript {
    tag: String,
    binding: ClientBinding,
    stage: Stage,
    line: Vec<u8>,
    clients: Vec<ClientRow>,
}

impl Transcript {
    pub(crate) const fn new(tag: String, binding: ClientBinding) -> Self {
        Self {
            tag,
            binding,
            stage: Stage::Hello,
            line: Vec::new(),
            clients: Vec::new(),
        }
    }

    pub(crate) const fn stage(&self) -> Stage {
        self.stage
    }

    pub(crate) fn tag(&self) -> &str {
        &self.tag
    }

    /// Whether every record arrived and nothing follows the last one.
    pub(crate) fn is_complete(&self) -> bool {
        self.stage == Stage::Complete && self.line.is_empty()
    }

    /// Consumes captured bytes. The capture bounds the total length.
    pub(crate) fn accept(&mut self, bytes: &[u8]) -> Result<(), Mismatch> {
        for &byte in bytes {
            if byte == b'\n' {
                let line = std::mem::take(&mut self.line);
                let text = std::str::from_utf8(&line)
                    .map_err(|_| Mismatch::Malformed("tmux popup record is not UTF-8"))?;
                self.stage = self.accept_line(text)?;
            } else {
                self.line.push(byte);
            }
        }
        Ok(())
    }

    fn accept_line(&mut self, line: &str) -> Result<Stage, Mismatch> {
        let record = line
            .strip_prefix(self.tag.as_str())
            .and_then(|rest| rest.strip_prefix('-'))
            .unwrap_or_default();
        let (accepted, next, refusal) = match self.stage {
            Stage::Clients if record == "ready" => return self.require_client(),
            Stage::Clients => return self.collect_client(line),
            Stage::Hello => (
                record.strip_prefix("hello-").is_some_and(is_supported),
                Stage::Clients,
                "tmux server version is unsupported or missing",
            ),
            Stage::Start => (
                record == self.marker("start"),
                Stage::Returned,
                "tmux popup client changed before the popup started",
            ),
            Stage::Returned => (
                record == self.marker("returned"),
                Stage::Done,
                "tmux popup client changed while the popup was open",
            ),
            Stage::Done => (record == "done", Stage::Closed, OUT_OF_ORDER),
            Stage::Closed => (record == "closed", Stage::Complete, OUT_OF_ORDER),
            Stage::Complete => (false, Stage::Complete, OUT_OF_ORDER),
        };
        if accepted {
            Ok(next)
        } else {
            Err(Mismatch::Malformed(refusal))
        }
    }

    /// Exact marker for the bound client with both ineligibility flags clear.
    fn marker(&self, kind: &str) -> String {
        let ClientBinding {
            server_pid,
            server_start,
            client_pid,
            client_created,
            ..
        } = &self.binding;
        format!("{kind}-{server_pid}-{server_start}-{client_pid}-{client_created}-0-0")
    }

    fn collect_client(&mut self, line: &str) -> Result<Stage, Mismatch> {
        let row = parse_row(line).ok_or(Mismatch::Malformed(MALFORMED_LIST))?;
        self.clients.push(row);
        Ok(Stage::Clients)
    }

    fn require_client(&self) -> Result<Stage, Mismatch> {
        if has_duplicate_name(&self.clients) {
            return Err(Mismatch::Malformed(DUPLICATE_NAME));
        }
        let is_bound =
            |row: &ClientRow| row.binding == self.binding && !row.control_mode && !row.readonly;
        if self.clients.iter().any(is_bound) {
            Ok(Stage::Start)
        } else {
            Err(Mismatch::ClientGone)
        }
    }
}

const OUT_OF_ORDER: &str = "tmux popup transcript is out of order";

/// Accepts `major.minor` with an optional lowercase patch letter from the oldest release on.
fn is_supported(version: &str) -> bool {
    let numbers = version
        .strip_suffix(|last: char| last.is_ascii_lowercase())
        .unwrap_or(version);
    let component = |field: &str| canonical(field).and_then(|value| u16::try_from(value).ok());
    let release = numbers
        .split_once('.')
        .and_then(|(major, minor)| Some((component(major)?, component(minor)?)));
    release.is_some_and(|release| release >= OLDEST_RELEASE)
}

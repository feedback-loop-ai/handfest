//! Local profile catalog, typed command failures and unsigned profile preflight.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use handfest_anchors::{AnchorError, MandateSigner};
use handfest_core::ast::{AstError, HandfestAst};
use handfest_core::cnl::{parse_mandate, try_render_canonical, ParseError};
use handfest_core::exact_json::write_json_string;
use handfest_core::gate::{
    check_chain_revocations, verify_draft_chain_structure, ChainStructureError, DenyReason,
    RevocationSnapshot, VerifiedMandate,
};
use handfest_core::profile::{
    is_reviewable_line, is_reviewable_text, preflight_profiled_drafts, ProfileChainError,
    ProfileDigest, ProfileGrantError, ProfileRef, ProfileRegistry, ProfileRegistryError,
    PROFILE_CONTEXT_REQUIRED,
};
use serde_json::json;

use crate::revoke::{EnvelopeError, RevocationError};
use crate::sign::{resolve_signer, SignerConfig};
use crate::TimestampError;

type ProfileReader = dyn Fn(&str) -> io::Result<Vec<u8>>;
type SignerResolver = dyn Fn(&SignerConfig) -> Result<Box<dyn MandateSigner>, String>;
type RevocationScan =
    dyn Fn(&[VerifiedMandate], &RevocationSnapshot, i64) -> Result<(), DenyReason>;

/// Side effects of profile-aware commands, held at one boundary so each can be counted.
pub(crate) struct Environment {
    pub(crate) read_profile: Box<ProfileReader>,
    pub(crate) resolve_signer: Box<SignerResolver>,
    pub(crate) scan_revocations: Box<RevocationScan>,
}

impl Default for Environment {
    fn default() -> Self {
        Self {
            read_profile: Box::new(|path| fs::read(path)),
            resolve_signer: Box::new(resolve_signer),
            scan_revocations: Box::new(check_chain_revocations),
        }
    }
}

/// One syntactically valid `--profile` operand. Holding it reads nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfileOperand {
    pub(crate) reference: ProfileRef,
    /// Exact spelling given by the operator; never normalized.
    pub(crate) path: String,
}

/// Parses every `<id>@sha256:<digest>=<path>` operand without touching the catalog.
pub(crate) fn parse_profile_operands(raw: &[String]) -> Result<Vec<ProfileOperand>, CommandError> {
    raw.iter()
        .map(|operand| parse_profile_operand(operand).ok_or(CommandError::InvalidProfileArgument))
        .collect()
}

fn parse_profile_operand(raw: &str) -> Option<ProfileOperand> {
    let (reference, path) = raw.split_once('=')?;
    let (id, digest) = reference.split_once('@')?;
    let digest = ProfileDigest::parse(digest).ok()?;
    let reference = ProfileRef::new(id, digest).ok()?;
    (!path.is_empty()).then(|| ProfileOperand {
        reference,
        path: path.to_string(),
    })
}

/// Loads every configured definition, reading each exact path spelling once.
pub(crate) fn load_registry(
    operands: &[ProfileOperand],
    env: &Environment,
) -> Result<ProfileRegistry, CommandError> {
    if operands.is_empty() {
        return Err(CommandError::ProfileContextRequired);
    }
    ProfileRegistry::check_unique(operands.iter().map(|operand| &operand.reference))
        .map_err(CommandError::Registry)?;
    let mut captured: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    for ProfileOperand { path, .. } in operands {
        if !captured.contains_key(path.as_str()) {
            let bytes = (env.read_profile)(path).map_err(|source| CommandError::ProfileRead {
                path: path.clone(),
                source,
            })?;
            captured.insert(path, bytes);
        }
    }
    let entries: Vec<_> = operands
        .iter()
        .map(|operand| {
            let bytes = captured[operand.path.as_str()].as_slice();
            (operand.reference.clone(), bytes)
        })
        .collect();
    ProfileRegistry::build(&entries).map_err(CommandError::Registry)
}

/// Command failure whose category and position are fixed before any text is rendered.
#[derive(Debug)]
pub(crate) enum CommandError {
    /// Complete diagnostic of a surface that accepts no profile input.
    Plain(String),
    InvalidProfileArgument,
    ProfileContextRequired,
    ProfileRead {
        path: String,
        source: io::Error,
    },
    Registry(ProfileRegistryError),
    /// A profile-aware chain check failed, for signed grants or for drafts.
    ProfileChain(ProfileChainError),
    /// A single grant, outside any chain, does not fit its pinned definition.
    ProfileGrant(ProfileGrantError),
    DraftRead(EnvelopeError),
    DraftParse {
        context: &'static str,
        source: ParseError,
        hop: Option<usize>,
    },
    DraftRender {
        source: AstError,
        hop: Option<usize>,
    },
    NoncanonicalDraft {
        hop: usize,
    },
    Timestamp(TimestampError),
    Grant(EnvelopeError),
    Signature(AnchorError),
    Structure(ChainStructureError),
    Revocation(RevocationError),
    Revoked(DenyReason),
}

impl From<String> for CommandError {
    fn from(message: String) -> Self {
        Self::Plain(message)
    }
}

impl CommandError {
    /// Stable category chosen from the typed failure, never from its text.
    pub(crate) fn code(&self) -> Option<&'static str> {
        Some(match self {
            Self::Plain(_) => return None,
            Self::InvalidProfileArgument => "profile_invalid_argument",
            Self::ProfileContextRequired => PROFILE_CONTEXT_REQUIRED,
            Self::ProfileRead { .. } => "profile_read_failed",
            Self::Registry(source) => source.code(),
            Self::ProfileChain(source) => source.code(),
            Self::ProfileGrant(source) => source.code(),
            Self::DraftRead(_) | Self::Grant(_) => "input_read_failed",
            Self::DraftParse { .. } | Self::NoncanonicalDraft { .. } => "draft_parse_failed",
            Self::DraftRender { .. } => "draft_render_failed",
            Self::Timestamp(_) => "invalid_timestamp_argument",
            Self::Signature(_) => "signature_verification_failed",
            Self::Structure(source) => source.code(),
            Self::Revocation(source) => source.code(),
            Self::Revoked(_) => "revocation_verification_failed",
        })
    }

    /// Zero-based grant or link position supplied by the typed failure.
    pub(crate) fn hop(&self) -> Option<usize> {
        match self {
            Self::DraftParse { hop, .. } | Self::DraftRender { hop, .. } => *hop,
            Self::NoncanonicalDraft { hop } => Some(*hop),
            Self::Signature(AnchorError::ChainHop { hop, .. })
            | Self::ProfileChain(ProfileChainError::Grant { hop, .. })
            | Self::Revoked(
                DenyReason::MandateRevoked { hop, .. } | DenyReason::KeyRevoked { hop, .. },
            ) => Some(*hop),
            Self::Structure(source) | Self::ProfileChain(ProfileChainError::Structure(source)) => {
                structure_hop(source)
            }
            _ => None,
        }
    }

    /// Profile failures and every preflight refusal are always structured. Other failures keep
    /// their existing text while it is safe to show.
    fn is_structured(&self) -> bool {
        match self {
            Self::InvalidProfileArgument
            | Self::ProfileContextRequired
            | Self::ProfileRead { .. }
            | Self::Registry(_)
            | Self::ProfileChain(_)
            | Self::ProfileGrant(_)
            | Self::NoncanonicalDraft { .. } => true,
            Self::Structure(source) => source.code() != "attenuation_failed",
            _ => false,
        }
    }

    /// Renders the complete stderr line, suppressing a message that is unsafe to display.
    pub(crate) fn render(&self) -> String {
        let message = self.to_string();
        let Some(code) = self.code() else {
            return format!("error: {message}");
        };
        let safe = is_reviewable_line(&message);
        if safe && !self.is_structured() {
            return format!("error: {message}");
        }
        let mut line = String::from("{\"code\":");
        write_json_string(code, &mut line);
        line.push_str(",\"message\":");
        let shown = if safe {
            &message
        } else {
            "Unsafe diagnostic suppressed"
        };
        write_json_string(shown, &mut line);
        if let Some(hop) = self.hop() {
            line.push_str(&format!(",\"hop\":{hop}"));
        }
        line.push('}');
        line
    }
}

fn structure_hop(error: &ChainStructureError) -> Option<usize> {
    match error {
        ChainStructureError::EmptyChain => None,
        ChainStructureError::RootHasParent => Some(0),
        ChainStructureError::InvalidMandateAst { hop, .. }
        | ChainStructureError::MaxHopsExceeded { hop, .. }
        | ChainStructureError::AttenuationFailed { hop, .. }
        | ChainStructureError::ProfileContextRequired { hop } => Some(*hop),
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(message) => f.write_str(message),
            Self::InvalidProfileArgument => f.write_str("Invalid profile argument"),
            Self::ProfileContextRequired => {
                f.write_str("mandate pins a profile, but no --profile definition was supplied")
            }
            Self::ProfileRead { path, source } => write!(f, "failed to read '{path}': {source}"),
            Self::Registry(source) => write!(f, "{source}"),
            Self::ProfileChain(source) => write!(f, "{source}"),
            Self::ProfileGrant(source) => write!(f, "{source}"),
            Self::DraftRead(source) | Self::Grant(source) => write!(f, "{source}"),
            Self::DraftParse {
                context, source, ..
            } => write!(f, "{context}: {source}"),
            Self::DraftRender { source, .. } => write!(f, "render error: {source}"),
            Self::NoncanonicalDraft { .. } => f.write_str("Noncanonical draft"),
            Self::Timestamp(source) => write!(f, "{source}"),
            Self::Signature(source) => write!(f, "signature verification failed: {source}"),
            Self::Structure(source) => fmt_structure(source, f),
            Self::Revocation(source) => write!(f, "{source}"),
            Self::Revoked(deny) => write!(f, "mandate chain revoked: {deny}"),
        }
    }
}

/// Keeps the established `verify` wording for a failed link.
fn fmt_structure(error: &ChainStructureError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match error {
        ChainStructureError::MaxHopsExceeded {
            hop,
            parent_max_hops,
            child_max_hops,
        } => write!(
            f,
            "attenuation check failed at hop {hop} -> {}: delegation hop overflow: parent allows max {parent_max_hops}, child claims {child_max_hops}",
            hop + 1
        ),
        ChainStructureError::AttenuationFailed { hop, source } => write!(
            f,
            "attenuation check failed at hop {hop} -> {}: {source}",
            hop + 1
        ),
        other => write!(f, "{other}"),
    }
}

/// One parsed draft with the exact text it was read from.
pub(crate) struct Draft {
    pub(crate) raw: String,
    pub(crate) ast: HandfestAst,
    pub(crate) canonical: String,
}

/// Reads, parses and renders one draft through the shared typed failures.
pub(crate) fn load_draft(
    path: &Path,
    context: &'static str,
    hop: Option<usize>,
) -> Result<Draft, CommandError> {
    let raw = fs::read_to_string(path)
        .map_err(|source| CommandError::DraftRead(EnvelopeError::read(path, source)))?;
    let ast = parse_mandate(&raw).map_err(|source| CommandError::DraftParse {
        context,
        source,
        hop,
    })?;
    let canonical =
        try_render_canonical(&ast).map_err(|source| CommandError::DraftRender { source, hop })?;
    Ok(Draft {
        raw,
        ast,
        canonical,
    })
}

/// Refuses profiled text that cannot be shown safely. Unprofiled text keeps its existing output.
pub(crate) fn require_reviewable_profiled(draft: &Draft) -> Result<(), CommandError> {
    if draft.ast.profile().is_some() && !is_reviewable_text(&draft.canonical) {
        return Err(CommandError::ProfileGrant(
            ProfileGrantError::UnsafeReviewText,
        ));
    }
    Ok(())
}

/// Checks an ordered chain of unsigned canonical drafts and prints their IDs.
pub(crate) fn cmd_profile_preflight(
    raw_operands: &[String],
    paths: &[PathBuf],
    env: &Environment,
) -> Result<ExitCode, CommandError> {
    let operands = parse_profile_operands(raw_operands)?;
    let mut drafts = Vec::with_capacity(paths.len());
    for (hop, path) in paths.iter().enumerate() {
        let draft = load_draft(path, "parse error", Some(hop))?;
        if draft.raw != draft.canonical {
            return Err(CommandError::NoncanonicalDraft { hop });
        }
        if !is_reviewable_text(&draft.canonical) {
            return Err(CommandError::ProfileChain(ProfileChainError::Grant {
                hop,
                source: ProfileGrantError::UnsafeReviewText,
            }));
        }
        drafts.push(draft.ast);
    }
    verify_draft_chain_structure(&drafts)
        .map_err(|source| CommandError::ProfileChain(source.into()))?;
    if drafts.iter().all(|draft| draft.profile().is_none()) {
        return Err(CommandError::ProfileChain(
            ProfileChainError::BindingRequired,
        ));
    }
    let registry = load_registry(&operands, env)?;
    let ids = preflight_profiled_drafts(&drafts, &registry).map_err(CommandError::ProfileChain)?;
    let draft_ids: Vec<_> = ids.iter().map(ToString::to_string).collect();
    println!("{}", json!({ "draft_ids": draft_ids }));
    Ok(ExitCode::SUCCESS)
}

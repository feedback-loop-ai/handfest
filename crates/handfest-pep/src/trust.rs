//! Resolution of the operator's trust flags, shared by every binary that makes decisions.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use handfest_core::trust::{
    TenantId, TrustBinding, TrustPolicy, TrustPolicyError, MAX_TRUST_POLICY_BYTES,
};

use crate::replay::AcceptedTrust;

/// The three operator flags as given, before any check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustFlags {
    /// `--trust-policy <PATH>`
    pub trust_policy: Option<PathBuf>,
    /// `--tenant <ID>`
    pub tenant: Option<String>,
    /// `--unpinned`
    pub unpinned: bool,
}

/// The operator's choice. It comes only from [`resolve_trust_mode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustMode {
    /// No owner binding and no evidence requirement.
    Unpinned,
    /// Every decision is also ruled on by this policy.
    Pinned(TrustBinding),
}

/// A trust policy as the operator gave it: its exact bytes and the tenant it is applied for.
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyDocument {
    pub bytes: Vec<u8>,
    pub tenant: Option<String>,
}

impl PolicyDocument {
    /// Decodes the bytes and binds the tenant.
    pub fn bind(&self) -> Result<TrustBinding, TrustPolicyError> {
        let tenant = self.tenant.as_deref().map(TenantId::parse).transpose()?;
        TrustPolicy::from_json_bytes(&self.bytes)?.bind(tenant)
    }
}

impl fmt::Debug for PolicyDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyDocument").finish_non_exhaustive()
    }
}

/// The operator's choice with the document it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInputs {
    pub mode: TrustMode,
    /// Present exactly under [`TrustMode::Pinned`].
    pub policy: Option<PolicyDocument>,
}

/// Refusal of the trust flags, before any ledger, listener, upstream or credential is touched.
#[derive(Debug)]
pub enum TrustConfigError {
    ChoiceMissing,
    ChoiceConflict,
    TenantWithUnpinned,
    /// The value of `--tenant` is not a tenant name.
    TenantFlag(TrustPolicyError),
    Unreadable {
        path: PathBuf,
        source: io::Error,
    },
    /// The document is invalid or does not go with the tenant.
    Policy(TrustPolicyError),
}

impl TrustConfigError {
    /// Stable code for the startup error line.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ChoiceMissing => "trust_choice_missing",
            Self::ChoiceConflict => "trust_choice_conflict",
            Self::TenantWithUnpinned | Self::Policy(TrustPolicyError::TenantForbidden) => {
                "trust_tenant_forbidden"
            }
            Self::TenantFlag(_) => "trust_tenant_invalid",
            Self::Unreadable { .. } => "trust_policy_unreadable",
            Self::Policy(TrustPolicyError::TooLarge) => "trust_policy_too_large",
            Self::Policy(TrustPolicyError::UnsupportedSchema(_)) => "trust_policy_version",
            Self::Policy(TrustPolicyError::TenantRequired) => "trust_tenant_required",
            Self::Policy(
                TrustPolicyError::NotUtf8
                | TrustPolicyError::Json(_)
                | TrustPolicyError::MissingField { .. }
                | TrustPolicyError::UnknownField(_)
                | TrustPolicyError::InvalidValue { .. }
                | TrustPolicyError::NoRules
                | TrustPolicyError::NoActions { .. }
                | TrustPolicyError::NoOwners { .. }
                | TrustPolicyError::OwnerWildcard { .. }
                | TrustPolicyError::Duplicate { .. }
                | TrustPolicyError::RuleTenantMissing { .. }
                | TrustPolicyError::RuleTenantForbidden { .. }
                | TrustPolicyError::InvalidTenant,
            ) => "trust_policy_invalid",
        }
    }
}

impl fmt::Display for TrustConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChoiceMissing => {
                f.write_str("choose one of --trust-policy <PATH> and --unpinned; neither was given")
            }
            Self::ChoiceConflict => {
                f.write_str("choose one of --trust-policy <PATH> and --unpinned; both were given")
            }
            Self::TenantWithUnpinned => {
                f.write_str("--tenant needs a trust policy, not --unpinned")
            }
            Self::TenantFlag(err) | Self::Policy(err) => write!(f, "{err}"),
            Self::Unreadable { path, source } => {
                write!(f, "cannot read trust policy '{}': {source}", path.display())
            }
        }
    }
}

impl std::error::Error for TrustConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TenantFlag(err) | Self::Policy(err) => Some(err),
            Self::Unreadable { source, .. } => Some(source),
            Self::ChoiceMissing | Self::ChoiceConflict | Self::TenantWithUnpinned => None,
        }
    }
}

/// Resolves the flags to exactly one mode, loading and binding the policy file when one is named.
///
/// Call it before opening a ledger, so that a refusal leaves nothing behind.
pub fn resolve_trust_mode(flags: &TrustFlags) -> Result<TrustMode, TrustConfigError> {
    resolve_trust_inputs(flags).map(|inputs| inputs.mode)
}

/// [`resolve_trust_mode`] with the bytes and tenant that it bound. The file is read once.
pub fn resolve_trust_inputs(flags: &TrustFlags) -> Result<TrustInputs, TrustConfigError> {
    let path = match (&flags.trust_policy, flags.unpinned) {
        (None, false) => return Err(TrustConfigError::ChoiceMissing),
        (Some(_), true) => return Err(TrustConfigError::ChoiceConflict),
        (None, true) if flags.tenant.is_some() => return Err(TrustConfigError::TenantWithUnpinned),
        (None, true) => {
            return Ok(TrustInputs {
                mode: TrustMode::Unpinned,
                policy: None,
            })
        }
        (Some(path), false) => path,
    };
    let tenant = flags
        .tenant
        .as_deref()
        .map(TenantId::parse)
        .transpose()
        .map_err(TrustConfigError::TenantFlag)?;
    let bytes = load_policy_bytes(path).map_err(|source| TrustConfigError::Unreadable {
        path: path.clone(),
        source,
    })?;
    let binding = TrustPolicy::from_json_bytes(&bytes)
        .and_then(|policy| policy.bind(tenant))
        .map_err(TrustConfigError::Policy)?;
    Ok(TrustInputs {
        mode: TrustMode::Pinned(binding),
        policy: Some(PolicyDocument {
            bytes,
            tenant: flags.tenant.clone(),
        }),
    })
}

/// Refusal of the trust choices that an auditor accepts.
#[derive(Debug)]
pub struct AcceptedTrustError {
    source: TrustConfigError,
    path: Option<PathBuf>,
}

impl AcceptedTrustError {
    /// Stable machine-readable code, which is that of the [`TrustConfigError`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.source.code()
    }

    /// The policy file as it was named. Absent where no one file is at fault.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

impl fmt::Display for AcceptedTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.source)
    }
}

impl std::error::Error for AcceptedTrustError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Loads the trust choices that a replay accepts, from the flags of `handfest replay`.
///
/// Every tenant is checked first. Each policy is then read once, in the order given, and bound: a
/// multi-tenant one under every named tenant and a single-tenant one without a tenant. At last a
/// tenant that no policy could use is refused. The first refusal ends it.
pub fn load_accepted_trust(
    policies: &[PathBuf],
    tenants: &[String],
    unpinned: bool,
) -> Result<AcceptedTrust, AcceptedTrustError> {
    let refused = |source, path: Option<&PathBuf>| AcceptedTrustError {
        source,
        path: path.cloned(),
    };
    let tenants = tenants
        .iter()
        .map(|tenant| TenantId::parse(tenant))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| refused(TrustConfigError::TenantFlag(err), None))?;
    let mut bindings = Vec::new();
    let mut tenants_used = tenants.is_empty();
    for path in policies {
        let bytes = load_policy_bytes(path).map_err(|source| {
            let path_of_error = path.clone();
            let source = TrustConfigError::Unreadable {
                path: path_of_error,
                source,
            };
            refused(source, Some(path))
        })?;
        let (bound, is_multi_tenant) = bind_for_each(&bytes, &tenants)
            .map_err(|err| refused(TrustConfigError::Policy(err), Some(path)))?;
        tenants_used |= is_multi_tenant;
        for binding in bound {
            if !bindings.contains(&binding) {
                bindings.push(binding);
            }
        }
    }
    if !tenants_used {
        let forbidden = TrustConfigError::Policy(TrustPolicyError::TenantForbidden);
        return Err(refused(forbidden, None));
    }
    Ok(AcceptedTrust::new(unpinned, bindings))
}

/// The bindings of one policy, and whether it is a multi-tenant one.
fn bind_for_each(
    bytes: &[u8],
    tenants: &[TenantId],
) -> Result<(Vec<TrustBinding>, bool), TrustPolicyError> {
    let policy = TrustPolicy::from_json_bytes(bytes)?;
    match policy.clone().bind(None) {
        Ok(binding) => Ok((vec![binding], false)),
        Err(TrustPolicyError::TenantRequired) if !tenants.is_empty() => {
            let bound = tenants
                .iter()
                .map(|tenant| policy.clone().bind(Some(tenant.clone())));
            Ok((bound.collect::<Result<_, _>>()?, true))
        }
        Err(err) => Err(err),
    }
}

fn load_policy_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let file = open_nonblocking(path)?;
    // Checked on the opened file, so that the path cannot change in between.
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    read_policy(file)
}

/// Opens `path` without waiting, so that a FIFO with no writer cannot stall the start.
pub(crate) fn open_nonblocking(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(crate::UNIX_O_NONBLOCK.unwrap_or(0));
    }
    options.open(path)
}

/// Reads at most one byte past the limit, which is enough for the decoder to refuse the size.
fn read_policy(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_TRUST_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::fs;

    use serde_json::{json, Value};
    use tempfile::TempDir;

    use super::*;

    const OWNER: &str = "ed25519:1111111111111111111111111111111111111111111111111111111111111111";

    fn document(tenancy: &str) -> Value {
        let mut rule = json!({
            "resource_kind": "repo",
            "resource_pattern": "*",
            "actions": ["git.*"],
            "owners": [OWNER],
            "require": []
        });
        if tenancy == "multi" {
            rule["tenant"] = json!("acme");
        }
        json!({ "schema": "handfest.trust-policy/v1", "tenancy": tenancy, "rules": [rule] })
    }

    struct Files(TempDir);

    impl Files {
        fn new() -> Self {
            Self(TempDir::new().unwrap())
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.path().join(name)
        }

        fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
            let path = self.path(name);
            fs::write(&path, bytes).unwrap();
            path
        }

        fn policy(&self, tenancy: &str) -> PathBuf {
            self.write(tenancy, document(tenancy).to_string())
        }
    }

    fn pinned(path: PathBuf, tenant: Option<&str>) -> Result<TrustMode, TrustConfigError> {
        resolve_trust_mode(&TrustFlags {
            trust_policy: Some(path),
            tenant: tenant.map(str::to_string),
            unpinned: false,
        })
    }

    fn unpinned(tenant: Option<&str>) -> Result<TrustMode, TrustConfigError> {
        resolve_trust_mode(&TrustFlags {
            trust_policy: None,
            tenant: tenant.map(str::to_string),
            unpinned: true,
        })
    }

    fn assert_refused(result: Result<TrustMode, TrustConfigError>, code: &str) -> TrustConfigError {
        let err = result.expect_err(code);
        assert_eq!(err.code(), code, "{err}");
        err
    }

    /// The refusal's source is the core error itself and its message is that error's text.
    fn assert_core_error(err: &TrustConfigError, core: &TrustPolicyError) {
        assert_eq!(err.to_string(), core.to_string());
        let source = err.source().and_then(|err| err.downcast_ref());
        assert_eq!(source, Some(core));
    }

    #[test]
    fn hf108_one_choice_resolves() {
        let files = Files::new();
        assert_eq!(unpinned(None).unwrap(), TrustMode::Unpinned);
        for (tenancy, tenant) in [("single", None), ("multi", Some("acme"))] {
            let bytes = document(tenancy).to_string();
            let policy = TrustPolicy::from_json_bytes(bytes.as_bytes()).unwrap();
            let id = tenant.map(|raw| TenantId::parse(raw).unwrap());
            assert_eq!(
                pinned(files.policy(tenancy), tenant).unwrap(),
                TrustMode::Pinned(policy.bind(id).unwrap())
            );
        }
    }

    #[test]
    fn hf108_neither_choice_refused() {
        for tenant in [None, Some("acme".to_string())] {
            let flags = TrustFlags {
                tenant,
                ..TrustFlags::default()
            };
            let err = assert_refused(resolve_trust_mode(&flags), "trust_choice_missing");
            assert_eq!(
                err.to_string(),
                "choose one of --trust-policy <PATH> and --unpinned; neither was given"
            );
            assert!(err.source().is_none());
        }
    }

    #[test]
    fn hf108_both_choices_refused() {
        let files = Files::new();
        let flags = TrustFlags {
            trust_policy: Some(files.policy("single")),
            tenant: None,
            unpinned: true,
        };
        let err = assert_refused(resolve_trust_mode(&flags), "trust_choice_conflict");
        assert_eq!(
            err.to_string(),
            "choose one of --trust-policy <PATH> and --unpinned; both were given"
        );
        assert!(err.source().is_none());
    }

    #[test]
    fn hf108_tenant_pairing_refused() {
        let files = Files::new();
        let multi = pinned(files.policy("multi"), None);
        let required = assert_refused(multi, "trust_tenant_required");
        assert_core_error(&required, &TrustPolicyError::TenantRequired);
        let single = pinned(files.policy("single"), Some("acme"));
        let forbidden = assert_refused(single, "trust_tenant_forbidden");
        assert_core_error(&forbidden, &TrustPolicyError::TenantForbidden);
        for tenant in ["acme", "not a tenant"] {
            let err = assert_refused(unpinned(Some(tenant)), "trust_tenant_forbidden");
            let text = "--tenant needs a trust policy, not --unpinned";
            assert_eq!(err.to_string(), text);
            assert!(err.source().is_none());
        }
    }

    #[test]
    fn hf108_tenant_flag_characters_refused() {
        let files = Files::new();
        // Also ahead of the pairing with a single-tenant policy and of a missing file.
        for path in [
            files.policy("multi"),
            files.policy("single"),
            files.path("absent"),
        ] {
            for tenant in ["", "*", "acme*", "a b", "-a"] {
                let result = pinned(path.clone(), Some(tenant));
                let err = assert_refused(result, "trust_tenant_invalid");
                assert_core_error(&err, &TrustPolicyError::InvalidTenant);
            }
        }
    }

    #[test]
    fn hf108_policy_document_codes() {
        let files = Files::new();
        let mut versioned = document("single");
        versioned["schema"] = json!("handfest.trust-policy/v2");
        let path = files.write("v2", versioned.to_string());
        let err = assert_refused(pinned(path, None), "trust_policy_version");
        let version = TrustPolicyError::UnsupportedSchema("handfest.trust-policy/v2".into());
        assert_core_error(&err, &version);

        let edited = |pointer: &str, value: Value| {
            let mut doc = document("multi");
            *doc.pointer_mut(pointer).unwrap() = value;
            doc.to_string().into_bytes()
        };
        for bytes in [
            b"{".to_vec(),
            vec![0xff],
            edited("/rules", json!([])),
            edited("/rules/0/actions", json!([])),
            edited("/rules/0/owners", json!([])),
            edited("/rules/0/owners", json!(["*"])),
            edited("/rules/0/owners", json!([OWNER, OWNER])),
            edited("/rules/0/tenant", json!("*")),
            edited("/rules/0/resource_kind", json!(1)),
            edited("/tenancy", json!("single")),
            edited("/rules/0", json!({ "tenant": "acme" })),
            edited("/rules/0", json!({ "note": 1 })),
            edited("/rules/0", json!({})),
        ] {
            let path = files.write("invalid", &bytes);
            let err = assert_refused(pinned(path, Some("acme")), "trust_policy_invalid");
            assert_core_error(&err, &TrustPolicy::from_json_bytes(&bytes).unwrap_err());
        }
    }

    #[test]
    fn hf108_policy_load_bounds() {
        let files = Files::new();
        let mut bytes = document("single").to_string().into_bytes();
        bytes.resize(1_048_576, b' ');
        let mode = pinned(files.write("full", &bytes), None).unwrap();
        assert!(matches!(mode, TrustMode::Pinned(_)));
        bytes.push(b' ');
        let over = pinned(files.write("over", &bytes), None);
        let err = assert_refused(over, "trust_policy_too_large");
        assert_core_error(&err, &TrustPolicyError::TooLarge);

        let absent = files.path("absent");
        let err = assert_refused(pinned(absent.clone(), None), "trust_policy_unreadable");
        let prefix = format!("cannot read trust policy '{}': ", absent.display());
        assert!(err.to_string().starts_with(&prefix), "{err}");
        let source: &io::Error = err.source().unwrap().downcast_ref().unwrap();
        assert_eq!(source.kind(), io::ErrorKind::NotFound);
        let directory = pinned(files.path(""), None);
        assert_refused(directory, "trust_policy_unreadable");
        // It opens and reads without an error, so only the regular-file check refuses it.
        #[cfg(unix)]
        assert_refused(pinned("/dev/null".into(), None), "trust_policy_unreadable");
    }

    /// An endless reader that fails once more than one byte past the limit is taken from it.
    struct Endless(usize);

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0 += buf.len();
            if self.0 > MAX_TRUST_POLICY_BYTES + 1 {
                return Err(io::Error::other("read past the limit"));
            }
            buf.fill(b' ');
            Ok(buf.len())
        }
    }

    #[test]
    fn hf108_policy_read_bound() {
        let mut endless = Endless(0);
        let bytes = read_policy(&mut endless).unwrap();
        assert_eq!(bytes.len(), MAX_TRUST_POLICY_BYTES + 1);
        assert_eq!(endless.0, MAX_TRUST_POLICY_BYTES + 1);
        // A failed read is an error, not a shorter document.
        let err = read_policy(endless).unwrap_err();
        assert_eq!(err.to_string(), "read past the limit");
    }

    #[cfg(unix)]
    #[test]
    fn hf108_policy_fifo_refused() {
        use std::sync::mpsc;
        use std::time::Duration;

        let files = Files::new();
        let fifo = files.path("policy.fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let (sent, received) = mpsc::channel();
        // Its own thread, because an open that blocks would never return.
        std::thread::spawn(move || sent.send(pinned(fifo, None)));
        let result = received
            .recv_timeout(Duration::from_secs(2))
            .expect("a FIFO without a writer must not stall the start");
        let err = assert_refused(result, "trust_policy_unreadable");
        assert!(err.to_string().ends_with("not a regular file"), "{err}");
    }
}

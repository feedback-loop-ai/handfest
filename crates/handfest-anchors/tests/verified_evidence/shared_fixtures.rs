//! Single workspace-shared test fixture module for FIDO2 assertion construction and
//! independently signed issuer-statement authentication.
//!
//! Test-only: included exclusively by the six declared test targets; declares zero tests.

use std::collections::BTreeMap;

use handfest_anchors::{
    verify_ed25519, AnchorError, Ed25519Keypair, Fido2AssertionEnvelope, MandateSigner,
    SignedMandate,
};
use handfest_core::ast::{
    encode_lower_hex, ActionPat, ActorDecl, HandfestAstBuilder, KeyId, MandateId, ResourceSel,
    Scalar,
};
use handfest_core::cnl::render_canonical;
use handfest_core::ActorKind;

/// Well-formed statement purpose for independently verified subject identity (17 ASCII bytes).
pub(crate) const PURPOSE_IDENTITY_VERIFIED: &str = "identity.verified";

/// Well-formed statement purpose for an authenticated subject identity claim (17 ASCII bytes).
pub(crate) const PURPOSE_IDENTITY_CLAIMED: &str = "identity.claimed1";

/// Distinct well-formed statement purpose of the same length for negative controls (17 ASCII bytes).
pub(crate) const PURPOSE_OTHER_ATTESTATION: &str = "identity.other-v1";

/// Decoded statement purpose carried in an issuer-statement fixture grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IssuerStatementPurpose {
    IdentityVerified,
    IdentityClaimed,
    OtherAttestation,
}

impl IssuerStatementPurpose {
    /// Returns the canonical wire string for this statement purpose.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::IdentityVerified => PURPOSE_IDENTITY_VERIFIED,
            Self::IdentityClaimed => PURPOSE_IDENTITY_CLAIMED,
            Self::OtherAttestation => PURPOSE_OTHER_ATTESTATION,
        }
    }

    /// Parses any well-formed fixture statement purpose before caller expectation comparison.
    #[must_use]
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            PURPOSE_IDENTITY_VERIFIED => Some(Self::IdentityVerified),
            PURPOSE_IDENTITY_CLAIMED => Some(Self::IdentityClaimed),
            PURPOSE_OTHER_ATTESTATION => Some(Self::OtherAttestation),
            _ => None,
        }
    }
}

/// Authenticated fields extracted from a verified issuer statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthenticatedIssuerStatement {
    pub issuer: KeyId,
    pub subject: ActorDecl,
    pub purpose: IssuerStatementPurpose,
}

/// Builds and signs a canonical lowercase-hex `Fido2AssertionEnvelope` with optional extra
/// authenticator-data trailing bytes (for exact boundary-size fixtures).
#[must_use]
pub(crate) fn build_fido2_assertion_hex_with_ext(
    kp: &Ed25519Keypair,
    rp_id: &str,
    flags: u8,
    counter: u32,
    extra_auth_data: &[u8],
    payload: &[u8],
) -> String {
    let rp_hash = MandateId::sha256(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37 + extra_auth_data.len());
    auth_data.extend_from_slice(rp_hash.as_bytes());
    auth_data.push(flags);
    auth_data.extend_from_slice(&counter.to_be_bytes());
    auth_data.extend_from_slice(extra_auth_data);

    let payload_hash = MandateId::sha256(payload);
    let mut signed_input = Vec::with_capacity(auth_data.len() + 32);
    signed_input.extend_from_slice(&auth_data);
    signed_input.extend_from_slice(payload_hash.as_bytes());

    let sig_vec = kp
        .sign_payload(&signed_input)
        .expect("software Ed25519 key signs FIDO2 assertion");
    let signature: [u8; 64] = sig_vec
        .try_into()
        .expect("Ed25519 signature is exactly 64 bytes");
    let encoded = Fido2AssertionEnvelope {
        rp_id: rp_id.to_string(),
        auth_data,
        signature,
    }
    .encode()
    .expect("valid FIDO2 assertion envelope encodes");
    encode_lower_hex(&encoded)
}

/// Builds and signs a canonical 37-byte-authData lowercase-hex `Fido2AssertionEnvelope`.
#[must_use]
pub(crate) fn build_fido2_assertion_hex(
    kp: &Ed25519Keypair,
    rp_id: &str,
    flags: u8,
    counter: u32,
    payload: &[u8],
) -> String {
    build_fido2_assertion_hex_with_ext(kp, rp_id, flags, counter, &[], payload)
}

/// Signs an independent Ed25519 v1 grant acting as a fixture issuer statement committing to
/// the issuer, complete subject, statement purpose, primary v1 payload digest, and exact
/// primary assertion digest.
#[must_use]
pub(crate) fn sign_issuer_statement(
    issuer_kp: &Ed25519Keypair,
    subject: &ActorDecl,
    purpose: IssuerStatementPurpose,
    primary_payload: &[u8],
    primary_signature_hex: &str,
    valid_from: i64,
    valid_until: i64,
) -> SignedMandate {
    let issuer_actor = ActorDecl::new(
        ActorKind::Human,
        "FixtureIssuer".to_string(),
        issuer_kp.key_id(),
        BTreeMap::new(),
    )
    .expect("valid issuer actor");
    let payload_hex = encode_lower_hex(MandateId::sha256(primary_payload).as_bytes());
    let assertion_hex =
        encode_lower_hex(MandateId::sha256(primary_signature_hex.as_bytes()).as_bytes());
    let resource_id = format!("{}:{payload_hex}:{assertion_hex}", purpose.as_str());
    let ast = HandfestAstBuilder {
        profile: None,
        parent: None,
        from: issuer_actor,
        to: subject.clone(),
        max_hops: 0,
        allow: vec![ActionPat::parse("evidence.attest").expect("valid action")],
        on: vec![ResourceSel::new("statement", resource_id).expect("valid selector")],
        where_clauses: Vec::new(),
        limits: Vec::new(),
    }
    .build()
    .expect("valid issuer statement AST");
    let words = render_canonical(&ast);
    issuer_kp
        .sign_mandate(&words, "fixture-issuer", valid_from, valid_until)
        .expect("sign issuer statement")
}

fn attrs_match(actual: &BTreeMap<String, Scalar>, expected: &BTreeMap<String, Scalar>) -> bool {
    if actual.len() != expected.len() {
        return false;
    }
    actual
        .iter()
        .zip(expected.iter())
        .all(|((ak, av), (ek, ev))| ak == ek && av == ev)
}

fn subjects_match(actual: &ActorDecl, expected: &ActorDecl) -> bool {
    actual.kind() == expected.kind()
        && actual.name() == expected.name()
        && actual.key() == expected.key()
        && attrs_match(actual.attrs(), expected.attrs())
}

/// Independently authenticates a received issuer statement via public Ed25519 verification
/// and verifies its issuer pin, complete subject, decoded purpose, primary v1 payload digest,
/// and exact primary assertion digest against caller-owned expectations.
pub(crate) fn authenticate_issuer_statement(
    statement: &SignedMandate,
    expected_issuer: &KeyId,
    expected_subject: &ActorDecl,
    expected_purpose: IssuerStatementPurpose,
    primary_payload: &[u8],
    primary_signature_hex: &str,
) -> Result<AuthenticatedIssuerStatement, AnchorError> {
    let verified = verify_ed25519(statement)
        .map_err(|_| AnchorError::InvalidSignature("fixture issuer signature".to_string()))?;
    if &verified.proof.signer_key != expected_issuer {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer mismatch".to_string(),
        ));
    }
    if !subjects_match(verified.ast.to(), expected_subject) {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer subject mismatch".to_string(),
        ));
    }
    let Some(sel) = verified.ast.on().first() else {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer purpose mismatch".to_string(),
        ));
    };
    let mut parts = sel.pattern().splitn(3, ':');
    let raw_purpose = parts.next().unwrap_or("");
    let raw_payload_digest = parts.next().unwrap_or("");
    let raw_assertion_digest = parts.next().unwrap_or("");

    let decoded_purpose = IssuerStatementPurpose::parse(raw_purpose).ok_or_else(|| {
        AnchorError::InvalidSignature("fixture issuer purpose mismatch".to_string())
    })?;
    if decoded_purpose != expected_purpose {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer purpose mismatch".to_string(),
        ));
    }

    let expected_payload_hex = encode_lower_hex(MandateId::sha256(primary_payload).as_bytes());
    if raw_payload_digest != expected_payload_hex {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer payload mismatch".to_string(),
        ));
    }

    let expected_assertion_hex =
        encode_lower_hex(MandateId::sha256(primary_signature_hex.as_bytes()).as_bytes());
    if raw_assertion_digest != expected_assertion_hex {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer assertion mismatch".to_string(),
        ));
    }

    Ok(AuthenticatedIssuerStatement {
        issuer: verified.proof.signer_key,
        subject: verified.ast.to().clone(),
        purpose: decoded_purpose,
    })
}

/// Authoritative self-renunciation cases from the independent prepare capture.
/// The tuple holds the start and end offsets, flags and counter, in that order.
pub(crate) mod cutoffs {
    use super::{build_fido2_assertion_hex, Ed25519Keypair};
    use handfest_anchors::{
        format_fido2_ed25519_key_id, revocation_signing_payload, SignedRevocation,
        DEFAULT_FIDO2_RP_ID,
    };

    pub(crate) const T: i64 = 1_795_543_200;
    pub(crate) type Input = (i64, i64, u8, u32);
    pub(crate) struct Pair {
        pub name: &'static str,
        pub file: Input,
        pub ledger: Input,
        pub times: &'static [i64],
        pub entry: &'static str,
    }

    pub(crate) fn cases() -> [Pair; 8] {
        let original: &[i64] = &[-1, 0, 30, 60];
        let companion: &[i64] = &[-1, 0, 30, 60, 89, 90, 91, 119];
        let unequal: &[i64] = &[-1, 0, 30, 60, 95, 105, 119];
        let make = |name, file, ledger, times, entry| Pair {
            name,
            file,
            ledger,
            times,
            entry,
        };
        [
            make(
                "orig-ledger-first",
                (60, 120, 1, 1),
                (0, 120, 5, 2),
                original,
                "897f9bd7397331acb97336f0bc66bb0c868785bb588a5382cd80943aa51a0655",
            ),
            make(
                "orig-file-first",
                (0, 120, 1, 1),
                (60, 120, 5, 2),
                original,
                "f741cb709db29ee38898fc38669f5b4367b10758e62e140dac5a709063ef65fa",
            ),
            make(
                "comp-ledger-first",
                (60, 90, 5, 1),
                (0, 90, 1, 2),
                companion,
                "ca88a1098dcf6af8117cf8bf6e6ed57bf8d7ac131547c52782309023e1e70e41",
            ),
            make(
                "comp-file-first",
                (0, 90, 5, 1),
                (60, 90, 1, 2),
                companion,
                "f61f0cca5af223c3c4f41ba488805d9a649fd8abd9802bb8dfc1cd83696baca2",
            ),
            make(
                "uneq-ledger-earlier",
                (60, 105, 5, 1),
                (0, 95, 1, 2),
                unequal,
                "1d30a84cd1a2e80ba2b91451fdbedcbfb9a8c48469189fc9e77cb35ee0394776",
            ),
            make(
                "uneq-ledger-later",
                (0, 95, 5, 1),
                (60, 105, 1, 2),
                unequal,
                "b79fe45c329d2281f17ba57b74029d696b8b212f5625d123837996349b40aaee",
            ),
            make(
                "ident-fileA-ledgerB",
                (0, 120, 1, 1),
                (0, 120, 5, 2),
                original,
                "897f9bd7397331acb97336f0bc66bb0c868785bb588a5382cd80943aa51a0655",
            ),
            make(
                "ident-fileB-ledgerA",
                (0, 120, 5, 2),
                (0, 120, 1, 1),
                original,
                "51339a4a94028a3d2973320a9803c75bbcd07daaea2b0b5f73688a7fa5d76b36",
            ),
        ]
    }
    pub(crate) fn signed((start, end, flags, counter): Input) -> SignedRevocation {
        revocation(T + start, T + end, flags, counter)
    }

    pub(crate) fn revocation(start: i64, end: i64, flags: u8, counter: u32) -> SignedRevocation {
        let revoker = Ed25519Keypair::from_secret_bytes([0x41; 32]);
        let key = format_fido2_ed25519_key_id(&revoker.public_key_bytes()).unwrap();
        let words = format!(
            "HANDFEST REVOKE v1\nBY human \"Fido\" (key: {key})\nTARGET mandate sha256:9f6dd4f4e5d852930f26bbe4e3d3d16c2c7907a3d1b3757b35ec34e57d7cdc93\nEFFECTIVE 2026-11-24T18:00:00Z\nREASON \"hf107 cutoff\"\n"
        );
        let mut signed = SignedRevocation {
            canonical_words: words,
            anchor_id: "hf107-cutoff".into(),
            assurance: "passkey".into(),
            actor_kind: "human".into(),
            signer_key: key.to_string(),
            valid_from: start,
            valid_until: end,
            signature_hex: String::new(),
        };
        signed.signature_hex = build_fido2_assertion_hex(
            &revoker,
            DEFAULT_FIDO2_RP_ID,
            flags,
            counter,
            &revocation_signing_payload(&signed),
        );
        signed
    }
}

/// A second test process gives the parent a hard deadline even if a worker fails
/// to answer. Its libtest summaries stay separate from the workspace inventory.
pub(crate) fn bounded_trial(test: &str, check_reaping: bool, run: fn()) {
    use std::{io::Write, thread, time::Duration};
    if let Ok(name) = std::env::var("HF107_CHILD_TRIAL") {
        assert_eq!(name, test);
        println!("HF107 entered {test}");
        std::io::stdout().flush().unwrap();
        if std::env::var_os("HF107_CHILD_STALL").is_some() {
            assert!(check_reaping);
            thread::sleep(Duration::from_secs(60));
            panic!("parent missed its deadline");
        }
        run();
        println!("HF107 joined {test}");
        return;
    }
    run_child(test, false);
    if check_reaping {
        run_child(test, true);
    }
}

fn run_child(test: &str, stall: bool) {
    use std::process::Command;
    use std::time::{Duration, Instant};
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", test, "--nocapture"])
        .env("HF107_CHILD_TRIAL", test)
        .env_remove("HF107_CHILD_STALL")
        .stdout(log.reopen().unwrap());
    if stall {
        cmd.env("HF107_CHILD_STALL", "1");
    }
    let mut child = cmd.spawn().unwrap();
    let mut deadline = Instant::now() + Duration::from_secs(20);
    let mut started = false;
    let entered = format!("HF107 entered {test}");
    let joined = format!("HF107 joined {test}");
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let text = std::fs::read_to_string(log.path()).unwrap();
            for line in text.lines().filter(|x| x.starts_with("HF107 forwarded ")) {
                eprintln!("{line}");
            }
            assert!(!stall && status.success(), "child {test} {status}");
            assert!(text.contains(&entered) && text.contains(&joined), "{text}");
            eprintln!("{entered}, joined and reaped ({status})");
            return;
        }
        if stall && !started {
            started = std::fs::read_to_string(log.path())
                .unwrap()
                .contains(&entered);
            if started {
                deadline = Instant::now() + Duration::from_millis(150);
            }
        }
        if Instant::now() >= deadline {
            let killed = child.kill();
            let status = child.wait().unwrap();
            eprintln!("HF107 trial {test} observed={started} reaped ({status})");
            assert!(killed.is_ok() && !status.success() && stall && started);
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Cargo fingerprint and rlib resolution shared by the HF-107 downstream probes.
///
/// Supports both the legacy `.fingerprint`/`deps` layout and the
/// `build/<package>/<unit>/{fingerprint,out}` layout, including mixed target profiles. A test
/// and its dependencies always come from one Cargo invocation, so candidates are taken only from
/// the layout that holds the running test.
pub(crate) mod cargo_artifacts {
    use std::path::{Path, PathBuf};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Layout {
        Legacy,
        BuildUnit,
    }

    /// Cargo's record of the running test: the layout holding it and its dependency hashes.
    pub(crate) struct TestUnit {
        pub(crate) layout: Layout,
        pub(crate) fingerprint: serde_json::Value,
    }

    impl TestUnit {
        pub(crate) fn synthetic(layout: Layout, deps: &[(&str, u64)]) -> Self {
            let fingerprint = serde_json::from_str(&fingerprint_json(deps)).unwrap();
            Self {
                layout,
                fingerprint,
            }
        }
    }

    pub(crate) fn collect_rlib_dirs(profile_dir: &Path) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        let deps = profile_dir.join("deps");
        if deps.is_dir() {
            dirs.push(deps);
        }
        let mut built: Vec<PathBuf> = std::fs::read_dir(profile_dir.join("build"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|pkg| std::fs::read_dir(pkg.path()).ok())
            .flatten()
            .filter_map(Result::ok)
            .map(|unit| unit.path().join("out"))
            .filter(|out| out.is_dir())
            .collect();
        built.sort();
        dirs.extend(built);
        dirs
    }

    pub(crate) fn find_profile_dir() -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        exe.ancestors()
            .find(|p| p.join("deps").is_dir() || p.join("build").is_dir())
            .expect("target profile directory")
            .to_path_buf()
    }

    pub(crate) fn current_test_unit(profile: &Path) -> TestUnit {
        let exe = std::env::current_exe().unwrap();
        let stem = exe.file_stem().unwrap().to_str().unwrap();
        let unit_hash = stem.rsplit_once('-').expect("test binary unit hash").1;
        let parent = exe.parent().unwrap();
        let (layout, fingerprint_dir) =
            if parent.file_name().and_then(|n| n.to_str()) == Some("out") {
                let unit = parent.parent().unwrap();
                (Layout::BuildUnit, unit.join("fingerprint"))
            } else {
                let dir = std::fs::read_dir(profile.join(".fingerprint"))
                    .unwrap()
                    .filter_map(Result::ok)
                    .map(|entry| entry.path())
                    .find(|dir| {
                        dir.is_dir()
                            && dir
                                .file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| name.ends_with(&format!("-{unit_hash}")))
                    })
                    .expect("current test fingerprint directory");
                (Layout::Legacy, dir)
            };
        let json_path = std::fs::read_dir(&fingerprint_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
            .expect("current test fingerprint json");
        TestUnit {
            layout,
            fingerprint: serde_json::from_str(&std::fs::read_to_string(json_path).unwrap())
                .unwrap(),
        }
    }

    fn dependency_hash(fingerprint: &serde_json::Value, crate_name: &str) -> u64 {
        fingerprint["deps"]
            .as_array()
            .expect("fingerprint deps")
            .iter()
            .find(|dep| dep.get(1).and_then(|v| v.as_str()) == Some(crate_name))
            .and_then(|dep| dep.get(3).and_then(|v| v.as_u64()))
            .unwrap_or_else(|| panic!("fingerprint lacks dependency {crate_name}"))
    }

    fn dependency_matches(
        fingerprint: &serde_json::Value,
        crate_name: &str,
        expected: u64,
    ) -> bool {
        fingerprint["deps"].as_array().is_some_and(|deps| {
            deps.iter().any(|dep| {
                dep.get(1).and_then(|v| v.as_str()) == Some(crate_name)
                    && dep.get(3).and_then(|v| v.as_u64()) == Some(expected)
            })
        })
    }

    fn fingerprint_candidates(
        profile: &Path,
        layout: Layout,
        crate_name: &str,
        metadata_hash: u64,
    ) -> Vec<PathBuf> {
        let expected = format!("{:016x}", metadata_hash.swap_bytes());
        let children = |dir: PathBuf| {
            std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .filter_map(Result::ok)
                .map(|entry| entry.path())
        };
        let mut dirs: Vec<PathBuf> = match layout {
            Layout::Legacy => children(profile.join(".fingerprint")).collect(),
            Layout::BuildUnit => children(profile.join("build"))
                .flat_map(children)
                .map(|unit| unit.join("fingerprint"))
                .collect(),
        };
        dirs.sort();
        dirs.retain(|dir| {
            std::fs::read_to_string(dir.join(format!("lib-{crate_name}")))
                .is_ok_and(|text| text.trim() == expected)
        });
        dirs
    }

    fn artifact_path(
        profile: &Path,
        layout: Layout,
        crate_name: &str,
        fingerprint_dir: &Path,
    ) -> PathBuf {
        let name = |path: &Path| path.file_name().unwrap().to_str().unwrap().to_string();
        let (out_dir, suffix) = match layout {
            Layout::BuildUnit => {
                let unit = fingerprint_dir.parent().unwrap();
                (unit.join("out"), name(unit))
            }
            Layout::Legacy => {
                let dir_name = name(fingerprint_dir);
                let suffix = dir_name.rsplit_once('-').expect("fingerprint unit hash").1;
                (profile.join("deps"), suffix.to_string())
            }
        };
        out_dir.join(format!("lib{crate_name}-{suffix}.rlib"))
    }

    /// Returns the candidate's artifact, or why that candidate cannot be the linked build.
    fn check_candidate(
        profile: &Path,
        test: &TestUnit,
        crate_name: &str,
        matched_deps: &[&str],
        dir: &Path,
    ) -> Result<PathBuf, String> {
        let rlib = artifact_path(profile, test.layout, crate_name, dir);
        if !rlib.is_file() {
            return Err(format!("missing artifact {}", rlib.display()));
        }
        let json = dir.join(format!("lib-{crate_name}.json"));
        let fingerprint: serde_json::Value = std::fs::read_to_string(&json)
            .map_err(|err| err.to_string())
            .and_then(|text| serde_json::from_str(&text).map_err(|err| err.to_string()))
            .map_err(|err| format!("unreadable fingerprint {}: {err}", json.display()))?;
        for dep in matched_deps {
            let expected = dependency_hash(&test.fingerprint, dep);
            if !dependency_matches(&fingerprint, dep, expected) {
                return Err(format!("{} links another {dep} build", rlib.display()));
            }
        }
        let rmeta = rlib.with_extension("rmeta");
        Ok(if rmeta.is_file() { rmeta } else { rlib })
    }

    /// Resolves the library the running test was linked against, or every rejected candidate.
    pub(crate) fn resolve_rlib(
        profile: &Path,
        test: &TestUnit,
        crate_name: &str,
        matched_deps: &[&str],
    ) -> Result<PathBuf, Vec<String>> {
        let hash = dependency_hash(&test.fingerprint, crate_name);
        let mut rejected = Vec::new();
        for dir in fingerprint_candidates(profile, test.layout, crate_name, hash) {
            match check_candidate(profile, test, crate_name, matched_deps, &dir) {
                Ok(artifact) => return Ok(artifact),
                Err(reason) => rejected.push(reason),
            }
        }
        Err(rejected)
    }

    pub(crate) fn fixture_rlib_for_test(
        profile: &Path,
        test: &TestUnit,
        crate_name: &str,
        matched_deps: &[&str],
    ) -> PathBuf {
        resolve_rlib(profile, test, crate_name, matched_deps).unwrap_or_else(|rejected| {
            panic!(
                "no current {crate_name} build in the {:?} layout of {}; rejected candidates: {rejected:?}",
                test.layout,
                profile.display()
            )
        })
    }

    fn fingerprint_json(deps: &[(&str, u64)]) -> String {
        let deps_json: Vec<String> = deps
            .iter()
            .map(|(name, hash)| format!("[0,\"{name}\",false,{hash}]"))
            .collect();
        format!("{{\"deps\":[{}]}}", deps_json.join(","))
    }

    fn write_fingerprint_files(
        dir: &Path,
        crate_name: &str,
        metadata_hash: u64,
        deps: &[(&str, u64)],
    ) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join(format!("lib-{crate_name}")),
            format!("{:016x}", metadata_hash.swap_bytes()),
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("lib-{crate_name}.json")),
            fingerprint_json(deps),
        )
        .unwrap();
    }

    pub(crate) fn write_fingerprint(
        profile: &Path,
        crate_name: &str,
        unit_suffix: &str,
        metadata_hash: u64,
        deps: &[(&str, u64)],
    ) -> PathBuf {
        let dir = profile
            .join(".fingerprint")
            .join(format!("{}-{unit_suffix}", crate_name.replace('_', "-")));
        write_fingerprint_files(&dir, crate_name, metadata_hash, deps);
        dir
    }

    pub(crate) fn write_build_fingerprint(
        profile: &Path,
        crate_name: &str,
        unit_suffix: &str,
        metadata_hash: u64,
        deps: &[(&str, u64)],
    ) -> PathBuf {
        let dir = profile
            .join("build")
            .join(crate_name.replace('_', "-"))
            .join(unit_suffix)
            .join("fingerprint");
        write_fingerprint_files(&dir, crate_name, metadata_hash, deps);
        dir
    }

    pub(crate) fn write_synthetic_rlib(
        profile: &Path,
        crate_name: &str,
        unit_suffix: &str,
    ) -> PathBuf {
        let deps = profile.join("deps");
        std::fs::create_dir_all(&deps).unwrap();
        let path = deps.join(format!("lib{crate_name}-{unit_suffix}.rlib"));
        std::fs::write(&path, b"synthetic").unwrap();
        path
    }

    pub(crate) fn write_build_rlib(profile: &Path, crate_name: &str, unit_suffix: &str) -> PathBuf {
        let out = profile
            .join("build")
            .join(crate_name.replace('_', "-"))
            .join(unit_suffix)
            .join("out");
        std::fs::create_dir_all(&out).unwrap();
        let path = out.join(format!("lib{crate_name}-{unit_suffix}.rlib"));
        std::fs::write(&path, b"synthetic").unwrap();
        path
    }
}

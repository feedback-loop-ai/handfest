//! Command sequence of the local migration walkthrough: `review`, then `issue`.
//!
//! `review` shows what a proposed replacement chain would mean. `issue` compares everything with
//! the issuer's own record, signs the retained drafts and publishes the complete chain or nothing.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use handfest_anchors::{verify_chain, AnchorError, SignedMandate};
use handfest_core::ast::{parse_rfc3339_utc, KeyId, MandateId};
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::exact_json::{
    parse_exact_json, reject_unknown_keys, ExactJson, JsonError, UnknownKeyError,
};
use handfest_core::gate::{verify_legacy_chain_structure, ChainStructureError, VerifiedMandate};
use handfest_core::profile::{
    preflight_profiled_drafts, resolve_profiled_chain, ProfileChainError, ProfileRegistry,
    ProfileRegistryError,
};
use handfest_core::AssuranceLevel;

#[path = "walkthrough/capture.rs"]
pub(crate) mod capture;
#[path = "walkthrough/release.rs"]
pub(crate) mod release;
#[path = "walkthrough/review.rs"]
pub(crate) mod review;

use capture::{PrivateDir, Reply};
use release::{Destination, Stage};
use review::{
    check_mapping, compare_mappings, compare_operands, compare_replacement, compare_source,
    render_review, Approved, Draft, MappingFault, OperandFault, Operands, Plan, PlannedHop,
    PolicyCause, ReviewText, ReviewedHop,
};

#[derive(Debug, Parser)]
#[command(name = "domain_profile_migration")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Shows the proposed replacement of a chain without touching any signer.
    Review {
        /// Installed `handfest` executable.
        #[arg(long)]
        handfest: PathBuf,
        /// Working record with sources, drafts, operands and the proposed mapping.
        #[arg(long)]
        plan: PathBuf,
    },
    /// Signs and publishes a chain that matches the issuer's own record.
    Issue {
        /// Installed `handfest` executable.
        #[arg(long)]
        handfest: PathBuf,
        /// Working record with sources, drafts, operands and the proposed mapping.
        #[arg(long)]
        plan: PathBuf,
        /// Independently approved record.
        #[arg(long)]
        reviewed: PathBuf,
        /// New directory for the released chain, under an owner-only parent.
        #[arg(long)]
        out: PathBuf,
    },
}

/// Everything one invocation shows, and its exit status.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) status: u8,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Runs one invocation with its private working directory under `temp`.
pub(crate) fn run(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
    temp: &Path,
) -> Outcome {
    let result = match Cli::try_parse_from(args).map(|cli| cli.command) {
        Ok(Commands::Review { handfest, plan }) => review(&handfest, &plan, temp),
        Ok(Commands::Issue {
            handfest,
            plan,
            reviewed,
            out,
        }) => issue([&handfest, &plan, &reviewed, &out], temp),
        Err(err) => {
            let (text, status) = (err.to_string(), u8::from(err.use_stderr()) * 2);
            let (stdout, stderr) = if status == 0 {
                (text, String::new())
            } else {
                (String::new(), text)
            };
            return Outcome {
                status,
                stdout,
                stderr,
            };
        }
    };
    match result {
        Ok(stdout) => Outcome {
            status: 0,
            stdout,
            stderr: String::new(),
        },
        Err(refusal) => Outcome {
            status: 1,
            stdout: String::new(),
            stderr: format!("{refusal}\n"),
        },
    }
}

/// Why a source or a provisional envelope is not authentic.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AuthenticationCause {
    Envelope,
    Anchor(AnchorError),
}

/// Why a successful preflight's response is not the exact expected record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResponseFault {
    Json(JsonError),
    UnknownKey(UnknownKeyError),
    /// Wrong shape, framing, cardinality or identifier syntax, or bytes on stderr.
    Form,
}

/// First reason to stop. The display is the complete public line; causes stay private.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    WorkingRecord,
    ApprovedRecord,
    HopCount,
    InputCapture(usize),
    DefinitionCapture,
    Authentication(usize, AuthenticationCause),
    LegacySource(usize),
    SourceChain(usize),
    Definition(ProfileRegistryError),
    Draft(usize),
    UnsafeText(usize),
    Policy(usize, PolicyCause),
    Mapping(usize, MappingFault),
    SignerCapture(usize),
    KeyIdentification(usize),
    Operand(usize, OperandFault),
    Preflight,
    /// The drafts do not fit the definition, whatever the preflight command answered.
    Vocabulary(ProfileChainError),
    PreflightResponse(ResponseFault),
    DraftId(usize),
    Signing(usize),
    FinalCheck,
    ReleaseSet,
    DestinationOccupied,
    Release,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (text, hop) = match self {
            Self::WorkingRecord => ("invalid working record", None),
            Self::ApprovedRecord => ("invalid approved record", None),
            Self::HopCount => ("hop count mismatch", None),
            Self::InputCapture(hop) => ("input capture failed", Some(hop)),
            Self::DefinitionCapture => ("definition capture failed", None),
            Self::Authentication(hop, _) => ("authentication failed", Some(hop)),
            Self::LegacySource(hop) => ("legacy source required", Some(hop)),
            Self::SourceChain(hop) => ("source chain invalid", Some(hop)),
            Self::Definition(source) => (source.code(), None),
            Self::Draft(hop) => ("invalid draft", Some(hop)),
            Self::UnsafeText(hop) => ("unsafe review text", Some(hop)),
            Self::Policy(hop, _) => ("policy mismatch", Some(hop)),
            Self::Mapping(hop, fault) => (mapping_text(*fault), Some(hop)),
            Self::SignerCapture(hop) => ("signer capture failed", Some(hop)),
            Self::KeyIdentification(hop) => ("key identification failed", Some(hop)),
            Self::Operand(hop, fault) => (operand_text(*fault), Some(hop)),
            Self::Preflight | Self::Vocabulary(_) => ("preflight failed", None),
            Self::PreflightResponse(_) => ("invalid preflight response", None),
            Self::DraftId(hop) => ("draft ID mismatch", Some(hop)),
            Self::Signing(hop) => ("signing failed", Some(hop)),
            Self::FinalCheck => ("final profile check failed", None),
            Self::ReleaseSet => ("release set mismatch", None),
            Self::DestinationOccupied => ("destination occupied", None),
            Self::Release => ("release failed", None),
        };
        f.write_str(text)?;
        hop.map_or(Ok(()), |hop| write!(f, " at hop {hop}"))
    }
}

const fn mapping_text(fault: MappingFault) -> &'static str {
    match fault {
        MappingFault::Missing => "missing clause mapping",
        MappingFault::Duplicate => "duplicate clause mapping",
        MappingFault::Extra => "extra clause mapping",
        MappingFault::UnmappedReplacement => "unmapped replacement",
        MappingFault::Mismatch => "clause mapping mismatch",
    }
}

const fn operand_text(fault: OperandFault) -> &'static str {
    match fault {
        OperandFault::Signer => "signer mismatch",
        OperandFault::ActorKind => "actor kind mismatch",
        OperandFault::Assurance => "assurance mismatch",
        OperandFault::MissingAnchor => "missing anchor",
        OperandFault::Anchor => "anchor mismatch",
        OperandFault::Start => "start mismatch",
        OperandFault::End => "end mismatch",
    }
}

fn release_failed<E>(_: E) -> Refusal {
    Refusal::Release
}

/// One authenticated envelope with the exact words its signature covers.
#[derive(Debug, Clone)]
pub(crate) struct Authentic {
    pub(crate) words: String,
    pub(crate) grant: VerifiedMandate,
}

/// Authenticates envelopes in hop order, stopping at the first that fails.
pub(crate) fn authenticate(envelopes: &[Vec<u8>]) -> Result<Vec<Authentic>, Refusal> {
    let mut signed: Vec<SignedMandate> = Vec::with_capacity(envelopes.len());
    let mut verified = Vec::new();
    for (hop, bytes) in envelopes.iter().enumerate() {
        let envelope = serde_json::from_slice(bytes)
            .map_err(|_| Refusal::Authentication(hop, AuthenticationCause::Envelope))?;
        signed.push(envelope);
        // Verifying the prefix each time keeps the hop inside the typed cause.
        verified = verify_chain(&signed)
            .map_err(|err| Refusal::Authentication(hop, AuthenticationCause::Anchor(err)))?;
    }
    let words = signed.into_iter().map(|envelope| envelope.canonical_words);
    Ok(words
        .zip(verified)
        .map(|(words, grant)| Authentic { words, grant })
        .collect())
}

fn grants(chain: &[Authentic]) -> Vec<VerifiedMandate> {
    chain.iter().map(|one| one.grant.clone()).collect()
}

/// Requires an unprofiled source at every hop, and only then a valid chain of them.
fn check_sources(sources: &[Authentic]) -> Result<(), Refusal> {
    let profiled = |one: &Authentic| one.grant.ast.profile().is_some();
    if let Some(hop) = sources.iter().position(profiled) {
        return Err(Refusal::LegacySource(hop));
    }
    let failed = verify_legacy_chain_structure(&grants(sources)).err();
    failed.map_or(Ok(()), |error| {
        Err(Refusal::SourceChain(source_hop(&error)))
    })
}

/// Hop of the grant that breaks the source chain: the child of a failing link.
pub(crate) const fn source_hop(error: &ChainStructureError) -> usize {
    match error {
        ChainStructureError::EmptyChain | ChainStructureError::RootHasParent => 0,
        ChainStructureError::InvalidMandateAst { hop, .. }
        | ChainStructureError::ProfileContextRequired { hop } => *hop,
        ChainStructureError::MaxHopsExceeded { hop, .. }
        | ChainStructureError::AttenuationFailed { hop, .. } => *hop + 1,
    }
}

/// Retained working inputs of the whole chain after every check that needs no approval.
struct Inputs {
    sources: Vec<Authentic>,
    drafts: Vec<Draft>,
    draft_files: Vec<usize>,
    definition_file: usize,
    registry: ProfileRegistry,
}

fn decode_record<T: serde::de::DeserializeOwned>(
    work: &mut PrivateDir,
    path: &Path,
    name: &str,
) -> Option<T> {
    let (_, bytes) = work.capture(path, name).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Captures every source and draft and then the definition, before any of them is interpreted.
fn load_inputs(work: &mut PrivateDir, plan: &Plan) -> Result<Inputs, Refusal> {
    let mut envelopes = Vec::new();
    let mut texts = Vec::new();
    let mut draft_files = Vec::new();
    for (hop, planned) in plan.hops.iter().enumerate() {
        let failed = |_| Refusal::InputCapture(hop);
        let source = work.capture(&planned.source, &format!("source-{hop}.json"));
        envelopes.push(source.map_err(failed)?.1);
        let draft = work.capture(&planned.draft, &format!("draft-{hop}.handfest"));
        let (file, bytes) = draft.map_err(failed)?;
        draft_files.push(file);
        texts.push(bytes);
    }
    let (definition_file, definition) = work
        .capture(&plan.profile.path, "definition.json")
        .map_err(|_| Refusal::DefinitionCapture)?;

    let sources = authenticate(&envelopes)?;
    check_sources(&sources)?;
    let entries = [(plan.profile.reference.clone(), definition.as_slice())];
    let registry = ProfileRegistry::build(&entries).map_err(Refusal::Definition)?;
    let drafts = texts.into_iter().enumerate();
    let drafts = drafts.map(|(hop, bytes)| parse_draft(bytes).ok_or(Refusal::Draft(hop)));
    Ok(Inputs {
        sources,
        drafts: drafts.collect::<Result<_, _>>()?,
        draft_files,
        definition_file,
        registry,
    })
}

fn parse_draft(bytes: Vec<u8>) -> Option<Draft> {
    let words = String::from_utf8(bytes).ok()?;
    let ast = parse_mandate(&words).ok()?;
    (render_canonical(&ast) == words).then_some(Draft { words, ast })
}

/// Applies the review text rule to every hop before anything is compared or shown.
fn check_texts(plan: &Plan, approved: Option<&Approved>, inputs: &Inputs) -> Result<(), Refusal> {
    for (hop, planned) in plan.hops.iter().enumerate() {
        let (source, draft) = (&inputs.sources[hop], &inputs.drafts[hop]);
        let mut text = ReviewText {
            words: [&source.words, &draft.words],
            labels: vec![&source.grant.proof.anchor_id],
        };
        text.labels.extend(planned.anchor_id.as_deref());
        let meanings = planned.proposed_mapping.iter();
        text.labels.extend(meanings.map(|one| one.meaning.as_str()));
        if let Some(approved) = approved.map(|record| &record.hops[hop]) {
            text.labels.push(&approved.anchor_id);
            let meanings = approved.approved_mapping.iter();
            text.labels.extend(meanings.map(|one| one.meaning.as_str()));
        }
        if !text.is_safe() {
            return Err(Refusal::UnsafeText(hop));
        }
    }
    Ok(())
}

fn check_mappings<'a>(
    inputs: &Inputs,
    mappings: impl Iterator<Item = &'a Vec<review::Mapping>>,
) -> Result<(), Refusal> {
    for (hop, mapping) in mappings.enumerate() {
        let source = &inputs.sources[hop];
        let pair = (source.words.as_str(), &source.grant.ast);
        check_mapping(pair, &inputs.drafts[hop], mapping)
            .map_err(|fault| Refusal::Mapping(hop, fault))?;
    }
    Ok(())
}

/// The literal proof operands every later signing call of this hop is given.
fn proof_arguments(planned: &PlannedHop) -> Vec<OsString> {
    let mut args = vec![
        "--valid-from",
        &planned.valid_from.text,
        "--valid-until",
        &planned.valid_until.text,
    ];
    if let Some(anchor) = &planned.anchor_id {
        args.extend(["--anchor-id", anchor]);
    }
    args.into_iter().map(OsString::from).collect()
}

/// Reads the proof operands back out of a retained argument list.
fn planned_operands(args: &[OsString], draft: &Draft, signer: KeyId) -> Operands {
    let value = |flag: &str| {
        let mut pairs = args.chunks(2);
        let pair = pairs.find(|pair| pair[0] == flag)?;
        pair[1].to_str().map(str::to_string)
    };
    let seconds = |flag| {
        let time = value(flag).and_then(|text| parse_rfc3339_utc(&text).ok());
        time.unwrap_or(i64::MIN)
    };
    Operands {
        signer,
        actor_kind: draft.ast.from().kind(),
        assurance: AssuranceLevel::LocalKey,
        anchor_id: value("--anchor-id"),
        valid_from: seconds("--valid-from"),
        valid_until: seconds("--valid-until"),
    }
}

fn profile_operand(plan: &Plan, work: &PrivateDir, inputs: &Inputs) -> OsString {
    let reference = &plan.profile.reference;
    let mut operand = OsString::from(format!("{}@{}=", reference.id(), reference.digest()));
    operand.push(work.file(inputs.definition_file).path());
    operand
}

/// Checks the retained drafts with the product's own signer-free preflight and then here.
///
/// The operator chooses the executable, so its answer alone accepts no draft.
fn preflight(
    work: &mut PrivateDir,
    handfest: &Path,
    plan: &Plan,
    inputs: &Inputs,
) -> Result<(), Refusal> {
    let operand = profile_operand(plan, work, inputs);
    let mut args = vec!["profile-preflight".into(), "--profile".into(), operand];
    args.push("--".into());
    for file in &inputs.draft_files {
        args.push(work.file(*file).path().into());
    }
    let reply = work.run(handfest, &args).map_err(release_failed)?;
    let Some(reply) = reply.filter(|reply| reply.success) else {
        return Err(Refusal::Preflight);
    };
    let found = preflight_ids(&reply).map_err(Refusal::PreflightResponse)?;
    let expected: Vec<_> = inputs
        .drafts
        .iter()
        .map(|one| one.ast.mandate_id())
        .collect();
    if found.len() != expected.len() {
        return Err(Refusal::PreflightResponse(ResponseFault::Form));
    }
    let differs = found.iter().zip(&expected).position(|(a, b)| a != b);
    if let Some(hop) = differs {
        return Err(Refusal::DraftId(hop));
    }
    let drafts: Vec<_> = inputs.drafts.iter().map(|one| one.ast.clone()).collect();
    let checked = preflight_profiled_drafts(&drafts, &inputs.registry);
    checked.map(drop).map_err(Refusal::Vocabulary)
}

/// Decodes the single closed member first and then requires its compact bytes and one final LF.
pub(crate) fn preflight_ids(reply: &Reply) -> Result<Vec<MandateId>, ResponseFault> {
    let text = std::str::from_utf8(&reply.stdout).map_err(|_| ResponseFault::Form)?;
    let value = parse_exact_json(text).map_err(ResponseFault::Json)?;
    let object = value.as_object().ok_or(ResponseFault::Form)?;
    reject_unknown_keys(object, &["draft_ids"], "preflight").map_err(ResponseFault::UnknownKey)?;
    let Some(ExactJson::Array(items)) = object.get("draft_ids") else {
        return Err(ResponseFault::Form);
    };
    let ids = items
        .iter()
        .map(|item| MandateId::parse(item.as_str()?).ok());
    let ids: Vec<_> = ids.collect::<Option<_>>().ok_or(ResponseFault::Form)?;
    let compact = format!("{}\n", value.to_json_string());
    if text != compact || !reply.stderr.is_empty() {
        return Err(ResponseFault::Form);
    }
    Ok(ids)
}

fn review(handfest: &Path, plan: &Path, temp: &Path) -> Result<String, Refusal> {
    let mut work = PrivateDir::create(temp).map_err(release_failed)?;
    let shown = prepare_review(&mut work, handfest, plan);
    let removed = work.remove().map_err(release_failed);
    let shown = shown?;
    removed.map(|()| shown)
}

fn prepare_review(work: &mut PrivateDir, handfest: &Path, plan: &Path) -> Result<String, Refusal> {
    let plan: Plan = decode_record(work, plan, "plan.json").ok_or(Refusal::WorkingRecord)?;
    if plan.hops.is_empty() {
        return Err(Refusal::HopCount);
    }
    let inputs = load_inputs(work, &plan)?;
    check_texts(&plan, None, &inputs)?;
    check_mappings(&inputs, plan.hops.iter().map(|hop| &hop.proposed_mapping))?;
    for (hop, planned) in plan.hops.iter().enumerate() {
        // No signer is opened here, so its assurance waits for issue.
        let source = Operands::authenticated(&inputs.sources[hop].grant);
        let draft = &inputs.drafts[hop];
        let signer = draft.ast.from().key().clone();
        let mut actual = planned_operands(&proof_arguments(planned), draft, signer);
        actual.assurance = source.assurance;
        compare_operands(&actual, &[&source]).map_err(|fault| Refusal::Operand(hop, fault))?;
    }
    preflight(work, handfest, &plan, &inputs)?;

    let hops = plan
        .hops
        .iter()
        .enumerate()
        .map(|(hop, planned)| ReviewedHop {
            source: &inputs.sources[hop].grant,
            source_words: &inputs.sources[hop].words,
            draft: &inputs.drafts[hop],
            mapping: &planned.proposed_mapping,
        });
    let hops = hops.collect::<Vec<_>>();
    let reference = &plan.profile.reference;
    let definition = inputs.registry.resolve(reference).map_err(release_failed)?;
    render_review(reference, definition, &hops).map_err(Refusal::Vocabulary)
}

pub(crate) fn issue(paths: [&Path; 4], temp: &Path) -> Result<String, Refusal> {
    let mut work = PrivateDir::create(temp).map_err(release_failed)?;
    let mut stage = None;
    let prepared = prepare_issue(&mut work, &mut stage, paths);
    // Every capture and diagnostic is closed, removed and confirmed absent before publication.
    let removed = work.remove().map_err(release_failed);
    let released = prepared.and_then(|(destination, shown)| {
        removed?;
        let stage = stage.as_mut().ok_or(Refusal::Release)?;
        stage.check_set(&destination)?;
        destination.check_absent()?;
        stage.publish(&destination)?;
        Ok(shown)
    });
    if let (Err(_), Some(stage)) = (&released, stage) {
        stage.discard();
    }
    released
}

/// Does everything up to the point where only the private set remains to be published.
fn prepare_issue(
    work: &mut PrivateDir,
    stage: &mut Option<Stage>,
    [handfest, plan, reviewed, out]: [&Path; 4],
) -> Result<(Destination, String), Refusal> {
    let plan: Plan = decode_record(work, plan, "plan.json").ok_or(Refusal::WorkingRecord)?;
    let approved: Approved =
        decode_record(work, reviewed, "approved.json").ok_or(Refusal::ApprovedRecord)?;
    if plan.hops.is_empty() || plan.hops.len() != approved.hops.len() {
        return Err(Refusal::HopCount);
    }
    let destination = Destination::open(out, work)?;
    destination.check_absent()?;

    let inputs = load_inputs(work, &plan)?;
    check_texts(&plan, Some(&approved), &inputs)?;
    compare_policies(&inputs, &approved)?;
    let proposed = || plan.hops.iter().map(|hop| &hop.proposed_mapping);
    let approvals = || approved.hops.iter().map(|hop| &hop.approved_mapping);
    check_mappings(&inputs, proposed())?;
    check_mappings(&inputs, approvals())?;
    for (hop, (proposed, approved)) in proposed().zip(approvals()).enumerate() {
        compare_mappings(proposed, approved).map_err(|fault| Refusal::Mapping(hop, fault))?;
    }

    let signers = select_signers(work, handfest, &plan, &approved, &inputs)?;
    preflight(work, handfest, &plan, &inputs)?;
    for (hop, signer) in signers.iter().enumerate() {
        let retained = work.file(signer.file);
        retained.check().map_err(|_| Refusal::SignerCapture(hop))?;
    }
    let stage = stage.insert(Stage::create(&destination)?);
    let operand = profile_operand(&plan, work, &inputs);
    for (hop, signer) in signers.iter().enumerate() {
        let output = stage.create_output(hop)?;
        let draft = work.file(inputs.draft_files[hop]).path();
        let key = work.file(signer.file).path();
        let mut args: Vec<OsString> = vec!["sign".into(), "--mandate".into(), draft.into()];
        args.extend(["--key".into(), key.into()]);
        args.extend(signer.proof.iter().cloned());
        args.extend(["--profile".into(), operand.clone()]);
        args.extend(["--out".into(), output.into()]);
        let reply = work.run(handfest, &args).map_err(release_failed)?;
        if !reply.is_some_and(|reply| reply.success) {
            return Err(Refusal::Signing(hop));
        }
    }

    let issued = authenticate(stage.admit()?)?;
    compare_outputs(&issued, &approved, &inputs.sources)?;
    check_final_chain(work, &plan, &inputs, &issued)?;
    let shown = issued.iter().enumerate();
    let shown = shown.map(|(hop, one)| format!("hop-{hop}.json {}\n", one.grant.ast.mandate_id()));
    Ok((destination, shown.collect()))
}

/// Resolves the issued chain with the definition read again through its retained handle.
fn check_final_chain(
    work: &mut PrivateDir,
    plan: &Plan,
    inputs: &Inputs,
    issued: &[Authentic],
) -> Result<(), Refusal> {
    let definition = work.file_mut(inputs.definition_file).read();
    let definition = definition.map_err(|_| Refusal::FinalCheck)?;
    let entries = [(plan.profile.reference.clone(), definition.as_slice())];
    let registry = ProfileRegistry::build(&entries).map_err(|_| Refusal::FinalCheck)?;
    let grants = grants(issued);
    let resolved = resolve_profiled_chain(&grants, &registry);
    resolved.map(drop).map_err(|_| Refusal::FinalCheck)
}

fn compare_policies(inputs: &Inputs, approved: &Approved) -> Result<(), Refusal> {
    for (hop, expected) in approved.hops.iter().enumerate() {
        let (source, draft) = (&inputs.sources[hop], &inputs.drafts[hop]);
        compare_source(&source.words, &source.grant.ast, expected)
            .and_then(|()| {
                compare_replacement(&draft.words, &draft.ast, &approved.profile, expected)
            })
            .map_err(|cause| Refusal::Policy(hop, cause))?;
    }
    Ok(())
}

/// One captured signer with the arguments its signing call is given.
struct Signer {
    file: usize,
    proof: Vec<OsString>,
}

/// Captures every signer, identifies each from its retained copy and then compares every other
/// proof operand of every hop.
fn select_signers(
    work: &mut PrivateDir,
    handfest: &Path,
    plan: &Plan,
    approved: &Approved,
    inputs: &Inputs,
) -> Result<Vec<Signer>, Refusal> {
    let mut signers = Vec::with_capacity(plan.hops.len());
    for (hop, planned) in plan.hops.iter().enumerate() {
        let file = work
            .capture_signer(&planned.key, &format!("signer-{hop}.json"))
            .map_err(|_| Refusal::SignerCapture(hop))?;
        let proof = proof_arguments(planned);
        signers.push(Signer { file, proof });
    }
    let mut identities = Vec::with_capacity(signers.len());
    for (hop, signer) in signers.iter().enumerate() {
        let found = identify(work, handfest, signer.file)?;
        let found = found.ok_or(Refusal::KeyIdentification(hop))?;
        let source = &inputs.sources[hop].grant.proof.signer_key;
        let draft = inputs.drafts[hop].ast.from().key();
        if [source, draft, &approved.hops[hop].signer] != [&found; 3] {
            return Err(Refusal::Operand(hop, OperandFault::Signer));
        }
        identities.push(found);
    }
    for (hop, (signer, identity)) in signers.iter().zip(identities).enumerate() {
        let actual = planned_operands(&signer.proof, &inputs.drafts[hop], identity);
        compare_hop(hop, &actual, approved, &inputs.sources)?;
    }
    Ok(signers)
}

fn compare_hop(
    hop: usize,
    actual: &Operands,
    approved: &Approved,
    sources: &[Authentic],
) -> Result<(), Refusal> {
    let source = Operands::authenticated(&sources[hop].grant);
    let approved = Operands::approved(&approved.hops[hop]);
    compare_operands(actual, &[&source, &approved]).map_err(|fault| Refusal::Operand(hop, fault))
}

/// Asks the product for the public identity of one retained signer file.
fn identify(work: &mut PrivateDir, handfest: &Path, file: usize) -> Result<Option<KeyId>, Refusal> {
    let key = work.file(file).path().into();
    let args: [OsString; 3] = ["keyid".into(), "--key".into(), key];
    let reply = work.run(handfest, &args).map_err(release_failed)?;
    let reply = reply.filter(|one| one.success);
    Ok(reply.and_then(|one| software_key(&one.stdout)))
}

/// Accepts exactly `ed25519:` with 64 lowercase hexadecimal digits and one LF.
pub(crate) fn software_key(stdout: &[u8]) -> Option<KeyId> {
    let line = std::str::from_utf8(stdout).ok()?.strip_suffix('\n')?;
    let digits = line.strip_prefix("ed25519:")?;
    let lowercase = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if digits.len() != 64 || !digits.bytes().all(lowercase) {
        return None;
    }
    KeyId::parse(line).ok()
}

/// Compares every authenticated output with its approval, hop by hop.
pub(crate) fn compare_outputs(
    issued: &[Authentic],
    approved: &Approved,
    sources: &[Authentic],
) -> Result<(), Refusal> {
    for (hop, output) in issued.iter().enumerate() {
        let ast = &output.grant.ast;
        compare_replacement(&output.words, ast, &approved.profile, &approved.hops[hop])
            .map_err(|cause| Refusal::Policy(hop, cause))?;
        let actual = Operands::authenticated(&output.grant);
        compare_hop(hop, &actual, approved, sources)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDS: [&str; 2] = [
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    ];

    fn decode(stdout: String) -> Result<Vec<MandateId>, ResponseFault> {
        preflight_ids(&Reply {
            success: true,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
        })
    }

    #[test]
    fn unknown_and_repeated_members_keep_their_typed_errors() {
        let [first, second] = IDS;
        let member = format!("\"draft_ids\":[\"{first}\",\"{second}\"]");
        let ids = decode(format!("{{{member}}}\n")).unwrap();
        let ids = <[MandateId; 2]>::try_from(ids).unwrap();
        assert_eq!(ids.map(|id| id.to_string()), IDS);
        assert!(matches!(
            decode(format!("{{{member},\"extra\":0}}\n")),
            Err(ResponseFault::UnknownKey(error)) if error.key == "extra"
        ));
        assert_eq!(
            decode(format!("{{{member},{member}}}\n")),
            Err(ResponseFault::Json(JsonError::DuplicateKey(
                "draft_ids".into()
            )))
        );
    }
}

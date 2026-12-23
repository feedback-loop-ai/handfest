//! `handfest check --candidate`: one request ruled on over several chains, of which one is charged.

use std::path::{Display, PathBuf};
use std::process::ExitCode;

use clap::error::Error as ClapError;
use clap::{value_parser, Arg, ArgAction, ArgMatches, Args, Command, FromArgMatches};
use handfest_anchors::{verify_chain, AnchorError, AnchorRevocationAuthenticator};
use handfest_core::ast::MandateId;
use handfest_core::gate::RevocationSnapshot;
use handfest_core::select::{
    check_candidate_limits, CandidateSet, RefusedCandidate, Selection, SelectionError,
};
use handfest_core::Verdict;
use handfest_ledger::SqliteLedger;
use handfest_pep::{authorize_candidates, FixedClock, SelectError, SelectionLedger, TrustMode};
use serde_json::{json, Value};

use super::{
    check_failure_message, decision_json, finish, open_check_ledger, print_decision,
    resolve_check_inputs, CheckArgs, CheckInputs, CheckStop,
};
use crate::load_signed_mandates;
use crate::revoke::{load_and_verify_revocations, EnvelopeError};
#[cfg(feature = "witness-ots")]
use crate::witness::anchor_with_ots;
#[cfg(not(feature = "witness-ots"))]
use crate::witness::validate_witness_mode;
use crate::witness::{WitnessMode, WitnessedWriteError};

/// The files of each `--candidate`, one chain for each occurrence.
///
/// The derived parser would join the occurrences into one list.
#[derive(Debug)]
pub(crate) struct CandidateFiles(Vec<Vec<PathBuf>>);

impl CandidateFiles {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The first file of the candidate at the zero-based position `candidate`.
    fn first_file(&self, candidate: usize) -> Display<'_> {
        self.0[candidate][0].display()
    }
}

impl FromArgMatches for CandidateFiles {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, ClapError> {
        let chains = matches.get_occurrences::<PathBuf>("candidate");
        let chains = chains.into_iter().flatten();
        Ok(Self(chains.map(|files| files.cloned().collect()).collect()))
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), ClapError> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl Args for CandidateFiles {
    fn augment_args(command: Command) -> Command {
        command.arg(
            Arg::new("candidate")
                .long("candidate")
                .value_name("FILE")
                .num_args(1..)
                .action(ArgAction::Append)
                .value_parser(value_parser!(PathBuf))
                .help("Signed mandate JSON files of one candidate chain (root first). Repeat it for each chain; the first eligible one by its mandate IDs is charged. Mutually exclusive with --chain"),
        )
    }

    fn augment_args_for_update(command: Command) -> Command {
        Self::augment_args(command)
    }
}

/// Refusal of the candidates before the ledger is opened.
#[derive(Debug)]
enum CandidateFault {
    Set(SelectionError),
    Envelope {
        candidate: usize,
        source: EnvelopeError,
    },
    Signature {
        candidate: usize,
        source: AnchorError,
    },
}

impl CandidateFault {
    /// The line for standard error. A fault of one candidate names its position and first file.
    fn message(&self, files: &CandidateFiles) -> String {
        match self {
            Self::Set(source) => match source {
                SelectionError::UnsoundCandidate { candidate, .. } => {
                    format!("{source} (first file '{}')", files.first_file(*candidate))
                }
                SelectionError::DuplicateCandidate { first, second } => format!(
                    "{source} (first files '{}' and '{}')",
                    files.first_file(*first),
                    files.first_file(*second)
                ),
                SelectionError::NoCandidate
                | SelectionError::TooManyCandidates { .. }
                | SelectionError::TooManyMandates { .. }
                | SelectionError::TimeOutOfRange { .. } => source.to_string(),
            },
            Self::Envelope { candidate, source } => format!(
                "candidate {candidate}: {source} (first file '{}')",
                files.first_file(*candidate)
            ),
            Self::Signature { candidate, source } => format!(
                "candidate {candidate}: signature verification failed: {source} (first file '{}')",
                files.first_file(*candidate)
            ),
        }
    }
}

pub(super) fn cmd_check_candidates(
    args: &CheckArgs,
    files: &CandidateFiles,
) -> Result<ExitCode, String> {
    finish(check_candidates(args, files))
}

fn check_candidates(args: &CheckArgs, files: &CandidateFiles) -> Result<ExitCode, CheckStop> {
    let inputs = resolve_check_inputs(args, None)?;
    let set = load_candidates(files, &inputs).map_err(|fault| fault.message(files))?;
    let extra_revocations = load_and_verify_revocations(&args.revocations)?;
    let ledger = open_check_ledger(args)?;
    let selection = select_with_witness(ledger, args, &set, &inputs, &extra_revocations)
        .map_err(|err| err.into_message(|err| check_failure_message(&args.ledger, err)))?;
    let ruling = selection.ruling();
    let mut output = decision_json(&ruling.verdict, &ruling.receipt);
    match (&ruling.verdict, &selection) {
        (Verdict::Permit, _) => output["chain_ids"] = ids_json(ruling.receipt.chain_ids()),
        (Verdict::Deny { .. }, Selection::NoMatch { refused, .. }) => {
            output["candidates"] = refused.iter().map(refused_json).collect();
        }
        // As `--chain` prints it.
        (Verdict::Deny { .. }, Selection::Ruled(_) | Selection::ActorMismatch(_)) => {}
    }
    Ok(print_decision(&ruling.verdict, &output))
}

/// Counts the files before it reads one, then verifies each chain.
fn load_candidates(
    files: &CandidateFiles,
    inputs: &CheckInputs,
) -> Result<CandidateSet, CandidateFault> {
    let lengths: Vec<usize> = files.0.iter().map(Vec::len).collect();
    check_candidate_limits(&lengths).map_err(CandidateFault::Set)?;
    let chains = files.0.iter().enumerate().map(|(candidate, files)| {
        let signed = load_signed_mandates(files)
            .map_err(|source| CandidateFault::Envelope { candidate, source })?;
        verify_chain(&signed).map_err(|source| CandidateFault::Signature { candidate, source })
    });
    let chains = chains.collect::<Result<Vec<_>, _>>()?;
    CandidateSet::new(inputs.request.actor_key.clone(), chains).map_err(CandidateFault::Set)
}

fn select_with_witness(
    mut ledger: SqliteLedger<AnchorRevocationAuthenticator>,
    args: &CheckArgs,
    set: &CandidateSet,
    inputs: &CheckInputs,
    extra_revocations: &RevocationSnapshot,
) -> Result<Selection, WitnessedWriteError> {
    let selected = match args.witness {
        WitnessMode::None => select_on(&mut ledger, set, inputs, extra_revocations),
        WitnessMode::Ots => {
            #[cfg(feature = "witness-ots")]
            {
                let mut anchored = anchor_with_ots(ledger, &args.ledger)?;
                select_on(&mut anchored, set, inputs, extra_revocations)
            }
            #[cfg(not(feature = "witness-ots"))]
            {
                validate_witness_mode(args.witness).map_err(WitnessedWriteError::Setup)?;
                unreachable!("validate_witness_mode(Ots) always fails without witness-ots feature")
            }
        }
    };
    selected.map_err(|err| match err {
        SelectError::Refused(refused) => WitnessedWriteError::Setup(refused.to_string()),
        SelectError::Ledger(err) => WitnessedWriteError::Ledger(err),
    })
}

fn select_on<L: SelectionLedger>(
    ledger: &mut L,
    set: &CandidateSet,
    inputs: &CheckInputs,
    extra_revocations: &RevocationSnapshot,
) -> Result<Selection, SelectError> {
    let trust = match &inputs.trust.mode {
        TrustMode::Unpinned => None,
        TrustMode::Pinned(binding) => Some(binding),
    };
    authorize_candidates(
        ledger,
        set,
        &inputs.request,
        &inputs.facts,
        extra_revocations,
        trust,
        &FixedClock::new(inputs.now),
    )
}

fn ids_json(ids: &[MandateId]) -> Value {
    ids.iter().map(ToString::to_string).collect()
}

fn refused_json(refused: &RefusedCandidate) -> Value {
    let mut entry = json!({
        "chain_ids": ids_json(&refused.chain_ids),
        "code": refused.code.name(),
    });
    if let Some(denial) = &refused.denial {
        entry["denial"] = json!(denial.to_string());
    }
    entry
}

#[cfg(test)]
mod tests {
    use handfest_anchors::Ed25519Keypair;
    use handfest_core::gate::{ActionRequest, VerifiedFacts};
    use handfest_pep::{resolve_trust_inputs, TrustFlags};

    use super::super::CheckSource;
    use super::*;

    /// The commands build their arguments once; an update must replace every chain all the same.
    #[test]
    fn hf205_updated_candidates_replace_the_earlier_ones() {
        let parse = |args: &[&str]| {
            let command = CandidateFiles::augment_args_for_update(Command::new("check"));
            command.try_get_matches_from(args).unwrap()
        };
        let matches = parse(&["check", "--candidate", "a", "b", "--candidate", "c"]);
        let mut files = CandidateFiles::from_arg_matches(&matches).unwrap();
        let named = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(files.0, [named(&["a", "b"]), named(&["c"])]);
        let matches = parse(&["check", "--candidate", "d"]);
        files.update_from_arg_matches(&matches).unwrap();
        assert_eq!(files.0, [named(&["d"])]);
        files.update_from_arg_matches(&parse(&["check"])).unwrap();
        assert!(files.is_empty());
    }

    /// `--now` cannot be written outside the range, so the refusal of the transaction is read here.
    #[test]
    fn hf205_time_out_of_range_has_its_own_line() {
        let pair = |seed| Ed25519Keypair::from_secret_bytes([seed; 32]);
        let actor_key = pair(2).key_id();
        let chains = ["one", "two"].map(|name| {
            let words = format!(
                "HANDFEST v1\nFROM org \"{name}\" (key: {})\nTO agent \"bot\" (key: {actor_key})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\nLIMIT 1 call\n",
                pair(1).key_id()
            );
            let signed = pair(1).sign_mandate(&words, "local-ed25519", 0, 9);
            verify_chain(&[signed.unwrap()]).unwrap()
        });
        let set = CandidateSet::new(actor_key.clone(), chains.to_vec()).unwrap();
        let inputs = CheckInputs {
            trust: resolve_trust_inputs(&TrustFlags {
                unpinned: true,
                ..TrustFlags::default()
            })
            .unwrap(),
            records: None,
            now: i64::MAX,
            request: ActionRequest {
                actor_key,
                action: "pay.transfer".into(),
                resource_kind: "account".into(),
                resource_id: "ops-main".into(),
            },
            facts: VerifiedFacts::new(),
        };
        let dir = tempfile::TempDir::new().unwrap();
        let args = CheckArgs {
            ledger: dir.path().join("ledger.sqlite"),
            chain: vec![],
            actor_key: String::new(),
            source: CheckSource::Direct {
                action: String::new(),
                resource_kind: String::new(),
                resource_id: String::new(),
                facts: String::new(),
            },
            now: String::new(),
            require_existing_ledger: false,
            revocations: vec![],
            witness: WitnessMode::None,
            trust: TrustFlags::default(),
        };
        let ledger = open_check_ledger(&args).unwrap();
        let extra = RevocationSnapshot::new();
        let refused = select_with_witness(ledger, &args, &set, &inputs, &extra).unwrap_err();
        assert_eq!(
            refused.into_message(|err| panic!("{err}")),
            "decision time 9223372036854775807 outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
        );
    }
}

//! Public result of one attempt after its popup command returned.

use handfest_anchors::AnchorError;

use super::tmux_attempt::{denied, timed_out, Attempt, Disposal, Outer, Proposal, Verdict};
use super::tmux_command::BoundedCommandOutcome;
use super::tmux_lifetime::ServerState;
use super::tmux_retirement::Release;
use super::tmux_stage::Refusal;
use crate::prompt::{ApprovalOutcome, PromptError};

const INVALID_CONFIRMATION: &str = "tmux approval prompt produced invalid confirmation file";

/// Outcome of a stage: the next value, or the end of the attempt.
type Stage<T> = Result<T, Verdict>;

/// Decides the attempt from the returned command. Only the first refusal is recorded.
pub(crate) fn resolve(attempt: &Attempt, outcome: BoundedCommandOutcome) -> Verdict {
    match decide(attempt, outcome) {
        Ok(Proposal::Denied) => denied("operator denied tmux prompt"),
        Ok(Proposal::Approved) => Ok(ApprovalOutcome::Approved),
        Err(verdict) => {
            attempt.revoke(verdict);
            attempt.conclude()
        }
    }
}

fn decide(attempt: &Attempt, outcome: BoundedCommandOutcome) -> Stage<Proposal> {
    collect_command(attempt, outcome)?;
    let proposal = evaluate(attempt)?;
    if proposal == Proposal::Approved {
        await_release(attempt)?;
    }
    let state = publish(attempt, proposal)?;
    // A denial after an unverified restoration keeps its charge, so no disposal can complete.
    if state == ServerState::Finished {
        dispose(attempt, proposal)?;
    }
    if attempt.is_live() {
        Ok(proposal)
    } else {
        Err(timed_out())
    }
}

/// Maps a command that did not succeed. An event recorded during the submission wins.
fn collect_command(attempt: &Attempt, outcome: BoundedCommandOutcome) -> Stage<()> {
    if !attempt.is_live() {
        return Err(timed_out());
    }
    match outcome {
        BoundedCommandOutcome::Completed(Ok(_)) => Ok(()),
        BoundedCommandOutcome::TimedOut => Err(timed_out()),
        BoundedCommandOutcome::Completed(Err(err)) => Err(popup_failure(&err)),
    }
}

/// Result of a popup that was submitted and did not succeed. A silent exit is the end of the popup
/// itself. Everything else is a command error.
pub(crate) fn popup_failure(err: &AnchorError) -> Verdict {
    match err {
        AnchorError::CommandFailed {
            status: Some(status),
            stderr,
            ..
        } if stderr.is_empty() => {
            if *status == 143 {
                timed_out()
            } else {
                denied("tmux approval prompt cancelled or exited without approval")
            }
        }
        err => Err(PromptError::CommandFailed {
            program: "tmux".to_string(),
            detail: err.to_string(),
        }),
    }
}

fn evaluate(attempt: &Attempt) -> Stage<Proposal> {
    match attempt.evaluate() {
        Some(Ok(proposal)) => Ok(proposal),
        Some(Err(reason)) => Err(denied(reason)),
        None => Err(timed_out()),
    }
}

/// What one bounded step of the retained owner showed.
enum Step<T> {
    Done(T),
    Again,
    Refused(Verdict),
}

/// Repeats `step` until it settles. `None` means that the attempt already ended.
fn repeat<T>(attempt: &Attempt, step: impl Fn() -> Option<Step<T>>) -> Stage<T> {
    loop {
        match step() {
            None => return Err(timed_out()),
            Some(Step::Done(value)) => return Ok(value),
            Some(Step::Refused(verdict)) => return Err(verdict),
            Some(Step::Again) => attempt.clock().pause(attempt.limit()),
        }
    }
}

/// Requires the finished record, exclusion and process completion of the registered job.
fn await_release(attempt: &Attempt) -> Stage<()> {
    repeat(attempt, || {
        Some(match attempt.probe_release()? {
            Release::Pending => Step::Again,
            Release::Proven(proof) if proof.is_finished() => Step::Done(()),
            Release::Proven(_)
            | Release::Contradicted(_)
            | Release::Malformed
            | Release::Quarantined => Step::Refused(denied(INVALID_CONFIRMATION)),
        })
    })
}

/// Installs the single outer result and returns the recorded state that allowed it.
fn publish(attempt: &Attempt, proposal: Proposal) -> Stage<ServerState> {
    repeat(attempt, || {
        Some(match attempt.publish(proposal)? {
            Outer::Pending => Step::Again,
            Outer::Installed(state) => Step::Done(state),
            Outer::Invalid => Step::Refused(denied(INVALID_CONFIRMATION)),
            Outer::Failed(Refusal::Failed(detail), _) => {
                Step::Refused(Err(PromptError::Io(detail)))
            }
            Outer::Failed(Refusal::Expired | Refusal::Revoked, _) => Step::Refused(timed_out()),
        })
    })
}

/// Requires the complete disposal of a finished attempt before its result counts. A disposal fault
/// refuses an approval and leaves a denial as it is.
fn dispose(attempt: &Attempt, proposal: Proposal) -> Stage<()> {
    repeat(attempt, || {
        Some(match attempt.dispose()? {
            Disposal::Pending => Step::Again,
            Disposal::Complete => Step::Done(()),
            Disposal::Quarantined(_) | Disposal::Faulted(_) if proposal == Proposal::Denied => {
                Step::Done(())
            }
            Disposal::Quarantined(reason) => Step::Refused(Err(PromptError::Io(format!(
                "failed to dispose of the private tmux attempt: {reason}"
            )))),
            Disposal::Faulted(fault) => Step::Refused(Err(PromptError::Io(format!(
                "failed to dispose of the private tmux attempt: {fault:?}"
            )))),
        })
    })
}

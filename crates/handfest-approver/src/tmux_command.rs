//! Public bounded command seam and the private per-thread scope around one tmux attempt.

use std::time::Duration;

use handfest_anchors::{AnchorError, CommandOutput, CommandRunner, SystemCommandRunner};

use super::tmux_capture::system_command;
use super::tmux_deadline::Clock;

/// Outcome of executing a command under an enforced wall-clock timeout.
#[derive(Debug)]
pub enum BoundedCommandOutcome {
    /// Command completed before the deadline with captured output or an execution error.
    Completed(Result<CommandOutput, AnchorError>),
    /// Command, one of its output streams or its creation was still outstanding at the deadline.
    ///
    /// The process is terminated. It is normally reaped before the runner returns. When the
    /// operating system delays that, a private owner keeps the process and reaps it later.
    TimedOut,
}

/// Pluggable seam for executing commands with an enforced wall-clock deadline.
///
/// [`SystemCommandRunner`] implements this by creating the process itself and observing its exit
/// and both output streams under one deadline that starts with the call.
pub trait BoundedCommandRunner: CommandRunner {
    fn run_bounded(&self, program: &str, args: &[&str], timeout: Duration)
        -> BoundedCommandOutcome;

    /// Whether every call is the system runner itself, without foreign code in between. No other
    /// crate can name the argument, so none can answer or ask this for its own runner.
    #[doc(hidden)]
    fn is_system(&self, _: seal::Crate) -> bool {
        false
    }
}

pub(crate) mod seal {
    //! Keeps a provided trait method private to this crate.

    #[derive(Debug, Clone, Copy)]
    pub struct Crate;
}

#[cfg(test)]
thread_local! {
    /// Clock that a test gives the single commands of its own thread.
    pub(crate) static SINGLE_COMMANDS: std::cell::RefCell<Option<Clock>> =
        const { std::cell::RefCell::new(None) };
}

/// Clock of a command that belongs to no attempt.
fn single_command_clock() -> Clock {
    #[cfg(test)]
    if let Some(clock) = SINGLE_COMMANDS.with_borrow(Clone::clone) {
        return clock;
    }
    Clock::default()
}

impl BoundedCommandRunner for SystemCommandRunner {
    fn run_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> BoundedCommandOutcome {
        #[cfg(unix)]
        if let Some(scope) = scope::current() {
            return scope.run_system(program, args, timeout);
        }
        system_command(program, args, single_command_clock(), timeout).run()
    }

    fn is_system(&self, _: seal::Crate) -> bool {
        true
    }
}

#[cfg(unix)]
pub(crate) use self::scope::{CommandEvidence, Scope};

#[cfg(unix)]
mod scope {
    //! Deadline, native discovery and native submission of the attempt that is on the stack.

    use std::cell::RefCell;
    use std::io;
    use std::process::ExitStatus;
    use std::rc::Rc;
    use std::time::Duration;

    use handfest_anchors::{AnchorError, CommandOutput};

    use super::{system_command, BoundedCommandOutcome};
    use crate::tmux::tmux_attempt::Attempt;
    use crate::tmux::tmux_capture::DrainStep;
    use crate::tmux::tmux_deadline::{Clock, Observed, Tick};
    use crate::tmux::tmux_protocol::{
        parse_native_clients, project_clients, ClientBinding, ClientRow, NATIVE_CLIENT_FORMAT,
    };
    use crate::tmux::tmux_submission::submit;
    use crate::tmux::TMUX_LIST_CLIENTS_FORMAT;

    thread_local! {
        static CURRENT: RefCell<Option<Rc<Scope>>> = const { RefCell::new(None) };
    }

    /// Native work bound to one selected client. It is consumed by a single submission.
    struct Submission {
        attempt: Rc<Attempt>,
        binding: ClientBinding,
    }

    /// Context that production commands of one attempt find on their calling thread.
    pub(crate) struct Scope {
        clock: Clock,
        limit: Tick,
        clients: RefCell<Vec<ClientRow>>,
        submission: RefCell<Option<Submission>>,
    }

    /// Restores the enclosing scope on every exit.
    struct Entered(Option<Rc<Scope>>);

    impl Drop for Entered {
        fn drop(&mut self) {
            let outer = self.0.take();
            CURRENT.with(|current| *current.borrow_mut() = outer);
        }
    }

    pub(super) fn current() -> Option<Rc<Scope>> {
        CURRENT.with(|current| current.borrow().clone())
    }

    fn popup_error(detail: String) -> BoundedCommandOutcome {
        BoundedCommandOutcome::Completed(Err(AnchorError::CommandIo {
            program: "tmux".to_string(),
            detail,
        }))
    }

    impl Scope {
        /// Scope for client discovery.
        pub(crate) fn discovery(clock: &Clock, limit: Tick) -> Self {
            Self {
                clock: clock.clone(),
                limit,
                clients: RefCell::new(Vec::new()),
                submission: RefCell::new(None),
            }
        }

        /// Scope for the popup of `attempt`. Without a binding no native popup can start.
        pub(crate) fn popup(attempt: &Rc<Attempt>, binding: Option<ClientBinding>) -> Self {
            let submission = binding.map(|binding| Submission {
                attempt: Rc::clone(attempt),
                binding,
            });
            Self {
                submission: RefCell::new(submission),
                ..Self::discovery(attempt.clock(), attempt.limit())
            }
        }

        /// Runs `work` with this scope on the calling thread.
        pub(crate) fn enter<T>(self: &Rc<Self>, work: impl FnOnce() -> T) -> T {
            let outer = CURRENT.with(|current| current.borrow_mut().replace(Rc::clone(self)));
            let _entered = Entered(outer);
            work()
        }

        /// Binding of the one natively discovered row with `name`.
        pub(crate) fn take_binding(&self, name: &str) -> Option<ClientBinding> {
            let clients = self.clients.take();
            let mut matching = clients.into_iter().filter(|row| row.binding.name == name);
            match (matching.next(), matching.next()) {
                (Some(row), None) => Some(row.binding),
                _ => None,
            }
        }

        pub(super) fn run_system(
            &self,
            program: &str,
            args: &[&str],
            timeout: Duration,
        ) -> BoundedCommandOutcome {
            let timeout = timeout.min(self.clock.now().until(self.limit));
            match args {
                ["display-popup", ..] => self.run_popup(args),
                ["list-clients", "-F", TMUX_LIST_CLIENTS_FORMAT] if program == "tmux" => {
                    self.discover(timeout)
                }
                _ => system_command(program, args, self.clock.clone(), timeout).run(),
            }
        }

        fn run_popup(&self, args: &[&str]) -> BoundedCommandOutcome {
            match self.submission.take() {
                Some(Submission { attempt, binding }) => submit(&attempt, binding, args),
                None => popup_error(
                    "popup submission failed: no selected attachment binding".to_string(),
                ),
            }
        }

        /// Lists clients with their process identities and answers in the public format.
        fn discover(&self, timeout: Duration) -> BoundedCommandOutcome {
            let args = ["list-clients", "-F", NATIVE_CLIENT_FORMAT];
            let outcome = system_command("tmux", &args, self.clock.clone(), timeout).run();
            let BoundedCommandOutcome::Completed(Ok(output)) = outcome else {
                return outcome;
            };
            match parse_native_clients(&output.stdout) {
                Err(detail) => popup_error(detail),
                Ok(rows) => {
                    let stdout = project_clients(&rows).into_bytes();
                    self.clients.replace(rows);
                    BoundedCommandOutcome::Completed(Ok(CommandOutput {
                        stdout,
                        stderr: output.stderr,
                    }))
                }
            }
        }
    }

    /// The three independent observations that end a native command.
    #[derive(Debug)]
    pub(crate) struct CommandEvidence {
        pub(crate) status: Option<Observed<io::Result<Option<ExitStatus>>>>,
        pub(crate) stdout: Option<Observed<DrainStep>>,
        pub(crate) stderr: Option<Observed<DrainStep>>,
        pub(crate) output: CommandOutput,
    }

    impl CommandEvidence {
        /// Yields the final status and output only when every observation completed without an
        /// error strictly before `limit`.
        pub(crate) fn select(self, limit: Tick) -> Option<(ExitStatus, CommandOutput)> {
            let status = self.status?.admit(limit).ok()?.ok()??;
            for end in [self.stdout, self.stderr] {
                if end?.admit(limit).ok()? != DrainStep::End {
                    return None;
                }
            }
            Some((status, self.output))
        }
    }
}

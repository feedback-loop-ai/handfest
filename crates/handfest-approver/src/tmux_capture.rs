//! Bounded subprocess captures and the ordinary command run under one absolute deadline.

use std::io::{self, Read};
use std::process::{ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::time::Duration;

use handfest_anchors::{AnchorError, CommandOutput};

use super::tmux_command::BoundedCommandOutcome;
use super::tmux_deadline::{Clock, Observed, Owner, Pending, Tick, Waited};
use super::tmux_launch::{spawn_with, Launch, OwnedChild, Spawned, Taken};

/// Maximum bytes captured from one subprocess stream.
pub(crate) const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

/// How long a timed out command waits for the reap of its killed child. The slot continues later.
const REAP_GRACE: Duration = Duration::from_millis(200);

/// Parent ends of the two captured streams.
pub(crate) type CapturePipes = (Box<dyn Read + Send>, Box<dyn Read + Send>);

/// Name, creation and clock of one ordinary command.
pub(crate) struct OrdinaryCommand<'a> {
    pub(crate) program: &'a str,
    pub(crate) clock: Clock,
    pub(crate) deadline: Tick,
    pub(crate) spawn: Box<dyn FnOnce() -> io::Result<Spawned<CapturePipes>> + Send>,
}

type Reading = Pending<io::Result<Vec<u8>>>;

/// Child and both captures after a timely transfer.
struct Running {
    child: OwnedChild<CapturePipes>,
    stdout: Reading,
    stderr: Reading,
}

/// End of a stage without output.
enum Stopped {
    Expired,
    Failed(String),
}

fn capture_error(program: &str, detail: String) -> AnchorError {
    AnchorError::CommandIo {
        program: program.to_string(),
        detail,
    }
}

fn oversized() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("subprocess output exceeded maximum size of {MAX_CAPTURE_BYTES} bytes"),
    )
}

/// Reads one stream to its end. The pipe closes when the read returns.
fn read_capture(pipe: Box<dyn Read + Send>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_CAPTURE_BYTES).map_err(io::Error::other)?;
    pipe.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CAPTURE_BYTES {
        return Err(oversized());
    }
    Ok(bytes)
}

fn start_capture(clock: &Clock, name: &str, pipe: Box<dyn Read + Send>) -> io::Result<Reading> {
    // The capture owner keeps a blocked read and its pipe after the requester gave up.
    let owner = Owner::start(name, ())?;
    Ok(owner.request(clock, move |()| read_capture(pipe)))
}

fn missing_pipe() -> io::Error {
    io::Error::other("subprocess pipe is missing")
}

pub(crate) fn take_pipes(
    child: &mut std::process::Child,
) -> io::Result<(ChildStdout, ChildStderr)> {
    let stdout = child.stdout.take().ok_or_else(missing_pipe)?;
    let stderr = child.stderr.take().ok_or_else(missing_pipe)?;
    Ok((stdout, stderr))
}

/// Prepares a system process with captured output and an empty input.
pub(crate) fn system_command<'a>(
    program: &'a str,
    args: &[&str],
    clock: Clock,
    timeout: Duration,
) -> OrdinaryCommand<'a> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // A span past the end of the clock has no reachable deadline.
    let deadline = clock.now().plus(timeout).unwrap_or(Tick::from_ns(u64::MAX));
    let spawn = move || {
        spawn_with(command, |child| {
            let (stdout, stderr) = take_pipes(child)?;
            Ok((Box::new(stdout) as _, Box::new(stderr) as _))
        })
    };
    OrdinaryCommand {
        program,
        clock,
        deadline,
        spawn: Box::new(spawn),
    }
}

impl OrdinaryCommand<'_> {
    /// Runs the command. Every observation up to the selected outcome shares one deadline.
    pub(crate) fn run(self) -> BoundedCommandOutcome {
        let (program, clock, deadline) = (self.program, self.clock.clone(), self.deadline);
        let outcome = self
            .take_child()
            .and_then(|running| running.collect(&clock, deadline));
        match Observed::after(&clock, || outcome).admit(deadline) {
            Err(_) | Ok(Err(Stopped::Expired)) => BoundedCommandOutcome::TimedOut,
            Ok(Err(Stopped::Failed(detail))) => {
                BoundedCommandOutcome::Completed(Err(capture_error(program, detail)))
            }
            Ok(Ok((status, output))) => {
                BoundedCommandOutcome::Completed(command_result(program, status, output))
            }
        }
    }

    fn take_child(self) -> Result<Running, Stopped> {
        let failed = |err: io::Error| Stopped::Failed(err.to_string());
        if !self.clock.now().is_before(self.deadline) {
            return Err(Stopped::Expired);
        }
        let launch = Launch::start(&self.clock, self.deadline, self.spawn).map_err(failed)?;
        match launch.take(&self.clock, self.deadline) {
            Taken::Expired => Err(Stopped::Expired),
            Taken::Failed(err) => Err(failed(err)),
            Taken::Child(child, (stdout, stderr)) => Ok(Running {
                child,
                stdout: start_capture(&self.clock, "handfest-stdout", stdout).map_err(failed)?,
                stderr: start_capture(&self.clock, "handfest-stderr", stderr).map_err(failed)?,
            }),
        }
    }
}

impl Running {
    fn collect(
        mut self,
        clock: &Clock,
        deadline: Tick,
    ) -> Result<(ExitStatus, CommandOutput), Stopped> {
        let status = match self.await_exit(clock, deadline) {
            Ok(status) => status,
            Err(stopped) => {
                let cutoff = clock.now().plus(REAP_GRACE).unwrap_or(deadline);
                self.child.stop(clock, cutoff);
                return Err(stopped);
            }
        };
        let stdout = drained(&self.stdout, "stdout", clock, deadline)?;
        let stderr = drained(&self.stderr, "stderr", clock, deadline)?;
        Ok((status, CommandOutput { stdout, stderr }))
    }

    fn await_exit(&mut self, clock: &Clock, deadline: Tick) -> Result<ExitStatus, Stopped> {
        loop {
            match self.child.poll_status(clock).admit(deadline) {
                Err(_) => return Err(Stopped::Expired),
                Ok(Err(err)) => return Err(Stopped::Failed(err.to_string())),
                Ok(Ok(Some(status))) => return Ok(status),
                Ok(Ok(None)) => clock.pause(deadline),
            }
        }
    }
}

fn drained(
    reading: &Reading,
    stream: &str,
    clock: &Clock,
    deadline: Tick,
) -> Result<Vec<u8>, Stopped> {
    match reading.wait(clock, deadline) {
        Waited::Ready(Ok(bytes)) => Ok(bytes),
        Waited::Ready(Err(err)) => Err(Stopped::Failed(err.to_string())),
        Waited::Expired => Err(Stopped::Expired),
        Waited::Lost => Err(Stopped::Failed(format!(
            "subprocess {stream} reader panicked"
        ))),
    }
}

/// Converts the final status and both captures of a completed command.
pub(crate) fn command_result(
    program: &str,
    status: ExitStatus,
    output: CommandOutput,
) -> Result<CommandOutput, AnchorError> {
    if status.success() {
        return Ok(output);
    }
    Err(AnchorError::CommandFailed {
        program: program.to_string(),
        status: status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

#[cfg(all(test, unix))]
pub(crate) use self::native::classify_read;
#[cfg(unix)]
pub(crate) use self::native::{Drain, DrainStep};

#[cfg(unix)]
mod native {
    //! Nonblocking capture that a single monitoring loop reads together with other work.

    use std::io;
    use std::os::fd::OwnedFd;

    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    use rustix::io::Errno;

    use super::{oversized, MAX_CAPTURE_BYTES};
    use crate::tmux::tmux_deadline::{Clock, Observed};

    /// What one read of a captured stream showed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum DrainStep {
        Empty,
        Bytes(usize),
        End,
        Failed(String),
    }

    /// One captured stream, read without blocking until its end.
    pub(crate) struct Drain {
        pipe: Option<OwnedFd>,
        bytes: Vec<u8>,
        end: Option<Observed<DrainStep>>,
    }

    /// Meaning of one read behind `captured` bytes.
    pub(crate) fn classify_read(read: Result<usize, Errno>, captured: usize) -> DrainStep {
        match read {
            Err(Errno::AGAIN) => DrainStep::Empty,
            Err(Errno::INTR) => DrainStep::Bytes(0),
            Ok(0) => DrainStep::End,
            Err(err) => DrainStep::Failed(err.to_string()),
            Ok(count) if captured + count > MAX_CAPTURE_BYTES => {
                DrainStep::Failed(oversized().to_string())
            }
            Ok(count) => DrainStep::Bytes(count),
        }
    }

    impl Drain {
        pub(crate) fn new(pipe: OwnedFd) -> io::Result<Self> {
            fcntl_setfl(&pipe, fcntl_getfl(&pipe)? | OFlags::NONBLOCK)?;
            Ok(Self {
                pipe: Some(pipe),
                bytes: Vec::new(),
                end: None,
            })
        }

        /// Reads what is available. Returns the bytes that arrived with this call.
        pub(crate) fn pump(&mut self, clock: &Clock) -> &[u8] {
            let start = self.bytes.len();
            while let Some(pipe) = &self.pipe {
                let mut chunk = [0; 8192];
                let captured = self.bytes.len();
                let read = Observed::after(clock, || {
                    classify_read(rustix::io::read(pipe, &mut chunk), captured)
                });
                match read.value() {
                    DrainStep::Empty => break,
                    DrainStep::Bytes(count) => self.bytes.extend_from_slice(&chunk[..*count]),
                    DrainStep::End | DrainStep::Failed(_) => {
                        self.pipe = None;
                        self.end = Some(read);
                    }
                }
            }
            &self.bytes[start..]
        }

        /// The observed end of the stream, once it was read.
        pub(crate) const fn end(&self) -> Option<&Observed<DrainStep>> {
            self.end.as_ref()
        }

        pub(crate) fn into_parts(self) -> (Vec<u8>, Option<Observed<DrainStep>>) {
            (self.bytes, self.end)
        }
    }
}

#[cfg(test)]
#[path = "tmux_capture_tests.rs"]
mod tests;

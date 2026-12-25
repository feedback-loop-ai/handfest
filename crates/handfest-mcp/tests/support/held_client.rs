//! A client that keeps its input open until it has the replies that it is owed.
//!
//! When the client's input ends, the proxy waits a short time for owed replies and then ends the
//! session. A fixture that is not about that end holds the input open, so that no reply depends
//! on how fast the host is.

use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Output};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Bounds every wait here, so that a fault fails instead of hanging. No product limit.
const HANG: Duration = Duration::from_secs(60);
const TURN: Duration = Duration::from_millis(2);

#[derive(Default)]
struct Seen {
    output: Vec<u8>,
    /// No further output comes: the writer is gone.
    closed: bool,
    reader_ended: bool,
    /// The input ended because the replies did not come in time.
    gave_up: bool,
}

impl Seen {
    fn frames(&self) -> usize {
        self.output.iter().filter(|byte| **byte == b'\n').count()
    }
}

#[derive(Default)]
struct Exchange {
    seen: Mutex<Seen>,
    changed: Condvar,
}

impl Exchange {
    fn change(&self, step: impl FnOnce(&mut Seen)) {
        step(&mut self.seen.lock().unwrap_or_else(PoisonError::into_inner));
        self.changed.notify_all();
    }

    /// Waits for `done`, at most [`HANG`].
    fn wait(&self, done: impl Fn(&Seen) -> bool) {
        self.wait_within(HANG, done);
    }

    fn wait_within(&self, limit: Duration, done: impl Fn(&Seen) -> bool) {
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let waited = self
            .changed
            .wait_timeout_while(seen, limit, |seen| !done(seen));
        drop(waited);
    }
}

/// The client's input: its script, and then nothing until the replies are there.
pub(crate) struct HeldInput {
    script: Cursor<Vec<u8>>,
    expected: usize,
    exchange: Arc<Exchange>,
}

impl Read for HeldInput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.script.read(buf)?;
        if read == 0 {
            let expected = self.expected;
            let is_done = |seen: &Seen| seen.closed || seen.frames() >= expected;
            self.exchange.wait(is_done);
            self.exchange.change(|seen| seen.gave_up |= !is_done(seen));
        }
        Ok(read)
    }
}

impl Drop for HeldInput {
    fn drop(&mut self) {
        self.exchange.change(|seen| seen.reader_ended = true);
    }
}

/// The client's output, which releases the input of the same client.
pub(crate) struct HeldOutput {
    expected: usize,
    exchange: Arc<Exchange>,
}

impl Write for HeldOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.exchange
            .change(|seen| seen.output.extend_from_slice(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for HeldOutput {
    fn drop(&mut self) {
        self.exchange.change(|seen| seen.closed = true);
    }
}

impl HeldOutput {
    /// Everything that the session wrote. Frames beyond the expected ones stay in it.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.exchange.change(|seen| seen.closed = true);
        self.exchange.wait(|seen| seen.reader_ended);
        let (mut output, mut ended, mut gave_up, mut frames) = (Vec::new(), false, false, 0);
        self.exchange.change(|seen| {
            (ended, gave_up, frames) = (seen.reader_ended, seen.gave_up, seen.frames());
            output = std::mem::take(&mut seen.output);
        });
        assert!(ended, "the client's reader did not end");
        let text = String::from_utf8_lossy(&output);
        assert!(!gave_up, "no replies while the input was open: {text}");
        assert!(
            frames >= self.expected,
            "{frames} of {} frames: {text}",
            self.expected
        );
        output
    }
}

/// A client that sends `script` and ends its input only after `expected` whole frames.
pub(crate) fn held<S: Into<Vec<u8>>>(
    script: S,
    expected: usize,
) -> (BufReader<HeldInput>, HeldOutput) {
    let exchange = Arc::new(Exchange::default());
    let input = HeldInput {
        script: Cursor::new(script.into()),
        expected,
        exchange: Arc::clone(&exchange),
    };
    (BufReader::new(input), HeldOutput { expected, exchange })
}

/// A started program whose input stays open until the fixture ends it.
///
/// When a test leaves it behind, it is killed and reaped, and the threads on its pipes are joined.
pub(crate) struct HeldChild {
    child: Child,
    input: Option<ChildStdin>,
    exchange: Arc<Exchange>,
    errors: mpsc::Receiver<Vec<u8>>,
    threads: Vec<JoinHandle<()>>,
}

impl HeldChild {
    pub(crate) fn new(mut child: Child) -> Self {
        let exchange = Arc::new(Exchange::default());
        let (input, seen) = (child.stdin.take(), Arc::clone(&exchange));
        let mut stdout = child.stdout.take().unwrap();
        let reads_output = thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(read @ 1..) = stdout.read(&mut buf) {
                seen.change(|seen| seen.output.extend_from_slice(&buf[..read]));
            }
            seen.change(|seen| seen.closed = true);
        });
        let (sender, errors) = mpsc::channel();
        let mut stderr = child.stderr.take().unwrap();
        let reads_errors = thread::spawn(move || {
            let mut text = Vec::new();
            let _ = stderr.read_to_end(&mut text);
            let _ = sender.send(text);
        });
        Self {
            child,
            input,
            exchange,
            errors,
            threads: vec![reads_output, reads_errors],
        }
    }

    /// Sends `script`. A program that refused to start has closed the pipe, which its output or
    /// its status shows.
    pub(crate) fn send(&mut self, script: &[u8]) {
        let _ = self.input.as_mut().unwrap().write_all(script);
    }

    /// Sends `script` as the last input and ends it. A child that reads nothing holds up only
    /// the writing thread, until the child is gone.
    pub(crate) fn finish_input(&mut self, script: Vec<u8>) {
        let mut input = self.input.take().unwrap();
        self.threads.push(thread::spawn(move || {
            let _ = input.write_all(&script);
        }));
    }

    /// Waits until the child wrote `expected` whole frames, and returns the last of them, or until
    /// it closed its output before that. A child that does neither fails the test.
    pub(crate) fn frame(&self, expected: usize) -> Option<String> {
        self.exchange
            .wait(|seen| seen.closed || seen.frames() >= expected);
        let (mut text, mut done) = (Vec::new(), false);
        self.exchange.change(|seen| {
            done = seen.closed || seen.frames() >= expected;
            text.clone_from(&seen.output);
        });
        assert!(done, "neither {expected} frames nor the end after {HANG:?}");
        let text = String::from_utf8(text).unwrap();
        text.lines().nth(expected - 1).map(String::from)
    }

    /// Gives the child `limit` from now to end by itself, and then its output. An upstream that the
    /// child leaves behind holds the error output open, so both outputs end in the same `limit`.
    pub(crate) fn ended_within(mut self, limit: Duration) -> Output {
        let deadline = Instant::now() + limit;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "still running after {limit:?}");
            thread::sleep(TURN);
        };
        let left = || deadline.saturating_duration_since(Instant::now());
        self.exchange.wait_within(left(), |seen| seen.closed);
        let (mut stdout, mut closed) = (Vec::new(), false);
        self.exchange.change(|seen| {
            closed = seen.closed;
            stdout = std::mem::take(&mut seen.output);
        });
        assert!(closed, "the output did not end with the program");
        let stderr = self.errors.recv_timeout(left());
        Output {
            status,
            stdout,
            stderr: stderr.expect("the error output did not end with the program"),
        }
    }
}

impl Drop for HeldChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // An upstream that outlives the program keeps the pipes open until it ends.
        let deadline = Instant::now() + HANG;
        for thread in self.threads.drain(..) {
            while !thread.is_finished() && Instant::now() < deadline {
                thread::sleep(TURN);
            }
            if thread.is_finished() {
                let _ = thread.join();
            } else {
                eprintln!("a thread on the pipes of the program did not end");
            }
        }
    }
}

/// Sends `script` to a program, reads `expected` whole frames, and then ends its input.
///
/// A program that ends earlier gives what it wrote, which the caller judges.
pub(crate) fn converse(child: Child, script: &[u8], expected: usize) -> Output {
    let mut client = HeldChild::new(child);
    client.send(script);
    client.frame(expected);
    client.finish_input(Vec::new());
    client.ended_within(HANG)
}

/// Runs a program and ends its input once its upstream has written `started`.
pub(crate) fn run_beside_started_upstream(child: Child, started: &Path) -> Output {
    let mut client = HeldChild::new(child);
    wait_for_file(started);
    client.finish_input(Vec::new());
    client.ended_within(HANG)
}

/// Waits at most 10 s for a file that a running upstream writes.
pub(crate) fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(Instant::now() < deadline, "upstream did not start");
        thread::sleep(TURN);
    }
}

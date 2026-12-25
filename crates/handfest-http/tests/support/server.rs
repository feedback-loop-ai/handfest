//! Child servers that choose their own port, and bounded upstream servers, for the HTTP tests.
//!
//! No test probes for a free port: another process could take it before the child binds. The
//! child binds port 0 and the helper reads the address from the child's own listening socket.
//! The file is included by path. Its controls run on the functions that the tests use.

use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, ExitStatus, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use handfest_http::{
    read_http_request, HttpRequest, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_HEADER_BYTES,
};

/// Bounds a wait for a child, a socket or a thread, so that a fault fails instead of hanging.
pub(crate) const HANG: Duration = Duration::from_secs(60);
/// Bounds the life of an upstream, which outlasts every case of a test.
const UPSTREAM_LIFE: Duration = Duration::from_secs(600);
const TURN: Duration = Duration::from_millis(2);

/// One look at the sockets of a child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sample {
    Listening(SocketAddr),
    Silent,
    /// The child changed while it was looked at, so nothing follows from this look.
    Stale,
}

/// How a child is watched. Only the controls use another watch than [`System`].
pub(crate) trait Watch {
    fn status(&mut self, child: &mut Child) -> io::Result<Option<ExitStatus>> {
        child.try_wait()
    }

    fn sample(&mut self, child: &Child) -> Sample;
}

/// The watch of the running system.
pub(crate) struct System(#[cfg(not(target_os = "linux"))] SocketAddr);

#[cfg(target_os = "linux")]
impl System {
    fn new() -> (Self, String) {
        (Self(), "127.0.0.1:0".to_string())
    }
}

#[cfg(target_os = "linux")]
impl Watch for System {
    /// Matches the descriptors of the child against its listening TCP sockets.
    ///
    /// A new process holds copies of the sockets of this one until its program has started. The
    /// kernel closes them before it replaces the name that the process has from the thread that
    /// started it, so nothing follows from a look at a child that still has that name.
    fn sample(&mut self, child: &Child) -> Sample {
        let process = std::path::PathBuf::from(format!("/proc/{}", child.id()));
        let name = std::fs::read(process.join("comm")).ok();
        if name.is_none() || name == std::fs::read("/proc/thread-self/comm").ok() {
            return Sample::Stale;
        }
        let Ok(entries) = std::fs::read_dir(process.join("fd")) else {
            return Sample::Stale;
        };
        let mut held = Vec::new();
        for entry in entries {
            let Ok(target) = entry.and_then(|entry| std::fs::read_link(entry.path())) else {
                return Sample::Stale;
            };
            let target = target.to_string_lossy();
            let inode = target.strip_prefix("socket:[");
            held.extend(
                inode
                    .and_then(|rest| rest.strip_suffix(']'))
                    .map(String::from),
            );
        }
        let Ok(table) = std::fs::read_to_string(process.join("net/tcp")) else {
            return Sample::Stale;
        };
        let mut found = Vec::new();
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields[3] == "0A" && held.iter().any(|inode| inode == fields[9]) {
                let (ip, port) = fields[1].split_once(':').unwrap();
                let ip = u32::from_str_radix(ip, 16).unwrap().to_ne_bytes();
                let port = u16::from_str_radix(port, 16).unwrap();
                found.push(SocketAddr::from((ip, port)));
            }
        }
        assert!(found.len() < 2, "the child listens twice: {found:?}");
        found
            .first()
            .map_or(Sample::Silent, |address| Sample::Listening(*address))
    }
}

/// Other hosts have no such table. They keep a probed port, which another process can take.
#[cfg(not(target_os = "linux"))]
impl System {
    fn new() -> (Self, String) {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = probe.local_addr().unwrap();
        (Self(address), address.to_string())
    }
}

#[cfg(not(target_os = "linux"))]
impl Watch for System {
    fn sample(&mut self, _: &Child) -> Sample {
        match TcpStream::connect(self.0) {
            Ok(_) => Sample::Listening(self.0),
            Err(_) => Sample::Silent,
        }
    }
}

/// The owner of a child. It kills and reaps the child on every path, a failed test included.
pub(crate) struct Server {
    child: Child,
    ended: Arc<Mutex<Option<ExitStatus>>>,
    refuse_cleanups: usize,
}

impl Server {
    fn new(child: Child) -> Self {
        Self {
            child,
            ended: Arc::new(Mutex::new(None)),
            refuse_cleanups: 0,
        }
    }

    /// Waits at most [`HANG`] for the end of the child, and records the status that it had.
    fn reap(&mut self) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + HANG;
        loop {
            if let Some(status) = self.child.try_wait()? {
                *self.ended.lock().unwrap() = Some(status);
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the child goes on"));
            }
            thread::sleep(TURN);
        }
    }

    /// Kills and reaps the child. After a failure the child stays owned, and drop tries again.
    fn stop(&mut self) -> io::Result<ExitStatus> {
        if self.refuse_cleanups > 0 {
            self.refuse_cleanups -= 1;
            return Err(io::Error::other("the cleanup was made to fail"));
        }
        self.child.kill()?;
        self.reap()
    }

    fn output(&mut self, status: ExitStatus) -> Output {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        if let Some(mut stream) = self.child.stdout.take() {
            stream.read_to_end(&mut stdout).unwrap();
        }
        if let Some(mut stream) = self.child.stderr.take() {
            stream.read_to_end(&mut stderr).unwrap();
        }
        Output {
            status,
            stdout,
            stderr,
        }
    }

    /// The output of a child that ends by itself.
    pub(crate) fn ended(mut self) -> Output {
        let status = self.reap().expect("the child did not end by itself");
        self.output(status)
    }

    /// The output of a child that still ran, and was killed.
    pub(crate) fn stopped(mut self) -> Output {
        assert_eq!(self.child.try_wait().unwrap(), None, "it still serves");
        let status = self.stop().unwrap();
        self.output(status)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if self.ended.lock().unwrap().is_none() {
            if let Err(error) = self.stop() {
                eprintln!("child {} was not reaped: {error}", self.child.id());
            }
        }
    }
}

/// What became of a started child.
pub(crate) enum Launch {
    Listening { server: Server, address: SocketAddr },
    Exited(Output),
    Expired { stderr: Vec<u8> },
}

/// Starts `command` with an address to bind, and calls `pay` once, only if the child listens.
pub(crate) fn launch(
    command: &mut Command,
    bound: Duration,
    pay: impl FnOnce(SocketAddr),
) -> Launch {
    let (mut system, bind) = System::new();
    let child = command.arg(format!("--bind={bind}")).spawn().unwrap();
    follow(Server::new(child), &mut system, bound, pay)
}

/// Follows a child until it listens, ends or uses up `bound`.
///
/// The time counts from the end of each status check, and a slow host gets two looks at least.
fn follow(
    mut server: Server,
    watch: &mut impl Watch,
    bound: Duration,
    pay: impl FnOnce(SocketAddr),
) -> Launch {
    let deadline = Instant::now() + bound;
    let mut looks = 0;
    loop {
        let status = watch.status(&mut server.child);
        let checked = Instant::now();
        if let Some(status) = status.expect("the status of the child is unknown") {
            *server.ended.lock().unwrap() = Some(status);
            return Launch::Exited(server.output(status));
        }
        if looks >= 2 && checked >= deadline {
            let status = server.stop().unwrap();
            let stderr = server.output(status).stderr;
            return Launch::Expired { stderr };
        }
        looks += 1;
        if let Sample::Listening(address) = watch.sample(&server.child) {
            pay(address);
            return Launch::Listening { server, address };
        }
        thread::sleep(TURN);
    }
}

/// Accepts one connection within `bound`. Its reads and writes are bounded as well.
pub(crate) fn accept_within(listener: &TcpListener, bound: Duration) -> io::Result<TcpStream> {
    let deadline = Instant::now() + bound;
    listener.set_nonblocking(true)?;
    let accepted = loop {
        match listener.accept() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    break Err(io::Error::new(io::ErrorKind::TimedOut, "no connection"));
                }
                thread::sleep(TURN);
            }
            other => break other,
        }
    };
    listener.set_nonblocking(false)?;
    let (stream, _) = accepted?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(HANG))?;
    stream.set_write_timeout(Some(HANG))?;
    Ok(stream)
}

/// A loopback server that answers every request with its script until it is finished.
pub(crate) struct Upstream {
    address: SocketAddr,
    count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Vec<HttpRequest>>>,
}

impl Upstream {
    pub(crate) fn start(script: impl FnMut(&HttpRequest) -> Vec<u8> + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (count, stop) = <(Arc<AtomicUsize>, Arc<AtomicBool>)>::default();
        let (counted, stopped) = (Arc::clone(&count), Arc::clone(&stop));
        let worker = thread::spawn(move || relay(&listener, script, &counted, &stopped));
        Self {
            address,
            count,
            stop,
            worker: Some(worker),
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// The number of requests that were read so far.
    pub(crate) fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    /// Ends the server and returns every request, those that were still waiting included.
    pub(crate) fn finish(mut self) -> Vec<HttpRequest> {
        self.stop.store(true, Ordering::SeqCst);
        let ended = self.worker.take().unwrap().join();
        ended.unwrap_or_else(|cause| std::panic::resume_unwind(cause))
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let Some(Err(cause)) = self.worker.take().map(JoinHandle::join) else {
            return;
        };
        if thread::panicking() {
            eprintln!("the upstream failed as well: {:?}", text(cause.as_ref()));
        } else {
            std::panic::resume_unwind(cause);
        }
    }
}

fn text(cause: &(dyn std::any::Any + Send)) -> Option<&str> {
    let owned = cause.downcast_ref::<String>().map(String::as_str);
    owned.or_else(|| cause.downcast_ref::<&str>().copied())
}

fn relay(
    listener: &TcpListener,
    mut script: impl FnMut(&HttpRequest) -> Vec<u8>,
    count: &AtomicUsize,
    stop: &AtomicBool,
) -> Vec<HttpRequest> {
    let deadline = Instant::now() + UPSTREAM_LIFE;
    let mut received = Vec::new();
    loop {
        // Read before the accept: a connection made before the stop is then still accepted.
        let last = stop.load(Ordering::SeqCst);
        match accept_within(listener, Duration::ZERO) {
            Ok(mut stream) => {
                let (headers, body) = (DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_BODY_BYTES);
                let request = read_http_request(&mut BufReader::new(&stream), headers, body);
                let request = request.expect("the upstream reads a whole request");
                count.fetch_add(1, Ordering::SeqCst);
                let answer = script(&request);
                received.push(request);
                stream.write_all(&answer).unwrap();
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                if last {
                    return received;
                }
                assert!(Instant::now() < deadline, "the upstream was never finished");
                thread::sleep(TURN);
            }
            Err(error) => panic!("the upstream cannot accept: {error}"),
        }
    }
}

/// The controls. They run in every test program that includes this file.
#[cfg(target_os = "linux")]
mod controls {
    use std::os::unix::process::ExitStatusExt;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::process::{ChildStdin, Stdio};
    use std::sync::OnceLock;

    use super::*;

    const SHORT: Duration = Duration::from_millis(300);
    const REQUEST: &[u8] = b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n";

    fn shell(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script, "sh"]);
        command.stdin(Stdio::piped());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    /// A child that runs [`a_listening_child`] and never ends by itself.
    fn listening() -> Command {
        let (_, module) = module_path!().split_once("::").unwrap();
        let mut command = shell(r#"exec "$PROGRAM" --exact "$CASE""#);
        command
            .env("PROGRAM", std::env::current_exe().unwrap())
            .env("CASE", format!("{module}::a_listening_child"))
            .env("LISTEN", "listener");
        command
    }

    #[test]
    fn a_listening_child() {
        if let Some(name) = std::env::var_os("LISTEN") {
            std::fs::write("/proc/self/comm", name.as_encoded_bytes()).unwrap();
            let _listener = TcpListener::bind("127.0.0.1:0").unwrap();
            thread::sleep(2 * HANG);
        }
    }

    fn text_of(cause: Box<dyn std::any::Any + Send>) -> String {
        text(cause.as_ref()).unwrap().to_string()
    }

    /// The system watch, with a failing status check, stale looks or an action at a look.
    #[derive(Default)]
    struct Scripted {
        looks: usize,
        stale: bool,
        broken: bool,
        end: Option<ChildStdin>,
        /// The name that the child gives itself. The first look comes after that, because one that
        /// reads the name before and the sockets after it would see a listener of its own.
        named: Option<String>,
    }

    impl Watch for Scripted {
        fn status(&mut self, child: &mut Child) -> io::Result<Option<ExitStatus>> {
            if self.broken {
                return Err(io::Error::other("no status"));
            }
            child.try_wait()
        }

        fn sample(&mut self, child: &Child) -> Sample {
            self.looks += 1;
            if let Some(name) = self.named.take() {
                let comm = format!("/proc/{}/comm", child.id());
                let deadline = Instant::now() + HANG;
                while std::fs::read_to_string(&comm).unwrap() != name {
                    assert!(Instant::now() < deadline, "the child keeps its name");
                    thread::sleep(TURN);
                }
            }
            if let Some(input) = self.end.take() {
                drop(input);
                let deadline = Instant::now() + HANG;
                while !is_zombie(child.id()) {
                    assert!(Instant::now() < deadline, "the child did not end");
                    thread::sleep(TURN);
                }
            }
            if self.stale {
                Sample::Stale
            } else {
                System::new().0.sample(child)
            }
        }
    }

    fn state(process: u32) -> Option<String> {
        let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
        let (_, rest) = stat.rsplit_once(')')?;
        rest.split_whitespace().next().map(String::from)
    }

    fn is_zombie(process: u32) -> bool {
        state(process).as_deref() == Some("Z")
    }

    /// Follows a child and returns the outcome, the payments and the recorded end of the child.
    struct Followed {
        result: thread::Result<Launch>,
        paid: usize,
        ended: Arc<Mutex<Option<ExitStatus>>>,
        process: u32,
    }

    impl Followed {
        fn new(mut command: Command, watch: &mut Scripted, bound: Duration, fail: bool) -> Self {
            let server = Server::new(command.arg("--bind=127.0.0.1:0").spawn().unwrap());
            let (ended, process) = (Arc::clone(&server.ended), server.child.id());
            let mut paid = 0;
            let pay = |address| {
                paid += 1;
                TcpStream::connect(address).unwrap();
                assert!(!fail, "the payment failed");
            };
            let result = catch_unwind(AssertUnwindSafe(|| follow(server, watch, bound, pay)));
            Self {
                result,
                paid,
                ended,
                process,
            }
        }

        /// The child was reaped, with this signal.
        fn assert_killed(&self) {
            let status = self
                .ended
                .lock()
                .unwrap()
                .expect("the child was not reaped");
            assert_eq!(status.signal(), Some(9));
            assert_eq!(state(self.process), None, "the child is left behind");
        }
    }

    #[test]
    fn a_child_that_exits_is_reported_and_never_paid() {
        let mut paid = 0;
        let mut command = shell("echo out; echo err >&2; exit 7");
        let Launch::Exited(output) = launch(&mut command, HANG, |_| paid += 1) else {
            panic!("the child exited");
        };
        assert_eq!((output.status.code(), paid), (Some(7), 0));
        assert_eq!(
            (&*output.stdout, &*output.stderr),
            (&b"out\n"[..], &b"err\n"[..])
        );
    }

    #[test]
    fn a_silent_child_expires_although_another_process_listens() {
        // This process listens. The child holds no socket, whoever else listens on the host.
        let _unrelated = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut watch = Scripted::default();
        let followed = Followed::new(shell("exec sleep 120"), &mut watch, SHORT, false);
        assert!(matches!(&followed.result, Ok(Launch::Expired { stderr }) if stderr.is_empty()));
        assert_eq!(followed.paid, 0);
        followed.assert_killed();
    }

    #[test]
    fn a_listener_of_a_child_that_has_the_name_of_its_starter_is_not_its_own() {
        // Such a child has not started its program, and what it holds belongs to this process.
        let mut command = listening();
        let name = std::fs::read_to_string("/proc/thread-self/comm").unwrap();
        command.env("LISTEN", name.trim_end());
        // Long enough for a wrong look: the child listens well before the end of its bound.
        let mut watch = Scripted {
            named: Some(name),
            ..Scripted::default()
        };
        let followed = Followed::new(command, &mut watch, 10 * SHORT, false);
        assert!(matches!(followed.result, Ok(Launch::Expired { .. })));
        assert_eq!(followed.paid, 0);
        followed.assert_killed();
    }

    #[test]
    fn an_owner_gives_the_output_of_a_child_that_was_stopped_or_ended() {
        let Launch::Listening { server, .. } = launch(&mut listening(), HANG, |_| ()) else {
            panic!("the child listens");
        };
        assert_eq!(server.stopped().status.signal(), Some(9));
        let output = Server::new(shell("echo last; exit 5").spawn().unwrap()).ended();
        assert_eq!(
            (output.status.code(), &*output.stdout),
            (Some(5), &b"last\n"[..])
        );
    }

    #[test]
    fn a_listening_child_is_paid_once() {
        let mut watch = Scripted::default();
        let mut followed = Followed::new(listening(), &mut watch, HANG, false);
        let Ok(Launch::Listening { server, address }) = &mut followed.result else {
            panic!("the child listens");
        };
        assert!(address.ip().is_loopback() && address.port() != 0);
        // The first cleanup fails and is reported. The owner keeps the child and ends it on drop.
        server.refuse_cleanups = 1;
        assert_eq!(server.stop().unwrap_err().kind(), io::ErrorKind::Other);
        assert_eq!(server.child.try_wait().unwrap(), None);
        assert_eq!(*followed.ended.lock().unwrap(), None);
        followed.result = Err(Box::new("dropped"));
        assert_eq!(followed.paid, 1);
        followed.assert_killed();
    }

    #[test]
    fn a_failed_payment_leaves_no_child() {
        let followed = Followed::new(listening(), &mut Scripted::default(), HANG, true);
        assert_eq!(followed.paid, 1);
        followed.assert_killed();
        assert_eq!(
            text_of(followed.result.err().unwrap()),
            "the payment failed"
        );
    }

    #[test]
    fn an_exit_during_a_stale_look_is_found_by_the_next_check() {
        let mut command = shell("read line; exit 3");
        let mut child = command.spawn().unwrap();
        let mut watch = Scripted {
            stale: true,
            end: child.stdin.take(),
            ..Scripted::default()
        };
        let outcome = follow(Server::new(child), &mut watch, Duration::ZERO, |_| {
            panic!("it never listened")
        });
        let Launch::Exited(output) = outcome else {
            panic!("the child exited");
        };
        assert_eq!((output.status.code(), watch.looks), (Some(3), 1));
    }

    #[test]
    fn stale_looks_alone_expire_after_two_at_least() {
        for bound in [Duration::ZERO, SHORT] {
            let mut watch = Scripted {
                stale: true,
                ..Scripted::default()
            };
            let followed = Followed::new(listening(), &mut watch, bound, false);
            assert!(matches!(followed.result, Ok(Launch::Expired { .. })));
            assert!(watch.looks >= 2, "{} looks", watch.looks);
            assert_eq!(followed.paid, 0);
            followed.assert_killed();
        }
    }

    #[test]
    fn a_failed_status_check_is_an_error() {
        let mut watch = Scripted {
            broken: true,
            ..Scripted::default()
        };
        let followed = Followed::new(listening(), &mut watch, HANG, false);
        assert_eq!((followed.paid, watch.looks), (0, 0));
        followed.assert_killed();
        let cause = text_of(followed.result.err().unwrap());
        assert!(
            cause.starts_with("the status of the child is unknown"),
            "{cause}"
        );
    }

    fn ask(address: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(HANG)).unwrap();
        stream.write_all(REQUEST).unwrap();
        stream
    }

    #[test]
    fn an_upstream_without_a_connection_received_nothing() {
        let upstream = Upstream::start(|_| panic!("nobody asked"));
        assert_eq!(upstream.count(), 0);
        assert_eq!(upstream.finish(), []);
    }

    #[test]
    fn an_upstream_serves_a_connection_that_waited_at_its_end() {
        let ending: Arc<OnceLock<Arc<AtomicBool>>> = Arc::default();
        let known = Arc::clone(&ending);
        // The first answer waits until the end was asked for, while the second request waits.
        let upstream = Upstream::start(move |_| {
            let deadline = Instant::now() + HANG;
            while !known.get().is_some_and(|stop| stop.load(Ordering::SeqCst)) {
                assert!(Instant::now() < deadline, "the end was never asked for");
                thread::sleep(TURN);
            }
            b"answer".to_vec()
        });
        let clients = [ask(upstream.address()), ask(upstream.address())];
        ending.set(Arc::clone(&upstream.stop)).unwrap();
        let received = upstream.finish();
        assert_eq!(received.len(), 2);
        assert!(received.iter().all(|request| request.target == "/one"));
        for mut client in clients {
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).unwrap();
            assert_eq!(answer, b"answer");
        }
    }

    #[test]
    fn a_failure_of_an_upstream_fails_its_test() {
        let failing = || {
            let upstream = Upstream::start(|_| panic!("the script failed"));
            // The end of the answer shows that the worker is gone.
            let end = ask(upstream.address()).read(&mut [0]);
            assert!(!matches!(end, Ok(1..)), "no answer");
            upstream
        };
        let finished = catch_unwind(|| failing().finish()).unwrap_err();
        assert_eq!(text_of(finished), "the script failed");
        let dropped = catch_unwind(|| drop(failing())).unwrap_err();
        assert_eq!(text_of(dropped), "the script failed");
        // A test that fails already keeps its own cause.
        let unwinding = catch_unwind(|| {
            let _upstream = failing();
            panic!("the test failed");
        });
        assert_eq!(text_of(unwinding.unwrap_err()), "the test failed");
    }

    #[test]
    fn an_accept_without_a_peer_ends() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let error = accept_within(&listener, SHORT).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}

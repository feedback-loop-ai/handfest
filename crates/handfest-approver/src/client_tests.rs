//! Tests of the client side of the approval socket.

use std::cell::RefCell;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use handfest_core::ast::KeyId;

use super::*;
use crate::protocol::ERR_TIMEOUT;

thread_local! {
    /// Spans that this thread waited for a connect worker.
    pub(super) static WORKER_WAITS: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
}

#[derive(Clone)]
struct VirtualClock {
    now: Arc<Mutex<Instant>>,
}

impl VirtualClock {
    fn new() -> Self {
        Self {
            now: Arc::new(Mutex::new(Instant::now())),
        }
    }

    fn advance(&self, delta: Duration) {
        let mut guard = self.now.lock().unwrap();
        *guard = guard
            .checked_add(delta)
            .expect("virtual clock advance must not overflow");
    }
}

impl DeadlineClock for VirtualClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }
}

struct DeterministicMockStream {
    clock: VirtualClock,
    write_advance: Duration,
    advanced_write: bool,
    recorded_write_timeouts: Arc<Mutex<Vec<Option<Duration>>>>,
    recorded_read_timeouts: Arc<Mutex<Vec<Option<Duration>>>>,
    response: Option<Vec<u8>>,
    read_offset: usize,
}

impl DeterministicMockStream {
    fn new(
        clock: VirtualClock,
        write_advance: Duration,
        recorded_write_timeouts: Arc<Mutex<Vec<Option<Duration>>>>,
        recorded_read_timeouts: Arc<Mutex<Vec<Option<Duration>>>>,
        response: Option<Vec<u8>>,
    ) -> Self {
        Self {
            clock,
            write_advance,
            advanced_write: false,
            recorded_write_timeouts,
            recorded_read_timeouts,
            response,
            read_offset: 0,
        }
    }
}

impl Read for DeterministicMockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(resp) = &self.response {
            if self.read_offset >= resp.len() {
                return Ok(0);
            }
            let n = (resp.len() - self.read_offset).min(buf.len());
            buf[..n].copy_from_slice(&resp[self.read_offset..self.read_offset + n]);
            self.read_offset += n;
            return Ok(n);
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "mock read timed out",
        ))
    }
}

impl Write for DeterministicMockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.advanced_write && !self.write_advance.is_zero() {
            self.advanced_write = true;
            self.clock.advance(self.write_advance);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ClientIoStream for DeterministicMockStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.recorded_read_timeouts.lock().unwrap().push(dur);
        Ok(())
    }

    fn set_write_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.recorded_write_timeouts.lock().unwrap().push(dur);
        Ok(())
    }
}

fn sample_request() -> SignRequest {
    let signer = KeyId::new("ed25519", "1".repeat(64)).unwrap();
    let agent = KeyId::new("ed25519", "2".repeat(64)).unwrap();
    SignRequest {
        mandate_text: format!(
            "HANDFEST v1\nFROM human \"Valentin\" (key: {signer})\nTO agent \"Bot\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
        ),
        valid_from: 100,
        valid_until: 200,
        anchor_id: None,
    }
}

#[test]
fn request_signature_carries_pre_connect_deadline_into_write_and_read() {
    let req = sample_request();
    let clock = VirtualClock::new();
    let write_timeouts = Arc::new(Mutex::new(Vec::new()));
    let read_timeouts = Arc::new(Mutex::new(Vec::new()));
    let denied_line = b"{\"status\":\"denied\",\"reason\":\"no\"}\n".to_vec();

    let connect_clock = clock.clone();
    let w_rec = Arc::clone(&write_timeouts);
    let r_rec = Arc::clone(&read_timeouts);
    let resp = request_signature_with_clock(
        Path::new("/tmp/virtual.sock"),
        &req,
        Some(Duration::from_millis(80)),
        &clock,
        move |_, _| {
            connect_clock.advance(Duration::from_millis(60));
            Ok(DeterministicMockStream::new(
                connect_clock,
                Duration::ZERO,
                w_rec,
                r_rec,
                Some(denied_line),
            ))
        },
    )
    .expect("response within remaining 20ms budget must succeed");

    assert_eq!(
        resp,
        SignResponse::Denied {
            reason: "no".to_string(),
        }
    );
    let w_vals = write_timeouts.lock().unwrap();
    let r_vals = read_timeouts.lock().unwrap();
    assert!(!w_vals.is_empty(), "set_write_timeout must be called");
    assert!(!r_vals.is_empty(), "set_read_timeout must be called");
    for dur in w_vals.iter().chain(r_vals.iter()) {
        assert_eq!(
            *dur,
            Some(Duration::from_millis(20)),
            "write/read must receive exact 20ms remaining after 60ms connect"
        );
    }
}

#[test]
fn request_signature_shares_single_deadline_across_slow_write_and_read_deterministically() {
    let req = sample_request();
    let clock = VirtualClock::new();
    let write_timeouts = Arc::new(Mutex::new(Vec::new()));
    let read_timeouts = Arc::new(Mutex::new(Vec::new()));

    let stream_clock = clock.clone();
    let w_rec = Arc::clone(&write_timeouts);
    let r_rec = Arc::clone(&read_timeouts);
    let err = request_signature_with_clock(
        Path::new("/tmp/virtual.sock"),
        &req,
        Some(Duration::from_millis(80)),
        &clock,
        move |_, _| {
            Ok(DeterministicMockStream::new(
                stream_clock,
                Duration::from_millis(60),
                w_rec,
                r_rec,
                None,
            ))
        },
    )
    .unwrap_err();

    match err {
        ClientError::Protocol(ref perr) => {
            assert_eq!(perr.error_code(), ERR_TIMEOUT);
            assert!(matches!(
                perr,
                ProtocolError::Io(io_err) if io_err.kind() == io::ErrorKind::TimedOut
            ));
        }
        other => panic!("expected TimedOut protocol error, got {other:?}"),
    }

    let w_vals = write_timeouts.lock().unwrap();
    let r_vals = read_timeouts.lock().unwrap();
    assert_eq!(
        w_vals.as_slice(),
        &[
            Some(Duration::from_millis(80)),
            Some(Duration::from_millis(20)),
        ]
    );
    assert_eq!(r_vals.as_slice(), &[Some(Duration::from_millis(20))]);
}

/// Peer that sends one byte every 25ms and never ends its line.
struct DrippingStream(DeterministicMockStream);

impl Read for DrippingStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let reads = self.0.recorded_read_timeouts.lock().unwrap().len();
        assert!(reads < 100, "no deadline ends this request");
        self.0.clock.advance(Duration::from_millis(25));
        buf[0] = b'x';
        Ok(1)
    }
}

impl Write for DrippingStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ClientIoStream for DrippingStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(dur)
    }

    fn set_write_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(dur)
    }
}

#[test]
fn request_signature_gives_every_read_of_a_dripping_peer_only_what_is_left() {
    let clock = VirtualClock::new();
    let started = clock.now();
    let read_timeouts = Arc::new(Mutex::new(Vec::new()));
    let (stream_clock, reads) = (clock.clone(), Arc::clone(&read_timeouts));
    let write_takes = Duration::from_millis(10);
    let err = request_signature_with_clock(
        Path::new("/tmp/virtual.sock"),
        &sample_request(),
        Some(Duration::from_millis(80)),
        &clock,
        move |_, _| {
            let writes = Arc::default();
            let peer = DeterministicMockStream::new(stream_clock, write_takes, writes, reads, None);
            Ok(DrippingStream(peer))
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ClientError::Protocol(ProtocolError::Io(ref io_err))
            if io_err.kind() == io::ErrorKind::TimedOut
    ));
    // The write and three bytes took 85ms. No read starts behind the 80ms.
    let left = [70, 45, 20].map(|ms| Some(Duration::from_millis(ms)));
    assert_eq!(*read_timeouts.lock().unwrap(), left);
    assert_eq!(clock.now().duration_since(started).as_millis(), 85);
}

#[test]
fn request_signature_rejects_timeouts_exceeding_max_timeout() {
    let req = sample_request();
    let clock = VirtualClock::new();

    for bad_timeout in [
        Duration::MAX,
        Duration::from_secs(1 << 54),
        MAX_TIMEOUT.checked_add(Duration::from_secs(1)).unwrap(),
    ] {
        let err = request_signature_with_clock(
            Path::new("/tmp/unused.sock"),
            &req,
            Some(bad_timeout),
            &clock,
            |_, _| -> io::Result<DeterministicMockStream> {
                panic!("connect must not run on invalid timeout {bad_timeout:?}")
            },
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ClientError::Protocol(ProtocolError::Io(ref io_err))
                    if io_err.kind() == io::ErrorKind::InvalidInput
            ),
            "expected InvalidInput for timeout {bad_timeout:?}, got {err:?}"
        );
    }

    // Exact MAX_TIMEOUT (86,400s) is accepted by deadline calculation.
    let exact = compute_request_deadline_at(clock.now(), Some(MAX_TIMEOUT))
        .expect("MAX_TIMEOUT must be accepted");
    assert!(exact.is_some());
}

#[test]
fn request_signature_rejects_accepted_timeout_when_monotonic_clock_overflows() {
    let req = sample_request();
    let near_max = crate::socket::near_max_instant();
    let accepted_timeout = Duration::from_secs(5);
    assert!(accepted_timeout <= MAX_TIMEOUT);

    let direct_err = compute_request_deadline_at(near_max, Some(accepted_timeout)).unwrap_err();
    assert!(
        matches!(
            direct_err,
            ClientError::Protocol(ProtocolError::Io(ref io_err))
                if io_err.kind() == io::ErrorKind::InvalidInput
                    && io_err.to_string().contains("overflows monotonic clock")
        ),
        "expected InvalidInput clock-overflow error, got {direct_err:?}"
    );

    let clock = VirtualClock {
        now: Arc::new(Mutex::new(near_max)),
    };
    let err = request_signature_with_clock(
        Path::new("/tmp/unused.sock"),
        &req,
        Some(accepted_timeout),
        &clock,
        |_, _| -> io::Result<DeterministicMockStream> {
            panic!("connect must not run when monotonic clock overflows")
        },
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::Protocol(ProtocolError::Io(ref io_err))
                if io_err.kind() == io::ErrorKind::InvalidInput
                    && io_err.to_string().contains("overflows monotonic clock")
        ),
        "expected InvalidInput clock-overflow error, got {err:?}"
    );
}

#[test]
fn connect_with_deadline_bounds_blocking_connect_and_handles_edge_cases() {
    let clock = VirtualClock::new();

    // 1. Unbounded deadline runs connect_op directly and returns its result.
    let ok_val = connect_with_deadline(None, &clock, || Ok(42u32)).unwrap();
    assert_eq!(ok_val, 42);
    let refused = connect_with_deadline::<u32, _, _>(None, &clock, || {
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
    })
    .unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);

    // 2. Already-expired deadline fails closed immediately without invoking connect_op.
    let expired = clock.now().checked_sub(Duration::from_millis(1)).unwrap();
    let expired_err = connect_with_deadline::<u32, _, _>(Some(expired), &clock, || {
        panic!("connect_op must not run when deadline already expired")
    })
    .unwrap_err();
    assert_eq!(expired_err.kind(), io::ErrorKind::TimedOut);

    // 3. Blocking connect_op times out while it is still blocked. Its own bound only ends a
    // wait without a deadline.
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (ended_tx, ended_rx) = std::sync::mpsc::channel();
    let deadline = clock.now().checked_add(Duration::from_millis(50)).unwrap();
    let timeout_err = connect_with_deadline::<u32, _, _>(Some(deadline), &clock, move || {
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
        let _ = ended_tx.send(());
        Ok(99)
    })
    .unwrap_err();
    let ended = ended_rx.try_recv();
    let _ = release_tx.send(());
    assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(ended, Err(std::sync::mpsc::TryRecvError::Empty));
    let waits = WORKER_WAITS.take();
    assert_eq!(waits, [Duration::from_millis(50)], "exactly what is left");

    // 4. Connect completing before deadline returns its Ok/Err result.
    let future = clock.now().checked_add(Duration::from_secs(1)).unwrap();
    assert_eq!(
        connect_with_deadline(Some(future), &clock, || Ok(7u32)).unwrap(),
        7
    );
    let err = connect_with_deadline::<u32, _, _>(Some(future), &clock, || {
        Err(io::Error::new(io::ErrorKind::NotFound, "missing"))
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);

    // 5. Connect worker panic drops sender -> ErrorKind::Other (does not unwind caller).
    let disconnected = connect_with_deadline::<u32, _, _>(Some(future), &clock, || {
        panic!("simulated connect worker panic")
    })
    .unwrap_err();
    assert_eq!(disconnected.kind(), io::ErrorKind::Other);
}

/// Load can only lengthen a call, so one short one shows what the product does.
#[test]
fn a_blocked_connect_is_left_at_the_deadline_in_real_time() {
    const SPAN: Duration = Duration::from_millis(50);
    let is_left_in_time = |_| {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (ended, has_ended) = std::sync::mpsc::channel::<()>();
        let started = Instant::now();
        let deadline = started.checked_add(SPAN);
        let outcome =
            connect_with_deadline::<u32, _, _>(deadline, &SystemDeadlineClock, move || {
                let _ended = ended;
                let _ = released.recv_timeout(Duration::from_secs(10));
                Ok(99)
            });
        let elapsed = started.elapsed();
        // The worker has left its connect. It gives its place back right after that.
        drop(release);
        let _ = has_ended.recv();
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(elapsed >= SPAN, "{elapsed:?}");
        elapsed < Duration::from_millis(250)
    };
    assert!((0..20).any(is_left_in_time), "every connect was left late");
}

#[test]
fn request_signature_gives_the_connect_no_more_than_its_timeout() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("peer.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let timeout = Duration::from_millis(80);
    // On a slow host the timeout can pass before the wait begins. Such a call shows nothing.
    let started = Instant::now();
    let waits = loop {
        request_signature(&path, &sample_request(), Some(timeout)).unwrap_err();
        let waits = WORKER_WAITS.take();
        if !waits.is_empty() || started.elapsed() > Duration::from_secs(20) {
            break waits;
        }
    };
    drop(listener);
    assert!(matches!(waits[..], [wait] if wait <= timeout), "{waits:?}");
}

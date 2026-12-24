//! Unix domain socket client for requesting and independently verifying signed mandates.

use std::fmt;
use std::io::{self, BufReader};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use handfest_anchors::{
    verify_verifier_postconditions, AnchorError, AnchorVerifier, SignedMandate,
};
use handfest_core::ast::MandateId;
use handfest_core::cnl::{parse_mandate, try_render_canonical};
use handfest_core::evidence::EvidenceBindingError;
use handfest_core::gate::VerifiedMandate;

use crate::protocol::{
    decode_sign_response, write_frame, FrameReader, ProtocolError, SignRequest, SignResponse,
    MAX_REQUEST_FRAME_BYTES, MAX_RESPONSE_FRAME_BYTES,
};
use crate::socket::{
    remaining_until, ClientIoStream, DeadlineClock, DeadlineStreamReader, DeadlineStreamWriter,
    SystemDeadlineClock,
};
use crate::{validate_finite_timeout, TimeoutValidationError};

pub use crate::MAX_TIMEOUT;

/// Default client wait timeout in seconds while awaiting human approval.
pub const DEFAULT_CLIENT_TIMEOUT_SECS: u64 = 120;

/// Verified approval bundle returned by [`request_and_verify_signature`].
#[derive(Debug, Clone)]
pub struct VerifiedApproval {
    pub signed_mandate: SignedMandate,
    pub verified_mandate: VerifiedMandate,
    pub mandate_id: MandateId,
}

/// Structured errors returned by the approver Unix socket client.
#[derive(Debug)]
pub enum ClientError {
    Protocol(ProtocolError),
    Connect { path: String, source: io::Error },
    EmptyResponse,
    Denied { reason: String },
    DaemonError { code: String, message: String },
    VerificationFailed(String),
    EvidenceBinding(EvidenceBindingError),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(err) => write!(f, "protocol error: {err}"),
            Self::Connect { path, source } => {
                write!(f, "failed to connect to approver socket '{path}': {source}")
            }
            Self::EmptyResponse => {
                f.write_str("approver daemon closed connection without sending a response")
            }
            Self::Denied { reason } => write!(f, "signing request denied: {reason}"),
            Self::DaemonError { code, message } => {
                write!(f, "approver daemon error ({code}): {message}")
            }
            Self::VerificationFailed(detail) => {
                write!(f, "returned signed mandate failed verification: {detail}")
            }
            Self::EvidenceBinding(err) => {
                write!(f, "returned signed mandate failed verification: {err}")
            }
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(err) => Some(err),
            Self::Connect { source, .. } => Some(source),
            Self::EvidenceBinding(err) => Some(err),
            _ => None,
        }
    }
}

fn compute_request_deadline_at(
    now: Instant,
    timeout: Option<Duration>,
) -> Result<Option<Instant>, ClientError> {
    let Some(duration) = timeout else {
        return Ok(None);
    };
    let duration = validate_finite_timeout(duration).map_err(|err| match err {
        TimeoutValidationError::Zero => ClientError::Protocol(ProtocolError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "request timeout must be greater than zero",
        ))),
        TimeoutValidationError::ExceedsMax => {
            ClientError::Protocol(ProtocolError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "request timeout must not exceed {} seconds",
                    MAX_TIMEOUT.as_secs()
                ),
            )))
        }
    })?;
    // Defense in depth: even though `duration <= MAX_TIMEOUT`, Unix monotonic clocks
    // have a finite upper bound, so fail closed if `now + duration` overflows.
    now.checked_add(duration).map(Some).ok_or_else(|| {
        ClientError::Protocol(ProtocolError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "request timeout overflows monotonic clock",
        )))
    })
}

fn request_signature_on_stream_with_deadline<S: ClientIoStream, C: DeadlineClock>(
    mut stream: S,
    request: &SignRequest,
    deadline: Option<Instant>,
    clock: &C,
) -> Result<SignResponse, ClientError> {
    {
        let mut writer = DeadlineStreamWriter::with_clock(&mut stream, deadline, clock);
        write_frame(&mut writer, request, MAX_REQUEST_FRAME_BYTES)
            .map_err(ClientError::Protocol)?;
    }

    let deadline_reader = DeadlineStreamReader::with_clock(&mut stream, deadline, clock);
    let mut reader = FrameReader::new(BufReader::new(deadline_reader));
    let line = reader
        .read_frame_line(MAX_RESPONSE_FRAME_BYTES)
        .map_err(ClientError::Protocol)?
        .ok_or(ClientError::EmptyResponse)?;
    decode_sign_response(&line).map_err(ClientError::Protocol)
}

const MAX_IN_FLIGHT_CONNECT_WORKERS: usize = 16;

static IN_FLIGHT_CONNECT_WORKERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct ConnectWorkerSlot;

impl ConnectWorkerSlot {
    fn try_acquire() -> io::Result<Self> {
        use std::sync::atomic::Ordering;
        let mut current = IN_FLIGHT_CONNECT_WORKERS.load(Ordering::Acquire);
        loop {
            if current >= MAX_IN_FLIGHT_CONNECT_WORKERS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "too many timed-out socket connect attempts still in flight",
                ));
            }
            match IN_FLIGHT_CONNECT_WORKERS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectWorkerSlot {
    fn drop(&mut self) {
        IN_FLIGHT_CONNECT_WORKERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Waits for the connect worker. A test build notes the span on the waiting thread.
fn await_worker<T>(worker: &Receiver<T>, span: Duration) -> Result<T, RecvTimeoutError> {
    #[cfg(test)]
    tests::WORKER_WAITS.with_borrow_mut(|waits| waits.push(span));
    worker.recv_timeout(span)
}

fn connect_with_deadline<S, C, F>(
    deadline: Option<Instant>,
    clock: &C,
    connect_op: F,
) -> io::Result<S>
where
    S: Send + 'static,
    C: DeadlineClock,
    F: FnOnce() -> io::Result<S> + Send + 'static,
{
    let Some(deadline) = deadline else {
        return connect_op();
    };
    let _ = remaining_until(deadline, clock.now(), "connect")?;
    let slot = ConnectWorkerSlot::try_acquire()?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("handfest-unix-connect".to_string())
        .spawn(move || {
            let _slot = slot;
            let _ = tx.send(connect_op());
        })
        .map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("failed to spawn connect worker thread: {err}"),
            )
        })?;

    // Recompute remaining budget after thread creation so spawn/scheduling delay
    // cannot extend the wait past `deadline`.
    let remaining = remaining_until(deadline, clock.now(), "connect")?;
    match await_worker(&rx, remaining) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out connecting to approver socket",
        )),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other(
            "connect worker terminated before returning a result",
        )),
    }
}

pub(crate) fn connect_unix_with_deadline_for_probe(
    socket_path: &Path,
    deadline: Option<Instant>,
) -> io::Result<UnixStream> {
    connect_unix_with_deadline(socket_path, deadline, &SystemDeadlineClock)
}

fn connect_unix_with_deadline<C: DeadlineClock>(
    socket_path: &Path,
    deadline: Option<Instant>,
    clock: &C,
) -> io::Result<UnixStream> {
    let owned_path = socket_path.to_path_buf();
    connect_with_deadline(deadline, clock, move || UnixStream::connect(&owned_path))
}

fn request_signature_with_clock<S, C, F>(
    socket_path: &Path,
    request: &SignRequest,
    timeout: Option<Duration>,
    clock: &C,
    connect: F,
) -> Result<SignResponse, ClientError>
where
    S: ClientIoStream,
    C: DeadlineClock,
    F: FnOnce(&Path, Option<Instant>) -> io::Result<S>,
{
    request.validate().map_err(ClientError::Protocol)?;
    let deadline = compute_request_deadline_at(clock.now(), timeout)?;

    let stream = connect(socket_path, deadline).map_err(|source| ClientError::Connect {
        path: socket_path.display().to_string(),
        source,
    })?;

    request_signature_on_stream_with_deadline(stream, request, deadline, clock)
}

/// Sends a [`SignRequest`] to `socket_path` and returns the decoded [`SignResponse`].
pub fn request_signature(
    socket_path: &Path,
    request: &SignRequest,
    timeout: Option<Duration>,
) -> Result<SignResponse, ClientError> {
    request_signature_with_clock(
        socket_path,
        request,
        timeout,
        &SystemDeadlineClock,
        |path, deadline| connect_unix_with_deadline(path, deadline, &SystemDeadlineClock),
    )
}

/// Sends a [`SignRequest`] to `socket_path` and independently verifies any approved
/// [`SignedMandate`] against `verifier` and the requested canonical mandate/metadata.
pub fn request_and_verify_signature<V: AnchorVerifier + ?Sized>(
    socket_path: &Path,
    request: &SignRequest,
    verifier: &V,
    timeout: Option<Duration>,
) -> Result<VerifiedApproval, ClientError> {
    let expected_ast = parse_mandate(&request.mandate_text)
        .map_err(|err| ClientError::VerificationFailed(format!("invalid draft mandate: {err}")))?;
    let expected_canonical = try_render_canonical(&expected_ast)
        .map_err(|err| ClientError::VerificationFailed(format!("render error: {err}")))?;
    let expected_mandate_id = expected_ast
        .try_mandate_id()
        .map_err(|err| ClientError::VerificationFailed(format!("hash error: {err}")))?;

    match request_signature(socket_path, request, timeout)? {
        SignResponse::Approved { signed_mandate } => verify_returned_mandate(
            &signed_mandate,
            &expected_canonical,
            request,
            verifier,
            expected_mandate_id,
        ),
        SignResponse::Denied { reason } => Err(ClientError::Denied { reason }),
        SignResponse::Error { code, message } => Err(ClientError::DaemonError { code, message }),
    }
}

fn map_anchor_verification_error(err: AnchorError) -> ClientError {
    match err {
        AnchorError::EvidenceBinding(cause) => ClientError::EvidenceBinding(cause),
        other => ClientError::VerificationFailed(other.to_string()),
    }
}

fn verify_returned_mandate<V: AnchorVerifier + ?Sized>(
    signed_mandate: &SignedMandate,
    expected_canonical: &str,
    request: &SignRequest,
    verifier: &V,
    expected_mandate_id: MandateId,
) -> Result<VerifiedApproval, ClientError> {
    if signed_mandate.canonical_words != expected_canonical {
        return Err(ClientError::VerificationFailed(
            "returned canonical mandate text does not match requested mandate".to_string(),
        ));
    }
    if signed_mandate.valid_from != request.valid_from
        || signed_mandate.valid_until != request.valid_until
    {
        return Err(ClientError::VerificationFailed(
            "returned validity window does not match requested window".to_string(),
        ));
    }
    if let Some(expected_anchor) = request.anchor_id.as_deref() {
        if signed_mandate.anchor_id != expected_anchor {
            return Err(ClientError::VerificationFailed(format!(
                "returned anchor_id '{}' does not match requested '{}'",
                signed_mandate.anchor_id, expected_anchor
            )));
        }
    }
    let verified_mandate = verifier
        .verify(signed_mandate)
        .map_err(map_anchor_verification_error)?;
    verify_verifier_postconditions(signed_mandate, &verified_mandate)
        .map_err(map_anchor_verification_error)?;
    Ok(VerifiedApproval {
        signed_mandate: signed_mandate.clone(),
        verified_mandate,
        mandate_id: expected_mandate_id,
    })
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;

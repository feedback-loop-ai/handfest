//! Shared deterministic stdio test pipes, synchronization barriers and the two-hop pull request
//! chain for integration tests.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use handfest_anchors::{Ed25519Keypair, SignedMandate};
#[cfg(unix)]
use handfest_core::ast::parse_rfc3339_utc;
use handfest_core::cnl::{parse_mandate, try_render_canonical};
use handfest_core::gate::VerifiedMandate;
use handfest_mcp::{verify_mandate_chain, ToolPolicy, ToolPolicyMap};

pub(crate) struct PipeWriter {
    pub(crate) tx: mpsc::Sender<Vec<u8>>,
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tx
            .send(buf.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pipe reader closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct PipeReader {
    rx: mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.buf.len() {
            match self.rx.recv() {
                Ok(chunk) if chunk.is_empty() => continue,
                Ok(chunk) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl PipeReader {
    pub(crate) fn from_receiver(rx: mpsc::Receiver<Vec<u8>>) -> BufReader<Self> {
        BufReader::new(Self {
            rx,
            buf: Vec::new(),
            pos: 0,
        })
    }
}

pub(crate) fn mem_pipe() -> (PipeWriter, BufReader<PipeReader>) {
    let (tx, rx) = mpsc::channel();
    (PipeWriter { tx }, PipeReader::from_receiver(rx))
}

pub(crate) struct TimeoutLineReader {
    rx: mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
}

impl TimeoutLineReader {
    pub(crate) fn read_line_timeout(&mut self, timeout: Duration, context: &str) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return String::from_utf8(line).expect("valid UTF-8 JSON-RPC line");
            }
            let rem = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| panic!("timed out waiting for line: {context}"));
            let chunk = self
                .rx
                .recv_timeout(rem)
                .unwrap_or_else(|_| panic!("timed out waiting for line: {context}"));
            self.buf.extend_from_slice(&chunk);
        }
    }
}

pub(crate) fn mem_pipe_timeout() -> (PipeWriter, TimeoutLineReader) {
    let (tx, rx) = mpsc::channel();
    (
        PipeWriter { tx },
        TimeoutLineReader {
            rx,
            buf: Vec::new(),
        },
    )
}

pub(crate) struct StepWriter {
    tx: mpsc::Sender<(Vec<u8>, Option<mpsc::SyncSender<()>>)>,
}

impl StepWriter {
    pub(crate) fn send_bytes(&self, data: &[u8]) {
        self.tx.send((data.to_vec(), None)).unwrap();
    }

    pub(crate) fn send_and_sync_queued(&self, data: &[u8]) {
        let mut payload = data.to_vec();
        // Append > EVENT_CHANNEL_BOUND (64) silently-dropped notifications so the client reader
        // cannot finish sending them until the proxy loop has moved `data` into `queued_client`.
        for _ in 0..70 {
            payload.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/noop\"}\n");
        }
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.tx.send((payload, Some(ack_tx))).unwrap();
        ack_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("client reader thread drained queued frames into proxy state");
    }
}

pub(crate) struct StepReader {
    rx: mpsc::Receiver<(Vec<u8>, Option<mpsc::SyncSender<()>>)>,
    pending_ack: Option<mpsc::SyncSender<()>>,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for StepReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.buf.len() {
            if let Some(ack) = self.pending_ack.take() {
                let _ = ack.send(());
            }
            match self.rx.recv() {
                Ok((chunk, ack)) => {
                    self.pending_ack = ack;
                    if chunk.is_empty() {
                        continue;
                    }
                    self.buf = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

pub(crate) fn step_pipe() -> (StepWriter, BufReader<StepReader>) {
    let (tx, rx) = mpsc::channel();
    (
        StepWriter { tx },
        BufReader::new(StepReader {
            rx,
            pending_ack: None,
            buf: Vec::new(),
            pos: 0,
        }),
    )
}

pub(crate) struct WaitOnNthWrite<W> {
    pub(crate) inner: W,
    pub(crate) writes: usize,
    pub(crate) wait_on: usize,
    pub(crate) wait_rx: Option<mpsc::Receiver<()>>,
}

impl<W: Write> Write for WaitOnNthWrite<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if self.writes == self.wait_on {
            if let Some(rx) = self.wait_rx.take() {
                rx.recv_timeout(Duration::from_secs(2))
                    .expect("synchronization barrier before write did not fire");
            }
        }
        self.inner.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// Counts as a use of the chain fixtures in the test targets that include this module only for its
// pipes and expect no dead code.
const _: () = {
    let _ = pr_policy_map;
    let _ = build_pr_chain;
    #[cfg(unix)]
    let _ = write_pr_chain_fixtures;
};

pub(crate) fn sign_text(
    keypair: &Ed25519Keypair,
    mandate_text: &str,
    valid_from: i64,
    valid_until: i64,
) -> (SignedMandate, String) {
    let ast = parse_mandate(mandate_text).expect("mandate parses");
    let canonical = try_render_canonical(&ast).expect("mandate renders canonically");
    let mandate_id = ast.try_mandate_id().expect("mandate id").to_string();
    let signed = keypair
        .sign_mandate(&canonical, "test-ed25519", valid_from, valid_until)
        .expect("mandate signs");
    (signed, mandate_id)
}

pub(crate) fn build_pr_chain(
    root_kp: &Ed25519Keypair,
    mid_kp: &Ed25519Keypair,
    agent_kp: &Ed25519Keypair,
    valid_from: i64,
    valid_until: i64,
) -> (Vec<SignedMandate>, Vec<VerifiedMandate>) {
    let root_text = format!(
        "HANDFEST v1\n\
         FROM human \"Alice\" (key: {root})\n\
         TO agent \"Orchestrator\" (key: {mid})\n\
         DELEGATION max 2 hops\n\
         ALLOW git.pr.*\n\
         ON repo \"org/*\"\n\
         LIMIT 5 calls\n",
        root = root_kp.key_id(),
        mid = mid_kp.key_id(),
    );
    let (root_signed, root_id) = sign_text(root_kp, &root_text, valid_from, valid_until);

    let child_text = format!(
        "HANDFEST v1\n\
         PARENT {root_id}\n\
         FROM agent \"Orchestrator\" (key: {mid})\n\
         TO agent \"Worker\" (key: {agent})\n\
         DELEGATION max 0 hops\n\
         ALLOW git.pr.merge\n\
         ON repo \"org/app\"\n\
         LIMIT 2 calls\n",
        mid = mid_kp.key_id(),
        agent = agent_kp.key_id(),
    );
    let (child_signed, _) = sign_text(mid_kp, &child_text, valid_from, valid_until);
    let signed = vec![root_signed, child_signed];
    let verified = verify_mandate_chain(&signed).expect("chain verifies");
    (signed, verified)
}

pub(crate) fn pr_policy_map() -> ToolPolicyMap {
    let mut tools = BTreeMap::new();
    tools.insert(
        "merge_pr".to_string(),
        ToolPolicy {
            action: "git.pr.merge".to_string(),
            resource_kind: "repo".to_string(),
            resource_id_arg: Some("repo".to_string()),
            static_resource_id: None,
            arg_facts: BTreeMap::new(),
            static_facts: BTreeMap::new(),
        },
    );
    tools.insert(
        "close_pr".to_string(),
        ToolPolicy {
            action: "git.pr.close".to_string(),
            resource_kind: "repo".to_string(),
            resource_id_arg: Some("repo".to_string()),
            static_resource_id: None,
            arg_facts: BTreeMap::new(),
            static_facts: BTreeMap::new(),
        },
    );
    tools.insert(
        "delete_repo".to_string(),
        ToolPolicy {
            action: "git.repo.delete".to_string(),
            resource_kind: "repo".to_string(),
            resource_id_arg: Some("repo".to_string()),
            static_resource_id: None,
            arg_facts: BTreeMap::new(),
            static_facts: BTreeMap::new(),
        },
    );
    ToolPolicyMap { tools }
}

#[cfg(unix)]
pub(crate) fn write_pr_chain_fixtures(
    dir: &std::path::Path,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    Ed25519Keypair,
    Ed25519Keypair,
    Vec<SignedMandate>,
) {
    let root_path = dir.join("root.signed.json");
    let child_path = dir.join("child.signed.json");
    let policy_path = dir.join("policy.json");
    let ledger_path = dir.join("ledger.sqlite");

    let root_kp = Ed25519Keypair::generate();
    let mid_kp = Ed25519Keypair::generate();
    let agent_kp = Ed25519Keypair::generate();
    let valid_from = parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap();
    let valid_until = parse_rfc3339_utc("2027-01-01T00:00:00Z").unwrap();

    let (signed_chain, _) = build_pr_chain(&root_kp, &mid_kp, &agent_kp, valid_from, valid_until);
    fs::write(
        &root_path,
        serde_json::to_string_pretty(&signed_chain[0]).unwrap(),
    )
    .unwrap();
    fs::write(
        &child_path,
        serde_json::to_string_pretty(&signed_chain[1]).unwrap(),
    )
    .unwrap();
    fs::write(
        &policy_path,
        serde_json::to_string_pretty(&pr_policy_map()).unwrap(),
    )
    .unwrap();

    (
        root_path,
        child_path,
        policy_path,
        ledger_path,
        mid_kp,
        agent_kp,
        signed_chain,
    )
}

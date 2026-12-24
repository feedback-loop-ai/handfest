//! A limit over a period of time at the approver: the text shown is the text signed.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::thread;
use std::time::Duration;

use handfest_anchors::{AnchorRegistry, Ed25519Keypair};
use handfest_approver::client::request_and_verify_signature;
use handfest_approver::daemon::{ApproverDaemon, BoundSocket, SocketMode};
use handfest_approver::prompt::{ApprovalOutcome, ApprovalPrompt, PromptError, WysiwysPromptView};
use handfest_approver::protocol::SignRequest;

/// Approves everything and keeps what it was shown.
#[derive(Default)]
struct Approving(Vec<WysiwysPromptView>);

impl ApprovalPrompt for Approving {
    fn prompt(&mut self, view: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError> {
        self.0.push(view.clone());
        Ok(ApprovalOutcome::Approved)
    }

    fn prompt_with_timeout(
        &mut self,
        view: &WysiwysPromptView,
        _: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        self.prompt(view)
    }
}

#[test]
fn hf206_approver_signs_the_canonical_window() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = fs::canonicalize(dir.path()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = path.join("approver.sock");
    let bound = BoundSocket::bind(&socket, SocketMode::OwnerOnly).unwrap();

    let [owner, agent] = [1, 2].map(|seed| Ed25519Keypair::from_secret_bytes([seed; 32]));
    let words = |limits: &str| {
        format!(
            "HANDFEST v1\nFROM human \"owner\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT {limits}\n",
            owner.key_id(),
            agent.key_id()
        )
    };
    let draft =
        words("50.0 USD sum(resource.amount) in any 24 hours\n  AND 5 calls in any 60 minutes");
    let canonical =
        words("5 calls in any 1 hour\n  AND 50.0 USD sum(resource.amount) in any 1 day");

    // The daemon and the client only bound a hang. Nothing here depends on how long either takes.
    let limit = Duration::from_secs(60);
    let mut daemon =
        ApproverDaemon::new(owner, Approving::default(), "local-ed25519", limit).unwrap();
    let server = thread::spawn(move || {
        daemon.serve_one(bound.listener()).unwrap();
        daemon
    });
    let request = SignRequest {
        mandate_text: draft,
        valid_from: 1_760_000_000,
        valid_until: 1_760_003_600,
        anchor_id: None,
    };
    let registry = AnchorRegistry::default_registry();
    let signed = request_and_verify_signature(&socket, &request, &registry, Some(limit)).unwrap();
    assert_eq!(signed.signed_mandate.canonical_words, canonical);

    let daemon = server.join().unwrap();
    let [shown] = daemon.prompt().0.as_slice() else {
        panic!("not one prompt");
    };
    assert_eq!(shown.canonical_mandate(), canonical);
    assert_eq!(shown.mandate_id(), signed.mandate_id);
    // The whole view repeats the limits in the signed text only, and derives nothing from them.
    let view = shown.format_display();
    assert_eq!(view.matches("in any").count(), 2, "{view}");
    assert!(view.contains(&canonical), "{view}");
}

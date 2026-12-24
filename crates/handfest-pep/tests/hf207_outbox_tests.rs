//! Proofs of the HF-207 host duties: a host that dies after any step and starts again hands an
//! operation to its provider at most once, and says so where it cannot know.
#![cfg(unix)]

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Barrier;
use std::thread;

use handfest_anchors::{AnchorRevocationAuthenticator, Ed25519Keypair};
use handfest_core::ast::MandateId;
use handfest_core::cnl::parse_mandate;
use handfest_core::receipt::RefusalCode;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_ledger::SqliteLedger;
use handfest_pep::{verify_revocations, Authorization, FreshAuthorityError};
use tempfile::TempDir;

#[path = "common/outbox.rs"]
mod outbox;
use outbox::{End, HostStep, Outbox, PayloadDiffers, Prepared, Provider, HOST_STEPS};

const NOW: i64 = 1_764_000_000;

/// The text of every payload is made up.
const PAYLOAD: &str = "Dear example, your synthetic order is ready.";

/// One disposable host: its ledger, outbox, provider and key.
struct Host {
    _dir: Option<TempDir>,
    root: PathBuf,
}

impl Host {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        fs::create_dir(root.join("outbox")).unwrap();
        fs::write(root.join("commitment.key"), [0xc7; 32]).unwrap();
        let host = Self {
            _dir: Some(dir),
            root,
        };
        drop(SqliteLedger::open(host.ledger()).unwrap());
        let authenticator = AnchorRevocationAuthenticator::default_registry();
        SqliteLedger::upgrade(&host.ledger(), &authenticator).unwrap();
        host
    }

    fn ledger(&self) -> PathBuf {
        self.root.join("ledger.sqlite")
    }

    fn outbox(&self) -> Outbox {
        Outbox::new(&self.root.join("outbox"), &self.ledger(), NOW)
    }

    fn prepared(&self, resource: &str) -> Prepared {
        let owner = Ed25519Keypair::from_secret_bytes([1; 32]);
        let actor = Ed25519Keypair::from_secret_bytes([2; 32]);
        let words = format!(
            "HANDFEST v1\nFROM org \"acme\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW mail.send\nON mailbox \"ops-*\"\nLIMIT 1 call\n",
            owner.key_id(),
            actor.key_id()
        );
        let grant = owner.sign_mandate(&words, "local-ed25519", NOW - 100, NOW + 100);
        Prepared {
            identity: "mail-0001".to_string(),
            grant: grant.unwrap(),
            resource: resource.to_string(),
            payload: PAYLOAD.to_string(),
            key_file: self.root.join("commitment.key"),
        }
    }

    fn run(&self) -> End {
        self.outbox().run(&self.prepared("ops-main"), &|_| {})
    }

    /// Runs the host in a process of its own, which dies right after `step`.
    fn die_after(&self, step: HostStep) {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "hf207_host_child", "--nocapture"])
            .env("HF207_HOST", &self.root)
            .env("HF207_DIE_AFTER", format!("{step:?}"))
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.signal(), Some(6), "{step:?}: {printed}");
    }

    fn revoke(&self) {
        let grant = parse_mandate(&self.prepared("ops-main").grant.canonical_words).unwrap();
        let target = RevocationTarget::Mandate(grant.mandate_id());
        let ast = RevocationAst::new(grant.from().clone(), target, NOW, None).unwrap();
        let words = render_canonical_revocation(&ast);
        let signed = Ed25519Keypair::from_secret_bytes([1; 32])
            .sign_revocation(&words, "local-ed25519", NOW - 100, NOW + 100)
            .unwrap();
        let verified = verify_revocations(std::slice::from_ref(&signed)).unwrap();
        for (_, revocation) in verified.iter() {
            let mut ledger = self.outbox().open();
            ledger
                .record_revocation(revocation, &signed.signature_hex)
                .unwrap();
        }
    }

    fn calls(&self) -> Vec<String> {
        Provider::beside(&self.ledger()).calls()
    }

    /// The operation has one permit and one charge, whatever became of its handoff.
    #[track_caller]
    fn assert_one_charge(&self) {
        let ledger = SqliteLedger::open_read_only(self.ledger()).unwrap();
        let audit = ledger.audit_full_snapshot(None, false).unwrap();
        let counts = (audit.verified_receipts, audit.identified_operations);
        assert_eq!(counts, (1, 1));
        let calls: Vec<u64> = audit.coverage.calls.iter().map(|one| one.stored).collect();
        assert_eq!(calls, [1]);
    }
}

/// Runs in a child process, which dies after the step that its environment names.
#[test]
fn hf207_host_child() {
    let Some(root) = std::env::var_os("HF207_HOST") else {
        return;
    };
    let step = std::env::var("HF207_DIE_AFTER").unwrap();
    let host = Host {
        _dir: None,
        root: PathBuf::from(root),
    };
    let end = host.outbox().run(&host.prepared("ops-main"), &|reached| {
        if format!("{reached:?}") == step {
            std::process::abort();
        }
    });
    panic!("the host outlived {step}: {end:?}");
}

fn sent() -> String {
    MandateId::sha256(PAYLOAD.as_bytes()).to_string()
}

#[test]
fn hf207_dead_host_hands_off_at_most_once() {
    for step in HOST_STEPS {
        let host = Host::new();
        host.die_after(step);
        for _restart in 0..2 {
            let end = host.run();
            let calls = match step {
                HostStep::Prepared
                | HostStep::Authorized
                | HostStep::Noted
                | HostStep::Authority
                | HostStep::Answered => {
                    let expected = format!("accepted {}", sent());
                    assert!(
                        matches!(&end, End::Answered(answer) if *answer == expected),
                        "{step:?}: {end:?}"
                    );
                    1
                }
                // The host cannot tell these two apart, so it sends neither again.
                HostStep::Claimed | HostStep::Sent => {
                    assert!(matches!(end, End::Unknown), "{step:?}: {end:?}");
                    usize::from(step == HostStep::Sent)
                }
            };
            assert_eq!(host.calls(), vec![sent(); calls], "{step:?}");
            host.assert_one_charge();
        }
    }
}

/// A revocation that comes before the fresh check stops the handoff, although the permit stands.
#[test]
fn hf207_revocation_before_the_fresh_check_stops_the_handoff() {
    for step in [HostStep::Authorized, HostStep::Noted, HostStep::Authority] {
        let host = Host::new();
        host.die_after(step);
        host.revoke();
        for _restart in 0..2 {
            let end = host.run();
            assert!(
                matches!(
                    end,
                    End::Withheld(FreshAuthorityError::Refused {
                        code: RefusalCode::RevokedMandate,
                        ..
                    })
                ),
                "{step:?}: {end:?}"
            );
        }
        assert!(host.calls().is_empty());
        host.assert_one_charge();
    }
}

#[test]
fn hf207_denied_operation_is_never_claimed() {
    let host = Host::new();
    let outside = host.prepared("private");
    for _restart in 0..2 {
        let end = host.outbox().run(&outside, &|_| {});
        assert!(matches!(end, End::Denied), "{end:?}");
    }
    assert!(host.calls().is_empty());
    assert!(!host.root.join("outbox/claim").exists());
}

/// Two retries both hold fresh authority. Only the claim keeps them from sending twice.
#[test]
fn hf207_two_claimants_send_once() {
    let host = Host::new();
    host.die_after(HostStep::Noted);
    let (outbox, start) = (&host.outbox(), &Barrier::new(2));
    let ledger = &host.ledger();
    let claimed = thread::scope(|scope| {
        let claimants = [0, 1].map(|_| {
            scope.spawn(move || {
                let mut own = outbox.open();
                let Authorization::Replayed(record) = outbox.authorize(&mut own) else {
                    panic!("the first host has decided");
                };
                let authority = outbox.fresh_authority(&mut own, &record).unwrap();
                start.wait();
                let claim = outbox.claim(authority, PAYLOAD.as_bytes()).unwrap();
                claim
                    .map(|claim| Provider::beside(ledger).send(claim))
                    .is_some()
            })
        });
        claimants.map(|one| one.join().unwrap())
    });
    assert_ne!(claimed[0], claimed[1]);
    assert_eq!(host.calls(), [sent()]);
    // The winner died before it kept the answer.
    assert!(matches!(host.run(), End::Unknown));
    assert_eq!(host.calls(), [sent()]);
}

/// A run that finds the handoff claimed between its authority and its own claim sends nothing.
#[test]
fn hf207_late_claimant_sends_nothing() {
    let host = Host::new();
    let end = host.outbox().run(&host.prepared("ops-main"), &|reached| {
        if reached == HostStep::Authority {
            fs::write(host.root.join("outbox/claim"), b"another host").unwrap();
        }
    });
    assert!(matches!(end, End::ClaimedElsewhere), "{end:?}");
    assert!(host.calls().is_empty());
}

/// Bytes other than those that were committed to are refused before anything is claimed.
#[test]
fn hf207_other_bytes_are_not_claimed() {
    let host = Host::new();
    let outbox = host.outbox();
    outbox.prepare(&host.prepared("ops-main"));
    let Authorization::Permitted(authority) = outbox.authorize(&mut outbox.open()) else {
        panic!("the request is within the grant");
    };
    let refused = outbox.claim(authority, b"Dear example, something else.");
    assert_eq!(refused.err(), Some(PayloadDiffers));
    assert!(!host.root.join("outbox/claim").exists());
}

/// The outbox names the file of the key and does not hold the key.
#[test]
fn hf207_outbox_keeps_a_reference_to_the_key() {
    let host = Host::new();
    host.outbox().prepare(&host.prepared("ops-main"));
    let kept = fs::read_to_string(host.root.join("outbox/prepared")).unwrap();
    assert!(kept.contains("commitment.key"));
    for form in ["c7c7", "199,199", "x8fHx8"] {
        assert!(!kept.contains(form), "{form}");
    }
}

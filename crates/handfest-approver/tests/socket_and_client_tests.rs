//! Security tests for `BoundSocket` permissions/symlinks/stale cleanup and client verification.

#![cfg(unix)]

use std::fs;
use std::io::{self, BufReader, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use handfest_anchors::{
    sign_mandate_with, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair, SignedMandate,
};
use handfest_approver::client::{request_and_verify_signature, request_signature, ClientError};
use handfest_approver::daemon::{BoundSocket, DaemonError, SocketMode};
use handfest_approver::protocol::{
    write_frame, FrameReader, ProtocolError, SignRequest, SignResponse, ERR_TIMEOUT,
    MAX_FRAME_BYTES,
};
use handfest_core::ast::KeyId;
use handfest_core::cnl::{parse_mandate, try_render_canonical};
use handfest_core::gate::VerifiedMandate;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

/// Real time after which a peer gives up on a client that never returns.
const PATIENCE: Duration = Duration::from_secs(10);

fn draft_for(from_key: &KeyId) -> String {
    let agent = KeyId::new("ed25519", "c".repeat(64)).unwrap();
    format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {from_key})\nTO agent \"Bot\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
    )
}

fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::TempDir::new().unwrap();
    let canonical = fs::canonicalize(dir.path()).unwrap();
    fs::set_permissions(&canonical, fs::Permissions::from_mode(0o700)).unwrap();
    (dir, canonical)
}

#[test]
fn bound_socket_enforces_permissions_symlink_safety_and_stale_cleanup() {
    let (_dir, dir_path) = canonical_tempdir();
    let safe_dir = dir_path.join("restricted");
    fs::create_dir(&safe_dir).unwrap();
    fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. OwnerOnly enforces 0600 on socket and cleans up on drop.
    let sock_path = safe_dir.join("approver.sock");
    {
        let bound = BoundSocket::bind(&sock_path, SocketMode::OwnerOnly).unwrap();
        let mode = fs::symlink_metadata(&sock_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
        assert!(matches!(
            BoundSocket::bind(&sock_path, SocketMode::OwnerOnly).unwrap_err(),
            DaemonError::SocketAlreadyActive(_)
        ));
        drop(bound);
    }
    assert!(!sock_path.exists());

    // 2. Stale socket (left behind without listener) is safely cleaned up. This one never listens:
    // a closed listener stays reachable while the child of a neighbouring test still holds a copy.
    let stale = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    rustix::net::bind(&stale, &SocketAddrUnix::new(&sock_path).unwrap()).unwrap();
    assert!(sock_path.exists());
    {
        let _bound = BoundSocket::bind(&sock_path, SocketMode::OwnerOnly).unwrap();
    }
    drop(stale);

    // 3. Symlink at socket path is refused without unlinking target.
    let victim = safe_dir.join("victim.txt");
    fs::write(&victim, "keep").unwrap();
    let link_sock = safe_dir.join("link.sock");
    symlink(&victim, &link_sock).unwrap();
    assert!(matches!(
        BoundSocket::bind(&link_sock, SocketMode::OwnerOnly).unwrap_err(),
        DaemonError::SymlinkRejected(_)
    ));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");

    // 4. Existing regular file at socket path is refused without deleting it.
    assert!(matches!(
        BoundSocket::bind(&victim, SocketMode::OwnerOnly).unwrap_err(),
        DaemonError::PathExistsNotSocket(_)
    ));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");

    // 5. Symlinked parent directory is refused.
    let link_dir = dir_path.join("link_dir");
    symlink(&safe_dir, &link_dir).unwrap();
    assert!(matches!(
        BoundSocket::bind(&link_dir.join("s.sock"), SocketMode::OwnerOnly).unwrap_err(),
        DaemonError::SymlinkRejected(_)
    ));

    // 6. Overly permissive parent directory rejected for OwnerOnly; 0750 allowed for GroupControlled.
    let group_dir = dir_path.join("group_dir");
    fs::create_dir(&group_dir).unwrap();
    fs::set_permissions(&group_dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        BoundSocket::bind(&group_dir.join("s.sock"), SocketMode::OwnerOnly).unwrap_err(),
        DaemonError::InsecureParentPermissions { mode: 0o750, .. }
    ));
    {
        let group_sock = group_dir.join("s.sock");
        let _bound = BoundSocket::bind(&group_sock, SocketMode::GroupControlled).unwrap();
        let mode = fs::symlink_metadata(&group_sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o660);
    }
    fs::set_permissions(&group_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        BoundSocket::bind(&group_dir.join("s.sock"), SocketMode::GroupControlled).unwrap_err(),
        DaemonError::InsecureParentPermissions { mode: 0o755, .. }
    ));
}

#[test]
fn client_rejects_tampered_mismatched_and_empty_responses_from_rogue_socket() {
    let dir = tempfile::TempDir::new().unwrap();
    let kp = Ed25519Keypair::from_secret_bytes([0x77; 32]);
    let draft = draft_for(&kp.key_id());
    let canonical = try_render_canonical(&parse_mandate(&draft).unwrap()).unwrap();
    let req = SignRequest {
        mandate_text: draft,
        valid_from: 100,
        valid_until: 200,
        anchor_id: Some("expected-anchor".to_string()),
    };

    // Case 1: tampered signature.
    let mut tampered = sign_mandate_with(&kp, &canonical, "expected-anchor", 100, 200).unwrap();
    tampered.signature_hex = "00".repeat(64);
    let sock1 = dir.path().join("rogue1.sock");
    let l1 = UnixListener::bind(&sock1).unwrap();
    let t1 = thread::spawn(move || {
        let (stream, _) = l1.accept().unwrap();
        let mut r = FrameReader::new(BufReader::new(&stream));
        let _ = r.read_frame_line(MAX_FRAME_BYTES).unwrap();
        let mut w = &stream;
        write_frame(
            &mut w,
            &SignResponse::Approved {
                signed_mandate: tampered,
            },
            MAX_FRAME_BYTES,
        )
        .unwrap();
    });
    assert!(matches!(
        request_and_verify_signature(
            &sock1,
            &req,
            &AnchorRegistry::default_registry(),
            Some(Duration::from_secs(5))
        )
        .unwrap_err(),
        ClientError::VerificationFailed(_)
    ));
    t1.join().unwrap();

    // Case 2: validly signed but mismatched anchor_id.
    let wrong_anchor = sign_mandate_with(&kp, &canonical, "other-anchor", 100, 200).unwrap();
    let sock2 = dir.path().join("rogue2.sock");
    let l2 = UnixListener::bind(&sock2).unwrap();
    let t2 = thread::spawn(move || {
        let (stream, _) = l2.accept().unwrap();
        let mut r = FrameReader::new(BufReader::new(&stream));
        let _ = r.read_frame_line(MAX_FRAME_BYTES).unwrap();
        let mut w = &stream;
        write_frame(
            &mut w,
            &SignResponse::Approved {
                signed_mandate: wrong_anchor,
            },
            MAX_FRAME_BYTES,
        )
        .unwrap();
    });
    assert!(matches!(
        request_and_verify_signature(
            &sock2,
            &req,
            &AnchorRegistry::default_registry(),
            Some(Duration::from_secs(5))
        )
        .unwrap_err(),
        ClientError::VerificationFailed(_)
    ));
    t2.join().unwrap();

    // Case 3: immediate close -> EmptyResponse.
    let sock3 = dir.path().join("rogue3.sock");
    let l3 = UnixListener::bind(&sock3).unwrap();
    let t3 = thread::spawn(move || {
        let (stream, _) = l3.accept().unwrap();
        let mut r = FrameReader::new(BufReader::new(&stream));
        let _ = r.read_frame_line(MAX_FRAME_BYTES).unwrap();
    });
    assert!(matches!(
        request_and_verify_signature(
            &sock3,
            &req,
            &AnchorRegistry::default_registry(),
            Some(Duration::from_secs(5))
        )
        .unwrap_err(),
        ClientError::EmptyResponse
    ));
    t3.join().unwrap();
}

#[test]
fn bound_socket_rejects_bad_paths_and_daemon_new_rejects_bad_config() {
    let (_dir, dir_path) = canonical_tempdir();
    let regular_file = dir_path.join("not_a_dir");
    fs::write(&regular_file, "file").unwrap();

    assert!(matches!(
        BoundSocket::bind(std::path::Path::new(""), SocketMode::OwnerOnly).unwrap_err(),
        DaemonError::InvalidConfig(_)
    ));
    assert!(matches!(
        BoundSocket::bind(
            std::path::Path::new("/tmp/bad\n.sock"),
            SocketMode::OwnerOnly
        )
        .unwrap_err(),
        DaemonError::InvalidConfig(_)
    ));
    assert!(matches!(
        BoundSocket::bind(&regular_file.join("s.sock"), SocketMode::OwnerOnly).unwrap_err(),
        DaemonError::NotADirectory(_)
    ));

    let kp = Ed25519Keypair::from_secret_bytes([0x78; 32]);
    let prompt = handfest_approver::prompt::TtyPrompt::new(std::io::Cursor::new(b""), Vec::new());
    let zero_timeout = handfest_approver::daemon::ApproverDaemon::new(
        kp.clone(),
        prompt,
        "local-ed25519",
        Duration::ZERO,
    )
    .unwrap_err();
    assert!(matches!(zero_timeout, DaemonError::InvalidConfig(_)));
    assert!(zero_timeout.to_string().contains("timeout"));

    let prompt2 = handfest_approver::prompt::TtyPrompt::new(std::io::Cursor::new(b""), Vec::new());
    let bad_anchor =
        handfest_approver::daemon::ApproverDaemon::new(kp, prompt2, "", Duration::from_secs(5))
            .unwrap_err();
    assert!(matches!(bad_anchor, DaemonError::InvalidConfig(_)));
}

#[test]
fn client_rejects_mismatched_mandate_window_bad_draft_and_missing_socket() {
    let dir = tempfile::TempDir::new().unwrap();
    let kp = Ed25519Keypair::from_secret_bytes([0x79; 32]);
    let draft = draft_for(&kp.key_id());
    let canonical = try_render_canonical(&parse_mandate(&draft).unwrap()).unwrap();
    let req = SignRequest {
        mandate_text: draft.clone(),
        valid_from: 100,
        valid_until: 200,
        anchor_id: None,
    };

    // Local invalid draft fails before connecting.
    let bad_draft_req = SignRequest {
        mandate_text: "HANDFEST v1\nBROKEN\n".to_string(),
        valid_from: 100,
        valid_until: 200,
        anchor_id: None,
    };
    assert!(matches!(
        request_and_verify_signature(
            &dir.path().join("never.sock"),
            &bad_draft_req,
            &AnchorRegistry::default_registry(),
            Some(Duration::from_secs(1)),
        )
        .unwrap_err(),
        ClientError::VerificationFailed(_)
    ));

    // Missing socket -> ClientError::Connect.
    assert!(matches!(
        request_and_verify_signature(
            &dir.path().join("missing.sock"),
            &req,
            &AnchorRegistry::default_registry(),
            Some(Duration::from_secs(1)),
        )
        .unwrap_err(),
        ClientError::Connect { .. }
    ));

    // Mismatched validity window from rogue socket -> VerificationFailed.
    let wrong_window = sign_mandate_with(&kp, &canonical, "local-ed25519", 100, 999).unwrap();
    let sock_w = dir.path().join("wrong_window.sock");
    let lw = UnixListener::bind(&sock_w).unwrap();
    let tw = thread::spawn(move || {
        let (stream, _) = lw.accept().unwrap();
        let mut r = FrameReader::new(BufReader::new(&stream));
        let _ = r.read_frame_line(MAX_FRAME_BYTES).unwrap();
        let mut w = &stream;
        write_frame(
            &mut w,
            &SignResponse::Approved {
                signed_mandate: wrong_window,
            },
            MAX_FRAME_BYTES,
        )
        .unwrap();
    });
    assert!(matches!(
        request_and_verify_signature(
            &sock_w,
            &req,
            &AnchorRegistry::default_registry(),
            Some(Duration::from_secs(5)),
        )
        .unwrap_err(),
        ClientError::VerificationFailed(_)
    ));
    tw.join().unwrap();

    // Mismatched canonical mandate text from rogue socket -> VerificationFailed.
    let other_agent = KeyId::new("ed25519", "d".repeat(64)).unwrap();
    let other_draft = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {})\nTO agent \"Other\" (key: {other_agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/other\"\n",
        kp.key_id()
    );
    let other_canonical = try_render_canonical(&parse_mandate(&other_draft).unwrap()).unwrap();
    let swapped = sign_mandate_with(&kp, &other_canonical, "local-ed25519", 100, 200).unwrap();
    let sock_m = dir.path().join("swapped.sock");
    let lm = UnixListener::bind(&sock_m).unwrap();
    let tm = thread::spawn(move || {
        let (stream, _) = lm.accept().unwrap();
        let mut r = FrameReader::new(BufReader::new(&stream));
        let _ = r.read_frame_line(MAX_FRAME_BYTES).unwrap();
        let mut w = &stream;
        write_frame(
            &mut w,
            &SignResponse::Approved {
                signed_mandate: swapped,
            },
            MAX_FRAME_BYTES,
        )
        .unwrap();
    });
    assert!(matches!(
        request_and_verify_signature(
            &sock_m,
            &req,
            &AnchorRegistry::default_registry(),
            Some(Duration::from_secs(5)),
        )
        .unwrap_err(),
        ClientError::VerificationFailed(_)
    ));
    tm.join().unwrap();
}

#[test]
fn bound_socket_rejects_symlinked_and_non_sticky_world_writable_ancestors() {
    let (_dir, dir_path) = canonical_tempdir();

    // 1. Symlinked ancestor (`/tmp/.../link/sub/approver.sock`) must be rejected.
    let real_parent = dir_path.join("real");
    let real_sub = real_parent.join("sub");
    fs::create_dir_all(&real_sub).unwrap();
    fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&real_sub, fs::Permissions::from_mode(0o700)).unwrap();

    let link_ancestor = dir_path.join("link");
    symlink(&real_parent, &link_ancestor).unwrap();
    assert!(matches!(
        BoundSocket::bind(
            &link_ancestor.join("sub").join("approver.sock"),
            SocketMode::OwnerOnly,
        )
        .unwrap_err(),
        DaemonError::SymlinkRejected(_)
    ));

    // 2. Non-sticky 0777 ancestor (`/tmp/.../world/sub/approver.sock`) must be rejected
    // even when immediate parent `sub` is strictly 0700.
    let world_ancestor = dir_path.join("world");
    let world_sub = world_ancestor.join("sub");
    fs::create_dir_all(&world_sub).unwrap();
    fs::set_permissions(&world_ancestor, fs::Permissions::from_mode(0o777)).unwrap();
    fs::set_permissions(&world_sub, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        BoundSocket::bind(&world_sub.join("approver.sock"), SocketMode::OwnerOnly).unwrap_err(),
        DaemonError::InsecureParentPermissions { mode: 0o777, .. }
    ));

    // 3. Sticky 1777 ancestor (like `/tmp`) with a strict 0700 immediate parent is allowed.
    let sticky_ancestor = dir_path.join("sticky");
    let sticky_sub = sticky_ancestor.join("sub");
    fs::create_dir_all(&sticky_sub).unwrap();
    fs::set_permissions(&sticky_ancestor, fs::Permissions::from_mode(0o1777)).unwrap();
    fs::set_permissions(&sticky_sub, fs::Permissions::from_mode(0o700)).unwrap();
    let _bound = BoundSocket::bind(&sticky_sub.join("approver.sock"), SocketMode::OwnerOnly)
        .expect("sticky ancestor with 0700 immediate parent should bind");
}

#[test]
fn client_enforces_verify_verifier_postconditions_against_buggy_verifier() {
    struct BuggyAnchorVerifier {
        inner: AnchorRegistry,
    }

    impl AnchorVerifier for BuggyAnchorVerifier {
        fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
            let mut vm = self.inner.verify(signed)?;
            // Buggy verifier returns a mismatched anchor_id in the proof.
            vm.proof.anchor_id = "forged-anchor-id".to_string();
            Ok(vm)
        }
    }

    let dir = tempfile::TempDir::new().unwrap();
    let kp = Ed25519Keypair::from_secret_bytes([0x7a; 32]);
    let draft = draft_for(&kp.key_id());
    let canonical = try_render_canonical(&parse_mandate(&draft).unwrap()).unwrap();
    let req = SignRequest {
        mandate_text: draft,
        valid_from: 100,
        valid_until: 200,
        anchor_id: Some("local-ed25519".to_string()),
    };
    let valid_signed = sign_mandate_with(&kp, &canonical, "local-ed25519", 100, 200).unwrap();

    let sock = dir.path().join("buggy_verifier.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut r = FrameReader::new(BufReader::new(&stream));
        let _ = r.read_frame_line(MAX_FRAME_BYTES).unwrap();
        let mut w = &stream;
        write_frame(
            &mut w,
            &SignResponse::Approved {
                signed_mandate: valid_signed,
            },
            MAX_FRAME_BYTES,
        )
        .unwrap();
    });

    let buggy = BuggyAnchorVerifier {
        inner: AnchorRegistry::default_registry(),
    };
    let err = request_and_verify_signature(&sock, &req, &buggy, Some(Duration::from_secs(5)))
        .unwrap_err();
    server.join().unwrap();
    assert!(matches!(err, ClientError::VerificationFailed(_)));
}

#[test]
fn client_enforces_overall_request_deadline_against_slow_drip_peer() {
    let (_dir, dir_path) = canonical_tempdir();
    let kp = Ed25519Keypair::from_secret_bytes([0x7b; 32]);
    let req = SignRequest {
        mandate_text: draft_for(&kp.key_id()),
        valid_from: 100,
        valid_until: 200,
        anchor_id: None,
    };

    // Zero timeout must fail closed immediately with a timeout error.
    let zero_err =
        request_signature(&dir_path.join("unused.sock"), &req, Some(Duration::ZERO)).unwrap_err();
    assert!(matches!(
        zero_err,
        ClientError::Protocol(ProtocolError::Io(ref io_err))
            if io_err.kind() == io::ErrorKind::TimedOut
    ));

    // Load can only lengthen a call, so one short one shows how long the client waits. The exact
    // bound is asserted on a controlled clock in `client.rs`.
    let sock = dir_path.join("slow_drip_peer.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let is_in_time = |_| beside_dripping_peer(&listener, &sock, &req) < Duration::from_millis(200);
    assert!((0..20).any(is_in_time), "every call outlived its 80ms");
}

/// Real time that a request with 80ms takes beside a peer that drips one byte every 25ms and never
/// ends its line, so that each single read is in time and only the overall deadline ends it.
fn beside_dripping_peer(listener: &UnixListener, sock: &Path, req: &SignRequest) -> Duration {
    let serve = || {
        let (mut stream, _) = listener.accept().unwrap();
        {
            let mut r = FrameReader::new(BufReader::new(&stream));
            let _ = r.read_frame_line(MAX_FRAME_BYTES).unwrap();
        }
        let started = Instant::now();
        while started.elapsed() < PATIENCE {
            if stream.write_all(b"x").is_err() {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        false
    };
    let (elapsed, err, has_hung_up) = thread::scope(|scope| {
        let server = scope.spawn(serve);
        let started = Instant::now();
        let err = request_signature(sock, req, Some(Duration::from_millis(80))).unwrap_err();
        (started.elapsed(), err, server.join().unwrap())
    });
    assert!(has_hung_up, "the client must leave a peer that still sends");
    match err {
        ClientError::Protocol(ref perr) => {
            assert_eq!(perr.error_code(), ERR_TIMEOUT);
            assert!(
                matches!(
                    perr,
                    ProtocolError::Io(io_err)
                        if matches!(io_err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
                ),
                "expected TimedOut/WouldBlock protocol error, got {perr:?}"
            );
        }
        other => panic!("expected timeout protocol error, got {other:?}"),
    }
    elapsed
}

#[test]
fn client_shared_deadline_bounds_silent_peer_write_plus_read() {
    let (_dir, dir_path) = canonical_tempdir();
    let kp = Ed25519Keypair::from_secret_bytes([0x7c; 32]);
    let req = SignRequest {
        mandate_text: draft_for(&kp.key_id()),
        valid_from: 100,
        valid_until: 200,
        anchor_id: None,
    };

    // Load can only lengthen a call, so one short one shows how long the client waits.
    let sock = dir_path.join("silent_peer.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let mut calls = 0..20;
    let is_in_time =
        calls.any(|_| beside_silent_peer(&listener, &sock, &req) < Duration::from_millis(200));
    assert!(is_in_time, "every call outlived the shared 80ms budget");
}

/// Real time that a request with 80ms takes beside a peer that neither reads nor responds.
fn beside_silent_peer(listener: &UnixListener, sock: &Path, req: &SignRequest) -> Duration {
    let (returned, client_return) = std::sync::mpsc::channel::<()>();
    let (elapsed, err, was_held) = thread::scope(|scope| {
        let server = scope.spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            // Holds the connection open until the client is back.
            client_return.recv_timeout(PATIENCE).is_ok()
        });
        let started = Instant::now();
        let err = request_signature(sock, req, Some(Duration::from_millis(80))).unwrap_err();
        let elapsed = started.elapsed();
        let _ = returned.send(());
        (elapsed, err, server.join().unwrap())
    });
    assert!(was_held, "the client must leave a peer that still holds");
    match err {
        ClientError::Protocol(ref perr) => {
            assert_eq!(perr.error_code(), ERR_TIMEOUT);
            assert!(matches!(
                perr,
                ProtocolError::Io(io_err)
                    if matches!(io_err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
            ));
        }
        other => panic!("expected timeout protocol error, got {other:?}"),
    }
    elapsed
}

#[test]
fn client_rejects_overflowing_timeout_without_hanging() {
    let (_dir, dir_path) = canonical_tempdir();
    let kp = Ed25519Keypair::from_secret_bytes([0x7d; 32]);
    let req = SignRequest {
        mandate_text: draft_for(&kp.key_id()),
        valid_from: 100,
        valid_until: 200,
        anchor_id: None,
    };

    // Drops every connection that reaches it, so an accepted timeout shows and never waits.
    let sock = dir_path.join("unused.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let is_done = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&is_done);
    let server = thread::spawn(move || {
        let mut reached = 0;
        loop {
            // The last look follows the end of every request.
            let is_last = done.load(Ordering::SeqCst);
            while listener.accept().is_ok() {
                reached += 1;
            }
            if is_last {
                return reached;
            }
            thread::sleep(Duration::from_millis(1));
        }
    });

    let (mut errors, mut were_quick) = (Vec::new(), true);
    for huge_timeout in [
        Duration::MAX,
        Duration::from_secs(1 << 54),
        handfest_approver::MAX_TIMEOUT
            .checked_add(Duration::from_secs(1))
            .unwrap(),
    ] {
        // Load can only lengthen a call, so one short one shows that it does not wait.
        let is_quick = (0..20).any(|_| {
            let started = Instant::now();
            let err = request_signature(&sock, &req, Some(huge_timeout)).unwrap_err();
            let elapsed = started.elapsed();
            errors.push((huge_timeout, err));
            elapsed < Duration::from_millis(200)
        });
        were_quick &= is_quick;
    }
    is_done.store(true, Ordering::SeqCst);
    let reached = server.join().unwrap();
    assert_eq!(reached, 0, "a refused timeout never connects");
    assert!(were_quick, "every refusal of a timeout was late");
    for (huge_timeout, err) in errors {
        assert!(
            matches!(
                err,
                ClientError::Protocol(ProtocolError::Io(ref io_err))
                    if io_err.kind() == io::ErrorKind::InvalidInput
            ),
            "expected InvalidInput on timeout {huge_timeout:?}, got {err:?}"
        );
    }
}

#[test]
fn client_enforces_deadline_when_listener_backlog_is_full() {
    let (_dir, dir_path) = canonical_tempdir();
    let kp = Ed25519Keypair::from_secret_bytes([0x7e; 32]);
    let req = SignRequest {
        mandate_text: draft_for(&kp.key_id()),
        valid_from: 100,
        valid_until: 200,
        anchor_id: None,
    };

    // Load can only lengthen a call, so one short one shows how long the client waits.
    let is_in_time = |call| {
        let sock = dir_path.join(format!("full_backlog_{call}.sock"));
        beside_full_backlog(&sock, &req) < Duration::from_millis(250)
    };
    assert!((0..20).any(is_in_time), "every call outlived its 60ms");
}

/// Real time that a request with 60ms takes beside a listener that accepts nothing more.
fn beside_full_backlog(sock: &Path, req: &SignRequest) -> Duration {
    let listener = UnixListener::bind(sock).unwrap();
    // Each queued connection stays in the backlog after its client end was closed. A connect that
    // must not block tells when no further one fits.
    let address = SocketAddrUnix::new(sock).unwrap();
    let is_full = || {
        let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
        let kind = SocketType::STREAM;
        let client = rustix::net::socket_with(AddressFamily::UNIX, kind, flags, None).unwrap();
        match rustix::net::connect(&client, &address) {
            // A refusal means that the listener is gone.
            Ok(()) | Err(rustix::io::Errno::CONNREFUSED) => false,
            Err(rustix::io::Errno::AGAIN) => true,
            Err(err) => panic!("backlog refused a connection: {err}"),
        }
    };
    let queued = (0..8192).take_while(|_| !is_full()).count();
    assert!(queued > 0 && is_full(), "the backlog took {queued}");

    // The listener closes when the client is back, which also ends its blocked connect.
    let (returned, client_return) = std::sync::mpsc::channel::<()>();
    let holder = thread::spawn(move || {
        let is_back = client_return.recv_timeout(PATIENCE).is_ok();
        drop(listener);
        is_back
    });
    let started = Instant::now();
    let err = request_signature(sock, req, Some(Duration::from_millis(60))).unwrap_err();
    let elapsed = started.elapsed();
    let still_full = is_full();
    let _ = returned.send(());
    assert!(holder.join().unwrap(), "the client must leave first");
    assert!(still_full, "the client must leave a backlog that is full");
    assert!(
        matches!(
            err,
            ClientError::Connect { ref source, .. } if source.kind() == io::ErrorKind::TimedOut
        ),
        "expected ClientError::Connect(TimedOut) on full backlog, got {err:?}"
    );
    elapsed
}

#[expect(
    dead_code,
    reason = "the cutoff cases in this shared test fixture run in the CLI unit and integration targets"
)]
#[path = "../../handfest-anchors/tests/verified_evidence/shared_fixtures.rs"]
mod shared_fixtures;

use crate::shared_fixtures::cargo_artifacts::{
    collect_rlib_dirs, current_test_unit, find_profile_dir, fixture_rlib_for_test,
    write_build_fingerprint, write_build_rlib, write_fingerprint, write_synthetic_rlib, Layout,
    TestUnit,
};

mod hf107_approver {
    use super::*;
    use std::collections::BTreeMap;
    use std::error::Error as StdError;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};

    use handfest_anchors::{
        attach_mandate_evidence, authenticate_mandate_evidence, format_fido2_ed25519_key_id,
        signing_payload, verify_fido2_ed25519, SignedRevocation, DEFAULT_FIDO2_RP_ID,
    };
    use handfest_core::ast::{ActionPat, ActorDecl, HandfestAstBuilder, ResourceSel, Scalar};
    use handfest_core::cnl::render_canonical;
    use handfest_core::evidence::{
        check_mandate_binding, AuthenticatedClaims, CheckedMandateEnvelopeView, ClaimSource,
        ClaimedProperty, EnvelopeProofView, EvidenceBindingError, EvidenceDecision,
        EvidenceRequirement, EvidenceStatus, VerifiedProperties,
    };
    use handfest_core::gate::VerifiedRevocation;
    use handfest_core::{ActorKind, AssuranceLevel};

    use crate::shared_fixtures::{
        authenticate_issuer_statement, build_fido2_assertion_hex, sign_issuer_statement,
        IssuerStatementPurpose,
    };

    const FROM_TS: i64 = 1_795_540_000;
    const UNTIL_TS: i64 = 1_795_550_000;

    fn kp(seed: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_secret_bytes([seed; 32])
    }

    fn reviewed_attrs() -> BTreeMap<String, Scalar> {
        BTreeMap::from([("reviewed".to_string(), Scalar::Bool(true))])
    }

    fn make_fido_pair(fido: &Ed25519Keypair) -> (ActorDecl, SignedMandate, SignedMandate) {
        let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
        let subj =
            ActorDecl::new(ActorKind::Human, "Alice", key.clone(), reviewed_attrs()).unwrap();
        let ast = HandfestAstBuilder {
            profile: None,
            parent: None,
            from: subj.clone(),
            to: ActorDecl::new(ActorKind::Agent, "Bot", kp(0x99).key_id(), BTreeMap::new())
                .unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let mk = |ctr| {
            let mut g = SignedMandate {
                canonical_words: render_canonical(&ast),
                anchor_id: "fido-approver".into(),
                assurance: "passkey".into(),
                actor_kind: "human".into(),
                signer_key: key.to_string(),
                valid_from: FROM_TS,
                valid_until: UNTIL_TS,
                signature_hex: String::new(),
            };
            g.signature_hex = build_fido2_assertion_hex(
                fido,
                DEFAULT_FIDO2_RP_ID,
                0x05,
                ctr,
                &signing_payload(&g),
            );
            g
        };
        (subj, mk(1), mk(2))
    }

    fn sign_req_for(g: &SignedMandate) -> SignRequest {
        SignRequest {
            mandate_text: g.canonical_words.clone(),
            valid_from: g.valid_from,
            valid_until: g.valid_until,
            anchor_id: Some(g.anchor_id.clone()),
        }
    }

    fn flip_hex(hex: &str) -> String {
        let mut s = hex.to_string();
        s.replace_range(0..2, if s.starts_with("00") { "01" } else { "00" });
        s
    }

    fn check_bind(g: &SignedMandate, vm: &VerifiedMandate) -> Result<(), EvidenceBindingError> {
        let k = KeyId::parse(&g.signer_key).unwrap();
        let v = CheckedMandateEnvelopeView::new(
            &g.canonical_words,
            EnvelopeProofView {
                anchor_id: &g.anchor_id,
                assurance: AssuranceLevel::Passkey,
                actor_kind: ActorKind::Human,
                signer_key: &k,
                valid_from: g.valid_from,
                valid_until: g.valid_until,
            },
            &g.signature_hex,
        )?;
        check_mandate_binding(&v, vm)
    }

    #[derive(Debug, PartialEq, Eq)]
    enum PeerExit {
        BeforeConnect,
        AfterAccept,
        Replied,
    }

    struct BoundedPeer {
        sock: PathBuf,
        cancel: Arc<AtomicBool>,
        accepted_rx: mpsc::Receiver<()>,
        handle: Option<thread::JoinHandle<Result<PeerExit, String>>>,
    }

    fn run_bounded_peer(
        listener: UnixListener,
        cancel: Arc<AtomicBool>,
        acc_tx: mpsc::Sender<()>,
        response: SignedMandate,
        deadline: Instant,
    ) -> Result<PeerExit, String> {
        let stream = loop {
            if cancel.load(Ordering::SeqCst) {
                return Ok(PeerExit::BeforeConnect);
            }
            if Instant::now() >= deadline {
                return Err("peer deadline exceeded".into());
            }
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(format!("accept: {e}")),
            }
        };
        let _ = acc_tx.send(());
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut reader = FrameReader::new(BufReader::new(stream.try_clone().unwrap()));
        let req_line = loop {
            if cancel.load(Ordering::SeqCst) {
                return Ok(PeerExit::AfterAccept);
            }
            if Instant::now() >= deadline {
                return Err("peer deadline exceeded".into());
            }
            match reader.read_frame_line(MAX_FRAME_BYTES) {
                Ok(Some(line)) => break line,
                Ok(None) => return Err("client closed without a request".into()),
                Err(ProtocolError::Io(ref e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => return Err(format!("read_frame: {e}")),
            }
        };
        let _: SignRequest = serde_json::from_str(&req_line).map_err(|e| e.to_string())?;
        let resp = SignResponse::Approved {
            signed_mandate: response,
        };
        let mut writer = stream;
        write_frame(&mut writer, &resp, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        Ok(PeerExit::Replied)
    }

    impl BoundedPeer {
        fn spawn(
            dir: &std::path::Path,
            name: &str,
            response: SignedMandate,
            deadline_ms: u64,
        ) -> Self {
            let sock = dir.join(name);
            let listener = UnixListener::bind(&sock).unwrap();
            listener.set_nonblocking(true).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_c = Arc::clone(&cancel);
            let (acc_tx, acc_rx) = mpsc::channel();
            let deadline = Instant::now() + Duration::from_millis(deadline_ms);
            let handle = thread::spawn(move || {
                run_bounded_peer(listener, cancel_c, acc_tx, response, deadline)
            });
            Self {
                sock,
                cancel,
                accepted_rx: acc_rx,
                handle: Some(handle),
            }
        }

        fn join(mut self) -> Result<PeerExit, String> {
            self.handle.take().unwrap().join().unwrap()
        }

        fn cancel_and_join(mut self) -> Result<PeerExit, String> {
            self.cancel.store(true, Ordering::SeqCst);
            self.handle.take().unwrap().join().unwrap()
        }
    }

    struct ApproverIssuerVerifier {
        expected_issuer: KeyId,
        expected_subject: ActorDecl,
        purpose: IssuerStatementPurpose,
        statement: SignedMandate,
        stale_return: Option<VerifiedMandate>,
        stale_returned: AtomicBool,
        seals: Arc<AtomicUsize>,
    }

    impl AnchorVerifier for ApproverIssuerVerifier {
        fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
            let vf = verify_fido2_ed25519(signed)?;
            let auth = authenticate_issuer_statement(
                &self.statement,
                &self.expected_issuer,
                &self.expected_subject,
                self.purpose,
                &signing_payload(signed),
                &signed.signature_hex,
            )?;
            if let Some(stale) = &self.stale_return {
                self.stale_returned.store(true, Ordering::SeqCst);
                return Ok(stale.clone());
            }
            self.seals.fetch_add(1, Ordering::SeqCst);
            let leg = VerifiedMandate::legacy(vf.ast, vf.proof);
            let tok = authenticate_mandate_evidence(signed, |_| {
                if self.purpose == IssuerStatementPurpose::IdentityVerified {
                    Ok((
                        leg,
                        VerifiedProperties {
                            identity: Some(auth.subject),
                            ..Default::default()
                        },
                        Default::default(),
                    ))
                } else {
                    let c = AuthenticatedClaims {
                        identity: Some(ClaimedProperty {
                            subject: auth.subject,
                            source: ClaimSource::AuthenticatedStatement {
                                issuer: auth.issuer,
                            },
                        }),
                        ..Default::default()
                    };
                    Ok((leg, Default::default(), c))
                }
            })?;
            attach_mandate_evidence(signed, tok)
        }

        fn verify_revocation(
            &self,
            _: &SignedRevocation,
        ) -> Result<VerifiedRevocation, AnchorError> {
            unreachable!("approver client only verifies mandates")
        }
    }

    fn mk_v(
        issuer: &Ed25519Keypair,
        subj: &ActorDecl,
        purpose: IssuerStatementPurpose,
        statement: SignedMandate,
    ) -> ApproverIssuerVerifier {
        ApproverIssuerVerifier {
            expected_issuer: issuer.key_id(),
            expected_subject: subj.clone(),
            purpose,
            statement,
            stale_return: None,
            stale_returned: AtomicBool::new(false),
            seals: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn sign_stmt(
        issuer: &Ed25519Keypair,
        subj: &ActorDecl,
        purpose: IssuerStatementPurpose,
        payload: &[u8],
        sig_hex: &str,
    ) -> SignedMandate {
        sign_issuer_statement(issuer, subj, purpose, payload, sig_hex, FROM_TS, UNTIL_TS)
    }

    #[test]
    fn hf107_approver_evidence_matched_and_swapped_both_origins() {
        crate::shared_fixtures::bounded_trial(
            "hf107_approver::hf107_approver_evidence_matched_and_swapped_both_origins",
            false,
            run_matched_and_swapped_both_origins,
        );
    }

    fn check_approval(
        g: &SignedMandate,
        peer_g: &SignedMandate,
        v: &ApproverIssuerVerifier,
        mandate: &VerifiedMandate,
    ) {
        let expected = verify_fido2_ed25519(g).unwrap();
        assert_eq!(mandate.ast, expected.ast);
        assert_eq!(mandate.proof, expected.proof);
        assert_eq!(v.seals.load(Ordering::SeqCst), 1);
        assert_eq!(check_bind(g, mandate), Ok(()));
        assert_eq!(
            check_bind(peer_g, mandate),
            Err(EvidenceBindingError::WrongEnvelope)
        );
    }

    fn run_matched_origin(
        p_idx: usize,
        purpose: IssuerStatementPurpose,
        issuer: &Ed25519Keypair,
        subj: &ActorDecl,
        grants: (&SignedMandate, &SignedMandate),
        dir_path: &std::path::Path,
    ) -> Vec<VerifiedMandate> {
        let (ga, gb) = grants;
        let timeout = Some(Duration::from_secs(2));
        let st_a = sign_stmt(
            issuer,
            subj,
            purpose,
            &signing_payload(ga),
            &ga.signature_hex,
        );
        let st_b = sign_stmt(
            issuer,
            subj,
            purpose,
            &signing_payload(gb),
            &gb.signature_hex,
        );
        let exp_st = if purpose == IssuerStatementPurpose::IdentityVerified {
            EvidenceStatus::Verified
        } else {
            EvidenceStatus::ClaimedOnly {
                source: ClaimSource::AuthenticatedStatement {
                    issuer: issuer.key_id(),
                },
            }
        };
        let exp_dec = if purpose == IssuerStatementPurpose::IdentityVerified {
            EvidenceDecision::Satisfied
        } else {
            EvidenceDecision::Unsatisfied
        };
        let mut approved = Vec::new();
        for (d_idx, (g, peer_g, st)) in [(&ga, &gb, &st_a), (&gb, &ga, &st_b)]
            .into_iter()
            .enumerate()
        {
            let peer = BoundedPeer::spawn(
                dir_path,
                &format!("ok_{p_idx}_{d_idx}.sock"),
                (*g).clone(),
                2000,
            );
            let v = mk_v(issuer, subj, purpose, st.clone());
            let res =
                request_and_verify_signature(&peer.sock, &sign_req_for(g), &v, timeout).unwrap();
            assert_eq!(peer.join(), Ok(PeerExit::Replied));
            assert_eq!(res.signed_mandate, **g);
            check_approval(g, peer_g, &v, &res.verified_mandate);
            assert_eq!(
                res.verified_mandate.inspect(EvidenceRequirement::Identity),
                Ok(exp_st.clone())
            );
            assert_eq!(
                res.verified_mandate
                    .satisfies(EvidenceRequirement::Identity),
                Ok(exp_dec)
            );
            approved.push(res.verified_mandate);
        }
        approved
    }

    fn run_swapped_origin(
        p_idx: usize,
        purpose: IssuerStatementPurpose,
        issuer: &Ed25519Keypair,
        subj: &ActorDecl,
        grants: (&SignedMandate, &SignedMandate),
        approved: &[VerifiedMandate],
        dir_path: &std::path::Path,
    ) {
        let (ga, gb) = grants;
        let timeout = Some(Duration::from_secs(2));
        let st_a = sign_stmt(
            issuer,
            subj,
            purpose,
            &signing_payload(ga),
            &ga.signature_hex,
        );
        let st_b = sign_stmt(
            issuer,
            subj,
            purpose,
            &signing_payload(gb),
            &gb.signature_hex,
        );
        for (d_idx, (g, st, stale)) in [(&gb, &st_b, &approved[0]), (&ga, &st_a, &approved[1])]
            .into_iter()
            .enumerate()
        {
            let peer = BoundedPeer::spawn(
                dir_path,
                &format!("sw_{p_idx}_{d_idx}.sock"),
                (*g).clone(),
                2000,
            );
            let mut v = mk_v(issuer, subj, purpose, st.clone());
            v.stale_return = Some(stale.clone());
            let err = request_and_verify_signature(&peer.sock, &sign_req_for(g), &v, timeout)
                .unwrap_err();
            assert_eq!(peer.join(), Ok(PeerExit::Replied));
            assert!(matches!(
                err,
                ClientError::EvidenceBinding(EvidenceBindingError::WrongEnvelope)
            ));
            assert!(err
                .to_string()
                .starts_with("returned signed mandate failed verification: "));
            assert!(err.source().is_some());
            assert!(v.stale_returned.load(Ordering::SeqCst));
            assert_eq!(v.seals.load(Ordering::SeqCst), 0);
        }
    }

    fn run_matched_and_swapped_both_origins() {
        let (_dir, dir_path) = canonical_tempdir();
        let (fido, issuer) = (kp(0x41), kp(0x55));
        let (subj, ga, gb) = make_fido_pair(&fido);
        for (p_idx, purpose) in [
            IssuerStatementPurpose::IdentityVerified,
            IssuerStatementPurpose::IdentityClaimed,
        ]
        .into_iter()
        .enumerate()
        {
            let approved = run_matched_origin(
                p_idx,
                purpose,
                &issuer,
                &subj,
                (&ga, &gb),
                dir_path.as_path(),
            );
            assert_eq!(approved[0].ast, approved[1].ast);
            assert_eq!(approved[0].proof, approved[1].proof);
            run_swapped_origin(
                p_idx,
                purpose,
                &issuer,
                &subj,
                (&ga, &gb),
                &approved,
                dir_path.as_path(),
            );
        }
    }

    #[test]
    fn hf107_approver_evidence_issuer_and_subject_controls() {
        crate::shared_fixtures::bounded_trial(
            "hf107_approver::hf107_approver_evidence_issuer_and_subject_controls",
            false,
            run_issuer_and_subject_controls,
        );
    }

    fn run_issuer_and_subject_controls() {
        let (_dir, dir_path) = canonical_tempdir();
        let (fido, issuer, wrong_iss) = (kp(0x41), kp(0x55), kp(0x56));
        let (subj, ga, gb) = make_fido_pair(&fido);
        let p = IssuerStatementPurpose::IdentityVerified;
        let timeout = Some(Duration::from_secs(2));
        let st_a = sign_stmt(&issuer, &subj, p, &signing_payload(&ga), &ga.signature_hex);
        let st_b = sign_stmt(&issuer, &subj, p, &signing_payload(&gb), &gb.signature_hex);

        let mut bad_sig = st_a.clone();
        bad_sig.signature_hex = flip_hex(&bad_sig.signature_hex);
        let unpin = sign_stmt(
            &wrong_iss,
            &subj,
            p,
            &signing_payload(&ga),
            &ga.signature_hex,
        );
        let bad_pl = sign_stmt(&issuer, &subj, p, b"wrong-payload", &ga.signature_hex);
        let bad_pur = sign_stmt(
            &issuer,
            &subj,
            IssuerStatementPurpose::OtherAttestation,
            &signing_payload(&ga),
            &ga.signature_hex,
        );
        for (idx, (st, msg)) in [
            (bad_sig, "fixture issuer signature"),
            (st_b, "fixture issuer assertion mismatch"),
            (unpin, "fixture issuer mismatch"),
            (bad_pl, "fixture issuer payload mismatch"),
            (bad_pur, "fixture issuer purpose mismatch"),
        ]
        .into_iter()
        .enumerate()
        {
            let peer = BoundedPeer::spawn(&dir_path, &format!("iss_{idx}.sock"), ga.clone(), 2000);
            let v = mk_v(&issuer, &subj, p, st);
            let err = request_and_verify_signature(&peer.sock, &sign_req_for(&ga), &v, timeout)
                .unwrap_err();
            assert_eq!(peer.join(), Ok(PeerExit::Replied));
            assert_eq!(v.seals.load(Ordering::SeqCst), 0);
            assert!(!v.stale_returned.load(Ordering::SeqCst));
            assert!(err
                .to_string()
                .starts_with("returned signed mandate failed verification: "));
            assert!(
                matches!(err, ClientError::VerificationFailed(ref s) if s == &format!("invalid anchor signature: {msg}")),
                "got {err:?}"
            );
        }
    }

    #[test]
    fn hf107_approver_evidence_signed_subject_controls_both_directions() {
        crate::shared_fixtures::bounded_trial(
            "hf107_approver::hf107_approver_evidence_signed_subject_controls_both_directions",
            false,
            run_signed_subject_controls_both_directions,
        );
    }

    fn run_signed_subject_controls_both_directions() {
        let (_dir, dir_path) = canonical_tempdir();
        let (fido, issuer, alt) = (kp(0x41), kp(0x55), kp(0x42));
        let (subj, ga, gb) = make_fido_pair(&fido);
        let p = IssuerStatementPurpose::IdentityVerified;
        let timeout = Some(Duration::from_secs(2));
        let mk_a = |k: &str, v: Scalar| BTreeMap::from([(k.to_string(), v)]);
        let variants = [
            ActorDecl::new(
                ActorKind::Human,
                "Alicia",
                subj.key().clone(),
                reviewed_attrs(),
            )
            .unwrap(),
            ActorDecl::new(
                ActorKind::Org,
                "Alice",
                subj.key().clone(),
                reviewed_attrs(),
            )
            .unwrap(),
            ActorDecl::new(
                ActorKind::Human,
                "Alice",
                format_fido2_ed25519_key_id(&alt.public_key_bytes()).unwrap(),
                reviewed_attrs(),
            )
            .unwrap(),
            ActorDecl::new(
                ActorKind::Human,
                "Alice",
                subj.key().clone(),
                mk_a("reviewed", Scalar::Str("true".into())),
            )
            .unwrap(),
            ActorDecl::new(
                ActorKind::Human,
                "Alice",
                subj.key().clone(),
                mk_a("reviewed", Scalar::Bool(false)),
            )
            .unwrap(),
            ActorDecl::new(
                ActorKind::Human,
                "Alice",
                subj.key().clone(),
                mk_a("audited", Scalar::Bool(true)),
            )
            .unwrap(),
        ];
        for (dir_i, g) in [&ga, &gb].into_iter().enumerate() {
            for (vi, var) in variants.iter().enumerate() {
                let st = sign_stmt(&issuer, var, p, &signing_payload(g), &g.signature_hex);
                let v = mk_v(&issuer, &subj, p, st);
                let seals = Arc::clone(&v.seals);
                let peer = BoundedPeer::spawn(
                    &dir_path,
                    &format!("sub_{dir_i}_{vi}.sock"),
                    g.clone(),
                    2000,
                );
                let err = request_and_verify_signature(&peer.sock, &sign_req_for(g), &v, timeout)
                    .unwrap_err();
                assert_eq!(peer.join(), Ok(PeerExit::Replied));
                assert_eq!(seals.load(Ordering::SeqCst), 0);
                assert!(
                    matches!(err, ClientError::VerificationFailed(ref s) if s == "invalid anchor signature: fixture issuer subject mismatch"),
                    "got {err:?}"
                );
            }
            let ok_st = sign_stmt(&issuer, &subj, p, &signing_payload(g), &g.signature_hex);
            let peer =
                BoundedPeer::spawn(&dir_path, &format!("sub_ok_{dir_i}.sock"), g.clone(), 2000);
            assert!(request_and_verify_signature(
                &peer.sock,
                &sign_req_for(g),
                &mk_v(&issuer, &subj, p, ok_st),
                timeout
            )
            .is_ok());
            assert_eq!(peer.join(), Ok(PeerExit::Replied));
        }
    }

    /// Seals its own attached result a second time, so evidence binding fails inside `verify`.
    struct ResealingVerifier;

    impl AnchorVerifier for ResealingVerifier {
        fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
            let attached = verify_fido2_ed25519(signed)?;
            assert_eq!(check_bind(signed, &attached), Ok(()));
            let token = authenticate_mandate_evidence(signed, |_| {
                Ok((attached, Default::default(), Default::default()))
            })?;
            attach_mandate_evidence(signed, token)
        }
    }

    #[test]
    fn hf107_approver_evidence_verifier_refusal_keeps_typed_cause() {
        crate::shared_fixtures::bounded_trial(
            "hf107_approver::hf107_approver_evidence_verifier_refusal_keeps_typed_cause",
            false,
            run_verifier_refusal_keeps_typed_cause,
        );
    }

    fn run_verifier_refusal_keeps_typed_cause() {
        let (_dir, dir_path) = canonical_tempdir();
        let (_, ga, _) = make_fido_pair(&kp(0x41));
        let peer = BoundedPeer::spawn(&dir_path, "reseal.sock", ga.clone(), 2000);
        let err = request_and_verify_signature(
            &peer.sock,
            &sign_req_for(&ga),
            &ResealingVerifier,
            Some(Duration::from_secs(2)),
        )
        .unwrap_err();
        assert_eq!(peer.join(), Ok(PeerExit::Replied));
        let cause = EvidenceBindingError::AlreadyAttached;
        assert!(
            matches!(err, ClientError::EvidenceBinding(ref got) if *got == cause),
            "got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("returned signed mandate failed verification: {cause}")
        );
        let source = err.source().unwrap().downcast_ref::<EvidenceBindingError>();
        assert_eq!(source, Some(&cause));
    }

    #[test]
    fn hf107_approver_evidence_each_window_bound_must_match() {
        crate::shared_fixtures::bounded_trial(
            "hf107_approver::hf107_approver_evidence_each_window_bound_must_match",
            false,
            run_each_window_bound_must_match,
        );
    }

    fn run_each_window_bound_must_match() {
        let (_dir, dir_path) = canonical_tempdir();
        let (_, ga, _) = make_fido_pair(&kp(0x41));
        let registry = AnchorRegistry::default_registry();
        // The grant stays valid and authentic; at most one requested bound differs per case.
        for (idx, (from, until)) in [(0, 0), (1, 0), (-1, 0), (0, 1), (0, -1)]
            .into_iter()
            .enumerate()
        {
            let mut request = sign_req_for(&ga);
            request.valid_from += from;
            request.valid_until += until;
            let peer = BoundedPeer::spawn(&dir_path, &format!("win_{idx}.sock"), ga.clone(), 2000);
            let timeout = Some(Duration::from_secs(2));
            let result = request_and_verify_signature(&peer.sock, &request, &registry, timeout);
            assert_eq!(peer.join(), Ok(PeerExit::Replied));
            if idx == 0 {
                assert_eq!(result.unwrap().signed_mandate, ga);
                continue;
            }
            let err = result.unwrap_err();
            assert!(
                matches!(err, ClientError::VerificationFailed(ref detail)
                    if detail == "returned validity window does not match requested window"),
                "from {from:+} until {until:+}: {err:?}"
            );
        }
    }

    #[test]
    fn hf107_client_error_display_and_source() {
        let cases = [
            (
                ClientError::Protocol(ProtocolError::TruncatedFrame),
                "protocol error: wire frame ended with EOF before newline",
                true,
            ),
            (
                ClientError::Connect {
                    path: "/run/a.sock".into(),
                    source: io::Error::new(io::ErrorKind::ConnectionRefused, "refused"),
                },
                "failed to connect to approver socket '/run/a.sock': refused",
                true,
            ),
            (
                ClientError::EmptyResponse,
                "approver daemon closed connection without sending a response",
                false,
            ),
            (
                ClientError::DaemonError {
                    code: "timeout".into(),
                    message: "no decision".into(),
                },
                "approver daemon error (timeout): no decision",
                false,
            ),
        ];
        for (err, text, has_source) in cases {
            assert_eq!(err.to_string(), text);
            let source = err.source().map(ToString::to_string);
            assert_eq!(source.is_some(), has_source, "{text}");
            assert!(source.is_none_or(|cause| text.ends_with(&cause)), "{text}");
        }
    }

    #[test]
    fn hf107_approver_evidence_bounded_peer_cancel_and_stuck_child() {
        crate::shared_fixtures::bounded_trial(
            "hf107_approver::hf107_approver_evidence_bounded_peer_cancel_and_stuck_child",
            true,
            run_bounded_peer_cancel_and_stuck_child,
        );
    }

    fn run_bounded_peer_cancel_and_stuck_child() {
        let (_dir, dir_path) = canonical_tempdir();
        let (_, ga, _) = make_fido_pair(&kp(0x41));

        // 1. Client failure before connection -> peer exits cleanly when cancelled
        let peer1 = BoundedPeer::spawn(&dir_path, "noconn.sock", ga.clone(), 2000);
        let request = request_and_verify_signature(
            &dir_path.join("missing.sock"),
            &sign_req_for(&ga),
            &AnchorRegistry::default_registry(),
            Some(Duration::from_secs(1)),
        );
        assert_eq!(peer1.cancel_and_join(), Ok(PeerExit::BeforeConnect));
        assert!(
            matches!(request,Err(ClientError::Connect {source,..}) if source.kind()==io::ErrorKind::NotFound)
        );

        // 2. Stalled client after server signals successful accept -> server exits cleanly on cancel
        let peer2 = BoundedPeer::spawn(&dir_path, "stalled.sock", ga, 2000);
        let _stalled = UnixStream::connect(&peer2.sock).unwrap();
        peer2
            .accepted_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        assert_eq!(peer2.cancel_and_join(), Ok(PeerExit::AfterAccept));
    }
}

fn current_approver_rlib() -> PathBuf {
    let profile = find_profile_dir();
    let test = current_test_unit(&profile);
    fixture_rlib_for_test(
        &profile,
        &test,
        "handfest_approver",
        &["handfest_core", "handfest_anchors"],
    )
}

#[test]
fn hf107_downstream_client_error_ignores_stale_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let profile = tmp.path();
    let core_hash = 0x0102_0304_0506_0708u64;
    let anchors_hash = 0x1112_1314_1516_1718u64;
    let approver_hash = 0x2122_2324_2526_2728u64;
    let stale_approver_hash = 0x3132_3334_3536_3738u64;
    write_fingerprint(profile, "handfest_core", "aaaaaaaaaaaaaaaa", core_hash, &[]);
    write_fingerprint(
        profile,
        "handfest_anchors",
        "bbbbbbbbbbbbbbbb",
        anchors_hash,
        &[],
    );
    write_fingerprint(
        profile,
        "handfest_approver",
        "cccccccccccccccc",
        approver_hash,
        &[
            ("handfest_core", core_hash),
            ("handfest_anchors", anchors_hash),
        ],
    );
    let approver_rlib = write_synthetic_rlib(profile, "handfest_approver", "cccccccccccccccc");
    write_fingerprint(
        profile,
        "handfest_approver",
        "dddddddddddddddd",
        stale_approver_hash,
        &[
            ("handfest_core", core_hash),
            ("handfest_anchors", anchors_hash),
        ],
    );
    let stale_rlib = write_synthetic_rlib(profile, "handfest_approver", "dddddddddddddddd");
    std::fs::File::options()
        .write(true)
        .open(&stale_rlib)
        .unwrap()
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60))
        .unwrap();
    let test = TestUnit::synthetic(
        Layout::Legacy,
        &[
            ("handfest_core", core_hash),
            ("handfest_anchors", anchors_hash),
            ("handfest_approver", approver_hash),
        ],
    );
    assert_eq!(
        fixture_rlib_for_test(
            profile,
            &test,
            "handfest_approver",
            &["handfest_core", "handfest_anchors"]
        ),
        approver_rlib,
        "must use the current test build, not a newer cached approver"
    );
}

#[test]
fn hf107_downstream_client_error_mixed_layout_uses_active_build_unit() {
    // Mixed layout: the legacy deps directory must not suppress the active
    // build-unit search paths, and a matching stale legacy fingerprint without
    // its artifact must not win over the active build-unit artifact.
    let mixed = tempfile::tempdir().unwrap();
    let mixed_profile = mixed.path();
    let legacy_deps = mixed_profile.join("deps");
    std::fs::create_dir_all(&legacy_deps).unwrap();
    let mixed_core_hash = 0x4142_4344_4546_4748u64;
    let mixed_anchors_hash = 0x5152_5354_5556_5758u64;
    let mixed_approver_hash = 0x6162_6364_6566_6768u64;
    let suffix = "1111111111111111";
    let _legacy_approver = write_fingerprint(
        mixed_profile,
        "handfest_approver",
        suffix,
        mixed_approver_hash,
        &[
            ("handfest_core", mixed_core_hash),
            ("handfest_anchors", mixed_anchors_hash),
        ],
    );
    let _unrelated = write_synthetic_rlib(mixed_profile, "unrelated_dep", "3333333333333333");
    let _build_approver = write_build_fingerprint(
        mixed_profile,
        "handfest_approver",
        suffix,
        mixed_approver_hash,
        &[
            ("handfest_core", mixed_core_hash),
            ("handfest_anchors", mixed_anchors_hash),
        ],
    );
    let built_approver_rlib = write_build_rlib(mixed_profile, "handfest_approver", suffix);
    let mixed_test = TestUnit::synthetic(
        Layout::BuildUnit,
        &[
            ("handfest_core", mixed_core_hash),
            ("handfest_anchors", mixed_anchors_hash),
            ("handfest_approver", mixed_approver_hash),
        ],
    );
    let mixed_dirs = collect_rlib_dirs(mixed_profile);
    assert!(mixed_dirs.contains(&legacy_deps));
    assert!(mixed_dirs.contains(&built_approver_rlib.parent().unwrap().to_path_buf()));
    assert_eq!(
        fixture_rlib_for_test(
            mixed_profile,
            &mixed_test,
            "handfest_approver",
            &["handfest_core", "handfest_anchors"]
        ),
        built_approver_rlib
    );
    let legacy_approver_rlib = write_synthetic_rlib(mixed_profile, "handfest_approver", suffix);
    assert_ne!(legacy_approver_rlib, built_approver_rlib);
    assert_eq!(
        fixture_rlib_for_test(
            mixed_profile,
            &mixed_test,
            "handfest_approver",
            &["handfest_core", "handfest_anchors"]
        ),
        built_approver_rlib
    );
}
#[test]
fn hf107_downstream_client_error_example() {
    let doc = include_str!("../../../docs/reference/verified-evidence.md");
    let after = doc
        .split_once("<!-- hf107-example: client-error -->")
        .unwrap()
        .1;
    let body = after
        .split_once("<!-- /hf107-example: client-error -->")
        .unwrap()
        .0;
    let snippet = body
        .split_once("```rust\n")
        .unwrap()
        .1
        .split_once("\n```")
        .unwrap()
        .0;

    let profile = find_profile_dir();
    let dirs = collect_rlib_dirs(&profile);
    let approver_rlib = current_approver_rlib();
    let tmp = tempfile::tempdir().unwrap();
    let compile = |name: &str, code: &str| {
        let rs = tmp.path().join(format!("{name}.rs"));
        let out = tmp.path().join(format!("lib{name}.rlib"));
        fs::write(&rs, code).unwrap();
        let mut cmd =
            std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
        cmd.args(["--edition=2021", "--crate-type=lib", "--emit=metadata"]);
        for d in &dirs {
            cmd.arg("-L").arg(format!("dependency={}", d.display()));
        }
        cmd.arg("--extern")
            .arg(format!("handfest_approver={}", approver_rlib.display()))
            .arg("-o")
            .arg(&out)
            .arg(&rs)
            .output()
            .unwrap()
    };
    let ok = compile("ok_client", snippet);
    assert!(
        ok.status.success(),
        "verbatim client-error snippet must compile:\n{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let missing = snippet.replace(
        "        handfest_approver::client::ClientError::EvidenceBinding(_) => \"evidence_binding\",\n",
        "",
    );
    assert_ne!(missing, snippet);
    let fail = compile("missing_client", &missing);
    let stderr = String::from_utf8_lossy(&fail.stderr);
    assert!(!fail.status.success());
    assert!(
        stderr.contains("E0004") && stderr.contains("EvidenceBinding"),
        "got:\n{stderr}"
    );
}

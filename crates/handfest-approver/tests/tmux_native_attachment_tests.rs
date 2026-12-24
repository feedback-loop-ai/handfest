//! Client identity and eligibility at the four samples of one submission against a real server.
#![cfg(unix)]

#[path = "tmux_native_tests.rs"]
#[macro_use]
mod native;

use std::path::PathBuf;

use handfest_approver::prompt::{ApprovalOutcome, PromptError};

use native::{
    approver_bin, denied, eventually, on_both_routes, open_terminal, write_program, Client, Route,
    Server, Verdict, AMPLE, OPERATOR,
};

const ATTACH: [&str; 3] = ["attach-session", "-t", "main"];

fn tmux_error(detail: &str) -> Verdict {
    Err(PromptError::CommandFailed {
        program: "tmux".to_string(),
        detail: detail.to_string(),
    })
}

/// Public error of a failed discovery, which the automatic route replaces by its own.
fn no_client(route: Route) -> Verdict {
    match route {
        Route::Explicit => tmux_error("no attached tmux client found"),
        Route::Automatic => Err(PromptError::CommandFailed {
            program: "auto".to_string(),
            detail: "no GUI display or attached tmux session detected; re-run with --prompt tty or start inside tmux".to_string(),
        }),
    }
}

/// Change of the selected client between two samples.
type Change = fn(&Server, Client) -> Option<Client>;

const READ_ONLY: Change = |server, client| {
    client.toggle_readonly(server);
    Some(client)
};

const GONE: Change = |server, client| {
    drop(client.detach(server));
    None
};

/// Same terminal and name with another process.
const REPLACED: Change = |server, client| {
    let name = client.name.clone();
    let replacement = Client::attach(server, client.detach(server), &ATTACH);
    assert_eq!(replacement.name, name);
    Some(replacement)
};

/// Changed and brought back before the next sample.
const REVERSED: Change = |server, client| {
    client.toggle_readonly(server);
    client.toggle_readonly(server);
    Some(client)
};

/// One prompt of the most active client with an eligible peer. `change` happens while the
/// submission stands at `gate`. A remaining client answers `yes` when `answers` is set.
fn change_at(route: Route, server: &Server, gate: &str, change: Change, answers: bool) -> Verdict {
    let peer = server.attach();
    let client = server.attach();
    client.activate(server);
    server.close(gate);
    let outcome = route.prompt(AMPLE, || {
        eventually("sample point", || server.is_reached(gate));
        let remaining = change(server, client);
        server.open(gate);
        if answers {
            remaining.as_ref().unwrap().answer(b"yes\r");
        } else {
            // The client has to live until the refusal is complete.
            eventually("refusal", || server.is_settled());
        }
        remaining
    });
    assert!(!peer.shows("[yes/N]"), "the peer never gets the popup");
    outcome
}

#[test]
fn tmux_native_attachment_samples_control_actual_dispatch() {
    let test = test_name!("tmux_native_attachment_samples_control_actual_dispatch");
    on_both_routes(&test, "discovery", |route, server| {
        // Ineligible clients alone.
        let control = Client::attach(server, open_terminal(), &["-C", "attach-session"]);
        assert_eq!(route.prompt(AMPLE, || {}), no_client(route), "control mode");
        let readonly = server.attach();
        readonly.toggle_readonly(server);
        assert_eq!(route.prompt(AMPLE, || {}), no_client(route), "read-only");
        assert_eq!(server.launches(), (2, 0));
        // The more active one of two eligible clients wins against busier ineligible ones.
        let older = server.attach();
        let newer = server.attach();
        newer.activate(server);
        readonly.activate(server);
        let outcome = route.prompt(AMPLE, || newer.answer(b"no\r"));
        assert_eq!(outcome, denied(OPERATOR));
        assert_eq!(server.launches(), (3, 1));
        for other in [&control, &readonly, &older] {
            assert!(!other.shows("[yes/N]"));
        }
    });
    for (label, change) in [
        ("readonly", READ_ONLY),
        ("gone", GONE),
        ("replaced", REPLACED),
    ] {
        on_both_routes(&test, &format!("connected_{label}"), |route, server| {
            let outcome = change_at(route, server, "connected", change, false);
            assert_eq!(outcome, tmux_error("no attached tmux client found"));
            assert_eq!(server.program(), "", "no program byte");
            assert_eq!(server.launches(), (1, 1));
            eventually("disposal", || server.is_clean());
        });
    }
    let changed = "failed to run 'tmux': tmux popup client changed before the popup started";
    for (label, change) in [("readonly", READ_ONLY), ("replaced", REPLACED)] {
        on_both_routes(&test, &format!("start_{label}"), |route, server| {
            let outcome = change_at(route, server, "program", change, false);
            assert_eq!(outcome, tmux_error(changed));
            assert!(server.program().contains("display-popup"));
            assert_eq!(server.launches(), (1, 1));
            // A job that still appeared acknowledges the closed admission and returns its slot.
            eventually("closed admission", || server.is_settled());
        });
    }
    on_both_routes(&test, "start_gone", |route, server| {
        let outcome = change_at(route, server, "program", GONE, false);
        let Err(PromptError::CommandFailed { program, .. }) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(program, "tmux");
        assert_eq!(server.retained(), ["X"], "the submission stays charged");
    });
    for gate in ["connected", "program"] {
        on_both_routes(&test, &format!("reversed_{gate}"), |route, server| {
            let outcome = change_at(route, server, gate, REVERSED, true);
            assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
            assert!(server.is_clean());
        });
    }
}

/// Runs the real executable, then stays in the popup until the case lets it end.
fn lingering_bin(server: &Server) -> PathBuf {
    let path = server.directory.join("popup");
    let text = format!(
        "#!/bin/sh\nD=${{0%/*}}\n'{}' \"$@\"\nstatus=$?\n: > \"$D/return.reached\"\nread -r _ < \"$D/return\"\nexit \"$status\"\n",
        approver_bin().display()
    );
    write_program(&path, &text);
    path
}

#[test]
fn tmux_native_return_sample_withholds_a_provisional_approval() {
    let test = test_name!("tmux_native_return_sample_withholds_a_provisional_approval");
    let changed = "failed to run 'tmux': tmux popup client changed while the popup was open";
    for (label, change, expected) in [
        ("readonly", READ_ONLY, tmux_error(changed)),
        ("reversed", REVERSED, Ok(ApprovalOutcome::Approved)),
    ] {
        on_both_routes(&test, label, |route, server| {
            let client = server.attach();
            server.close("return");
            let popup_bin = lingering_bin(server);
            let outcome = std::thread::scope(|scope| {
                let prompt = scope.spawn(move || route.prompt_with(popup_bin, AMPLE));
                client.answer(b"yes\r");
                eventually("job end", || server.is_reached("return"));
                assert_eq!(server.retained(), ["F"], "the job proposed its approval");
                assert!(!prompt.is_finished(), "no result before the return sample");
                let _client = change(server, client);
                server.open("return");
                prompt.join().unwrap()
            });
            assert_eq!(outcome, expected);
            eventually("disposal", || server.is_clean());
        });
    }
}

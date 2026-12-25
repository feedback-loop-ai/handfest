//! Reservations of jobs that a real server started but that never claimed their attempt.
#![cfg(unix)]

#[path = "tmux_native_tests.rs"]
#[macro_use]
mod native;

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::thread::ScopedJoinHandle;
use std::time::Duration;

use handfest_approver::prompt::{ApprovalOutcome, PromptError};
use rustix::fs::{Mode, OFlags};

use native::{
    approver_bin, denied, eventually, is_alive, native_case, write_program, Client, Route, Server,
    Verdict, AMPLE, ROUTES, TIMED_OUT,
};

/// Long enough for both jobs to reach their refusal, and the bound of the held prompts.
const HELD: Duration = Duration::from_secs(8);

/// Popup executable that waits for the case, hides its display and becomes the real executable.
/// Its diagnostic goes to a full FIFO, so the refused process stays alive.
struct RefusingJob {
    directory: PathBuf,
    diagnostic: OwnedFd,
}

impl RefusingJob {
    fn new(server: &Server, name: &str) -> Self {
        let directory = server.directory.join(name);
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        for fifo in ["barrier", "diagnostic"] {
            let made = Command::new("mkfifo").arg(directory.join(fifo)).status();
            assert!(made.unwrap().success());
        }
        let text = format!(
            "#!/bin/sh\nD=${{0%/*}}\necho \"$$ $3\" > \"$D/new\"\nmv \"$D/new\" \"$D/started\"\nread -r _ < \"$D/barrier\"\nchmod 000 \"$3\"\nexec '{}' \"$@\" 2> \"$D/diagnostic\"\n",
            approver_bin().display()
        );
        write_program(&directory.join("popup"), &text);
        let flags = OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let path = directory.join("diagnostic");
        let diagnostic = rustix::fs::open(path, flags, Mode::empty()).unwrap();
        // A write of any size blocks only when no single byte fits.
        for size in [4096, 1] {
            while rustix::io::write(&diagnostic, &vec![b'x'; size]).is_ok() {}
        }
        Self {
            directory,
            diagnostic,
        }
    }

    fn popup_bin(&self) -> PathBuf {
        self.directory.join("popup")
    }

    fn started(&self) -> (String, PathBuf) {
        eventually("job start", || self.attempt().is_some());
        self.attempt().unwrap()
    }

    /// Process and the ownership directory of the attempt that it serves, once it started.
    fn attempt(&self) -> Option<(String, PathBuf)> {
        let text = fs::read_to_string(self.directory.join("started")).ok()?;
        let (process, display) = text.trim().split_once(' ').unwrap();
        let root = PathBuf::from(display);
        let root = root.parent().unwrap().parent().unwrap();
        let mut ownership = root.as_os_str().to_owned();
        ownership.push(".ownership");
        Some((process.to_string(), ownership.into()))
    }

    fn refuse(&self) {
        fs::write(self.directory.join("barrier"), "\n").unwrap();
    }

    /// Lets the diagnostic through, which ends the process.
    fn drain(&self) -> String {
        let mut text = Vec::new();
        let mut read = || {
            let mut chunk = [0; 65536];
            while let Ok(count @ 1..) = rustix::io::read(&self.diagnostic, &mut chunk) {
                text.extend_from_slice(&chunk[..count]);
            }
        };
        let (process, _) = self.started();
        eventually("job exit", || {
            read();
            !is_alive(&process)
        });
        read();
        String::from_utf8(text)
            .unwrap()
            .trim_matches('x')
            .to_string()
    }
}

fn state(ownership: &std::path::Path) -> String {
    fs::read_to_string(ownership.join("server.state")).unwrap_or_default()
}

fn exhausted() -> Verdict {
    let detail = "tmux server reservation capacity exhausted: two popups are open or could not be \
        confirmed closed; if none is open, restart this process";
    Err(PromptError::Io(detail.to_string()))
}

/// Waits until the job of `prompt` may claim. A prompt that ends before names its own result.
fn await_admission<'scope>(
    prompt: ScopedJoinHandle<'scope, Verdict>,
    job: &RefusingJob,
) -> ScopedJoinHandle<'scope, Verdict> {
    let recorded = || job.attempt().map(|(_, ownership)| state(&ownership));
    let mut ended = false;
    eventually("admission or an early end", || {
        ended = prompt.is_finished();
        ended || recorded().is_some_and(|state| state == "N")
    });
    if ended {
        let state = recorded();
        panic!("no admission in state {state:?}: {:?}", prompt.join());
    }
    prompt
}

/// Submits both refused jobs, each on its own client, and holds them beyond their prompts.
fn hold_two(server: &Server, jobs: &[RefusingJob; 2], clients: &[Client; 2], order: [Route; 2]) {
    std::thread::scope(|scope| {
        let mut prompts = Vec::new();
        for ((job, client), route) in jobs.iter().zip(clients).zip(order) {
            // One client shows one popup, so the second job needs the other client.
            client.activate(server);
            let popup_bin = job.popup_bin();
            let prompt = scope.spawn(move || route.prompt_with(popup_bin, HELD));
            prompts.push(await_admission(prompt, job));
        }
        for job in jobs {
            job.refuse();
        }
        for prompt in prompts {
            assert_eq!(prompt.join().unwrap(), denied(TIMED_OUT));
        }
    });
}

#[test]
fn tmux_managed_preclaim_refusal_retains_capacity_until_foreground_exit() {
    let test = test_name!("tmux_managed_preclaim_refusal_retains_capacity_until_foreground_exit");
    for order in [ROUTES, [ROUTES[1], ROUTES[0]]] {
        native_case(&test, &format!("first_{:?}", order[0]), |server| {
            let clients = [server.attach(), server.attach()];
            let jobs = ["one", "two"].map(|name| RefusingJob::new(server, name));
            hold_two(server, &jobs, &clients, order);
            let started = jobs.each_ref().map(RefusingJob::started);
            for (process, ownership) in &started {
                assert!(is_alive(process));
                assert_eq!(state(ownership), "Y", "refused and acknowledged");
                let registered = fs::read(ownership.join("foreground.lock")).unwrap();
                let id: i32 = process.parse().unwrap();
                assert_eq!(registered[1..5], id.to_be_bytes());
            }
            assert_eq!(server.launches(), (2, 2));
            assert_eq!(order[0].prompt(AMPLE, || {}), exhausted());
            assert_eq!(server.launches(), (3, 2), "no submission without a slot");

            // Every exit returns exactly one slot. The other live job keeps its own.
            assert!(jobs[0].drain().starts_with("error: "));
            eventually("first credit", || !started[0].1.exists());
            assert_eq!(state(&started[1].1), "Y");
            assert!(is_alive(&started[1].0));
            clients[0].activate(server);
            let outcome = order[1].prompt(AMPLE, || clients[0].answer(b"yes\r"));
            assert_eq!(outcome, Ok(ApprovalOutcome::Approved));

            let third = RefusingJob::new(server, "three");
            std::thread::scope(|scope| {
                clients[0].activate(server);
                let prompt = scope.spawn(|| order[0].prompt_with(third.popup_bin(), HELD));
                let prompt = await_admission(prompt, &third);
                // One live refused job and this one use both slots again.
                assert_eq!(order[1].prompt(AMPLE, || {}), exhausted());
                third.refuse();
                assert_eq!(prompt.join().unwrap(), denied(TIMED_OUT));
            });
            for job in [&jobs[1], &third] {
                job.drain();
            }
            eventually("all credits", || server.is_clean());
        });
    }
}

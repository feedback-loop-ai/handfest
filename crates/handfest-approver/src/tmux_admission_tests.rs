//! Real time between an open admission and the caller that learns of it.

use std::time::{Duration, Instant};

use super::*;

/// Finishes the job as `finish_job` does. Returns the time from the last look at the closed
/// admission until the caller had seen it open. Load can only lengthen that time.
fn finish_seen(fake: &Fake) -> Duration {
    let since = Cell::new(Instant::now());
    eventually("complete program", || !fake.read("program").is_empty());
    let mut job = fake.job().expect("one attempt");
    eventually("admission", || {
        let looked = Instant::now();
        let is_open = job.is_state(ServerState::Admitted);
        if !is_open {
            since.set(looked);
        }
        is_open
    });
    eventually("seen admission", || fake.wait.1.load(Ordering::SeqCst));
    let elapsed = since.get().elapsed();
    job.finish(b"approved\n");
    fake.release("job");
    elapsed
}

/// A client that ends before the caller has seen the admission is refused, so a caller that learns
/// of it late loses approvals. The other tests wait for the caller and do not see that.
#[test]
fn tmux_caller_learns_of_its_admission_without_a_pause() {
    const LIMIT: Duration = Duration::from_millis(20);
    let test = "admission_tests::tmux_caller_learns_of_its_admission_without_a_pause";
    on_both_routes(test, "seen", |route, fixture| {
        let is_seen_in_time = |_| {
            let fake = Fake::new(fixture.clone(), HEALTHY);
            let (sender, measured) = mpsc::channel();
            let outcome = run(route, &fake, new_pool(), 10_000, move |timeline| {
                sender.send(finish_seen(timeline.fake)).unwrap();
            });
            assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
            measured.recv().unwrap() < LIMIT
        };
        assert!((0..20).any(is_seen_in_time), "every caller learned late");
    });
}

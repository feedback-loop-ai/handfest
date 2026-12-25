//! What is shown, recorded, charged and told between a registration and its end.

use handfest_pep::{Canceller, RegistrationId};

use crate::closed::{Channel, Operation, Part, Reply};
use crate::events::{Handle, Outlet};
use crate::runner::{Run, Trace};
use crate::server::Answer;
use crate::store::Message;
use crate::{both, code_reader, direct, told};

/// Cancels its own registration while a push is written.
struct Cancelling {
    of: Handle,
    by: (Canceller, RegistrationId),
    /// Whether the use may be running, at each push.
    running: Vec<bool>,
}

impl Outlet for Cancelling {
    fn send(&mut self, handle: Handle, _: Channel, reply: &Reply) {
        assert_eq!(handle, self.of);
        assert!(matches!(reply, Reply::Event { .. }), "{reply:?}");
        let cancelled = self.by.0.cancel_by_server(self.by.1);
        let cancelled = cancelled.expect("the registration is open while its push is written");
        self.running.push(cancelled.use_may_be_running);
    }
}

fn message(id: &str) -> Message {
    let sender = r#""sender_name":"","sender":"a@example.org","recipient_name":"""#;
    let rest = r#""subject":"","date":"","body":"","code":"QZ12","dmarc":"pass""#;
    serde_json::from_str(&format!(r#"{{"id":"{id}",{sender},{rest}}}"#)).unwrap()
}

#[test]
fn a_push_is_written_inside_its_use() {
    let (address, folder) = ("pilot@example.org".to_string(), "inbox".to_string());
    let part = Part::Code;
    let wait = Operation::Wait {
        address: address.clone(),
        folder: folder.clone(),
        part,
    };
    let subscribe = Operation::Subscribe {
        address,
        folder,
        part,
    };
    for operation in [wait, subscribe] {
        let (mut server, _dir) = direct();
        let Answer::Waiting(of) = server.request(&code_reader(), Some(&operation)) else {
            panic!("not registered");
        };
        let mut outlet = Cancelling {
            of,
            by: server.canceller(of).unwrap(),
            running: Vec::new(),
        };
        let first = message("first-message");
        server
            .arrive("m-alpha", "inbox", first, &mut outlet)
            .unwrap();
        assert_eq!(outlet.running, [true], "{operation:?}");
        // It is cancelled, so nothing more is shown.
        let second = message("second-message");
        server
            .arrive("m-alpha", "inbox", second, &mut outlet)
            .unwrap();
        assert_eq!(outlet.running.len(), 1);
    }
}

/// What one step left behind: each recorded code with its number of charged grants, how many
/// replies were sent, and the endings that the operator was told.
type Row<'a> = (Vec<(&'a str, usize)>, usize, Vec<&'a str>);

fn row(step: &Trace) -> Row<'_> {
    let recorded = step.receipts.iter().map(|receipt| {
        let (_, code, _, charged) = told(receipt);
        (code.unwrap_or("Permit"), charged)
    });
    let endings = step.endings.iter().map(|(_, cause)| &**cause);
    (recorded.collect(), step.sent.len(), endings.collect())
}

fn is_row(run: &Run, step: usize, recorded: &[(&str, usize)], sent: usize, endings: &[&str]) {
    let expected = (recorded.to_vec(), sent, endings.to_vec());
    let place = format!("{} on {}, step {step}", run.case, run.adapter);
    assert_eq!(row(&run.steps[step]), expected, "{place}");
}

const PERMIT: (&str, usize) = ("Permit", 2);
const REVOKED: (&str, usize) = ("RevokedMandate", 0);
const BY_REVOCATION: &str = "Refused RevokedMandate";

#[test]
fn each_row_of_waits_and_pushes() {
    // Condition not met, or a fact not usable: a denial, no charge, nothing shown, and it stays.
    for run in both("wait.refused") {
        is_row(run, 1, &[("PredicateFailed", 0)], 0, &[]);
        is_row(run, 2, &[PERMIT], 1, &[]);
    }
    // A revocation before the commit, or during the observation: it ends.
    for run in both("revoke.before-event") {
        is_row(run, 2, &[REVOKED], 0, &[BY_REVOCATION]);
        is_row(run, 3, &[], 0, &[]);
    }
    for run in both("revoke.observation") {
        assert_eq!(run.steps[1].opened.len(), 1, "the fact source was asked");
        is_row(run, 1, &[REVOKED], 0, &[BY_REVOCATION]);
    }
    // A passed window, and a used-up call limit: it ends.
    for (id, step, code, end) in [
        ("push.expired", 3, "InvalidProof", "Refused InvalidProof"),
        (
            "push.calls",
            3,
            "CallQuotaExhausted",
            "Refused CallQuotaExhausted",
        ),
    ] {
        for run in both(id) {
            is_row(run, 1, &[PERMIT], 1, &[]);
            is_row(run, step, &[(code, 0)], 0, &[end]);
            is_row(run, step + 1, &[], 0, &[]);
        }
    }
    // The reading of the revocations is one second old at the use, and one nanosecond older.
    for run in both("age.at-limit") {
        is_row(run, 1, &[PERMIT], 1, &[]);
        assert_eq!(run.steps[1].withheld, []);
    }
    for run in both("age.over") {
        is_row(run, 1, &[PERMIT], 0, &[]);
        let cause = [("push".into(), "StaleStoredRevocations".into())];
        assert_eq!(run.steps[1].withheld, cause);
        is_row(run, 2, &[], 0, &[]);
        is_row(run, 3, &[PERMIT], 1, &[]);
    }
    // The window passes in the second between the commit and the use, at a reading that is not too old.
    for run in both("push.expired-in-use") {
        let during = &run.steps[2];
        assert_eq!((during.receipts.len(), during.sent.len()), (1, 0));
        let [(to, cause)] = &during.withheld[..] else {
            panic!("one event is withheld");
        };
        assert_eq!(to, "push");
        assert!(
            cause.starts_with("Judgment(") && cause.contains("InvalidProof"),
            "{cause}"
        );
        // Neither the next message nor a tick tells of it. The notice comes with the lifetime.
        let after = &run.steps[3..];
        assert!(after.iter().all(|step| step.receipts.is_empty()));
        assert_eq!(
            after.iter().map(|step| step.sent.len()).collect::<Vec<_>>(),
            [0, 0, 0, 0, 0, 1]
        );
    }
    // A revocation during the use of the first of two: that event, and no later one for either.
    for run in both("revoke.use") {
        let during = &run.steps[2];
        is_row(run, 2, &[PERMIT, REVOKED], 1, &[BY_REVOCATION]);
        assert_eq!(
            (&*during.sent[0].to, &*during.endings[0].0),
            ("first", "second")
        );
        is_row(run, 3, &[REVOKED], 0, &[BY_REVOCATION]);
        assert_eq!(run.steps[3].endings[0].0, "first");
        is_row(run, 4, &[], 0, &[]);
    }
    // One in effect later, and an idle wait after a revocation and after its window.
    for run in both("revoke.later") {
        is_row(run, 4, &[PERMIT], 1, &[]);
        is_row(run, 6, &[REVOKED], 0, &[BY_REVOCATION]);
    }
    for run in both("idle.revoked") {
        is_row(run, 3, &[REVOKED], 0, &[BY_REVOCATION]);
    }
    for run in both("idle.expired") {
        is_row(run, 2, &[], 0, &[]);
        is_row(run, 4, &[("InvalidProof", 0)], 0, &["Refused InvalidProof"]);
    }
    // A message without the part, in another folder or in another mailbox concerns nobody, and a
    // wait has one event.
    for run in both("wait.no-code") {
        for step in 2..7 {
            is_row(run, step, &[], 0, &[]);
        }
    }
    for run in both("wait.event") {
        is_row(run, 1, &[PERMIT], 1, &[]);
        is_row(run, 2, &[], 0, &[]);
        is_row(run, 4, &[], 0, &[]);
    }
}

/// The steps at which `run` tells somebody that a wait has ended.
fn notices(run: &Run) -> Vec<usize> {
    let ended = |step: &Trace| {
        step.sent
            .iter()
            .any(|sent| sent.body == r#"{"ended":true}"#)
    };
    let steps = run.steps.iter().enumerate();
    let told = steps.filter(|(_, step)| ended(step));
    told.map(|(number, _)| number).collect()
}

fn written(run: &Run) -> Vec<Vec<&str>> {
    let steps = run.steps.iter();
    let sent = steps.map(|step| step.sent.iter().map(|sent| &*sent.written).collect());
    sent.collect()
}

#[test]
fn a_notice_never_comes_early() {
    for cause in ["calls", "revoked", "expired"] {
        let [quiet, busy] = ["quiet", "busy"].map(|side| format!("notice.{cause}.{side}"));
        for (quiet, busy) in both(&quiet).iter().zip(both(&busy)) {
            assert_eq!(written(quiet), written(busy), "{cause}");
            // At the last step and not one second before.
            assert_eq!(notices(quiet), [quiet.steps.len() - 1], "{cause}");
            assert_eq!(notices(busy), [busy.steps.len() - 1], "{cause}");
        }
    }
    // Nor does one that nothing but the lifetime has caused.
    for run in both("notice.lapse") {
        assert_eq!((notices(run), run.steps[5].sent.len()), (vec![5], 2));
    }
    // At the tick after a clock was set back it ends, with no record and no byte. The notice comes
    // when the one clock that then moves has passed its reading by the lifetime.
    for id in ["notice.clock-back", "notice.monotonic-back"] {
        for run in both(id) {
            is_row(run, 2, &[], 0, &["ClockWentBack"]);
            is_row(run, 5, &[], 0, &[]);
            assert_eq!((notices(run), run.steps.len()), (vec![7], 8), "{id}");
        }
    }
    // Mail that comes before that tick finds the ending, and changes neither the notice nor its time.
    for run in both("notice.clock-back-late") {
        is_row(run, 3, &[], 0, &["ClockWentBack", "ClockWentBack"]);
        assert_eq!((notices(run), run.steps[8].sent.len()), (vec![8], 2));
    }
}

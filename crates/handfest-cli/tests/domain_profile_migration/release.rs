//! Signing into the private stage, authentication, comparison and the single publication.

use std::os::unix::fs::{symlink, MetadataExt};

use handfest_anchors::AnchorError;

use super::walkthrough::capture::PrivateDir;
use super::walkthrough::release::{Destination, Stage};
use super::walkthrough::review::PolicyCause;
use super::walkthrough::AuthenticationCause;
use super::*;

const MARKER: &str = "private-marker";

/// Everything that a later look at an entry can tell apart, without following a link.
fn facts(path: &Path) -> (u64, u64, u32, u64, Option<PathBuf>) {
    let meta = fs::symlink_metadata(path).unwrap();
    let target = fs::read_link(path).ok();
    (meta.dev(), meta.ino(), meta.mode(), meta.len(), target)
}

/// Requires that only the staging directory is left and returns it.
#[track_caller]
fn stage_left(bench: &Bench) -> PathBuf {
    assert_eq!(names(&bench.path("temp")), Vec::<String>::new());
    let left = names(&bench.path("private"));
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].starts_with(".handfest-"));
    bench.path("private").join(&left[0])
}

/// Writes one variant of an envelope beside the bench and returns the hook text that puts it into
/// the staged file of `hop` without changing that file's identity.
fn staged(bench: &Bench, name: &str, hop: usize, signed: &SignedMandate) -> String {
    let text = serde_json::to_string(signed).unwrap();
    fs::write(bench.path(&format!("side/{name}")), text).unwrap();
    format!("cat \"$root/side/{name}\" > \"$stage/hop-{hop}.json\"")
}

/// Turns the approved proof operands and words of one hop into another authentic envelope.
type Variant = fn(&mut Hop, &mut String);

fn damaged(mut signed: SignedMandate) -> SignedMandate {
    let zero = signed.signature_hex.ends_with('0');
    signed
        .signature_hex
        .replace_range(127.., if zero { "1" } else { "0" });
    signed
}

#[test]
fn an_unsuitable_private_parent_is_refused_before_any_input_is_read() {
    let mut bench = Bench::new(chain(2));
    bench.write_records();
    fs::write(bench.path("file"), "").unwrap();
    symlink(bench.path("private"), bench.path("link")).unwrap();
    fs::create_dir(bench.path("open")).unwrap();
    chmod(&bench.path("open"), 0o755);
    fs::create_dir(bench.path("private/temp")).unwrap();
    let temp = bench.path("temp");
    let trial = |out: &Path, temp: &Path| {
        only(&bench.issue_records(out, temp), "release failed");
        assert_eq!(bench.trace(), Vec::<String>::new());
        assert_eq!(names(&bench.path("temp")), Vec::<String>::new());
        assert_eq!(names(&bench.path("private")), ["temp"]);
    };
    for parent in ["missing", "file", "link", "open"] {
        trial(&bench.path(parent).join("released"), &temp);
    }
    trial(Path::new("/"), &temp);
    // The working directory never lies in the private parent or below it.
    trial(&bench.out(), &bench.path("private"));
    trial(&bench.out(), &bench.path("private/temp"));
    // Reported ahead of an input that cannot be read.
    fs::remove_file(bench.source_path(0)).unwrap();
    trial(&bench.path("missing/released"), &temp);
    fs::remove_dir(bench.path("private/temp")).unwrap();
    bench.write_inputs();
    bench.issued();

    // A bare name is taken from the directory the command runs in.
    bench.process = format!("cd '{}'", bench.text("private"));
    let outcome = bench.issue_records(Path::new("released"), &temp);
    bench.released(&outcome);
}

#[test]
fn an_occupied_name_is_refused_early_and_late_and_left_unchanged() {
    let mut bench = Bench::new(chain(2));
    let out = bench.out();
    for (occupy, release) in [
        ("mkdir -m 700", "rmdir"),
        ("ln -s \"$root/private/nowhere\"", "rm"),
        ("touch", "rm"),
    ] {
        let shell = |command: &str| {
            let command = format!("root='{}'; {command} \"$0\"", bench.dir.path().display());
            let mut child = Command::new("sh");
            let status = child.args(["-c", &command]).arg(&out).status();
            assert!(status.unwrap().success());
        };
        shell(occupy);
        let before = facts(&out);
        only(&bench.issue(), "destination occupied");
        assert_eq!((facts(&out), bench.trace().len()), (before, 0));
        assert_eq!(names(&bench.path("private")), ["released"]);
        shell(release);

        let name = "\"$root/private/released\"";
        let made = format!("{occupy} {name}; stat -c '%d %i' {name} > \"$root/side/facts\"");
        bench.after = at("sign 1", &made);
        only(&bench.issue(), "destination occupied");
        assert_eq!(bench.count("sign"), 2);
        let after = facts(&out);
        let made = fs::read_to_string(bench.path("side/facts")).unwrap();
        assert_eq!(made, format!("{} {}\n", after.0, after.1));
        if occupy.starts_with("mkdir") {
            assert_eq!(names(&out), Vec::<String>::new());
        }
        assert_eq!(names(&bench.path("private")), ["released"]);
        assert_eq!(names(&bench.path("temp")), Vec::<String>::new());
        shell(release);
        bench.after.clear();
        bench.issued();
    }
}

#[test]
fn a_stage_that_cannot_be_created_signs_nothing() {
    let mut bench = Bench::new(chain(2));
    bench.after = at("profile-preflight 0", "chmod 500 \"$root/private\"");
    let outcome = bench.issue();
    chmod(&bench.path("private"), 0o700);
    bench.refused(&outcome, "release failed");
    assert_eq!(
        (bench.count("profile-preflight"), bench.count("sign")),
        (1, 0)
    );

    // An entry at the name of the next hop is neither opened nor removed.
    let foreign = "echo kept > \"$stage/hop-1.json\"; chmod 640 \"$stage/hop-1.json\"";
    bench.after = at("sign 0", foreign);
    only(&bench.issue(), "release failed");
    assert_eq!(bench.count("sign"), 1);
    let left = stage_left(&bench);
    assert_eq!(names(&left), ["hop-1.json"]);
    let kept = left.join("hop-1.json");
    assert_eq!(fs::read_to_string(&kept).unwrap(), "kept\n");
    assert_eq!(facts(&kept).2 & 0o777, 0o640);
    fs::remove_dir_all(left).unwrap();
    bench.after.clear();
    bench.issued();
}

#[test]
fn a_failed_signature_ends_the_run_with_nothing_left() {
    let mut bench = Bench::new(chain(3));
    let marked = format!("echo {MARKER} > \"$log.out\"; echo {MARKER} > \"$log.err\"; ");
    let listed = "ls -A \"$stage\" > \"$root/side/staged\"";
    for hop in 0..3 {
        let call = format!("sign {hop}");
        let failed = format!("signing failed at hop {hop}");
        // The call fails without a signature.
        bench.before = at(&call, "real=false");
        bench.after = at(&call, &marked);
        bench.refused(&bench.issue(), &failed);
        assert_eq!(bench.count("sign"), hop + 1);
        // The call signs completely and then reports a failure.
        bench.before.clear();
        bench.after = at(&call, &format!("{listed}\nstatus=1"));
        bench.refused(&bench.issue(), &failed);
        assert_eq!(bench.count("sign"), hop + 1);
        let staged = fs::read_to_string(bench.path("side/staged")).unwrap();
        assert_eq!(staged.lines().count(), hop + 1);
        // Words on stderr of a successful call stay private and change nothing.
        bench.after = at(&call, &format!("echo {MARKER} >> \"$log.err\""));
        bench.issued();
    }
}

#[test]
fn an_authentic_output_that_differs_from_the_approval_is_never_published() {
    let cases: &[(&str, Variant)] = &[
        ("policy mismatch", |_, words| {
            *words = words.replace("<= 100.0", "<= 99.0")
        }),
        ("anchor mismatch", |hop, _| hop.anchor = "other".into()),
        ("start mismatch", |hop, _| hop.start += 1),
        ("start mismatch", |hop, _| hop.start -= 1),
        ("end mismatch", |hop, _| hop.end -= 1),
        ("end mismatch", |hop, _| hop.end += 1),
    ];
    for (len, hop) in [(1, 0), (3, 0), (3, 1), (3, 2)] {
        let mut bench = Bench::new(chain(len));
        let last = format!("sign {}", len - 1);
        for (line, change) in cases {
            let (mut other, mut words) = (bench.hops[hop].clone(), bench.drafts[hop].clone());
            change(&mut other, &mut words);
            bench.after = at(&last, &staged(&bench, "other", hop, &sign(&other, &words)));
            bench.refused(&bench.issue(), &format!("{line} at hop {hop}"));
            assert_eq!(bench.count("sign"), len);
        }
        let forged = damaged(sign(&bench.hops[hop], &bench.drafts[hop]));
        bench.after = at(&last, &staged(&bench, "forged", hop, &forged));
        bench.refused(
            &bench.issue(),
            &format!("authentication failed at hop {hop}"),
        );
        let Refusal::Authentication(at, AuthenticationCause::Anchor(error)) = bench.cause() else {
            panic!("no authentication failure at hop {hop}");
        };
        let AnchorError::ChainHop { hop: link, source } = error else {
            panic!("{error}");
        };
        assert_eq!((at, link), (hop, hop));
        assert!(
            matches!(*source, AnchorError::InvalidSignature(_)),
            "{source}"
        );
        bench.after.clear();
        bench.issued();
    }
}

#[test]
fn a_tighter_child_is_as_wrong_as_a_wider_one() {
    let mut hops = chain(2);
    hops[1].source = edit(&hops[1].source, "LIMIT 3", "LIMIT 2");
    hops[1].draft = edit(&hops[1].draft, "LIMIT 3", "LIMIT 2");
    let mut bench = Bench::new(hops);
    let tighter = edit(&bench.drafts[1], "LIMIT 2 calls", "LIMIT 1 call");
    let action = staged(&bench, "tighter", 1, &sign(&bench.hops[1], &tighter));
    bench.after = at("sign 1", &action);
    bench.refused(&bench.issue(), "policy mismatch at hop 1");
    assert_eq!(bench.count("sign"), 2);
    assert_eq!(bench.cause(), Refusal::Policy(1, PolicyCause::DraftWords));
    bench.after.clear();
    bench.issued();
}

#[test]
fn the_whole_chain_is_authenticated_before_anything_is_compared() {
    let mut bench = Bench::new(chain(3));
    let mut early = bench.hops[1].clone();
    early.start -= 1;
    let middle = staged(&bench, "early", 1, &sign(&early, &bench.drafts[1]));
    let last = damaged(sign(&bench.hops[2], &bench.drafts[2]));
    let last = staged(&bench, "last", 2, &last);
    bench.after = at("sign 2", &format!("{middle}\n{last}"));
    bench.refused(&bench.issue(), "authentication failed at hop 2");
    bench.after = at("sign 2", &middle);
    bench.refused(&bench.issue(), "start mismatch at hop 1");

    // The child still names the approved root while the staged root is another one.
    let root = bench.drafts[0].replace("<= 100.0", "<= 99.0");
    let root = staged(&bench, "root", 0, &sign(&bench.hops[0], &root));
    bench.after = at("sign 0", &root);
    bench.refused(&bench.issue(), "policy mismatch at hop 0");
    assert_eq!(bench.count("sign"), 3);
    bench.after.push_str(&at("sign 2", &last));
    bench.refused(&bench.issue(), "authentication failed at hop 2");
    bench.after.clear();
    bench.issued();
}

#[test]
fn the_retained_definition_decides_the_last_check() {
    let mut bench = Bench::new(chain(2));
    let find = "definition=$(echo \"$root\"/temp/.handfest-*/definition.json)";
    for edit in ["echo >> \"$definition\"", ": > \"$definition\""] {
        bench.after = at("sign 1", &format!("{find}\n{edit}"));
        bench.refused(&bench.issue(), "final profile check failed");
        assert_eq!(bench.count("sign"), 2);
    }
    bench.after.clear();
    bench.issued();
}

#[test]
fn eleven_hops_keep_their_numeric_names() {
    let bench = Bench::new(chain(11));
    let review = bench.review();
    assert_eq!(review.status, 0);
    assert!(review.stdout.contains("hops: 11\n"));
    assert!(review.stdout.contains("=== hop 10 ==="));
    bench.issued();
}

#[test]
fn the_released_set_is_exactly_what_was_signed() {
    let mut bench = Bench::new(chain(3));
    // An entry that stays in the stage was not created by the walkthrough.
    let cases = [
        ("echo kept > \"$stage/.extra\"", Some(".extra")),
        ("mkdir \"$stage/extra\"", Some("extra")),
        ("ln -s \"$root/side\" \"$stage/extra\"", Some("extra")),
        ("ln \"$file\" \"$stage/extra\"", None),
        ("rm \"$file\"", None),
        ("chmod 640 \"$file\"", None),
        ("chmod 400 \"$file\"", None),
        // Refused before the first read, which would find no envelope.
        ("chmod 640 \"$file\"; : > \"$file\"", None),
        (
            "mv \"$file\" \"$moved\"; cp -p \"$moved\" \"$file\"",
            Some("hop-1.json"),
        ),
        (
            "mv \"$file\" \"$moved\"; ln -s \"$moved\" \"$file\"",
            Some("hop-1.json"),
        ),
    ];
    let names_of = "file=\"$stage/hop-1.json\"; moved=\"$root/side/moved\"";
    for (action, left) in cases {
        bench.after = at("sign 2", &format!("{names_of}\n{action}"));
        only(&bench.issue(), "release set mismatch");
        assert_eq!(bench.count("sign"), 3);
        if let Some(left) = left {
            let stage = stage_left(&bench);
            assert_eq!(names(&stage), [left], "{action}");
            fs::remove_dir_all(stage).unwrap();
        }
        bench.is_clean();
    }
    bench.after.clear();
    bench.issued();
}

/// A stage whose two envelopes were admitted, as it is right after the last comparison.
struct Admitted {
    dir: tempfile::TempDir,
    _work: PrivateDir,
    destination: Destination,
    stage: Stage,
    path: PathBuf,
}

impl Admitted {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        for name in ["temp", "outer", "outer/private"] {
            fs::create_dir(dir.path().join(name)).unwrap();
            chmod(&dir.path().join(name), 0o700);
        }
        let work = PrivateDir::create(&dir.path().join("temp")).unwrap();
        let out = dir.path().join("outer/private/released");
        let destination = Destination::open(&out, &work).unwrap();
        let mut stage = Stage::create(&destination).unwrap();
        let mut path = PathBuf::new();
        for (hop, text) in ["root", "child"].iter().enumerate() {
            path = stage.create_output(hop).unwrap();
            fs::write(&path, text).unwrap();
        }
        let admitted = stage.admit().unwrap();
        assert_eq!(admitted, [b"root".to_vec(), b"child".to_vec()]);
        path.pop();
        Self {
            dir,
            _work: work,
            destination,
            stage,
            path,
        }
    }

    fn private(&self) -> PathBuf {
        self.dir.path().join("outer/private")
    }
}

/// Puts a new directory with the same content at the name of `dir`.
fn replace_dir(dir: &Path) {
    let moved = dir.with_file_name("moved");
    fs::rename(dir, &moved).unwrap();
    fs::create_dir(dir).unwrap();
    chmod(dir, 0o700);
    for name in names(&moved) {
        fs::rename(moved.join(&name), dir.join(&name)).unwrap();
    }
}

#[test]
fn the_admitted_set_is_checked_again_at_the_end() {
    let changes: &[fn(&Path)] = &[
        |stage| fs::write(stage.join("hop-1.json"), "chilD").unwrap(),
        |stage| fs::write(stage.join(".extra"), "").unwrap(),
        |stage| fs::remove_file(stage.join("hop-1.json")).unwrap(),
        |stage| chmod(&stage.join("hop-1.json"), 0o400),
        |stage| {
            fs::remove_file(stage.join("hop-1.json")).unwrap();
            fs::write(stage.join("hop-1.json"), "child").unwrap();
            chmod(&stage.join("hop-1.json"), 0o600);
        },
        |stage| replace_dir(stage),
        |stage| replace_dir(stage.parent().unwrap()),
        |stage| chmod(stage, 0o300),
    ];
    for (n, change) in changes.iter().enumerate() {
        let mut one = Admitted::new();
        assert_eq!(one.stage.check_set(&one.destination), Ok(()));
        change(&one.path);
        let checked = one.stage.check_set(&one.destination);
        assert_eq!(checked, Err(Refusal::ReleaseSet), "change {n}");
        chmod(&one.path, 0o700);
    }
}

#[test]
fn an_unclear_destination_is_not_an_absent_one() {
    let one = Admitted::new();
    assert_eq!(one.destination.check_absent(), Ok(()));
    chmod(&one.private(), 0o600);
    assert_eq!(one.destination.check_absent(), Err(Refusal::Release));
    chmod(&one.private(), 0o700);
    symlink("nowhere", one.private().join("released")).unwrap();
    let occupied = Err(Refusal::DestinationOccupied);
    assert_eq!(one.destination.check_absent(), occupied);
}

#[test]
fn a_failed_rename_publishes_nothing_and_leaves_nothing() {
    let one = Admitted::new();
    let released = one.private().join("released");
    // The rename cannot replace a directory that is not empty.
    fs::create_dir(&released).unwrap();
    fs::write(released.join("kept"), "").unwrap();
    let published = one.stage.publish(&one.destination);
    assert_eq!(published, Err(Refusal::Release));
    let private = one.private();
    one.stage.discard();
    assert_eq!(names(&private), ["released"]);
    assert_eq!(names(&released), ["kept"]);

    let one = Admitted::new();
    one.stage.publish(&one.destination).unwrap();
    assert_eq!(names(&one.private()), ["released"]);
    let released = names(&one.private().join("released"));
    assert_eq!(released, ["hop-0.json", "hop-1.json"]);
}

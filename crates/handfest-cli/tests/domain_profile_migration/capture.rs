//! Private captures: signer selection, retained inputs, child streams and their removal.

use std::os::unix::fs::{symlink, MetadataExt};

use super::*;

/// Text that a private stream or file may hold but nobody may ever be shown.
const MARKER: &str = "private-marker";

fn key_text(index: u8) -> String {
    serde_json::to_string(&actor(index).to_key_file()).unwrap()
}

#[test]
fn an_unusable_signer_file_is_refused_at_its_hop_before_any_lookup() {
    let cases: &[fn(&Bench, &Path)] = &[
        |_, key| fs::remove_file(key).unwrap(),
        |b, key| {
            fs::rename(key, b.path("side/key.json")).unwrap();
            symlink(b.path("side/key.json"), key).unwrap();
        },
        |b, key| fs::hard_link(key, b.path("side/key.json")).unwrap(),
        |_, key| {
            fs::remove_file(key).unwrap();
            fs::create_dir(key).unwrap();
        },
        |_, key| chmod(key, 0o000),
    ];
    for hop in 0..3 {
        for damage in cases {
            let bench = Bench::new(chain(3));
            damage(&bench, &bench.key_path(hop));
            bench.issue_refused(&format!("signer capture failed at hop {hop}"));
        }
    }
}

#[test]
fn a_partial_signer_copy_is_refused_and_removed() {
    let mut bench = Bench::new(chain(2));
    let padded = format!("{}{}", key_text(1), " ".repeat(4 << 20));
    fs::write(bench.key_path(1), padded).unwrap();
    bench.issued();
    // The limit stops the copy of the second signer in the middle. It leaves room for the profile
    // files that a coverage build of the children writes.
    bench.process = "trap '' XFSZ; ulimit -f 2048".into();
    bench.issue_refused("signer capture failed at hop 1");
    fs::write(bench.key_path(1), key_text(1)).unwrap();
    bench.issued();
}

#[test]
fn a_working_directory_without_the_exact_mode_is_refused_and_removed() {
    let mut bench = Bench::new(chain(1));
    // The first mask leaves a directory that cannot be opened, the second one that cannot be
    // written. The outcome file, and the profile file of a coverage build, are made before the
    // mask, so they stay readable.
    let profile = r#"if [ "${LLVM_PROFILE_FILE:-}" ]; then
        export LLVM_PROFILE_FILE="${LLVM_PROFILE_FILE%%\%*}$$.profraw"; touch "$LLVM_PROFILE_FILE"
    fi"#;
    for mask in ["777", "277"] {
        let outcome = bench.text("side/outcome");
        bench.process = format!("{profile}; touch '{outcome}'; umask {mask}");
        bench.both_refused("release failed");
    }
    bench.process = "umask 077".into();
    bench.issued();
}

/// Lists mode, links, owner, identity and name of every private file at the first lookup.
const LISTING: &str =
    r#"stat -c '%a %h %u %d:%i %n' "${key%/*}" "${key%/*}"/* > "$root/side/listing""#;

#[test]
fn every_capture_is_private_and_complete_before_the_first_lookup() {
    // One issuer serves two hops from one key file and from one source name per directory.
    let mut hops = chain(3);
    for (hop, (from, to)) in hops.iter_mut().zip([(0, 1), (1, 0), (0, 2)]) {
        (hop.from, hop.to) = (from, to);
    }
    let mut bench = Bench::new(hops);
    for mask in ["000", "022"] {
        bench.process = format!("umask {mask}");
        bench.before = at("keyid 0", LISTING);
        let outcome = bench.issue();
        bench.released(&outcome);
        let released = fs::symlink_metadata(bench.out()).unwrap();
        assert_eq!(released.mode() & 0o7777, 0o700);
        for name in names(&bench.out()) {
            let file = fs::symlink_metadata(bench.out().join(name)).unwrap();
            assert_eq!((file.mode() & 0o7777, file.nlink()), (0o600, 1));
        }
        fs::remove_dir_all(bench.out()).unwrap();

        let listing = fs::read_to_string(bench.path("side/listing")).unwrap();
        let mut lines: Vec<Vec<_>> = listing
            .lines()
            .map(|line| line.split(' ').collect())
            .collect();
        assert_eq!(lines.remove(0)[0], "700");
        let owner = released.uid().to_string();
        let mut identities: Vec<_> = lines.iter().map(|line| line[3]).collect();
        identities.sort_unstable();
        identities.dedup();
        assert_eq!(identities.len(), lines.len());
        for line in &lines {
            assert_eq!(line[..3], ["600", "1", &owner], "{line:?}");
        }
        let names: Vec<_> = lines
            .iter()
            .map(|line| Path::new(line[4]).file_name().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "approved.json",
                "child-12.err",
                "child-12.out",
                "definition.json",
                "draft-0.handfest",
                "draft-1.handfest",
                "draft-2.handfest",
                "plan.json",
                "signer-0.json",
                "signer-1.json",
                "signer-2.json",
                "source-0.json",
                "source-1.json",
                "source-2.json"
            ]
        );
        for hop in 0..3 {
            let used = bench.arg(&format!("keyid {hop}"), "--key");
            assert!(used.ends_with(&format!("/signer-{hop}.json")), "{used}");
            assert_eq!(bench.arg(&format!("sign {hop}"), "--key"), used);
        }
    }
}

#[test]
fn a_file_changed_after_its_capture_no_longer_matters() {
    let mut bench = Bench::new(chain(2));
    for hop in 0..2 {
        // Another valid draft without one restriction, and the same source with another window.
        let draft = bench.drafts[hop].replace(
            "WHERE billing.total <= 100.0",
            "WHERE billing.total <= 200.0",
        );
        fs::write(bench.path(&format!("side/draft-{hop}")), draft).unwrap();
        let mut other = bench.hops[hop].clone();
        other.end -= 1;
        let source = serde_json::to_string(&sign(&other, &bench.sources[hop])).unwrap();
        fs::write(bench.path(&format!("side/source-{hop}")), source).unwrap();
    }
    fs::write(bench.path("side/key"), key_text(7)).unwrap();
    for hop in 0..2 {
        for (file, target) in [
            (format!("side/draft-{hop}"), bench.draft_path(hop)),
            (format!("side/source-{hop}"), bench.source_path(hop)),
            ("side/key".into(), bench.key_path(hop)),
        ] {
            let target = target.to_str().unwrap();
            let (overwrite, replace) = (
                format!("cat \"$root/{file}\" > '{target}'"),
                format!("rm '{target}'; cp \"$root/{file}\" '{target}'"),
            );
            for change in [overwrite, replace] {
                let kept = fs::read(target).unwrap();
                bench.after = at("profile-preflight 0", &change);
                bench.issued();
                assert_ne!(fs::read(target).unwrap(), kept);
                fs::write(target, kept).unwrap();
            }
        }
    }
    // Only the retained definition reaches the signers and the last check.
    bench.after = at("profile-preflight 0", "rm \"$root/definition.json\"");
    bench.issued();
    let operand = bench.arg("sign 1", "--profile");
    assert_eq!(operand, bench.arg("sign 0", "--profile"));
    assert_eq!(operand, bench.arg("profile-preflight 0", "--profile"));
    assert!(
        operand.ends_with("/definition.json") && !operand.contains(&bench.text("definition.json"))
    );
}

#[test]
fn a_signer_that_is_not_the_approved_one_never_signs() {
    for hop in 0..2 {
        let bench = Bench::new(chain(2));
        fs::write(bench.key_path(hop), key_text(7)).unwrap();
        bench.refused(&bench.issue(), &format!("signer mismatch at hop {hop}"));
        assert_eq!((bench.count("keyid"), bench.count("sign")), (hop + 1, 0));
        fs::write(bench.key_path(hop), key_text(bench.hops[hop].from)).unwrap();
        bench.issued();
    }
}

#[test]
fn a_failed_or_malformed_identity_reply_stops_at_its_hop() {
    let mut bench = Bench::new(chain(3));
    let other = actor(7).key_id();
    for hop in 0..3 {
        let call = format!("keyid {hop}");
        let failed = format!("key identification failed at hop {hop}");
        let mismatch = format!("signer mismatch at hop {hop}");
        for (action, line) in [
            ("status=4".to_string(), &failed),
            (format!("echo {MARKER} >> \"$log.out\""), &failed),
            ("echo >> \"$log.out\"".into(), &failed),
            ("sed -i 's/$/ /' \"$log.out\"".into(), &failed),
            ("printf '%s' \"$(cat \"$log.out\")\" > \"$log.out\"".into(), &failed),
            ("echo ed25519:xyz > \"$log.out\"".into(), &failed),
            ("sed -i 's/.$/g/' \"$log.out\"".into(), &failed),
            ("sed -i 's/.$//' \"$log.out\"".into(), &failed),
            ("sed -i 's/$/0/' \"$log.out\"".into(), &failed),
            ("tr a-f A-F < \"$log.out\" | sed 's/^EDED/ed/;s/^ED/ed/' > \"$log.up\"; mv \"$log.up\" \"$log.out\"".into(), &failed),
            (format!("echo {other} > \"$log.out\""), &mismatch),
        ] {
            bench.after = at(&call, &action);
            bench.refused(&bench.issue(), line);
            assert_eq!((bench.count("keyid"), bench.trace().len()), (hop + 1, hop + 1), "{action}");
        }
        // The real command also refuses a damaged file, which stays private.
        bench.after.clear();
        fs::write(bench.key_path(hop), format!("{{\"key_id\":\"{MARKER}\"}}")).unwrap();
        bench.refused(&bench.issue(), &failed);
        assert_eq!(bench.trace().len(), hop + 1);
        fs::write(bench.key_path(hop), key_text(bench.hops[hop].from)).unwrap();
        // Words on stderr alone do not change a successful reply.
        bench.after = at(&call, &format!("echo {MARKER} >> \"$log.err\""));
        bench.issued();
    }
}

#[test]
fn a_captured_signer_is_checked_again_before_the_first_signature() {
    let mut bench = Bench::new(chain(2));
    let capture = |action: &str| {
        let find = "signer=$(echo \"$root\"/temp/.handfest-*/signer-1.json)";
        at("profile-preflight 0", &format!("{find}\n{action}"))
    };
    for action in [
        "chmod 640 \"$signer\"",
        "ln \"$signer\" \"$root/side/link\"",
    ] {
        bench.after = capture(action);
        bench.refused(&bench.issue(), "signer capture failed at hop 1");
        assert_eq!(bench.count("sign"), 0, "{action}");
    }
    bench.after = capture(":");
    bench.issued();
}

#[test]
fn a_working_directory_that_cannot_be_used_or_removed_releases_nothing() {
    let mut bench = Bench::new(chain(2));
    let absent = bench.path("absent");
    bench.write_records();
    fs::write(bench.path("working.json"), "not decoded").unwrap();
    bench.refused(&bench.review_records(&absent), "release failed");
    bench.refused(
        &bench.issue_records(&bench.out(), &absent),
        "release failed",
    );

    // A foreign entry stays, and so does the owner-only directory that holds it.
    let foreign = "echo kept > \"$(dirname \"$key\")/foreign\"";
    bench.before = at("sign 1", foreign);
    only(&bench.issue(), "release failed");
    assert_eq!(names(&bench.path("private")), Vec::<String>::new());
    let left = names(&bench.path("temp"));
    assert_eq!(left.len(), 1);
    let left = bench.path("temp").join(&left[0]);
    assert_eq!(names(&left), ["foreign"]);
    assert_eq!(fs::read_to_string(left.join("foreign")).unwrap(), "kept\n");
    fs::remove_dir_all(left).unwrap();

    // Nothing can be removed from a directory that may not be written.
    bench.before = at("sign 1", "chmod 500 \"$root/temp\"");
    only(&bench.issue(), "release failed");
    chmod(&bench.path("temp"), 0o700);
    assert_eq!(names(&bench.path("private")), Vec::<String>::new());
    let left = names(&bench.path("temp"));
    fs::remove_dir(bench.path("temp").join(&left[0])).unwrap();

    // The same failure withholds an accepted review.
    let foreign = "for dir in \"$root\"/temp/.handfest-*; do echo kept > \"$dir/foreign\"; done";
    bench.before = at("profile-preflight 0", foreign);
    only(&bench.review(), "release failed");
    fs::remove_dir_all(bench.path("temp")).unwrap();
    fs::create_dir(bench.path("temp")).unwrap();
    bench.before.clear();
    bench.accepted();
}

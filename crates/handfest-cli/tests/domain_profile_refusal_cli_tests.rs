//! CLI `check`, `verify` and `sign` on profiled grants without a trusted definition (HF-201).

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use handfest_anchors::SignedMandate;
use handfest_core::ast::MandateId;
use handfest_core::gate::ChainStructureError;
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_ledger::{RecordedDecision, SqliteLedger};
use serde_json::Value;

#[path = "../../handfest-pep/tests/common/profiled_chains.rs"]
mod profiled_chains;
#[path = "../../handfest-pep/tests/common/profiled_rows.rs"]
mod profiled_rows;
#[path = "../../handfest-pep/tests/common/profiled_trust.rs"]
mod profiled_trust;
use profiled_rows::Row;

/// Whole diagnostic of `verify` and `sign` for a sound grant whose definition was not given.
const NO_DEFINITION: &str = "{\"code\":\"profile_context_required\",\"message\":\"mandate pins a profile, but no --profile definition was supplied\"}\n";

/// Isolated working directory. Its `empty` directory is the whole `PATH` of every command.
struct Bench(tempfile::TempDir);

impl Bench {
    fn new() -> Self {
        let bench = Self(tempfile::TempDir::new().unwrap());
        fs::create_dir(bench.path("empty")).unwrap();
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn run(&self, args: &[&str], chain: &[SignedMandate]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
        command.current_dir(self.0.path()).args(args);
        for (hop, signed) in chain.iter().enumerate() {
            let name = format!("hop{hop}.json");
            fs::write(self.path(&name), serde_json::to_string(signed).unwrap()).unwrap();
            command.arg(name);
        }
        command.env("PATH", self.path("empty")).output().unwrap()
    }

    fn check(&self, witness: &str, chain: &[SignedMandate], owner: Option<u8>) -> Output {
        let [action, kind, id] = profiled_chains::REQUEST;
        let actor = profiled_chains::key(3).key_id().to_string();
        #[rustfmt::skip]
        let mut args = vec![
            "check", "--ledger", "ledger.db", "--witness", witness, "--actor-key", &actor,
            "--now", profiled_chains::NOW, "--action", action, "--resource-kind", kind,
            "--resource-id", id,
        ];
        args.extend(profiled_trust::options(self.0.path(), owner));
        args.push("--chain");
        self.run(&args, chain)
    }

    /// Persisted receipts. The listing refuses a quota row whose mandate has no permit.
    fn receipts(&self) -> Vec<RecordedDecision> {
        let ledger = SqliteLedger::open(self.path("ledger.db")).unwrap();
        ledger.list_receipts().unwrap()
    }
}

/// Requires `record` to hold a version 2 receipt of the ruling that `denied` describes: a permit
/// without a reason, or a refusal with its code and its reason and no charge.
fn assert_ruled(record: &RecordedDecision, denied: Option<(RefusalCode, &str)>) {
    let receipt = record.receipt().as_v2().expect("a version 2 receipt");
    assert_eq!(record.reason(), denied.map(|(_, reason)| reason));
    let Some((code, _)) = denied else {
        assert_eq!(receipt.verdict(), VerdictV2::Permit);
        return;
    };
    assert_eq!(receipt.verdict(), VerdictV2::Deny(code));
    assert_eq!(receipt.charges(), []);
}

/// The code that the refusal `reason` of a chain with a profiled hop has in a receipt.
fn code(reason: &str) -> RefusalCode {
    if reason == "profile_context_required" {
        return RefusalCode::ProfileContextRequired;
    }
    assert!(reason.contains(": attenuation check failed: "), "{reason}");
    RefusalCode::Attenuation
}

/// Requires exit status 1 and an empty stdout, and returns the diagnostic.
fn refusal(output: &Output) -> &str {
    let [stdout, stderr] =
        [&output.stdout, &output.stderr].map(|bytes| std::str::from_utf8(bytes).unwrap());
    assert_eq!((output.status.code(), stdout), (Some(1), ""), "{stderr}");
    stderr
}

/// Requires one uncharged denial for every shape under `witness`, whatever the trust choice.
fn check_denies_every_shape(witness: &str) {
    let trials = profiled_trust::OWNERS.into_iter();
    for (owner, refused) in
        trials.flat_map(|owner| profiled_chains::refused().map(|refused| (owner, refused)))
    {
        let bench = Bench::new();
        let output = bench.check(witness, &refused.signed, owner);
        assert_eq!(output.status.code(), Some(1), "{}", refused.shape);
        assert!(output.stderr.is_empty(), "{output:?}");
        let reason = reason(&refused.error);
        let shown: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(shown["verdict"], "deny", "{shown}");
        assert_eq!(shown["reason"], reason);
        let [denial] = &bench.receipts()[..] else {
            panic!("one denial receipt for {}", refused.shape);
        };
        assert_ruled(denial, Some((code(&reason), &reason)));
        assert_eq!(denial.receipt().chain_ids().len(), 3);
    }
}

#[test]
fn check_denies_every_chain_with_a_profiled_hop_and_charges_nothing() {
    check_denies_every_shape("none");
    for owner in profiled_trust::OWNERS {
        let bench = Bench::new();
        let output = bench.check("none", &profiled_chains::control(5), owner);
        let receipts = bench.receipts();
        if owner == Some(9) {
            // The policy does apply: it alone refuses the unprofiled chain.
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let reason = receipts[0].reason().expect("a refusal").to_string();
            assert!(reason.ends_with(" cause=untrusted_owner_root"), "{reason}");
            assert_ruled(&receipts[0], Some((RefusalCode::TrustPolicy, &reason)));
        } else {
            assert!(output.status.success(), "{output:?}");
            assert_ruled(&receipts[0], None);
        }
    }
}

#[cfg(feature = "witness-ots")]
#[test]
fn witnessed_check_denies_every_chain_with_a_profiled_hop_and_anchors_nothing() {
    check_denies_every_shape("ots");
    // Only a permit reaches anchoring. It fails on the missing program and commits nothing.
    let bench = Bench::new();
    let output = bench.check("ots", &profiled_chains::control(5), None);
    let shown = refusal(&output);
    assert!(
        shown.starts_with("error: ledger evaluation failed: "),
        "{shown}"
    );
    assert!(shown.contains("'ots'"), "{shown}");
    assert_eq!(bench.receipts(), []);
}

#[test]
fn verify_without_a_definition_prints_no_verified_object_for_a_profiled_hop() {
    for refused in profiled_chains::refused() {
        let output = Bench::new().run(&["verify"], &refused.signed);
        let expected = match &refused.error {
            ChainStructureError::AttenuationFailed { hop, source } => format!(
                "{{\"code\":\"profile_mismatch\",\"message\":\"attenuation check failed at hop {hop} -> {}: {source}\",\"hop\":{hop}}}\n",
                hop + 1
            ),
            _ => NO_DEFINITION.to_string(),
        };
        assert_eq!(refusal(&output), expected, "{}", refused.shape);
    }
    let output = Bench::new().run(&["verify"], &profiled_chains::control(5));
    let shown: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(shown["status"], "verified", "{shown}");
    assert_eq!(shown["hops"], 3);
}

#[test]
fn sign_without_a_definition_writes_no_envelope_for_a_profiled_draft() {
    let bench = Bench::new();
    let [pinned, ..] = profiled_chains::refused();
    // Hop 0 has no PARENT and hop 1 has one.
    for hop in [0u8, 1] {
        let key = profiled_chains::key(hop).to_key_file();
        fs::write(bench.path("key.json"), serde_json::to_string(&key).unwrap()).unwrap();
        let sign = |chain: &[SignedMandate], key: &str| {
            let words = &chain[usize::from(hop)].canonical_words;
            fs::write(bench.path("draft.hf"), words).unwrap();
            #[rustfmt::skip]
            let args = [
                "sign", "--mandate", "draft.hf", "--out", "out.json", "--key", key,
                "--valid-from", "2026-11-26T10:00:00Z", "--valid-until", "2026-11-26T20:00:00Z",
            ];
            bench.run(&args, &[])
        };
        // A missing key does not change the refusal, so the key was never needed.
        for key in ["key.json", "absent.json"] {
            let output = sign(&pinned.signed, key);
            assert_eq!(refusal(&output), NO_DEFINITION);
            assert!(!bench.path("out.json").exists());
        }
        let output = sign(&profiled_chains::control(5), "key.json");
        assert!(output.status.success(), "{output:?}");
        fs::remove_file(bench.path("out.json")).unwrap();
    }
}

/// Without context the reason is the bare code. A failed link is reported in full.
fn reason(error: &ChainStructureError) -> String {
    match error {
        ChainStructureError::ProfileContextRequired { .. } => error.code().to_string(),
        broken => broken.to_string(),
    }
}

#[test]
fn check_authenticates_stored_rows_before_it_judges_a_profiled_chain() {
    let trials = profiled_trust::OWNERS.into_iter();
    for (owner, refused) in
        trials.flat_map(|owner| profiled_chains::refused().map(|refused| (owner, refused)))
    {
        let context = format!("{} {owner:?}", refused.shape);
        for row in [Row::Unrelated, Row::Revoking, Row::Bad] {
            let bench = Bench::new();
            let id = profiled_rows::record(&bench.path("ledger.db"), &refused.signed, row);
            let output = bench.check("none", &refused.signed, owner);
            if row == Row::Bad {
                let expected = format!(
                    "error: ledger evaluation failed: {}\n",
                    profiled_rows::failed(&id)
                );
                assert_eq!(refusal(&output), expected, "{context}");
                assert_eq!(bench.receipts(), [], "{context}");
                continue;
            }
            // A sound chain meets the revocation first, a broken one its broken link.
            let revoked = row == Row::Revoking && refused.shape == "all hops";
            let expected = if revoked {
                let root = MandateId::sha256(refused.signed[0].canonical_words.as_bytes());
                format!("hop 0: mandate {root} revoked by {id}")
            } else {
                reason(&refused.error)
            };
            let shown: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(1), "{context}");
            assert_eq!(shown["verdict"], "deny", "{context}");
            assert_eq!(shown["reason"], expected, "{context}");
            let [denial] = &bench.receipts()[..] else {
                panic!("one denial receipt for {context}");
            };
            let refusal = if revoked {
                RefusalCode::RevokedMandate
            } else {
                code(&expected)
            };
            assert_ruled(denial, Some((refusal, &expected)));
        }
    }
}

#[test]
fn verify_without_a_definition_refuses_a_profiled_chain_before_it_reads_the_ledger() {
    let bench = Bench::new();
    let [pinned, ..] = profiled_chains::refused();
    let id = profiled_rows::record(&bench.path("ledger.db"), &pinned.signed, Row::Bad);
    let verify = ["verify", "--ledger", "ledger.db"];
    let output = bench.run(&verify, &pinned.signed);
    assert_eq!(refusal(&output), NO_DEFINITION);
    // The same row stops a chain that needs no definition.
    let output = bench.run(&verify, &profiled_chains::control(5));
    let expected = format!("error: stored revocation {id} failed cryptographic verification: invalid anchor signature: signature error\n");
    assert_eq!(refusal(&output), expected);
}

#[test]
fn revoke_checks_a_profiled_grant_and_its_output_before_it_records() {
    let bench = Bench::new();
    let [pinned, ..] = profiled_chains::refused();
    let root = &pinned.signed[0];
    let key = profiled_chains::key(0).to_key_file();
    fs::write(bench.path("key.json"), serde_json::to_string(&key).unwrap()).unwrap();
    let mut altered = root.clone();
    altered.canonical_words = altered.canonical_words.replace("LIMIT 5", "LIMIT 6");
    assert_ne!(altered.canonical_words, root.canonical_words);
    for (name, grant) in [("root.json", root), ("altered.json", &altered)] {
        fs::write(bench.path(name), serde_json::to_string(grant).unwrap()).unwrap();
    }
    let revoke = |grant: &str, out: &str| {
        #[rustfmt::skip]
        let args = [
            "revoke", "--mandate", grant, "--effective", profiled_chains::NOW,
            "--key", "key.json", "--ledger", "ledger.db", "--out", out,
        ];
        bench.run(&args, &[])
    };
    let output = revoke("altered.json", "out.json");
    let expected = "error: mandate signature verification failed for 'altered.json': ";
    assert!(refusal(&output).starts_with(expected), "{output:?}");
    let output = revoke("root.json", "absent/out.json");
    let expected = "error: failed to open 'absent/out.json' for writing: ";
    assert!(refusal(&output).starts_with(expected), "{output:?}");
    for file in ["ledger.db", "out.json"] {
        assert!(!bench.path(file).exists(), "{file}");
    }
    // No definition is needed to withdraw a profiled grant.
    let output = revoke("root.json", "out.json");
    assert!(output.status.success(), "{output:?}");
    let ledger = SqliteLedger::open_read_only(bench.path("ledger.db")).unwrap();
    assert_eq!(ledger.list_stored_revocations().unwrap().len(), 1);
}

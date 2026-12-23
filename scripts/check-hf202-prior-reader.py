#!/usr/bin/env python3
"""Show what a reader built before HF-202 does with its new codes and its new definition member.

Extracts the planning base into a new temporary directory, builds a probe there with its own target
directory, and requires that the old reader refuses every frame of hf202_code_frames.txt as an
invalid refusal code without moving its cursor, and refuses a definition with max_age_seconds.
Everything it made is deleted. No network is used.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BASE = "896b7b23d393e97cd0a7a4a8ed08d57b5d7f1d50"
FRAMES = "crates/handfest-core/tests/fixtures/hf202_code_frames.txt"
CRATE = "crates/handfest-core"
PROBE = r'''
use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{build_denial_receipt_v2, ActionRequest};
use handfest_core::profile::{ProfileDigest, ProfileRef, ProfileRegistry};
use handfest_core::receipt::{ReceiptCursor, ReceiptError, ReceiptInput};

const FRAMES: &str = include_str!("hf202_code_frames.txt");
const BODY: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "ops.v1",
  "actions": { "mail.send": { "meaning": "Send", "resource_kinds": ["mailbox"] } },
  "resources": { "mailbox": { "meaning": "Mailbox", "id_scope": "org/*" } },
  "facts": { "m.size": { "meaning": "Size", "type": "int", "unit": "bytes", "producers": ["gateway"] } }
}"#;

#[test]
fn an_earlier_reader_refuses_every_new_code_and_keeps_its_cursor() {
    let request = ActionRequest {
        actor_key: KeyId::new("ed25519", "1".repeat(64)).unwrap(),
        action: "mail.send".into(),
        resource_kind: "mailbox".into(),
        resource_id: "org/a".into(),
    };
    let known = |prev: Option<MandateId>| build_denial_receipt_v2(vec![], &request, 5_000, prev);
    let first = known(None).unwrap();
    let second = known(Some(first.receipt_hash())).unwrap().encode();
    let mut codes = Vec::new();
    for line in FRAMES.lines() {
        let (code, hex) = line.split_once(' ').unwrap();
        let frame: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect();
        let mut fresh = ReceiptCursor::new();
        let mut used = ReceiptCursor::new();
        used.append(ReceiptInput::V2(&first.encode())).unwrap();
        for cursor in [&mut fresh, &mut used] {
            let before = cursor.clone();
            let refused = cursor.append(ReceiptInput::V2(&frame));
            assert_eq!(refused, Err(ReceiptError::InvalidRefusalCode), "code {code}");
            assert_eq!(*cursor, before, "code {code}");
        }
        fresh.append(ReceiptInput::V2(&first.encode())).unwrap();
        used.append(ReceiptInput::V2(&second)).unwrap();
        codes.push(code.parse::<u8>().unwrap());
    }
    assert_eq!(codes, (30..=47).collect::<Vec<_>>());
}

#[test]
fn an_earlier_verifier_refuses_a_definition_with_a_limit() {
    let build = |body: &str| {
        let pin = ProfileRef::new("ops.v1", ProfileDigest::sha256(body.as_bytes())).unwrap();
        ProfileRegistry::build(&[(pin, body.as_bytes())])
            .map(drop)
            .map_err(|error| error.code())
    };
    assert_eq!(build(BODY), Ok(()));
    let list = r#""producers": ["gateway"]"#;
    let limited = BODY.replace(list, &format!(r#"{list}, "max_age_seconds": 300"#));
    assert_ne!(limited, BODY);
    assert_eq!(build(&limited), Err("profile_invalid_definition"));
}
'''


def probe(work: Path) -> None:
    tree = work / "tree"
    tree.mkdir()
    archive = subprocess.run(
        ["git", "-C", str(ROOT), "archive", BASE], check=True, stdout=subprocess.PIPE
    )
    subprocess.run(["tar", "-x", "-C", str(tree)], input=archive.stdout, check=True)
    tests = tree / CRATE / "tests"
    (tests / "hf202_prior_reader.rs").write_text(PROBE, encoding="utf-8")
    shutil.copyfile(ROOT / FRAMES, tests / "hf202_code_frames.txt")
    command = ["cargo", "test", "--locked", "--offline", "-p", "handfest-core"]
    subprocess.run(
        [*command, "--test", "hf202_prior_reader"],
        cwd=tree,
        env={**os.environ, "CARGO_TARGET_DIR": str(work / "target")},
        check=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--work-dir",
        type=Path,
        help="existing directory for the temporary tree, if the default is too small",
    )
    work_dir = parser.parse_args().work_dir
    if work_dir is not None and work_dir.resolve().is_relative_to(ROOT):
        parser.error("the work directory must lie outside this checkout")
    with tempfile.TemporaryDirectory(prefix="hf202-prior-", dir=work_dir) as made:
        try:
            probe(Path(made))
        except subprocess.CalledProcessError as error:
            print(f"FAILED: {error}", file=sys.stderr)
            return 1
    print(f"a reader of {BASE[:7]} refuses codes 30 to 47 and the new definition member")
    return 0


if __name__ == "__main__":
    sys.exit(main())

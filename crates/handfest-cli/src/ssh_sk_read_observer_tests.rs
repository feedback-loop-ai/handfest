use super::{resolve_signer, ssh_sk_public_fixture, SignerConfig};
use handfest_anchors::{
    AnchorError, AssuranceLevel, CommandOutput, CommandRunner, MandateSigner, SshSkSigner,
};
use std::{
    fs,
    path::Path,
    time::{Duration, SystemTime},
};

struct NoCommands;

impl CommandRunner for NoCommands {
    fn run(&self, _: &str, _: &[&str], _: &[u8]) -> Result<CommandOutput, AnchorError> {
        panic!("resolving a public key must not launch a signing command")
    }
}

fn accessed(path: &Path) -> SystemTime {
    fs::metadata(path).unwrap().accessed().unwrap()
}

// Reading metadata leaves atime alone. Backdate enough for relatime, and
// use the actual value stored by this filesystem as the comparison point.
fn arm(path: &Path, contents: &[u8]) -> SystemTime {
    fs::write(path, contents).unwrap();
    let modified = fs::metadata(path).unwrap().modified().unwrap();
    let earlier = modified - Duration::from_secs(2 * 86_400);
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_times(fs::FileTimes::new().set_accessed(earlier))
        .unwrap();
    drop(file);
    let actual = accessed(path);
    assert!(actual < modified, "could not arm {path:?}");
    actual
}

fn observe(label: &str, resolve: impl Fn(&Path) -> Result<(String, AssuranceLevel), String>) {
    let temp = tempfile::tempdir().unwrap();
    let (public, expected) = ssh_sk_public_fixture();
    let read = temp.path().join("discarded");
    let idle = temp.path().join("idle");
    let before_read = arm(&read, b"read control");
    let before_idle = arm(&idle, b"idle control");
    drop(fs::read(&read).unwrap());
    assert!(
        accessed(&read) > before_read,
        "{label}: insensitive atime control"
    );

    let direct = temp.path().join("direct.pub");
    let before_direct = arm(&direct, public.as_bytes());
    let signer = resolve(&direct).unwrap();
    assert!(
        accessed(&direct) > before_direct,
        "{label}: direct public file"
    );
    assert_eq!(signer, (expected.clone(), AssuranceLevel::Passkey));

    let key = temp.path().join("fixture");
    let companion = key.with_extension("pub");
    let before_key = arm(&key, b"readable dummy handle");
    let before_pub = arm(&companion, public.as_bytes());
    let signer = resolve(&key).unwrap();
    assert!(
        accessed(&companion) > before_pub,
        "{label}: companion public file"
    );
    assert_eq!(
        accessed(&key),
        before_key,
        "{label}: unexpected handle read"
    );
    assert_eq!(signer, (expected, AssuranceLevel::Passkey));

    let orphan = temp.path().join("orphan");
    let before_orphan = arm(&orphan, b"readable dummy orphan");
    let missing = orphan.with_extension("pub");
    assert!(!missing.exists());
    let err = resolve(&orphan).expect_err("missing companion must be refused");
    assert_eq!(accessed(&orphan), before_orphan, "{label}: orphan was read");
    let detail = format!(
        "expected '.pub' file or companion '{}' alongside '{}'",
        missing.display(),
        orphan.display()
    );
    assert!(err.contains(&detail), "{label}: {err}");
    assert_eq!(
        accessed(&idle),
        before_idle,
        "{label}: idle control changed"
    );
}

#[test]
fn ssh_sk_companion_lookup_observes_reads_at_both_entry_points() {
    observe("anchor", |path| {
        match SshSkSigner::from_key_path(path, NoCommands) {
            Ok(signer) => Ok((signer.key_id().to_string(), signer.assurance())),
            Err(AnchorError::InvalidPublicKey(detail)) => Err(detail),
            Err(other) => panic!("unexpected anchor error: {other}"),
        }
    });
    observe("CLI", |path| {
        let config = SignerConfig::SshSk {
            key_path: path.to_owned(),
        };
        match resolve_signer(&config) {
            Ok(signer) => Ok((signer.key_id().to_string(), signer.assurance())),
            Err(detail) => {
                assert!(
                    detail.contains("failed to load SSH security key"),
                    "{detail}"
                );
                Err(detail)
            }
        }
    });
}

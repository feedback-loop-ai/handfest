//! Public MCP snapshot check for one pre-signed SSH-SK P-256 revocation.
//! See docs/reference/p256-conformance.md.

use handfest_anchors::{AnchorError, SignedRevocation};
use handfest_core::revocation::RevocationTarget;
use handfest_mcp::{verify_revocations, ProxyError};

#[test]
fn ssh_sk_p256_revocation_reaches_mcp_snapshot() {
    let fixture = include_str!("fixtures/hf105-ssh-sk-p256-revocation.json");
    let signed: SignedRevocation = serde_json::from_str(fixture).unwrap();
    let snapshot = verify_revocations(std::slice::from_ref(&signed)).unwrap();
    assert_eq!(snapshot.len(), 1);
    let (id, verified) = snapshot.iter().next().unwrap();
    // Both pins were computed from the canonical text with SHA-256, outside Handfest.
    assert_eq!(
        id.to_string(),
        "sha256:d594a48ecde02fbe6b07f4f25286b60b37c634f2c520f2b5a276c1fcfcd4c9e9"
    );
    assert_eq!(&verified.ast.revocation_id(), id);
    let RevocationTarget::Mandate(target) = verified.ast.target() else {
        panic!("expected a mandate target, got {:?}", verified.ast.target());
    };
    assert_eq!(
        target.to_string(),
        "sha256:47641d53dd56806a770430f7e3af5f2d755fcc132ca20994af191486eb351207"
    );

    // The envelope ends with the 33-byte s mpint, one flags byte and a four-byte counter.
    // Flipping the low bit of s keeps every length, the sign byte and the scalar range, so the
    // refusal comes from ECDSA verification.
    let ending =
        "0000002100f22bceabcfba79e08bf1995c5af46f68f79e6cbe1076c06a8b8902c8fa975e880500000012";
    let head = signed.signature_hex.strip_suffix(ending).unwrap();
    let mut changed = signed.clone();
    changed.signature_hex = format!("{head}{}", ending.replace("880500000012", "890500000012"));
    assert_eq!(changed.signature_hex.len(), signed.signature_hex.len());
    assert_ne!(changed, signed);
    let changed: SignedRevocation =
        serde_json::from_slice(&serde_json::to_vec(&changed).unwrap()).unwrap();
    match verify_revocations(&[changed]).unwrap_err() {
        ProxyError::Anchor(AnchorError::InvalidSignature(message)) => {
            assert_eq!(message, "P-256 ECDSA signature verification failed");
        }
        other => panic!("expected a cryptographic signature mismatch, got {other:?}"),
    }
}

//! The demonstration, line by line, and the provider that it uses.

use std::fs;

use handfest_core::operation::Payload;
use handfest_pep::FixedClock;
use tempfile::TempDir;

use crate::draft_cases::Message;
use crate::flow::{flow, REVIEW_BEGINS, REVIEW_ENDS};
use crate::host::{checked, Answer, Expected, Provider as _};
use crate::provider::AcceptingProvider;
use crate::world::{parties, text_for, NOW};

/// The digest was computed from the layout of the data model without this example's encoder.
const LINES: &str = r#"----- the sender reads -----
Handfest example draft, format 1:
Operation:
  "send-03030303030303030303030303030303"
Blinding value:
  "0404040404040404040404040404040404040404040404040404040404040404"
From:
  "desk@example.org"
To:
  "ada@example.net"
Cc:
  (none)
Bcc:
  "archive@example.net"
Subject:
  "Your order"
Body:
  "Dear Ada,\n"
  "your synthetic order is ready.\n"
Attachment 1 name:
  "order.csv"
Attachment 1 media type:
  "text/csv"
Attachment 1 length:
  "20"
Attachment 1 SHA-256:
  "93a58027f00f027fb313fa4b75a2a1361c01d0002f310a1cb5dc2ce45ba1ade4"
Approval digest:
  "sha256:7c2597d76a3f9011a1e5ca66a199a791e5176f54117a89cc899d9da9e308603f"
Text to be signed:
| HANDFEST v1
| FROM human "Dana Example" (key: ed25519:8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c)
| TO agent "desk-agent" (key: ed25519:8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394)
| DELEGATION max 0 hops
| ALLOW mail.send
| ON mailbox "desk@example.org"
| WHERE draft.sha256 == "sha256:7c2597d76a3f9011a1e5ca66a199a791e5176f54117a89cc899d9da9e308603f"
| LIMIT 1 call
Valid from:
  "2026-11-25T09:46:40Z"
Valid until:
  "2026-11-25T10:46:40Z"
----- end of what the sender reads -----
The approved send: accepted by the provider
  provider calls so far: 1
The same send asked for again: accepted by the provider
  provider calls so far: 1
An edited draft under that approval: refused: the signed text does not approve this draft
Another send, revoked after its claim: not handed off: RevokedMandate
  provider calls so far: 1
Effects at the provider, which is a fake and sends no mail: 1"#;

#[test]
fn prints_exactly_these_lines() {
    let dir = TempDir::new().unwrap();
    let key_file = dir.path().join("commitment.key");
    fs::write(&key_file, [0xc7; 32]).unwrap();
    let mut drawn = 0;
    let counted = || {
        drawn += 1;
        [drawn; 32]
    };
    let lines = flow(dir.path(), &key_file, FixedClock::new(NOW), counted).unwrap();
    assert_eq!(lines, LINES.lines().collect::<Vec<_>>());

    let begins = lines.iter().position(|line| line == REVIEW_BEGINS).unwrap();
    let ends = lines.iter().position(|line| line == REVIEW_ENDS).unwrap();
    let (review, after) = lines.split_at(ends);
    assert_eq!(begins, 0);
    for private in [
        "archive@example.net",
        "eve@example.net",
        "Your order",
        "Your next order",
        "synthetic order is ready",
    ] {
        assert!(!after.join("\n").contains(private), "{private}");
    }
    assert!(review.join("\n").contains("archive@example.net"));
}

/// The demonstration calls it once for each key. A key that comes back has no second effect, and
/// with other content it is refused.
#[test]
fn the_provider_of_the_demonstration_honors_keys() {
    let sample = Message::sample();
    let mut longer = Message::sample();
    longer.fields.body.push('.');
    let mut provider = AcceptingProvider::default();
    for (message, key, answer, effects) in [
        (&sample, "a", Answer::Accepted, 1),
        (&sample, "a", Answer::Accepted, 1),
        (&longer, "a", Answer::Refused, 1),
        (&longer, "b", Answer::Accepted, 2),
    ] {
        let parcel = message.parcel();
        let expected = Expected {
            operation: parcel.draft().operation(),
            parties: &parties(),
            approved: &text_for(&parcel),
            payload: Payload::Digest(parcel.digest()),
        };
        let contents = message.contents.clone();
        let checked = checked(parcel.canonical().to_vec(), contents, &expected).unwrap();
        assert_eq!(provider.send(checked, key), Some(answer));
        assert_eq!(provider.effects(), effects);
    }
    assert_eq!(provider.calls, 4);
}

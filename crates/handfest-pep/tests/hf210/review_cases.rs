//! The screen that the sender reads: every bound item, and nothing that passes for another.

use handfest_core::ast::{MAX_RFC3339_TIMESTAMP, MIN_RFC3339_TIMESTAMP};
use handfest_core::ActorKind;

use crate::approval::Parties;
use crate::draft::DraftRefusal;
use crate::draft_cases::Message;
use crate::outcome::Refusal;
use crate::review::{review, Review};
use crate::world::{key, parties, text_for, AGENT, END, SENDER, START};

fn reviewed(message: &Message) -> Review {
    let parcel = message.parcel();
    review(
        &parties(),
        parcel.canonical(),
        &message.contents,
        START,
        END,
    )
    .unwrap()
}

/// The lines under a label up to the next label.
fn under<'a>(screen: &'a str, label: &str) -> Vec<&'a str> {
    let after = screen.lines().skip_while(|line| *line != label).skip(1);
    after.take_while(|line| line.starts_with(' ')).collect()
}

/// The whole screen of the sample. The three digests were computed with Python's `hashlib`.
#[test]
fn every_bound_item_and_the_window() {
    let message = Message::sample();
    let Review { screen, text } = reviewed(&message);
    assert_eq!(text, text_for(&message.parcel()));
    let signed: String = text.lines().map(|line| format!("| {line}\n")).collect();
    let expected = format!(
        r#"Handfest example draft, format 1:
Operation:
  "send-000102030405060708090a0b0c0d0e0f"
Blinding value:
  "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
From:
  "Desk@example.org"
To:
  "ada@example.net"
  "bob@example.net"
Cc:
  "cy@example.net"
Bcc:
  "dee@example.net"
Subject:
  "Your synthetic order"
Body:
  "Dear example,\n"
  "it is ready.\n"
Attachment 1 name:
  "order.csv"
Attachment 1 media type:
  "text/csv"
Attachment 1 length:
  "8"
Attachment 1 SHA-256:
  "492d5ea496056f1a6a6592241032fab764c321596317930b4fa0e1e8bc3b7470"
Attachment 2 name:
  "note.txt"
Attachment 2 media type:
  "text/plain"
Attachment 2 length:
  "9"
Attachment 2 SHA-256:
  "b3cc0475bb78a5026098858e9889acf666d31062d513d303314eca31d36e72f2"
Approval digest:
  "sha256:5acbfac33c35e438ab60a4169de122b185c24a9db6c8e4560f3ed6c480964306"
Text to be signed:
{signed}Valid from:
  "2026-11-25T09:45:00Z"
Valid until:
  "2026-11-25T09:48:20Z"
"#
    );
    assert_eq!(screen, expected);

    let mut bare = message;
    (bare.fields.cc, bare.fields.bcc) = (Vec::new(), Vec::new());
    (bare.fields.subject, bare.fields.body) = (String::new(), String::new());
    let screen = reviewed(&bare).screen;
    for label in ["Cc:", "Bcc:", "Subject:", "Body:"] {
        assert_eq!(under(&screen, label), ["  (none)"], "{label}");
    }
}

#[test]
fn imitation_and_unprintable_text_stay_inside_their_field() {
    let honest = reviewed(&Message::sample()).screen;
    let labels = |screen: &str| -> Vec<String> {
        let ends = |line: &&str| !line.starts_with([' ', '|']);
        screen.lines().filter(ends).map(str::to_string).collect()
    };

    let mut message = Message::sample();
    message.fields.subject = "\"\\ (none) \u{202e}\u{e9}\u{1f600}".to_string();
    message.fields.body = format!(
        "Bcc:\n  (none)\n  \"x\"\r\n| LIMIT 9 calls\n  +\"y\"\n\tend \\n\n{}\u{2028}{}",
        "a".repeat(71),
        "b".repeat(72),
    );
    message.fields.attachments[0].name = "Valid until: \u{200b}.csv".to_string();
    let screen = reviewed(&message).screen;
    assert_eq!(
        labels(&screen),
        labels(&honest),
        "a value made or hid a label"
    );
    assert!(screen
        .bytes()
        .all(|byte| matches!(byte, b'\n' | b' '..=b'~')));
    assert_eq!(
        under(&screen, "Subject:"),
        [r#"  "\"\\ (none) \u{202E}\u{E9}\u{1F600}""#]
    );
    let (a, b) = ("a".repeat(71), "b".repeat(64));
    assert_eq!(
        under(&screen, "Body:"),
        [
            r#"  "Bcc:\n""#,
            r#"  "  (none)\n""#,
            r#"  "  \"x\"\r\n""#,
            r#"  "| LIMIT 9 calls\n""#,
            r#"  "  +\"y\"\n""#,
            r#"  "\tend \\n\n""#,
            &format!("  \"{a}\""),
            // An escape is never split, so it opens the next chunk.
            &format!("  +\"\\u{{2028}}{b}\""),
            r#"  +"bbbbbbbb""#,
        ]
    );
    assert_eq!(under(&screen, "Bcc:"), [r#"  "dee@example.net""#]);
    assert_eq!(
        under(&screen, "Attachment 1 name:"),
        [r#"  "Valid until: \u{200B}.csv""#]
    );
}

/// The mailbox is the one value of the draft in the signed text, whose lines are not wrapped.
#[test]
fn a_long_mailbox_makes_no_label() {
    let local = "Valid-until.Bcc.Text-to-be-signed.".repeat(7);
    let from = format!("{local}Bcc@example.org");
    let from = format!("{}{from}", "x".repeat(256 - from.len()));
    let mut message = Message::sample();
    message.fields.from.clone_from(&from);
    let screen = reviewed(&message).screen;
    let chunks = [&from[..72], &from[72..144], &from[144..216], &from[216..]];
    assert_eq!(
        under(&screen, "From:"),
        [
            format!("  \"{}\"", chunks[0]),
            format!("  +\"{}\"", chunks[1]),
            format!("  +\"{}\"", chunks[2]),
            format!("  +\"{}\"", chunks[3]),
        ]
    );
    assert!(screen.contains(&format!("\n| ON mailbox \"{from}\"\n")));
    let with_colon: Vec<&str> = screen.lines().filter(|line| line.ends_with(':')).collect();
    let fixed = [
        "Handfest example draft, format 1:",
        "Operation:",
        "Blinding value:",
        "From:",
        "To:",
        "Cc:",
        "Bcc:",
        "Subject:",
        "Body:",
        "Attachment 1 name:",
        "Attachment 1 media type:",
        "Attachment 1 length:",
        "Attachment 1 SHA-256:",
        "Attachment 2 name:",
        "Attachment 2 media type:",
        "Attachment 2 length:",
        "Attachment 2 SHA-256:",
        "Approval digest:",
        "Text to be signed:",
        "Valid from:",
        "Valid until:",
    ];
    assert_eq!(with_colon, fixed);
    let from_the_first_column = |line: &&str| !line.starts_with("  ") && !line.starts_with("| ");
    let labels: Vec<&str> = screen.lines().filter(from_the_first_column).collect();
    assert_eq!(labels, fixed, "every label ends with a colon");
}

/// An actor's name comes from the host's configuration and is signed as it is.
#[test]
fn the_signed_text_shows_what_is_not_printable() {
    let parties = Parties::new(
        (ActorKind::Human, "D\u{e4}na \\u{1}", key(SENDER).key_id()),
        (ActorKind::Agent, "desk-agent", key(AGENT).key_id()),
    );
    let message = Message::sample();
    let canonical = message.parcel().canonical().to_vec();
    let shown = review(&parties.unwrap(), &canonical, &message.contents, START, END).unwrap();
    assert!(shown.text.contains("human \"D\u{e4}na \\\\u{1}\""));
    assert!(shown
        .screen
        .contains(r#"| FROM human "D\u{E4}na \\u{1}" (key: "#));
}

#[test]
fn a_time_that_cannot_be_written_gives_no_screen() {
    let message = Message::sample();
    let canonical = message.parcel().canonical().to_vec();
    let window = |from, until| review(&parties(), &canonical, &message.contents, from, until);
    let (first, last) = (MIN_RFC3339_TIMESTAMP, MAX_RFC3339_TIMESTAMP);
    let screen = window(first, last).unwrap().screen;
    assert_eq!(
        under(&screen, "Valid from:"),
        [r#"  "0000-01-01T00:00:00Z""#]
    );
    assert_eq!(
        under(&screen, "Valid until:"),
        [r#"  "9999-12-31T23:59:59Z""#]
    );
    for outside in [first - 1, last + 1] {
        assert_eq!(window(outside, END).unwrap_err(), Refusal::Window);
        assert_eq!(window(START, outside).unwrap_err(), Refusal::Window);
    }
}

/// The review shows nothing that the bytes do not hold, so it takes no content for another.
#[test]
fn other_content_gives_no_screen() {
    let message = Message::sample();
    let canonical = message.parcel().canonical().to_vec();
    let mut contents = message.contents;
    contents[1] = b"synthetiC".to_vec();
    let refused = review(&parties(), &canonical, &contents, START, END).unwrap_err();
    assert_eq!(refused, Refusal::Draft(DraftRefusal::Content(1)));
}

//! The oracle of the replay: what a client writes for each step, and the exact bytes that it must
//! get for each expected reply. It is the seam beside `Adapter` for a further transport.
//!
//! The wire forms are written here a second time, by hand, and share no code with the adapters. An
//! adapter that drops, adds or changes anything therefore differs from these bytes.

use serde::{Deserialize, Serialize};

use crate::closed::{Field, Part};
use crate::rest;
use crate::table::{Asked, Page, Tamper, Told};

/// One transport as its caller sees it.
pub(crate) trait Client {
    type Input;
    type Output;

    /// The wire form of `asked` in the request with the number `id`. `cursor` is the text of the
    /// cursor that it states, if it states one. None is for what this transport cannot write.
    fn request(
        &self,
        id: usize,
        asked: &Asked,
        cursor: Option<&str>,
        tamper: Option<&Tamper>,
    ) -> Option<Self::Input>;
    /// The bytes that must follow when request `id`, which asked `asked`, is told `told`.
    fn expected(&self, id: usize, asked: &Asked, told: &Told, cursor: Option<&str>) -> String;
    /// The bytes that an adapter has written.
    fn written(&self, output: &Self::Output) -> String;
    /// What `written` says once the framing of the transport is taken off.
    fn body(&self, written: &str) -> String;
}

pub(crate) struct RestClient;
pub(crate) struct McpClient;

/// The JSON object of an operation: each member with its value in JSON, in the order of the
/// contracts.
type Members = Vec<(String, String)>;

impl Client for RestClient {
    type Input = rest::Request;
    type Output = rest::Response;

    fn request(
        &self,
        _: usize,
        asked: &Asked,
        cursor: Option<&str>,
        tamper: Option<&Tamper>,
    ) -> Option<rest::Request> {
        let (address, folder) = place(asked);
        let folder = format!("/v1/mailboxes/{address}/folders/{folder}");
        let mut members = asked_members(asked, cursor);
        let (method, mut path) = match asked {
            Asked::Read(read) => {
                // The path states all of it, so there is no body to change.
                members.clear();
                let part = part_word(read.part);
                ("GET", format!("{folder}/messages/{}/{part}", read.message))
            }
            Asked::List(_) => ("POST", format!("{folder}/list")),
            Asked::Wait(_) => ("POST", format!("{folder}/wait")),
            Asked::Subscribe(_) => ("POST", format!("{folder}/subscribe")),
        };
        let body = match tamper {
            Some(Tamper::UnknownOperation) => {
                path.truncate(path.rfind('/')?);
                path.push_str("/purge");
                object(&members)
            }
            Some(tamper) => tampered(members.clone(), tamper)?,
            None => object(&members),
        };
        let has_body = !members.is_empty() || matches!(tamper, Some(Tamper::Add(_)));
        Some(rest::Request {
            method: method.into(),
            path,
            body: has_body.then_some(body),
        })
    }

    fn expected(&self, _: usize, asked: &Asked, told: &Told, cursor: Option<&str>) -> String {
        let body = reply_body(asked, told, cursor);
        let is_stream = matches!(asked, Asked::Subscribe(_));
        match told {
            Told::Event(_) if is_stream => format!("data: {body}\n\n"),
            Told::Ended if is_stream => "event: ended\ndata: {}\n\n".into(),
            Told::Data(_) | Told::Page(_) | Told::Event(_) | Told::Ended => format!("200\n{body}"),
            Told::BadRequest => format!("400\n{body}"),
            Told::Refused => format!("403\n{body}"),
            Told::Unavailable => format!("503\n{body}"),
        }
    }

    fn written(&self, output: &rest::Response) -> String {
        match output {
            rest::Response::Answer { status, body } => format!("{status}\n{body}"),
            rest::Response::Frame(frame) => frame.clone(),
        }
    }

    fn body(&self, written: &str) -> String {
        if written.starts_with("event: ended\n") {
            return r#"{"ended":true}"#.into();
        }
        let framed = written.strip_prefix("data: ");
        let framed = framed.and_then(|text| text.strip_suffix("\n\n"));
        let answered = written.split_once('\n').map(|(_, body)| body);
        framed.or(answered).unwrap_or(written).into()
    }
}

impl Client for McpClient {
    type Input = String;
    type Output = String;

    fn request(
        &self,
        id: usize,
        asked: &Asked,
        cursor: Option<&str>,
        tamper: Option<&Tamper>,
    ) -> Option<String> {
        let (address, folder) = place(asked);
        let mut members = vec![
            ("address".into(), json(address)),
            ("folder".into(), json(folder)),
        ];
        members.extend(asked_members(asked, cursor));
        let (name, arguments) = match (asked, tamper) {
            (_, Some(Tamper::UnknownOperation)) => ("mail_purge", object(&members)),
            (Asked::Read(_), _) => ("mail_read", tampered_or_not(members, tamper)?),
            (Asked::List(_), _) => ("mail_list", tampered_or_not(members, tamper)?),
            (Asked::Wait(_), _) => ("mail_wait", tampered_or_not(members, tamper)?),
            (Asked::Subscribe(_), _) => ("mail_subscribe", tampered_or_not(members, tamper)?),
        };
        Some(format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{arguments}}}}}"#
        ))
    }

    fn expected(&self, id: usize, asked: &Asked, told: &Told, cursor: Option<&str>) -> String {
        let text = json(&reply_body(asked, told, cursor));
        let content = format!(r#""content":[{{"type":"text","text":{text}}}]"#);
        if let (Asked::Subscribe(_), Told::Event(_)) = (asked, told) {
            return format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/mail/event","params":{{"requestId":{id},{content}}}}}"#
            );
        }
        let is_error = matches!(told, Told::Refused | Told::BadRequest | Told::Unavailable);
        format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{{content},"isError":{is_error}}}}}"#)
    }

    fn written(&self, output: &String) -> String {
        output.clone()
    }

    fn body(&self, written: &str) -> String {
        let sent = serde_json::from_str::<Sent>(written).ok();
        let carried = sent.and_then(|sent| sent.result.or(sent.params));
        let text = carried.and_then(|carried| carried.content.into_iter().next());
        text.map_or_else(|| written.into(), |content| content.text)
    }
}

/// The members of an MCP message that hold what was said.
#[derive(Deserialize)]
struct Sent {
    result: Option<Carried>,
    params: Option<Carried>,
}

#[derive(Deserialize)]
struct Carried {
    content: Vec<Content>,
}

#[derive(Deserialize)]
struct Content {
    text: String,
}

fn json(value: &(impl Serialize + ?Sized)) -> String {
    serde_json::to_string(value).expect("a text, a number or a list of words")
}

fn place(asked: &Asked) -> (&str, &str) {
    match asked {
        Asked::Read(read) => (&read.address, &read.folder),
        Asked::List(list) => (&list.address, &list.folder),
        Asked::Wait(watch) | Asked::Subscribe(watch) => (&watch.address, &watch.folder),
    }
}

const fn part_word(part: Part) -> &'static str {
    match part {
        Part::Code => "code",
        Part::Headers => "headers",
        Part::Body => "body",
        Part::Preview => "preview",
    }
}

const fn field_word(field: Field) -> &'static str {
    match field {
        Field::Code => "code",
        Field::Headers => "headers",
        Field::Body => "body",
        Field::Preview => "preview",
        Field::Ref => "ref",
    }
}

/// The members beside the address and the folder.
fn asked_members(asked: &Asked, cursor: Option<&str>) -> Members {
    let part = |part| ("part".to_string(), json(part_word(part)));
    match asked {
        Asked::Read(read) => vec![("message".into(), json(&read.message)), part(read.part)],
        Asked::List(list) => {
            let fields: Vec<_> = list.fields.iter().map(|field| field_word(*field)).collect();
            let mut members = vec![
                ("fields".into(), json(&fields)),
                ("limit".into(), json(&list.limit)),
            ];
            members.extend(list.term.iter().map(|term| ("term".into(), json(term))));
            members.extend(cursor.map(|cursor| ("cursor".into(), json(cursor))));
            members
        }
        Asked::Wait(watch) | Asked::Subscribe(watch) => vec![part(watch.part)],
    }
}

fn object(members: &Members) -> String {
    let members = members.iter();
    let members: Vec<_> = members
        .map(|(name, value)| format!("{}:{value}", json(name)))
        .collect();
    format!("{{{}}}", members.join(","))
}

fn tampered_or_not(members: Members, tamper: Option<&Tamper>) -> Option<String> {
    match tamper {
        Some(tamper) => tampered(members, tamper),
        None => Some(object(&members)),
    }
}

/// The object with a change that no accepted operation has, or none where it cannot have it.
fn tampered(mut members: Members, tamper: &Tamper) -> Option<String> {
    match tamper {
        Tamper::Add(added) => members.push((added.name.clone(), json(&added.value))),
        Tamper::Repeat(name) => {
            let at = members.iter().position(|(member, _)| member == name)?;
            members.insert(at, members[at].clone());
        }
        Tamper::Array => {
            if members.is_empty() {
                return None;
            }
            let values: Vec<_> = members.into_iter().map(|(_, value)| value).collect();
            return Some(format!("[{}]", values.join(",")));
        }
        // It is not a change of the object.
        Tamper::UnknownOperation => return None,
    }
    Some(object(&members))
}

/// The JSON that a reply says on every transport.
fn reply_body(asked: &Asked, told: &Told, cursor: Option<&str>) -> String {
    match told {
        Told::Data(shown) | Told::Event(shown) => object(&vec![
            ("message".into(), json(&shown.message)),
            (part_word(shown.part).into(), json(&shown.value)),
        ]),
        Told::Page(page) => page_body(asked, page, cursor),
        Told::Ended => r#"{"ended":true}"#.into(),
        Told::Refused => r#"{"error":"refused"}"#.into(),
        Told::BadRequest => r#"{"error":"bad_request"}"#.into(),
        Told::Unavailable => r#"{"error":"unavailable"}"#.into(),
    }
}

/// The rows with their fields in the order in which the request asked for them. A stated field that
/// was not asked for comes last, where no reply has it.
fn page_body(asked: &Asked, page: &Page, cursor: Option<&str>) -> String {
    let fields = match asked {
        Asked::List(list) => &list.fields[..],
        Asked::Read(_) | Asked::Wait(_) | Asked::Subscribe(_) => &[],
    };
    let words = fields.iter().map(|field| field_word(*field));
    let words: Vec<_> = std::iter::once("message").chain(words).collect();
    let rows = page.rows.iter().map(|row| {
        let asked = words.iter().filter_map(|word| row.0.get_key_value(*word));
        let others = row.0.iter();
        let others = others.filter(|(name, _)| !words.contains(&name.as_str()));
        let stated = asked.chain(others);
        object(
            &stated
                .map(|(name, value)| (name.clone(), json(value)))
                .collect(),
        )
    });
    let rows = format!("[{}]", rows.collect::<Vec<_>>().join(","));
    let mut members = vec![("rows".to_string(), rows)];
    members.extend(cursor.map(|cursor| ("next".into(), json(cursor))));
    object(&members)
}

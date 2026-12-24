//! The REST-shaped adapter: a method, a path and a body in, a status and a body out. It opens no
//! connection, and it is not a conforming HTTP server.

use serde::Deserialize;

use crate::closed::{Adapter, Channel, Field, Object, Operation, Part, Reply};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Response {
    Answer {
        status: u16,
        body: String,
    },
    /// One frame on the open stream of a subscription.
    Frame(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListBody {
    fields: Vec<Field>,
    limit: u32,
    term: Option<String>,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchBody {
    part: Part,
}

pub(crate) struct Rest;

impl Adapter for Rest {
    type Input = Request;
    type Output = Response;
    /// The connection itself tells which request a reply belongs to.
    type Id = ();

    fn parse(&self, input: &Request) -> ((), Option<Operation>) {
        ((), operation(input))
    }

    fn frame(&self, (): &(), channel: Channel, reply: &Reply) -> Response {
        let body = serde_json::to_string(reply).expect("a reply is texts and a number");
        match (channel, reply) {
            (Channel::Stream, Reply::Ended) => Response::Frame("event: ended\ndata: {}\n\n".into()),
            (Channel::Stream, _) => Response::Frame(format!("data: {body}\n\n")),
            (Channel::Answer, _) => Response::Answer {
                status: status(reply),
                body,
            },
        }
    }
}

const fn status(reply: &Reply) -> u16 {
    match reply {
        Reply::Data { .. } | Reply::Page { .. } | Reply::Event { .. } | Reply::Ended => 200,
        Reply::BadRequest => 400,
        Reply::Refused => 403,
        Reply::Unavailable => 503,
    }
}

/// A route is its number of segments and its fixed words. A value segment is taken as written, and
/// nothing is decoded, so there is no route with a query.
fn operation(request: &Request) -> Option<Operation> {
    if request.path.contains('?') {
        return None;
    }
    let segments: Vec<_> = request.path.split('/').collect();
    let ["", "v1", "mailboxes", address, "folders", folder, rest @ ..] = &segments[..] else {
        return None;
    };
    let (address, folder) = ((*address).to_string(), (*folder).to_string());
    match (request.method.as_str(), rest, &request.body) {
        ("GET", ["messages", message, part], None) => Some(Operation::Read {
            address,
            folder,
            message: (*message).to_string(),
            part: part_named(part)?,
        }),
        ("POST", ["list"], Some(body)) => {
            let Object(body) = serde_json::from_str::<Object<ListBody>>(body).ok()?;
            Some(Operation::List {
                address,
                folder,
                fields: body.fields,
                limit: body.limit,
                term: body.term,
                cursor: body.cursor,
            })
        }
        ("POST", [word @ ("wait" | "subscribe")], Some(body)) => {
            let Object(WatchBody { part }) = serde_json::from_str(body).ok()?;
            Some(if *word == "wait" {
                Operation::Wait {
                    address,
                    folder,
                    part,
                }
            } else {
                Operation::Subscribe {
                    address,
                    folder,
                    part,
                }
            })
        }
        _ => None,
    }
}

fn part_named(word: &str) -> Option<Part> {
    match word {
        "code" => Some(Part::Code),
        "headers" => Some(Part::Headers),
        "body" => Some(Part::Body),
        "preview" => Some(Part::Preview),
        _ => None,
    }
}

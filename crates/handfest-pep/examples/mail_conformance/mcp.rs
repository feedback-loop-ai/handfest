//! The MCP-shaped adapter: one `tools/call` message in, its result or a notification out. It speaks
//! no transport, and it is not a conforming MCP server: it has no handshake and no discovery.

use serde::{Deserialize, Serialize};

use crate::closed::{Adapter, Channel, Field, Object, Operation, Part, Reply};

/// The ID of a request: an integer or a text.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum RequestId {
    Number(i64),
    Text(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    jsonrpc: String,
    id: RequestId,
    method: String,
    params: Object<Call>,
}

/// One tool with its arguments.
#[derive(Deserialize)]
#[serde(tag = "name", content = "arguments", deny_unknown_fields)]
enum Call {
    #[serde(rename = "mail_read")]
    Read(Object<ReadArguments>),
    #[serde(rename = "mail_list")]
    List(Object<ListArguments>),
    #[serde(rename = "mail_wait")]
    Wait(Object<WatchArguments>),
    #[serde(rename = "mail_subscribe")]
    Subscribe(Object<WatchArguments>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArguments {
    address: String,
    folder: String,
    message: String,
    part: Part,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArguments {
    address: String,
    folder: String,
    fields: Vec<Field>,
    limit: u32,
    term: Option<String>,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchArguments {
    address: String,
    folder: String,
    part: Part,
}

/// The name of the tool, which must be written as a text. The reader of [`Call`] alone also takes an
/// object with the name as its one member.
#[derive(Deserialize)]
struct Named {
    #[serde(rename = "params")]
    _params: Tool,
}

#[derive(Deserialize)]
struct Tool {
    #[serde(rename = "name")]
    _name: String,
}

/// The one member that a badly formed message is still read for, so that its caller can tell which
/// request was refused.
#[derive(Deserialize)]
struct IdAlone {
    id: RequestId,
}

/// What is sent, with its members in this order.
#[derive(Serialize)]
#[serde(untagged)]
enum Sent<'a> {
    Response {
        jsonrpc: &'static str,
        id: &'a Option<RequestId>,
        result: Outcome,
    },
    Notification {
        jsonrpc: &'static str,
        method: &'static str,
        params: Pushed<'a>,
    },
}

#[derive(Serialize)]
struct Outcome {
    content: [Content; 1],
    #[serde(rename = "isError")]
    is_error: bool,
}

#[derive(Serialize)]
struct Pushed<'a> {
    #[serde(rename = "requestId")]
    request_id: &'a Option<RequestId>,
    content: [Content; 1],
}

#[derive(Serialize)]
struct Content {
    #[serde(rename = "type")]
    kind: &'static str,
    text: String,
}

pub(crate) struct Mcp;

impl Adapter for Mcp {
    type Input = String;
    type Output = String;
    /// None where no ID could be read, which is answered with `null`.
    type Id = Option<RequestId>;

    fn parse(&self, input: &String) -> (Self::Id, Option<Operation>) {
        let Ok(Object(message)) = serde_json::from_str::<Object<Message>>(input) else {
            let id = serde_json::from_str::<Object<IdAlone>>(input);
            return (id.ok().map(|Object(message)| message.id), None);
        };
        let is_call = message.jsonrpc == "2.0"
            && message.method == "tools/call"
            && serde_json::from_str::<Named>(input).is_ok();
        let operation = is_call.then(|| operation(message.params.0));
        (Some(message.id), operation)
    }

    fn frame(&self, id: &Self::Id, channel: Channel, reply: &Reply) -> String {
        let text = serde_json::to_string(reply).expect("a reply is texts and a number");
        let content = [Content { kind: "text", text }];
        let (jsonrpc, ended) = ("2.0", matches!(reply, Reply::Ended));
        // The end of a subscription answers the call that opened it.
        let message = if channel == Channel::Stream && !ended {
            Sent::Notification {
                jsonrpc,
                method: "notifications/mail/event",
                params: Pushed {
                    request_id: id,
                    content,
                },
            }
        } else {
            let is_error = match reply {
                Reply::Data { .. } | Reply::Page { .. } | Reply::Event { .. } | Reply::Ended => {
                    false
                }
                Reply::Refused | Reply::BadRequest | Reply::Unavailable => true,
            };
            Sent::Response {
                jsonrpc,
                id,
                result: Outcome { content, is_error },
            }
        };
        serde_json::to_string(&message).expect("a message is texts and a number")
    }
}

fn operation(call: Call) -> Operation {
    match call {
        Call::Read(Object(names)) => Operation::Read {
            address: names.address,
            folder: names.folder,
            message: names.message,
            part: names.part,
        },
        Call::List(Object(asked)) => Operation::List {
            address: asked.address,
            folder: asked.folder,
            fields: asked.fields,
            limit: asked.limit,
            term: asked.term,
            cursor: asked.cursor,
        },
        Call::Wait(Object(watched)) => Operation::Wait {
            address: watched.address,
            folder: watched.folder,
            part: watched.part,
        },
        Call::Subscribe(Object(watched)) => Operation::Subscribe {
            address: watched.address,
            folder: watched.folder,
            part: watched.part,
        },
    }
}

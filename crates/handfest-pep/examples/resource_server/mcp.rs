//! The MCP-shaped adapter: one `tools/call` object in, one result object out. It speaks no
//! transport.

use handfest_core::receipt::EvidenceBlinding;
use handfest_ledger::ResourceLedger;
use handfest_pep::{Clock, Operation};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::{operation, Reply, Server, Session, READ_BODY, READ_CODE, READ_HEADERS};

/// Only the names of the message. An argument that states a caller, a tenant or a fact is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    mailbox: String,
    folder: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    name: String,
    arguments: Arguments,
}

/// Reads a `tools/call` object whose tool is one of the three reading actions.
fn frame(request: &Value) -> Option<Operation> {
    if request["method"] != "tools/call" {
        return None;
    }
    let call = Params::deserialize(&request["params"]).ok()?;
    let action = [READ_CODE, READ_HEADERS, READ_BODY]
        .into_iter()
        .find(|action| *action == call.name)?;
    let names = call.arguments;
    Some(operation(
        action,
        [&names.mailbox, &names.folder, &names.message],
    ))
}

/// Serves one call of `session`. The object names neither the caller nor its tenant.
pub(crate) fn serve<L: ResourceLedger, C: Clock + Clone>(
    server: &mut Server<L, C>,
    session: &Session,
    request: &Value,
    blinding: EvidenceBlinding,
) -> Value {
    let reply = frame(request).map(|operation| server.handle(session, &operation, blinding));
    let (failed, text) = match reply {
        Some(Ok(Reply::Data(data))) => (false, data),
        Some(Ok(Reply::NoSuchPart)) => (true, "no such part".into()),
        Some(Ok(Reply::Refused)) => (true, "refused".into()),
        // Its cause belongs in the server's own log.
        Some(Err(_)) => (true, "unavailable".into()),
        None => (true, "bad request".into()),
    };
    json!({ "content": [{ "type": "text", "text": text }], "isError": failed })
}

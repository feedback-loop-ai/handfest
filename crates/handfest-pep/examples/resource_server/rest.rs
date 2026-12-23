//! The REST-shaped adapter: one request line in, a status and a text out. It opens no connection.

use handfest_core::receipt::EvidenceBlinding;
use handfest_ledger::ResourceLedger;
use handfest_pep::{Clock, Operation};

use crate::server::{operation, Reply, Server, Session, READ_BODY, READ_CODE, READ_HEADERS};

/// A status and a body.
pub(crate) type Response = (u16, String);

/// Reads `GET /mailboxes/{mailbox}/folders/{folder}/messages/{message}/{code|headers|body}`.
fn frame(line: &str) -> Option<Operation> {
    let path = line.strip_prefix("GET /mailboxes/")?;
    let parts: Vec<_> = path.split('/').collect();
    let [mailbox, "folders", folder, "messages", message, part] = parts[..] else {
        return None;
    };
    let action = match part {
        "code" => READ_CODE,
        "headers" => READ_HEADERS,
        "body" => READ_BODY,
        _ => return None,
    };
    Some(operation(action, [mailbox, folder, message]))
}

/// Serves one request line of `session`. The line names neither the caller nor its tenant.
pub(crate) fn serve<L: ResourceLedger, C: Clock + Clone>(
    server: &mut Server<L, C>,
    session: &Session,
    line: &str,
    blinding: EvidenceBlinding,
) -> Response {
    let Some(operation) = frame(line) else {
        return (400, "bad request".into());
    };
    match server.handle(session, &operation, blinding) {
        Ok(Reply::Data(data)) => (200, data),
        Ok(Reply::NoSuchPart) => (404, "no such part".into()),
        Ok(Reply::Refused) => (403, "refused".into()),
        // Its cause belongs in the server's own log.
        Err(_) => (503, "unavailable".into()),
    }
}

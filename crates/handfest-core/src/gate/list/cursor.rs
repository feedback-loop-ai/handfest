//! The cursor of a page: a position in the caller's own rows with a tag that only the gate's key
//! makes. It grants nothing.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{encode_lower_hex, MandateId};
use crate::envelope::{decode_lower_hex_nibble, validate_signature_hex};
use crate::receipt::codec::{write_key, write_str, write_u64};

use super::mac::{hmac_sha256, same_code};
use super::statement::{write_optional, write_strings};
use super::ListQuestion;

const DOMAIN: &str = "HANDFEST-LIST-CURSOR-v1";
const VERSION: u8 = 1;
const TAG: usize = 32;

/// The secret under which one server issues its cursors. Keep it secret and the same for as long as
/// a cursor must work. `Debug` does not print it.
#[derive(Clone)]
pub struct CursorKey([u8; 32]);

impl CursorKey {
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for CursorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CursorKey { .. }")
    }
}

/// The last returned row of a page: its order value, then its ID.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Position {
    pub(super) order: String,
    pub(super) row_id: String,
}

/// Encodes `position` for the next call of the same caller on the same query.
pub(super) fn issue(
    question: &ListQuestion<'_>,
    chain_ids: &[MandateId],
    position: &Position,
) -> String {
    let mut bytes = alloc::vec![VERSION];
    for part in [&position.order, &position.row_id] {
        // Both are at most 256 bytes: a longer order value or ID leaves its row out.
        bytes.extend_from_slice(&(part.len() as u16).to_be_bytes());
        bytes.extend_from_slice(part.as_bytes());
    }
    bytes.extend_from_slice(&tag(question, chain_ids, position));
    encode_lower_hex(&bytes)
}

/// The position that `cursor` holds, or `None` for whatever [`issue`] did not make for this
/// question and chain.
pub(super) fn accept(
    question: &ListQuestion<'_>,
    chain_ids: &[MandateId],
    cursor: &str,
) -> Option<Position> {
    let bytes = decode_hex(cursor)?;
    let rest = bytes.strip_prefix(&[VERSION])?;
    let (order, rest) = take_part(rest)?;
    let (row_id, rest) = take_part(rest)?;
    let given: [u8; TAG] = rest.try_into().ok()?;
    let position = Position { order, row_id };
    same_code(&given, &tag(question, chain_ids, &position)).then_some(position)
}

/// The one form is lower case, so no second spelling of the same bytes is accepted.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    validate_signature_hex(text).ok()?;
    let digits: Vec<u8> = text.bytes().filter_map(decode_lower_hex_nibble).collect();
    Some(
        digits
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair[1])
            .collect(),
    )
}

fn take_part(bytes: &[u8]) -> Option<(String, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    let (part, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    Some((String::from_utf8(part.to_vec()).ok()?, rest))
}

fn tag(question: &ListQuestion<'_>, chain_ids: &[MandateId], position: &Position) -> [u8; TAG] {
    let bound = bound(question, chain_ids, position);
    hmac_sha256(&question.cursor_key.0, &bound)
}

/// Everything that a cursor serves for: the caller, the grants, the query and the position.
pub(super) fn bound(
    question: &ListQuestion<'_>,
    chain_ids: &[MandateId],
    position: &Position,
) -> Vec<u8> {
    let (terms, scope) = (question.description.terms(), question.scope);
    let tenant = question.caller_tenant.map(ToString::to_string);
    let mut bound = Vec::new();
    write_str(&mut bound, DOMAIN);
    write_key(&mut bound, question.actor_key);
    write_optional(&mut bound, tenant.as_deref());
    write_u64(&mut bound, chain_ids.len() as u64);
    for id in chain_ids {
        bound.extend_from_slice(id.as_bytes());
    }
    write_str(&mut bound, &terms.list_action);
    write_str(&mut bound, &terms.collection_kind);
    write_str(&mut bound, question.collection_id);
    write_optional(&mut bound, scope.term.as_deref());
    write_strings(&mut bound, &scope.fields);
    write_str(&mut bound, &terms.order_field);
    write_str(&mut bound, &position.order);
    write_str(&mut bound, &position.row_id);
    bound
}

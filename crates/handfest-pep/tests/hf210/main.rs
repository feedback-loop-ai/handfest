//! Proofs of HF-210: what leaves is the one draft that its sender approved, at most once, or
//! nothing. Every draft, address and key is synthetic. Nothing sends mail or opens a socket.
//!
//! The modules of the example are included by path under the names that it gives them.
#![cfg(unix)]

#[path = "../../examples/draft_send/codec.rs"]
mod codec;
#[path = "../../examples/draft_send/draft.rs"]
mod draft;
#[path = "../../examples/draft_send/proposal.rs"]
mod proposal;

mod draft_cases;
